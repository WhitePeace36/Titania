/*
 * user32: window classes, windows, message queues, input, monitors and display modes.
 * Windows are owned by the creating thread; Wayland events arrive on the backend thread and
 * are posted into the owner's queue, so WndProcs always run on the right thread.
 */
#include "user32_internal.h"
#include "util/nested_suspend.h"
#include "util/guest_copy.h"
#include "util/keep_errno.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "monitor_list.h"
#include "nls.h"
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <string>

/* ------------------------------------------------------------------ message queues */

/* the queue of every thread that ended (tt_user_thread_exit): posts to it fail, nothing reads it */
struct tt_msgq tt_user32::dead_queue;
int tt_user32::queues_live;   /* allocated and not freed yet (a test hook reads it) */
WINAPI __attribute__((noinline, cold)) struct tt_msgq *tt_user32::queue_of_slow(tt_thread *t)
{
    if (!t) return &dead_queue;
    if (!__atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE)) {
        struct tt_msgq *q = (tt_msgq *)calloc(1, sizeof *q);
        if (!q || !(q->e = (msgq_entry *)malloc(QMIN * sizeof *q->e))) { free(q); return &dead_queue; }
        q->mask = QMIN - 1;
        q->owner = t;
        q->coalesce_mm_idx = -1;
        q->coalesce_mm_peeked = false;
        q->earliest_due = ~0ull;
        q->last_pump_100ns = tt_awake_fast_100ns();
        for (int i = 0; i < 256; i++) {
            q->sync_key_seq[i] = __atomic_load_n(&key_async_seq[i], __ATOMIC_ACQUIRE);
            q->sync_keys[i] = __atomic_load_n(&key_state[i], __ATOMIC_RELAXED) & 1;
        }
        /* (no pin: the queue goes with its thread, tt_user_thread_exit, unless a window of it is left, and every window
         * pins its thread. A late tt_thread_wake(q->owner) by a queue_ref holder of a retired queue lands on
         * type-stable tt_thread memory, process.cpp tt_thread_unref. Lookups of another thread's queue name a thread
         * that is pinned (a window's, a SendMessage sender's) or referenced (PostThreadMessageW).) */
        if (!__sync_bool_compare_and_swap(&t->msgq, NULL, q)) { free(q->e); free(q); }
        else __atomic_add_fetch(&queues_live, 1, __ATOMIC_RELAXED);
    }
    return __atomic_load_n(&t->msgq, __ATOMIC_SEQ_CST);   /* after queue_ref's q_lookups count */
}
/* gdi.cpp / gdi_dc.cpp / gdi_region.cpp: on Win11 26100, GDI32/win32k entry points convert the calling
 * thread to a GUI thread (IsGUIThread(FALSE) == TRUE) without modifying LastError or errno. */
void tt_user_ensure_gui_thread(void)
{
    if (!tt_thread_has_teb()) return;
    tt_thread *me = tt_current();
    if (!me) return;
    if (!__atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE)) {
        tt::KeepErrno ke;
        tt_user32::queue_of(me);
    }
}
/* (under the lock) false: no memory. head stays and tail is stored once: whoever compares them without the lock never sees an empty
 * queue meanwhile */
WINAPI __attribute__((noinline, cold)) bool tt_user32::msgq_grow(struct tt_msgq *q)
{
    if (q->mask < 0 || q->mask >= INT_MAX / 2) return false;
    int cap = q->mask + 1;
    int new_cap = cap * 2;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)new_cap, sizeof(msgq_entry), &bytes) || !tt::can_alloc_hw(bytes))
        return false;
    msgq_entry *n = (msgq_entry *)malloc(bytes);
    if (!n) return false;
    memcpy(n, q->e, (size_t)cap * sizeof *n);
    if (q->tail < q->head) {   /* what stood at the start goes on behind the old end */
        memcpy(n + cap, q->e, (size_t)q->tail * sizeof *n);
        if (q->coalesce_mm_idx >= 0 && q->coalesce_mm_idx < q->tail) q->coalesce_mm_idx += cap;
        __atomic_store_n(&q->tail, q->tail + cap, __ATOMIC_RELEASE);
    }
    free(q->e);
    q->e = n;
    q->mask = new_cap - 1;
    return true;
}
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */
WINAPI __attribute__((noinline, cold)) void tt_user32::msgq_lock_slow(uint32_t *lk)
{
    for (int spin = 0; spin < 40; spin++) {
        uint32_t v = __atomic_load_n(lk, __ATOMIC_RELAXED);
        if (v == 0u && __atomic_compare_exchange_n(lk, &v, 2u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            return;
        __builtin_ia32_pause();
    }
    for (;;) {
        if (__atomic_exchange_n(lk, 2u, __ATOMIC_ACQUIRE) == 0u) return;
        uintptr_t prev_futex = tt_blocked_futex;
        tt_blocked_futex = (uintptr_t)lk;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            tt_ns_blocked--; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_blocked_futex = prev_futex;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_nosuspend_leave(); tt_nosuspend_enter();
            continue;
        }
        tt_promote_nested_suspend();
        if (__atomic_load_n(lk, __ATOMIC_RELAXED) == 2u)
            tt_futex_wait(lk, 2u, NULL);
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_blocked_futex = prev_futex;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
}
WINAPI __attribute__((noinline, cold)) void tt_user32::msgq_unlock_wake(uint32_t *lk)
{
    /* tt_blocked_futex relays wake if a woken waiter is suspended/terminated (SUSP-FUTEX-1), so wake 1 avoids herds. */
    tt_futex_wake(lk, 1);
}
WINAPI __attribute__((noinline, cold)) void tt_user32::msgq_nosuspend_leave_slow(void)
{
    tt_nosuspend_leave_slow();
}
WINAPI __attribute__((noinline, cold)) BOOL tt_user32::queue_post_slow_ms(tt_thread *t, HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (queue_post_program(t, h, m, w, l)) return TRUE;
    tt_set_last_error(__atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE) != &dead_queue ? 1816 /* ERROR_NOT_ENOUGH_QUOTA */ :
                      h ? ERROR_INVALID_WINDOW_HANDLE : 1444 /* ERROR_INVALID_THREAD_ID: it ended */);
    return FALSE;
}
/* Another thread's queue, held while in use: the thread may end meanwhile and retire its queue
 * (tt_user_thread_exit), which is freed only once no lookup is in progress and nobody holds it, a
 * quiescence proof instead of the 2 s wall-time grace (review 99 L1: a poster suspended between the
 * lookup and the lock for longer wrote into freed memory). q_lookups covers the few instructions
 * between loading t->msgq and counting a user. An ended thread's queue is dead_queue: the
 * lookup never makes one for it (a SendMessageCallback reply or a post racing the end of a thread
 * that never had a queue allocated one nothing freed). */
int tt_user32::q_lookups __attribute__((aligned(64)));   /* its own cache line: every poster to another thread writes it */
static char q_lookups_pad[64 - sizeof(int)] __attribute__((unused));

extern "C" WINAPI uint64_t tt_tick_fast_ms(void);
extern "C" WINAPI uint64_t tt_qpc_fast_100ns(void);
DWORD tt_user32::msg_time(void) { return (DWORD)tt_tick_fast_ms(); }   /* GetTickCount's clock */
/* GetLastInputInfo: the tick count of the session's last keyboard or mouse input (Wayland events, SendInput, the
 * compositor's idle notifier when it has one: ext_idle_notifier_v1, wayland.cpp), kept in a word every Titania
 * process of the user maps (/dev/shm/titania-<uid>-input; this process's own word without it). A process start
 * counts as input (someone started it): a program launched from a native window long after the last input to a
 * Titania window must not see hours of idle at its first call (bug). The word is
 * in disciplined-TSC CLOCK_BOOTTIME milliseconds without the test offsets of tt_tick_ms (TITANIA_TICK_START_MS,
 * tt_suspend_test_ms), matching GetTickCount()'s clock domain so GetTickCount() - dwTime never underflows. */
static uint64_t input_clock_ms(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED) != 0, 0)) {
        struct timespec ts;
        clock_gettime(CLOCK_BOOTTIME, &ts);
        return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
    }
    return tt_qpc_fast_100ns() / 10000ull;
}
static volatile uint64_t input_local __attribute__((aligned(8)));
static volatile uint64_t *input_word;            /* the shared word, or &input_local */
static void raise_word(volatile uint64_t *w)     /* to now, never back (processes race) */
{
    uint64_t now = input_clock_ms(), old = __atomic_load_n(w, __ATOMIC_RELAXED);
    while (old < now && !__atomic_compare_exchange_n(w, &old, now, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
}
volatile uint64_t *tt_user32::last_input_word(void)
{
    volatile uint64_t *w = __atomic_load_n(&input_word, __ATOMIC_ACQUIRE);
    if (w) return w;
    char name[64]; snprintf(name, sizeof name, "/titania-%u-input", (unsigned)getuid());
    void *p = tt_session_page(name, nullptr);
    w = p ? (volatile uint64_t *)p : &input_local;
    raise_word(w);                                          /* the process start counts as input */
    volatile uint64_t *expected = nullptr;
    if (!__atomic_compare_exchange_n(&input_word, &expected, w, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) && p) munmap(p, 4096);
    return __atomic_load_n(&input_word, __ATOMIC_ACQUIRE);
}
__thread int tt_user32::input_batch_depth;
__thread bool tt_user32::input_batch_noted;
void tt_user32::note_input(void)
{
    if (input_batch_depth > 0) { input_batch_noted = true; return; }
    raise_word(last_input_word());
}
void tt_user_note_input(void) { note_input(); }   /* wayland.cpp: the seat's idle notifier resumed */
alignas(8) POINT tt_user32::cursor_pos;        /* virtual cursor in screen coordinates (8-byte packed atomic) */
double tt_user32::vcur_x, tt_user32::vcur_y;
pthread_mutex_t tt_user32::input_state_lock = PTHREAD_MUTEX_INITIALIZER;

/* what an entry counts as for GetQueueStatus / GetInputState and the "new" bits: Titania's internal
 * messages are reported as the class they are retrieved with (input-ordered ones as keys, the others
 * as posted messages), so a loop gated on those functions retrieves them with PeekMessage, where
 * they run. QS_INTERNAL_ stays set: MsgWaitForMultipleObjects runs them itself. */
/* key input an input-ordered internal message must not overtake: queued key input, and the key
 * messages posted for the input method (tt_post_ime_keys_then_call) */
bool tt_user32::key_class(uint16_t qs, UINT msg)
{
    if (qs & QS_INTERNAL_) return false;
    if (qs & QS_POSTED_) return msg >= 0x0100 && msg <= 0x0109;   /* WM_KEYFIRST..WM_KEYLAST */
    return (qs & (QS_KEY_ | QS_MOUSEBUTTON_)) != 0;
}
bool tt_user32::queue_post(tt_thread *t, HWND h, UINT m, WPARAM w, LPARAM l, bool hw, uint16_t qs, uint64_t xc, uint32_t pointer_frame_id, uint16_t input_src, bool program)
{
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return false;   /* the thread ended */
    if (!qs) qs = m == 0x0312 /* WM_HOTKEY */ ? QS_POSTED_ | QS_HOTKEY_ : QS_POSTED_;
    /* `changed` is set only once the entry is in: a PeekMessage that clears it afterwards finds the
     * entry (bug: set first, a PeekMessage in between cleared it, missed the entry, and a following
     * MsgWaitForMultipleObjects slept through the message) */
    msgq_lock(q);
    if (program && msgq_n(q, QS_POSTMESSAGE_) >= QPOST_MAX) { msgq_unlock(q); return false; }
    /* Coalesce hardware WM_MOUSEMOVE in O(1) via cached q->coalesce_mm_idx (updating in place
     * without scanning or shifting queued QS_RAWINPUT_ entries), and coalesce WM_MOUSEWHEEL /
     * WM_MOUSEHWHEEL in place across skippable entries (QS_RAWINPUT_, QS_INTERNAL_, non-input
     * QS_POSTED_) while stopping at button/key/touch/pointer/move barriers.
     * A program's posted WM_MOUSEMOVE/wheel messages (QS_POSTED_) stay apart (topic 83). */
    if (q->tail != q->head && m == WM_MOUSEMOVE && qs == QS_MOUSEMOVE_) {
        int idx = q->coalesce_mm_idx;
        if (idx >= 0) {
            if (q->e[idx].msg.hwnd == h && q->e[idx].hw == hw) {
                q->e[idx].msg = (MSG){ h, m, w, l, msg_time(), cursor_pos_get() };
                q->e[idx].hw = hw;
                q->e[idx].qs = qs;
                q->e[idx].xc = xc;
                q->e[idx].pointer_frame_id = pointer_frame_id;
                q->e[idx].extra = in_send_input ? (LPARAM)injected_extra : 0;
                q->e[idx].input_src = input_src;
                uint32_t bit = qs_report(qs);
                uint32_t prev_changed = __atomic_fetch_or(&q->changed, bit, __ATOMIC_RELEASE);
                msgq_unlock(q);
                if (!(prev_changed & bit))
                    tt_thread_wake_msg(t);
                return true;
            }
            q->coalesce_mm_idx = -1;
            q->coalesce_mm_peeked = false;
        }
    } else if (msgq_n(q, QS_MOUSEBUTTON_) && (m == WM_MOUSEWHEEL || m == WM_MOUSEHWHEEL) && qs == QS_MOUSEBUTTON_) {
        int last = (q->tail - 1) & q->mask;
        int match = -1;
        WPARAM merged_w = w;
        for (int i = last; ; i = (i - 1) & q->mask) {
            const MSG &em = q->e[i].msg;
            uint16_t c = q->e[i].qs;
            if (em.message == m && c == QS_MOUSEBUTTON_) {
                if (em.hwnd == h && q->e[i].hw == hw && (em.wParam & 0xFFFF) == (w & 0xFFFF)) {
                    int sum = (int)(int16_t)HIWORD_(em.wParam) + (int)(int16_t)HIWORD_(w);
                    if (sum != 0 && sum >= INT16_MIN && sum <= INT16_MAX) {
                        merged_w = (w & 0xFFFF) | ((WPARAM)(uint16_t)(int16_t)sum << 16);
                        match = i;
                    }
                }
                break;
            }
            bool can_skip = (c == QS_RAWINPUT_) || (c == QS_INTERNAL_) ||
                            ((c & QS_POSTED_) != 0 && !(c & (QS_KEY_ | QS_MOUSEBUTTON_ | QS_MOUSEMOVE_ | QS_TOUCH_ | QS_POINTER_)));
            if (!can_skip || i == q->head) break;
        }
        if (match >= 0) {
            q->e[match].msg = (MSG){ h, m, merged_w, l, msg_time(), cursor_pos_get() };
            q->e[match].hw = hw;
            q->e[match].qs = qs;
            q->e[match].xc = xc;
            q->e[match].pointer_frame_id = pointer_frame_id;
            q->e[match].extra = in_send_input ? (LPARAM)injected_extra : 0;
            q->e[match].input_src = input_src;
            q->coalesce_mm_idx = -1;
            q->coalesce_mm_peeked = false;
            uint32_t bit = qs_report(qs);
            __atomic_fetch_or(&q->changed, bit, __ATOMIC_RELEASE);
            msgq_unlock(q);
            tt_thread_wake_msg(t);
            return true;
        }
    }
    /* no room: a WM_MOUSEMOVE takes the place of the oldest one, anything else is lost and the waiting move stays (recorded on
     * Windows 11 26100, q1440.lost.a_move_then_10000_key_events; bug: the move went) */
    if (!msgq_room(q, qs)) {
        int i = qs == QS_MOUSEMOVE_ && msgq_n(q, QS_MOUSEMOVE_) ? q->head : q->tail;
        while (i != q->tail && !(q->e[i].msg.message == WM_MOUSEMOVE && q->e[i].qs == QS_MOUSEMOVE_)) i = (i + 1) & q->mask;
        if (i != q->tail) {
            remove_entry(q, i);
        } else {
            msgq_unlock(q);
            if (in_send_input) tt_set_last_error(1816 /* ERROR_NOT_ENOUGH_QUOTA: SendInput counts the event all the same (question 260) */);
            TT_FIXME("message queue overflow\n");
            return false;
        }
    }
    int slot = q->tail;
    q->e[slot].msg = (MSG){ h, m, w, l, msg_time(), cursor_pos_get() };
    q->e[slot].hw = hw;
    q->e[slot].qs = qs;
    msgq_count(q, qs, 1);
    q->e[slot].xc = xc;
    q->e[slot].pointer_frame_id = pointer_frame_id;
    q->e[slot].extra = (in_send_input && !(qs & (QS_POSTED_ | QS_INTERNAL_))) ? (LPARAM)injected_extra : 0;
    q->e[slot].input_src = input_src;
    if (m == WM_MOUSEMOVE && qs == QS_MOUSEMOVE_) {
        q->coalesce_mm_idx = slot;
        q->coalesce_mm_peeked = false;
    } else {
        bool can_skip = (qs == QS_RAWINPUT_) || (qs == QS_INTERNAL_) ||
                        ((qs & QS_POSTED_) != 0 && !(qs & (QS_KEY_ | QS_MOUSEBUTTON_ | QS_MOUSEMOVE_ | QS_TOUCH_ | QS_POINTER_)));
        if (!can_skip) { q->coalesce_mm_idx = -1; q->coalesce_mm_peeked = false; }
    }
    __atomic_store_n(&q->tail, (slot + 1) & q->mask, __ATOMIC_RELEASE);
    __atomic_or_fetch(&q->changed, qs_report(qs), __ATOMIC_RELEASE);
    msgq_unlock(q);
    tt_thread_wake_msg(t);
    return true;
}

/* hardware input: its QS class by message (a program's PostMessage of the same message is a posted one) */
bool tt_user32::queue_input(tt_thread *t, HWND h, UINT m, WPARAM w, LPARAM l, bool hw, uint64_t xc, uint16_t input_src)
{
    uint16_t qs = m == 0x00FF /* WM_INPUT */ ? QS_RAWINPUT_ : (m >= 0x0100 && m <= 0x0109) ? QS_KEY_ :
                  (m == WM_MOUSEMOVE || m == 0x00A0 /* WM_NCMOUSEMOVE */) ? QS_MOUSEMOVE_ : QS_MOUSEBUTTON_;
    if (!input_src) {
        bool sys_mm = (qs == QS_MOUSEMOVE_ && in_system_cursor_move);
        uint8_t dev = (uint8_t)((qs == QS_KEY_) ? (uint8_t)IMDT_KEYBOARD_ : sys_mm ? 0u : (uint8_t)IMDT_MOUSE_);
        uint8_t org = (uint8_t)(in_send_input ? IMO_INJECTED_ : (sys_mm ? IMO_SYSTEM_ : IMO_HARDWARE_));
        input_src = input_src_pack(dev, org);
    }
    if (qs == QS_KEY_ && (m == WM_KEYDOWN || m == WM_KEYUP) &&
        !__atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE) && h && h == __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE)) {
        m = (m == WM_KEYDOWN) ? 0x0104u /* WM_SYSKEYDOWN */ : 0x0105u /* WM_SYSKEYUP */;
    }
    if (qs == QS_KEY_ && (m == WM_KEYDOWN || m == 0x0104 /* WM_SYSKEYDOWN */ || m == WM_KEYUP || m == 0x0105 /* WM_SYSKEYUP */)) {
        /* Target thread updates sync_keys when PeekMessage/GetMessage dequeues the key message,
         * so suppress lazy async-pull in GetKeyState until then (Windows sync vs async key state). */
        queue_ref qr(t);
        if (qr.q != &dead_queue) {
            uint8_t vk = (uint8_t)(w & 0xFF);
            __atomic_store_n(&qr.q->sync_key_seq[vk], __atomic_load_n(&key_async_seq[vk], __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
            if (vk == 0x10 || vk == 0x11 || vk == 0x12) {
                /* only the side this message is for, as peek_message_w_slow decodes it (bug: both, so the other side's
                 * async release, a focus loss, was never pulled and VK_MENU/VK_CONTROL/VK_SHIFT stuck down). A Shift
                 * without its scan code (a program's SendInput) is decoded when it is dequeued: both, as before. */
                uint8_t lvk = vk == 0x10 ? 0xA0 : vk == 0x11 ? 0xA2 : 0xA4, sc = (uint8_t)((l >> 16) & 0xFF);
                bool both = vk == 0x10 && sc != 0x2A && sc != 0x36;
                uint8_t side = vk == 0x10 ? (sc == 0x36 ? 0xA1 : 0xA0) : (l & (1L << 24)) ? (uint8_t)(lvk + 1) : lvk;
                for (uint8_t k = both ? lvk : side; k <= (both ? lvk + 1 : side); k++)
                    __atomic_store_n(&qr.q->sync_key_seq[k], __atomic_load_n(&key_async_seq[k], __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
            }
        }
    }
    /* (no room: a key whose WM_KEYUP is lost stays down for the thread, as on Windows 11 26100, q1440.lost.B_held_*: GetKeyState FF81) */
    return queue_post(t, h, m, w, l, hw, qs, xc, 0, input_src);
}

/* ------------------------------------------------------------------ window table */

tt_window *tt_user32::windows[MAX_WINDOWS];
pthread_mutex_t tt_user32::win_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
__attribute__((constructor)) static void win_lock_region(void) { tt_mutex_region(&tt_user32::win_lock); }
int64_t tt_user32::zorder_top, tt_user32::zorder_bottom;   /* window z-order keys handed out so far (under win_lock) */
HWND tt_user32::focus_hwnd, tt_user32::active_hwnd, tt_user32::capture_hwnd;
HWND tt_user32::wl_focus_hwnd;                 /* our window with the compositor's keyboard focus (tt_user_on_focus), raw_foreground */
bool tt_user32::wl_focus_seen;                 /* a focus event came: from now on the compositor decides */
int tt_user32::show_cursor_count = 0;
HCURSOR tt_user32::current_cursor = (HCURSOR)(uintptr_t)32512;
RECT tt_user32::clip_rect; bool tt_user32::clip_active;
uint8_t tt_user32::key_state[256];             /* bit 7 = down, bit 0 = toggled */
uint8_t tt_user32::key_pressed_async[256];
uint64_t tt_user32::key_async_seq[256];
__thread int tt_user32::thread_dpi_hosting;

/* This process's live windows, in creation order: every walk over "all windows" (children, siblings,
 * paint, hit-testing) visits these, never each slot of the session's handle table (it walked all
 * 16384 slots: SetCursorPos and pointer motion spent ~20 us in window_from_point, GetWindow and every
 * WM_PAINT scan as much). The handle itself is found through its index (tt_window_get, O(1)). Links
 * change under win_lock; windows are never freed, so a walk without the lock (the paint scan) stays
 * safe: a removed window keeps its next link and is marked destroyed. */
tt_window *tt_user32::win_first, *tt_user32::win_last;
void tt_user32::win_link(tt_window *w)   /* win_lock held */
{
    w->lprev = win_last; w->lnext = NULL;
    __atomic_store_n(win_last ? &win_last->lnext : &win_first, w, __ATOMIC_RELEASE);
    win_last = w;
}
void tt_user32::win_unlink(tt_window *w)   /* win_lock held; w keeps its own next link for walks standing on it */
{
    if (w != win_first && !w->lprev) return;   /* not linked */
    __atomic_store_n(w->lprev ? &w->lprev->lnext : &win_first, w->lnext, __ATOMIC_RELEASE);
    if (w->lnext) w->lnext->lprev = w->lprev; else win_last = w->lprev;
    w->lprev = NULL;
}

WINAPI tt_window *(tt_window_get)(HWND h) { return window_get_inline(h); }   /* for the files outside user32_internal.h */

/* Titania's own window procedures (builtin controls) are Unicode inside, whichever API made the window */
__thread uint32_t tt_user32::thread_dpi_ctx;      /* 0: the process context (see "DPI & metrics") */
uint32_t tt_user32::proc_dpi_ctx;                 /* 0 until set (then never 0 again) */
LRESULT tt_user32::call_wndproc(tt_window *w, UINT m, WPARAM wp, LPARAM lp)
{
    tt::KernelCallback kernel;
    return call_wndproc_user(w, m, wp, lp);
}
LRESULT tt_user32::call_wndproc_user(tt_window *w, UINT m, WPARAM wp, LPARAM lp)
{
    if (!w || !w->proc) return 0;
    if (sent_hooked()) return call_wndproc_hooked(w, m, wp, lp, 0, MAP_SEND, true);
    return call_proc_in_ctx(w, w->proc, w->hwnd, m, wp, lp);
}

/* ------------------------------------------------------------------ classes */

bool tt_user32::class_name_from(const void *name, bool unicode, WCHAR *out)
{
    out[0] = 0;
    if ((uintptr_t)name < 0x10000) { char t[16]; snprintf(t, sizeof t, "#%u", (unsigned)(uintptr_t)name); for (int i = 0; i < 16; i++) out[i] = (WCHAR)t[i]; return true; }
    if (unicode) {
        const WCHAR *ws = (const WCHAR *)name;
        size_t n = 0;
        while (n <= 256 && ws[n]) n++;
        if (n > 256) return false;
        if (n) memcpy(out, ws, n * sizeof(WCHAR));
        out[n] = 0;
        return true;
    }
    const char *as = (const char *)name;
    size_t alen = 0;
    while (alen <= 1024 && as[alen]) alen++;
    if (alen > 1024) return false;
    int wn = alen ? tt_acp_to_utf16(as, (int)alen, nullptr, 0) : 0;
    if (wn < 0 || wn > 256) return false;
    if (wn > 0) tt_acp_to_utf16(as, (int)alen, out, wn);
    out[wn] = 0;
    return true;
}

HINSTANCE tt_user32::class_inst(HINSTANCE i) { return i || !tt_main_module ? i : (HINSTANCE)tt_main_module->base; }
static std::unordered_map<const tt_class *, std::u16string> class_ver_names;   /* win_lock held: ActCtx versioned name when != c->name */
static const WCHAR *class_ver_name_locked(const tt_class *c)
{
    auto it = class_ver_names.find(c);
    return (it != class_ver_names.end()) ? (const WCHAR *)it->second.c_str() : c->name;
}
static std::u16string fold_class_key(const WCHAR *s)
{
    std::u16string k;
    if (!s) return k;
    size_t n = tt_wcslen(s);
    if (!tt::try_str_reset_resize(k, n)) return k;
    for (size_t i = 0; i < n; i++) k[i] = (char16_t)tt_upcase16_hot(s[i]);
    return k;
}
/* O(1) hash indices over live classes (win_lock held). Vectors store registrations oldest->newest
 * and are scanned in reverse (newest-first) to match Windows' class lookup precedence. */
static std::unordered_map<std::u16string, std::vector<tt_class *>> classes_by_ver;
static std::unordered_map<std::u16string, std::vector<tt_class *>> classes_by_name;
static std::unordered_map<ATOM, std::vector<tt_class *>> classes_by_atom;
struct ClassProcKey {
    WNDPROC proc;
    bool unicode;
    bool operator==(const ClassProcKey &o) const { return proc == o.proc && unicode == o.unicode; }
};
struct ClassProcKeyHash {
    size_t operator()(const ClassProcKey &k) const
    {
        return std::hash<void *>()((void *)k.proc) ^ (k.unicode ? (size_t)0x9E3779B9u : 0u);
    }
};
static std::unordered_map<ClassProcKey, uint32_t, ClassProcKeyHash> class_proc_counts;
static bool class_proc_add_locked(WNDPROC proc, bool unicode)
{
    auto it = class_proc_counts.find({ proc, unicode });
    if (it != class_proc_counts.end()) { it->second++; return true; }
    if (!tt::try_hash_insert_probe(class_proc_counts)) return false;
    class_proc_counts.emplace(ClassProcKey{ proc, unicode }, 1u);
    return true;
}
static void class_proc_del_locked(WNDPROC proc, bool unicode)
{
    auto it = class_proc_counts.find({ proc, unicode });
    if (it != class_proc_counts.end() && --it->second == 0) class_proc_counts.erase(it);
}
template <class Map, class Key>
static void class_bucket_erase(Map &m, const Key &k, tt_class *c)
{
    auto it = m.find(k);
    if (it == m.end()) return;
    auto &v = it->second;
    for (size_t i = v.size(); i > 0; i--) {
        if (v[i - 1] == c) { v.erase(v.begin() + (ptrdiff_t)(i - 1)); break; }
    }
    if (v.empty()) m.erase(it);
}
template <class Map, class Key>
static bool class_bucket_add_locked(Map &m, const Key &k, tt_class *c)
{
    auto it = m.find(k);
    if (it != m.end()) {
        if (!tt::try_vec_grow(it->second, it->second.size() + 1)) return false;
        it->second.push_back(c);
        return true;
    }
    std::vector<tt_class *> vec;
    if (!tt::try_vec_grow(vec, 1)) return false;
    vec.push_back(c);
    if constexpr (std::is_same_v<Key, std::u16string>) {
        std::u16string kcopy;
        if (!tt::try_str_reserve(kcopy, k.size())) return false;
        kcopy.assign(k);
        if (!tt::try_hash_insert_probe(m)) return false;
        m.emplace(std::move(kcopy), std::move(vec));
    } else {
        if (!tt::try_hash_insert_probe(m)) return false;
        m.emplace(k, std::move(vec));
    }
    return true;
}
static bool class_index_add_locked(tt_class *c, const std::u16string &base_key, const std::u16string &ver_key)
{
    if (!class_bucket_add_locked(classes_by_name, base_key, c)) return false;
    if (!class_bucket_add_locked(classes_by_ver, ver_key, c)) {
        class_bucket_erase(classes_by_name, base_key, c);
        return false;
    }
    if (!class_bucket_add_locked(classes_by_atom, c->atom, c)) {
        class_bucket_erase(classes_by_ver, ver_key, c);
        class_bucket_erase(classes_by_name, base_key, c);
        return false;
    }
    if (!class_proc_add_locked(c->proc, c->unicode)) {
        class_bucket_erase(classes_by_atom, c->atom, c);
        class_bucket_erase(classes_by_ver, ver_key, c);
        class_bucket_erase(classes_by_name, base_key, c);
        return false;
    }
    return true;
}
static void class_index_del_locked(tt_class *c)
{
    class_bucket_erase(classes_by_ver, fold_class_key(class_ver_name_locked(c)), c);
    class_bucket_erase(classes_by_name, fold_class_key(c->name), c);
    class_bucket_erase(classes_by_atom, c->atom, c);
    class_proc_del_locked(c->proc, c->unicode);
    class_ver_names.erase(c);
}
static ATOM parse_integral_atom(const WCHAR *name)
{
    if (!name || name[0] != '#' || name[1] < '1' || name[1] > '9') return 0;
    unsigned v = 0;
    for (const WCHAR *p = name + 1; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
        v = v * 10u + (unsigned)(*p - '0');
        if (v > 0xBFFFu) return 0;
    }
    return (ATOM)v;
}
static bool actctx_redirect_class(const WCHAR *base, WCHAR *ver_out, size_t ver_cap, WCHAR *mod_out, size_t mod_cap)
{
    if (mod_out && mod_cap) mod_out[0] = 0;
    if (!base || !*base) return false;
    typedef BOOL (WINAPI *facss_t)(DWORD, const void *, ULONG, LPCWSTR, void *);
    static void *slot;
    auto pFind = (facss_t)tt_cached_builtin(&slot, "kernel32", "FindActCtxSectionStringW");
    if (!pFind) return false;
    struct {
        ULONG cbSize; ULONG ulDataFormatVersion; PVOID lpData; ULONG ulLength;
        PVOID lpSectionGlobalData; ULONG ulSectionGlobalDataLength;
        PVOID lpSectionBase; ULONG ulSectionTotalLength;
        HANDLE hActCtx; ULONG ulAssemblyRosterIndex; ULONG ulFlags;
        ULONG pad[16];
    } kd = {};
    kd.cbSize = sizeof(ULONG) * 6 + sizeof(PVOID) * 3 + sizeof(HANDLE) + sizeof(ULONG) * 2;
    /* Match ACTCTX_SECTION_KEYED_DATA layout (x64: 112 bytes, x86: 64 bytes -> use exact minimal size 0x40/0x70) */
    kd.cbSize = TT_64 ? 112 : 64;
    DWORD saved = tt_get_last_error();
    BOOL ok = pFind(0, nullptr, 3 /* ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION */, base, &kd);
    tt_set_last_error(saved);
    if (!ok || !kd.lpData || kd.ulLength < 24 || !ver_out || !ver_cap) return false;
    struct wc_redir { ULONG cbSize, res, name_len, name_off, mod_len, mod_off; };
    const wc_redir *rec = (const wc_redir *)kd.lpData;
    if (!rec->name_len || (uint64_t)rec->name_off + (uint64_t)rec->name_len > (uint64_t)kd.ulLength) return false;
    const WCHAR *vn = (const WCHAR *)((const BYTE *)kd.lpData + rec->name_off);
    size_t n = rec->name_len / sizeof(WCHAR);
    if (n >= ver_cap) n = ver_cap - 1;
    memcpy(ver_out, vn, n * sizeof(WCHAR));
    ver_out[n] = 0;
    if (mod_out && mod_cap && rec->mod_len && kd.lpSectionBase &&
        (uint64_t)rec->mod_off + (uint64_t)rec->mod_len <= (uint64_t)kd.ulSectionTotalLength) {
        const WCHAR *mn = (const WCHAR *)((const BYTE *)kd.lpSectionBase + rec->mod_off);
        size_t m = rec->mod_len / sizeof(WCHAR);
        if (m >= mod_cap) m = mod_cap - 1;
        memcpy(mod_out, mn, m * sizeof(WCHAR));
        mod_out[m] = 0;
    }
    return true;
}
extern "C" BOOL tt_user32_class_atom_name(ATOM atom, WCHAR *buf, size_t cap, size_t *len_out);
static bool resolve_atom_base_name(ATOM atom, WCHAR *out, size_t cap);
/* Resolve a caller class_key (string or atom) through the active ActCtx into a lookup versioned name. */
static bool resolve_lookup_name(const class_key &k, WCHAR *base_out, size_t base_cap, WCHAR *ver_out, size_t ver_cap, WCHAR *mod_out, size_t mod_cap)
{
    if (mod_out && mod_cap) mod_out[0] = 0;
    if (k.atom) {
        if (!resolve_atom_base_name(k.atom, base_out, base_cap)) return false;
    } else {
        size_t n = tt_wcslen(k.name);
        if (n >= base_cap) n = base_cap - 1;
        memcpy(base_out, k.name, n * sizeof(WCHAR));
        base_out[n] = 0;
    }
    if (!actctx_redirect_class(base_out, ver_out, ver_cap, mod_out, mod_cap)) {
        size_t n = tt_wcslen(base_out);
        if (n >= ver_cap) n = ver_cap - 1;
        memcpy(ver_out, base_out, n * sizeof(WCHAR));
        ver_out[n] = 0;
    }
    return true;
}
static bool wc_eq_ci(const WCHAR *a, const WCHAR *b)
{
    size_t i = 0;
    while (a[i] && tt_upcase16_hot(a[i]) == tt_upcase16_hot(b[i])) i++;
    return !a[i] && !b[i];
}
/* an instance names its module by the 64K-aligned base: hInstance | 0xdead finds the module's classes (Wine's class tests) */
static bool same_module(HINSTANCE a, HINSTANCE b)
{
    return a == b || ((uintptr_t)a >> 16 && ((uintptr_t)a & ~(uintptr_t)0xffff) == ((uintptr_t)b & ~(uintptr_t)0xffff));
}
/* GetClassInfo's NULL instance is user32's: it finds global and system classes, never a module's own */
static const HINSTANCE system_inst = (HINSTANCE)(uintptr_t)1;
static tt_class *find_class_in_bucket_locked(const std::vector<tt_class *> &bucket, HINSTANCE inst, bool any)
{
    tt_class *global = NULL, *system = NULL, *other = NULL;
    for (auto it = bucket.rbegin(); it != bucket.rend(); ++it) {
        tt_class *c = *it;
        if (c->system) system = c;
        else if (c->global) { if (!global) global = c; }
        else if (inst != system_inst && same_module(c->inst, inst)) return c;   /* NULL (system_inst) never finds a module's class, not even one of hInstance 1 */
        else if (!other) other = c;
    }
    return global ? global : system ? system : any ? other : NULL;
}
static tt_class *find_class_by_ver_locked(const WCHAR *ver_name, HINSTANCE inst, bool any)
{
    auto it = classes_by_ver.find(fold_class_key(ver_name));
    return it != classes_by_ver.end() ? find_class_in_bucket_locked(it->second, inst, any) : NULL;
}
/* Windows' order: the module's own class, then one made with CS_GLOBALCLASS, then a system class (win_lock held, no ActCtx/lock calls) */
tt_class *tt_user32::find_class(const class_key &k, bool any)
{
    if (k.too_long) return nullptr;
    if (k.atom) {
        auto it = classes_by_atom.find(k.atom);
        return it != classes_by_atom.end() ? find_class_in_bucket_locked(it->second, k.inst, any) : NULL;
    }
    auto it = classes_by_name.find(fold_class_key(k.name));
    return it != classes_by_name.end() ? find_class_in_bucket_locked(it->second, k.inst, any) : NULL;
}
/* a class this one could not be told from: another module's, or a system class, may have the name; for a
 * local one the same module's local one, for a global one the same module's of either kind and any global one
 * (Win11 26100: a module's local class over its own global one is allowed and found first) */
static bool class_taken_ver(const WCHAR *ver_name, HINSTANCE inst, bool global, bool system)   /* win_lock held */
{
    auto it = classes_by_ver.find(fold_class_key(ver_name));
    if (it == classes_by_ver.end()) return false;
    for (auto rit = it->second.rbegin(); rit != it->second.rend(); ++rit) {
        tt_class *c = *rit;
        if (system) { if (c->system) return true; continue; }
        if (c->system) { if (global) return true; continue; }   /* built-in system classes are global: local classes may shadow them, CS_GLOBALCLASS may not (Win11 26100) */
        if ((same_module(c->inst, inst) && (global || !c->global)) || (global && c->global)) return true;
    }
    return false;
}

/* system classes with a real window procedure (controls.cpp), registered on first use; kind: -1 both
 * (a window takes its creating API's), else the class's fixed kind (0 ANSI, 1 Unicode) */
WNDPROC tt_system_class_proc(const WCHAR *name, int *wnd_extra, UINT *style, int *kind);
bool tt_comctl32_register(const WCHAR *name);   /* comctl32.cpp */
/* a system class's procedure as a caller of a kind sees it: distinct A and W in-image addresses */
WNDPROC tt_user32::dual_defproc_only(WNDPROC p, bool unicode)
{
    if (is_builtin_proc((const void *)p, tt_defdlgproc_w) || is_builtin_proc((const void *)p, tt_defdlgproc_a))
        return unicode ? pe_defproc(PE_DEFDLG_W, (WNDPROC)tt_defdlgproc_w) : pe_defproc(PE_DEFDLG_A, (WNDPROC)tt_defdlgproc_a);
    if (is_builtin_proc((const void *)p, (const void *)tt_DefWindowProcW) || is_builtin_proc((const void *)p, (const void *)tt_DefWindowProcA))
        return unicode ? pe_defproc(PE_DEFWND_W, tt_DefWindowProcW) : pe_defproc(PE_DEFWND_A, tt_DefWindowProcA);
    return p;
}
WNDPROC tt_user32::dual_proc(WNDPROC p, bool unicode)
{
    WNDPROC d = dual_defproc_only(p, unicode);
    if (d != p) return d;
    if (is_builtin_proc((const void *)p, tt_defdlgproc_w) || is_builtin_proc((const void *)p, tt_defdlgproc_a) ||
        is_builtin_proc((const void *)p, (const void *)tt_DefWindowProcW) || is_builtin_proc((const void *)p, (const void *)tt_DefWindowProcA))
        return d;
    return dual_ctrl_proc(p, unicode);
}
/* SxS versioned class names (e.g. "6.0.19041.3636!Button") resolve to the unversioned class name */
static const WCHAR *unversion_class_name(const WCHAR *name)
{
    if (!name || name[0] < '0' || name[0] > '9') return nullptr;
    const WCHAR *p = name;
    bool has_dot = false;
    while (*p && *p != '!') {
        if (*p == '.') has_dot = true;
        else if (*p < '0' || *p > '9') return nullptr;
        p++;
    }
    return (has_dot && *p == '!' && p[1]) ? (p + 1) : nullptr;
}
/* Windows registers its control classes at boot with consecutive atoms (RealGetWindowClass apitest, Win11) */
static const struct { ATOM atom; const char16_t *name; } pinned_sys_classes[] = {
    { 0xC018, u"Button" }, { 0xC019, u"Edit" }, { 0xC01A, u"Static" },
    { 0xC01B, u"ListBox" }, { 0xC01C, u"ScrollBar" }, { 0xC01D, u"ComboBox" },
    { 0xC01E, u"MDIClient" }, { 0xC01F, u"ComboLBox" }, { 0xC020, u"DDEMLEvent" }, { 0xC021, u"DDEMLMom" },
    { 0xC022, u"DMGClass" }, { 0xC023, u"DDEMLAnsiClient" }, { 0xC024, u"DDEMLUnicodeClient" },
    { 0xC025, u"DDEMLAnsiServer" }, { 0xC026, u"DDEMLUnicodeServer" }, { 0xC027, u"IME" },
};
/* system classes the process unregistered (UnregisterClass finds them as global classes: Win11 26100) are not
 * registered again on first use; win_lock */
static WCHAR sys_unregistered[24][32];
static int n_sys_unregistered;
static bool sys_class_unregistered(const WCHAR *name)
{
    for (int i = 0; i < n_sys_unregistered; i++) if (!wcscmp_ci(sys_unregistered[i], name)) return true;
    return false;
}
/* the classes win32k implements itself (menus, the desktop, ...): no process can unregister them; user32's
 * own (Button, Edit, ScrollBar, #32770, ...) are global classes it may (Win11 26100) */
static bool server_class(const WCHAR *name)
{
    for (const char16_t *s : { u"#32768", u"#32769", u"#32771", u"#32772", u"message" })
        if (!wcscmp_ci(name, (const WCHAR *)s)) return true;
    return false;
}
static bool resolve_atom_base_name(ATOM atom, WCHAR *out, size_t cap)
{
    if (!atom || !out || cap < 2) return false;
    if (atom < 0xC000) {
        char tmp[16];
        int n = snprintf(tmp, sizeof tmp, "#%u", (unsigned)atom);
        if (n <= 0 || (size_t)n >= cap) return false;
        for (int i = 0; i <= n; i++) out[i] = (WCHAR)(unsigned char)tmp[i];
        return true;
    }
    size_t len = 0;
    if (tt_user32_class_atom_name(atom, out, cap, &len)) return true;
    for (const auto &p : pinned_sys_classes) {
        if (p.atom == atom) {
            size_t n = tt_wcslen((const WCHAR *)p.name);
            if (n >= cap) n = cap - 1;
            memcpy(out, p.name, n * sizeof(WCHAR));
            out[n] = 0;
            return true;
        }
    }
    DWORD saved = tt_get_last_error();
    int r = tt_user_atom_name(atom, out, (int)cap);
    tt_set_last_error(saved);
    return r > 0;
}
static void ensure_actctx_module_loaded(const WCHAR *mod)
{
    if (!mod || !*mod) return;
    /* Auto-load comctl32.dll (and other redirected DLLs) when ActCtx redirects a window class to it */
    typedef HMODULE (WINAPI *gmh_t)(LPCWSTR);
    typedef HMODULE (WINAPI *ll_t)(LPCWSTR);
    static void *gmh_s, *ll_s;
    auto gmh = (gmh_t)tt_cached_builtin(&gmh_s, "kernel32", "GetModuleHandleW");
    auto ll = (ll_t)tt_cached_builtin(&ll_s, "kernel32", "LoadLibraryW");
    if (!gmh || !ll) return;
    DWORD saved = tt_get_last_error();
    if (!gmh(mod)) ll(mod);
    tt_set_last_error(saved);
}
tt_class *tt_user32::find_or_system_class(const class_key &k, bool any, tt_class *copy)
{
    if (k.too_long) return nullptr;
    WCHAR base[257], ver[257], mod[257];
    if (!resolve_lookup_name(k, base, 257, ver, 257, mod, 257)) return nullptr;
    auto find_ver = [&](const WCHAR *vn, bool any_module) {
        pthread_mutex_lock(&win_lock);
        tt_class *c = find_class_by_ver_locked(vn, k.inst, any_module);
        if (c) *copy = *c;
        pthread_mutex_unlock(&win_lock);
        return c;
    };
    if (mod[0] && wc_eq_ci(mod, (const WCHAR *)u"comctl32.dll")) ensure_actctx_module_loaded(mod);
    if (tt_class *c = find_ver(ver, false)) {
        /* If it's a comctl32 class and comctl32 was unloaded via FreeLibrary, reload it as Windows does */
        if (!copy->system && copy->global && tt_comctl32_register(copy->name)) ensure_actctx_module_loaded((const WCHAR *)u"comctl32.dll");
        return c;
    }
    /* Built-in system / comctl32 classes may be requested with a version prefix (e.g. "6.0.26100.1!Button");
     * never strip the version prefix to match an app-registered unversioned class! */
    const WCHAR *sys_name = ver;
    bool versioned_lookup = false;
    if (const WCHAR *stripped = unversion_class_name(ver)) {
        sys_name = stripped;
        versioned_lookup = true;
    }
    pthread_mutex_lock(&win_lock);
    bool gone = sys_class_unregistered(sys_name);
    pthread_mutex_unlock(&win_lock);
    if (gone) return nullptr;
    int extra = 0, kind = -1; UINT style = 0;
    WNDPROC proc = tt_system_class_proc(sys_name, &extra, &style, &kind);
    /* Win11 WoW64 reports 64-bit cbWndExtra (8) for Edit even in 32-bit processes (user32:class:1110). */
    if (!TT_64 && !wcscmp_ci(sys_name, (const WCHAR *)u"Edit") && extra == 4) extra = 8;
    /* system classes without a procedure of their own (MDICLIENT: yet), with Windows' styles and extra bytes (Wine's
     * class tests; bug: they took what a lookup above had left, RichEdit's 0xB) */
    static const struct { const char16_t *name; UINT style; int extra; } plain[] = {
        { u"mdiclient", 0, 2 * (int)sizeof(void *) }, { u"ime", 0, 2 * (int)sizeof(void *) }, { u"message", 0, 0 },
        { u"#32769", 0x8 /* CS_DBLCLKS */, 0 }, { u"#32771", 0x800 | 0x2 | 0x1 /* CS_SAVEBITS | CS_HREDRAW | CS_VREDRAW */, 0 }, { u"#32772", 0, 0 } };
    for (const auto &e : plain)
        if (!proc && !wcscmp_ci(sys_name, (const WCHAR *)e.name)) { proc = (WNDPROC)tt_DefWindowProcW; style = e.style; extra = e.extra; }
    if (proc) {
        proc = dual_defproc_only(proc, true);
        typedef HCURSOR (WINAPI *lc_t)(HINSTANCE, LPCWSTR);
        static void *lc_slot;
        auto pLoadCursorW = (lc_t)tt_cached_builtin(&lc_slot, "user32", "LoadCursorW");
        HCURSOR cur = pLoadCursorW ? pLoadCursorW(NULL, (LPCWSTR)(ULONG_PTR)(!wcscmp_ci(sys_name, (const WCHAR *)u"Edit") ? 32513 : 32512)) : NULL;
        if (versioned_lookup) {
            /* comctl32 v6 registers standard control classes (Button, Edit, ...) as versioned
             * Unicode global classes (non-dual), so GetClassInfoExA returns a WNDPROC handle. */
            WNDCLASSEXW wc = { sizeof wc, style | 0x4000u /* CS_GLOBALCLASS */, proc, 0, extra, NULL, NULL, cur, NULL, NULL, sys_name, NULL };
            register_class(&wc, true, false, -1);
            if (tt_class *vc = find_ver(ver, false)) return vc;
            tt_class *sc = find_ver(sys_name, false);
            return (sc && copy->system) ? sc : nullptr;
        }
        WNDCLASSEXW wc = { sizeof wc, style, proc, 0, extra, NULL, NULL, cur, NULL, NULL, sys_name, NULL };
        register_class(&wc, true, kind < 0, kind);   /* fails harmlessly if another thread won the race */
    } else if (tt_comctl32_register(sys_name)) {
        ensure_actctx_module_loaded((const WCHAR *)u"comctl32.dll");
        if (versioned_lookup) {
            /* register_classes() registers under the active v6 actctx (ver) if one is active,
             * or unversioned (sys_name) if it ran earlier without one. */
            tt_class *cc = find_ver(ver, false);
            if (!cc) cc = find_ver(sys_name, false);
            return (cc && copy->global) ? cc : nullptr;
        }
    }
    return find_ver(ver, any);
}
tt_class *tt_user32::find_class_of(const void *name, HINSTANCE inst, bool unicode, tt_class *copy) { return find_or_system_class(class_key(name, unicode, inst), true, copy); }
/* a class procedure as a caller of kind want sees it: the system classes are both kinds (their A and W
 * procedures on Windows), an application's procedure of the other kind is a procedure handle */
static WNDPROC class_proc_for(const tt_class *c, bool want)
{
    if (!c->dual) return proc_for(c->proc, c->unicode, want, c->global || c->system);
    WNDPROC p = dual_proc(c->proc, want);
    return p != c->proc ? p : proc_out(p);
}
/* A class's menu name in both kinds: GetClassLongPtrA/W and GetClassInfo answer the matching one (Wine user32:class
 * test_class_name; bug: not kept, the answer was NULL); a resource ID is the same value in both. Made from program
 * memory before win_lock is taken: a fault under the lock would leave it locked for good. false: last error is set */
struct menu_name { WCHAR *w = nullptr; char *a = nullptr; };
static bool menu_name_from(const void *name, bool unicode, menu_name *out)
{
    if (!((ULONG_PTR)name >> 16)) { *out = { (WCHAR *)name, (char *)name }; return true; }
    size_t n;
    if (unicode ? !tt_safe_cwcsnlen((const WCHAR *)name, 32768, &n) : !tt_safe_cstrnlen((const char *)name, 32768, &n)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return false; }
    if (unicode) {
        out->w = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
        if (out->w) {
            if (!tt_peek_copy(out->w, name, n * sizeof(WCHAR))) { free(out->w); out->w = nullptr; tt_set_last_error(998 /* ERROR_NOACCESS */); return false; }
            out->w[n] = 0;
            out->a = tt::A8(out->w).release();
        }
    } else {
        out->a = (char *)malloc(n + 1);
        if (out->a) {
            if (!tt_peek_copy(out->a, name, n)) { free(out->a); out->a = nullptr; tt_set_last_error(998 /* ERROR_NOACCESS */); return false; }
            out->a[n] = 0;
            out->w = tt::A16(out->a).release();
        }
    }
    if (out->w && out->a) return true;
    free(out->w); free(out->a); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    return false;
}
/* GetClassInfoA's menu name */
static LPCSTR class_menu_a(const tt_class *c) { return (ULONG_PTR)c->menu_w >> 16 ? c->menu_a : (LPCSTR)c->menu_w; }
/* GCLP_MENUNAME: 0 for the resource ID a class was registered with (menu_a is NULL then), the ID that SetClassLong set later */
static ULONG_PTR class_menu_long(const tt_class *c, bool unicode) { return !c->menu_a ? 0 : unicode ? (ULONG_PTR)c->menu_w : (ULONG_PTR)c->menu_a; }
static void menu_name_free(const menu_name &n) { if ((ULONG_PTR)n.w >> 16) { free(n.w); free(n.a); } }
static bool class_set_menu(tt_class *c, const void *name, bool unicode)
{
    menu_name n, old;
    if (!menu_name_from(name, unicode, &n)) return false;
    pthread_mutex_lock(&win_lock);
    old = { c->menu_w, c->menu_a };
    c->menu_w = n.w; c->menu_a = n.a;
    pthread_mutex_unlock(&win_lock);
    menu_name_free(old);
    return true;
}
/* Unregistered classes, taken again by the next registration (registering and unregistering in a loop leaked them).
 * Their structs stay classes for good: a window being destroyed or a walk without win_lock may still look at one. */
static std::unordered_set<tt_class *> class_pool_all;
static std::unordered_map<std::u16string, std::vector<tt_class *>> class_pool_by_name;
static std::unordered_map<ATOM, uint32_t> class_pool_atoms;
static ATOM class_atom_last = 0xDFFF;   /* dynamic class atoms occupy 0xE000..0xFFFF (disjoint from pinned 0xC001..0xC027 and user atoms 0xC028..0xDFFF); win_lock */
static unsigned class_serial;
static void class_pool_push_locked(tt_class *c)
{
    std::u16string key;
    size_t n = tt_wcslen(c->name);
    if (!tt::try_str_reset_resize(key, n)) return;
    for (size_t i = 0; i < n; i++) key[i] = (char16_t)tt_upcase16_hot(c->name[i]);
    auto nit = class_pool_by_name.find(key);
    std::vector<tt_class *> new_bucket;
    if (nit != class_pool_by_name.end()) {
        if (!tt::try_vec_grow(nit->second, nit->second.size() + 1u)) return;
    } else {
        if (!tt::try_vec_grow(new_bucket, 1u)) return;
    }
    bool need_all = class_pool_all.find(c) == class_pool_all.end();
    bool need_atom = c->atom && class_pool_atoms.find(c->atom) == class_pool_atoms.end();
    bool need_name = (nit == class_pool_by_name.end());
    size_t probe_bytes = 0, part = 0;
    if (need_all) {
        if (!tt::hash_insert_probe_bytes(class_pool_all, &part) ||
            !tt::checked_add(probe_bytes, part, &probe_bytes))
            return;
    }
    if (need_atom) {
        if (!tt::hash_insert_probe_bytes(class_pool_atoms, &part) ||
            !tt::checked_add(probe_bytes, part, &probe_bytes))
            return;
    }
    if (need_name) {
        if (!tt::hash_insert_probe_bytes(class_pool_by_name, &part) ||
            !tt::checked_add(probe_bytes, part, &probe_bytes))
            return;
    }
    if (probe_bytes && !tt::try_alloc_probe(probe_bytes)) return;
    if (need_name) {
        new_bucket.push_back(c);
        class_pool_by_name.emplace(std::move(key), std::move(new_bucket));
    } else {
        nit->second.push_back(c);
    }
    if (need_all) class_pool_all.insert(c);
    if (c->atom) class_pool_atoms[c->atom]++;
}
static void class_pool_take_locked(tt_class *c)
{
    class_pool_all.erase(c);
    class_bucket_erase(class_pool_by_name, fold_class_key(c->name), c);
    if (c->atom) {
        auto ait = class_pool_atoms.find(c->atom);
        if (ait != class_pool_atoms.end() && --ait->second == 0) class_pool_atoms.erase(ait);
    }
}
/* a struct for a class of that name, its atom set; NULL: no memory or no atom left. A name keeps its atom while
 * anything remembers it (next_atom++ wrapped to 0, "failed", after 16384 registrations). win_lock held */
static tt_class *class_alloc(const WCHAR *name, const std::u16string &nkey, bool *from_pool_out)
{
    if (from_pool_out) *from_pool_out = false;
    tt_class *reuse = nullptr;
    auto pit = class_pool_by_name.find(nkey);
    if (pit != class_pool_by_name.end() && !pit->second.empty()) reuse = pit->second.back();
    ATOM atom = parse_integral_atom(name);
    if (!atom && reuse) atom = reuse->atom;
    for (const auto &p : pinned_sys_classes) if (!atom && !wcscmp_ci((const WCHAR *)p.name, name)) atom = p.atom;
    if (!atom) {
        auto nit = classes_by_name.find(nkey);
        if (nit != classes_by_name.end() && !nit->second.empty()) atom = nit->second.back()->atom;   /* another module's */
    }
    for (int tries = 0; !atom && tries < 0x2000; tries++) {
        class_atom_last = class_atom_last == 0xFFFF ? 0xE000 : (ATOM)(class_atom_last + 1);
        if (classes_by_atom.find(class_atom_last) == classes_by_atom.end() &&
            class_pool_atoms.find(class_atom_last) == class_pool_atoms.end())
            atom = class_atom_last;
    }
    if (!atom) return nullptr;
    tt_class *c = reuse;
    if (!c && !class_pool_all.empty()) c = *class_pool_all.begin();
    if (c) {
        if (from_pool_out) *from_pool_out = true;
        class_pool_take_locked(c);
        memset((void *)c, 0, sizeof *c);
    } else if (!(c = (tt_class *)calloc(1, sizeof *c))) {
        return nullptr;
    }
    size_t nlen = tt_wcslen(name);
    if (nlen > 256) nlen = 256;
    if (nlen) memcpy(c->name, name, nlen * sizeof(WCHAR));
    c->name[nlen] = 0;
    c->atom = atom; c->serial = ++class_serial;
    return c;
}
static std::unordered_map<ATOM, std::u16string> leaked_class_atoms;   /* versioned classes leak their base atom name (Win11: user32:class:1920), win_lock */
extern "C" BOOL tt_user32_class_atom_name(ATOM atom, WCHAR *buf, size_t cap, size_t *len_out)
{
    if (!atom || !buf || !cap) return FALSE;
    WCHAR tmp[257];
    size_t n = 0;
    bool found = false;
    pthread_mutex_lock(&win_lock);
    auto ait = classes_by_atom.find(atom);
    if (ait != classes_by_atom.end() && !ait->second.empty()) {
        tt_class *c = ait->second.back();
        while (n + 1 < cap && n < 256 && c->name[n]) { tmp[n] = c->name[n]; n++; }
        found = true;
    }
    if (!found) {
        auto it = leaked_class_atoms.find(atom);
        if (it != leaked_class_atoms.end()) {
            n = it->second.size();
            if (n >= cap) n = cap - 1;
            if (n > 256) n = 256;
            if (n) memcpy(tmp, it->second.data(), n * sizeof(WCHAR));
            found = true;
        }
    }
    pthread_mutex_unlock(&win_lock);
    if (!found) return FALSE;
    if (n) memcpy(buf, tmp, n * sizeof(WCHAR));
    buf[n] = 0;
    if (len_out) *len_out = n;
    return TRUE;
}
#define MAX_CLASS_EXTRA 0x100000   /* bytes of cbClsExtra/cbWndExtra: more is a garbage value */
/* dual: a system class, both kinds (set before the class can be found: review 99 L5, a window made by
 * another thread in between took the class kind instead of its creating API's) */
/* the small icon Windows makes from a class's icon when the program gives none (GetClassInfoEx and
 * GCLP_HICONSM report it; Wine's class tests) */
static HICON small_icon_of(HICON icon)
{
    if (!icon) return nullptr;
    typedef HANDLE (WINAPI *ci_t)(HANDLE, UINT, int, int, UINT);
    typedef int (WINAPI *gsm_t)(int);
    static void *ci_slot, *gsm_slot;
    auto ci = (ci_t)tt_cached_builtin(&ci_slot, "user32", "CopyImage");
    auto gsm = (gsm_t)tt_cached_builtin(&gsm_slot, "user32", "GetSystemMetrics");
    if (!ci || !gsm) return nullptr;
    DWORD err = tt_get_last_error();
    HICON sm = (HICON)ci(icon, 1 /* IMAGE_ICON */, gsm(49 /* SM_CXSMICON */), gsm(50 /* SM_CYSMICON */), 0x4000 /* LR_COPYFROMRESOURCE */);
    tt_set_last_error(err);
    return sm;
}
static void destroy_small_icon(HICON sm)
{
    if (!sm) return;
    typedef BOOL (WINAPI *di_t)(HICON);
    static void *di_slot;
    if (auto di = (di_t)tt_cached_builtin(&di_slot, "user32", "DestroyIcon")) { DWORD err = tt_get_last_error(); di(sm); tt_set_last_error(err); }
}
/* Populate ntdll's NtUserPfn A/W tables once with user32's built-in class procedures (user32:class:950,952). */
#define USER32_CACHED_API(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
static void init_ntuser_pfn_body(void)
{
    typedef NTSTATUS (WINAPI *ret_t)(const void **, const void **, const void **);
    typedef NTSTATUS (WINAPI *rst_t)(void);
    typedef NTSTATUS (WINAPI *ini_t)(const void *, ULONG, const void *, ULONG, const void *, ULONG);
    auto pRet = (ret_t)USER32_CACHED_API("ntdll", "RtlRetrieveNtUserPfn");
    auto pRst = (rst_t)USER32_CACHED_API("ntdll", "RtlResetNtUserPfn");
    auto pIni = (ini_t)USER32_CACHED_API("ntdll", "RtlInitializeNtUserPfn");
    if (!pRet || !pRst || !pIni) return;
    struct pfn_scratch {
        const void *curA, *curW, *curWkr;
        uint64_t a[24], w[24], wkr[24];
    };
    tt::GuestScratch<pfn_scratch> sc;
    if (!sc) return;
    if (pRet(&sc->curA, &sc->curW, &sc->curWkr) != 0 || !sc->curA || *(const uint64_t *)sc->curA != 0) return;
    static const char16_t *const names[16] = {
        u"ScrollBar", u"Message", u"#32768", u"#32769", nullptr /* DefWindowProc */,
        u"#32772", nullptr, u"Button", u"ComboBox", u"ComboLBox", u"#32770",
        u"Edit", u"ListBox", u"MDIClient", u"Static", u"IME",
    };
    for (int i = 0; i < 16; i++) {
        if (i == 6) continue;
        int ex = 0, kind = -1; UINT st = 0;
        WNDPROC p = names[i] ? tt_system_class_proc((const WCHAR *)names[i], &ex, &st, &kind) : nullptr;
        if (p) {
            bool dual = (kind < 0);
            sc->a[i] = (uint64_t)(uintptr_t)proc_out(dual ? dual_proc(p, false) : p);
            sc->w[i] = (uint64_t)(uintptr_t)proc_out(dual ? dual_proc(p, true) : p);
        } else {
            sc->a[i] = (uint64_t)(uintptr_t)pe_defproc(PE_DEFWND_A, tt_DefWindowProcA);
            sc->w[i] = (uint64_t)(uintptr_t)pe_defproc(PE_DEFWND_W, tt_DefWindowProcW);
        }
    }
    DWORD saved_err = tt_get_last_error();
    pRst();
    pIni(sc->a, (ULONG)sizeof sc->a, sc->w, (ULONG)sizeof sc->w, sc->wkr, (ULONG)sizeof sc->wkr);
    tt_set_last_error(saved_err);
}
static void init_ntuser_pfn_once(void)
{
    static pthread_once_t pfn_once = PTHREAD_ONCE_INIT;
    pthread_once(&pfn_once, init_ntuser_pfn_body);
}
/* fixed: a system class's own kind (0 ANSI, 1 Unicode; -1: the procedure's) */
static WINAPI ATOM register_class_ms(const WNDCLASSEXW *wc, bool unicode, bool dual = false, int fixed = -1)
{
    init_ntuser_pfn_once();
    /* a procedure handle (GetWindowLongPtr of the other kind) names the procedure and its kind, which is
     * the class's (review 99 M3: the handle was stored and the first message called it) */
    WNDPROC proc = wc->lpfnWndProc; bool kind = unicode;
    /* an unknown handle is refused, as SetClassLongPtr(GCLP_WNDPROC) does (review 99 N3: kept and called) */
    if (proc_is_handle((const void *)proc) && !proc_from_handle((const void *)proc, &proc, &kind)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    proc = proc_in(proc);   /* a superclass of a system class: its procedure as GetClassInfo gave it */
    if (wc->cbClsExtra < 0 || wc->cbClsExtra > MAX_CLASS_EXTRA || wc->cbWndExtra < 0 || wc->cbWndExtra > MAX_CLASS_EXTRA) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    class_key k(wc->lpszClassName, unicode, wc->hInstance);
    if (k.too_long) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    menu_name mn;
    if (!menu_name_from(wc->lpszMenuName, unicode, &mn)) return 0;
    const bool system = dual || fixed >= 0, global = wc->style & 0x4000 /* CS_GLOBALCLASS */;
    if (!system && wc->hInstance) {
        typedef HMODULE (WINAPI *gmh_t)(LPCWSTR);
        static void *gmh_s;
        auto gmh = (gmh_t)tt_cached_builtin(&gmh_s, "kernel32", "GetModuleHandleW");
        HMODULE u32 = gmh ? gmh((LPCWSTR)u"user32.dll") : nullptr;
        if (u32 && same_module(wc->hInstance, (HINSTANCE)u32)) {
            menu_name_free(mn);
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    }
    WCHAR base[257], ver[257];
    if (system) {
        size_t n = tt_wcslen(k.name); if (n > 256) n = 256;
        memcpy(base, k.name, n * sizeof(WCHAR)); base[n] = 0;
        memcpy(ver, k.name, (n + 1) * sizeof(WCHAR));
    } else if (!resolve_lookup_name(k, base, 257, ver, 257, nullptr, 0)) {
        menu_name_free(mn);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (global && !system) {   /* materialize a built-in system class so CS_GLOBALCLASS cannot duplicate it */
        int ex, skind; UINT st;
        tt_class tmp;
        if (server_class(ver) || tt_system_class_proc(ver, &ex, &st, &skind)) find_or_system_class(k, false, &tmp);
    }
    uint8_t *extra = (uint8_t *)calloc(1, (size_t)wc->cbClsExtra + 8);
    HICON sm_intern = wc->hIconSm ? nullptr : small_icon_of(wc->hIcon);   /* (outside win_lock: CopyImage) */
    const bool has_ver = !wc_eq_ci(ver, base);
    const bool c_unicode = fixed >= 0 ? fixed != 0 : kind;
    const size_t base_len = tt_wcslen(base), ver_len = tt_wcslen(ver);
    std::u16string base_key, ver_key;
    if (!tt::try_str_reserve(base_key, base_len) || !tt::try_str_reserve(ver_key, ver_len)) {
        menu_name_free(mn); free(extra); destroy_small_icon(sm_intern);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    base_key.resize(base_len);
    for (size_t i = 0; i < base_len; i++) base_key[i] = (char16_t)tt_upcase16_hot(base[i]);
    ver_key.resize(ver_len);
    for (size_t i = 0; i < ver_len; i++) ver_key[i] = (char16_t)tt_upcase16_hot(ver[i]);
    pthread_mutex_lock(&win_lock);
    tt_class *c = nullptr;
    bool from_pool = false;
    DWORD err = 0;
    if (class_taken_ver(ver, k.inst, global, system)) err = ERROR_CLASS_ALREADY_EXISTS;
    else if (!extra) err = ERROR_NOT_ENOUGH_MEMORY;
    else if (!(c = class_alloc(base, base_key, &from_pool))) err = ERROR_NOT_ENOUGH_MEMORY;
    if (err) { pthread_mutex_unlock(&win_lock); menu_name_free(mn); free(extra); destroy_small_icon(sm_intern); tt_set_last_error(err); return 0; }
    bool inserted_ver = false;
    bool inserted_leak = false;
    if (has_ver) {
        std::u16string ver_str;
        auto vit = class_ver_names.find(c);
        if (!tt::try_str_reserve(ver_str, ver_len)) err = ERROR_NOT_ENOUGH_MEMORY;
        else {
            ver_str.assign((const char16_t *)ver, ver_len);
            if (vit != class_ver_names.end()) {
                vit->second = std::move(ver_str);
            } else if (!tt::try_hash_insert_probe(class_ver_names)) {
                err = ERROR_NOT_ENOUGH_MEMORY;
            } else {
                class_ver_names.emplace(c, std::move(ver_str));
                inserted_ver = true;
            }
        }
        if (!err) {
            auto ait = classes_by_atom.find(c->atom);
            if (ait != classes_by_atom.end()) {
                for (auto rit = ait->second.rbegin(); rit != ait->second.rend(); ++rit) {
                    tt_class *o = *rit;
                    if (class_ver_names.find(o) == class_ver_names.end()) {
                        std::u16string leak_str;
                        size_t cname_len = tt_wcslen(c->name);
                        auto lit = leaked_class_atoms.find(c->atom);
                        if (!tt::try_str_reserve(leak_str, cname_len)) { err = ERROR_NOT_ENOUGH_MEMORY; break; }
                        leak_str.assign((const char16_t *)c->name, cname_len);
                        if (lit != leaked_class_atoms.end()) {
                            lit->second = std::move(leak_str);
                        } else if (!tt::try_hash_insert_probe(leaked_class_atoms)) {
                            err = ERROR_NOT_ENOUGH_MEMORY;
                        } else {
                            leaked_class_atoms.emplace(c->atom, std::move(leak_str));
                            inserted_leak = true;
                        }
                        break;
                    }
                }
            }
        }
    } else class_ver_names.erase(c);
    if (!err) {
        c->proc = proc; c->style = wc->style; c->cls_extra = wc->cbClsExtra; c->wnd_extra = wc->cbWndExtra;
        c->inst = system ? NULL : k.inst; c->icon = wc->hIcon; c->cursor = wc->hCursor; c->background = wc->hbrBackground; c->icon_sm = wc->hIconSm; c->icon_sm_intern = sm_intern;
        c->unicode = c_unicode; c->dual = dual; c->system = system; c->global = global;
        c->extra = extra; c->menu_w = mn.w; c->menu_a = (ULONG_PTR)mn.w >> 16 ? mn.a : nullptr;   /* a resource ID: see class_menu_long */
        if (!class_index_add_locked(c, base_key, ver_key)) err = ERROR_NOT_ENOUGH_MEMORY;
    }
    if (err) {
        if (inserted_leak) leaked_class_atoms.erase(c->atom);
        if (inserted_ver) class_ver_names.erase(c);
        if (from_pool) {
            c->extra = nullptr;
            c->menu_w = nullptr;
            c->menu_a = nullptr;
            c->icon_sm_intern = nullptr;
            c->gone = true;
            class_pool_push_locked(c);
        } else {
            free(c);
        }
        pthread_mutex_unlock(&win_lock);
        menu_name_free(mn); free(extra); destroy_small_icon(sm_intern);
        tt_set_last_error(err);
        return 0;
    }
    pthread_mutex_unlock(&win_lock);
    return c->atom;
}
ATOM tt_user32::register_class(const WNDCLASSEXW *wc, bool unicode, bool dual, int fixed)
{
    return register_class_ms(wc, unicode, dual, fixed);
}
extern void tt_gdi_class_destroyed(unsigned serial);
namespace tt_user32 { void proc_handle_invalidate(WNDPROC p, bool unicode); }
static WINAPI BOOL unregister_class(const void *name, HINSTANCE inst, bool unicode)
{
    class_key k(name, unicode, inst);
    if (k.too_long) { tt_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; }
    DWORD err = 0;
    menu_name mn;
    uint8_t *extra = nullptr;
    HICON sm_intern = nullptr;
    unsigned cls_serial = 0;
    bool orphan = false;   /* a window of a terminated thread is left (one that ended took its windows along): nothing may be freed or used again */
    int ex, kind; UINT st;
    tt_class tmp;   /* a system class not used yet exists all the same: registered first, so that it can go */
    bool server = server_class(k.name);
    if (!server && tt_system_class_proc(k.name, &ex, &st, &kind)) find_or_system_class(k, false, &tmp);
    WCHAR base[257], ver[257];
    bool resolved = resolve_lookup_name(k, base, 257, ver, 257, nullptr, 0);
    pthread_mutex_lock(&win_lock);
    tt_class *c = resolved ? find_class_by_ver_locked(ver, k.inst, false) : nullptr;
    if (!c || (c->system && server)) err = ERROR_CLASS_DOES_NOT_EXIST;
    else for (tt_window *w = win_first; w && !err; w = w->lnext) if (w->cls == c) {   /* (one being destroyed is linked until its end) */
        if (w->thread && __atomic_load_n(&w->thread->finished, __ATOMIC_ACQUIRE)) orphan = true;
        else err = 1412 /* ERROR_CLASS_HAS_WINDOWS */;
    }
    if (!err && c->system && n_sys_unregistered < 24) {
        memcpy(sys_unregistered[n_sys_unregistered], c->name, sizeof sys_unregistered[0] - sizeof(WCHAR));
        sys_unregistered[n_sys_unregistered++][31] = 0;
    }
    WNDPROC gone_proc = nullptr;
    bool gone_unicode = false, still_used = false;
    if (!err) {
        cls_serial = c->serial;
        gone_proc = c->proc; gone_unicode = c->unicode;
        class_index_del_locked(c);
        c->gone = true;
        still_used = class_proc_counts.find({ gone_proc, gone_unicode }) != class_proc_counts.end();
        for (tt_window *ow = win_first; ow && !still_used; ow = ow->lnext) {
            if ((ow->proc == gone_proc && ow->proc_unicode == gone_unicode) ||
                (ow->cls && ow->cls->proc == gone_proc && ow->cls->unicode == gone_unicode))
                still_used = true;
            else if (ow->extra && ow->wnd_extra >= (int)(2 * sizeof(void *)) && ow->dlgproc_unicode == gone_unicode) {
                WNDPROC dp = nullptr;
                memcpy(&dp, ow->extra + sizeof(void *), sizeof dp);
                if (dp == gone_proc) still_used = true;
            }
        }
        /* Invalidate under win_lock so a concurrent RegisterClass using gone_proc cannot race. */
        if (gone_proc && !still_used)
            tt_user32::proc_handle_invalidate(gone_proc, gone_unicode);
    }
    if (!err && !orphan) {
        mn = { c->menu_w, c->menu_a }; c->menu_w = nullptr; c->menu_a = nullptr;
        extra = c->extra; c->extra = nullptr; c->cls_extra = 0;
        sm_intern = c->icon_sm_intern; c->icon_sm_intern = nullptr;
        class_pool_push_locked(c);
    }
    pthread_mutex_unlock(&win_lock);
    if (!err && cls_serial) tt_gdi_class_destroyed(cls_serial);
    menu_name_free(mn); free(extra); destroy_small_icon(sm_intern);
    if (err) tt_set_last_error(err);
    return !err;
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static WINAPI TT_NOSP ATOM tt_RegisterClassExW(const WNDCLASSEXW *wc)
{
    WNDCLASSEXW local;
    if (!wc || !tt_mem_readable(wc, sizeof *wc) || !tt_peek_copy(&local, wc, sizeof local)) { tt_set_last_error(wc ? 998 : ERROR_INVALID_PARAMETER); return 0; }
    if (local.cbSize != sizeof(WNDCLASSEXW)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return register_class_ms(&local, true);
}
static WINAPI TT_NOSP ATOM tt_RegisterClassExA(const WNDCLASSEXW *wc)
{
    WNDCLASSEXW local;
    if (!wc || !tt_mem_readable(wc, sizeof *wc) || !tt_peek_copy(&local, wc, sizeof local)) { tt_set_last_error(wc ? 998 : ERROR_INVALID_PARAMETER); return 0; }
    if (local.cbSize != sizeof(WNDCLASSEXW)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return register_class_ms(&local, false);
}
static WINAPI TT_NOSP ATOM tt_RegisterClassW(const WNDCLASSW *w)
{
    WNDCLASSW lw;
    if (!w || !tt_mem_readable(w, sizeof *w) || !tt_peek_copy(&lw, w, sizeof lw)) { tt_set_last_error(w ? 998 : ERROR_INVALID_PARAMETER); return 0; }
    WNDCLASSEXW e = { sizeof e, lw.style, lw.lpfnWndProc, lw.cbClsExtra, lw.cbWndExtra, lw.hInstance, lw.hIcon, lw.hCursor, lw.hbrBackground, lw.lpszMenuName, lw.lpszClassName, NULL };
    return register_class_ms(&e, true);
}
static WINAPI TT_NOSP ATOM tt_RegisterClassA(const WNDCLASSW *w)
{
    WNDCLASSW lw;
    if (!w || !tt_mem_readable(w, sizeof *w) || !tt_peek_copy(&lw, w, sizeof lw)) { tt_set_last_error(w ? 998 : ERROR_INVALID_PARAMETER); return 0; }
    WNDCLASSEXW e = { sizeof e, lw.style, lw.lpfnWndProc, lw.cbClsExtra, lw.cbWndExtra, lw.hInstance, lw.hIcon, lw.hCursor, lw.hbrBackground, lw.lpszMenuName, lw.lpszClassName, NULL };
    return register_class_ms(&e, false);
}
static WINAPI BOOL tt_UnregisterClassW(const void *n, HINSTANCE i) { return unregister_class(n, i, true); }
static WINAPI BOOL tt_UnregisterClassA(const void *n, HINSTANCE i) { return unregister_class(n, i, false); }
/* GetClassInfo*: the class's atom as the BOOL, as Windows */
static WINAPI BOOL tt_GetClassInfoExW(HINSTANCE i, const void *n, WNDCLASSEXW *wc)
{
    WNDCLASSEXW out;
    if (!wc || !tt_mem_writable(wc, sizeof *wc) || !tt_peek_copy(&out, wc, sizeof out)) { tt_set_last_error(998 /* ERROR_NOACCESS, NULL too (Wine's class tests) */); return FALSE; }
    tt_class copy;
    const tt_class *c = find_or_system_class(class_key(n, true, i ? i : system_inst), false, &copy) ? &copy : nullptr;
    if (!c) { tt_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; }
    out.style = c->style; out.lpfnWndProc = class_proc_for(c, true); out.cbClsExtra = c->cls_extra; out.cbWndExtra = c->wnd_extra;
    out.hInstance = (c->system || c->global) ? i : c->inst;
    out.hIcon = c->icon; out.hCursor = c->cursor; out.hbrBackground = c->background; out.lpszMenuName = c->menu_w; out.lpszClassName = (LPCWSTR)n; out.hIconSm = c->icon_sm ? c->icon_sm : c->icon_sm_intern;
    if (!tt_poke_copy(wc, &out, sizeof out)) { tt_set_last_error(998); return FALSE; }
    return c->atom;
}
static WINAPI TT_NOSP BOOL tt_GetClassInfoW(HINSTANCE i, const void *n, void *wcp)
{
    struct wcw { UINT style; WNDPROC proc; int cls_extra, wnd_extra; HINSTANCE inst; HICON icon; HCURSOR cursor; HBRUSH bg; LPCWSTR menu, name; };
    if (!wcp || !tt_mem_writable(wcp, sizeof(wcw))) { tt_set_last_error(wcp ? 998 : ERROR_INVALID_PARAMETER); return FALSE; }
    WNDCLASSEXW ex = {};
    BOOL atom = tt_GetClassInfoExW(i, n, &ex);
    if (!atom) return FALSE;
    /* WNDCLASSW: WNDCLASSEXW without cbSize and hIconSm (the padding differs: copy by field) */
    wcw w = { ex.style, ex.lpfnWndProc, ex.cbClsExtra, ex.cbWndExtra, ex.hInstance, ex.hIcon, ex.hCursor, ex.hbrBackground, (LPCWSTR)ex.lpszMenuName, (LPCWSTR)ex.lpszClassName };
    if (!tt_poke_copy(wcp, &w, sizeof w)) { tt_set_last_error(998); return FALSE; }
    return atom;
}
static WINAPI BOOL tt_GetClassInfoExA(HINSTANCE i, const void *n, WNDCLASSEXW *wc)
{
    WNDCLASSEXW out;
    if (!wc || !tt_mem_writable(wc, sizeof *wc) || !tt_peek_copy(&out, wc, sizeof out)) { tt_set_last_error(998 /* ERROR_NOACCESS, NULL too (Wine's class tests) */); return FALSE; }
    tt_class copy;
    const tt_class *c = find_or_system_class(class_key(n, false, i ? i : system_inst), false, &copy) ? &copy : nullptr;
    if (!c) { tt_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; }
    /* every field, as the W function (bug: cbClsExtra, icons, background, both names were left as the caller had them) */
    out.lpfnWndProc = class_proc_for(c, false); out.style = c->style;
    out.hInstance = (c->system || c->global) ? i : c->inst;
    out.cbWndExtra = c->wnd_extra; out.hCursor = c->cursor;
    out.cbClsExtra = c->cls_extra; out.hIcon = c->icon; out.hbrBackground = c->background; out.hIconSm = c->icon_sm ? c->icon_sm : c->icon_sm_intern;
    out.lpszMenuName = (LPCWSTR)class_menu_a(c); out.lpszClassName = (LPCWSTR)n;
    if (!tt_poke_copy(wc, &out, sizeof out)) { tt_set_last_error(998); return FALSE; }
    return c->atom;
}
static WINAPI BOOL tt_GetClassInfoA(HINSTANCE i, const void *n, void *wcp)
{
    struct wca { UINT style; WNDPROC proc; int cls_extra, wnd_extra; HINSTANCE inst; HICON icon; HCURSOR cursor; HBRUSH bg; LPCSTR menu, name; };
    if (!wcp || !tt_mem_writable(wcp, sizeof(wca))) { tt_set_last_error(wcp ? 998 : ERROR_INVALID_PARAMETER); return FALSE; }
    tt_class copy;
    const tt_class *c = find_or_system_class(class_key(n, false, i ? i : system_inst), false, &copy) ? &copy : nullptr;
    if (!c) { tt_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; }
    HINSTANCE out_inst = (c->system || c->global) ? i : c->inst;
    wca w = { c->style, class_proc_for(c, false), c->cls_extra, c->wnd_extra, out_inst, c->icon, c->cursor, c->background, class_menu_a(c), (LPCSTR)n };
    if (!tt_poke_copy(wcp, &w, sizeof w)) { tt_set_last_error(998); return FALSE; }
    return c->atom;
}
/* another process's window: its owner says (bug: 0 without an error for any window not of this process) */
static int foreign_class_name(HWND h, void *buf, int n, bool ansi)
{
    std::vector<WCHAR> c;
    if (!foreign_strings(h, &c, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (!ansi) {
        if (n < 0) { tt_set_last_error(998); return 0; }
        if (n == 0) { if (buf) tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        if (n == 1) {
            if (!buf || !tt_mem_writable(buf, 2)) { tt_set_last_error(998); return 0; }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        if (!buf) { tt_set_last_error(998); return 0; }
    } else if (n <= 0 || !buf) return 0;
    return text_back(c.data(), (int)c.size() - 1, buf, n, ansi, true);
}
/* the class of the windows that are no tt_window: the desktop and the root of the message-only windows */
static const char *pseudo_class(HWND h)
{
    return h == tt_user32::tt_GetDesktopWindow() ? "#32769" : h == HWND_FROM_INDEX(MESSAGE_INDEX) ? "Message" : nullptr;
}
static inline __attribute__((always_inline)) bool class_buf_writable(void *p, size_t n)
{
    if (__builtin_expect(!p, 0)) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (__builtin_expect(last < a, 0)) return false;
    for (;;) {
        if (__builtin_expect(!tt_touch_write_byte((void *)a), 0)) return false;
        if (__builtin_expect((a | 4095u) >= last, 1)) return true;
        a = (a | 4095u) + 1u;
    }
}
static WINAPI [[gnu::noinline, gnu::cold]] int get_class_name_w_missing(HWND h, LPWSTR buf, int n)
{
    if (const char *pc = pseudo_class(h)) {
        if (n < 0) { tt_set_last_error(998); return 0; }
        if (n == 0) { if (buf) tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
        if (n == 1) {
            if (!buf || !tt_mem_writable(buf, 2)) { tt_set_last_error(998); return 0; }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        int l = (int)strlen(pc); if (l >= n) l = n - 1;
        if (!buf || !tt_mem_writable(buf, (size_t)(l + 1) * 2)) { tt_set_last_error(998); return 0; }
        WCHAR tmp[16];
        if (l > 15) l = 15;
        for (int i = 0; i < l; i++) tmp[i] = (WCHAR)(unsigned char)pc[i];
        tmp[l] = 0;
        if (!tt_poke_copy(buf, tmp, (size_t)(l + 1) * 2)) { tt_set_last_error(998); return 0; }
        return l;
    }
    return foreign_class_name(h, buf, n, false);
}
WINAPI TT_NOSP int tt_user32::tt_GetClassNameW(HWND h, LPWSTR buf, int n)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return get_class_name_w_missing(h, buf, n);
    if (__builtin_expect(n < 0, 0)) { tt_set_last_error(998); return 0; }
    if (__builtin_expect(n == 0, 0)) { if (buf) tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (__builtin_expect(n == 1, 0)) {
        if (!buf || !class_buf_writable(buf, 2)) { tt_set_last_error(998); return 0; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    const WCHAR *name = w->cls->name;
    int l = 0;
    while (l < n - 1 && name[l]) l++;
    if (__builtin_expect(!buf || !class_buf_writable(buf, (size_t)(l + 1) * 2), 0)) { tt_set_last_error(998); return 0; }
    if (__builtin_expect(!name[l], 1)) {
        if (__builtin_expect(!tt_poke_copy(buf, name, (size_t)(l + 1) * 2), 0)) { tt_set_last_error(998); return 0; }
    } else {
        if (__builtin_expect((l && !tt_poke_copy(buf, name, (size_t)l * 2)) || !tt_poke_zero(buf + l, 2), 0)) { tt_set_last_error(998); return 0; }
    }
    return l;
}
/* TITANIA_DEBUG=2: what the program's own GetClassNameA / GetWindowTextA calls got (anti-tamper code looking for
 * debugger and tool windows), the first 200 */
void __attribute__((noinline, cold)) tt_trace_text_a(const char *what, HWND h, const char *buf, int r, const void *ra)
{
    static int lines;
    if (tt_code_is_titania(ra) || __atomic_fetch_add(&lines, 1, __ATOMIC_RELAXED) >= 200) return;
    void tt_code_name(const void *pc, char *out, size_t n);
    char c[96];
    tt_code_name(ra, c, sizeof c);
    tt_log("%s(%p) -> %d \"%.*s\" from %s\n", what, (void *)h, r, buf && r > 0 ? (r < 64 ? r : 64) : 0, buf ? buf : "", c);
}
static WINAPI [[gnu::noinline, gnu::cold]] void trace_class_name_a(HWND h, const char *buf, int r, const void *ra)
{
    tt_trace_text_a("GetClassNameA", h, buf, r, ra);
}
static WINAPI [[gnu::noinline, gnu::cold]] int get_class_name_a_missing(HWND h, LPSTR buf, int n, const void *ra)
{
    if (const char *pc = pseudo_class(h)) {
        if (n <= 0) return 0;
        int l = (int)strlen(pc); if (l >= n) l = n - 1;
        if (!buf || !tt_mem_writable(buf, (size_t)(l + 1))) { tt_set_last_error(buf ? 998 : ERROR_INVALID_PARAMETER); return 0; }
        if ((l && !tt_poke_copy(buf, pc, (size_t)l)) || !tt_poke_zero(buf + l, 1)) { tt_set_last_error(998); return 0; }
        if (__builtin_expect(tt_debug >= 2, 0)) tt_trace_text_a("GetClassNameA", h, buf, l, ra);
        return l;
    }
    int r = foreign_class_name(h, buf, n, true);
    if (__builtin_expect(tt_debug >= 2, 0)) tt_trace_text_a("GetClassNameA", h, buf, r, ra);
    return r;
}
static WINAPI [[gnu::noinline, gnu::cold]] int get_class_name_a_slow(HWND h, const tt_window *w, LPSTR buf, int n, const void *ra)
{
    int l = tt_utf16_to_acp(w->cls->name, -1, NULL, 0) - 1; if (l < 0) l = 0; if (l >= n) l = n - 1;
    if (!buf || !tt_mem_writable(buf, (size_t)(l + 1))) { tt_set_last_error(buf ? 998 : ERROR_INVALID_PARAMETER); return 0; }
    char *s = tt_w2acp(w->cls->name, -1);
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    bool ok = (!l || tt_poke_copy(buf, s, (size_t)l)) && tt_poke_zero(buf + l, 1);
    free(s);
    if (!ok) { tt_set_last_error(998); return 0; }
    if (__builtin_expect(tt_debug >= 2, 0)) tt_trace_text_a("GetClassNameA", h, buf, l, ra);
    return l;
}
WINAPI TT_NOSP int tt_user32::tt_GetClassNameA(HWND h, LPSTR buf, int n)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return get_class_name_a_missing(h, buf, n, __builtin_return_address(0));
    if (__builtin_expect(n <= 0, 0)) return 0;
    if (__builtin_expect(!buf, 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (__builtin_expect(tt_acp_ascii, 1)) {
        char tmp[257];
        const WCHAR *name = w->cls->name;
        int cap = n - 1;
        if (cap > 256) cap = 256;
        int l = 0;
        bool ascii = true;
        for (; name[l]; l++) {
            WCHAR ch = name[l];
            if (__builtin_expect(ch >= 0x80u || l >= 256, 0)) { ascii = false; break; }
            if (l < cap) tmp[l] = (char)ch;
        }
        if (__builtin_expect(ascii, 1)) {
            if (l > cap) l = cap;
            tmp[l] = 0;
            if (__builtin_expect(!class_buf_writable(buf, (size_t)l + 1), 0)) { tt_set_last_error(998); return 0; }
            if (__builtin_expect(!tt_poke_copy(buf, tmp, (size_t)l + 1), 0)) { tt_set_last_error(998); return 0; }
            if (__builtin_expect(tt_debug >= 2, 0)) trace_class_name_a(h, buf, l, __builtin_return_address(0));
            return l;
        }
    }
    return get_class_name_a_slow(h, w, buf, n, __builtin_return_address(0));
}
/* Get/SetClassLong(Ptr): the GCL_/GCLP_ fields and the class extra bytes (bug: the extra bytes and
 * several fields read 0 and writes were dropped; bad handles did not set an error). `size` is
 * 4 for the Long forms, pointer-sized for the Ptr forms. */
static bool class_field(HWND h, int idx, int size, tt_window **out, bool write)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(write && tt_xwin_owner(h, NULL) ? ERROR_ACCESS_DENIED : ERROR_INVALID_WINDOW_HANDLE); return false; }
    if (idx >= 0 && (int64_t)idx + (int64_t)size > (int64_t)w->cls->cls_extra) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return false; }
    *out = w;
    return true;
}
static ULONG_PTR get_class_long(HWND h, int idx, int size, bool unicode = true)
{
    tt_window *w = tt_window_get(h);
    if (!w && tt_xwin_owner(h, NULL)) {
        switch (idx) {
        case -8: case -10: case -12: case -14: case -16: case -18: case -20: case -24: case -26: case -32: case -34:
            return 0;
        default:
            tt_set_last_error(1413 /* ERROR_INVALID_INDEX */);
            return 0;
        }
    }
    if (!class_field(h, idx, size, &w, false)) return 0;
    tt_class *c = w->cls;
    if (idx >= 0) { ULONG_PTR v = 0; memcpy(&v, c->extra + idx, size); return v; }
    switch (idx) {
    case -12: return (ULONG_PTR)c->cursor;       /* GCLP_HCURSOR */
    case -14: return (ULONG_PTR)c->icon;         /* GCLP_HICON */
    case -34: return (ULONG_PTR)(c->icon_sm ? c->icon_sm : c->icon_sm_intern);   /* GCLP_HICONSM */
    case -10: return (ULONG_PTR)c->background;   /* GCLP_HBRBACKGROUND */
    case -26: return c->style;                   /* GCL_STYLE */
    case -24: return (ULONG_PTR)class_proc_for(c, unicode);   /* GCLP_WNDPROC: a handle for the other kind */
    case -16: {                                  /* GCLP_HMODULE */
        if (c->inst) return (ULONG_PTR)c->inst;
        if (!c->system) return 0;
        typedef HMODULE (WINAPI *gmh_t)(LPCWSTR);
        static void *gmh_slot;
        auto pGmh = (gmh_t)tt_cached_builtin(&gmh_slot, "kernel32", "GetModuleHandleW");
        return pGmh ? (ULONG_PTR)pGmh((LPCWSTR)u"user32.dll") : (ULONG_PTR)(tt_main_module ? tt_main_module->base : 0);
    }
    case -18: return (ULONG_PTR)c->wnd_extra;    /* GCL_CBWNDEXTRA */
    case -20: return (ULONG_PTR)c->cls_extra;    /* GCL_CBCLSEXTRA */
    case -32: return c->atom;                    /* GCW_ATOM */
    case -8: return class_menu_long(c, unicode);
    default:
        /* Win11 win32k!_GetClassLongPtr indexes the internal CLS header for every offset in [-34, -1]
         * without setting ERROR_INVALID_INDEX; -27 reads a zero slot, other unaligned/internal slots are non-zero. */
        if (idx >= -34 && idx <= -1) return idx == -27 ? 0 : (ULONG_PTR)(c->atom ? c->atom : 1);
        tt_set_last_error(1413); return 0;
    }
}
static WINAPI ULONG_PTR set_class_long(HWND h, int idx, LONG_PTR v, int size, bool unicode = true)
{
    tt_window *w;
    if (!class_field(h, idx, size, &w, true)) return 0;
    ULONG_PTR o = get_class_long(h, idx, size, unicode);
    tt_class *c = w->cls;
    if (idx >= 0) { memcpy(c->extra + idx, &v, size); return o; }
    switch (idx) {
    case -12: c->cursor = (HCURSOR)v; break;
    /* the own small copy: made outside win_lock, swapped under it, the displaced one destroyed after (racing
     * SetClassLongPtr calls destroyed one copy twice and leaked the other) */
    case -14: {   /* the own small copy follows the icon */
        HICON sm = v && !c->icon_sm ? small_icon_of((HICON)v) : nullptr;
        pthread_mutex_lock(&win_lock);
        HICON old = c->icon_sm_intern;
        bool keep = !c->icon_sm;   /* a program small icon set in between: no copy */
        c->icon_sm_intern = keep ? sm : nullptr;
        c->icon = (HICON)v;
        pthread_mutex_unlock(&win_lock);
        destroy_small_icon(old);
        if (!keep) destroy_small_icon(sm);
        tt_wlhints_class_icon(c);
        break;
    }
    case -34: {   /* returns the program's small icon (not the own copy); clearing it makes a copy again */
        HICON sm = !v && c->icon_sm ? small_icon_of(c->icon) : nullptr;
        pthread_mutex_lock(&win_lock);
        o = (ULONG_PTR)c->icon_sm;
        if (v || o) std::swap(sm, c->icon_sm_intern);   /* set: no copy; cleared: the new copy */
        c->icon_sm = (HICON)v;
        pthread_mutex_unlock(&win_lock);
        destroy_small_icon(sm);
        tt_wlhints_class_icon(c);
        break;
    }
    case -10: c->background = (HBRUSH)v; break;
    case -26: c->style = (UINT)v; break;
    case -24: {   /* GCLP_WNDPROC: a procedure handle names its procedure and kind (review 99 M3: stored as is) */
        WNDPROC p = (WNDPROC)v; bool k = unicode;
        if (proc_is_handle((const void *)p) && !proc_from_handle((const void *)p, &p, &k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        WNDPROC in = proc_in(p);
        pthread_mutex_lock(&win_lock);
        bool tracked = !c->gone;
        bool new_unicode = (in == p) ? k : c->unicode;
        if (tracked && !class_proc_add_locked(in, new_unicode)) {
            pthread_mutex_unlock(&win_lock);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        if (tracked) class_proc_del_locked(c->proc, c->unicode);
        c->proc = in;
        if (in == p) { c->unicode = k; c->dual = false; }   /* an application's procedure: one kind; Titania's own set back: the class's kind stays */
        pthread_mutex_unlock(&win_lock);
        break;
    }
    case -16: c->inst = (HINSTANCE)v; break;
    case -8:   /* GCLP_MENUNAME: SetClassLong (4 bytes) cannot name a string on x64; an old string is freed, its pointer only says there was one */
        if ((size_t)size < sizeof(ULONG_PTR) && (ULONG_PTR)v >> 16) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (!class_set_menu(c, (const void *)v, unicode)) return 0;
        break;
    case -32: tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;   /* GCW_ATOM: SetClassLongPtr sets ERROR_INVALID_PARAMETER on Win11 */
    default: tt_set_last_error(1413); return 0;   /* GCL_CBWNDEXTRA etc. cannot be set */
    }
    return o;
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static WINAPI __attribute__((noinline, cold)) ULONG_PTR get_class_long_slow(HWND h, int idx, int size, bool unicode)
{
    return get_class_long(h, idx, size, unicode);
}
static inline __attribute__((always_inline)) ULONG_PTR get_class_long_fast(HWND h, int idx, int size, bool unicode)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return get_class_long_slow(h, idx, size, unicode);
    tt_class *c = w->cls;
    if (idx >= 0) {
        if (__builtin_expect((int64_t)idx + (int64_t)size > (int64_t)c->cls_extra, 0))
            return get_class_long_slow(h, idx, size, unicode);
        ULONG_PTR v = 0;
        memcpy(&v, c->extra + idx, (size_t)size);
        return v;
    }
    switch (idx) {
    case -12: return (ULONG_PTR)c->cursor;
    case -14: return (ULONG_PTR)c->icon;
    case -34: return (ULONG_PTR)(c->icon_sm ? c->icon_sm : c->icon_sm_intern);
    case -10: return (ULONG_PTR)c->background;
    case -26: return c->style;
    case -18: return (ULONG_PTR)c->wnd_extra;
    case -20: return (ULONG_PTR)c->cls_extra;
    case -32: return c->atom;
    case -8: return class_menu_long(c, unicode);
    case -16: if (c->inst) return (ULONG_PTR)c->inst; if (!c->system) return 0; return get_class_long_slow(h, idx, size, unicode);
    default: return get_class_long_slow(h, idx, size, unicode);
    }
}
static WINAPI TT_NOSP ULONG_PTR tt_GetClassLongPtrW(HWND h, int idx) { return get_class_long_fast(h, idx, sizeof(ULONG_PTR), true); }
static WINAPI TT_NOSP ULONG_PTR tt_GetClassLongPtrA(HWND h, int idx) { return get_class_long_fast(h, idx, sizeof(ULONG_PTR), false); }
static WINAPI TT_NOSP DWORD tt_GetClassLongA(HWND h, int idx) { return (DWORD)get_class_long_fast(h, idx, 4, false); }
static WINAPI ULONG_PTR tt_SetClassLongPtrA(HWND h, int idx, LONG_PTR v) { return set_class_long(h, idx, v, sizeof(ULONG_PTR), false); }
static WINAPI DWORD tt_SetClassLongA(HWND h, int idx, LONG v) { return (DWORD)set_class_long(h, idx, v, 4, false); }
static WINAPI ULONG_PTR tt_SetClassLongPtrW(HWND h, int idx, LONG_PTR v) { return set_class_long(h, idx, v, sizeof(ULONG_PTR)); }
static WINAPI TT_NOSP DWORD tt_GetClassLongW(HWND h, int idx) { return (DWORD)get_class_long_fast(h, idx, 4, true); }
static WINAPI DWORD tt_SetClassLongW(HWND h, int idx, LONG v) { return (DWORD)set_class_long(h, idx, v, 4); }
static WINAPI TT_NOSP WORD tt_GetClassWord(HWND h, int idx) { return (WORD)get_class_long_fast(h, idx, 2, true); }
static WINAPI WORD tt_SetClassWord(HWND h, int idx, WORD v) { if (idx < 0) { tt_set_last_error(1413); return 0; } return (WORD)set_class_long(h, idx, v, 2); }

/* ------------------------------------------------------------------ monitors */

WINAPI TT_NOSP int tt_user32::monitor_w(tt_monitor *m) { int w = __atomic_load_n(&m->emu_w, __ATOMIC_RELAXED); return w ? w : (proc_dpi_aware() ? m->native_w : m->logical_w); }
WINAPI TT_NOSP int tt_user32::monitor_h(tt_monitor *m) { int h = __atomic_load_n(&m->emu_h, __ATOMIC_RELAXED); return h ? h : (proc_dpi_aware() ? m->native_h : m->logical_h); }
void tt_user_monitor_size(int mon, int *w, int *h) { tt_monitor *m = tt_wl_monitor(mon); *w = monitor_w(m); *h = monitor_h(m); }
void tt_user_monitor_native_size(int mon, int *w, int *h) { tt_monitor *m = tt_wl_monitor(mon); *w = proc_dpi_aware() ? m->native_w : m->logical_w; *h = proc_dpi_aware() ? m->native_h : m->logical_h; }
static inline __attribute__((always_inline)) void mon_phys_dim(tt_monitor *m, int *ow, int *oh)
{
    int ew = __atomic_load_n(&m->emu_w, __ATOMIC_RELAXED);
    int eh = __atomic_load_n(&m->emu_h, __ATOMIC_RELAXED);
    *ow = ew ? ew : (m->native_w > 0 ? m->native_w : m->logical_w);
    *oh = eh ? eh : (m->native_h > 0 ? m->native_h : m->logical_h);
}
static WINAPI __attribute__((noinline, cold)) RECT monitor_phys_rect_multi_ms(int idx, int n)
{
    struct mon_node { tt_monitor *m; int w, h, px, py, q; bool placed; };
    mon_node stack_nodes[16] = {};
    std::vector<mon_node> heap_nodes;
    mon_node *nd = stack_nodes;
    int cap = n;
    if (n > 16) {
        if (tt::try_vec_grow(heap_nodes, (size_t)n)) {
            heap_nodes.resize((size_t)n);
            nd = heap_nodes.data();
        } else {
            cap = 16;
        }
    }
    for (int k = 0; k < cap; k++) {
        nd[k].m = tt_wl_monitor(k);
        mon_phys_dim(nd[k].m, &nd[k].w, &nd[k].h);
    }
    nd[0].px = 0; nd[0].py = 0; nd[0].placed = true;
    int qh = 0, qt = 0;
    nd[qt++].q = 0;
    while (qh < qt) {
        int a = nd[qh++].q;
        tt_monitor *ma = nd[a].m;
        double sa = ma->scale > 0.0 ? ma->scale : 1.0;
        for (int b = 0; b < cap; b++) {
            if (nd[b].placed) continue;
            tt_monitor *mb = nd[b].m;
            bool v_ov = mb->y < ma->y + ma->logical_h && ma->y < mb->y + mb->logical_h;
            bool h_ov = mb->x < ma->x + ma->logical_w && ma->x < mb->x + mb->logical_w;
            if (v_ov && mb->x == ma->x + ma->logical_w) {
                nd[b].px = nd[a].px + nd[a].w;
                nd[b].py = (mb->y == ma->y) ? nd[a].py
                         : (mb->y + mb->logical_h == ma->y + ma->logical_h) ? (nd[a].py + nd[a].h - nd[b].h)
                         : (nd[a].py + (int)lround((mb->y - ma->y) * sa));
                nd[b].placed = true; nd[qt++].q = b;
            } else if (v_ov && mb->x + mb->logical_w == ma->x) {
                nd[b].px = nd[a].px - nd[b].w;
                nd[b].py = (mb->y == ma->y) ? nd[a].py
                         : (mb->y + mb->logical_h == ma->y + ma->logical_h) ? (nd[a].py + nd[a].h - nd[b].h)
                         : (nd[a].py + (int)lround((mb->y - ma->y) * sa));
                nd[b].placed = true; nd[qt++].q = b;
            } else if (h_ov && mb->y == ma->y + ma->logical_h) {
                nd[b].py = nd[a].py + nd[a].h;
                nd[b].px = (mb->x == ma->x) ? nd[a].px
                         : (mb->x + mb->logical_w == ma->x + ma->logical_w) ? (nd[a].px + nd[a].w - nd[b].w)
                         : (nd[a].px + (int)lround((mb->x - ma->x) * sa));
                nd[b].placed = true; nd[qt++].q = b;
            } else if (h_ov && mb->y + mb->logical_h == ma->y) {
                nd[b].py = nd[a].py - nd[b].h;
                nd[b].px = (mb->x == ma->x) ? nd[a].px
                         : (mb->x + mb->logical_w == ma->x + ma->logical_w) ? (nd[a].px + nd[a].w - nd[b].w)
                         : (nd[a].px + (int)lround((mb->x - ma->x) * sa));
                nd[b].placed = true; nd[qt++].q = b;
            }
        }
    }
    if (idx < cap && nd[idx].placed) return (RECT){ nd[idx].px, nd[idx].py, nd[idx].px + nd[idx].w, nd[idx].py + nd[idx].h };
    tt_monitor *m = tt_wl_monitor(idx), *p = tt_wl_monitor(0);
    double s = p->scale > 0.0 ? p->scale : 1.0;
    int x = (int)lround((m->x - p->x) * s), y = (int)lround((m->y - p->y) * s);
    int w, h; mon_phys_dim(m, &w, &h);
    return (RECT){ x, y, x + w, y + h };
}
/* Physical pixel layout of monitor i relative to primary (0,0), propagating across touching Wayland
 * logical edges so mixed-DPI monitors meet cleanly without overlaps or dead gaps. */
WINAPI TT_NOSP RECT tt_user32::monitor_phys_rect(int idx)
{
    int n = tt_wl_monitor_count();
    if (n <= 0) n = 1;
    if (idx < 0 || idx >= n) idx = 0;
    if (__builtin_expect(n == 1, 1)) {
        int w, h; mon_phys_dim(tt_wl_monitor_ms(0), &w, &h);
        return (RECT){ 0, 0, w, h };
    }
    return monitor_phys_rect_multi_ms(idx, n);
}
static inline __attribute__((always_inline)) RECT monitor_rect_in_list(int i)
{
    uint32_t ctx = current_dpi_ctx_pub();
    UINT awareness = ctx & 0xfu;
    int aware = proc_dpi_aware();
    /* a thread or a manifest that says per-monitor in a process whose windows are in logical units: those units too (bug:
     * a screen of 2560x1440 at 96 DPI on a 1280x720 desktop, so a full screen window twice its size) */
    if (awareness == 2u && aware) return monitor_phys_rect(i);
    UINT mdpi = monitor_dpi_pub(i);
    UINT cdpi = awareness == 2u ? mdpi : awareness == 1u ? ((ctx >> 8) & 0x1ffu ? (ctx >> 8) & 0x1ffu : system_dpi_pub()) : 96u;
    if (aware) {
        RECT pr = monitor_phys_rect(i);
        if (mdpi && cdpi && mdpi != cdpi) {
            int w = MulDiv_(pr.right - pr.left, (int)cdpi, (int)mdpi);
            int h = MulDiv_(pr.bottom - pr.top, (int)cdpi, (int)mdpi);
            pr.right = pr.left + w;
            pr.bottom = pr.top + h;
        }
        return pr;
    }
    tt_monitor *m = tt_wl_monitor_ms(i), *p = tt_wl_monitor_ms(0);
    /* Windows guarantees the primary monitor's origin is (0,0): translate the desktop */
    int x = m->x - p->x, y = m->y - p->y;
    int mw = monitor_w(m), mh = monitor_h(m);
    if (mdpi > 96u && cdpi < mdpi && m->scale <= 1.001) {
        mw = MulDiv_(mw, (int)cdpi, (int)mdpi);
        mh = MulDiv_(mh, (int)cdpi, (int)mdpi);
    }
    return (RECT){ x, y, x + mw, y + mh };
}
WINAPI TT_NOSP RECT tt_user32::monitor_rect(int i)
{
    for (;;) {
        uint32_t gen = tt_wl_monitor_gen();
        RECT r = monitor_rect_in_list(i);
        if (__builtin_expect(tt_wl_monitor_gen() == gen, 1)) return r;
    }
}
WINAPI TT_NOSP RECT tt_user32::virtual_desktop_rect(void)
{
    for (;;) {
        uint32_t gen = tt_wl_monitor_gen();
        int n = tt_wl_monitor_count();
        RECT v = monitor_rect_in_list(0);
        for (int k = 1; k < n; k++) {
            RECT r = monitor_rect_in_list(k);
            if (r.left < v.left) v.left = r.left;
            if (r.top < v.top) v.top = r.top;
            if (r.right > v.right) v.right = r.right;
            if (r.bottom > v.bottom) v.bottom = r.bottom;
        }
        if (__builtin_expect(tt_wl_monitor_gen() == gen, 1)) return v;
    }
}
/* src/amd_gpu.cpp: a monitor's desktop rectangle as GetMonitorInfo reports it to this process */
RECT tt_user_monitor_rect(int i) { return monitor_rect(i); }
/* an HMONITOR is its monitor's stable id (tt_monitor.id): a handle a program kept (DXGI outputs) still names the same
 * monitor after another one was unplugged or became primary, and a removed monitor's handle stays invalid */
int tt_user32::monitor_index(HMONITOR h)
{
    uint32_t u = (uint32_t)(uintptr_t)h;
    if (u >= 0x6D000u && u < 0x6E000u) return tt_wl_monitor_by_id(u - 0x6D000u);
    /* Win32 16-bit-truncated HMONITOR (upper 16 bits zero): accepted on i386 (user32:monitor:2557). */
    if (!TT_64 && u >= 0xD000u && u < 0xE000u) return tt_wl_monitor_by_id(u - 0xD000u);
    return -1;
}

/* the monitor with the largest part of r, else (on_screen: false) the nearest one. An empty rectangle counts as the
 * point at its left top corner, as on Windows */
int tt_user32::monitor_from_rect(const RECT *r, bool *on_screen)
{
    int64_t l = r->left, t = r->top, rt = r->right, bt = r->bottom;
    if (l >= rt || t >= bt) { rt = l + 1; bt = t + 1; }
    int best = 0, nearest = 0;
    int64_t best_area = 0;
    double best_dist = -1.0;
    for (int i = 0; i < tt_wl_monitor_count(); i++) {
        RECT m = monitor_rect(i);
        int64_t w = (rt < m.right ? rt : m.right) - (l > m.left ? l : m.left);
        int64_t h = (bt < m.bottom ? bt : m.bottom) - (t > m.top ? t : m.top);
        if (w > 0 && h > 0) {
            if (w * h > best_area) { best_area = w * h; best = i; }
            continue;
        }
        double dx = w < 0 ? (double)w : 0.0, dy = h < 0 ? (double)h : 0.0, d = dx * dx + dy * dy;   /* the gaps between them */
        if (best_dist < 0.0 || d < best_dist) { best_dist = d; nearest = i; }
    }
    if (on_screen) *on_screen = best_area > 0;
    return best_area > 0 ? best : nearest;
}

uint32_t tt_user32::monitor_topology_id = 1;
void tt_user_on_monitors_changed(void)
{
    uint32_t id = __atomic_add_fetch(&monitor_topology_id, 1, __ATOMIC_RELEASE);
    if (id == 0) __atomic_compare_exchange_n(&monitor_topology_id, &id, 1, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    tt_devenum_kick();   /* monitor device notifications */
}
uint32_t tt_user_monitor_topology(void) { return __atomic_load_n(&monitor_topology_id, __ATOMIC_ACQUIRE); }

/* ------------------------------------------------------------------ geometry helpers */

/* The frame outside the area Titania draws. Toplevels: the compositor draws caption and borders
 * (server-side decorations), so this is not part of their Wayland surface. Children: the frame
 * user32 draws itself in WM_NCPAINT (nonclient.cpp), sized as Windows sizes it. */
void tt_user32::frame_insets(DWORD style, DWORD exstyle, RECT *ins, bool child)
{
    memset(ins, 0, sizeof *ins);
    int b = 0, cap = 0;
    if (child) {
        int pad = padded_border();
        if (style & WS_THICKFRAME) b = 4 + pad;   /* (below subsystem 6.0 not recorded: 4, though SM_CXFRAME is 8 there; Windows question 109b) */
        else if (pad && (style & WS_CAPTION) == WS_CAPTION) b = 4 + pad;
        else if ((exstyle & 0x1 /* WS_EX_DLGMODALFRAME */) || (style & WS_DLGFRAME)) b = 3;
        else if (style & WS_BORDER) b = 1;
        if (exstyle & 0x20000 /* WS_EX_STATICEDGE */) b += 1;
        if ((style & WS_CAPTION) == WS_CAPTION) cap = (exstyle & 0x80 /* WS_EX_TOOLWINDOW */) ? 17 : 23;
    } else {
        if ((style & WS_CAPTION) == WS_CAPTION) cap = 23;
        b = toplevel_border(style, exstyle, 1 /* SM_CXBORDER */, 4);
    }
    ins->left = b; ins->right = b; ins->top = b + cap; ins->bottom = b;
}
/* SM_CXPADDEDBORDER: a program marked for a Windows before Vista (subsystem < 6) sees 0 there and in NONCLIENTMETRICS, and
 * the padding in SM_CXFRAME and iBorderWidth. Its sizing frames are as wide as any (8); only its captioned windows that
 * cannot be sized have the thin frame (3) (Win11 26100) */
int tt_user32::padded_border()
{
    uint8_t *peb = tt_thread_has_teb() ? *(uint8_t *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
    ULONG major = 0;
    if (!peb || !tt_peek_copy(&major, peb + PEB_OSMajorVersion + 0x14 /* ImageSubsystemMajorVersion */, sizeof major)) {
        if (!tt_peb || !tt_peek_copy(&major, tt_peb + PEB_OSMajorVersion + 0x14, sizeof major)) return 0;
    }
    return major >= 6 ? 4 : 0;
}
/* AdjustWindowRectEx's border of a top-level frame: the outer edge (1 for a lone static edge, else 2 for a dialog or
 * sizing frame), the sizing border with its padding, then the inner line. A captioned window that cannot be sized
 * has the padded sizing border too, unless the program is marked for a Windows before Vista. */
int tt_user32::toplevel_border(DWORD style, DWORD ex, int border, int pad)
{
    int b = 0;
    if ((ex & (0x20000 /* WS_EX_STATICEDGE */ | 0x1 /* WS_EX_DLGMODALFRAME */)) == 0x20000) b = 1;
    else if ((ex & 0x1) || (style & (WS_THICKFRAME | WS_DLGFRAME))) b = 2;
    if ((style & WS_THICKFRAME) || ((style & WS_CAPTION) == WS_CAPTION && padded_border())) b += border + pad;
    if ((style & (WS_BORDER | WS_DLGFRAME)) || (ex & 0x1)) b++;
    return b;
}
/* a window's frame: an embedded popup (review R1) has a child's */
void tt_user32::frame_insets(DWORD style, DWORD exstyle, RECT *ins) { frame_insets(style, exstyle, ins, tt_is_child_style(style)); }
void tt_user32::frame_insets(const tt_window *w, RECT *ins) { frame_insets(w->style, w->exstyle, ins, tt_is_child(w)); }

/* DefWindowProc's WM_NCCALCSIZE: window rectangle in, client rectangle out (both in the parent's
 * coordinates). Inside the frame come the menu bar, the client edge and the scroll bars. */
void tt_user32::nc_calc(tt_window *w, DWORD style, DWORD ex, RECT *r)
{
    if (w && w->minimized) { r->right = r->left; r->bottom = r->top; return; }
    RECT ins; frame_insets(style, ex, &ins, w ? tt_is_child(w) : tt_is_child_style(style));
    if (w && w->fullscreen) memset(&ins, 0, sizeof ins);
    r->left += ins.left; r->top += ins.top; r->right -= ins.right; r->bottom -= ins.bottom;
    if (w && !tt_is_child(w) && w->menu && r->bottom > r->top) {
        int mh = tt_menu_bar_height(w->hwnd, r->right - r->left);
        r->top += mh;
        if (r->top > r->bottom) r->top = r->bottom;
    }
    if (ex & 0x200 /* WS_EX_CLIENTEDGE */) {
        if (r->right - r->left > 4) { r->left += 2; r->right -= 2; }
        if (r->bottom - r->top > 4) { r->top += 2; r->bottom -= 2; }
    }
    if ((style & WS_VSCROLL) && r->right - r->left >= 17) {
        if (ex & 0x4000 /* WS_EX_LEFTSCROLLBAR */) r->left += 17; else r->right -= 17;
    }
    if ((style & WS_HSCROLL) && r->bottom - r->top > 17) r->bottom -= 17;
    if (r->right < r->left) r->right = r->left;
    if (r->bottom < r->top) r->bottom = r->top;
}

void tt_nc_layout(tt_window *w, tt_nc_parts *p)
{
    memset(p, 0, sizeof *p);
    RECT wr = tt_rect_load(&w->rect);
    int ww = wr.right - wr.left, hh = wr.bottom - wr.top;
    RECT ins; frame_insets(w, &ins);
    if (w->fullscreen || __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE)) memset(&ins, 0, sizeof ins);
    RECT r = { ins.left, ins.top, ww - ins.right, hh - ins.bottom };
    if (r.right < r.left) r.right = r.left;
    if (r.bottom < r.top) r.bottom = r.top;
    p->frame = r; p->border = ins.left;
    if ((tt_is_child(w)) && ins.top > ins.left) p->caption = (RECT){ ins.left, ins.left, ww - ins.right, ins.top };
    if (!(tt_is_child(w)) && w->menu && r.bottom > r.top) {
        int mh = tt_menu_bar_height(w->hwnd, r.right - r.left);
        if (r.top + mh > r.bottom) mh = r.bottom - r.top;
        p->menu = (RECT){ r.left, r.top, r.right, r.top + mh };
        r.top += mh;
    }
    if (w->exstyle & 0x200 /* WS_EX_CLIENTEDGE */) {
        p->edge = r;
        if (r.right - r.left > 4) { r.left += 2; r.right -= 2; }
        if (r.bottom - r.top > 4) { r.top += 2; r.bottom -= 2; }
    }
    bool vs = (w->style & WS_VSCROLL) && r.right - r.left >= 17, left = (w->exstyle & 0x4000) != 0;   /* WS_EX_LEFTSCROLLBAR */
    if (vs) { if (left) { p->vscroll = (RECT){ r.left, r.top, r.left + 17, r.bottom }; r.left += 17; } else { p->vscroll = (RECT){ r.right - 17, r.top, r.right, r.bottom }; r.right -= 17; } }
    if ((w->style & WS_HSCROLL) && r.bottom - r.top > 17) {
        p->hscroll = (RECT){ r.left, r.bottom - 17, r.right, r.bottom };
        r.bottom -= 17;
        if (vs) { p->vscroll.bottom = r.bottom; p->sizebox = (RECT){ p->vscroll.left, r.bottom, p->vscroll.right, r.bottom + 17 }; }
    }
}

/* the part of the window rectangle (relative to its origin) that Titania draws: for toplevels
 * what the Wayland surface shows, for children the whole window */
RECT tt_user32::surface_of(tt_window *w)
{
    RECT ins; frame_insets(w, &ins);
    if (w->fullscreen || __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE) || (tt_is_child(w))) memset(&ins, 0, sizeof ins);
    RECT wr = tt_rect_load(&w->rect);
    int ww = wr.right - wr.left, hh = wr.bottom - wr.top;
    RECT s = { ins.left, ins.top, ww - ins.right, hh - ins.bottom };
    if (s.right < s.left) s.right = s.left;
    if (s.bottom < s.top) s.bottom = s.top;
    return s;
}

/* the client rectangle from WM_NCCALCSIZE (`ask`: the window can take messages; `use_params`:
 * pass wParam=TRUE with NCCALCSIZE_PARAMS as SetWindowPos/frame-change/resize does on Windows)
 * or the default computation; it never leaves the drawn part of the window */
void tt_user32::update_client(tt_window *w, bool ask, bool use_params,
                              const RECT *old_rect, const RECT *old_client,
                              const WINDOWPOS *wp)
{
    RECT r = tt_rect_load(&w->rect);
    if (ask && !w->destroyed) {
        if (use_params) {
            RECT prev_r = old_rect ? *old_rect : r;
            RECT prev_c = old_client ? *old_client : tt_rect_load(&w->client);
            struct nc_scratch { NCCALCSIZE_PARAMS_ p; WINDOWPOS wp; };
            tt::GuestScratch<nc_scratch> ns;
            if (ns) {
                tt::UnwindUndo ns_u(ns.heap ? (void *)ns.get() : nullptr, tt_heap_free);
                if (wp) ns->wp = *wp;
                else ns->wp = { w->hwnd, NULL, r.left, r.top,
                                r.right - r.left, r.bottom - r.top,
                                SWP_NOZORDER | SWP_NOACTIVATE };
                ns->p = {
                    { r, prev_r, { prev_r.left + prev_c.left, prev_r.top + prev_c.top,
                                   prev_r.left + prev_c.right, prev_r.top + prev_c.bottom } },
                    &ns->wp
                };
                send_message(w->hwnd, WM_NCCALCSIZE, TRUE, (LPARAM)&ns->p);
                r = ns->p.rgrc[0];
            } else {
                nc_calc(w, w->style, w->exstyle, &r);
            }
        } else {
            LONG ox = 0, oy = 0;
            if (tt_is_child(w) && w->parent) {
                if (tt_window *pw = tt_window_get(w->parent)) client_origin(pw, &ox, &oy);
            }
            tt::GuestScratch<RECT> sr;
            if (sr) {
                tt::UnwindUndo sr_u(sr.heap ? (void *)sr.get() : nullptr, tt_heap_free);
                *sr.get() = { r.left + ox, r.top + oy, r.right + ox, r.bottom + oy };
                send_message(w->hwnd, WM_NCCALCSIZE, FALSE, (LPARAM)sr.get());
                r = { sr->left - ox, sr->top - oy, sr->right - ox, sr->bottom - oy };
            } else {
                nc_calc(w, w->style, w->exstyle, &r);
            }
        }
    } else nc_calc(w, w->style, w->exstyle, &r);
    if (w->destroyed) return;
    RECT wr = tt_rect_load(&w->rect);
    if (!ask || tt_is_child(w) || w->fullscreen) {
        __atomic_store_n(&w->custom_frame, false, __ATOMIC_RELEASE);
    } else {
        RECT ins; frame_insets(w, &ins);
        LONG ww = wr.right - wr.left, hh = wr.bottom - wr.top;
        bool has_h = (ins.left > 0 || ins.right > 0) && ww >= ins.left + ins.right;
        bool has_v = (ins.top > 0 || ins.bottom > 0) && hh >= ins.top + ins.bottom;
        if (!ins.left && !ins.top && !ins.right && !ins.bottom) {
            __atomic_store_n(&w->custom_frame, false, __ATOMIC_RELEASE);
        } else if (has_h || has_v) {
            bool custom = false;
            if (has_v && ((ins.top > 0 && r.top - wr.top < ins.top) ||
                          (ins.bottom > 0 && wr.bottom - r.bottom < ins.bottom)))
                custom = true;
            if (has_h && ((ins.left > 0 && r.left - wr.left < ins.left) ||
                          (ins.right > 0 && wr.right - r.right < ins.right)))
                custom = true;
            __atomic_store_n(&w->custom_frame, custom, __ATOMIC_RELEASE);
        }
    }
    RECT nc = { r.left - wr.left, r.top - wr.top, r.right - wr.left, r.bottom - wr.top };
    if (!ask) {
        RECT s = surface_of(w);
        if (nc.left < s.left) nc.left = s.left;
        if (nc.top < s.top) nc.top = s.top;
        if (nc.right > s.right) nc.right = s.right;
        if (nc.bottom > s.bottom) nc.bottom = s.bottom;
        if (nc.right < nc.left) nc.right = nc.left;
        if (nc.bottom < nc.top) nc.bottom = nc.top;
    }
    tt_rect_store(&w->client, nc);
}

/* A borderless window covering a whole monitor is treated as fullscreen (what Windows' DWM
 * calls fullscreen optimizations; DXVK/VKD3D's exclusive fullscreen ends up here too). */
bool tt_user32::rect_covers_monitor(const tt_window *w, const RECT *r, int *mon)
{
    if (tt_is_child(w) || w->minimized) return false;
    if ((w->style & WS_CAPTION) == WS_CAPTION || (w->style & WS_THICKFRAME)) return false;
    int i = monitor_from_rect(r);
    RECT m = monitor_rect(i);
    if (mon) *mon = i;
    return r->left <= m.left && r->top <= m.top && r->right >= m.right && r->bottom >= m.bottom;
}
static bool covers_monitor(tt_window *w, int *mon)
{
    return tt_user32::rect_covers_monitor(w, &w->rect, mon);
}

bool tt_user32::sync_backend(tt_window *w)
{
    if (!w->wl) return false;
    if (w->wl_popup) { tt_wl_popup_update(w->wl); return false; }   /* placed relative to its parent surface */
    if (tt_wl_layer_update(w->wl)) return false;                   /* positioned tray layer surface */
    int mon = 0;
    bool fs = covers_monitor(w, &mon);
    bool client_changed = false;
    if (fs != w->fullscreen || (fs && mon != w->fs_monitor)) {
        bool fs_changed = (fs != w->fullscreen);
        RECT old_client = w->client;
        w->fullscreen = fs; w->fs_monitor = mon;
        if (w->style & (WS_CAPTION | WS_THICKFRAME | WS_BORDER | WS_DLGFRAME)) {
            update_client(w, true, true, &w->rect, &old_client, nullptr);
            if (memcmp(&old_client, &w->client, sizeof old_client) != 0) {
                w->frame_dirty = true;
                client_changed = true;
            }
        }
        w->fs_pending = true;
        w->fs_req = tt_wl_set_fullscreen(w->wl, fs, mon);
        if (fs_changed) {
            if (fs) {
                if (w->maximized || w->cfg_maximized) tt_wl_set_maximized(w->wl, false);
            } else if (w->maximized && !w->minimized &&
                       ((w->style & WS_CAPTION) == WS_CAPTION || (w->style & WS_THICKFRAME))) {
                tt_wl_set_maximized(w->wl, true);
            }
        }
    }
    /* minimized, its empty client area looks like a frame of the program's own: title bar and size stay as they are
     * (bug: minimize, restore, minimize took KWin's title bar away, back and away again, which ended KWin 6.8.4) */
    if (w->minimized) return client_changed;
    tt_wl_set_decorated(w->wl, tt_window_wants_ssd(w));
    RECT sr = surface_of(w);
    tt_wl_set_app_size(w->wl, sr.right - sr.left, sr.bottom - sr.top, (w->style & WS_THICKFRAME) || fs);
    tt_wl_set_content_offset(w->wl, std::max<LONG>(0, w->client.left - sr.left), std::max<LONG>(0, w->client.top - sr.top));
    return client_changed;
}

/* Native-host D3D fullscreen transition (SJ-WSI-04): routes through user32's window-state,
 * borderless-style, and display-mode emulation paths so win->fullscreen/fs_monitor/fs_req,
 * SSD suppression, and content_offset stay aligned for direct scanout & VRR. */
bool tt_user_set_fullscreen(HWND hwnd, int mon, bool enter, int w, int h)
{
    using namespace tt_user32;
    typedef LONG (WINAPI *swl_t)(HWND, int, LONG);
    auto set_win_long = []() -> swl_t {
        return (swl_t)USER32_CACHED_API("user32", "SetWindowLongW");
    };
    if (!hwnd) {
        if (!enter) { restore_fs_mode(mon); return true; }
        return false;
    }
    tt_window *win = tt_window_get(hwnd);
    if (!win || win->destroyed || tt_is_child(win)) return false;
    int nmon = tt_wl_monitor_count();
    if (nmon < 1) nmon = 1;
    if (enter) {
        if (mon < 0 || mon >= nmon) mon = 0;
        RECT orig_rect = tt_rect_load(&win->rect);
        DWORD orig_style = win->style;
        DWORD orig_exstyle = win->exstyle;
        if (win->fs_emu_mode && win->fs_emu_mon != mon) {
            int prev_mon = win->fs_emu_mon;
            win->fs_emu_mode = false;
            restore_fs_mode(prev_mon);
            win = tt_window_get(hwnd);
            if (!win || win->destroyed) return false;
        }
        if (w > 0 && h > 0) {
            bool emu = set_fs_mode(mon, w, h);
            win = tt_window_get(hwnd);
            if (!win || win->destroyed) {
                if (emu) restore_fs_mode(mon);
                return false;
            }
            win->fs_emu_mode = emu;
            win->fs_emu_mon = mon;
        }
        /* Strip WS_OVERLAPPEDWINDOW / WS_EX_OVERLAPPEDWINDOW if caller didn't already so rect_covers_monitor() holds. */
        constexpr DWORD kWsOverlapped = 0x00CF0000u;
        constexpr DWORD kWsExOverlapped = 0x00000300u;
        DWORD cur_style = win->style;
        DWORD cur_exstyle = win->exstyle;
        DWORD new_style = cur_style & ~kWsOverlapped;
        DWORD new_exstyle = cur_exstyle & ~kWsExOverlapped;
        bool stripped_style = false, stripped_exstyle = false;
        if (swl_t fn = set_win_long()) {
            if (new_style != cur_style) {
                fn(hwnd, GWL_STYLE, (LONG)new_style);
                win = tt_window_get(hwnd);
                if (!win || win->destroyed) return false;
                stripped_style = true;
            }
            if (new_exstyle != cur_exstyle) {
                fn(hwnd, GWL_EXSTYLE, (LONG)new_exstyle);
                win = tt_window_get(hwnd);
                if (!win || win->destroyed) return false;
                stripped_exstyle = true;
            }
        }
        /* Read back after fix_exstyle() so leave compares against actual post-enter styles. */
        if (!win->fs_saved) {
            win->fs_saved = true;
            win->fs_saved_rect = orig_rect;
            win->fs_saved_style = orig_style;
            win->fs_saved_exstyle = orig_exstyle;
            win->fs_applied_style = win->style;
            win->fs_applied_exstyle = win->exstyle;
        } else {
            if (stripped_style) win->fs_applied_style = win->style;
            if (stripped_exstyle) win->fs_applied_exstyle = win->exstyle;
        }
        RECT mr = monitor_rect(mon);
        int tw = (int)(mr.right - mr.left);
        int th = (int)(mr.bottom - mr.top);
        if (tw <= 0 && w > 0) tw = w;
        if (th <= 0 && h > 0) th = h;
        set_window_pos_internal(hwnd, (HWND)(LONG_PTR)-1 /* HWND_TOPMOST */,
                                (int)mr.left, (int)mr.top, tw, th,
                                SWP_FRAMECHANGED | SWP_SHOWWINDOW | SWP_NOACTIVATE, false);
        win = tt_window_get(hwnd);
        if (!win || win->destroyed) return false;
        if (!win->fullscreen && !win->minimized) {
            win->fullscreen = true;
            win->fs_monitor = mon;
            struct tt_wl_window *wl = __atomic_load_n(&win->wl, __ATOMIC_ACQUIRE);
            if (wl && !win->wl_parked && !win->wl_popup) {
                win->fs_pending = true;
                win->fs_req = tt_wl_set_fullscreen(wl, true, mon);
                if (win->maximized || win->cfg_maximized) tt_wl_set_maximized(wl, false);
                tt_wl_set_decorated(wl, tt_window_wants_ssd(win));
                RECT sr = surface_of(win);
                RECT wc = tt_rect_load(&win->client);
                tt_wl_set_app_size(wl, sr.right - sr.left, sr.bottom - sr.top, true);
                tt_wl_set_content_offset(wl, std::max<LONG>(0, wc.left - sr.left),
                                         std::max<LONG>(0, wc.top - sr.top));
            }
        }
        return true;
    }
    int emu_mon = win->fs_emu_mode ? win->fs_emu_mon : (mon >= 0 && mon < nmon ? mon : win->fs_monitor);
    if (win->fs_emu_mode) {
        win->fs_emu_mode = false;
        restore_fs_mode(emu_mon);
        win = tt_window_get(hwnd);
        if (!win || win->destroyed) return true;
    }
    bool has_saved = win->fs_saved;
    RECT saved_rect = win->fs_saved_rect;
    DWORD saved_style = win->fs_saved_style;
    DWORD saved_exstyle = win->fs_saved_exstyle;
    DWORD applied_style = win->fs_applied_style;
    DWORD applied_exstyle = win->fs_applied_exstyle;
    win->fs_saved = false;
    if (has_saved) {
        if (swl_t fn = set_win_long()) {
            DWORD cur_raw_style = win->style;
            DWORD cur_raw_exstyle = win->exstyle;
            if ((cur_raw_style & ~WS_VISIBLE) == (applied_style & ~WS_VISIBLE) &&
                (cur_raw_exstyle & ~WS_EX_TOPMOST) == (applied_exstyle & ~WS_EX_TOPMOST)) {
                DWORD restore_style = (saved_style & ~WS_VISIBLE) | (cur_raw_style & WS_VISIBLE);
                fn(hwnd, GWL_STYLE, (LONG)restore_style);
                win = tt_window_get(hwnd);
                if (!win || win->destroyed) return true;
                fn(hwnd, GWL_EXSTYLE, (LONG)saved_exstyle);
                win = tt_window_get(hwnd);
                if (!win || win->destroyed) return true;
            }
        }
        HWND z = (saved_exstyle & WS_EX_TOPMOST) ? (HWND)(LONG_PTR)-1 : (HWND)(LONG_PTR)-2;
        set_window_pos_internal(hwnd, z,
                                (int)saved_rect.left, (int)saved_rect.top,
                                (int)(saved_rect.right - saved_rect.left),
                                (int)(saved_rect.bottom - saved_rect.top),
                                SWP_FRAMECHANGED | SWP_NOACTIVATE, false);
        win = tt_window_get(hwnd);
        if (!win || win->destroyed) return true;
    }
    if (win->fullscreen) {
        RECT cur_r = tt_rect_load(&win->rect);
        RECT old_client = tt_rect_load(&win->client);
        win->fullscreen = false;
        if (win->style & (WS_CAPTION | WS_THICKFRAME | WS_BORDER | WS_DLGFRAME))
            update_client(win, true, true, &cur_r, &old_client, nullptr);
        win = tt_window_get(hwnd);
        if (!win || win->destroyed) return true;
        struct tt_wl_window *wl = __atomic_load_n(&win->wl, __ATOMIC_ACQUIRE);
        if (wl && !win->wl_parked && !win->wl_popup) {
            win->fs_pending = true;
            win->fs_req = tt_wl_set_fullscreen(wl, false, win->fs_monitor);
            if (win->maximized && !win->minimized &&
                ((win->style & WS_CAPTION) == WS_CAPTION || (win->style & WS_THICKFRAME)))
                tt_wl_set_maximized(wl, true);
            if (!win->minimized) {
                tt_wl_set_decorated(wl, tt_window_wants_ssd(win));
                RECT sr = surface_of(win);
                RECT wc = tt_rect_load(&win->client);
                tt_wl_set_app_size(wl, sr.right - sr.left, sr.bottom - sr.top, (win->style & WS_THICKFRAME) != 0);
                tt_wl_set_content_offset(wl, std::max<LONG>(0, wc.left - sr.left),
                                         std::max<LONG>(0, wc.top - sr.top));
            }
        }
    }
    return true;
}

/* ------------------------------------------------------------------ CreateWindow */

extern "C" void tt_user32_send_windowposchanged(tt_window *w, UINT flags)
{
    using namespace tt_user32;
    if (!w || w->destroyed) return;
    w->frame_dirty = false;
    tt_dcomp_window_changed();
    LONG cw = w->client.right - w->client.left, ch = w->client.bottom - w->client.top;
    if (__builtin_expect(tt_debug > 1, 0) && !tt_is_child(w) && !w->message_only) {
        static unsigned n;
        if (__atomic_load_n(&n, __ATOMIC_RELAXED) < 128 && __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED) <= 128)
            tt_log("user32: send_size_move hwnd=%p rect=%ld,%ld-%ld,%ld client=%ldx%ld style=%#x min=%d max=%d\n",
                   w->hwnd, (long)w->rect.left, (long)w->rect.top, (long)w->rect.right, (long)w->rect.bottom,
                   (long)cw, (long)ch, (unsigned)w->style, (int)w->minimized, (int)w->maximized);
    }
    tt::GuestScratch<WINDOWPOS> wp;
    if (!wp) return;
    tt::UnwindUndo wp_u(wp.heap ? (void *)wp.get() : nullptr, tt_heap_free);
    *wp.get() = { w->hwnd, NULL, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top, flags };
    if (!w->thread || w->thread == tt_ensure_thread())
        call_wndproc(w, WM_WINDOWPOSCHANGED, 0, (LPARAM)wp.get());
    else
        send_message(w->hwnd, WM_WINDOWPOSCHANGED, 0, (LPARAM)wp.get());
}

void tt_user32::send_size_move(tt_window *w)
{
    tt_user32_send_windowposchanged(w, 0);
}
/* CreateWindowEx's size messages (Windows, after EVENT_OBJECT_CREATE): WM_SIZE, then WM_MOVE with the client area's
 * origin in the parent, no WM_WINDOWPOSCHANGED. An overlapped window gets them at its first ShowWindow instead. */
void tt_user32::send_create_size(tt_window *w, bool shown)
{
    if (!w || w->destroyed) return;
    w->need_size = false; w->frame_dirty = false;
    tt_dcomp_window_changed();
    HWND h = w->hwnd;
    LONG cw = w->client.right - w->client.left, ch = w->client.bottom - w->client.top;
    /* at creation always SIZE_RESTORED; at the first ShowWindow the state it was shown in */
    WPARAM kind = !shown ? 0 : (w->style & WS_MAXIMIZE) ? 2 /* SIZE_MAXIMIZED */ : (w->style & WS_MINIMIZE) ? 1 /* SIZE_MINIMIZED */ : 0;
    send_message(h, WM_SIZE, kind, kind == 1 ? 0 : (LPARAM)(((DWORD)(WORD)ch << 16) | (WORD)cw));
    if (!(w = tt_window_get(h)) || w->destroyed) return;
    send_message(h, WM_MOVE, 0, (LPARAM)(((DWORD)(WORD)(w->rect.top + w->client.top) << 16) | (WORD)(w->rect.left + w->client.left)));
}


TT_EXPORTS("user32", user32, TT_X(RegisterClassExW), TT_X(RegisterClassExA), TT_X(RegisterClassW), TT_X(RegisterClassA), TT_X(UnregisterClassW),
    TT_X(UnregisterClassA), TT_X(GetClassInfoExW), TT_X(GetClassInfoW), TT_X(GetClassInfoExA), TT_X(GetClassNameW), TT_X(GetClassNameA),
    TT_X(GetClassLongPtrW), TT_X(SetClassLongPtrW), TT_X(GetClassLongW), TT_X(SetClassLongW), TT_X(GetClassWord), TT_X(SetClassWord),
    TT_X(GetClassLongPtrA), TT_X(GetClassLongA), TT_X(SetClassLongPtrA), TT_X(SetClassLongA), TT_X(GetClassInfoA))
