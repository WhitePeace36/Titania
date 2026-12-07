/*
 * user32: window classes, windows, message queues, input, monitors and display modes.
 * Windows are owned by the creating thread; Wayland events arrive on the backend thread and
 * are posted into the owner's queue, so WndProcs always run on the right thread.
 */
#include "user32_internal.h"

/* ------------------------------------------------------------------ message queues */

/* the queue of every thread that ended (tt_user_thread_exit): posts to it fail, nothing reads it */
struct tt_msgq tt_user32::dead_queue;
int tt_user32::queues_live;   /* allocated and not freed yet (a test hook reads it) */
struct tt_msgq *tt_user32::queue_of(tt_thread *t)
{
    if (!__atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE)) {
        struct tt_msgq *q = ((tt_msgq*)calloc(1, sizeof *q));
        if (!q) return &dead_queue;
        pthread_mutex_init(&q->lock, NULL);
        q->owner = t;
        q->coalesce_mm_idx = -1;
        q->earliest_due = ~0ull;
        q->last_pump_100ns = tt_qpc_fast_100ns();
        /* (no pin: the queue goes with its thread, tt_user_thread_exit, unless a window of it is left, and every window
         * pins its thread. A late tt_thread_wake(q->owner) by a queue_ref holder of a retired queue lands on
         * type-stable tt_thread memory, process.cpp tt_thread_unref. Lookups of another thread's queue name a thread
         * that is pinned (a window's, a SendMessage sender's) or referenced (PostThreadMessageW).) */
        if (!__sync_bool_compare_and_swap(&t->msgq, NULL, q)) free(q);
        else __atomic_add_fetch(&queues_live, 1, __ATOMIC_RELAXED);
    }
    return __atomic_load_n(&t->msgq, __ATOMIC_SEQ_CST);   /* after queue_ref's q_lookups count */
}
/* Another thread's queue, held while in use: the thread may end meanwhile and retire its queue
 * (tt_user_thread_exit), which is freed only once no lookup is in progress and nobody holds it, a
 * quiescence proof instead of the 2 s wall-time grace (review 99 L1: a poster suspended between the
 * lookup and the lock for longer wrote into freed memory). q_lookups covers the few instructions
 * between loading t->msgq and counting a user. An ended thread's queue is dead_queue: the
 * lookup never makes one for it (a SendMessageCallback reply or a post racing the end of a thread
 * that never had a queue allocated ~240 KB nothing freed). */
int tt_user32::q_lookups __attribute__((aligned(64)));   /* its own cache line: every poster to another thread writes it */
static char q_lookups_pad[64 - sizeof(int)] __attribute__((unused));

DWORD tt_user32::msg_time(void) { return (DWORD)tt_tick_ms(); }   /* GetTickCount's clock */
/* GetLastInputInfo: the tick count of the session's last keyboard or mouse input (Wayland events, SendInput, the
 * compositor's idle notifier when it has one: ext_idle_notifier_v1, wayland.cpp), kept in a word every Titania
 * process of the user maps (/dev/shm/titania-<uid>-input; this process's own word without it). A process start
 * counts as input (someone started it): a program launched from a native window long after the last input to a
 * Titania window must not see hours of idle at its first call (bug). The word is
 * in CLOCK_BOOTTIME milliseconds without the test offsets of tt_tick_ms (TITANIA_TICK_START_MS, ...), which
 * differ between processes; a reader adds its own. */
static uint64_t input_clock_ms(void) { struct timespec ts; clock_gettime(CLOCK_BOOTTIME, &ts); return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000; }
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
uint32_t tt_user32::qs_report(uint16_t qs)
{
    if (!(qs & QS_INTERNAL_)) return qs;
    return QS_INTERNAL_ | ((qs & QS_KEY_) ? (uint32_t)QS_KEY_ : (uint32_t)QS_POSTED_);
}
/* key input an input-ordered internal message must not overtake: queued key input, and the key
 * messages posted for the input method (tt_post_ime_keys_then_call) */
bool tt_user32::key_class(uint16_t qs, UINT msg)
{
    if (qs & QS_INTERNAL_) return false;
    if (qs & QS_POSTED_) return msg >= 0x0100 && msg <= 0x0109;   /* WM_KEYFIRST..WM_KEYLAST */
    return (qs & QS_KEY_) != 0;
}
bool tt_user32::queue_post(tt_thread *t, HWND h, UINT m, WPARAM w, LPARAM l, bool hw, uint16_t qs, uint64_t xc, uint32_t pointer_frame_id, uint16_t input_src)
{
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return false;   /* the thread ended */
    if (!qs) qs = m == TT_WM_CONFIGURE || m == TT_WM_CALL ? QS_INTERNAL_ : m == 0x0312 /* WM_HOTKEY */ ? QS_POSTED_ | QS_HOTKEY_ : QS_POSTED_;
    /* `changed` is set only once the entry is in: a PeekMessage that clears it afterwards finds the
     * entry (bug: set first, a PeekMessage in between cleared it, missed the entry, and a following
     * MsgWaitForMultipleObjects slept through the message) */
    pthread_mutex_lock(&q->lock);
    /* Coalesce hardware WM_MOUSEMOVE in O(1) via cached q->coalesce_mm_idx (updating in place
     * without scanning or shifting queued QS_RAWINPUT_ entries), and coalesce WM_MOUSEWHEEL /
     * WM_MOUSEHWHEEL in place across skippable entries (QS_RAWINPUT_, QS_INTERNAL_, non-input
     * QS_POSTED_) while stopping at button/key/touch/pointer/move barriers.
     * A program's posted WM_MOUSEMOVE/wheel messages (QS_POSTED_) stay apart (topic 83). */
    if (q->tail != q->head && m == WM_MOUSEMOVE && qs == QS_MOUSEMOVE_) {
        int idx = q->coalesce_mm_idx;
        if (idx >= 0) {
            if (q->ring[idx].hwnd == h && q->hw[idx] == hw) {
                q->ring[idx] = (MSG){ h, m, w, l, msg_time(), cursor_pos_get() };
                q->hw[idx] = hw;
                q->qs[idx] = qs;
                q->xc[idx] = xc;
                q->pointer_frame_id[idx] = pointer_frame_id;
                q->extra[idx] = in_send_input ? (LPARAM)injected_extra : 0;
                q->input_src[idx] = input_src;
                uint32_t bit = qs_report(qs);
                uint32_t prev_changed = __atomic_fetch_or(&q->changed, bit, __ATOMIC_RELEASE);
                pthread_mutex_unlock(&q->lock);
                if (!(prev_changed & bit))
                    tt_thread_wake_msg(t);
                return true;
            }
            q->coalesce_mm_idx = -1;
        }
    } else if (q->tail != q->head && (m == WM_MOUSEWHEEL || m == WM_MOUSEHWHEEL) && qs == QS_MOUSEBUTTON_) {
        int last = (q->tail + QMAX - 1) % QMAX;
        int match = -1;
        WPARAM merged_w = w;
        for (int i = last; ; i = (i + QMAX - 1) % QMAX) {
            const MSG &em = q->ring[i];
            uint16_t c = q->qs[i];
            if (em.message == m && c == QS_MOUSEBUTTON_) {
                if (em.hwnd == h && q->hw[i] == hw && (em.wParam & 0xFFFF) == (w & 0xFFFF)) {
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
            q->ring[match] = (MSG){ h, m, merged_w, l, msg_time(), cursor_pos_get() };
            q->hw[match] = hw;
            q->qs[match] = qs;
            q->xc[match] = xc;
            q->pointer_frame_id[match] = pointer_frame_id;
            q->extra[match] = in_send_input ? (LPARAM)injected_extra : 0;
            q->input_src[match] = input_src;
            q->coalesce_mm_idx = -1;
            uint32_t bit = qs_report(qs);
            __atomic_fetch_or(&q->changed, bit, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&q->lock);
            tt_thread_wake_msg(t);
            return true;
        }
    }
    int next = (q->tail + 1) % QMAX;
    if (next == q->head) {
        /* overflow coalescing: drop the oldest hardware WM_MOUSEMOVE to make room during input floods */
        int drop_idx = -1;
        for (int i = q->head; i != q->tail; i = (i + 1) % QMAX) {
            if (q->ring[i].message == WM_MOUSEMOVE && q->qs[i] == QS_MOUSEMOVE_) { drop_idx = i; break; }
        }
        if (drop_idx < 0) {
            pthread_mutex_unlock(&q->lock);
            TT_FIXME("message queue overflow\n");
            return false;
        }
        for (int j = drop_idx; j != q->head; ) {
            int p = (j + QMAX - 1) % QMAX;
            q->ring[j] = q->ring[p];
            q->hw[j] = q->hw[p];
            q->qs[j] = q->qs[p];
            q->xc[j] = q->xc[p];
            q->pointer_frame_id[j] = q->pointer_frame_id[p];
            q->extra[j] = q->extra[p];
            q->input_src[j] = q->input_src[p];
            j = p;
        }
        int new_head = (q->head + 1) % QMAX;
        q->coalesce_mm_idx = -1;
        __atomic_store_n(&q->head, new_head, __ATOMIC_RELEASE);
        if (qs != QS_MOUSEMOVE_) {
            bool has_mm = false;
            for (int j = new_head; j != q->tail; j = (j + 1) % QMAX)
                if (q->qs[j] & QS_MOUSEMOVE_) { has_mm = true; break; }
            if (!has_mm) __atomic_and_fetch(&q->changed, ~(uint32_t)QS_MOUSEMOVE_, __ATOMIC_ACQ_REL);
        }
    }
    int slot = q->tail;
    q->ring[slot] = (MSG){ h, m, w, l, msg_time(), cursor_pos_get() };
    q->hw[slot] = hw;
    q->qs[slot] = qs;
    if (qs & QS_INTERNAL_) __atomic_add_fetch(&q->internal_pending, 1, __ATOMIC_RELEASE);
    q->xc[slot] = xc;
    q->pointer_frame_id[slot] = pointer_frame_id;
    q->extra[slot] = (in_send_input && !(qs & (QS_POSTED_ | QS_INTERNAL_))) ? (LPARAM)injected_extra : 0;
    q->input_src[slot] = input_src;
    if (m == WM_MOUSEMOVE && qs == QS_MOUSEMOVE_) {
        q->coalesce_mm_idx = slot;
    } else {
        bool can_skip = (qs == QS_RAWINPUT_) || (qs == QS_INTERNAL_) ||
                        ((qs & QS_POSTED_) != 0 && !(qs & (QS_KEY_ | QS_MOUSEBUTTON_ | QS_MOUSEMOVE_ | QS_TOUCH_ | QS_POINTER_)));
        if (!can_skip) q->coalesce_mm_idx = -1;
    }
    __atomic_store_n(&q->tail, next, __ATOMIC_RELEASE);
    __atomic_or_fetch(&q->changed, qs_report(qs), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&q->lock);
    tt_thread_wake_msg(t);
    return true;
}

/* hardware input: its QS class by message (a program's PostMessage of the same message is a posted one) */
bool tt_user32::queue_input(tt_thread *t, HWND h, UINT m, WPARAM w, LPARAM l, bool hw, uint64_t xc, uint16_t input_src)
{
    uint16_t qs = m == 0x00FF /* WM_INPUT */ ? QS_RAWINPUT_ : (m >= 0x0100 && m <= 0x0109) ? QS_KEY_ :
                  (m == WM_MOUSEMOVE || m == 0x00A0 /* WM_NCMOUSEMOVE */) ? QS_MOUSEMOVE_ : QS_MOUSEBUTTON_;
    if (!input_src) {
        uint8_t dev = (qs == QS_KEY_) ? IMDT_KEYBOARD_ : IMDT_MOUSE_;
        uint8_t org = in_send_input ? IMO_INJECTED_ :
                      ((qs == QS_MOUSEMOVE_ && in_system_cursor_move) ? IMO_SYSTEM_ : IMO_HARDWARE_);
        input_src = input_src_pack(dev, org);
    }
    return queue_post(t, h, m, w, l, hw, qs, xc, 0, input_src);
}

/* ------------------------------------------------------------------ window table */

tt_window *tt_user32::windows[MAX_WINDOWS];
pthread_mutex_t tt_user32::win_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
static tt_class *classes;
static ATOM next_atom = 0xC000;
int64_t tt_user32::zorder_top, tt_user32::zorder_bottom;   /* window z-order keys handed out so far (under win_lock) */
HWND tt_user32::focus_hwnd, tt_user32::active_hwnd, tt_user32::capture_hwnd;
HWND tt_user32::wl_focus_hwnd;                 /* our window with the compositor's keyboard focus (tt_user_on_focus), raw_foreground */
bool tt_user32::wl_focus_seen;                 /* a focus event came: from now on the compositor decides */
int tt_user32::show_cursor_count = 0;
HCURSOR tt_user32::current_cursor = (HCURSOR)(uintptr_t)32512;
RECT tt_user32::clip_rect; bool tt_user32::clip_active;
uint8_t tt_user32::key_state[256];             /* bit 7 = down, bit 0 = toggled */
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

tt_window *(tt_window_get)(HWND h) { return window_get_inline(h); }   /* for the files outside user32_internal.h */

/* Titania's own window procedures (builtin controls) are Unicode inside, whichever API made the window */
__thread uint32_t tt_user32::thread_dpi_ctx;      /* 0: the process context (see "DPI & metrics") */
uint32_t tt_user32::proc_dpi_ctx;                 /* 0 until set (then never 0 again) */
LRESULT tt_user32::call_wndproc(tt_window *w, UINT m, WPARAM wp, LPARAM lp)
{
    if (!w || !w->proc) return 0;
    return call_proc_in_ctx(w, w->proc, w->hwnd, m, wp, lp);
}

/* ------------------------------------------------------------------ classes */

void tt_user32::class_name_from(const void *name, bool unicode, WCHAR *out)
{
    if ((uintptr_t)name < 0x10000) { char t[16]; snprintf(t, sizeof t, "#%u", (unsigned)(uintptr_t)name); for (int i = 0; i < 16; i++) out[i] = (WCHAR)t[i]; return; }
    if (unicode) { size_t n = tt_wcslen(((const WCHAR*)name)); if (n > 127) n = 127; memcpy(out, name, n * 2); out[n] = 0; }
    else { tt_acp_to_utf16(((const char*)name), -1, out, 127); out[127] = 0; }   /* the ANSI code page */
}

tt_class *tt_user32::find_class(const void *name, bool unicode)
{
    if ((uintptr_t)name < 0x10000) { for (tt_class *c = classes; c; c = c->next) if (c->atom == (ATOM)(uintptr_t)name) return c; }
    WCHAR n[128]; class_name_from(name, unicode, n);
    for (tt_class *c = classes; c; c = c->next) {
        size_t i = 0;
        while (n[i] && towlower(n[i]) == towlower(c->name[i])) i++;
        if (!n[i] && !c->name[i]) return c;
    }
    return NULL;
}

/* system classes with a real window procedure (controls.cpp), registered on first use; kind: -1 both
 * (a window takes its creating API's), else the class's fixed kind (0 ANSI, 1 Unicode) */
WNDPROC tt_system_class_proc(const WCHAR *name, int *wnd_extra, UINT *style, int *kind);
tt_class *tt_user32::find_or_system_class(const void *name, bool unicode)
{
    pthread_mutex_lock(&win_lock);
    tt_class *c = find_class(name, unicode);
    pthread_mutex_unlock(&win_lock);
    if (c || (uintptr_t)name < 0x10000) return c;
    WCHAR n[128]; class_name_from(name, unicode, n);
    int extra = 0, kind = -1; UINT style = 0;
    WNDPROC proc = tt_system_class_proc(n, &extra, &style, &kind);
    if (!proc) return NULL;
    if (is_builtin_proc((const void *)proc, tt_defdlgproc_w)) proc = pe_defproc(PE_DEFDLG_W, proc);
    WNDCLASSEXW wc = { sizeof wc, style, proc, 0, extra, NULL, NULL, NULL, NULL, NULL, n, NULL };
    register_class(&wc, true, kind < 0, kind);   /* fails harmlessly if another thread won the race */
    pthread_mutex_lock(&win_lock);
    c = find_class(n, true);
    pthread_mutex_unlock(&win_lock);
    return c;
}
/* a class procedure as a caller of kind want sees it: the system classes are both kinds (their A and W
 * procedures on Windows), an application's procedure of the other kind is a procedure handle */
static WNDPROC class_proc_for(const tt_class *c, bool want)
{
    if (!c->dual) return proc_for(c->proc, c->unicode, want);
    if (is_builtin_proc((const void *)c->proc, tt_defdlgproc_w))
        return want ? pe_defproc(PE_DEFDLG_W, (WNDPROC)tt_defdlgproc_w)
                    : pe_defproc(PE_DEFDLG_A, (WNDPROC)tt_defdlgproc_a);
    return c->proc;
}
/* dual: a system class, both kinds (set before the class can be found: review 99 L5, a window made by
 * another thread in between took the class kind instead of its creating API's) */
/* fixed: a system class's own kind (0 ANSI, 1 Unicode; -1: the procedure's) */
ATOM tt_user32::register_class(const WNDCLASSEXW *wc, bool unicode, bool dual, int fixed)
{
    /* a procedure handle (GetWindowLongPtr of the other kind) names the procedure and its kind, which is
     * the class's (review 99 M3: the handle was stored and the first message called it) */
    WNDPROC proc = wc->lpfnWndProc; bool kind = unicode;
    /* an unknown handle is refused, as SetClassLongPtr(GCLP_WNDPROC) does (review 99 N3: kept and called) */
    if (proc_is_handle((const void *)proc) && !proc_from_handle((const void *)proc, &proc, &kind)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    pthread_mutex_lock(&win_lock);
    if (find_class(wc->lpszClassName, unicode)) { pthread_mutex_unlock(&win_lock); tt_set_last_error(ERROR_CLASS_ALREADY_EXISTS); return 0; }
    tt_class *c = ((tt_class*)calloc(1, sizeof *c));
    class_name_from(wc->lpszClassName, unicode, c->name);
    c->atom = next_atom++;
    c->proc = proc; c->style = wc->style; c->cls_extra = wc->cbClsExtra; c->wnd_extra = wc->cbWndExtra;
    c->inst = wc->hInstance; c->icon = wc->hIcon; c->cursor = wc->hCursor; c->background = wc->hbrBackground; c->icon_sm = wc->hIconSm;
    c->unicode = fixed >= 0 ? fixed != 0 : kind; c->dual = dual;
    c->extra = ((uint8_t*)calloc(1, c->cls_extra + 8));
    c->next = classes; classes = c;
    pthread_mutex_unlock(&win_lock);
    return c->atom;
}
static WINAPI ATOM tt_RegisterClassExW(const WNDCLASSEXW *wc)
{
    if (!wc || !tt_mem_readable(wc, sizeof *wc)) { tt_set_last_error(wc ? 998 : ERROR_INVALID_PARAMETER); return 0; }
    WNDCLASSEXW local; memcpy(&local, wc, sizeof local);
    return register_class(&local, true);
}
static WINAPI ATOM tt_RegisterClassExA(const WNDCLASSEXW *wc)
{
    if (!wc || !tt_mem_readable(wc, sizeof *wc)) { tt_set_last_error(wc ? 998 : ERROR_INVALID_PARAMETER); return 0; }
    WNDCLASSEXW local; memcpy(&local, wc, sizeof local);
    return register_class(&local, false);
}
static WINAPI ATOM tt_RegisterClassW(const WNDCLASSW *w)
{
    if (!w || !tt_mem_readable(w, sizeof *w)) { tt_set_last_error(w ? 998 : ERROR_INVALID_PARAMETER); return 0; }
    WNDCLASSW lw; memcpy(&lw, w, sizeof lw);
    WNDCLASSEXW e = { sizeof e, lw.style, lw.lpfnWndProc, lw.cbClsExtra, lw.cbWndExtra, lw.hInstance, lw.hIcon, lw.hCursor, lw.hbrBackground, lw.lpszMenuName, lw.lpszClassName, NULL };
    return register_class(&e, true);
}
static WINAPI ATOM tt_RegisterClassA(const WNDCLASSW *w)
{
    if (!w || !tt_mem_readable(w, sizeof *w)) { tt_set_last_error(w ? 998 : ERROR_INVALID_PARAMETER); return 0; }
    WNDCLASSW lw; memcpy(&lw, w, sizeof lw);
    WNDCLASSEXW e = { sizeof e, lw.style, lw.lpfnWndProc, lw.cbClsExtra, lw.cbWndExtra, lw.hInstance, lw.hIcon, lw.hCursor, lw.hbrBackground, lw.lpszMenuName, lw.lpszClassName, NULL };
    return register_class(&e, false);
}
static WINAPI BOOL tt_UnregisterClassW(const void *n, HINSTANCE i) { (void)i; pthread_mutex_lock(&win_lock); for (tt_class **pp = &classes; *pp; pp = &(*pp)->next) if (*pp == find_class(n, true)) { *pp = (*pp)->next; break; } pthread_mutex_unlock(&win_lock); return TRUE; }
static WINAPI BOOL tt_UnregisterClassA(const void *n, HINSTANCE i) { (void)i; pthread_mutex_lock(&win_lock); tt_class *c = find_class(n, false); for (tt_class **pp = &classes; *pp; pp = &(*pp)->next) if (*pp == c) { *pp = c->next; break; } pthread_mutex_unlock(&win_lock); return TRUE; }
static WINAPI BOOL tt_GetClassInfoExW(HINSTANCE i, const void *n, WNDCLASSEXW *wc)
{
    (void)i;
    if (!wc || !tt_mem_writable(wc, sizeof *wc)) { tt_set_last_error(wc ? 998 : ERROR_INVALID_PARAMETER); return FALSE; }
    tt_class *c = find_or_system_class(n, true);
    if (!c) { tt_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; }
    WNDCLASSEXW out; memcpy(&out, wc, sizeof out);
    out.style = c->style; out.lpfnWndProc = class_proc_for(c, true); out.cbClsExtra = c->cls_extra; out.cbWndExtra = c->wnd_extra; out.hInstance = c->inst;
    out.hIcon = c->icon; out.hCursor = c->cursor; out.hbrBackground = c->background; out.lpszMenuName = NULL; out.lpszClassName = n; out.hIconSm = c->icon_sm;
    memcpy(wc, &out, sizeof out);
    return TRUE;
}
static WINAPI BOOL tt_GetClassInfoW(HINSTANCE i, const void *n, void *wcp)
{
    struct wcw { UINT style; WNDPROC proc; int cls_extra, wnd_extra; HINSTANCE inst; HICON icon; HCURSOR cursor; HBRUSH bg; LPCWSTR menu, name; };
    if (!wcp || !tt_mem_writable(wcp, sizeof(wcw))) { tt_set_last_error(wcp ? 998 : ERROR_INVALID_PARAMETER); return FALSE; }
    WNDCLASSEXW ex = {};
    if (!tt_GetClassInfoExW(i, n, &ex)) return FALSE;
    /* WNDCLASSW: WNDCLASSEXW without cbSize and hIconSm (the padding differs: copy by field) */
    wcw w = { ex.style, ex.lpfnWndProc, ex.cbClsExtra, ex.cbWndExtra, ex.hInstance, ex.hIcon, ex.hCursor, ex.hbrBackground, (LPCWSTR)ex.lpszMenuName, (LPCWSTR)ex.lpszClassName };
    memcpy(wcp, &w, sizeof w);
    return TRUE;
}
static WINAPI BOOL tt_GetClassInfoExA(HINSTANCE i, const void *n, WNDCLASSEXW *wc)
{
    (void)i;
    if (!wc || !tt_mem_writable(wc, sizeof *wc)) { tt_set_last_error(wc ? 998 : ERROR_INVALID_PARAMETER); return FALSE; }
    tt_class *c = find_or_system_class(n, false);
    if (!c) { tt_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; }
    WNDCLASSEXW out; memcpy(&out, wc, sizeof out);
    out.lpfnWndProc = class_proc_for(c, false); out.style = c->style; out.hInstance = c->inst; out.cbWndExtra = c->wnd_extra; out.hCursor = c->cursor;
    memcpy(wc, &out, sizeof out);
    return TRUE;
}
static WINAPI BOOL tt_GetClassInfoA(HINSTANCE i, const void *n, void *wcp)
{
    struct wca { UINT style; WNDPROC proc; int cls_extra, wnd_extra; HINSTANCE inst; HICON icon; HCURSOR cursor; HBRUSH bg; LPCSTR menu, name; };
    if (!wcp || !tt_mem_writable(wcp, sizeof(wca))) { tt_set_last_error(wcp ? 998 : ERROR_INVALID_PARAMETER); return FALSE; }
    tt_class *c = find_or_system_class(n, false);
    if (!c) { tt_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; }
    (void)i;
    wca w = { c->style, class_proc_for(c, false), c->cls_extra, c->wnd_extra, c->inst, c->icon, c->cursor, c->background, NULL, (LPCSTR)n };
    memcpy(wcp, &w, sizeof w);
    return TRUE;
}
/* another process's window: its owner says (bug: 0 without an error for any window not of this process) */
static int foreign_class_name(HWND h, void *buf, int n, bool ansi)
{
    std::vector<WCHAR> c;
    if (!foreign_strings(h, &c, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (n <= 0 || !buf) return 0;
    return text_back(c.data(), (int)c.size() - 1, buf, n, ansi, true);
}
WINAPI int tt_user32::tt_GetClassNameW(HWND h, LPWSTR buf, int n)
{
    tt_window *w = tt_window_get(h);
    if (!w) return foreign_class_name(h, buf, n, false);
    if (n <= 0) return 0;
    int l = (int)tt_wcslen(w->cls->name); if (l >= n) l = n - 1;
    if (!buf || !tt_mem_writable(buf, (size_t)(l + 1) * 2)) { tt_set_last_error(buf ? 998 : ERROR_INVALID_PARAMETER); return 0; }
    WCHAR z = 0;
    memcpy(buf, w->cls->name, (size_t)l * 2);
    memcpy((char *)buf + (size_t)l * 2, &z, 2);
    return l;
}
WINAPI int tt_user32::tt_GetClassNameA(HWND h, LPSTR buf, int n)
{
    tt_window *w = tt_window_get(h);
    if (!w) return foreign_class_name(h, buf, n, true);
    if (n <= 0) return 0;
    int l = tt_utf16_to_acp(w->cls->name, -1, NULL, 0) - 1; if (l < 0) l = 0; if (l >= n) l = n - 1;
    if (!buf || !tt_mem_writable(buf, (size_t)(l + 1))) { tt_set_last_error(buf ? 998 : ERROR_INVALID_PARAMETER); return 0; }
    char *s = tt_w2acp(w->cls->name, -1);
    memcpy(buf, s, (size_t)l); buf[l] = 0; free(s);
    return l;
}
/* Get/SetClassLong(Ptr): the GCL_/GCLP_ fields and the class extra bytes (bug: the extra bytes and
 * several fields read 0 and writes were dropped; bad handles did not set an error). `size` is
 * 4 for the Long forms, pointer-sized for the Ptr forms. */
static bool class_field(HWND h, int idx, int size, tt_window **out)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
    if (idx >= 0 && (int64_t)idx + (int64_t)size > (int64_t)w->cls->cls_extra) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return false; }
    *out = w;
    return true;
}
static ULONG_PTR get_class_long(HWND h, int idx, int size, bool unicode = true)
{
    tt_window *w;
    if (!class_field(h, idx, size, &w)) return 0;
    tt_class *c = w->cls;
    if (idx >= 0) { ULONG_PTR v = 0; memcpy(&v, c->extra + idx, size); return v; }
    switch (idx) {
    case -12: return (ULONG_PTR)c->cursor;       /* GCLP_HCURSOR */
    case -14: return (ULONG_PTR)c->icon;         /* GCLP_HICON */
    case -34: return (ULONG_PTR)c->icon_sm;      /* GCLP_HICONSM */
    case -10: return (ULONG_PTR)c->background;   /* GCLP_HBRBACKGROUND */
    case -26: return c->style;                   /* GCL_STYLE */
    case -24: return (ULONG_PTR)class_proc_for(c, unicode);   /* GCLP_WNDPROC: a handle for the other kind */
    case -16: return (ULONG_PTR)c->inst;         /* GCLP_HMODULE */
    case -18: return (ULONG_PTR)c->wnd_extra;    /* GCL_CBWNDEXTRA */
    case -20: return (ULONG_PTR)c->cls_extra;    /* GCL_CBCLSEXTRA */
    case -32: return c->atom;                    /* GCW_ATOM */
    case -8: return 0;                           /* GCLP_MENUNAME: not kept */
    default: tt_set_last_error(1413); return 0;
    }
}
static ULONG_PTR set_class_long(HWND h, int idx, LONG_PTR v, int size, bool unicode = true)
{
    tt_window *w;
    if (!class_field(h, idx, size, &w)) return 0;
    ULONG_PTR o = get_class_long(h, idx, size, unicode);
    tt_class *c = w->cls;
    if (idx >= 0) { memcpy(c->extra + idx, &v, size); return o; }
    switch (idx) {
    case -12: c->cursor = (HCURSOR)v; break;
    case -14: c->icon = (HICON)v; tt_wlhints_class_icon(c); break;
    case -34: c->icon_sm = (HICON)v; tt_wlhints_class_icon(c); break;
    case -10: c->background = (HBRUSH)v; break;
    case -26: c->style = (UINT)v; break;
    case -24: {   /* GCLP_WNDPROC: a procedure handle names its procedure and kind (review 99 M3: stored as is) */
        WNDPROC p = (WNDPROC)v; bool k = unicode;
        if (proc_is_handle((const void *)p) && !proc_from_handle((const void *)p, &p, &k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        pthread_mutex_lock(&win_lock);
        c->proc = p; c->unicode = k; c->dual = false;   /* an application's procedure: one kind */
        pthread_mutex_unlock(&win_lock);
        break;
    }
    case -16: c->inst = (HINSTANCE)v; break;
    case -8: break;
    default: tt_set_last_error(1413); return 0;   /* GCL_CBWNDEXTRA etc. cannot be set */
    }
    return o;
}
static WINAPI ULONG_PTR tt_GetClassLongPtrW(HWND h, int idx) { return get_class_long(h, idx, sizeof(ULONG_PTR)); }
static WINAPI ULONG_PTR tt_GetClassLongPtrA(HWND h, int idx) { return get_class_long(h, idx, sizeof(ULONG_PTR), false); }
/* the A class functions (ansi_compat.cpp, mmio.cpp) for GCLP_WNDPROC */
ULONG_PTR tt_class_proc_get(HWND h, int size, bool unicode) { return get_class_long(h, -24, size, unicode); }
ULONG_PTR tt_class_proc_set(HWND h, LONG_PTR v, int size, bool unicode) { return set_class_long(h, -24, v, size, unicode); }
static WINAPI ULONG_PTR tt_SetClassLongPtrW(HWND h, int idx, LONG_PTR v) { return set_class_long(h, idx, v, sizeof(ULONG_PTR)); }
static WINAPI DWORD tt_GetClassLongW(HWND h, int idx) { return (DWORD)get_class_long(h, idx, 4); }
static WINAPI DWORD tt_SetClassLongW(HWND h, int idx, LONG v) { return (DWORD)set_class_long(h, idx, v, 4); }
static WINAPI WORD tt_GetClassWord(HWND h, int idx) { return (WORD)get_class_long(h, idx, 2); }
static WINAPI WORD tt_SetClassWord(HWND h, int idx, WORD v) { if (idx < 0) { tt_set_last_error(1413); return 0; } return (WORD)set_class_long(h, idx, v, 2); }

/* ------------------------------------------------------------------ monitors */

int tt_user32::monitor_w(tt_monitor *m) { int w = __atomic_load_n(&m->emu_w, __ATOMIC_RELAXED); return w ? w : (proc_dpi_aware() ? m->native_w : m->logical_w); }
int tt_user32::monitor_h(tt_monitor *m) { int h = __atomic_load_n(&m->emu_h, __ATOMIC_RELAXED); return h ? h : (proc_dpi_aware() ? m->native_h : m->logical_h); }
void tt_user_monitor_size(int mon, int *w, int *h) { tt_monitor *m = tt_wl_monitor(mon); *w = monitor_w(m); *h = monitor_h(m); }
RECT tt_user32::monitor_rect(int i)
{
    tt_monitor *m = tt_wl_monitor(i), *p = tt_wl_monitor(0);
    double s = proc_dpi_aware() ? m->scale : 1.0;
    /* Windows guarantees the primary monitor's origin is (0,0): translate the desktop */
    int x = (int)lround((m->x - p->x) * s), y = (int)lround((m->y - p->y) * s);
    return (RECT){ x, y, x + monitor_w(m), y + monitor_h(m) };
}
/* src/amd_gpu.cpp: a monitor's desktop rectangle as GetMonitorInfo reports it to this process */
RECT tt_user_monitor_rect(int i) { return monitor_rect(i); }
int tt_user32::monitor_index(HMONITOR h) { uintptr_t v = (uintptr_t)h; return (v >= 0x6D000 && v < 0x6D000 + 16) ? (int)(v - 0x6D000) : -1; }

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

/* ------------------------------------------------------------------ geometry helpers */

/* The frame outside the area Titania draws. Toplevels: the compositor draws caption and borders
 * (server-side decorations), so this is not part of their Wayland surface. Children: the frame
 * user32 draws itself in WM_NCPAINT (nonclient.cpp), sized as Windows sizes it. */
void tt_user32::frame_insets(DWORD style, DWORD exstyle, RECT *ins, bool child)
{
    memset(ins, 0, sizeof *ins);
    int b = 0, cap = 0;
    if (child) {
        if (style & WS_THICKFRAME) b = 8;
        else if ((exstyle & 0x1 /* WS_EX_DLGMODALFRAME */) || (style & WS_DLGFRAME)) b = 3;
        else if (style & WS_BORDER) b = 1;
        if (exstyle & 0x20000 /* WS_EX_STATICEDGE */) b += 1;
        if ((style & WS_CAPTION) == WS_CAPTION) cap = (exstyle & 0x80 /* WS_EX_TOOLWINDOW */) ? 17 : 23;
    } else {
        if ((style & WS_CAPTION) == WS_CAPTION) cap = 23;
        if (style & WS_THICKFRAME) b = 8; else if (style & (WS_BORDER | WS_DLGFRAME)) b = 3;
    }
    ins->left = b; ins->right = b; ins->top = b + cap; ins->bottom = b;
}
/* a window's frame: an embedded popup (review R1) has a child's */
void tt_user32::frame_insets(DWORD style, DWORD exstyle, RECT *ins) { frame_insets(style, exstyle, ins, tt_is_child_style(style)); }
void tt_user32::frame_insets(const tt_window *w, RECT *ins) { frame_insets(w->style, w->exstyle, ins, tt_is_child(w)); }

/* DefWindowProc's WM_NCCALCSIZE: window rectangle in, client rectangle out (both in the parent's
 * coordinates). Inside the frame come the menu bar, the client edge and the scroll bars. */
void tt_user32::nc_calc(tt_window *w, DWORD style, DWORD ex, RECT *r)
{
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
    if ((style & WS_HSCROLL) && r->bottom - r->top >= 17) r->bottom -= 17;
}

void tt_nc_layout(tt_window *w, tt_nc_parts *p)
{
    memset(p, 0, sizeof *p);
    int ww = w->rect.right - w->rect.left, hh = w->rect.bottom - w->rect.top;
    RECT ins; frame_insets(w, &ins);
    if (w->fullscreen || w->custom_frame) memset(&ins, 0, sizeof ins);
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
    if ((w->style & WS_HSCROLL) && r.bottom - r.top >= 17) {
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
    if (w->fullscreen || w->custom_frame || (tt_is_child(w))) memset(&ins, 0, sizeof ins);
    int ww = w->rect.right - w->rect.left, hh = w->rect.bottom - w->rect.top;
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
    RECT r = w->rect;
    if (ask && !w->destroyed) {
        if (use_params) {
            RECT prev_r = old_rect ? *old_rect : w->rect;
            RECT prev_c = old_client ? *old_client : w->client;
            WINDOWPOS local_wp;
            if (wp) local_wp = *wp;
            else local_wp = { w->hwnd, NULL, w->rect.left, w->rect.top,
                              w->rect.right - w->rect.left, w->rect.bottom - w->rect.top,
                              SWP_NOZORDER | SWP_NOACTIVATE };
            NCCALCSIZE_PARAMS_ p = {
                { r, prev_r, { prev_r.left + prev_c.left, prev_r.top + prev_c.top,
                               prev_r.left + prev_c.right, prev_r.top + prev_c.bottom } },
                &local_wp
            };
            send_message(w->hwnd, WM_NCCALCSIZE, TRUE, (LPARAM)&p);
            r = p.rgrc[0];
        } else {
            send_message(w->hwnd, WM_NCCALCSIZE, FALSE, (LPARAM)&r);
        }
    } else nc_calc(w, w->style, w->exstyle, &r);
    if (w->destroyed) return;
    if (!ask || tt_is_child(w) || w->fullscreen) {
        w->custom_frame = false;
    } else {
        RECT ins; frame_insets(w, &ins);
        LONG ww = w->rect.right - w->rect.left, hh = w->rect.bottom - w->rect.top;
        bool has_h = (ins.left > 0 || ins.right > 0) && ww >= ins.left + ins.right;
        bool has_v = (ins.top > 0 || ins.bottom > 0) && hh >= ins.top + ins.bottom;
        if (!ins.left && !ins.top && !ins.right && !ins.bottom) {
            w->custom_frame = false;
        } else if (has_h || has_v) {
            bool custom = false;
            if (has_v && ((ins.top > 0 && r.top - w->rect.top < ins.top) ||
                          (ins.bottom > 0 && w->rect.bottom - r.bottom < ins.bottom)))
                custom = true;
            if (has_h && ((ins.left > 0 && r.left - w->rect.left < ins.left) ||
                          (ins.right > 0 && w->rect.right - r.right < ins.right)))
                custom = true;
            w->custom_frame = custom;
        }
    }
    RECT s = surface_of(w);
    w->client.left = r.left - w->rect.left; w->client.top = r.top - w->rect.top;
    w->client.right = r.right - w->rect.left; w->client.bottom = r.bottom - w->rect.top;
    if (w->client.left < s.left) w->client.left = s.left;
    if (w->client.top < s.top) w->client.top = s.top;
    if (w->client.right > s.right) w->client.right = s.right;
    if (w->client.bottom > s.bottom) w->client.bottom = s.bottom;
    if (w->client.right < w->client.left) w->client.right = w->client.left;
    if (w->client.bottom < w->client.top) w->client.bottom = w->client.top;
}

/* A borderless window covering a whole monitor is treated as fullscreen (what Windows' DWM
 * calls fullscreen optimizations; DXVK/VKD3D's exclusive fullscreen ends up here too). */
static bool covers_monitor(tt_window *w, int *mon)
{
    if (tt_is_child(w)) return false;
    if ((w->style & WS_CAPTION) == WS_CAPTION || (w->style & WS_THICKFRAME)) return false;
    int i = monitor_from_rect(&w->rect);
    RECT m = monitor_rect(i);
    *mon = i;
    return w->rect.left <= m.left && w->rect.top <= m.top && w->rect.right >= m.right && w->rect.bottom >= m.bottom;
}

bool tt_user32::sync_backend(tt_window *w)
{
    if (!w->wl) return false;
    if (w->wl_popup) { tt_wl_popup_update(w->wl); return false; }   /* placed relative to its parent surface */
    int mon = 0;
    bool fs = covers_monitor(w, &mon);
    bool client_changed = false;
    if (fs != w->fullscreen || (fs && mon != w->fs_monitor)) {
        RECT old_client = w->client;
        w->fullscreen = fs; w->fs_monitor = mon;
        update_client(w, true, true, &w->rect, &old_client, nullptr);
        if (memcmp(&old_client, &w->client, sizeof old_client) != 0) {
            w->frame_dirty = true;
            client_changed = true;
        }
        w->fs_pending = true;
        w->fs_req = tt_wl_set_fullscreen(w->wl, fs, mon);
    }
    tt_wl_set_decorated(w->wl, tt_window_wants_ssd(w));
    RECT sr = surface_of(w);
    tt_wl_set_app_size(w->wl, sr.right - sr.left, sr.bottom - sr.top, (w->style & WS_THICKFRAME) || fs);
    tt_wl_set_content_offset(w->wl, w->client.left - sr.left, w->client.top - sr.top);
    return client_changed;
}

/* ------------------------------------------------------------------ CreateWindow */

void tt_user32::send_size_move(tt_window *w)
{
    w->frame_dirty = false;
    LONG cw = w->client.right - w->client.left, ch = w->client.bottom - w->client.top;
    if (__builtin_expect(tt_debug > 1, 0) && !tt_is_child(w) && !w->message_only) {
        static unsigned n;
        if (__atomic_load_n(&n, __ATOMIC_RELAXED) < 128 && __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED) <= 128)
            tt_log("user32: send_size_move hwnd=%p rect=%ld,%ld-%ld,%ld client=%ldx%ld style=%#x min=%d max=%d\n",
                   w->hwnd, (long)w->rect.left, (long)w->rect.top, (long)w->rect.right, (long)w->rect.bottom,
                   (long)cw, (long)ch, (unsigned)w->style, (int)w->minimized, (int)w->maximized);
    }
    WINDOWPOS wp = { w->hwnd, NULL, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top, 0 };
    call_wndproc(w, WM_WINDOWPOSCHANGED, 0, (LPARAM)&wp);
    /* a minimized window's client area is empty on Windows: SIZE_MINIMIZED carries 0x0 */
    call_wndproc(w, WM_SIZE, w->minimized ? 1 : w->maximized ? 2 : 0, w->minimized ? 0 : (LPARAM)((ch << 16) | (cw & 0xFFFF)));
    call_wndproc(w, WM_MOVE, 0, (LPARAM)(((w->rect.top + w->client.top) << 16) | ((w->rect.left + w->client.left) & 0xFFFF)));
}


typedef LRESULT (WINAPI *HOOKPROC_)(int, WPARAM, LPARAM);
/* ------------------------------------------------------------------ window hooks
 * SetWindowsHookEx chains, newest first, filtered by thread (tid 0: every thread of the process).
 * Called today: WH_CBT (HCBT_CREATEWND before WM_NCCREATE - MFC attaches and subclasses its CWnd
 * there - and HCBT_DESTROYWND). Other types are recorded so CallNextHookEx/Unhook work. */
struct tt_hook { int id; HOOKPROC_ fn; DWORD tid; bool dead; tt_hook *next; };
static tt_hook *hook_list;
static pthread_mutex_t hook_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int hook_depth[16];
static tt_hook *hook_next(tt_hook *from, int id, DWORD tid)
{
    for (tt_hook *h = from; h; h = h->next) if (!h->dead && h->id == id && (!h->tid || h->tid == tid)) return h;
    return NULL;
}
LRESULT tt_user32::call_hooks(int id, int code, WPARAM wp, LPARAM lp)
{
    /* Allow nested hook calls up to Windows' recursion cap (~25) so modal loops opened from a hook still filter. */
    constexpr int HOOK_MAX_DEPTH = 25;
    if (!__atomic_load_n(&hook_list, __ATOMIC_ACQUIRE) || id < -1 || id > 14 || hook_depth[id + 1] >= HOOK_MAX_DEPTH) return 0;
    DWORD tid = (DWORD)tt_ensure_thread()->tid;
    pthread_mutex_lock(&hook_lock);
    tt_hook *h = hook_next(hook_list, id, tid);
    pthread_mutex_unlock(&hook_lock);
    if (!h) return 0;
    hook_depth[id + 1]++;
    LRESULT r = h->fn(code, wp, lp);
    hook_depth[id + 1]--;
    return r;
}
static WINAPI HANDLE tt_SetWindowsHookExW(int id, void *fn, HINSTANCE m, DWORD tid)
{
    (void)m;
    if (!fn || id < -1 || id > 14) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    tt_hook *h = (tt_hook *)calloc(1, sizeof *h);
    h->id = id; h->fn = (HOOKPROC_)fn; h->tid = tid;
    pthread_mutex_lock(&hook_lock);
    h->next = hook_list;
    __atomic_store_n(&hook_list, h, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&hook_lock);
    TT_TRACE("SetWindowsHookEx(%d, tid %u) -> %p\n", id, tid, (void *)h);
    return (HANDLE)h;
}
static WINAPI HANDLE tt_SetWindowsHookExA(int id, void *fn, HINSTANCE m, DWORD tid) { return tt_SetWindowsHookExW(id, fn, m, tid); }
static WINAPI HANDLE tt_SetWindowsHookExAW(int id, void *fn, HINSTANCE m, DWORD tid, DWORD flags) { (void)flags; return tt_SetWindowsHookExW(id, fn, m, tid); }
/* unhooked entries stay in the list (marked dead): a chain may be running on another thread */
static WINAPI BOOL tt_UnhookWindowsHookEx(HANDLE hh)
{
    pthread_mutex_lock(&hook_lock);
    for (tt_hook *h = hook_list; h; h = h->next) if (h == (tt_hook *)hh && !h->dead) { h->dead = true; pthread_mutex_unlock(&hook_lock); return TRUE; }
    pthread_mutex_unlock(&hook_lock);
    tt_set_last_error(1404 /* ERROR_INVALID_HOOK_HANDLE */);
    return FALSE;
}
static WINAPI LRESULT tt_CallNextHookEx(HANDLE hh, int c, WPARAM w, LPARAM l)
{
    tt_hook *cur = (tt_hook *)hh, *n = NULL;
    DWORD tid = (DWORD)tt_ensure_thread()->tid;
    pthread_mutex_lock(&hook_lock);
    for (tt_hook *h = hook_list; h; h = h->next) if (h == cur) { n = hook_next(h->next, h->id, tid); break; }
    pthread_mutex_unlock(&hook_lock);
    return n ? n->fn(c, w, l) : 0;
}

/* CallMsgFilter / NtUserCallMsgFilter: WH_SYSMSGFILTER hooks, then (if they return 0) WH_MSGFILTER ones; TRUE when a
 * hook returned non-zero. With no such hook returns FALSE without reading `msg`. A message number above WM_MAXIMUM
 * (0x1FFFF) is ERROR_INVALID_PARAMETER, and hooks get a copy; user32!CallMsgFilter(A/W) leaves caller's `*msg`
 * untouched, while win32u!NtUserCallMsgFilter writes hook modifications back to `*msg`. */
static BOOL call_msg_filter(MSG *msg, int code, bool write_back)
{
    if (!__atomic_load_n(&hook_list, __ATOMIC_ACQUIRE)) return FALSE;
    DWORD tid = (DWORD)tt_ensure_thread()->tid;
    pthread_mutex_lock(&hook_lock);
    bool hooked = hook_next(hook_list, 6 /* WH_SYSMSGFILTER */, tid) || hook_next(hook_list, -1 /* WH_MSGFILTER */, tid);
    pthread_mutex_unlock(&hook_lock);
    if (!hooked) return FALSE;
    if (!msg) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(msg, sizeof *msg) || (write_back && !tt_mem_writable(msg, sizeof *msg))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    MSG copy;
    memcpy(&copy, msg, sizeof copy);
    if (copy.message & ~0x1FFFFu /* WM_MAXIMUM */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BOOL r = tt_user32::call_hooks(6, code, 0, (LPARAM)&copy) != 0 ||
             tt_user32::call_hooks(-1, code, 0, (LPARAM)&copy) != 0;
    if (write_back) memcpy(msg, &copy, sizeof copy);
    return r;
}
extern "C" WINAPI BOOL tt_NtUserCallMsgFilter(void *msg, int code) { return call_msg_filter((MSG *)msg, code, true); }
static WINAPI BOOL tt_CallMsgFilterW(MSG *msg, int code) { return call_msg_filter(msg, code, false); }
static WINAPI BOOL tt_CallMsgFilterA(MSG *msg, int code) { return call_msg_filter(msg, code, false); }
static WINAPI BOOL tt_CallMsgFilter(MSG *msg, int code) { return call_msg_filter(msg, code, false); }

TT_EXPORTS("user32", user32, TT_X(RegisterClassExW), TT_X(RegisterClassExA), TT_X(RegisterClassW), TT_X(RegisterClassA), TT_X(UnregisterClassW),
    TT_X(UnregisterClassA), TT_X(GetClassInfoExW), TT_X(GetClassInfoW), TT_X(GetClassInfoExA), TT_X(GetClassNameW), TT_X(GetClassNameA),
    TT_X(GetClassLongPtrW), TT_X(SetClassLongPtrW), TT_X(GetClassLongW), TT_X(SetClassLongW), TT_X(GetClassWord), TT_X(SetClassWord),
    TT_X(GetClassLongPtrA), TT_X(GetClassInfoA), TT_X(SetWindowsHookExW), TT_X(SetWindowsHookExAW), TT_X(SetWindowsHookExA), TT_X(UnhookWindowsHookEx), TT_X(CallNextHookEx),
    TT_X(CallMsgFilterW), TT_X(CallMsgFilterA), TT_X(CallMsgFilter))
