/*
 * user32: window classes, windows, message queues, input, monitors and display modes.
 * Windows are owned by the creating thread; Wayland events arrive on the backend thread and
 * are posted into the owner's queue, so WndProcs always run on the right thread.
 */
#include "user.h"
#include "xwindow.h"
#include "joystick.h"
#include "display.h"
#include "kbdlayout.h"
#include <unistd.h>
#include <time.h>
#include <math.h>
#include <errno.h>
#include <wctype.h>
#include <ctype.h>
#include <array>
#include <sys/syscall.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <poll.h>
#include <algorithm>
#include <vector>

/* messages */
#define WM_NULL 0x0000
#define WM_CREATE 0x0001
#define WM_DESTROY 0x0002
#define WM_MOVE 0x0003
#define WM_SIZE 0x0005
#define WM_ACTIVATE 0x0006
#define WM_SETFOCUS 0x0007
#define WM_KILLFOCUS 0x0008
#define WM_SETTEXT 0x000C
#define WM_GETTEXT 0x000D
#define WM_GETTEXTLENGTH 0x000E
#define WM_PAINT 0x000F
#define WM_CLOSE 0x0010
#define WM_QUIT 0x0012
#define WM_ERASEBKGND 0x0014
#define WM_SHOWWINDOW 0x0018
#define WM_ACTIVATEAPP 0x001C
#define WM_SETCURSOR 0x0020
#define WM_GETMINMAXINFO 0x0024
#define WM_WINDOWPOSCHANGING 0x0046
#define WM_WINDOWPOSCHANGED 0x0047
#define WM_DISPLAYCHANGE 0x007E
#define WM_NCCREATE 0x0081
#define WM_NCDESTROY 0x0082
#define WM_NCCALCSIZE 0x0083
#define WM_NCHITTEST 0x0084
#define WM_NCACTIVATE 0x0086
#define WM_INPUT 0x00FF
#define WM_KEYDOWN 0x0100
#define WM_KEYUP 0x0101
#define WM_CHAR 0x0102
#define WM_SYSKEYDOWN 0x0104
#define WM_SYSKEYUP 0x0105
#define WM_SYSCHAR 0x0106
#define WM_SYSCOMMAND 0x0112
#define WM_TIMER 0x0113
#define WM_MOUSEMOVE 0x0200
#define WM_LBUTTONDOWN 0x0201
#define WM_LBUTTONUP 0x0202
#define WM_RBUTTONDOWN 0x0204
#define WM_RBUTTONUP 0x0205
#define WM_MBUTTONDOWN 0x0207
#define WM_MBUTTONUP 0x0208
#define WM_MOUSEWHEEL 0x020A
#define WM_XBUTTONDOWN 0x020B
#define WM_XBUTTONUP 0x020C
#define WM_MOUSEHWHEEL 0x020E
#define WM_MOUSELEAVE 0x02A3
#define WM_USER 0x0400
#define TT_WM_CONFIGURE 0x7F01   /* internal: apply a Wayland configure on the owner thread */
#define TT_WM_CALL 0x7F02        /* internal: wParam(lParam) on the receiving thread (tt_post_thread_call) */
#define TT_WM_SENT      0x7F02   /* internal: cross-thread SendMessage */

#define WS_CHILD 0x40000000
#define WS_VISIBLE 0x10000000
#define WS_MINIMIZE 0x20000000
#define WS_MAXIMIZE 0x01000000
#define WS_CAPTION 0x00C00000
#define WS_BORDER 0x00800000
#define WS_DLGFRAME 0x00400000
#define WS_THICKFRAME 0x00040000
#define WS_POPUP 0x80000000
#define WS_EX_TOPMOST 0x8
#define WS_EX_TOOLWINDOW 0x80
#define CW_USEDEFAULT ((int)0x80000000)
#define GWL_WNDPROC (-4)
#define GWLP_HINSTANCE (-6)
#define GWLP_HWNDPARENT (-8)
#define GWL_ID (-12)
#define GWL_STYLE (-16)
#define GWL_EXSTYLE (-20)
#define GWLP_USERDATA (-21)
#define SWP_NOSIZE 0x1
#define SWP_NOMOVE 0x2
#define SWP_NOZORDER 0x4
#define SWP_NOACTIVATE 0x10
#define SWP_FRAMECHANGED 0x20
#define SWP_SHOWWINDOW 0x40
#define SWP_HIDEWINDOW 0x80
#define SW_HIDE 0
#define SW_SHOWNORMAL 1
#define SW_SHOWMINIMIZED 2
#define SW_SHOWMAXIMIZED 3
#define SW_MINIMIZE 6
#define SW_RESTORE 9
#define PM_REMOVE 1
#define PM_NOYIELD 2
#define HWND_MESSAGE ((HWND)(LONG_PTR)-3)
#define ERROR_NOACCESS_ 998
#define MONITOR_DEFAULTTONULL 0
#define MONITOR_DEFAULTTOPRIMARY 1

#define WM_MOUSEACTIVATE_ 0x21
#define LOWORD_(x) ((WORD)((uintptr_t)(x) & 0xFFFF))
#define HIWORD_(x) ((WORD)(((uintptr_t)(x) >> 16) & 0xFFFF))
#define WS_VSCROLL 0x00200000
#define WS_HSCROLL 0x00100000
#define SWP_NOREDRAW 0x8
static int wcscmp_ci(const WCHAR *a, const WCHAR *b);
static void OffsetRect_(RECT *r, int dx, int dy);

/* ------------------------------------------------------------------ message queues */

#define QMAX 4096
typedef struct tt_timer { HWND hwnd; UINT_PTR id; UINT ms; uint64_t due; void *proc; struct tt_timer *next; } tt_timer;
/* a message sent to another thread's window. kind: SENT_WAIT (SendMessage: the sender waits for done),
 * SENT_NOTIFY (SendNotifyMessage: nobody waits), SENT_CALLBACK (SendMessageCallback: the result goes
 * back to the sender as a SENT_REPLY, whose callback runs when the sender next retrieves messages),
 * SENT_WINEVENT (a WinEvent for an out-of-context hook of the receiving thread: cb_data the hook) */
enum { SENT_WAIT, SENT_NOTIFY, SENT_CALLBACK, SENT_REPLY, SENT_WINEVENT };
/* a window of another process as XM_LIST tells it */
struct xm_win { HWND hwnd; uint32_t tid, style; HWND parent; std::vector<WCHAR> cls, text; };
typedef struct { ULONG_PTR dwData; DWORD cbData; void *lpData; } COPYDATASTRUCT_;
typedef struct { RECT rgrc[3]; void *lppos_; } NCCALCSIZE_PARAMS_;   /* lppos: a WINDOWPOS * */
typedef void (WINAPI *SENDASYNCPROC_)(HWND, UINT, ULONG_PTR, LRESULT);
/* done: 0 pending, 1 handled (result valid), 2 abandoned by a SENT_WAIT sender that stopped waiting
 * (timeout, the receiver ended): whoever moves it on second frees it; 4 dropped unhandled by the receiving
 * thread's end (its queue went): the waiter frees it. A SENT_WAIT without a sender
 * comes from another process (tt_user_xm_serve's native thread waits on `done` itself). run: an
 * operation to run on the window's thread instead of its procedure (another process's SetParent,
 * SetWindowPos, ...). Marshaled data of another process lives in the same allocation. */
typedef struct tt_sent { HWND hwnd; UINT msg; WPARAM w; LPARAM l; LRESULT result; volatile int done; tt_thread *sender; struct tt_sent *next;
                         int kind; SENDASYNCPROC_ cb; ULONG_PTR cb_data;
                         uint8_t from;   /* the sending API: 0 Titania's own (untranslated), 1 an A function, 2 a W function */
                         LRESULT (*run)(struct tt_sent *);
                         uint64_t queued_ms;   /* when it was queued (a thread whose oldest one waits 5 s is hung) */
                         uint64_t arg[2];
                         int xsock;            /* another process's SEND/CALL: its connection, + 1 (the receiving thread answers on it) */
                         uint8_t xkind; uint32_t xcap;
                         volatile uint8_t started;   /* the receiving thread runs it: a window it destroys meanwhile does not end the wait */
                         void *xbuf;           /* LB_GETTEXT / CB_GETLBTEXT of another process: the text the receiver made (malloc) */
                         void *xpend; size_t xpend_n;   /* the reply the receiving thread could not send (the socket was full): its connection thread sends it */
                       } tt_sent;
struct tt_msgq {
    pthread_mutex_t lock;
    MSG ring[QMAX];
    uint8_t hw[QMAX];          /* 1: mouse input still to be hit-tested (WM_NCHITTEST) when retrieved */
    uint16_t qs[QMAX];         /* the entry's QS_* class: posted (QS_POSTMESSAGE | QS_ALLPOSTMESSAGE) or input */
    uint64_t xc[QMAX];         /* a key-down's characters for TranslateMessage (key_chars_pack), 0: none */
    int head, tail;
    uint32_t changed;          /* QS_* bits that arrived since GetQueueStatus / PeekMessage last looked (GetQueueStatus' high word) */
    uint64_t timers_seen;      /* timers due before this time (ms) were reported in `changed` already */
    uint64_t earliest_due;     /* the soonest timer's due time (ms, ~0: none), kept under lock, read without it */
    bool quit; int quit_code;
    tt_timer *timers;
    tt_sent *sent, *sent_tail;  /* in the order sent (the tail: appending does not walk the list) */
    int wev_n;                 /* SENT_WINEVENTs among them (capped: wev_queue) */
    tt_sent *wev_loc;          /* the last LOCATIONCHANGE queued, while it waits (coalescing) */
    tt_thread *owner;
    int paint_hint;            /* set when a window of this thread may need WM_PAINT (see peek) */
    int users;                 /* other threads using it now (queue_ref): a retired queue is freed at 0 */
    int xwait_fd1;             /* eventfd + 1 (0: none yet; fd 0 is valid): wakes the thread while it waits for another process's reply */
    int xwaiting;              /* 1 while it does: queue_sent writes xwait_fd */
};

/* the queue of every thread that ended (tt_user_thread_exit): posts to it fail, nothing reads it */
static struct tt_msgq dead_queue;
static int queues_live;   /* allocated and not freed yet (a test hook reads it) */
static struct tt_msgq *queue_of(tt_thread *t)
{
    if (!__atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE)) {
        struct tt_msgq *q = ((tt_msgq*)calloc(1, sizeof *q));
        pthread_mutex_init(&q->lock, NULL);
        q->owner = t;
        q->earliest_due = ~0ull;
        /* (no pin: the queue goes with its thread, tt_user_thread_exit, unless a window of it is left, and every window
         * pins its thread. A late tt_thread_wake(q->owner) by a queue_ref holder of a retired queue lands on
         * type-stable tt_thread memory, process.cpp tt_thread_unref. Lookups of another thread's queue name a thread
         * that is pinned (a window's, a SendMessage sender's) or referenced (PostThreadMessageW).) */
        if (!__sync_bool_compare_and_swap(&t->msgq, NULL, q)) free(q);
        else __atomic_add_fetch(&queues_live, 1, __ATOMIC_RELAXED);
    }
    return __atomic_load_n(&t->msgq, __ATOMIC_SEQ_CST);   /* after queue_ref's q_lookups count */
}
static struct tt_msgq *my_queue(void) { return queue_of(tt_ensure_thread()); }
/* Another thread's queue, held while in use: the thread may end meanwhile and retire its queue
 * (tt_user_thread_exit), which is freed only once no lookup is in progress and nobody holds it, a
 * quiescence proof instead of the 2 s wall-time grace (review 99 L1: a poster suspended between the
 * lookup and the lock for longer wrote into freed memory). q_lookups covers the few instructions
 * between loading t->msgq and counting a user. An ended thread's queue is dead_queue: the
 * lookup never makes one for it (a SendMessageCallback reply or a post racing the end of a thread
 * that never had a queue allocated ~240 KB nothing freed). */
static int q_lookups __attribute__((aligned(64)));   /* its own cache line: every poster to another thread writes it */
static char q_lookups_pad[64 - sizeof(int)] __attribute__((unused));
struct queue_ref {
    struct tt_msgq *q;
    bool held;
    /* the calling thread's own queue cannot be retired while it runs: no counting (review 99 N1) */
    explicit queue_ref(tt_thread *t) : held(false)
    {
        if (tt_thread_has_teb() && tt_current() == t) { q = queue_of(t); return; }
        __atomic_add_fetch(&q_lookups, 1, __ATOMIC_SEQ_CST);
        q = queue_of(t);
        held = q != &dead_queue;
        if (held) __atomic_add_fetch(&q->users, 1, __ATOMIC_SEQ_CST);
        __atomic_sub_fetch(&q_lookups, 1, __ATOMIC_SEQ_CST);
    }
    ~queue_ref() { if (held) __atomic_sub_fetch(&q->users, 1, __ATOMIC_RELEASE); }
    queue_ref(const queue_ref &) = delete;
    queue_ref &operator=(const queue_ref &) = delete;
};

static DWORD msg_time(void) { return (DWORD)tt_tick_ms(); }   /* GetTickCount's clock */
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
static volatile uint64_t *last_input_word(void)
{
    volatile uint64_t *w = __atomic_load_n(&input_word, __ATOMIC_ACQUIRE);
    if (w) return w;
    char name[64]; snprintf(name, sizeof name, "/titania-%u-input", (unsigned)getuid());
    extern void *tt_session_page(const char *name, int *fd_out);   /* file.cpp: ours only, a whole page */
    void *p = tt_session_page(name, nullptr);
    w = p ? (volatile uint64_t *)p : &input_local;
    raise_word(w);                                          /* the process start counts as input */
    volatile uint64_t *expected = nullptr;
    if (!__atomic_compare_exchange_n(&input_word, &expected, w, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) && p) munmap(p, 4096);
    return __atomic_load_n(&input_word, __ATOMIC_ACQUIRE);
}
static void note_input(void) { raise_word(last_input_word()); }
void tt_user_note_input(void) { note_input(); }   /* wayland.cpp: the seat's idle notifier resumed */
static POINT cursor_pos;                   /* virtual cursor in screen coordinates */
static double vcur_x, vcur_y;

/* QS_* queue status bits */
enum { QS_KEY_ = 0x1, QS_MOUSEMOVE_ = 0x2, QS_MOUSEBUTTON_ = 0x4, QS_POSTMESSAGE_ = 0x8, QS_TIMER_ = 0x10, QS_PAINT_ = 0x20,
       QS_SENDMESSAGE_ = 0x40, QS_HOTKEY_ = 0x80, QS_ALLPOSTMESSAGE_ = 0x100, QS_RAWINPUT_ = 0x400, QS_TOUCH_ = 0x800,
       QS_POINTER_ = 0x1000, QS_INPUT_ = 0x1C07, QS_POSTED_ = QS_POSTMESSAGE_ | QS_ALLPOSTMESSAGE_,
       QS_INTERNAL_ = 0x2000 /* Titania's own TT_WM_* messages: no QS class of Windows' (| QS_KEY_: in the order of input) */ };
/* what an entry counts as for GetQueueStatus / GetInputState and the "new" bits: Titania's internal
 * messages are reported as the class they are retrieved with (input-ordered ones as keys, the others
 * as posted messages), so a loop gated on those functions retrieves them with PeekMessage, where
 * they run. QS_INTERNAL_ stays set: MsgWaitForMultipleObjects runs them itself. */
static uint32_t qs_report(uint16_t qs)
{
    if (!(qs & QS_INTERNAL_)) return qs;
    return QS_INTERNAL_ | ((qs & QS_KEY_) ? (uint32_t)QS_KEY_ : (uint32_t)QS_POSTED_);
}
/* key input an input-ordered internal message must not overtake: queued key input, and the key
 * messages posted for the input method (tt_post_ime_keys_then_call) */
static bool key_class(uint16_t qs, UINT msg)
{
    if (qs & QS_INTERNAL_) return false;
    if (qs & QS_POSTED_) return msg >= 0x0100 && msg <= 0x0109;   /* WM_KEYFIRST..WM_KEYLAST */
    return (qs & QS_KEY_) != 0;
}
static bool queue_post(tt_thread *t, HWND h, UINT m, WPARAM w, LPARAM l, bool hw = false, uint16_t qs = 0, uint64_t xc = 0)
{
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return false;   /* the thread ended */
    if (!qs) qs = m == TT_WM_CONFIGURE || m == TT_WM_CALL ? QS_INTERNAL_ : m == 0x0312 /* WM_HOTKEY */ ? QS_POSTED_ | QS_HOTKEY_ : QS_POSTED_;
    /* `changed` is set only once the entry is in: a PeekMessage that clears it afterwards finds the
     * entry (bug: set first, a PeekMessage in between cleared it, missed the entry, and a following
     * MsgWaitForMultipleObjects slept through the message) */
    pthread_mutex_lock(&q->lock);
    int next = (q->tail + 1) % QMAX;
    if (next == q->head) {
        /* coalesce: drop the oldest mouse move to make room (input floods) */
        pthread_mutex_unlock(&q->lock);
        TT_FIXME("message queue overflow\n");
        return false;
    }
    /* coalesce consecutive WM_MOUSEMOVE input like Windows does; a program's posted WM_MOUSEMOVEs stay
     * apart, as there (bug: they were merged too, topic 83) */
    if (m == WM_MOUSEMOVE && qs == QS_MOUSEMOVE_ && q->tail != q->head) {
        int last = (q->tail + QMAX - 1) % QMAX;
        if (q->ring[last].message == WM_MOUSEMOVE && q->ring[last].hwnd == h && q->hw[last] == hw && q->qs[last] == qs) {
            q->ring[last].wParam = w; q->ring[last].lParam = l; q->ring[last].time = msg_time(); q->ring[last].pt = cursor_pos;
            __atomic_or_fetch(&q->changed, (uint32_t)qs, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&q->lock);
            tt_thread_wake(t);
            return true;
        }
    }
    q->ring[q->tail] = (MSG){ h, m, w, l, msg_time(), cursor_pos };
    q->hw[q->tail] = hw;
    q->qs[q->tail] = qs;
    q->xc[q->tail] = xc;
    __atomic_store_n(&q->tail, next, __ATOMIC_RELEASE);
    __atomic_or_fetch(&q->changed, qs_report(qs), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&q->lock);
    tt_thread_wake(t);
    return true;
}

/* hardware input: its QS class by message (a program's PostMessage of the same message is a posted one) */
static bool queue_input(tt_thread *t, HWND h, UINT m, WPARAM w, LPARAM l, bool hw = false, uint64_t xc = 0)
{
    uint16_t qs = m == 0x00FF /* WM_INPUT */ ? QS_RAWINPUT_ : (m >= 0x0100 && m <= 0x0109) ? QS_KEY_ :
                  (m == WM_MOUSEMOVE || m == 0x00A0 /* WM_NCMOUSEMOVE */) ? QS_MOUSEMOVE_ : QS_MOUSEBUTTON_;
    return queue_post(t, h, m, w, l, hw, qs, xc);
}

/* ------------------------------------------------------------------ window table */

#define MAX_WINDOWS TT_XWIN_MAX   /* indexes of the session's HWND table (xwindow.cpp): this process's windows are filled in */
static tt_window *windows[MAX_WINDOWS];
static pthread_mutex_t win_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
static tt_class *classes;
static ATOM next_atom = 0xC000;
static int64_t zorder_top, zorder_bottom;   /* window z-order keys handed out so far (under win_lock) */
static HWND focus_hwnd, active_hwnd, capture_hwnd;
static HWND wl_focus_hwnd;                 /* our window with the compositor's keyboard focus (tt_user_on_focus), raw_foreground */
static bool wl_focus_seen;                 /* a focus event came: from now on the compositor decides */
static int show_cursor_count = 0;
static HCURSOR current_cursor = (HCURSOR)(uintptr_t)32512;
static RECT clip_rect; static bool clip_active;
static uint8_t key_state[256];             /* bit 7 = down, bit 0 = toggled */
static uint32_t current_dpi_ctx(void);
static __thread int thread_dpi_hosting;
static int proc_dpi_aware(void);   /* the process DPI awareness (0 unaware, 1 system, 2 per monitor): the coordinate space */

/* This process's live windows, in creation order: every walk over "all windows" (children, siblings,
 * paint, hit-testing) visits these, never each slot of the session's handle table (it walked all
 * 16384 slots: SetCursorPos and pointer motion spent ~20 us in window_from_point, GetWindow and every
 * WM_PAINT scan as much). The handle itself is found through its index (tt_window_get, O(1)). Links
 * change under win_lock; windows are never freed, so a walk without the lock (the paint scan) stays
 * safe: a removed window keeps its next link and is marked destroyed. */
static tt_window *win_first, *win_last;
static void win_link(tt_window *w)   /* win_lock held */
{
    w->lprev = win_last; w->lnext = NULL;
    __atomic_store_n(win_last ? &win_last->lnext : &win_first, w, __ATOMIC_RELEASE);
    win_last = w;
}
static void hotkeys_window_destroyed(HWND h);
static void win_unlink(tt_window *w)   /* win_lock held; w keeps its own next link for walks standing on it */
{
    if (w != win_first && !w->lprev) return;   /* not linked */
    __atomic_store_n(w->lprev ? &w->lprev->lnext : &win_first, w->lnext, __ATOMIC_RELEASE);
    if (w->lnext) w->lnext->lprev = w->lprev; else win_last = w->lprev;
    w->lprev = NULL;
}
#define FOR_WINDOWS(c) for (tt_window *c = __atomic_load_n(&win_first, __ATOMIC_ACQUIRE); c; c = __atomic_load_n(&c->lnext, __ATOMIC_ACQUIRE))
#define HWND_FROM_INDEX(i) ((HWND)(uintptr_t)(0x10000 + (i) * 4))   /* generation 1 */
#define DESKTOP_INDEX 4   /* GetDesktopWindow() is HWND_FROM_INDEX(4) (0x10010) everywhere: that slot never holds a window */
static int hwnd_index(HWND h) { return tt_xwin_index(h); }

tt_window *tt_window_get(HWND h)
{
    int i = hwnd_index(h);
    if (i < 0) return NULL;
    tt_window *w = windows[i];
    /* the generation must match too: a stale handle never reaches the window that reused its slot */
    return (w && !w->destroyed && (uint32_t)(uintptr_t)w->hwnd == (uint32_t)(uintptr_t)h) ? w : NULL;
}

static LRESULT call_proc_in_ctx(tt_window *w, WNDPROC p, HWND h, UINT m, WPARAM wp, LPARAM lp);
/* Titania's own window procedures (builtin controls) are Unicode inside, whichever API made the window */
extern "C" char __executable_start[], etext[];
static bool runtime_proc(const void *p) { return (const char *)p >= __executable_start && (const char *)p < etext; }
static bool is_char_msg(UINT m) { return m == WM_CHAR || m == 0x0103 /* WM_DEADCHAR */ || m == WM_SYSCHAR || m == 0x0107 /* WM_SYSDEADCHAR */; }
static __thread uint32_t thread_dpi_ctx;      /* 0: the process context (see "DPI & metrics") */
static uint32_t proc_dpi_ctx;                 /* 0 until set (then never 0 again) */
static LRESULT call_wndproc(tt_window *w, UINT m, WPARAM wp, LPARAM lp)
{
    if (!w || !w->proc) return 0;
    return call_proc_in_ctx(w, w->proc, w->hwnd, m, wp, lp);
}

/* ------------------------------------------------------------------ A/W message translation */
/* Windows translates the parameters of character and text messages whenever the API that hands a message
 * over (SendMessageA/W & co., DispatchMessageA/W, CallWindowProcA/W, CreateWindowExA/W) and the procedure
 * that gets it are not of the same kind (Wine: winproc.c WINPROC_CallProcAtoW / WtoA, message.c
 * map_wparam_AtoW / WtoA). Posted characters are queued in UTF-16; GetMessageA/PeekMessageA give them in
 * the ANSI code page, a double-byte character as two WM_CHARs. Same kinds, and every other message, go
 * through untouched (the fast path is one bit test). A UTF-8 ANSI code page keeps characters as UTF-16
 * codes (topic 67), text is still converted. The procedure's kind: the API that installed it
 * (w->proc_unicode); Titania's own control procedures take characters as UTF-16 whatever their kind,
 * text in the kind of the window (w->unicode, which their code reads). */
enum { MAP_SEND, MAP_POST, MAP_DISPATCH, MAP_CALL, MAP_DIALOG, MAP_N };
static __thread uint8_t map_lead[MAP_N];      /* per path: a DBCS lead byte waiting for its trail byte */
static __thread MSG get_trail;                /* GetMessageA/PeekMessageA: the trail byte of a double-byte WM_CHAR */
static __thread bool get_trail_set;
static constexpr bool xlate_msg_c(UINT m)
{
    switch (m) {
    case 0x0001: case 0x0081:                               /* WM_CREATE, WM_NCCREATE */
    case 0x000C: case 0x000D: case 0x000E:                  /* WM_SETTEXT, WM_GETTEXT, WM_GETTEXTLENGTH */
    case 0x001A: case 0x001B:                               /* WM_SETTINGCHANGE, WM_DEVMODECHANGE */
    case 0x002F: case 0x0120:                               /* WM_CHARTOITEM, WM_MENUCHAR */
    case 0x0102: case 0x0103: case 0x0106: case 0x0107:     /* WM_CHAR, WM_DEADCHAR, WM_SYSCHAR, WM_SYSDEADCHAR */
    case 0x0286:                                            /* WM_IME_CHAR */
    case 0x0220:                                            /* WM_MDICREATE */
    case 0x0087:                                            /* WM_GETDLGCODE: lParam's MSG may hold a character */
    case 0x00C2: case 0x00C4: case 0x00CC:                  /* EM_REPLACESEL, EM_GETLINE, EM_SETPASSWORDCHAR */
    case 0x0143: case 0x0145: case 0x0148: case 0x0149: case 0x014A: case 0x014C: case 0x014D: case 0x0158:   /* CB_ strings */
    case 0x0180: case 0x0181: case 0x0189: case 0x018A: case 0x018C: case 0x018D: case 0x018F: case 0x0196: case 0x01A2:   /* LB_ */
        return true;
    }
    return false;
}
struct xlate_bits_t { uint32_t b[0x300 / 32]; constexpr xlate_bits_t() : b() { for (UINT m = 0; m < 0x300; m++) if (xlate_msg_c(m)) b[m >> 5] |= 1u << (m & 31); } };
static constexpr xlate_bits_t xlate_bits{};
static inline bool xlate_msg(UINT m) { return m < 0x300 && ((xlate_bits.b[m >> 5] >> (m & 31)) & 1); }
static bool value_char_msg(UINT m) { return is_char_msg(m) || m == 0x0286 || m == 0x002F || m == 0x0120 || m == 0x00CC; }
static LRESULT WINAPI tt_DefWindowProcA(HWND h, UINT m, WPARAM wp, LPARAM lp);
static LRESULT WINAPI tt_DefWindowProcW(HWND h, UINT m, WPARAM wp, LPARAM lp);
extern const void *const tt_defdlgproc_a, *const tt_defdlgproc_w;            /* dialog.cpp */
extern const void *const tt_defmdichildproc_a, *const tt_defmdichildproc_w;  /* controls.cpp */
/* does procedure p of kind `unicode` take message m in UTF-16 when it runs for window w (may be NULL)?
 * An application procedure: its kind. Titania's own: the A/W default procedures take their own kind;
 * the control procedures take characters as UTF-16 and text in the window's kind (w->unicode, which
 * their code reads), whatever kind a caller takes them to be (review 99 M3: a raw control procedure
 * from GetClassLongPtr/GetClassInfo, or one set back by SetWindowLongPtrA, got text of the caller's
 * kind; DefDlgProcA/DefMDIChildProcA as class procedures got UTF-16 characters for ANSI code) */
static __attribute__((noinline)) bool runtime_takes_unicode(const tt_window *w, const void *p, bool unicode, UINT m)
{
    if (p == (const void *)tt_DefWindowProcA || p == tt_defdlgproc_a || p == tt_defmdichildproc_a) return false;
    if (p == (const void *)tt_DefWindowProcW || p == tt_defdlgproc_w || p == tt_defmdichildproc_w) return true;
    return value_char_msg(m) || m == 0x0087 /* WM_GETDLGCODE: the MSG's character */ || (w ? w->unicode : unicode);
}
static inline bool takes_unicode(const tt_window *w, const void *p, bool unicode, UINT m)
{
    return runtime_proc(p) ? runtime_takes_unicode(w, p, unicode, m) : unicode;
}
static WCHAR acp_char(const char *b, int n)
{
    WCHAR c[2] = { 0, 0 };
    return tt_acp_to_utf16(b, n, c, 2) >= 1 ? c[0] : 0;
}
static int char_acp(WCHAR c, unsigned char out[2])   /* 1 or 2 bytes */
{
    char b[8];
    int n = tt_utf16_to_acp(&c, 1, b, (int)sizeof b);
    if (n <= 0) { out[0] = '?'; return 1; }
    out[0] = (unsigned char)b[0]; out[1] = n > 1 ? (unsigned char)b[1] : 0;
    return n > 1 ? 2 : 1;
}
/* an ANSI character message's wParam in UTF-16 (map_wparam_AtoW). false: a WM_CHAR lead byte, kept for
 * the trail byte of the next one on the same path; nothing is delivered */
static bool char_atow(UINT m, WPARAM *wp, int slot)
{
    if (tt_cp_is_utf8(tt_acp)) return true;
    char ch[2];
    unsigned char lo = (unsigned char)*wp, hi = (unsigned char)(*wp >> 8);
    WCHAR c;
    if (m == WM_CHAR) {
        if (hi) { ch[0] = (char)lo; ch[1] = (char)hi; c = acp_char(ch, 2); map_lead[slot] = 0; }   /* both bytes at once: lead in the low byte */
        else if (map_lead[slot]) { ch[0] = (char)map_lead[slot]; ch[1] = (char)lo; c = acp_char(ch, 2); map_lead[slot] = 0; }
        else if (!tt_acp_lead(lo)) { ch[0] = (char)lo; c = acp_char(ch, 1); }
        else { map_lead[slot] = lo; return false; }
        *wp = c;
        return true;
    }
    if (m == 0x0286) {   /* WM_IME_CHAR: lead byte in the high byte */
        if (hi) { ch[0] = (char)hi; ch[1] = (char)lo; c = acp_char(ch, 2); } else { ch[0] = (char)lo; c = acp_char(ch, 1); }
    } else if (hi && tt_acp_lead(lo)) { ch[0] = (char)lo; ch[1] = (char)hi; c = acp_char(ch, 2); }
    else { ch[0] = (char)lo; c = acp_char(ch, 1); }
    *wp = (*wp & ~(WPARAM)0xFFFF) | c;
    return true;
}
/* a UTF-16 character message's wParam in the ANSI code page for a procedure (not WM_CHAR: that one is
 * called once per byte) */
static WPARAM char_wtoa(WPARAM wp)
{
    if (tt_cp_is_utf8(tt_acp)) return wp;
    unsigned char b[2];
    int n = char_acp((WCHAR)wp, b);
    return (wp & ~(WPARAM)0xFFFF) | (n == 2 ? (WPARAM)((b[0] << 8) | b[1]) : b[0]);
}
/* GetMessageA / PeekMessageA: a retrieved UTF-16 character in the ANSI code page; a double-byte WM_CHAR
 * gives its lead byte now and its trail byte on the next retrieval (when it was removed) */
static void msg_wtoa(MSG *m, bool remove)
{
    if (!value_char_msg(m->message) || tt_cp_is_utf8(tt_acp)) return;
    unsigned char b[2];
    if (m->message == WM_CHAR && !(m->wParam >> 16)) {
        int n = char_acp((WCHAR)m->wParam, b);
        if (n == 2 && remove) { get_trail = *m; get_trail.wParam = b[1]; get_trail_set = true; }
        m->wParam = b[0];
        return;
    }
    if (m->message == 0x0286) { m->wParam = char_wtoa(m->wParam); return; }
    int n = char_acp((WCHAR)m->wParam, b);
    m->wParam = (m->wParam & ~(WPARAM)0xFFFF) | b[0] | (n == 2 ? (WPARAM)b[1] << 8 : 0);
}
static bool hwnd_matches(HWND filter, HWND h);
/* the kept trail byte, when the call's filters let a WM_CHAR of its window through (review 99 L5: the
 * hWnd filter was ignored) */
static bool get_trail_take(MSG *m, HWND h, UINT first, UINT last, bool remove)
{
    if (!get_trail_set || !m) return false;
    if ((first || last) && (first > WM_CHAR || last < WM_CHAR)) return false;
    if (!hwnd_matches(h, get_trail.hwnd)) return false;
    *m = get_trail;
    if (remove) get_trail_set = false;
    return true;
}
/* LB_/CB_ string messages carry strings only for list boxes with strings (else item data) */
static bool lb_strings(tt_window *w, UINT m)
{
    DWORD s = w ? w->style : 0;
    if (m < 0x0180) return !(s & 0x30 /* CBS_OWNERDRAWFIXED | VARIABLE */) || (s & 0x200 /* CBS_HASSTRINGS */);
    return !(s & 0x30 /* LBS_OWNERDRAWFIXED | VARIABLE */) || (s & 0x40 /* LBS_HASSTRINGS */);
}
/* whole characters of the n-character UTF-16 string s into out (cap bytes, no NUL) */
static int w2a_cut(const WCHAR *s, int n, char *out, int cap)
{
    if (n <= 0 || cap <= 0) return 0;
    char *a = tt_w2acp(s, n);
    if (!a) return 0;
    int k = 0, len = (int)strlen(a);
    while (k < len) { int step = (int)(tt_cp_next_char(tt_acp, a + k) - (a + k)); if (step <= 0) step = 1; if (k + step > cap) break; k += step; }
    memcpy(out, a, (size_t)k); free(a);
    return k;
}
static int a2w_cut(const char *s, int n, WCHAR *out, int cap)
{
    if (n <= 0 || cap <= 0) return 0;
    WCHAR *w = tt_acp2w(s, n);
    if (!w) return 0;
    int k = (int)tt_wcslen(w); if (k > cap) k = cap;
    memcpy(out, w, (size_t)k * 2); free(w);
    return k;
}
typedef struct { void *params; HINSTANCE inst; HMENU menu; HWND parent; int cy, cx, y, x; LONG style; const void *name, *cls; DWORD ex; } xl_cs;
typedef struct { const void *cls, *title; HANDLE owner; int x, y, cx, cy; DWORD style; LPARAM lp; } xl_mdics;
/* one string of a create structure in the other kind (an atom or NULL stays); 0xFFFF + id (a resource
 * name) becomes 0xFF + id in ANSI */
static void *xl_str(const void *s, bool to_uni)
{
    if ((uintptr_t)s < 0x10000) return nullptr;
    if (to_uni) return tt_acp2w((const char *)s, -1);   /* no 0xFF form here: 1251's 0xFF is a letter (Wine: the same) */
    const WCHAR *w = (const WCHAR *)s;
    if (w[0] == 0xFFFF) { char *a = (char *)calloc(4, 1); if (a) { a[0] = (char)0xFF; a[1] = (char)w[1]; a[2] = (char)(w[1] >> 8); } return a; }
    return tt_w2acp(w, -1);
}
/* calls call(msg, wParam, lParam) (once, twice for a double-byte WM_CHAR to an ANSI procedure, or not at
 * all for a WM_CHAR lead byte) with the message in the receiver's kind (to_uni), and gives the result back
 * in the sender's */
template <class F>
static LRESULT translate(tt_window *w, UINT m, WPARAM wp, LPARAM lp, bool to_uni, int slot, F &&call)
{
    switch (m) {
    case 0x0102: case 0x0103: case 0x0106: case 0x0107: case 0x0286: case 0x002F: case 0x0120: case 0x00CC:
        if (to_uni) return char_atow(m, &wp, slot) ? call(m, wp, lp) : 0;
        if (tt_cp_is_utf8(tt_acp)) return call(m, wp, lp);
        if (m == WM_CHAR) {
            unsigned char b[2];
            int n = char_acp((WCHAR)wp, b);
            LRESULT r = call(m, b[0], lp);
            if (n == 2) r = call(m, b[1], lp);
            return r;
        }
        return call(m, char_wtoa(wp), lp);
    case 0x0087: {   /* WM_GETDLGCODE: the character in lParam's MSG in the receiver's kind (Windows, Wine; review 99 L5) */
        if (!lp || !value_char_msg(((const MSG *)lp)->message)) return call(m, wp, lp);
        MSG c = *(const MSG *)lp;
        if (to_uni) { WPARAM x = c.wParam; if (char_atow(c.message == WM_CHAR ? 0x0103 : c.message, &x, slot)) c.wParam = x; }   /* no lead byte kept */
        else if (!tt_cp_is_utf8(tt_acp)) {
            if (c.message == WM_CHAR) { unsigned char b[2]; int n = char_acp((WCHAR)c.wParam, b); c.wParam = (c.wParam & ~(WPARAM)0xFFFF) | b[0] | (n == 2 ? (WPARAM)b[1] << 8 : 0); }
            else c.wParam = char_wtoa(c.wParam);
        }
        return call(m, wp, (LPARAM)&c);
    }
    case 0x0001: case 0x0081: {   /* WM_CREATE, WM_NCCREATE */
        if (!lp) return call(m, wp, lp);
        xl_cs cs = *(const xl_cs *)lp;
        void *name = xl_str(cs.name, to_uni), *cls = xl_str(cs.cls, to_uni);
        if (name) cs.name = name;
        if (cls) cs.cls = cls;
        xl_mdics mdi;
        if (w && (w->exstyle & 0x40 /* WS_EX_MDICHILD */) && cs.params) { mdi = *(const xl_mdics *)cs.params; mdi.title = cs.name; mdi.cls = cs.cls; cs.params = &mdi; }
        LRESULT r = call(m, wp, (LPARAM)&cs);
        free(name); free(cls);
        return r;
    }
    case 0x0220: {   /* WM_MDICREATE */
        if (!lp) return call(m, wp, lp);
        xl_mdics mdi = *(const xl_mdics *)lp;
        void *title = xl_str(mdi.title, to_uni), *cls = xl_str(mdi.cls, to_uni);
        if (title) mdi.title = title;
        if (cls) mdi.cls = cls;
        LRESULT r = call(m, wp, (LPARAM)&mdi);
        free(title); free(cls);
        return r;
    }
    case 0x0143: case 0x014A: case 0x014C: case 0x014D: case 0x0158:
    case 0x0180: case 0x0181: case 0x018C: case 0x018F: case 0x01A2:
        if (!lb_strings(w, m)) return call(m, wp, lp);
        [[fallthrough]];
    case 0x000C: case 0x001A: case 0x001B: case 0x0145: case 0x018D: case 0x0196: case 0x00C2: {   /* a string in */
        if (!lp) return call(m, wp, lp);
        void *s = to_uni ? (void *)tt_acp2w((const char *)lp, -1) : (void *)tt_w2acp((const WCHAR *)lp, -1);
        if (!s) return 0;
        LRESULT r = call(m, wp, (LPARAM)s);
        free(s);
        return r;
    }
    case 0x000D: {   /* WM_GETTEXT: wParam is the buffer's size in the sender's units */
        /* the receiver's buffer: as many characters for a Unicode receiver, twice as many bytes for an ANSI
         * one (Windows and Wine: wParam * 2). A size beyond any text (GetWindowTextA(h, buf, INT_MAX)) is
         * cut to what the receiver's text needs, asked by WM_GETTEXTLENGTH, so that the size math cannot
         * wrap (review 99 M1: n * 2 + 2 wrapped to a few bytes for wParam >= 0x7FFFFFFF on i386 or
         * (WPARAM)-1 on x64, and the procedure wrote its whole text into that block) */
        size_t n = (size_t)wp;
        size_t rn = to_uni || n > 0x10000 ? n : n * 2;   /* in the receiver's units */
        if (rn > 0x10000) {
            LRESULT len = call(0x000E, 0, 0);
            size_t need = len > 0 ? (size_t)len + 1 : 1;
            if (need < rn) rn = need;
            if (rn > 0x10000000) rn = 0x10000000;
        }
        int out = n - 1 > 0x7FFFFFFE ? 0x7FFFFFFE : (int)(n - 1);   /* the sender's buffer, its NUL aside (n > 0 below) */
        void *t = calloc(rn + 1, to_uni ? 2 : 1);
        if (!t) return 0;
        LRESULT r = call(m, (WPARAM)rn, (LPARAM)t);
        if (n && lp) {
            int k = 0;
            if (r > 0) {
                if (r > (LRESULT)rn) r = (LRESULT)rn;
                if (to_uni) k = w2a_cut((const WCHAR *)t, (int)r, (char *)lp, out);
                else k = a2w_cut((const char *)t, (int)r, (WCHAR *)lp, out);
            }
            if (to_uni) ((char *)lp)[k] = 0; else ((WCHAR *)lp)[k] = 0;
            r = k;
        }
        free(t);
        return r;
    }
    case 0x000E: case 0x0149: case 0x018A: {   /* the lengths: an ANSI sender gets the length in bytes */
        LRESULT r = call(m, wp, lp);
        if (!to_uni || r <= 0 || (m != 0x000E && !lb_strings(w, m))) return r;
        UINT gm = m == 0x000E ? 0x000D : m == 0x0149 ? 0x0148 : 0x0189;
        WCHAR *t = (WCHAR *)calloc((size_t)r + 2, 2);
        if (!t) return r;
        LRESULT k = call(gm, m == 0x000E ? (WPARAM)r + 1 : wp, (LPARAM)t);
        if (k > 0) { if (k > r) k = r; t[k] = 0; char *a = tt_w2acp(t, (int)k); if (a) { r = (LRESULT)strlen(a); free(a); } }
        free(t);
        return r;
    }
    case 0x0148: case 0x0189: {   /* CB_GETLBTEXT, LB_GETTEXT: the buffer is as long as the item's text */
        if (!lp || !lb_strings(w, m)) return call(m, wp, lp);
        LRESULT len = call(m == 0x0148 ? 0x0149 : 0x018A, wp, 0);
        if (len < 0) return len;
        void *t = calloc((size_t)len * 2 + 2, 1);
        if (!t) return -1;
        LRESULT r = call(m, wp, (LPARAM)t);
        if (r >= 0) {
            if (to_uni) { char *a = tt_w2acp((const WCHAR *)t, (int)(r < len ? r : len)); if (a) { r = (LRESULT)strlen(a); memcpy((void *)lp, a, (size_t)r + 1); free(a); } }
            else { WCHAR *u = tt_acp2w((const char *)t, (int)(r < len ? r : len)); if (u) { r = (LRESULT)tt_wcslen(u); memcpy((void *)lp, u, ((size_t)r + 1) * 2); free(u); } }
        }
        free(t);
        return r;
    }
    case 0x00C4: {   /* EM_GETLINE: the first WORD of the buffer is its size in the sender's units */
        if (!lp) return call(m, wp, lp);
        WORD n = *(const WORD *)lp;
        /* an ANSI receiver: twice as many bytes, but the size is a WORD (review 99 M1: n >= 0x8000 became 0) */
        size_t cap = to_uni ? (size_t)n : (size_t)n * 2 > 0xFFFF ? 0xFFFF : (size_t)n * 2;
        void *t = calloc(cap + 2, to_uni ? 2 : 1);
        if (!t) return 0;
        *(WORD *)t = (WORD)cap;
        LRESULT r = call(m, wp, (LPARAM)t);
        if (r > 0) {
            int k = to_uni ? w2a_cut((const WCHAR *)t, (int)(r < (LRESULT)cap ? r : (LRESULT)cap), (char *)lp, n)
                           : a2w_cut((const char *)t, (int)(r < (LRESULT)cap ? r : (LRESULT)cap), (WCHAR *)lp, n);
            if (k < n) { if (to_uni) ((char *)lp)[k] = 0; else ((WCHAR *)lp)[k] = 0; }
            r = k;
        }
        free(t);
        return r;
    }
    }
    return call(m, wp, lp);
}
/* window procedure handles: GetWindowLongPtrA/W(GWLP_WNDPROC) of a procedure of the other kind gives
 * 0xFFFF0000 | index instead of the procedure (Windows and Wine do the same), and CallWindowProcA/W
 * translate through it */
#define PROC_SLOTS 4096
static struct { WNDPROC proc; bool unicode; } proc_slot[PROC_SLOTS];
static int proc_slots;
static pthread_mutex_t proc_lock = PTHREAD_MUTEX_INITIALIZER;
static inline bool proc_is_handle(const void *p) { return ((uintptr_t)p >> 16) == 0xFFFF; }
static bool proc_from_handle(const void *h, WNDPROC *p, bool *unicode)
{
    unsigned i = (unsigned)((uintptr_t)h & 0xFFFF);
    if (i >= (unsigned)__atomic_load_n(&proc_slots, __ATOMIC_ACQUIRE)) return false;
    *p = proc_slot[i].proc; *unicode = proc_slot[i].unicode;
    return true;
}
/* procedure p of kind `unicode` as a caller of kind want_unicode sees it */
static WNDPROC proc_for(WNDPROC p, bool unicode, bool want_unicode)
{
    if (!p || unicode == want_unicode) return p;
    pthread_mutex_lock(&proc_lock);
    int i = 0;
    while (i < proc_slots && !(proc_slot[i].proc == p && proc_slot[i].unicode == unicode)) i++;
    if (i == proc_slots) {
        if (i == PROC_SLOTS) { pthread_mutex_unlock(&proc_lock); return p; }   /* full (Wine: the same): the procedure itself */
        proc_slot[i].proc = p; proc_slot[i].unicode = unicode;
        __atomic_store_n(&proc_slots, i + 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&proc_lock);
    return (WNDPROC)(uintptr_t)(0xFFFF0000u | (unsigned)i);
}
/* calls window w's procedure with a message handed over by an API of kind from_unicode; the translation
 * is out of line so that the common case stays a bit test and a call */
static __attribute__((noinline)) LRESULT call_wndproc_xlate(tt_window *w, WNDPROC p, UINT m, WPARAM wp, LPARAM lp, bool to, int slot)
{
    return translate(w, m, wp, lp, to, slot, [&](UINT m2, WPARAM a, LPARAM b) { return call_proc_in_ctx(w, p, w->hwnd, m2, a, b); });
}
static inline LRESULT call_wndproc_from(tt_window *w, UINT m, WPARAM wp, LPARAM lp, bool from_unicode, int slot)
{
    if (!w || !w->proc) return 0;
    WNDPROC p = w->proc;
    if (__builtin_expect(xlate_msg(m), 0)) {
        bool to = takes_unicode(w, (const void *)p, w->proc_unicode, m);
        if (to != from_unicode) return call_wndproc_xlate(w, p, m, wp, lp, to, slot);
    }
    return call_proc_in_ctx(w, p, w->hwnd, m, wp, lp);
}

/* sent messages are handled in the order they were sent (bug: the list was a stack, so two
 * SendNotifyMessage calls arrived reversed) */
static void sent_free_unwaited(tt_sent *s);
enum { WEV_QUEUE_MAX = 1024 };
static bool queue_sent(tt_thread *t, tt_sent *s)
{
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) { if (s->kind != SENT_WAIT) sent_free_unwaited(s); return false; }   /* the thread ended (a waiting sender sees it finished and stops) */
    s->next = NULL;
    s->queued_ms = tt_tick_ms();
    tt_sent *drop = NULL;
    pthread_mutex_lock(&q->lock);
    if (s->kind == SENT_WINEVENT) {
        /* a window's LOCATIONCHANGEs for one hook while the hooking thread does not pump: the newest replaces the
         * one still waiting, if nothing was queued after it. A thread with WEV_QUEUE_MAX events waiting loses the
         * oldest (a hook thread that never pumps, e.g. one whose in-context hook hears other processes,
         * must not make the queue grow without end; Windows drops events for hung hook threads, too). */
        tt_sent *l = q->wev_loc;
        if (s->msg == 0x800B && l && l == q->sent_tail && l->hwnd == s->hwnd && l->w == s->w && l->l == s->l && l->cb_data == s->cb_data) {
            l->arg[1] = s->arg[1];
            pthread_mutex_unlock(&q->lock);
            sent_free_unwaited(s);
            return true;
        }
        if (q->wev_n >= WEV_QUEUE_MAX) {
            tt_sent **p = &q->sent;
            while (*p && (*p)->kind != SENT_WINEVENT) p = &(*p)->next;
            if (*p) {
                drop = *p; *p = drop->next;
                if (q->sent_tail == drop) { q->sent_tail = NULL; for (tt_sent *x = q->sent; x; x = x->next) q->sent_tail = x; }
                if (q->wev_loc == drop) q->wev_loc = NULL;
                q->wev_n--;
            }
        }
        q->wev_n++;
        q->wev_loc = s->msg == 0x800B ? s : NULL;
    } else q->wev_loc = NULL;
    if (q->sent_tail) q->sent_tail->next = s; else q->sent = s;
    q->sent_tail = s;
    pthread_mutex_unlock(&q->lock);
    if (drop) sent_free_unwaited(drop);
    __atomic_or_fetch(&q->changed, (uint32_t)QS_SENDMESSAGE_, __ATOMIC_RELEASE);
    tt_thread_wake(t);
    if (__atomic_load_n(&q->xwaiting, __ATOMIC_SEQ_CST)) { uint64_t one = 1; ssize_t k = write(q->xwait_fd1 - 1, &one, sizeof one); (void)k; }   /* it waits for another process */
    return true;
}
/* the receiving thread is hung (SMTO_ABORTIFHUNG, IsHungAppWindow): a message sent to it has waited 5 s */
static bool thread_hung(tt_thread *t)
{
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return false;
    pthread_mutex_lock(&q->lock);
    bool hung = q->sent && tt_tick_ms() - q->sent->queued_ms >= 5000;
    pthread_mutex_unlock(&q->lock);
    return hung;
}
/* a SENT_WAIT handled (receiver) or given up (sender): the second one frees it. Another process's
 * message is answered right here, on the receiving thread (one thread switch less on the round trip
 * than through the connection's thread): done goes 0 -> 3 (answering: the connection thread neither
 * gives up nor closes the socket meanwhile) -> 1. */
static void xm_answer(tt_sent *s);
static void sent_finish(tt_sent *s)
{
    int z = 0;
    if (!s->sender && s->xsock) {
        if (!__atomic_compare_exchange_n(&s->done, &z, 3, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { free(s->xbuf); free(s); return; }   /* abandoned */
        xm_answer(s);
        __atomic_store_n(&s->done, 1, __ATOMIC_RELEASE);
        tt_futex_wake((uint32_t *)&s->done, 1);
        return;
    }
    if (__atomic_compare_exchange_n(&s->done, &z, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (s->sender) tt_thread_wake(s->sender);
        else tt_futex_wake((uint32_t *)&s->done, 1);   /* another process's: its connection thread waits on done */
    } else free(s);   /* abandoned */
}
static bool sent_abandon(tt_sent *s)   /* false: it was handled meanwhile (the result is valid; the caller frees it) */
{
    int z = 0;
    return __atomic_compare_exchange_n(&s->done, &z, 2, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}
static void process_sent(struct tt_msgq *q);
static bool pointer_message(UINT m, WPARAM wp, LPARAM lp);
static bool xcall(HWND h, uint32_t op, uint64_t wp, uint64_t lp, uint64_t a0, uint64_t a1, LRESULT *res, bool async);
static void xchild_note(HWND parent, HWND child, bool add);
static bool xproc_send(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from, UINT flags, UINT timeout, LRESULT *res);
#define SMTO_BLOCK_ 0x1
#define SMTO_ABORTIFHUNG_ 0x2
#define SMTO_NOTIMEOUTIFNOTHUNG_ 0x8
#define SMTO_ERRORONEXIT_ 0x20
#define XM_NO_TIMEOUT 0xFFFFFFFFu
/* SendMessage(Timeout). from: 0 Titania's own callers (no translation), 1 an A function, 2 a W function
 * (A/W translation for the receiving procedure, on the receiver's thread). Another thread's window: the
 * message is queued to the owner and the sender waits, handling the messages sent to itself meanwhile
 * (Windows: two threads that send to each other do not deadlock; bug: the wait only slept). false:
 * timeout (ERROR_TIMEOUT), hung receiver, or the window or its thread went away. */
static bool send_message_ex(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from, UINT flags, UINT timeout, LRESULT *res)
{
    *res = 0;
    tt_window *w = tt_window_get(h);
    if (!w) {
        if (tt_xwin_owner(h, NULL)) return xproc_send(h, m, wp, lp, from, flags, timeout, res);
        if (from) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return false;
    }
    tt_thread *me = tt_ensure_thread();
    if (w->thread == me) {
        if (from && __builtin_expect(xlate_msg(m), 0)) *res = call_wndproc_from(w, m, wp, lp, from == 2, MAP_SEND);
        else *res = call_wndproc(w, m, wp, lp);
        return true;
    }
    if ((flags & SMTO_ABORTIFHUNG_) && thread_hung(w->thread)) { tt_set_last_error(1460 /* ERROR_TIMEOUT */); return false; }
    tt_sent *s = ((tt_sent*)calloc(1, sizeof *s));
    s->hwnd = h; s->msg = m; s->w = wp; s->l = lp; s->sender = me; s->kind = SENT_WAIT; s->from = from;
    if (!queue_sent(w->thread, s)) { free(s); tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
    uint64_t start = timeout != XM_NO_TIMEOUT ? tt_tick_ms() : 0;
    int gave_up = 0;   /* 1 timeout, 2 the receiver went away */
    int d;
    while (!(d = __atomic_load_n(&s->done, __ATOMIC_ACQUIRE))) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        struct tt_msgq *mq = (flags & SMTO_BLOCK_) ? NULL : __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE);   /* made by whoever sends to us first */
        if (mq && mq != &dead_queue && __atomic_load_n(&mq->sent, __ATOMIC_ACQUIRE)) { process_sent(mq); continue; }
        if (__atomic_load_n(&s->done, __ATOMIC_ACQUIRE)) break;
        long wait_ns = 5000000;
        if (timeout != XM_NO_TIMEOUT) {
            uint64_t el = tt_tick_ms() - start;
            if (el >= timeout && !((flags & SMTO_NOTIMEOUTIFNOTHUNG_) && !thread_hung(w->thread))) { gave_up = 1; break; }
            /* in milliseconds first: (long)(ms * 1000000) overflowed a 32-bit long from 2148 ms on (L1), and a
             * negative wait made the sender spin on a core until about 2 s before the timeout */
            if (el < timeout && timeout - el < 5) wait_ns = (long)(timeout - el) * 1000000L;
        }
        struct timespec ts = { 0, wait_ns };
        tt_futex_wait(&me->wake_seq, seq, &ts);
        /* a handler that destroys its own window and goes on (WM_CLOSE, a "quit" message) still answers: only
         * a message not started yet is given up with its window (M5: the result was lost) */
        if ((w->destroyed && !__atomic_load_n(&s->started, __ATOMIC_ACQUIRE)) || w->thread->finished) { gave_up = 2; break; }
    }
    if (d == 4 || (gave_up && __atomic_load_n(&s->done, __ATOMIC_ACQUIRE) == 4)) {   /* dropped with the receiving thread's queue */
        free(s);
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return false;
    }
    if (gave_up && sent_abandon(s)) {   /* the receiver frees it when (if ever) it gets to it */
        tt_set_last_error(gave_up == 1 ? 1460 /* ERROR_TIMEOUT */ : ERROR_INVALID_WINDOW_HANDLE);
        return false;
    }
    *res = s->result;
    free(s);
    return true;
}
static LRESULT send_message_from(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(w && w->thread == tt_ensure_thread(), 1)) {   /* the fast path: no change since the translation came */
        if (from && __builtin_expect(xlate_msg(m), 0)) return call_wndproc_from(w, m, wp, lp, from == 2, MAP_SEND);
        return call_wndproc(w, m, wp, lp);
    }
    /* cross-thread or another process: queued to the owner, waited for (our own sent messages handled meanwhile).
     * (no pin: the receiver only stores into s and wakes me; a sender that gave up leaves s to it, and a late
     * wake lands on type-stable tt_thread memory) */
    LRESULT r;
    send_message_ex(h, m, wp, lp, from, 0, XM_NO_TIMEOUT, &r);
    return r;
}
static LRESULT send_message(HWND h, UINT m, WPARAM wp, LPARAM lp) { return send_message_from(h, m, wp, lp, 0); }

static void wev_run(tt_sent *s);
static void process_sent(struct tt_msgq *q)
{
    if (!__atomic_load_n(&q->sent, __ATOMIC_ACQUIRE)) return;   /* fast path: PeekMessage polls this */
    for (;;) {
        pthread_mutex_lock(&q->lock);
        tt_sent *s = q->sent;
        if (s) {
            q->sent = s->next;
            if (!q->sent) q->sent_tail = NULL;
            if (q->wev_loc == s) q->wev_loc = NULL;
            if (s->kind == SENT_WINEVENT) q->wev_n--;
        }
        pthread_mutex_unlock(&q->lock);
        if (!s) return;
        if (s->kind == SENT_REPLY) { s->cb(s->hwnd, s->msg, s->cb_data, s->result); free(s); continue; }
        if (s->kind == SENT_WINEVENT) { wev_run(s); sent_free_unwaited(s); continue; }   /* (its window may be gone: EVENT_OBJECT_DESTROY) */
        /* a sender that gave up (timeout): Windows still runs the message. Not one of this process
         * whose parameters point at memory: the sender's buffers may be gone (another process's are
         * copies in s) */
        if (s->kind == SENT_WAIT && s->sender && __atomic_load_n(&s->done, __ATOMIC_ACQUIRE) == 2 && pointer_message(s->msg, s->w, s->l)) { free(s); continue; }
        tt_window *sw = tt_window_get(s->hwnd);
        __atomic_store_n(&s->started, 1, __ATOMIC_RELEASE);
        if (s->run) s->result = sw ? s->run(s) : 0;
        else if (!sw) s->result = 0;   /* destroyed meanwhile */
        else s->result = s->from ? call_wndproc_from(sw, s->msg, s->w, s->l, s->from == 2, MAP_SEND) : call_wndproc(sw, s->msg, s->w, s->l);
        if (s->kind == SENT_NOTIFY) { free(s); continue; }
        if (s->kind == SENT_CALLBACK) { s->kind = SENT_REPLY; queue_sent(s->sender, s); continue; }
        sent_finish(s);
    }
}

/* ------------------------------------------------------------------ classes */

typedef struct {
    UINT cbSize, style; WNDPROC lpfnWndProc; int cbClsExtra, cbWndExtra; HINSTANCE hInstance;
    HICON hIcon; HCURSOR hCursor; HBRUSH hbrBackground; const void *lpszMenuName; const void *lpszClassName; HICON hIconSm;
} WNDCLASSEXW;
typedef struct { UINT style; WNDPROC lpfnWndProc; int cbClsExtra, cbWndExtra; HINSTANCE hInstance; HICON hIcon; HCURSOR hCursor; HBRUSH hbrBackground; const void *lpszMenuName; const void *lpszClassName; } WNDCLASSW;

static void class_name_from(const void *name, bool unicode, WCHAR *out)
{
    if ((uintptr_t)name < 0x10000) { char t[16]; snprintf(t, sizeof t, "#%u", (unsigned)(uintptr_t)name); for (int i = 0; i < 16; i++) out[i] = (WCHAR)t[i]; return; }
    if (unicode) { size_t n = tt_wcslen(((const WCHAR*)name)); if (n > 127) n = 127; memcpy(out, name, n * 2); out[n] = 0; }
    else { tt_acp_to_utf16(((const char*)name), -1, out, 127); out[127] = 0; }   /* the ANSI code page */
}

static tt_class *find_class(const void *name, bool unicode)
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

static LRESULT WINAPI tt_DefWindowProcW(HWND h, UINT m, WPARAM wp, LPARAM lp);
static ATOM register_class(const WNDCLASSEXW *wc, bool unicode, bool dual = false, int fixed = -1);
/* system classes with a real window procedure (controls.cpp), registered on first use; kind: -1 both
 * (a window takes its creating API's), else the class's fixed kind (0 ANSI, 1 Unicode) */
WNDPROC tt_system_class_proc(const WCHAR *name, int *wnd_extra, UINT *style, int *kind);
static tt_class *find_or_system_class(const void *name, bool unicode)
{
    pthread_mutex_lock(&win_lock);
    tt_class *c = find_class(name, unicode);
    pthread_mutex_unlock(&win_lock);
    if (c || (uintptr_t)name < 0x10000) return c;
    WCHAR n[128]; class_name_from(name, unicode, n);
    int extra = 0, kind = -1; UINT style = 0;
    WNDPROC proc = tt_system_class_proc(n, &extra, &style, &kind);
    if (!proc) return NULL;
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
    return !want && (const void *)c->proc == tt_defdlgproc_w ? (WNDPROC)tt_defdlgproc_a : c->proc;
}
/* dual: a system class, both kinds (set before the class can be found: review 99 L5, a window made by
 * another thread in between took the class kind instead of its creating API's) */
/* fixed: a system class's own kind (0 ANSI, 1 Unicode; -1: the procedure's) */
static ATOM register_class(const WNDCLASSEXW *wc, bool unicode, bool dual, int fixed)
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
static WINAPI ATOM tt_RegisterClassExW(const WNDCLASSEXW *wc) { return register_class(wc, true); }
static WINAPI ATOM tt_RegisterClassExA(const WNDCLASSEXW *wc) { return register_class(wc, false); }
static WINAPI ATOM tt_RegisterClassW(const WNDCLASSW *w) { WNDCLASSEXW e = { sizeof e, w->style, w->lpfnWndProc, w->cbClsExtra, w->cbWndExtra, w->hInstance, w->hIcon, w->hCursor, w->hbrBackground, w->lpszMenuName, w->lpszClassName, NULL }; return register_class(&e, true); }
static WINAPI ATOM tt_RegisterClassA(const WNDCLASSW *w) { WNDCLASSEXW e = { sizeof e, w->style, w->lpfnWndProc, w->cbClsExtra, w->cbWndExtra, w->hInstance, w->hIcon, w->hCursor, w->hbrBackground, w->lpszMenuName, w->lpszClassName, NULL }; return register_class(&e, false); }
static WINAPI BOOL tt_UnregisterClassW(const void *n, HINSTANCE i) { (void)i; pthread_mutex_lock(&win_lock); for (tt_class **pp = &classes; *pp; pp = &(*pp)->next) if (*pp == find_class(n, true)) { *pp = (*pp)->next; break; } pthread_mutex_unlock(&win_lock); return TRUE; }
static WINAPI BOOL tt_UnregisterClassA(const void *n, HINSTANCE i) { (void)i; pthread_mutex_lock(&win_lock); tt_class *c = find_class(n, false); for (tt_class **pp = &classes; *pp; pp = &(*pp)->next) if (*pp == c) { *pp = c->next; break; } pthread_mutex_unlock(&win_lock); return TRUE; }
static WINAPI BOOL tt_GetClassInfoExW(HINSTANCE i, const void *n, WNDCLASSEXW *wc)
{
    (void)i; tt_class *c = find_or_system_class(n, true);
    if (!c) { tt_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; }
    wc->style = c->style; wc->lpfnWndProc = class_proc_for(c, true); wc->cbClsExtra = c->cls_extra; wc->cbWndExtra = c->wnd_extra; wc->hInstance = c->inst;
    wc->hIcon = c->icon; wc->hCursor = c->cursor; wc->hbrBackground = c->background; wc->lpszMenuName = NULL; wc->lpszClassName = n; wc->hIconSm = c->icon_sm;
    return TRUE;
}
static WINAPI BOOL tt_GetClassInfoW(HINSTANCE i, const void *n, void *wcp)
{
    WNDCLASSEXW ex;
    if (!tt_GetClassInfoExW(i, n, &ex)) return FALSE;
    /* WNDCLASSW: WNDCLASSEXW without cbSize and hIconSm (the padding differs: copy by field) */
    struct wcw { UINT style; WNDPROC proc; int cls_extra, wnd_extra; HINSTANCE inst; HICON icon; HCURSOR cursor; HBRUSH bg; LPCWSTR menu, name; } *w = (wcw *)wcp;
    w->style = ex.style; w->proc = ex.lpfnWndProc; w->cls_extra = ex.cbClsExtra; w->wnd_extra = ex.cbWndExtra; w->inst = ex.hInstance;
    w->icon = ex.hIcon; w->cursor = ex.hCursor; w->bg = ex.hbrBackground; w->menu = (LPCWSTR)ex.lpszMenuName; w->name = (LPCWSTR)ex.lpszClassName;
    return TRUE;
}
static WINAPI BOOL tt_GetClassInfoExA(HINSTANCE i, const void *n, WNDCLASSEXW *wc)
{ tt_class *c = find_or_system_class(n, false); if (!c) { tt_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; } (void)i; wc->lpfnWndProc = class_proc_for(c, false); wc->style = c->style; wc->hInstance = c->inst; wc->cbWndExtra = c->wnd_extra; wc->hCursor = c->cursor; return TRUE; }
static WINAPI BOOL tt_GetClassInfoA(HINSTANCE i, const void *n, void *wcp)
{
    tt_class *c = find_or_system_class(n, false);
    if (!c) { tt_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; }
    (void)i;
    struct wca { UINT style; WNDPROC proc; int cls_extra, wnd_extra; HINSTANCE inst; HICON icon; HCURSOR cursor; HBRUSH bg; LPCSTR menu, name; } *w = (wca *)wcp;
    w->style = c->style; w->proc = class_proc_for(c, false); w->cls_extra = c->cls_extra; w->wnd_extra = c->wnd_extra; w->inst = c->inst;
    w->icon = c->icon; w->cursor = c->cursor; w->bg = c->background; w->menu = NULL; w->name = (LPCSTR)n;
    return TRUE;
}
static bool foreign_strings(HWND h, std::vector<WCHAR> *cls, std::vector<WCHAR> *text);
static int text_back(const WCHAR *src, int n, void *buf, int cap, bool ansi, bool term);
/* another process's window: its owner says (bug: 0 without an error for any window not of this process) */
static int foreign_class_name(HWND h, void *buf, int n, bool ansi)
{
    std::vector<WCHAR> c;
    if (!foreign_strings(h, &c, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (n <= 0 || !buf) return 0;
    return text_back(c.data(), (int)c.size() - 1, buf, n, ansi, true);
}
static WINAPI int tt_GetClassNameW(HWND h, LPWSTR buf, int n)
{ tt_window *w = tt_window_get(h); if (!w) return foreign_class_name(h, buf, n, false); if (n <= 0) return 0; int l = (int)tt_wcslen(w->cls->name); if (l >= n) l = n - 1; memcpy(buf, w->cls->name, l * 2); buf[l] = 0; return l; }
static WINAPI int tt_GetClassNameA(HWND h, LPSTR buf, int n)
{ tt_window *w = tt_window_get(h); if (!w) return foreign_class_name(h, buf, n, true); if (n <= 0) return 0; int l = tt_utf16_to_acp(w->cls->name, -1, NULL, 0) - 1; char *s = tt_w2acp(w->cls->name, -1); if (l >= n) l = n - 1; memcpy(buf, s, l); buf[l] = 0; free(s); return l; }
/* Get/SetClassLong(Ptr): the GCL_/GCLP_ fields and the class extra bytes (bug: the extra bytes and
 * several fields read 0 and writes were dropped; bad handles did not set an error). `size` is
 * 4 for the Long forms, pointer-sized for the Ptr forms. */
static bool class_field(HWND h, int idx, int size, tt_window **out)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
    if (idx >= 0 && idx + size > w->cls->cls_extra) { tt_set_last_error(1413 /* ERROR_INVALID_INDEX */); return false; }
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

static int monitor_w(tt_monitor *m) { return m->emu_w ? m->emu_w : (proc_dpi_aware() ? m->native_w : m->logical_w); }
static int monitor_h(tt_monitor *m) { return m->emu_h ? m->emu_h : (proc_dpi_aware() ? m->native_h : m->logical_h); }
static RECT monitor_rect(int i)
{
    tt_monitor *m = tt_wl_monitor(i), *p = tt_wl_monitor(0);
    double s = proc_dpi_aware() ? m->scale : 1.0;
    /* Windows guarantees the primary monitor's origin is (0,0): translate the desktop */
    int x = (int)lround((m->x - p->x) * s), y = (int)lround((m->y - p->y) * s);
    return (RECT){ x, y, x + monitor_w(m), y + monitor_h(m) };
}
/* src/amd_gpu.cpp: a monitor's desktop rectangle as GetMonitorInfo reports it to this process */
RECT tt_user_monitor_rect(int i) { return monitor_rect(i); }
#define HMONITOR_OF(i) ((HMONITOR)(uintptr_t)(0x6D000 + (i)))
static int monitor_index(HMONITOR h) { uintptr_t v = (uintptr_t)h; return (v >= 0x6D000 && v < 0x6D000 + 16) ? (int)(v - 0x6D000) : -1; }

static int monitor_from_rect(const RECT *r)
{
    int best = 0; long best_area = -1;
    for (int i = 0; i < tt_wl_monitor_count(); i++) {
        RECT m = monitor_rect(i);
        long w = (r->right < m.right ? r->right : m.right) - (r->left > m.left ? r->left : m.left);
        long hh = (r->bottom < m.bottom ? r->bottom : m.bottom) - (r->top > m.top ? r->top : m.top);
        long a = (w > 0 && hh > 0) ? w * hh : 0;
        if (a > best_area) { best_area = a; best = i; }
    }
    return best;
}

void tt_user_on_monitors_changed(void) { tt_devenum_kick(); }   /* monitor device notifications */

/* ------------------------------------------------------------------ geometry helpers */

/* The frame outside the area Titania draws. Toplevels: the compositor draws caption and borders
 * (server-side decorations), so this is not part of their Wayland surface. Children: the frame
 * user32 draws itself in WM_NCPAINT (nonclient.cpp), sized as Windows sizes it. */
static void frame_insets(DWORD style, DWORD exstyle, RECT *ins, bool child)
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
static void frame_insets(DWORD style, DWORD exstyle, RECT *ins) { frame_insets(style, exstyle, ins, tt_is_child_style(style)); }
static void frame_insets(const tt_window *w, RECT *ins) { frame_insets(w->style, w->exstyle, ins, tt_is_child(w)); }

/* DefWindowProc's WM_NCCALCSIZE: window rectangle in, client rectangle out (both in the parent's
 * coordinates). Inside the frame come the menu bar, the client edge and the scroll bars. */
static void nc_calc(tt_window *w, DWORD style, DWORD ex, RECT *r)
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
    if (w->fullscreen) memset(&ins, 0, sizeof ins);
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
static RECT surface_of(tt_window *w)
{
    RECT ins; frame_insets(w, &ins);
    if (w->fullscreen || (tt_is_child(w))) memset(&ins, 0, sizeof ins);
    int ww = w->rect.right - w->rect.left, hh = w->rect.bottom - w->rect.top;
    RECT s = { ins.left, ins.top, ww - ins.right, hh - ins.bottom };
    if (s.right < s.left) s.right = s.left;
    if (s.bottom < s.top) s.bottom = s.top;
    return s;
}

static LRESULT send_message(HWND h, UINT m, WPARAM wp, LPARAM lp);
/* the client rectangle from WM_NCCALCSIZE (`ask`: the window can take messages) or the default
 * computation; it never leaves the drawn part of the window */
static void update_client(tt_window *w, bool ask = false)
{
    RECT r = w->rect;
    if (ask && !w->destroyed) {
        if (tt_is_child(w)) {   /* the NCCALCSIZE_PARAMS_ form, as SetWindowPos sends it */
            struct { RECT rgrc[3]; void *lppos; } p = { { r, r, r }, nullptr };
            p.rgrc[2] = { w->rect.left + w->client.left, w->rect.top + w->client.top, w->rect.left + w->client.right, w->rect.top + w->client.bottom };
            send_message(w->hwnd, WM_NCCALCSIZE, TRUE, (LPARAM)&p);
            r = p.rgrc[0];
        } else send_message(w->hwnd, WM_NCCALCSIZE, FALSE, (LPARAM)&r);
    } else nc_calc(w, w->style, w->exstyle, &r);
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

static void sync_backend(tt_window *w)
{
    if (!w->wl) return;
    if (w->wl_popup) { tt_wl_popup_update(w->wl); return; }   /* placed relative to its parent surface */
    int mon = 0;
    bool fs = covers_monitor(w, &mon);
    if (fs != w->fullscreen || (fs && mon != w->fs_monitor)) {
        w->fullscreen = fs; w->fs_monitor = mon;
        update_client(w, true);
        tt_wl_set_decorated(w->wl, !fs && (w->style & WS_CAPTION) == WS_CAPTION);
        w->fs_pending = true;
        w->fs_req = tt_wl_set_fullscreen(w->wl, fs, mon);
    }
    RECT sr = surface_of(w);
    tt_wl_set_app_size(w->wl, sr.right - sr.left, sr.bottom - sr.top, (w->style & WS_THICKFRAME) || fs);
    tt_wl_set_content_offset(w->wl, w->client.left - sr.left, w->client.top - sr.top);
}

/* ------------------------------------------------------------------ CreateWindow */

typedef struct {
    void *lpCreateParams; HINSTANCE hInstance; HMENU hMenu; HWND hwndParent;
    int cy, cx, y, x; LONG style; const void *lpszName; const void *lpszClass; DWORD dwExStyle;
} CREATESTRUCTW;
typedef struct { POINT ptReserved, ptMaxSize, ptMaxPosition, ptMinTrackSize, ptMaxTrackSize; } MINMAXINFO;
typedef struct { HWND hwnd, hwndInsertAfter; int x, y, cx, cy; UINT flags; } WINDOWPOS;

static void send_size_move(tt_window *w)
{
    LONG cw = w->client.right - w->client.left, ch = w->client.bottom - w->client.top;
    WINDOWPOS wp = { w->hwnd, NULL, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top, 0 };
    call_wndproc(w, WM_WINDOWPOSCHANGED, 0, (LPARAM)&wp);
    call_wndproc(w, WM_SIZE, w->minimized ? 1 : w->maximized ? 2 : 0, (LPARAM)((ch << 16) | (cw & 0xFFFF)));
    call_wndproc(w, WM_MOVE, 0, (LPARAM)(((w->rect.top + w->client.top) << 16) | ((w->rect.left + w->client.left) & 0xFFFF)));
}

static WINAPI BOOL tt_ShowWindow(HWND h, int cmd);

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
static LRESULT call_hooks(int id, int code, WPARAM wp, LPARAM lp)
{
    if (!__atomic_load_n(&hook_list, __ATOMIC_ACQUIRE) || id < -1 || id > 14 || hook_depth[id + 1]) return 0;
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
/* ------------------------------------------------------------------ WinEvent hooks (SetWinEventHook)
 * Hooks are kept per process, newest first; unhooked ones stay in the list marked dead (an event being
 * delivered may hold one). Who gets an event, as on Windows:
 *   - an out-of-context hook (WINEVENT_OUTOFCONTEXT) of the generating thread: called at once, on it;
 *   - one of another thread: queued to the hooking thread like a sent message, called when that thread
 *     retrieves or waits for messages (GetMessage, PeekMessage, SendMessage, MsgWaitForMultipleObjects);
 *   - an in-context hook (WINEVENT_INCONTEXT): called on the generating thread for events of this process.
 *     Events of another process reach it out of context (Windows does the same where it cannot load the
 *     hook's module into the other process, e.g. across 32/64 bits): Titania loads no DLL into others.
 * Events of other processes come from them (XM_WINEVENT, xwindow.cpp) for hooks without a process filter
 * of ours; Titania's own windows generate EVENT_OBJECT_CREATE/DESTROY/SHOW/HIDE/NAMECHANGE/LOCATIONCHANGE,
 * EVENT_SYSTEM_FOREGROUND and EVENT_SYSTEM_MINIMIZESTART/END, programs anything with NotifyWinEvent.
 * A thread's hooks go with it (Windows removes them when the hooking thread ends). */
typedef void (WINAPI *WINEVENTPROC_)(HANDLE, DWORD, HWND, LONG, LONG, DWORD, DWORD);
enum { WINEVENT_SKIPOWNTHREAD_ = 1, WINEVENT_SKIPOWNPROCESS_ = 2, WINEVENT_INCONTEXT_ = 4 };
/* refs: the list's (until unhooked) and each queued SENT_WINEVENT's / running call's; freed at 0 */
struct tt_wehook { uint32_t min, max, idproc, idthread, flags; WINEVENTPROC_ fn; tt_thread *owner; DWORD owner_tid; int slot; bool dead; int refs; tt_wehook *next; };
static tt_wehook *wehooks;
static int wehooks_live;   /* live hooks of this process (the fast path of an event without any) */
static pthread_mutex_t wehook_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int wev_depth;
static void wev_call(tt_wehook *k, DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time)
{
    if (wev_depth >= 32) return;   /* a callback that makes the event again, without end */
    wev_depth++;
    k->fn((HANDLE)k, ev, h, obj, child, tid, time);
    wev_depth--;
}
static void wev_unref(tt_wehook *k) { if (!__atomic_sub_fetch(&k->refs, 1, __ATOMIC_ACQ_REL)) free(k); }
/* a sent message nobody waits for, freed (a WinEvent lets go of its hook) */
static void sent_free_unwaited(tt_sent *s)
{
    if (s->kind == SENT_WINEVENT) wev_unref((tt_wehook *)s->cb_data);
    free(s);
}
static void wev_run(tt_sent *s)
{
    tt_wehook *k = (tt_wehook *)s->cb_data;
    if (!__atomic_load_n(&k->dead, __ATOMIC_ACQUIRE)) wev_call(k, s->msg, s->hwnd, (LONG)s->w, (LONG)s->l, (DWORD)s->arg[0], (DWORD)s->arg[1]);
}
static bool wev_queue(tt_wehook *k, DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time)
{
    tt_sent *s = (tt_sent *)calloc(1, sizeof *s);
    if (!s) { wev_unref(k); return false; }
    s->kind = SENT_WINEVENT; s->hwnd = h; s->msg = ev; s->w = (WPARAM)(ULONG_PTR)(ULONG)obj; s->l = (LPARAM)child;
    s->arg[0] = tid; s->arg[1] = time; s->cb_data = (ULONG_PTR)k;   /* (the caller's reference goes with it) */
    return queue_sent(k->owner, s);   /* (frees it when the thread is gone) */
}
/* the event for this process's hooks. remote: it comes from process `pid` (out of context only, no own-process
 * or own-thread skipping); me: the generating thread when it is ours and has a TEB (synchronous calls), else NULL */
static void wev_local(DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time, bool remote, uint32_t pid, tt_thread *me)
{
    if (!__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE)) return;
    std::vector<tt_wehook *> sync, async;
    pthread_mutex_lock(&wehook_lock);
    for (tt_wehook *k = wehooks; k; k = k->next) {
        if (ev < k->min || ev > k->max) continue;
        if ((k->idproc && k->idproc != pid) || (k->idthread && k->idthread != tid)) continue;
        if (!remote && ((k->flags & WINEVENT_SKIPOWNPROCESS_) || ((k->flags & WINEVENT_SKIPOWNTHREAD_) && k->owner_tid == tid))) continue;
        __atomic_add_fetch(&k->refs, 1, __ATOMIC_RELAXED);
        if (!remote && me && (k->owner == me || (k->flags & WINEVENT_INCONTEXT_))) sync.push_back(k); else async.push_back(k);
    }
    pthread_mutex_unlock(&wehook_lock);
    for (tt_wehook *k : async) wev_queue(k, ev, h, obj, child, tid, time);
    for (tt_wehook *k : sync) { if (!__atomic_load_n(&k->dead, __ATOMIC_ACQUIRE)) wev_call(k, ev, h, obj, child, tid, time); wev_unref(k); }
}
/* An event of ours. src: the thread it belongs to (a window's, for events the Wayland thread or another
 * thread generates for it), NULL: the calling thread */
static void win_event(DWORD ev, HWND h, LONG obj, LONG child, tt_thread *src = NULL)
{
    if (!__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE) && !tt_wev_any()) return;   /* no hook anywhere: one load or two */
    tt_thread *me = tt_thread_has_teb() ? tt_current() : NULL;
    if (!src) src = me;
    DWORD tid = src ? (DWORD)src->tid : 0, time = msg_time();
    wev_local(ev, h, obj, child, tid, time, false, (uint32_t)getpid(), me);
    std::vector<pid_t> pids;
    tt_wev_targets(ev, tid, &pids);
    if (pids.empty()) return;
    tt_xm_hdr q = {};
    q.op = XM_WINEVENT; q.hwnd = (uint32_t)(uintptr_t)h; q.msg = ev;
    q.wp = (uint64_t)(int64_t)obj; q.lp = (uint64_t)(int64_t)child; q.arg[0] = tid; q.arg[1] = time;
    tt_wev_send(pids, q);
}
enum { EVENT_SYSTEM_FOREGROUND_ = 0x0003, EVENT_SYSTEM_MINIMIZESTART_ = 0x0016, EVENT_SYSTEM_MINIMIZEEND_ = 0x0017,
       EVENT_OBJECT_CREATE_ = 0x8000, EVENT_OBJECT_DESTROY_ = 0x8001, EVENT_OBJECT_SHOW_ = 0x8002, EVENT_OBJECT_HIDE_ = 0x8003,
       EVENT_OBJECT_LOCATIONCHANGE_ = 0x800B, EVENT_OBJECT_NAMECHANGE_ = 0x800C };
static void window_event(DWORD ev, tt_window *w) { win_event(ev, w->hwnd, 0 /* OBJID_WINDOW */, 0 /* CHILDID_SELF */, w->thread); }
/* the foreground window changes (GetForegroundWindow): EVENT_SYSTEM_FOREGROUND for a new one */
static void set_active(tt_window *w)
{
    HWND h = w ? w->hwnd : NULL;
    if (__atomic_exchange_n(&active_hwnd, h, __ATOMIC_ACQ_REL) != h && w) window_event(EVENT_SYSTEM_FOREGROUND_, w);
}
static WINAPI HANDLE tt_SetWinEventHook(DWORD min, DWORD max, HMODULE mod, void *fn, DWORD idproc, DWORD idthread, DWORD flags)
{
    /* Windows' checks, in its order: an in-context hook needs its module; the range; the procedure */
    if ((flags & WINEVENT_INCONTEXT_) && !mod) { tt_set_last_error(1428 /* ERROR_HOOK_NEEDS_HMOD */); return NULL; }
    if (min > max) { tt_set_last_error(1426 /* ERROR_INVALID_HOOK_FILTER */); return NULL; }
    if (!fn) { tt_set_last_error(1427 /* ERROR_INVALID_FILTER_PROC */); return NULL; }
    tt_wehook *k = (tt_wehook *)calloc(1, sizeof *k);
    if (!k) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    k->refs = 1;
    k->min = min; k->max = max; k->idproc = idproc; k->idthread = idthread; k->flags = flags; k->fn = (WINEVENTPROC_)fn;
    k->owner = tt_ensure_thread(); k->owner_tid = (DWORD)k->owner->tid;
    tt_thread_pin(k->owner);   /* (its callbacks are queued to it) */
    /* other processes' events: only a hook that can hear them is in the session's table */
    k->slot = idproc != (DWORD)getpid() ? tt_wev_register(min, max, idproc, idthread, flags) : -1;
    pthread_mutex_lock(&wehook_lock);
    k->next = wehooks; wehooks = k;
    __atomic_add_fetch(&wehooks_live, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&wehook_lock);
    TT_TRACE("SetWinEventHook(%#x-%#x, pid %u, tid %u, flags %#x) -> %p\n", min, max, idproc, idthread, flags, (void *)k);
    return (HANDLE)k;
}
/* unhooked: out of the list (events no longer find it), freed once no queued event or running call holds it */
static void wehook_kill(tt_wehook **link)   /* wehook_lock held */
{
    tt_wehook *k = *link;
    *link = k->next;
    __atomic_store_n(&k->dead, true, __ATOMIC_RELEASE);
    __atomic_sub_fetch(&wehooks_live, 1, __ATOMIC_RELEASE);
    tt_wev_unregister(k->slot);
    wev_unref(k);
}
static WINAPI BOOL tt_UnhookWinEvent(HANDLE hh)
{
    pthread_mutex_lock(&wehook_lock);
    for (tt_wehook **p = &wehooks; *p; p = &(*p)->next) if (*p == (tt_wehook *)hh) { wehook_kill(p); pthread_mutex_unlock(&wehook_lock); return TRUE; }
    pthread_mutex_unlock(&wehook_lock);
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}
static void wehooks_thread_exit(tt_thread *t)
{
    if (!__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&wehook_lock);
    for (tt_wehook **p = &wehooks; *p;) if ((*p)->owner == t) wehook_kill(p); else p = &(*p)->next;
    pthread_mutex_unlock(&wehook_lock);
}
static WINAPI void tt_NotifyWinEvent(DWORD ev, HWND h, LONG obj, LONG child) { win_event(ev, h, obj, child); }
/* is there a hook (of any process) that an event `ev` of this thread would reach */
static WINAPI BOOL tt_IsWinEventHookInstalled(DWORD ev)
{
    DWORD tid = (DWORD)tt_ensure_thread()->tid;
    if (__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&wehook_lock);
        for (tt_wehook *k = wehooks; k; k = k->next)
            if (ev >= k->min && ev <= k->max && !(k->flags & WINEVENT_SKIPOWNPROCESS_) && (!k->idproc || k->idproc == (DWORD)getpid())
                && (!k->idthread || k->idthread == tid)) { pthread_mutex_unlock(&wehook_lock); return TRUE; }
        pthread_mutex_unlock(&wehook_lock);
    }
    std::vector<pid_t> pids;
    tt_wev_targets(ev, tid, &pids, true);   /* (a hooking process that just ended has no hook) */
    return !pids.empty();
}
static WINAPI HWND tt_GetAncestor(HWND h, UINT f);
/* the styles a window really gets, as Windows corrects them: a top-level window clips its siblings,
 * an overlapped one has a caption; WS_EX_WINDOWEDGE follows the frame (Wine's fix_exstyle, Windows-
 * verified in its tests: every overlapped window has it, a popup only with a dialog frame) */
static DWORD fix_exstyle(DWORD style, DWORD ex)
{
    if ((ex & 0x1 /* WS_EX_DLGMODALFRAME */) || (!(ex & 0x20000 /* WS_EX_STATICEDGE */) && (style & (WS_DLGFRAME | WS_THICKFRAME))))
        return ex | 0x100 /* WS_EX_WINDOWEDGE */;
    return ex & ~0x100u;
}
static DWORD window_style(DWORD style)
{
    if ((style & (WS_CHILD | WS_POPUP)) != WS_CHILD) { style |= 0x04000000 /* WS_CLIPSIBLINGS */; if (!(style & WS_POPUP)) style |= WS_CAPTION; }
    return style;
}
static DWORD window_exstyle(DWORD style, DWORD ex)
{
    ex = fix_exstyle(style, ex);
    if ((window_style(style) & (WS_DLGFRAME | WS_THICKFRAME)) && !(style & (WS_CHILD | WS_POPUP))) ex |= 0x100;
    return ex;
}
/* how a window goes: DestroyWindow; a creation whose WM_CREATE returned -1 (WM_DESTROY and WM_NCDESTROY as
 * Windows sends them, no veto); one whose WM_NCCREATE returned FALSE (WM_NCDESTROY only) */
enum destroy_how { DESTROY_CALL, DESTROY_CREATE_FAILED, DESTROY_NCCREATE_FAILED };
static BOOL destroy_window(tt_window *w, destroy_how how);
static WINAPI BOOL tt_DestroyWindow(HWND h);
/* unicode: the strings' kind; kind: the window's kind for the system controls (the creating API's) */
static void embed_sync(tt_window *w);
static bool foreign_parent_origin(const tt_window *w, LONG *x, LONG *y);
static WINAPI HWND tt_GetDesktopWindow(void);
static void xwatch_parent(pid_t pid);
static HWND create_window(DWORD ex, const void *cls_name, const void *title, DWORD style, int x, int y, int cx, int cy,
                          HWND parent, HMENU menu, HINSTANCE inst, void *param, bool unicode, bool kind)
{
    tt_thread *me = tt_ensure_thread();
    tt_class *cls = find_or_system_class(cls_name, unicode);
    if (!cls) {
        /* system classes used by games/launchers for hidden helper windows */
        WNDCLASSEXW wc = { sizeof wc, 0, unicode ? tt_DefWindowProcW : tt_DefWindowProcA, 0, 0, NULL, NULL, NULL, NULL, NULL, cls_name, NULL };
        if (!register_class(&wc, unicode)) { tt_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return NULL; }
        cls = find_class(cls_name, unicode);
    }
    if ((style & (WS_CHILD | WS_POPUP)) == WS_CHILD && !parent) { tt_set_last_error(1406 /* ERROR_TLW_WITH_WSCHILD */); return NULL; }
    /* a child of no window (a stale handle) fails as on Windows; another process's window is a parent too */
    if (tt_is_child_style(style) && parent != HWND_MESSAGE && parent != tt_GetDesktopWindow() && !tt_window_get(parent) && !tt_xwin_owner(parent, NULL)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL;
    }
    pthread_mutex_lock(&win_lock);
    int idx = -1;
    HWND hwnd = tt_xwin_alloc((uint32_t)me->tid, &idx);   /* unique in the session */
    /* never an index a live window of ours holds (its slot was taken from us: another process thought we had
     * gone, or a window made while the table was full has it): replacing it lost that window. The slot stays
     * ours, the next one is taken. */
    for (int tries = 0; hwnd && windows[idx] && tries < 64; tries++) {
        tt_xwin_heal(windows[idx]->hwnd, (uint32_t)windows[idx]->thread->tid);   /* the slot names that window again */
        hwnd = tt_xwin_alloc((uint32_t)me->tid, &idx);
    }
    if (hwnd && windows[idx]) hwnd = NULL;
    if (!hwnd) {   /* no shared table: unique in this process */
        idx = -1;
        for (int i = 1; i < MAX_WINDOWS; i++) if (!windows[i] && i != DESKTOP_INDEX) { idx = i; break; }
        if (idx >= 0) hwnd = HWND_FROM_INDEX(idx);
    }
    if (idx < 0) { pthread_mutex_unlock(&win_lock); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    tt_window *w = ((tt_window*)calloc(1, sizeof *w));
    w->hwnd = hwnd;
    w->cls = cls; w->proc = cls->proc; w->style = window_style(style); w->exstyle = window_exstyle(style, ex); w->thread = me; w->inst = inst; w->menu = menu;
    tt_thread_pin(me);   /* (windows may outlive their thread) */
    /* the procedure's kind: the class's (RegisterClassA/W), as on Windows (bug: the creating API's); the
     * system controls are both and take the creating API's, as their A and W procedures do on Windows */
    w->unicode = w->proc_unicode = cls->dual ? kind : cls->unicode; w->enabled = true;
    if (cls->dual && !kind && (const void *)cls->proc == tt_defdlgproc_w) w->proc = (WNDPROC)tt_defdlgproc_a;   /* an ANSI dialog: DefDlgProcA */
    w->extra = ((uint8_t*)calloc(1, cls->wnd_extra + 8));
    if (parent == HWND_MESSAGE) { parent = NULL; w->message_only = true; }
    /* A child has a parent; anything else, WS_CHILD | WS_POPUP included, is a top-level window owned by the
     * given window's top-level window, as Windows makes it (review F5: WS_CHILD | WS_POPUP was a child of it) */
    if (tt_is_child_style(style)) { w->parent = parent; w->id = (LONG_PTR)menu; }
    else {
        tt_window *ow = tt_window_get(parent);
        for (int d = 0; ow && d < 64 && tt_is_child_style(ow->style) && ow->parent; d++) { tt_window *up = tt_window_get(ow->parent); if (!up) break; ow = up; }
        w->owner = ow ? ow->hwnd : parent;
    }
    {   /* DPI context: a child takes its parent's, anything else the creating thread's */
        tt_window *pw = (tt_is_child_style(style)) ? tt_window_get(parent) : nullptr;
        w->dpi_ctx = pw ? pw->dpi_ctx : current_dpi_ctx();
        w->dpi_hosting = thread_dpi_hosting;
    }
    /* new children go below their siblings (dialog controls enumerate in template order),
     * new top-level windows above theirs */
    w->zorder = (tt_is_child_style(style)) ? ++zorder_bottom : --zorder_top;
    if (title) w->title = unicode ? (WCHAR *)memcpy(malloc((tt_wcslen((const WCHAR *)title) + 1) * 2), title, (tt_wcslen((const WCHAR *)title) + 1) * 2) : tt_acp2w((const char *)title, -1);   /* the ANSI code page */
    RECT mr = monitor_rect(0);
    if (x == CW_USEDEFAULT) { x = mr.left + 64; y = mr.top + 64; }
    if (cx == CW_USEDEFAULT) { cx = (mr.right - mr.left) * 3 / 4; cy = (mr.bottom - mr.top) * 3 / 4; }
    if (cx < 0) cx = 0;
    if (cy < 0) cy = 0;
    w->rect = (RECT){ x, y, x + cx, y + cy };
    update_client(w);
    windows[idx] = w;
    win_link(w);
    pthread_mutex_unlock(&win_lock);

    w->in_create = true;
    { extern void tt_scroll_created(HWND, DWORD); tt_scroll_created(w->hwnd, style); }   /* scrollbar.cpp */
    CREATESTRUCTW cs = { param, inst, menu, parent, cy, cx, y, x, (LONG)style, title, cls_name, ex };
    {   /* WH_CBT HCBT_CREATEWND: nonzero cancels the creation */
        struct { CREATESTRUCTW *lpcs; HWND insert_after; } cbt = { &cs, NULL };
        if (call_hooks(5 /* WH_CBT */, 3 /* HCBT_CREATEWND */, (WPARAM)w->hwnd, (LPARAM)&cbt)) {
            TT_TRACE("CreateWindow cancelled by a CBT hook\n");
            w->destroyed = true;
            { extern void tt_scroll_forget(HWND); tt_scroll_forget(w->hwnd); }   /* tt_scroll_created ran above */
            pthread_mutex_lock(&win_lock); windows[idx] = NULL; win_unlink(w); pthread_mutex_unlock(&win_lock);
            tt_xwin_free(w->hwnd);
            return NULL;
        }
    }
    MINMAXINFO mmi = { { 0, 0 }, { mr.right - mr.left, mr.bottom - mr.top }, { 0, 0 }, { 1, 1 }, { 32767, 32767 } };
    call_wndproc(w, WM_GETMINMAXINFO, 0, (LPARAM)&mmi);
    /* A refused creation destroys the window as Windows does (review F2: before, the handle was only freed;
     * children created in WM_CREATE, hot keys, properties and scroll state outlived it, and a reused handle
     * adopted the orphans) and gives the handle back (bug: the slot stayed taken; 16384 refused creations
     * and CreateWindow failed for good). */
    /* the create structure's strings in the procedure's kind (bug: the creating API's) */
    if (!call_wndproc_from(w, WM_NCCREATE, 0, (LPARAM)&cs, unicode, MAP_CALL)) {
        TT_TRACE("WM_NCCREATE returned FALSE\n");
        destroy_window(w, DESTROY_NCCREATE_FAILED);
        return NULL;
    }
    update_client(w, true);
    if (call_wndproc_from(w, WM_CREATE, 0, (LPARAM)&cs, unicode, MAP_CALL) == -1) { destroy_window(w, DESTROY_CREATE_FAILED); return NULL; }
    w->in_create = false;
    if (!(tt_is_child_style(style)) && w->owner && (!wcscmp_ci(cls->name, (const WCHAR *)u"#32768") || !wcscmp_ci(cls->name, (const WCHAR *)u"tooltips_class32"))) {
        /* a menu or a tooltip: an xdg_popup of its owner's surface when that is on screen (menus grab the
         * input), else drawn into the owner's surface (TITANIA_XDG_POPUP=0 forces that) */
        tt_window *o = tt_window_get(tt_GetAncestor(w->owner, 2 /* GA_ROOT */));
        const char *env = getenv("TITANIA_XDG_POPUP");
        if (o && o->visible && o->wl && !(env && env[0] == '0')) {
            w->wl_popup = true;
            w->wl = tt_wl_create_popup(w, o->wl, !wcscmp_ci(cls->name, (const WCHAR *)u"#32768"));
        } else w->overlay = o && o->visible;
    }
    if (!(tt_is_child_style(style)) && !w->overlay && !w->wl_popup) w->wl = tt_wl_available() ? tt_wl_create_toplevel(w) : NULL;
    send_size_move(w);
    if (tt_is_child_style(style) && parent && !tt_window_get(parent) && tt_xwin_owner(parent, NULL)) {   /* created into another process's window */
        xcall(parent, XC_CHILD_ADD, (uint64_t)(uintptr_t)w->hwnd, 0, 0, 0, NULL, false);
        if (pid_t pp = tt_xwin_owner(parent, NULL)) xwatch_parent(pp);   /* its process may end without destroying it */
        embed_sync(w);
    }
    TT_TRACE("CreateWindow %p class=%s style=%#x %dx%d\n", w->hwnd, tt_w2u(cls->name, -1), style, cx, cy);
    window_event(EVENT_OBJECT_CREATE_, w);   /* after WM_CREATE, before it is shown (Windows' order) */
    if (style & WS_VISIBLE) { w->style &= ~WS_VISIBLE; tt_ShowWindow(w->hwnd, (style & WS_MAXIMIZE) ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL); }
    return w->hwnd;
}

static WINAPI HWND tt_CreateWindowExW(DWORD ex, LPCWSTR cls, LPCWSTR title, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, void *param)
{ return create_window(ex, cls, title, style, x, y, w, h, parent, menu, inst, param, true, true); }
HWND tt_create_window_kind(DWORD ex, LPCWSTR cls, LPCWSTR title, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, void *param, bool unicode)
{ return create_window(ex, cls, title, style, x, y, w, h, parent, menu, inst, param, true, unicode); }
static WINAPI HWND tt_CreateWindowExA(DWORD ex, LPCSTR cls, LPCSTR title, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, void *param)
{ return create_window(ex, cls, title, style, x, y, w, h, parent, menu, inst, param, false, false); }

static void props_free(tt_window *w);
/* on screen: the window and every ancestor it is a child of are visible (IsWindowVisible) */
static bool shown_on_screen(const tt_window *w)
{
    for (int d = 0; w && d < 64; d++) {
        if (!w->visible || w->no_redraw) return false;
        if (!(tt_is_child(w))) return true;
        w = tt_window_get(w->parent);
    }
    return w == nullptr || w->visible;
}
static bool is_descendant(const tt_window *c, HWND root)
{
    for (int d = 0; c && d < 64 && (tt_is_child(c)); d++) { if (c->parent == root) return true; c = tt_window_get(c->parent); }
    return false;
}

/* ------------------------------------------------------------------ update regions
 * Every window has an update region (client coordinates) as on Windows: InvalidateRect/Rgn and
 * RedrawWindow add to it, ValidateRect/Rgn and BeginPaint take from it, WM_PAINT is owed while it
 * is not empty (or RDW_INTERNALPAINT asked for one). Without WS_CLIPCHILDREN (or with
 * RDW_ALLCHILDREN) the part over a child goes to the child too: the parent paints over it. BeginPaint
 * clips to the region, so the erase and the paint only touch what was invalidated. */
static pthread_mutex_t upd_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
enum { RDW_INVALIDATE_ = 0x1, RDW_INTERNALPAINT_ = 0x2, RDW_ERASE_ = 0x4, RDW_VALIDATE_ = 0x8, RDW_NOINTERNALPAINT_ = 0x10,
       RDW_NOERASE_ = 0x20, RDW_NOCHILDREN_ = 0x40, RDW_ALLCHILDREN_ = 0x80, RDW_UPDATENOW_ = 0x100, RDW_ERASENOW_ = 0x200,
       RDW_FRAME_ = 0x400, RDW_NOFRAME_ = 0x800 };
static int client_w(const tt_window *w) { return w->client.right - w->client.left; }
static int client_h(const tt_window *w) { return w->client.bottom - w->client.top; }
/* needs_paint follows the region; the queue's hint makes peek() look for WM_PAINT */
static void upd_changed(tt_window *w)
{
    bool need = (w->update && pixman_region32_not_empty(w->update)) || w->internal_paint;
    bool was = w->needs_paint;
    w->needs_paint = need;
    if (!need) w->erase_pending = false;
    if (need && w->thread) {
        queue_ref ref(w->thread);
        struct tt_msgq *q = ref.q;
        __atomic_store_n(&q->paint_hint, 1, __ATOMIC_RELEASE);
        if (!was) __atomic_or_fetch(&q->changed, (uint32_t)QS_PAINT_, __ATOMIC_RELEASE);   /* a window newly needs painting */
    }
}
/* add a region (client coordinates, NULL: the whole client area) to the update region */
static void upd_add(tt_window *w, const pixman_region32_t *r, bool erase)
{
    if (!w->update) { w->update = new pixman_region32_t; pixman_region32_init(w->update); }
    pixman_region32_t c; pixman_region32_init_rect(&c, 0, 0, (unsigned)std::max(0, client_w(w)), (unsigned)std::max(0, client_h(w)));
    if (r) pixman_region32_intersect(&c, &c, (pixman_region32_t *)r);
    if (pixman_region32_not_empty(&c)) { pixman_region32_union(w->update, w->update, &c); if (erase) w->erase_pending = true; }
    pixman_region32_fini(&c);
    upd_changed(w);
}
static void upd_sub(tt_window *w, const pixman_region32_t *r)
{
    if (w->update) { if (r) pixman_region32_subtract(w->update, w->update, (pixman_region32_t *)r); else pixman_region32_clear(w->update); }
    upd_changed(w);
}
/* the visible child windows of w */
static std::vector<tt_window *> visible_children(tt_window *w)
{
    std::vector<tt_window *> kids;
    pthread_mutex_lock(&win_lock);
    FOR_WINDOWS(c) if (!c->destroyed && c->visible && (tt_is_child(c)) && c->parent == w->hwnd) kids.push_back(c);
    pthread_mutex_unlock(&win_lock);
    std::sort(kids.begin(), kids.end(), [](tt_window *a, tt_window *b) { return a->zorder < b->zorder; });
    return kids;
}
/* RedrawWindow's invalidation and validation for one window and, as the flags and WS_CLIPCHILDREN say,
 * its children. rgn: client coordinates (it may reach into the frame), NULL: the whole window. */
static void redraw_rgn(tt_window *w, const pixman_region32_t *rgn, UINT f, int depth = 0)
{
    if (!w || depth > 64) return;
    int ww = w->rect.right - w->rect.left, wh = w->rect.bottom - w->rect.top;
    /* the window rectangle in client coordinates: does rgn touch the frame? */
    pixman_region32_t win, cl;
    pixman_region32_init_rect(&win, -w->client.left, -w->client.top, (unsigned)std::max(0, ww), (unsigned)std::max(0, wh));
    pixman_region32_init_rect(&cl, 0, 0, (unsigned)std::max(0, client_w(w)), (unsigned)std::max(0, client_h(w)));
    if (rgn) pixman_region32_intersect(&win, &win, (pixman_region32_t *)rgn);
    pixman_region32_t nc; pixman_region32_init(&nc); pixman_region32_subtract(&nc, &win, &cl);
    bool frame = pixman_region32_not_empty(&nc);
    pixman_region32_fini(&nc);
    if (f & RDW_INVALIDATE_) {
        if (frame && (f & RDW_FRAME_)) w->needs_ncpaint = true;
        if (f & RDW_INTERNALPAINT_) w->internal_paint = true;
        upd_add(w, rgn ? &win : nullptr, f & RDW_ERASE_);
    } else if (f & RDW_VALIDATE_) {
        if (f & RDW_NOFRAME_) w->needs_ncpaint = false;
        if (f & RDW_NOINTERNALPAINT_) w->internal_paint = false;
        if (f & RDW_NOERASE_) w->erase_pending = false;
        upd_sub(w, rgn ? &win : nullptr);
    } else {
        if (f & RDW_INTERNALPAINT_) w->internal_paint = true;
        if (f & RDW_NOINTERNALPAINT_) w->internal_paint = false;
        upd_changed(w);
    }
    bool children = (f & RDW_ALLCHILDREN_) || (!(f & RDW_NOCHILDREN_) && !(w->style & 0x02000000 /* WS_CLIPCHILDREN */));
    if (children && (f & (RDW_INVALIDATE_ | RDW_VALIDATE_))) {
        for (tt_window *c : visible_children(w)) {
            /* the part of rgn over the child, in the child's client coordinates; the parent paints over
             * the child's frame too, so a child whose frame it touches draws its frame again */
            pixman_region32_t k;
            pixman_region32_init_rect(&k, c->rect.left, c->rect.top, (unsigned)std::max(0L, (long)(c->rect.right - c->rect.left)), (unsigned)std::max(0L, (long)(c->rect.bottom - c->rect.top)));
            pixman_region32_intersect(&k, &k, rgn ? &win : &cl);
            if (pixman_region32_not_empty(&k)) {
                pixman_region32_translate(&k, -(c->rect.left + c->client.left), -(c->rect.top + c->client.top));
                redraw_rgn(c, &k, (f & RDW_INVALIDATE_) ? f | RDW_FRAME_ : f, depth + 1);
            }
            pixman_region32_fini(&k);
        }
    }
    pixman_region32_fini(&win); pixman_region32_fini(&cl);
}
static void redraw_locked(tt_window *w, const pixman_region32_t *rgn, UINT f)
{
    pthread_mutex_lock(&upd_lock);
    redraw_rgn(w, rgn, f);
    pthread_mutex_unlock(&upd_lock);
    if (w->thread) tt_thread_wake(w->thread);
}
/* invalidate the whole window as InvalidateRect(w, NULL, TRUE) does (children without WS_CLIPCHILDREN) */
static void mark_needs_paint(tt_window *w) { redraw_locked(w, nullptr, RDW_INVALIDATE_ | RDW_ERASE_); }
/* the window and all its children paint again, frames included (a page shown) */
static void redraw_tree(tt_window *root)
{
    if (!root) return;
    root->needs_ncpaint = true;
    redraw_locked(root, nullptr, RDW_INVALIDATE_ | RDW_ERASE_ | RDW_FRAME_ | RDW_ALLCHILDREN_);
}
/* a child's old place (a rectangle in its parent's client coordinates) shows the parent again, and
 * the siblings that were under it */
static void redraw_parent_area(tt_window *child, RECT r)
{
    tt_window *p = (tt_is_child(child)) ? tt_window_get(child->parent) : nullptr;
    if (!p || r.right <= r.left || r.bottom <= r.top) return;
    pixman_region32_t g; pixman_region32_init_rect(&g, r.left, r.top, (unsigned)(r.right - r.left), (unsigned)(r.bottom - r.top));
    redraw_locked(p, &g, RDW_INVALIDATE_ | RDW_ERASE_ | RDW_ALLCHILDREN_);
    pixman_region32_fini(&g);
}
bool tt_window_take_update(tt_window *w, pixman_region32_t *out, bool *erase)
{
    pthread_mutex_lock(&upd_lock);
    if (w->update) pixman_region32_copy(out, w->update); else pixman_region32_clear(out);
    *erase = w->erase_pending;
    w->erase_pending = false; w->internal_paint = false;
    if (w->update) pixman_region32_clear(w->update);
    upd_changed(w);
    pthread_mutex_unlock(&upd_lock);
    return pixman_region32_not_empty(out);
}
/* the update region may change (another thread invalidating) or go away (DestroyWindow) at any time:
 * readers outside user32 get a copy made under upd_lock */
void tt_window_copy_update(tt_window *w, pixman_region32_t *out)
{
    pthread_mutex_lock(&upd_lock);
    if (w->update) pixman_region32_copy(out, w->update); else pixman_region32_clear(out);
    pthread_mutex_unlock(&upd_lock);
}
static void client_origin(tt_window *w, LONG *x, LONG *y);
/* screen rectangles of a window and of its client area */
static RECT screen_window_rect(tt_window *w)
{
    RECT r = w->rect;
    if (tt_window *p = (tt_is_child(w)) ? tt_window_get(w->parent) : nullptr) { LONG x, y; client_origin(p, &x, &y); r.left += x; r.right += x; r.top += y; r.bottom += y; }
    return r;
}
static RECT screen_client_rect(tt_window *w)
{
    LONG x, y; client_origin(w, &x, &y);
    return { x, y, x + client_w(w), y + client_h(w) };
}
static void sub_rect(pixman_region32_t *r, const RECT &x)
{
    if (x.right <= x.left || x.bottom <= x.top) return;
    pixman_region32_t t; pixman_region32_init_rect(&t, x.left, x.top, (unsigned)(x.right - x.left), (unsigned)(x.bottom - x.top));
    pixman_region32_subtract(r, r, &t);
    pixman_region32_fini(&t);
}
/* without the visible children of `parent` (all of them, or those above `below`) */
static void sub_windows(pixman_region32_t *r, tt_window *parent, const tt_window *below)
{
    for (tt_window *s : visible_children(parent)) {
        if (s == below || (below && s->zorder >= below->zorder)) continue;
        sub_rect(r, screen_window_rect(s));
    }
}
/* What a window DC may draw on, in its toplevel's surface pixels: the window (or its client area),
 * inside every ancestor's client area, without the siblings above it (DCX_CLIPSIBLINGS, then each
 * ancestor's WS_CLIPSIBLINGS) and without its children (DCX_CLIPCHILDREN), as Windows clips. */
void tt_window_visible_region(tt_window *w, bool whole, bool clip_children, bool clip_siblings, pixman_region32_t *out)
{
    RECT r = whole ? screen_window_rect(w) : screen_client_rect(w);
    pixman_region32_init_rect(out, r.left, r.top, (unsigned)std::max(0L, (long)(r.right - r.left)), (unsigned)std::max(0L, (long)(r.bottom - r.top)));
    if (clip_children) sub_windows(out, w, nullptr);
    tt_window *c = w, *top = w;
    for (int d = 0; d < 64 && (tt_is_child(c)); d++) {
        tt_window *p = tt_window_get(c->parent);
        if (!p) break;
        if (d == 0 ? clip_siblings : (c->style & 0x04000000 /* WS_CLIPSIBLINGS */) != 0) sub_windows(out, p, c);
        RECT pc = screen_client_rect(p);
        pixman_region32_t t; pixman_region32_init_rect(&t, pc.left, pc.top, (unsigned)std::max(0L, (long)(pc.right - pc.left)), (unsigned)std::max(0L, (long)(pc.bottom - pc.top)));
        pixman_region32_intersect(out, out, &t);
        pixman_region32_fini(&t);
        c = top = p;
    }
    RECT sr; tt_window_surface_rect(top, &sr);
    pixman_region32_translate(out, -sr.left, -sr.top);
}
/* An overlay (a menu or tooltip drawn into its owner's surface) that hides, moves or goes away
 * leaves its pixels behind: the owner's toplevel, its children and the other overlays on it paint
 * again. */
static void overlay_uncover(tt_window *ov)
{
    if (!ov || !ov->overlay || !ov->visible) return;
    tt_window *o = tt_window_get(ov->owner);
    while (o && (tt_is_child(o)) && o->parent) o = tt_window_get(o->parent);
    if (!o) return;
    std::vector<HWND> todo;
    pthread_mutex_lock(&win_lock);
    FOR_WINDOWS(c) {
        if (c->destroyed || c == ov || !c->visible) continue;
        tt_window *r = c;   /* the toplevel whose surface c draws into */
        for (int d = 0; r && d < 64; d++) {
            if (r == o) break;
            if (r->overlay && !(tt_is_child(r))) r = tt_window_get(r->owner);
            else if ((tt_is_child(r)) && r->parent) r = tt_window_get(r->parent);
            else { r = NULL; break; }
        }
        if (r == o) todo.push_back(c->hwnd);
    }
    pthread_mutex_unlock(&win_lock);
    for (HWND h : todo) tt_window_redraw_frame(h);
}
static tt_window *pointer_window;   /* the top-level window the Wayland pointer is on */
/* Destroys h's children and owned windows. The walk runs without the lock while each destroy runs program
 * code, and a window may be created meanwhile (another thread, a WM_DESTROY handler) behind a node the walk
 * stands on: walk again until a pass destroys nothing (review F7). A child whose destruction a CBT hook vetoes
 * counts as nothing, so the passes end. */
static void destroy_children(HWND h)
{
    for (bool again = true; again; ) {
        again = false;
        FOR_WINDOWS(c) if (!c->destroyed && !c->destroying && (c->parent == h || c->owner == h)) {
            tt_DestroyWindow(c->hwnd);
            if (c->destroyed) again = true;
        }
    }
}
static void xchildren_of(HWND parent, std::vector<HWND> &out);
static BOOL destroy_window(tt_window *w, destroy_how how)
{
    HWND h = w->hwnd;
    if (w->destroying) return TRUE;   /* reached again through an owner cycle (A owns B owns A): recursed forever */
    w->destroying = true;
    overlay_uncover(w);
    {   /* children of other processes go with it: their threads destroy them (queued, as Windows' server does) */
        std::vector<HWND> xs; xchildren_of(h, xs);
        for (HWND x : xs) { xcall(x, XC_DESTROY, 0, 0, 0, 0, NULL, true); xchild_note(h, x, false); }
    }
    destroy_children(h);   /* children and owned windows first */
    if (how == DESTROY_CALL && call_hooks(5 /* WH_CBT */, 4 /* HCBT_DESTROYWND */, (WPARAM)h, 0)) { w->destroying = false; return FALSE; }
    w->in_create = false;
    if (how == DESTROY_CALL) {   /* (a creation that failed was never announced) */
        if (w->visible) window_event(EVENT_OBJECT_HIDE_, w);
        window_event(EVENT_OBJECT_DESTROY_, w);
    }
    if (how != DESTROY_NCCREATE_FAILED) {
        if (w->visible) call_wndproc(w, WM_SHOWWINDOW, FALSE, 0);
        tt_clip_owner_destroying(h);   /* the clipboard owner renders its delayed formats (WM_RENDERALLFORMATS) */
        call_wndproc(w, WM_DESTROY, 0, 0);
        destroy_children(h);   /* created by its WM_DESTROY handler: Windows destroys them with it (they survived it) */
    }
    call_wndproc(w, WM_NCDESTROY, 0, 0);
    bool uncover = w->visible && (tt_is_child(w));
    w->destroyed = true;
    if (uncover) redraw_parent_area(w, w->rect);   /* its place shows the parent again */
    pthread_mutex_lock(&upd_lock);
    if (w->update) { pixman_region32_fini(w->update); delete w->update; w->update = NULL; }
    w->needs_paint = false;
    pthread_mutex_unlock(&upd_lock);
    { extern void tt_scroll_forget(HWND); tt_scroll_forget(h); }   /* a later window with this handle starts without scroll state */
    props_free(w);              /* the system removes properties left after WM_NCDESTROY */
    if (w->wrgn) {
        extern pthread_mutex_t tt_wrgn_lock;
        pthread_mutex_lock(&tt_wrgn_lock);
        pixman_region32_t *r = w->wrgn; w->wrgn = nullptr;
        pthread_mutex_unlock(&tt_wrgn_lock);
        pixman_region32_fini(r); free(r);
    }
    { extern void tt_gl_window_destroyed(HWND, bool); tt_gl_window_destroyed(w->hwnd, false); }   /* its EGL surface, before the Wayland one goes */
    { extern void tt_gdi_window_destroyed(tt_window *); tt_gdi_window_destroyed(w); }   /* its surface and own DC */
    if (w->wl) { tt_wl_destroy(w->wl); w->wl = NULL; }
    tt_wlhints_destroyed(w);
    if (focus_hwnd == h) focus_hwnd = NULL;
    if (active_hwnd == h) { active_hwnd = NULL; tt_wnf_foreground(false); }
    if (wl_focus_hwnd == h) __atomic_store_n(&wl_focus_hwnd, (HWND)NULL, __ATOMIC_RELAXED);   /* the compositor focuses another surface next */
    if (capture_hwnd == h) capture_hwnd = NULL;   /* the capture goes with its window (Wine's server clears it silently too) */
    if (pointer_window == w) pointer_window = NULL;   /* the backend's leave for a dead surface never comes */
    hotkeys_window_destroyed(h);
    if (w->parent && !tt_window_get(w->parent) && tt_xwin_owner(w->parent, NULL))   /* a child of another process's window: it forgets it */
        xcall(w->parent, XC_CHILD_REMOVE, (uint64_t)(uintptr_t)h, 0, 0, 0, NULL, false);
    if (tt_xembed_host(h)) tt_xembed_update(h, NULL, RECT{}, false);   /* its subsurface there goes */
    /* the slot is reused later; keep the struct for in-flight backend events */
    pthread_mutex_lock(&win_lock);
    int i = hwnd_index(h); if (i >= 0 && windows[i] == w) windows[i] = NULL;
    win_unlink(w);
    pthread_mutex_unlock(&win_lock);
    tt_xwin_free(h);
    return TRUE;
}
static WINAPI BOOL tt_DestroyWindow(HWND h)
{
    tt_window *w = tt_window_get(h);
    /* another process's window: Windows refuses (only its own thread may destroy it) */
    if (!w) { tt_set_last_error(tt_xwin_owner(h, NULL) ? ERROR_ACCESS_DENIED : ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    return destroy_window(w, DESTROY_CALL);
}

static WINAPI BOOL tt_ShowWindow(HWND h, int cmd)
{
    tt_window *w = tt_window_get(h);
    if (!w) {   /* another process's window: its thread shows it (bug: FALSE without an error) */
        LRESULT r = 0;
        if (!tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        return xcall(h, XC_SHOWWINDOW, (uint64_t)cmd, 0, 0, 0, &r, false) && r;
    }
    if (tt_debug > 1) TT_TRACE("ShowWindow(%p, %d) style %#x ex %#x %ldx%ld\n", h, cmd, w->style, w->exstyle, (long)(w->rect.right - w->rect.left), (long)(w->rect.bottom - w->rect.top));
    bool was = w->visible, was_min = w->minimized;
    bool show = cmd != SW_HIDE;
    if (show != was) call_wndproc(w, WM_SHOWWINDOW, show, 0);
    if (!show && was) overlay_uncover(w);
    w->visible = show;
    if (show) w->style |= WS_VISIBLE; else w->style &= ~WS_VISIBLE;
    if (cmd == SW_SHOWMAXIMIZED || cmd == SW_MINIMIZE || cmd == SW_SHOWMINIMIZED) {
        if (cmd == SW_SHOWMAXIMIZED) { w->maximized = true; tt_wl_set_maximized(w->wl, true); }
        else { w->minimized = true; tt_wl_set_minimized(w->wl); }
    } else if (cmd == SW_RESTORE) { w->minimized = false; if (w->maximized) { w->maximized = false; tt_wl_set_maximized(w->wl, false); } }
    if (show != was) window_event(show ? EVENT_OBJECT_SHOW_ : EVENT_OBJECT_HIDE_, w);
    if (w->minimized != was_min) window_event(w->minimized ? EVENT_SYSTEM_MINIMIZESTART_ : EVENT_SYSTEM_MINIMIZEEND_, w);
    if (w->wl && !w->wl_parked) {   /* (a parked surface: embedded elsewhere, review 107 R-L4) */
        if (show) { sync_backend(w); tt_wlhints_before_show(w); }
        tt_wl_show(w->wl, show);
    }
    if (show && !was) redraw_tree(w);                                      /* it and its children */
    if (!show && was && (tt_is_child(w))) redraw_parent_area(w, w->rect);   /* what it uncovers */
    bool activate = cmd != 4 /* SW_SHOWNOACTIVATE */ && cmd != 8 /* SW_SHOWNA */ && cmd != 7 /* SW_SHOWMINNOACTIVE */ && !w->overlay && !w->wl_popup;
    if (show && !was && !(tt_is_child(w)) && activate) {
        HWND prev = active_hwnd;
        if (focus_hwnd && !tt_window_get(focus_hwnd)) tt_xembed_take_focus(focus_hwnd);   /* an embedded child of another process had it */
        set_active(w); focus_hwnd = h;
        if (!w->wl) tt_wnf_foreground(true);   /* no compositor to decide (with one, its keyboard focus does: tt_user_on_focus) */
        call_wndproc(w, WM_ACTIVATEAPP, TRUE, 0);
        call_wndproc(w, WM_NCACTIVATE, TRUE, 0);
        call_wndproc(w, WM_ACTIVATE, 1, (LPARAM)prev);
        call_wndproc(w, WM_SETFOCUS, (WPARAM)prev, 0);
    }
    if (show != was) { embed_sync(w); tt_xembed_relayout(); }
    return was;
}
static WINAPI BOOL tt_ShowWindowAsync(HWND h, int cmd)
{
    if (!tt_window_get(h) && tt_xwin_owner(h, NULL)) return xcall(h, XC_SHOWWINDOW, (uint64_t)cmd, 0, 0, 0, NULL, true);   /* queued, not waited for */
    return tt_ShowWindow(h, cmd);
}
/* another process's window (xwindow.cpp): what its owner says about it */
static bool foreign(HWND h, tt_xwin_info *i) { return !tt_window_get(h) && tt_xwin_query(h, i); }
static WINAPI BOOL tt_IsWindow(HWND h) { return tt_window_get(h) != NULL || tt_xwin_owner(h, NULL) != 0; }
static WINAPI BOOL tt_IsWindowVisible(HWND h) { tt_window *w = tt_window_get(h); tt_xwin_info xi; if (!w) return foreign(h, &xi) && xi.visible; return shown_on_screen(w); }
static WINAPI BOOL tt_IsWindowEnabled(HWND h) { tt_window *w = tt_window_get(h); tt_xwin_info xi; if (!w) return foreign(h, &xi) && xi.enabled; return w->enabled; }
/* EnableWindow: a window being disabled gets WM_CANCELMODE, and WM_ENABLE follows when the state
 * changes (controls repaint in their disabled look on it: check boxes kept their enabled glyph) */
static WINAPI LRESULT tt_SendMessageW(HWND h, UINT m, WPARAM w, LPARAM l);
static WINAPI BOOL tt_EnableWindow(HWND h, BOOL e)
{
    tt_window *w = tt_window_get(h);
    if (!w && tt_xwin_owner(h, NULL)) { LRESULT r = 0; xcall(h, XC_ENABLE, (uint64_t)(e != FALSE), 0, 0, 0, &r, false); return (BOOL)r; }
    if (!w) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return FALSE; }
    bool was = w->enabled, now = e != FALSE;
    if (was && !now) tt_SendMessageW(h, 0x001F /* WM_CANCELMODE */, 0, 0);
    if (!(w = tt_window_get(h))) return !was;
    w->enabled = now;
    if (was != now) { tt_SendMessageW(h, 0x000A /* WM_ENABLE */, now, 0); tt_wlhints_enabled_changed(tt_window_get(h)); tt_xembed_relayout(); }   /* input over embedded children */
    return !was;
}
static WINAPI BOOL tt_IsIconic(HWND h) { tt_window *w = tt_window_get(h); tt_xwin_info xi; if (!w) return foreign(h, &xi) && xi.iconic; return w->minimized; }
static WINAPI BOOL tt_IsZoomed(HWND h) { tt_window *w = tt_window_get(h); tt_xwin_info xi; if (!w) return foreign(h, &xi) && xi.zoomed; return w->maximized; }
static WINAPI BOOL tt_IsWindowUnicode(HWND h) { tt_window *w = tt_window_get(h); tt_xwin_info xi; if (!w) return foreign(h, &xi) && xi.unicode; return w->proc_unicode; }
/* the parent of any window, ours or another process's (NULL: none, or no such window) */
static HWND any_parent(HWND h)
{
    if (tt_window *w = tt_window_get(h)) return w->parent == HWND_MESSAGE ? NULL : w->parent;
    tt_xwin_info xi;
    return foreign(h, &xi) ? (HWND)(uintptr_t)xi.parent : NULL;
}
static bool any_window(HWND h) { return tt_window_get(h) || tt_xwin_owner(h, NULL); }
static WINAPI BOOL tt_IsChild(HWND p, HWND c)
{
    if (!p) return FALSE;
    HWND x = c;
    for (int d = 0; d < 1024 && x; d++) { HWND up = any_parent(x); if (up == p) return TRUE; x = up; }
    return FALSE;
}
static WINAPI HWND tt_GetDesktopWindow(void);
static WINAPI HWND tt_GetParent(HWND h)
{
    tt_window *w = tt_window_get(h); tt_xwin_info xi;
    DWORD style; HWND parent, owner;
    if (w) { style = w->style; parent = w->parent; owner = w->owner; }
    else if (foreign(h, &xi)) { style = xi.style; parent = (HWND)(uintptr_t)xi.parent; owner = (HWND)(uintptr_t)xi.owner; }
    else return NULL;
    /* Windows: a popup's owner, a child's parent (the desktop for a top-level window styled WS_CHILD),
     * nothing for an overlapped window, owned or not (bug: the owner of any owned window; a window of
     * another process still went by "parent, else owner", review F5) */
    if (style & WS_POPUP) return owner;
    if (style & WS_CHILD) return parent ? parent : tt_GetDesktopWindow();
    return NULL;
}
/* GA_PARENT: the parent (the desktop for a top-level window); GA_ROOT: the top-level window up the parent chain;
 * GA_ROOTOWNER: that one, then up GetParent (the owners of popups), as Windows does. Bug: GA_PARENT returned the
 * root, and GA_ROOTOWNER walked the window's own owners before its parents (a child of an owned popup ended at the
 * popup, not at its owner). */
static WINAPI HWND tt_GetAncestor(HWND h, UINT f)
{
    tt_window *w = tt_window_get(h);
    if (!w && !tt_xwin_owner(h, NULL)) { if (h != tt_GetDesktopWindow()) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    /* the chain may cross into other processes (SetParent across processes) */
    if (f == 1 /* GA_PARENT */) { HWND p = any_parent(h); return p && any_window(p) ? p : tt_GetDesktopWindow(); }
    if (f != 2 /* GA_ROOT */ && f != 3 /* GA_ROOTOWNER */) return NULL;
    HWND r = h;
    for (int d = 0; d < 1024; d++) { HWND p = any_parent(r); if (!p || !any_window(p)) break; r = p; }
    if (f == 3)
        for (int d = 0; d < 1024; d++) { HWND o = tt_GetParent(r); if (!o || o == r || !any_window(o) || o == tt_GetDesktopWindow()) break; r = o; }
    return r;
}
static bool foreign(HWND h, tt_xwin_info *i);
static WINAPI HWND tt_GetDesktopWindow(void);
static void xwatch_parent(pid_t pid);
/* SetParent across processes (a browser's window embedded in its host's, WebView2, CEF): the window's own
 * thread re-parents it (another process's window: asked through its owner), and the new parent's
 * process learns of its child there (XC_CHILD_ADD: EnumChildWindows, FindWindowEx, destruction with
 * the parent) */
static void embed_sync(tt_window *w);
static void sync_toplevel(tt_window *w);
static WINAPI HWND tt_SetParent(HWND h, HWND p)
{
    tt_window *w = tt_window_get(h);
    if (!w) {
        LRESULT r = 0;
        if (!tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        if (p && p != tt_GetDesktopWindow() && p != HWND_MESSAGE && !tt_window_get(p) && !tt_xwin_owner(p, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        if (!xcall(h, XC_SETPARENT, (uint64_t)(int64_t)(intptr_t)p, 0, 0, 0, &r, false)) return NULL;   /* HWND_MESSAGE is -3 in every process */
        if (!r) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return (HWND)r;
    }
    if (p == h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    tt_window *pw = p && p != tt_GetDesktopWindow() ? tt_window_get(p) : nullptr;
    tt_xwin_info xi;
    if (p && p != tt_GetDesktopWindow() && p != HWND_MESSAGE && !pw && !foreign(p, &xi)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    /* windows of different DPI awareness only mix where a thread asked for it (DPI_HOSTING_BEHAVIOR_MIXED) */
    if (pw && (pw->dpi_ctx & 0xf) != (w->dpi_ctx & 0xf) && !pw->dpi_hosting && !w->dpi_hosting) {
        tt_set_last_error(5023 /* ERROR_INVALID_STATE */); return NULL;
    }
    HWND o = w->parent;
    w->parent = p == tt_GetDesktopWindow() ? NULL : p;
    if (pw) w->dpi_ctx = pw->dpi_ctx;
    if (o != w->parent) {   /* the other processes involved learn of it */
        if (o && !tt_window_get(o) && tt_xwin_owner(o, NULL)) xcall(o, XC_CHILD_REMOVE, (uint64_t)(uintptr_t)h, 0, 0, 0, NULL, false);
        if (w->parent && !pw && p != HWND_MESSAGE) {
            xcall(p, XC_CHILD_ADD, (uint64_t)(uintptr_t)h, 0, 0, 0, NULL, false);
            if (pid_t pp = tt_xwin_owner(p, NULL)) xwatch_parent(pp);   /* its process may end without destroying it */
        }
        sync_toplevel(w);
        embed_sync(w);   /* its pixels and input go to the new parent's process, or come back */
    }
    return o ? o : tt_GetDesktopWindow();   /* a top-level window's parent is the desktop */
}
static WINAPI HWND tt_GetDesktopWindow(void) { return HWND_FROM_INDEX(DESKTOP_INDEX); }
static WINAPI HWND tt_GetShellWindow(void) { return NULL; }
/* siblings: windows with the same parent (top-level windows: parent NULL), ordered by zorder */
static tt_window *sibling_edge(HWND parent, bool top)
{
    tt_window *best = NULL;
    FOR_WINDOWS(c) {
        if (c->destroyed || c->parent != parent || (!parent && (tt_is_child(c)))) continue;
        if (!best || (top ? c->zorder < best->zorder : c->zorder > best->zorder)) best = c;
    }
    return best;
}
static tt_window *sibling_step(tt_window *w, bool next)
{
    tt_window *best = NULL;
    FOR_WINDOWS(c) {
        if (c == w || c->destroyed || c->parent != w->parent || (!w->parent && (tt_is_child(c)))) continue;
        if (next ? c->zorder > w->zorder && (!best || c->zorder < best->zorder) : c->zorder < w->zorder && (!best || c->zorder > best->zorder)) best = c;
    }
    return best;
}
/* Windows' stacking order: topmost top-level windows above the others, then the z-order key */
static bool z_above(const tt_window *a, const tt_window *b)
{
    if (!a->parent && !b->parent) { bool ta = a->exstyle & WS_EX_TOPMOST, tb = b->exstyle & WS_EX_TOPMOST; if (ta != tb) return ta; }
    return a->zorder < b->zorder;
}
/* children of parent (NULL: top-level windows, without message-only ones unless msg_only) from top to bottom; win_lock held */
static void sorted_children(HWND parent, std::vector<HWND> &out, bool msg_only = false)
{
    std::vector<tt_window *> v;
    FOR_WINDOWS(c) {
        if (c->destroyed) continue;
        if (parent ? c->parent == parent : (!c->parent && !(tt_is_child(c)) && c->message_only == msg_only)) v.push_back(c);
    }
    std::sort(v.begin(), v.end(), z_above);
    for (tt_window *c : v) out.push_back(c->hwnd);
}
/* the topmost of parent's children (NULL: the top-level windows, without message-only ones) that
 * take() accepts: the first sorted_children would list, without building and sorting the list (hit
 * tests run per mouse move and per SetCursorPos) */
template <class F> static tt_window *topmost_child(HWND parent, F take)
{
    tt_window *best = NULL;
    pthread_mutex_lock(&win_lock);
    FOR_WINDOWS(c) {
        if (c->destroyed || (parent ? c->parent != parent : (c->parent || (tt_is_child(c)) || c->message_only))) continue;
        if ((!best || z_above(c, best)) && take(c)) best = c;
    }
    pthread_mutex_unlock(&win_lock);
    return best;
}
static void descendants(HWND parent, std::vector<HWND> &out)   /* depth-first, parents before their children; win_lock held */
{
    std::vector<HWND> kids;
    sorted_children(parent, kids);
    for (HWND k : kids) { out.push_back(k); descendants(k, out); }
}
static WINAPI HWND tt_GetWindow(HWND h, UINT cmd)
{
    tt_window *w = tt_window_get(h), *r = NULL;
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    pthread_mutex_lock(&win_lock);
    switch (cmd) {
    case 0: r = sibling_edge(w->parent, true); break;              /* GW_HWNDFIRST */
    case 1: r = sibling_edge(w->parent, false); break;             /* GW_HWNDLAST */
    case 2: r = sibling_step(w, true); break;                      /* GW_HWNDNEXT */
    case 3: r = sibling_step(w, false); break;                     /* GW_HWNDPREV */
    case 4: r = tt_window_get(w->owner); break;                    /* GW_OWNER */
    case 5: r = sibling_edge(h, true); break;                      /* GW_CHILD */
    case 6: break;                                                 /* GW_ENABLEDPOPUP: none */
    default: pthread_mutex_unlock(&win_lock); tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL;
    }
    pthread_mutex_unlock(&win_lock);
    return r ? r->hwnd : NULL;
}
static WINAPI HWND tt_GetTopWindow(HWND h)
{
    if (h && !tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    pthread_mutex_lock(&win_lock);
    tt_window *r = sibling_edge(h, true);
    pthread_mutex_unlock(&win_lock);
    return r ? r->hwnd : NULL;
}
/* SetWindowPos z-order: HWND_TOP/TOPMOST above all siblings, HWND_BOTTOM below, else just below 'after' */
static void set_zorder(tt_window *w, HWND after)
{
    pthread_mutex_lock(&win_lock);
    if (after == (HWND)0 || after == (HWND)(LONG_PTR)-1 || after == (HWND)(LONG_PTR)-2) w->zorder = --zorder_top;
    else if (after == (HWND)1) w->zorder = ++zorder_bottom;
    else if (tt_window *a = tt_window_get(after); a && a != w && a->parent == w->parent) {
        FOR_WINDOWS(c) {                                          /* make room below 'after' */
            if (c != w && c->parent == w->parent && c->zorder > a->zorder) c->zorder++;
        }
        w->zorder = a->zorder + 1;
        if (w->zorder > zorder_bottom) zorder_bottom = w->zorder;
    }
    pthread_mutex_unlock(&win_lock);
}
/* the topmost visible, enabled window h owns (Windows: the last active one; activation raises it) */
static WINAPI HWND tt_GetLastActivePopup(HWND h)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    std::vector<HWND> tops;
    pthread_mutex_lock(&win_lock);
    sorted_children(NULL, tops);
    pthread_mutex_unlock(&win_lock);
    for (HWND t : tops) { tt_window *w = tt_window_get(t); if (w && w->owner == h && w->visible && w->enabled) return t; }
    return h;
}
static WINAPI DWORD tt_GetWindowThreadProcessId(HWND h, DWORD *pid)
{
    tt_window *w = tt_window_get(h);
    if (!w) {   /* another process's window: the shared HWND table knows its owner */
        uint32_t tid = 0; pid_t p = tt_xwin_owner(h, &tid);
        if (!p) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
        if (pid) *pid = (DWORD)p;
        return tid;
    }
    if (pid) *pid = (DWORD)getpid();
    return (DWORD)w->thread->tid;
}

static bool title_match(tt_window *w, const void *cls, const void *title, bool unicode)
{
    if (cls && find_class(cls, unicode) != w->cls) return false;
    if (title) {
        WCHAR *t = unicode ? (WCHAR *)title : tt_acp2w(((const char*)title), -1);
        bool eq = w->title && !wcscmp_ci(w->title, t);
        if (!unicode) free(t);
        if (!eq) return false;
    }
    return true;
}
static int wcscmp_ci(const WCHAR *a, const WCHAR *b) { for (; *a && towlower(*a) == towlower(*b); a++, b++) {} return towlower(*a) - towlower(*b); }
static WINAPI HWND tt_GetDesktopWindow(void);
/* FindWindowEx: children of parent (NULL or the desktop: top-level windows; HWND_MESSAGE: message-only
 * windows) after 'after' in z-order */
static void foreign_toplevels(std::vector<HWND> &out);
static void foreign_toplevels_ex(std::vector<xm_win> &out, bool msg_only);
static void foreign_children(HWND parent, std::vector<xm_win> &out);
static bool foreign_match(const xm_win &w, const void *cls, const void *title, bool unicode);
/* FindWindowEx: children of parent (NULL or the desktop: top-level windows; HWND_MESSAGE: message-only
 * windows) after 'after' in z-order. Other processes' windows count, as on Windows (a second instance
 * finds the first one's window): after this process's own. */
static HWND find_window_ex(HWND parent, HWND after, const void *cls, const void *title, bool unicode)
{
    bool top = !parent || parent == tt_GetDesktopWindow() || parent == HWND_MESSAGE;
    if (!top && !tt_window_get(parent) && !tt_xwin_owner(parent, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    std::vector<HWND> list;
    pthread_mutex_lock(&win_lock);
    if (parent == HWND_MESSAGE) sorted_children(NULL, list, true);
    else if (top || tt_window_get(parent)) sorted_children(top ? NULL : parent, list);
    pthread_mutex_unlock(&win_lock);
    bool started = !after;
    for (HWND h : list) {
        if (!started) { started = h == after; continue; }
        tt_window *w = tt_window_get(h);
        if (w && title_match(w, cls, title, unicode)) return h;
    }
    std::vector<xm_win> others;
    if (top) foreign_toplevels_ex(others, parent == HWND_MESSAGE);
    else foreign_children(parent, others);
    for (const xm_win &w : others) {
        if (!started) { started = w.hwnd == after; continue; }
        if (foreign_match(w, cls, title, unicode)) return w.hwnd;
    }
    return NULL;
}
static WINAPI HWND tt_FindWindowW(LPCWSTR c, LPCWSTR t) { return find_window_ex(NULL, NULL, c, t, true); }
static WINAPI HWND tt_FindWindowA(LPCSTR c, LPCSTR t) { return find_window_ex(NULL, NULL, c, t, false); }
static WINAPI HWND tt_FindWindowExW(HWND p, HWND a, LPCWSTR c, LPCWSTR t) { return find_window_ex(p, a, c, t, true); }
static WINAPI HWND tt_FindWindowExA(HWND p, HWND a, LPCSTR c, LPCSTR t) { return find_window_ex(p, a, c, t, false); }
typedef BOOL (WINAPI *wndenum_fn)(HWND, LPARAM);
/* the callbacks run without win_lock on a snapshot; windows destroyed meanwhile are skipped */
/* the callbacks run without win_lock on a snapshot; windows destroyed meanwhile are skipped. Other
 * processes' top-level windows follow this process's own (Windows lists all of the desktop's). */
static WINAPI BOOL tt_EnumWindows(wndenum_fn fn, LPARAM lp)
{
    std::vector<HWND> list;
    pthread_mutex_lock(&win_lock); sorted_children(NULL, list); pthread_mutex_unlock(&win_lock);
    size_t local = list.size();
    foreign_toplevels(list);
    for (size_t i = 0; i < list.size(); i++) if ((i < local ? tt_window_get(list[i]) != NULL : tt_xwin_owner(list[i], NULL) != 0) && !fn(list[i], lp)) return FALSE;
    return TRUE;
}
static void foreign_thread_toplevels(DWORD tid, std::vector<HWND> &out);
static WINAPI BOOL tt_EnumThreadWindows(DWORD tid, wndenum_fn fn, LPARAM lp)
{
    std::vector<HWND> all, list;
    pthread_mutex_lock(&win_lock);
    sorted_children(NULL, all); sorted_children(NULL, all, true);
    for (HWND h : all) { tt_window *w = tt_window_get(h); if (w && (DWORD)w->thread->tid == tid) list.push_back(h); }
    pthread_mutex_unlock(&win_lock);
    size_t local = list.size();
    if (list.empty()) foreign_thread_toplevels(tid, list);   /* a thread of another process */
    if (list.empty()) return FALSE;
    for (size_t i = 0; i < list.size(); i++) if ((i < local ? tt_window_get(list[i]) != NULL : tt_xwin_owner(list[i], NULL) != 0) && !fn(list[i], lp)) return FALSE;
    return TRUE;
}
static void xchildren_of(HWND parent, std::vector<HWND> &out);
static void foreign_descendants(HWND parent, std::vector<xm_win> &out);
static WINAPI BOOL tt_EnumChildWindows(HWND p, wndenum_fn fn, LPARAM lp)
{
    if (!p) return tt_EnumWindows(fn, lp);
    std::vector<HWND> list;
    if (tt_window_get(p)) {
        pthread_mutex_lock(&win_lock); descendants(p, list); pthread_mutex_unlock(&win_lock);
        /* children in other processes (SetParent across processes) and theirs: after our own */
        std::vector<HWND> roots = list; roots.insert(roots.begin(), p);
        for (HWND r : roots) {
            std::vector<HWND> xs; xchildren_of(r, xs);
            for (HWND x : xs) {
                list.push_back(x);
                std::vector<xm_win> sub; foreign_descendants(x, sub);
                for (const xm_win &w : sub) list.push_back(w.hwnd);
            }
        }
    } else if (tt_xwin_owner(p, NULL)) {
        std::vector<xm_win> sub; foreign_descendants(p, sub);
        for (const xm_win &w : sub) list.push_back(w.hwnd);
    } else { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    for (HWND h : list) if ((tt_window_get(h) || tt_xwin_owner(h, NULL)) && !fn(h, lp)) return FALSE;
    return TRUE;
}

/* ------------------------------------------------------------------ text */

/* the stored title (what DefWindowProc does with WM_SETTEXT) */
static void set_title(tt_window *w, const WCHAR *t)
{
    size_t n = t ? tt_wcslen(t) : 0;
    WCHAR *c = ((WCHAR*)malloc((n + 1) * 2)); if (t) memcpy(c, t, n * 2); c[n] = 0;
    free(w->title); w->title = c;
    if (w->wl) { char *u = tt_w2u(c, -1); tt_wl_set_title(w->wl, u); free(u); }
    window_event(EVENT_OBJECT_NAMECHANGE_, w);
}
/* SetWindowText sends WM_SETTEXT, as on Windows: controls repaint and subclasses see the change.
 * SendMessageA/W's translation puts the string in the procedure's kind. */
static WINAPI BOOL tt_SetWindowTextW(HWND h, LPCWSTR t)
{
    static const WCHAR empty[1] = { 0 };
    if (!tt_window_get(h) && !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }   /* another process's: sent there */
    return send_message_from(h, WM_SETTEXT, 0, (LPARAM)(t ? t : empty), 2) != 0;
}
static WINAPI BOOL tt_SetWindowTextA(HWND h, LPCSTR t)
{
    if (!tt_window_get(h) && !tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    return send_message_from(h, WM_SETTEXT, 0, (LPARAM)(t ? t : ""), 1) != 0;
}
/* the stored title (DefWindowProc's WM_GETTEXT / WM_GETTEXTLENGTH) */
static int title_text_w(HWND h, LPWSTR buf, int n)
{ tt_window *w = tt_window_get(h); if (!w || n <= 0 || !buf) return 0; int l = w->title ? (int)tt_wcslen(w->title) : 0; if (l >= n) l = n - 1; if (l) memcpy(buf, w->title, l * 2); buf[l] = 0; return l; }
static int title_text_a(HWND h, LPSTR buf, int n)
{ tt_window *w = tt_window_get(h); if (!w || n <= 0 || !buf) return 0; char *s = w->title ? tt_w2acp(w->title, -1) : strdup(""); int l = (int)strlen(s); if (l >= n) l = n - 1; memcpy(buf, s, l); buf[l] = 0; free(s); return l; }
static int title_len_w(HWND h) { tt_window *w = tt_window_get(h); return w && w->title ? (int)tt_wcslen(w->title) : 0; }
static int title_len_a(HWND h) { tt_window *w = tt_window_get(h); if (!w || !w->title) return 0; char *s = tt_w2acp(w->title, -1); int l = (int)strlen(s); free(s); return l; }
/* GetWindowText asks the window (WM_GETTEXT), as Windows does for windows of the calling process:
 * controls such as combo boxes keep their text elsewhere */
/* another process's window: its stored text, without asking the window (a hung program's title still
 * reads), as Windows does */
static int foreign_text(HWND h, void *buf, int n, bool ansi, bool length)
{
    std::vector<WCHAR> t;
    if (!foreign_strings(h, NULL, &t)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (length) return ansi ? tt_utf16_to_acp(t.data(), (int)t.size() - 1, NULL, 0) : (int)t.size() - 1;
    if (n <= 0 || !buf) return 0;
    return text_back(t.data(), (int)t.size() - 1, buf, n, ansi, true);
}
static WINAPI int tt_GetWindowTextW(HWND h, LPWSTR buf, int n)
{
    tt_window *w = tt_window_get(h);
    if (!w && tt_xwin_owner(h, NULL)) return foreign_text(h, buf, n, false, false);
    if (!w || n <= 0 || !buf) { if (!w) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    buf[0] = 0;
    return (int)send_message_from(h, WM_GETTEXT, (WPARAM)n, (LPARAM)buf, 2);
}
static WINAPI int tt_GetWindowTextA(HWND h, LPSTR buf, int n)
{
    tt_window *w = tt_window_get(h);
    if (!w && tt_xwin_owner(h, NULL)) return foreign_text(h, buf, n, true, false);
    if (!w || n <= 0 || !buf) { if (!w) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    buf[0] = 0;
    return (int)send_message_from(h, WM_GETTEXT, (WPARAM)n, (LPARAM)buf, 1);
}
/* the A length counts bytes in the ANSI code page (bug: UTF-16 units: a Shift-JIS title was cut in half) */
static WINAPI int tt_GetWindowTextLengthW(HWND h) { tt_window *w = tt_window_get(h); if (!w && tt_xwin_owner(h, NULL)) return foreign_text(h, NULL, 0, false, true); if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; } return (int)send_message_from(h, WM_GETTEXTLENGTH, 0, 0, 2); }
static WINAPI int tt_GetWindowTextLengthA(HWND h) { tt_window *w = tt_window_get(h); if (!w && tt_xwin_owner(h, NULL)) return foreign_text(h, NULL, 0, true, true); if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; } return (int)send_message_from(h, WM_GETTEXTLENGTH, 0, 0, 1); }

/* ------------------------------------------------------------------ geometry APIs */

static void OffsetRect_(RECT *r, int dx, int dy) { r->left += dx; r->right += dx; r->top += dy; r->bottom += dy; }
static void client_origin(tt_window *w, LONG *x, LONG *y);
static WINAPI BOOL tt_GetWindowRect(HWND h, RECT *r)
{
    if (h == tt_GetDesktopWindow() || !h) { *r = monitor_rect(0); return TRUE; }
    tt_window *w = tt_window_get(h); tt_xwin_info xi;
    if (!w) { if (foreign(h, &xi)) { *r = xi.window; return TRUE; } tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    *r = w->rect;
    if (tt_window *p = tt_window_get(w->parent)) { LONG x, y; client_origin(p, &x, &y); OffsetRect_(r, x, y); }   /* every ancestor, like ClientToScreen */
    else { LONG x = 0, y = 0; if (foreign_parent_origin(w, &x, &y)) OffsetRect_(r, x, y); }   /* an embedded child */
    return TRUE;
}
static WINAPI BOOL tt_GetClientRect(HWND h, RECT *r)
{
    if (h == tt_GetDesktopWindow() || !h) { RECT m = monitor_rect(0); *r = (RECT){ 0, 0, m.right - m.left, m.bottom - m.top }; return TRUE; }
    tt_window *w = tt_window_get(h); tt_xwin_info xi;
    if (!w) {
        if (foreign(h, &xi)) { *r = (RECT){ 0, 0, xi.client.right - xi.client.left, xi.client.bottom - xi.client.top }; return TRUE; }
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE;
    }
    *r = (RECT){ 0, 0, w->client.right - w->client.left, w->client.bottom - w->client.top };
    return TRUE;
}
/* a child whose parent is another process's window (embedded): that parent's client origin on the screen,
 * as the parent's process told it (xembed.cpp); without it the rectangles stay parent-relative */
static bool foreign_parent_origin(const tt_window *w, LONG *x, LONG *y)
{
    POINT o;
    if (!w->parent || !tt_is_child(w) || tt_window_get(w->parent) || !tt_xembed_origin(w->parent, &o)) return false;
    *x += o.x; *y += o.y;
    return true;
}
static void client_origin(tt_window *w, LONG *x, LONG *y)
{
    *x = w->rect.left + w->client.left; *y = w->rect.top + w->client.top;
    tt_window *last = w;
    for (tt_window *p = tt_window_get(w->parent); p; p = tt_window_get(p->parent)) { *x += p->rect.left + p->client.left; *y += p->rect.top + p->client.top; last = p; }
    foreign_parent_origin(last, x, y);
}
static WINAPI BOOL tt_ClientToScreen(HWND h, POINT *p)
{
    tt_window *w = tt_window_get(h); tt_xwin_info xi;
    if (!w) { if (!foreign(h, &xi)) return FALSE; p->x += xi.client.left; p->y += xi.client.top; return TRUE; }
    LONG x, y; client_origin(w, &x, &y); p->x += x; p->y += y; return TRUE;
}
/* xwindow.cpp, for another process (a native thread: reads the window table only) */
bool tt_xwin_local_info(HWND h, tt_xwin_info *i)
{
    tt::ScopedLock l(win_lock);
    tt_window *w = tt_window_get(h);
    if (!w) return false;
    memset(i, 0, sizeof *i);
    i->tid = (uint32_t)w->thread->tid; i->style = w->style; i->exstyle = w->exstyle; i->visible = shown_on_screen(w);
    i->enabled = w->enabled; i->iconic = w->minimized; i->zoomed = w->maximized; i->unicode = w->proc_unicode;
    i->window = w->rect;
    if (tt_window *p = tt_window_get(w->parent)) { LONG x, y; client_origin(p, &x, &y); OffsetRect_(&i->window, x, y); }
    else { LONG x = 0, y = 0; if (foreign_parent_origin(w, &x, &y)) OffsetRect_(&i->window, x, y); }
    LONG x, y; client_origin(w, &x, &y);
    i->client = (RECT){ x, y, x + (w->client.right - w->client.left), y + (w->client.bottom - w->client.top) };
    i->parent = (uint32_t)(uintptr_t)w->parent; i->owner = (uint32_t)(uintptr_t)w->owner;
    i->monitor = w->fullscreen ? w->fs_monitor : monitor_from_rect(&w->rect);
    i->id = (uint64_t)w->id; i->userdata = (uint64_t)w->userdata; i->instance = (uint64_t)(uintptr_t)w->inst;
    return true;
}
static WINAPI BOOL tt_ScreenToClient(HWND h, POINT *p) { tt_window *w = tt_window_get(h); if (!w) return FALSE; LONG x, y; client_origin(w, &x, &y); p->x -= x; p->y -= y; return TRUE; }
static WINAPI int tt_MapWindowPoints(HWND from, HWND to, POINT *pts, UINT n)
{
    LONG fx = 0, fy = 0, tx = 0, ty = 0; tt_window *w;
    if ((w = tt_window_get(from))) client_origin(w, &fx, &fy);
    if ((w = tt_window_get(to))) client_origin(w, &tx, &ty);
    for (UINT i = 0; i < n; i++) { pts[i].x += fx - tx; pts[i].y += fy - ty; }
    return (int)(((fy - ty) << 16) | ((fx - tx) & 0xFFFF));
}

static WINAPI BOOL tt_AdjustWindowRectEx(RECT *r, DWORD style, BOOL menu, DWORD ex)
{
    RECT ins; frame_insets(style, ex, &ins);
    if (ex & 0x200 /* WS_EX_CLIENTEDGE */) { ins.left += 2; ins.top += 2; ins.right += 2; ins.bottom += 2; }
    r->left -= ins.left; r->top -= ins.top + (menu ? 20 : 0); r->right += ins.right; r->bottom += ins.bottom;
    return TRUE;
}
static WINAPI BOOL tt_AdjustWindowRect(RECT *r, DWORD style, BOOL menu) { return tt_AdjustWindowRectEx(r, style, menu, 0); }
static int MulDiv_(int a, int b, int c);
/* the frame at another DPI: borders scale, the caption and menu bar keep their 1-pixel line */
static WINAPI BOOL tt_AdjustWindowRectExForDpi(RECT *r, DWORD style, BOOL menu, DWORD ex, UINT dpi)
{
    if (!r) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    RECT ins; frame_insets(style, ex, &ins);
    int cap = ins.top - ins.bottom, d = (int)dpi;
    int b = MulDiv_(ins.left, d, 96), bb = MulDiv_(ins.bottom, d, 96);
    int top = bb + (cap > 0 ? MulDiv_(cap - 1, d, 96) + 1 : 0);
    if (ex & 0x200 /* WS_EX_CLIENTEDGE */) { int e = MulDiv_(2, d, 96); b += e; bb += e; top += e; }
    r->left -= b; r->top -= top + (menu ? MulDiv_(19, d, 96) + 1 : 0); r->right += b; r->bottom += bb;
    return TRUE;
}

static bool drag_by_setwindowpos(tt_window *w);
static WINAPI BOOL tt_SetWindowPos(HWND h, HWND after, int x, int y, int cx, int cy, UINT flags)
{
    tt_window *w = tt_window_get(h);
    if (!w) {   /* another process's window: its thread moves it (SWP_ASYNCWINDOWPOS: without waiting) */
        if (!tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        LRESULT r = 0;
        bool async = flags & 0x4000 /* SWP_ASYNCWINDOWPOS */;
        if (!xcall(h, XC_SETWINDOWPOS, (uint64_t)(intptr_t)after, flags & ~0x4000u, (uint32_t)x | ((uint64_t)(uint32_t)y << 32),
                   (uint32_t)cx | ((uint64_t)(uint32_t)cy << 32), &r, async)) return FALSE;
        return async ? TRUE : (BOOL)r;
    }
    RECT old = w->rect;
    WINDOWPOS wp = { h, after, x, y, cx, cy, flags };
    call_wndproc(w, WM_WINDOWPOSCHANGING, 0, (LPARAM)&wp);
    x = wp.x; y = wp.y; cx = wp.cx; cy = wp.cy; flags = wp.flags;
    if (!(flags & SWP_NOZORDER)) set_zorder(w, wp.hwndInsertAfter);
    if (w->overlay && w->visible && (!(flags & SWP_NOMOVE) || !(flags & SWP_NOSIZE))
        && ((!(flags & SWP_NOMOVE) && (x != w->rect.left || y != w->rect.top))
            || (!(flags & SWP_NOSIZE) && (cx != w->rect.right - w->rect.left || cy != w->rect.bottom - w->rect.top))))
        overlay_uncover(w);   /* the old place shows the owner again */
    if (!(flags & SWP_NOMOVE) && (x != w->rect.left || y != w->rect.top) && drag_by_setwindowpos(w)) flags |= SWP_NOMOVE;   /* the compositor moves it */
    if (!(flags & SWP_NOMOVE)) { int ww = w->rect.right - w->rect.left, hh = w->rect.bottom - w->rect.top; w->rect = (RECT){ x, y, x + ww, y + hh }; }
    if (!(flags & SWP_NOSIZE)) { w->rect.right = w->rect.left + (cx < 0 ? 0 : cx); w->rect.bottom = w->rect.top + (cy < 0 ? 0 : cy); }
    RECT old_client = w->client;
    update_client(w, true);
    bool changed = memcmp(&old, &w->rect, sizeof old) != 0 || (flags & SWP_FRAMECHANGED);
    bool resized = old.right - old.left != w->rect.right - w->rect.left || old.bottom - old.top != w->rect.bottom - w->rect.top;
    if (flags & SWP_SHOWWINDOW) tt_ShowWindow(h, (flags & SWP_NOACTIVATE) ? 8 /* SW_SHOWNA */ : SW_SHOWNORMAL);
    else if (flags & SWP_HIDEWINDOW) tt_ShowWindow(h, SW_HIDE);
    if (changed) { if (w->visible) sync_backend(w); send_size_move(w); }
    if (memcmp(&old, &w->rect, sizeof old)) window_event(EVENT_OBJECT_LOCATIONCHANGE_, w);
    bool moved = old.left != w->rect.left || old.top != w->rect.top;
    if (changed && (tt_is_child(w)) && w->visible && !(flags & SWP_NOREDRAW)) {
        redraw_parent_area(w, old);                                    /* its old place */
        if (moved || resized) redraw_tree(w);                          /* no bits are copied: it paints at the new place */
    }
    if (resized || (flags & SWP_FRAMECHANGED) || memcmp(&old_client, &w->client, sizeof old_client)) {   /* the frame is drawn again */
        w->needs_ncpaint = true;
        if (!(flags & SWP_NOREDRAW)) mark_needs_paint(w);
    }
    embed_sync(w);
    tt_xembed_relayout();   /* children of other processes embedded under it move along */
    return TRUE;
}
void tt_window_frame_changed(HWND h) { tt_SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED); }
void tt_window_redraw_frame(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) return;
    w->needs_ncpaint = true;
    mark_needs_paint(w);
    tt_thread_wake(w->thread);
}
void tt_window_surface_rect(tt_window *top, RECT *r)
{
    RECT s = surface_of(top);
    LONG x, y; client_origin(top, &x, &y);
    x -= top->client.left; y -= top->client.top;   /* the window's origin */
    *r = (RECT){ x + s.left, y + s.top, x + s.right, y + s.bottom };
}
void tt_window_client_origin(tt_window *w, LONG *x, LONG *y) { client_origin(w, x, y); }
static WINAPI BOOL tt_MoveWindow(HWND h, int x, int y, int cx, int cy, BOOL repaint) { (void)repaint; return tt_SetWindowPos(h, NULL, x, y, cx, cy, SWP_NOZORDER | SWP_NOACTIVATE); }
static WINAPI BOOL tt_BringWindowToTop(HWND h) { (void)h; return TRUE; }
static WINAPI BOOL tt_SetForegroundWindow(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) return FALSE;
    set_active(w);
    tt_wl_activate(w->wl);
    if (!w->wl) tt_wnf_foreground(true);   /* no compositor to decide: the process is the foreground one */
    return TRUE;
}
static WINAPI HWND tt_GetForegroundWindow(void) { return active_hwnd; }
static WINAPI HWND tt_GetActiveWindow(void) { return active_hwnd; }
static WINAPI HWND tt_SetActiveWindow(HWND h)
{
    HWND o = active_hwnd;
    if (tt_window *w = tt_window_get(h)) set_active(w); else active_hwnd = h;
    return o;
}
static WINAPI HWND tt_GetFocus(void) { return focus_hwnd; }
static HWND embed_root(tt_window *w);
static WINAPI HWND tt_SetFocus(HWND h)
{
    HWND o = focus_hwnd;
    if (o == h) return o;
    tt_window *ow = tt_window_get(o), *nw = tt_window_get(h);
    /* a window of another process embedded in ours: its process gives it the focus (the input of parent and
     * child threads is shared, as Windows attaches their queues); GetFocus here then returns it */
    if (h && !nw && tt_xembed_owns_child(h)) {
        if (!xcall(h, XC_SETFOCUS, 0, 0, 0, 0, NULL, true)) return NULL;
        focus_hwnd = h;
        if (ow) send_message(o, WM_KILLFOCUS, (WPARAM)h, 0);
        return o;
    }
    focus_hwnd = h;
    if (o && !ow) tt_xembed_take_focus(o);   /* a child of another process embedded here had it: it is told */
    {   /* a window under a child embedded in another process's window: that process routes the keys here */
        HWND oe = embed_root(ow), ne = embed_root(nw);
        if (oe && oe != ne) tt_xembed_focus(oe, NULL, false);
        if (ne) tt_xembed_focus(ne, h, true);
    }
    if (ow) send_message(o, WM_KILLFOCUS, (WPARAM)h, 0);
    tt_imm_focus_changed(ow ? o : NULL, nw ? h : NULL);   /* WM_IME_SETCONTEXT, text input follows the focus */
    if (nw) send_message(h, WM_SETFOCUS, (WPARAM)o, 0);
    return o;
}
static HWND set_capture(HWND h);
/* the window losing the capture gets WM_CAPTURECHANGED (lParam: the new holder) */
static void embed_capture_note(HWND o)
{
    HWND oe = embed_root(tt_window_get(o)), ne = embed_root(tt_window_get(capture_hwnd));
    if (oe && oe != ne) tt_xembed_capture(oe, false);
    if (ne && ne != oe) tt_xembed_capture(ne, true);
}
static WINAPI HWND tt_SetCapture(HWND h) { HWND o = capture_hwnd; HWND r = set_capture(tt_window_get(h) ? h : NULL); embed_capture_note(o); return r; }
static WINAPI BOOL tt_ReleaseCapture(void) { HWND o = capture_hwnd; set_capture(NULL); embed_capture_note(o); return TRUE; }
static WINAPI HWND tt_GetCapture(void) { return capture_hwnd; }
/* FlashWindow(Ex): the window asks for the user's attention. On Wayland that is an activation request
 * without an input serial (xdg_activation_v1): the compositor flashes the task bar entry until the
 * user goes to the window; it cannot be stopped from here (FLASHW_STOP does nothing) and the count and
 * rate are the compositor's. Nothing is asked for the active window. Returns whether the window was
 * drawn active before the call (Windows: the caption state). */
struct FLASHWINFO_ { UINT cbSize; HWND hwnd; DWORD dwFlags; UINT uCount; DWORD dwTimeout; };
static BOOL flash(HWND h, bool on)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt_window *top = tt_window_get(tt_GetAncestor(h, 2 /* GA_ROOT */));
    bool active = top && active_hwnd == top->hwnd;
    if (on && top && !active && top->visible && top->wl) tt_wl_request_attention(top->wl);
    return active;
}
static WINAPI BOOL tt_FlashWindow(HWND h, BOOL invert) { return flash(h, invert != FALSE); }
static WINAPI BOOL tt_FlashWindowEx(const FLASHWINFO_ *f)
{
    if (!f) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (f->cbSize != sizeof *f) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return flash(f->hwnd, (f->dwFlags & 3 /* FLASHW_ALL */) != 0);
}
/* RDW_UPDATENOW / RDW_ERASENOW, UpdateWindow: the window (and, as the flags say, its children) gets
 * WM_NCPAINT, WM_ERASEBKGND and WM_PAINT now, the parent before its children. Window DCs released
 * meanwhile present once at the end: the screen never shows the parent drawn over its children
 * before they paint again. */
static __thread uint32_t paint_seq;   /* BeginPaint calls of this thread (DispatchMessage's WM_PAINT check) */
void tt_window_painted(void) { paint_seq++; }
static void update_now(tt_window *w, UINT f, int depth = 0)
{
    if (!w || depth > 64 || (depth && !shown_on_screen(w))) return;   /* the window asked for paints even when hidden, as Titania always did */
    if (f & RDW_UPDATENOW_) {
        if (w->needs_paint) send_message(w->hwnd, WM_PAINT, 0, 0);
        else if (w->needs_ncpaint) { w->needs_ncpaint = false; send_message(w->hwnd, 0x0085 /* WM_NCPAINT */, 1, 0); }
    } else if (f & RDW_ERASENOW_) {
        if (w->needs_ncpaint) { w->needs_ncpaint = false; send_message(w->hwnd, 0x0085, 1, 0); }
        if (w->erase_pending && w->thread == tt_ensure_thread()) {
            /* the background of the update region, which stays invalid for the WM_PAINT */
            typedef HDC (WINAPI *gdcex_t)(HWND, HANDLE, DWORD); typedef int (WINAPI *rdc_t)(HWND, HDC);
            static gdcex_t gdcex = (gdcex_t)tt_builtin_lookup("user32", "GetDCEx"); static rdc_t rdc = (rdc_t)tt_builtin_lookup("user32", "ReleaseDC");
            w->erase_pending = false;
            if (HDC dc = gdcex(w->hwnd, nullptr, 0x10000 /* DCX_USESTYLE */ | 0x200 /* DCX_INTERSECTUPDATE */)) {
                if (send_message(w->hwnd, WM_ERASEBKGND, (WPARAM)dc, 0) == 0) w->erase_pending = true;   /* not erased: BeginPaint says fErase */
                rdc(w->hwnd, dc);
            }
        }
    }
    if (f & RDW_NOCHILDREN_) return;
    if (!(f & RDW_ALLCHILDREN_) && (w->style & 0x02000000 /* WS_CLIPCHILDREN */)) return;
    for (tt_window *c : visible_children(w)) update_now(c, f, depth + 1);
}
/* GetUpdateRect/GetUpdateRgn (controls.cpp): a copy of the update region; erase: WM_ERASEBKGND now */
bool tt_window_update_region(HWND h, pixman_region32_t *out, bool erase)
{
    tt_window *w = tt_window_get(h);
    if (!w) return false;
    if (erase && w->erase_pending) update_now(w, RDW_ERASENOW_ | RDW_NOCHILDREN_);
    pthread_mutex_lock(&upd_lock);
    if (w->update) pixman_region32_copy(out, w->update); else pixman_region32_clear(out);
    pthread_mutex_unlock(&upd_lock);
    return true;
}
static void update_now_batched(tt_window *w, UINT f)
{
    tt_gdi_defer(true);
    update_now(w, f);
    tt_gdi_defer(false);
}
static WINAPI BOOL tt_UpdateWindow(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    update_now_batched(w, RDW_UPDATENOW_ | RDW_ALLCHILDREN_);
    return TRUE;
}
/* RedrawWindow: rect (client coordinates) or rgn (an HRGN, client coordinates) or the whole window */
static WINAPI BOOL tt_RedrawWindow(HWND h, const RECT *r, void *rgn, UINT f)
{
    tt_window *w = h ? tt_window_get(h) : tt_window_get(tt_GetDesktopWindow());
    if (!w) {
        if (!h) return TRUE;   /* the desktop: nothing of ours to paint */
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    pixman_region32_t g; bool have = false;
    pixman_region32_init(&g);
    if (rgn) {
        /* a handle that is no region fails; it does not mean the whole window as NULL does */
        if (!tt_gdi_region_get((HANDLE)rgn, &g)) { pixman_region32_fini(&g); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        have = true;
    } else if (r) { if (r->right > r->left && r->bottom > r->top) pixman_region32_init_rect(&g, r->left, r->top, (unsigned)(r->right - r->left), (unsigned)(r->bottom - r->top)); have = true; }
    if (f & (RDW_INVALIDATE_ | RDW_VALIDATE_ | RDW_INTERNALPAINT_ | RDW_NOINTERNALPAINT_)) {
        if (!have || pixman_region32_not_empty(&g)) redraw_locked(w, have ? &g : nullptr, f);
    }
    pixman_region32_fini(&g);
    if (f & (RDW_UPDATENOW_ | RDW_ERASENOW_)) update_now_batched(w, f);
    return TRUE;
}
static WINAPI BOOL tt_InvalidateRect(HWND h, const RECT *r, BOOL e)
{
    if (!h) return TRUE;   /* NULL: Windows repaints every window; nothing here draws on the desktop */
    return tt_RedrawWindow(h, r, NULL, RDW_INVALIDATE_ | (e ? RDW_ERASE_ : 0));
}
static WINAPI BOOL tt_ValidateRect(HWND h, const RECT *r)
{
    if (!h) return TRUE;
    return tt_RedrawWindow(h, r, NULL, RDW_VALIDATE_ | RDW_NOCHILDREN_);
}
struct WINDOWPLACEMENT_ { UINT length, flags, showCmd; POINT ptMinPosition, ptMaxPosition; RECT rcNormalPosition; };
static_assert(sizeof(WINDOWPLACEMENT_) == 44);
static WINAPI BOOL tt_GetWindowPlacement(HWND h, WINDOWPLACEMENT_ *p)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!p) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    p->length = sizeof *p; p->flags = 0;
    p->showCmd = w->minimized ? 2 /* SW_SHOWMINIMIZED */ : w->maximized ? 3 /* SW_SHOWMAXIMIZED */ : 1 /* SW_SHOWNORMAL */;
    p->ptMinPosition = (POINT){ -1, -1 }; p->ptMaxPosition = (POINT){ -1, -1 };
    p->rcNormalPosition = w->rect;
    return TRUE;
}
static WINAPI BOOL tt_SetWindowPos(HWND h, HWND after, int x, int y, int cx, int cy, UINT flags);
static WINAPI BOOL tt_SetWindowPlacement(HWND h, const WINDOWPLACEMENT_ *p)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!p || p->length != sizeof *p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const RECT &r = p->rcNormalPosition;
    if (!w->maximized && !w->minimized)
        tt_SetWindowPos(h, NULL, r.left, r.top, r.right - r.left, r.bottom - r.top, 0x0004 /* SWP_NOZORDER */ | 0x0010 /* SWP_NOACTIVATE */);
    tt_ShowWindow(h, (int)p->showCmd);
    return TRUE;
}

static WINAPI LONG_PTR tt_GetWindowLongPtrW(HWND h, int idx)
{
    tt_window *w = tt_window_get(h);
    if (!w) {   /* another process's window: what can be told without its memory */
        tt_xwin_info xi;
        if (foreign(h, &xi)) switch (idx) {
            case GWL_STYLE: return (LONG)xi.style;
            case GWL_EXSTYLE: return (LONG)xi.exstyle;
            case GWLP_HWNDPARENT: return (LONG_PTR)(xi.parent ? xi.parent : xi.owner);
            case GWL_ID: return (LONG_PTR)xi.id;
            case GWLP_USERDATA: return (LONG_PTR)xi.userdata;
            case GWLP_HINSTANCE: return (LONG_PTR)xi.instance;
            default: tt_set_last_error(ERROR_ACCESS_DENIED); return 0;
        }
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0;
    }
    switch (idx) {
    case GWL_WNDPROC: return (LONG_PTR)proc_for(w->proc, w->proc_unicode, true);
    case GWLP_HINSTANCE: return (LONG_PTR)w->inst;
    case GWLP_HWNDPARENT: return (LONG_PTR)(w->parent ? w->parent : w->owner);
    case GWL_ID: return w->id;
    case GWL_STYLE: return (LONG)w->style;
    case GWL_EXSTYLE: return (LONG)w->exstyle;
    case GWLP_USERDATA: return w->userdata;
    default:
        if (idx >= 0 && idx + 8 <= w->cls->wnd_extra) return *(LONG_PTR *)(w->extra + idx);
        if (idx >= 0 && idx + 4 <= w->cls->wnd_extra) return *(LONG *)(w->extra + idx);
        tt_set_last_error(1413); return 0;
    }
}
/* unicode: the W function. A new window procedure makes the window Unicode or ANSI by the API that
 * installed it, as on Windows: typed characters reach it as UTF-16 or in the ANSI code page (bug: the
 * window kept its creating API's kind, an SetWindowLongPtrW subclass of an ANSI-made EDIT got ANSI
 * bytes, an SetWindowLongPtrA subclass of a runtime-made one UTF-16 codes) */
static LONG_PTR set_window_long(HWND h, int idx, LONG_PTR v, bool unicode)
{
    tt_window *w = tt_window_get(h);
    if (!w && tt_xwin_owner(h, NULL)) {
        /* another process's window: styles, ID, user data and the like through its thread; never a
         * window procedure or instance (addresses of this process): ERROR_ACCESS_DENIED, as on Windows */
        if (idx == GWL_WNDPROC || idx == GWLP_HINSTANCE) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0; }
        LRESULT r = 0;
        tt_set_last_error(0);
        xcall(h, XC_SETLONG, (uint64_t)(int64_t)idx, (uint64_t)(int64_t)v, 0, 0, &r, false);
        return (LONG_PTR)r;
    }
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    LONG_PTR old = tt_GetWindowLongPtrW(h, idx);
    switch (idx) {
    case GWL_WNDPROC: {   /* the old procedure as the caller's kind sees it; a procedure handle names its own kind */
        old = (LONG_PTR)proc_for(w->proc, w->proc_unicode, unicode);
        WNDPROC p = (WNDPROC)v; bool k = unicode;
        if (proc_is_handle((const void *)p) && !proc_from_handle((const void *)p, &p, &k)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        w->proc = p; w->proc_unicode = k;
        break;
    }
    case GWLP_HINSTANCE: w->inst = (HINSTANCE)v; break;
    case GWLP_HWNDPARENT:
        if (tt_is_child(w)) return (LONG_PTR)tt_SetParent(h, (HWND)v);   /* on a child window it is SetParent */
        if (v && !tt_window_get((HWND)v)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
        /* the new owner must not be owned by the window, nor be it (Windows and Wine's server walk the
         * owner chain): such an owner is refused and the old one stays */
        { int n = 0; for (tt_window *o = tt_window_get((HWND)v); o; o = tt_window_get(o->owner))
            if (o == w || ++n > 1024) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; } }
        w->owner = (HWND)v; tt_wlhints_owner_changed(w); break;
    case GWL_ID: w->id = v; break;
    case GWL_STYLE:
        /* a top-level window keeps WS_CLIPSIBLINGS: Windows does not let it be reset (review F4) */
        if (!w->parent && !w->message_only) v |= 0x04000000 /* WS_CLIPSIBLINGS */;
        w->style = (DWORD)v; w->exstyle = fix_exstyle(w->style, w->exstyle); update_client(w, true); if (w->visible && w->wl) tt_wl_set_decorated(w->wl, !w->fullscreen && (w->style & WS_CAPTION) == WS_CAPTION);
        sync_toplevel(w); embed_sync(w);   /* WS_CHILD under another process's window: embedded now (or no more) */
        break;
    case GWL_EXSTYLE: { DWORD o = w->exstyle; w->exstyle = fix_exstyle(w->style, (DWORD)v); tt_layered_exstyle(w, o); break; }
    case GWLP_USERDATA: w->userdata = v; break;
    default:
        if (idx >= 0 && idx + 8 <= w->cls->wnd_extra) *(LONG_PTR *)(w->extra + idx) = v;
        else if (idx >= 0 && idx + 4 <= w->cls->wnd_extra) *(LONG *)(w->extra + idx) = (LONG)v;
        break;
    }
    return old;
}
static WINAPI LONG_PTR tt_SetWindowLongPtrW(HWND h, int idx, LONG_PTR v) { return set_window_long(h, idx, v, true); }
/* GetWindowLongPtrA/W(GWLP_WNDPROC): a procedure of the other kind comes as a procedure handle that
 * CallWindowProc translates through (bug: the procedure itself, which CallWindowProcA then called with
 * ANSI parameters although it takes UTF-16, and the other way round) */
static WINAPI LONG_PTR tt_GetWindowLongPtrA(HWND h, int idx)
{
    tt_window *w = idx == GWL_WNDPROC ? tt_window_get(h) : nullptr;
    if (w) return (LONG_PTR)proc_for(w->proc, w->proc_unicode, false);
    return tt_GetWindowLongPtrW(h, idx);
}
static WINAPI LONG tt_GetWindowLongA(HWND h, int idx) { return (LONG)tt_GetWindowLongPtrA(h, idx); }
static WINAPI LONG_PTR tt_SetWindowLongPtrA(HWND h, int idx, LONG_PTR v) { return set_window_long(h, idx, v, false); }
static WINAPI LONG tt_GetWindowLongW(HWND h, int i) { return (LONG)tt_GetWindowLongPtrW(h, i); }
static WINAPI LONG tt_SetWindowLongW(HWND h, int i, LONG v) { return (LONG)set_window_long(h, i, v, true); }
static WINAPI LONG tt_SetWindowLongA(HWND h, int i, LONG v) { return (LONG)set_window_long(h, i, v, false); }

/* ------------------------------------------------------------------ messages */

/* HWND_BROADCAST: every top-level window of the session (other processes' too, as on Windows: a program
 * announcing itself with a registered message reaches its other instances) */
static void foreign_toplevels(std::vector<HWND> &out);
static void broadcast_send(UINT m, WPARAM w, LPARAM l, uint8_t from, UINT flags, UINT timeout)
{
    std::vector<HWND> list;
    pthread_mutex_lock(&win_lock); sorted_children(NULL, list); pthread_mutex_unlock(&win_lock);
    foreign_toplevels(list);
    LRESULT r;
    for (HWND h : list) send_message_ex(h, m, w, l, from, flags, timeout, &r);
}
static inline LRESULT send_api(HWND h, UINT m, WPARAM w, LPARAM l, uint8_t from)
{
    if (h == (HWND)(LONG_PTR)0xFFFF) { broadcast_send(m, w, l, from, 0, XM_NO_TIMEOUT); return 0; }
    return send_message_from(h, m, w, l, from);
}
/* SendMessageA/W: the parameters translated for the window procedure's kind (bug: A was W) */
static WINAPI LRESULT tt_SendMessageW(HWND h, UINT m, WPARAM w, LPARAM l) { return send_api(h, m, w, l, 2); }
static WINAPI LRESULT tt_SendMessageA(HWND h, UINT m, WPARAM w, LPARAM l) { return send_api(h, m, w, l, 1); }
/* SendMessageTimeout: the timeout and SMTO_ABORTIFHUNG / SMTO_BLOCK / SMTO_NOTIMEOUTIFNOTHUNG count for
 * other threads' and other processes' windows (bug: ignored, a hung receiver hung the caller, and the
 * result was always TRUE). 0 with ERROR_TIMEOUT when it times out or the receiver is hung; *r untouched
 * then. HWND_BROADCAST: every top-level window, each with the timeout; TRUE. */
static BOOL smto(HWND h, UINT m, WPARAM w, LPARAM l, UINT f, UINT t, DWORD_PTR *r, uint8_t from)
{
    LRESULT x;
    if (h == (HWND)(LONG_PTR)0xFFFF) { broadcast_send(m, w, l, from, f, t); if (r) *r = 0; return TRUE; }
    if (!send_message_ex(h, m, w, l, from ? from : 2, f, t == XM_NO_TIMEOUT ? t - 1 : t, &x)) return FALSE;
    if (r) *r = (DWORD_PTR)x;
    return TRUE;
}
static WINAPI LRESULT tt_SendMessageTimeoutW(HWND h, UINT m, WPARAM w, LPARAM l, UINT f, UINT t, DWORD_PTR *r) { return smto(h, m, w, l, f, t, r, 2); }
static WINAPI LRESULT tt_SendMessageTimeoutA(HWND h, UINT m, WPARAM w, LPARAM l, UINT f, UINT t, DWORD_PTR *r) { return smto(h, m, w, l, f, t, r, 1); }
LRESULT tt_send_raw(HWND h, UINT m, WPARAM w, LPARAM l) { return send_message(h, m, w, l); }
/* Windows' set of messages below WM_USER whose parameters point at memory (Wine: message_pointer_flags).
 * PostMessage, SendNotifyMessage and SendMessageCallback refuse them for other threads and processes
 * (ERROR_MESSAGE_SYNC_ONLY): the pointed-at data would be gone or in another process. Between processes,
 * SendMessage marshals them or refuses them (xm_kind): nothing known to carry a pointer goes raw (M2: the
 * list box, combo box, edit and scroll bar messages with a RECT, array or range went raw, and the
 * receiver's control wrote through the sender's address; the LB_/CB_/EM_ string messages could be posted).
 * WM_SETTINGCHANGE / WM_DEVMODECHANGE carry one only when lParam is set, WM_DEVICECHANGE only with 0x8000
 * in wParam (a DEV_BROADCAST_HDR). WM_USER and up (and WM_NOTIFY when sent) go as they are, as on Windows. */
static bool pointer_message(UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case 0x0001: case 0x000C: case 0x000D: case 0x0024: case 0x002B: case 0x002C: case 0x002D: case 0x0039:   /* CREATE, SET/GETTEXT, GETMINMAXINFO, DRAW/MEASURE/DELETE/COMPAREITEM */
    case 0x0046: case 0x0047: case 0x004A: case 0x004E: case 0x0053: case 0x007C: case 0x007D:                /* WINDOWPOSCHANGING/ED, COPYDATA, NOTIFY, HELP, STYLECHANGING/ED */
    case 0x0081: case 0x0083: case 0x0087:                                                                    /* NCCREATE, NCCALCSIZE, GETDLGCODE (a MSG) */
    case 0x00B0: case 0x00B2: case 0x00B3: case 0x00B4: case 0x00C2: case 0x00C4: case 0x00CB:                /* EM_GETSEL, GET/SETRECT(NP), REPLACESEL, GETLINE, SETTABSTOPS */
    case 0x00E3: case 0x00E9: case 0x00EA: case 0x00EB:                                                       /* SBM_GETRANGE, SET/GETSCROLLINFO, GETSCROLLBARINFO */
    case 0x0140: case 0x0143: case 0x0145: case 0x0148: case 0x014A: case 0x014C: case 0x014D: case 0x0152: case 0x0158:
        /* CB_GETEDITSEL, ADDSTRING, DIR, GETLBTEXT, INSERTSTRING, FINDSTRING, SELECTSTRING, GETDROPPEDCONTROLRECT, FINDSTRINGEXACT */
    case 0x0180: case 0x0181: case 0x0189: case 0x018C: case 0x018D: case 0x018F:                             /* LB_ADDSTRING, INSERTSTRING, GETTEXT, SELECTSTRING, DIR, FINDSTRING */
    case 0x0191: case 0x0192: case 0x0196: case 0x0198: case 0x01A2:                                          /* LB_GETSELITEMS, SETTABSTOPS, ADDFILE, GETITEMRECT, FINDSTRINGEXACT */
    case 0x0213: case 0x0214: case 0x0216:                                                                    /* NEXTMENU, SIZING, MOVING */
    case 0x0220: case 0x0229: case 0x022A: case 0x022B: case 0x022D: case 0x022E: case 0x022F:                /* MDICREATE, MDIGETACTIVE, DROPOBJECT, QUERYDROPOBJECT, DRAGLOOP/SELECT/MOVE */
    case 0x030C:                                                                                              /* ASKCBFORMATNAME */
        return true;
    case 0x001A: case 0x001B: return lp != 0;   /* WM_SETTINGCHANGE, WM_DEVMODECHANGE */
    case 0x0219: return (wp & 0x8000) != 0;     /* WM_DEVICECHANGE */
    }
    return false;
}
/* ------------------------------------------------------------------ messages to other processes' windows
 * Windows marshals the parameters of the system messages that point at memory between processes; the
 * kinds below are copied into the receiver's process (strings as UTF-16: the receiver gets a W message and
 * its own A/W translation runs there), and what the receiver writes comes back. The receiver checks every
 * request itself (a client may write packets of its own): a marshaled kind with a parameter set comes with
 * a well-formed payload or is refused, and lParam / wParam there are the receiver's own copies. */
enum { MK_RAW, MK_STR_IN, MK_STR_OPT, MK_TEXT_OUT, MK_LBTEXT_OUT, MK_EMLINE, MK_COPYDATA, MK_WINDOWPOS, MK_FIXED,
       MK_NCCALC, MK_GETSEL, MK_ARRAY_IN, MK_ARRAY_OUT, MK_MSG_IN, MK_DEVBCAST, MK_REFUSE };
/* MK_FIXED: a structure of the same layout for 32- and 64-bit processes; its size, | XF_OUT when the
 * receiver's changes go back (never into a structure the sender passed as input: it may be read-only) */
enum { XF_OUT = 0x10000 };
static int xm_kind(UINT m, WPARAM wp, uint32_t *fixed)
{
    *fixed = 0;
    switch (m) {
    case 0x000C:                                       /* WM_SETTEXT */
    case 0x00C2:                                       /* EM_REPLACESEL */
    case 0x0143: case 0x0145: case 0x014A: case 0x014C: case 0x014D: case 0x0158:   /* CB_ADDSTRING, DIR, INSERTSTRING, FINDSTRING, SELECTSTRING, FINDSTRINGEXACT */
    case 0x0180: case 0x0181: case 0x018C: case 0x018D: case 0x018F: case 0x0196: case 0x01A2:   /* LB_ADDSTRING, INSERTSTRING, SELECTSTRING, DIR, FINDSTRING, ADDFILE, FINDSTRINGEXACT */
        return MK_STR_IN;
    case 0x001A: case 0x001B: return MK_STR_OPT;       /* WM_SETTINGCHANGE, WM_DEVMODECHANGE */
    case 0x000D: case 0x030C: return MK_TEXT_OUT;      /* WM_GETTEXT, WM_ASKCBFORMATNAME: wParam = the buffer's size */
    case 0x0189: case 0x0148: return MK_LBTEXT_OUT;    /* LB_GETTEXT, CB_GETLBTEXT */
    case 0x00C4: return MK_EMLINE;                     /* EM_GETLINE */
    case 0x004A: return MK_COPYDATA;
    case 0x0046: case 0x0047: return MK_WINDOWPOS;     /* WM_WINDOWPOSCHANGING/ED */
    case 0x0024: *fixed = 40 | XF_OUT; return MK_FIXED;   /* WM_GETMINMAXINFO */
    case 0x007C: *fixed = 8 | XF_OUT; return MK_FIXED;    /* WM_STYLECHANGING */
    case 0x007D: *fixed = 8; return MK_FIXED;             /* WM_STYLECHANGED */
    case 0x00B3: case 0x00B4: *fixed = 16; return MK_FIXED;   /* EM_SETRECT, EM_SETRECTNP */
    case 0x00B2: case 0x0198: case 0x0152: case 0x0214: case 0x0216: *fixed = 16 | XF_OUT; return MK_FIXED;   /* EM_GETRECT, LB_GETITEMRECT, CB_GETDROPPEDCONTROLRECT, WM_SIZING, WM_MOVING */
    case 0x00E9: *fixed = 28; return MK_FIXED;            /* SBM_SETSCROLLINFO */
    case 0x00EA: *fixed = 28 | XF_OUT; return MK_FIXED;   /* SBM_GETSCROLLINFO (cbSize and fMask in) */
    case 0x00EB: *fixed = 60 | XF_OUT; return MK_FIXED;   /* SBM_GETSCROLLBARINFO */
    case 0x0083: return MK_NCCALC;
    case 0x00B0: case 0x0140: case 0x00E3: case 0x0229: return MK_GETSEL;   /* EM_GETSEL, CB_GETEDITSEL, SBM_GETRANGE, WM_MDIGETACTIVE (lParam only): two optional DWORDs out */
    case 0x00CB: case 0x0192: return MK_ARRAY_IN;      /* EM_SETTABSTOPS, LB_SETTABSTOPS: wParam INTs */
    case 0x0191: return MK_ARRAY_OUT;                  /* LB_GETSELITEMS: up to wParam INTs back */
    case 0x0087: return MK_MSG_IN;                     /* WM_GETDLGCODE: a MSG or NULL */
    case 0x0219: return (wp & 0x8000) ? MK_DEVBCAST : MK_RAW;   /* WM_DEVICECHANGE: a DEV_BROADCAST_HDR (dbch_size bytes) */
    /* structures with pointer-sized members or pointers inside (creation, owner-drawn items, help, MDI
     * creation, menus, drag and drop of the 16-bit days): refused instead of handing the receiver an
     * address of ours */
    case 0x0001: case 0x0081: case 0x002B: case 0x002C: case 0x002D: case 0x0039: case 0x0053:
    case 0x0213: case 0x0220: case 0x022A: case 0x022B: case 0x022D: case 0x022E: case 0x022F:
        return MK_REFUSE;
    }
    return MK_RAW;
}
#define XM_MAX_CHARS (TT_XM_MAX / 2 - 2)   /* the largest text buffer a request may ask for */
#define XMF_ITEMDATA (1u << 29)            /* reply of LB_GETTEXT / CB_GETLBTEXT: the item data (8 bytes), not text */
struct xm_msgw { uint32_t hwnd, message; uint64_t wp, lp; uint32_t time; int32_t x, y, pad; };   /* MSG, one layout for 32/64 */
static_assert(sizeof(xm_msgw) == 40 && offsetof(xm_msgw, wp) == 8 && offsetof(xm_msgw, time) == 24, "one layout for 32- and 64-bit processes");
/* list and combo boxes that keep no strings take item data in the string messages (owner-drawn
 * without LBS_/CBS_HASSTRINGS): the value goes as it is */
static bool xm_item_data(HWND h, UINT m)
{
    bool lb = (m >= 0x0180 && m <= 0x01A2), cb = (m >= 0x0143 && m <= 0x0158);
    if ((!lb && !cb) || m == 0x018D || m == 0x0145) return false;   /* LB_DIR / CB_DIR always take a path */
    tt_xwin_info xi;
    if (!tt_xwin_query(h, &xi)) return false;
    DWORD od = 0x30 /* OWNERDRAWFIXED | OWNERDRAWVARIABLE */, has = lb ? 0x40 : 0x200;
    return (xi.style & od) && !(xi.style & has);
}
struct xm_wpos { uint32_t hwnd, after; int32_t x, y, cx, cy; uint32_t flags; };   /* WINDOWPOS, one layout for 32/64 */
static_assert(sizeof(xm_wpos) == 28, "one layout for 32- and 64-bit processes");
static void wpos_out(const WINDOWPOS *p, xm_wpos *o) { *o = { (uint32_t)(uintptr_t)p->hwnd, (uint32_t)(uintptr_t)p->hwndInsertAfter, p->x, p->y, p->cx, p->cy, p->flags }; }
static void wpos_in(const xm_wpos *o, WINDOWPOS *p)
{
    p->hwnd = (HWND)(uintptr_t)o->hwnd; p->hwndInsertAfter = (HWND)(intptr_t)(int32_t)o->after;   /* HWND_TOPMOST etc. are negative */
    p->x = o->x; p->y = o->y; p->cx = o->cx; p->cy = o->cy; p->flags = o->flags;
}
static void put(std::vector<uint8_t> &v, const void *p, size_t n) { v.insert(v.end(), (const uint8_t *)p, (const uint8_t *)p + n); }
static void put_wstr(std::vector<uint8_t> &v, const void *str, bool ansi)
{
    WCHAR *t = ansi ? tt_acp2w((const char *)str, -1) : NULL;
    const WCHAR *w = ansi ? t : (const WCHAR *)str;
    put(v, w, (tt_wcslen(w) + 1) * 2);
    free(t);
}
/* text of n UTF-16 units into the caller's buffer of `cap` units (W) or bytes (A), terminated when
 * `term`; returns the units / bytes written (without the terminator) */
static int text_back(const WCHAR *src, int n, void *buf, int cap, bool ansi, bool term)
{
    if (cap <= 0 || !buf) return 0;
    int room = term ? cap - 1 : cap;
    if (!ansi) { if (n > room) n = room; if (n > 0) memcpy(buf, src, (size_t)n * 2); if (term) ((WCHAR *)buf)[n] = 0; return n; }
    int k = n < room ? n : room;   /* every unit takes a byte at least */
    while (k > 0 && tt_utf16_to_acp(src, k, NULL, 0) > room) k--;   /* never half a double-byte character */
    char *a = tt_w2acp(src, k);
    int l = (int)strlen(a);
    if (l > room) l = room;
    memcpy(buf, a, (size_t)l); if (term) ((char *)buf)[l] = 0;
    free(a);
    return l;
}
/* sender's wait for one reply on fd: incoming sent messages are handled meanwhile (unless SMTO_BLOCK),
 * as Windows does for any synchronous send. false: timeout (ERROR_TIMEOUT) or a broken connection. */
static bool xm_wait_reply(int fd, UINT flags, UINT timeout, tt_xm_hdr *rep, std::vector<uint8_t> *out)
{
    tt_thread *me = tt_ensure_thread();
    struct tt_msgq *mq = NULL;
    if (!(flags & SMTO_BLOCK_)) {
        mq = queue_of(me);
        if (mq == &dead_queue) mq = NULL;
        else if (!__atomic_load_n(&mq->xwait_fd1, __ATOMIC_ACQUIRE)) {
            int e = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
            int z = 0;
            if (e >= 0 && !__atomic_compare_exchange_n(&mq->xwait_fd1, &z, e + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) close(e);
            if (e < 0) mq = NULL;
        }
    }
    uint64_t start = timeout != XM_NO_TIMEOUT ? tt_tick_ms() : 0;
    int prev = mq ? __atomic_exchange_n(&mq->xwaiting, 1, __ATOMIC_SEQ_CST) : 0;
    bool ok = false;
    for (;;) {
        if (mq && __atomic_load_n(&mq->sent, __ATOMIC_ACQUIRE)) { process_sent(mq); __atomic_store_n(&mq->xwaiting, 1, __ATOMIC_SEQ_CST); continue; }
        int to = -1;
        if (timeout != XM_NO_TIMEOUT) {
            uint64_t el = tt_tick_ms() - start;
            if (el >= timeout) { tt_set_last_error(1460 /* ERROR_TIMEOUT */); break; }
            to = (int)(timeout - el);
        }
        pollfd p[2] = { { fd, POLLIN, 0 }, { mq ? mq->xwait_fd1 - 1 : -1, POLLIN, 0 } };
        int k = poll(p, mq ? 2 : 1, to);
        if (k < 0 && errno != EINTR) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); break; }
        if (k > 0 && (p[1].revents & POLLIN)) { uint64_t v; ssize_t r = read(mq->xwait_fd1 - 1, &v, sizeof v); (void)r; }
        if (k > 0 && p[0].revents) {
            ok = tt_xm_read(fd, rep, out);
            if (!ok) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);   /* the owner ended meanwhile */
            break;
        }
    }
    if (mq) __atomic_store_n(&mq->xwaiting, prev, __ATOMIC_SEQ_CST);
    return ok;
}
/* one request to the owner of h and its reply; false with the error set */
static bool xm_call(HWND h, tt_xm_hdr *req, const void *data, size_t n, tt_xm_hdr *rep, std::vector<uint8_t> *out, UINT flags = 0, UINT timeout = XM_NO_TIMEOUT)
{
    pid_t pid = tt_xwin_owner(h, NULL);
    if (!pid) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
    req->hwnd = (uint32_t)(uintptr_t)h;
    req->flags = flags & ~(XMF_MEMFD | XMF_TEXTLEN);
    req->timeout = timeout;
    /* A window that is there is waited for, as Windows waits (R1: a busy broker or a loaded host gave
     * ERROR_INVALID_WINDOW_HANDLE for a live window): the connection is tried again while the window exists,
     * within the caller's timeout; only an owner that cannot be reached at all (no broker) fails at once */
    int fd = -1, broken = 0;
    uint64_t t0 = tt_tick_ms();
    for (;;) {
        int err;
        fd = tt_xm_acquire(pid, false, &err);
        if (fd >= 0) {
            if (tt_xm_write(fd, req, data, n)) break;
            tt_xm_release(fd, false); fd = -1;   /* a kept connection whose owner went: a new one */
            if (++broken > 2) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
            continue;
        }
        if ((err != 1460 && err != 1816) || tt_xwin_owner(h, NULL) != pid) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return false; }
        if (timeout != XM_NO_TIMEOUT && tt_tick_ms() - t0 >= timeout) { tt_set_last_error(1460 /* ERROR_TIMEOUT */); return false; }
        usleep(5000);
    }
    bool ok = xm_wait_reply(fd, flags, timeout, rep, out);
    tt_xm_release(fd, ok);   /* after a timeout the reply would come late: the connection goes */
    if (ok && rep->status) { tt_set_last_error(rep->status); return false; }
    return ok;
}
/* SendMessage(Timeout) to another process's window */
static bool xproc_send(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from, UINT flags, UINT timeout, LRESULT *res)
{
    bool ansi = from == 1;
    uint32_t fixed;
    int kind = xm_kind(m, wp, &fixed);
    if (kind == MK_REFUSE) { tt_set_last_error(1159 /* ERROR_MESSAGE_SYNC_ONLY */); return false; }
    if (kind == MK_STR_IN && xm_item_data(h, m)) kind = MK_RAW;   /* the receiver checks its style itself, too */
    if (m == 0x0229) wp = 0;   /* WM_MDIGETACTIVE: wParam is not used */
    if (kind != MK_RAW && kind != MK_GETSEL && !lp) kind = MK_RAW;   /* nothing to copy */
    if (kind == MK_GETSEL && !wp && !lp) kind = MK_RAW;
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_SEND; req.msg = m; req.from = kind == MK_RAW || kind == MK_GETSEL ? (from ? from : 2) : 2;
    req.wp = (uint64_t)wp; req.lp = (uint64_t)(int64_t)lp;
    std::vector<uint8_t> data, out;
    switch (kind) {
    case MK_STR_IN: case MK_STR_OPT: put_wstr(data, (const void *)lp, ansi); break;
    case MK_TEXT_OUT: if ((int)wp <= 0) { *res = 0; return true; } req.arg[0] = (uint32_t)wp; break;
    case MK_LBTEXT_OUT: break;   /* the receiver asks the length itself, on the window's thread (H2) */
    case MK_EMLINE: req.arg[0] = *(const uint16_t *)lp; break;   /* the buffer's size, in its first word */
    case MK_COPYDATA: {
        const COPYDATASTRUCT_ *c = (const COPYDATASTRUCT_ *)lp;
        uint64_t d = (uint64_t)c->dwData; uint32_t cb = c->lpData ? c->cbData : 0;
        if (cb > TT_XM_MAX - 12) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }   /* (64 MiB: Windows has no fixed limit) */
        put(data, &d, 8); put(data, &cb, 4);
        if (cb) put(data, c->lpData, cb);
        break;
    }
    case MK_WINDOWPOS: { xm_wpos o; wpos_out((const WINDOWPOS *)lp, &o); put(data, &o, sizeof o); break; }
    case MK_FIXED: put(data, (const void *)lp, fixed & 0xFFFF); break;
    case MK_NCCALC:
        if (wp) { const NCCALCSIZE_PARAMS_ *p = (const NCCALCSIZE_PARAMS_ *)lp; put(data, p->rgrc, 48); xm_wpos o = {}; if (((WINDOWPOS *)p->lppos_)) wpos_out((const WINDOWPOS *)p->lppos_, &o); put(data, &o, sizeof o); }
        else put(data, (const void *)lp, 16);
        break;
    case MK_ARRAY_IN:
        if ((size_t)(UINT)wp > XM_MAX_CHARS / 2) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        put(data, (const void *)lp, (size_t)(UINT)wp * 4);
        break;
    case MK_ARRAY_OUT: break;
    case MK_MSG_IN: {
        const MSG *g = (const MSG *)lp;
        xm_msgw x = { (uint32_t)(uintptr_t)g->hwnd, g->message, (uint64_t)g->wParam, (uint64_t)(int64_t)g->lParam, g->time, g->pt.x, g->pt.y, 0 };
        put(data, &x, sizeof x);
        break;
    }
    case MK_DEVBCAST: {
        uint32_t size; memcpy(&size, (const void *)lp, 4);
        if (size < 12 || size > 65536) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        put(data, (const void *)lp, size);
        break;
    }
    }
    if (kind == MK_RAW) req.from = from ? from : 2;
    if (!xm_call(h, &req, data.data(), data.size(), &rep, &out, flags, timeout)) return false;
    LRESULT r = (LRESULT)rep.result;
    const WCHAR *txt = (const WCHAR *)out.data(); int nt = (int)(out.size() / 2);
    switch (kind) {
    case MK_TEXT_OUT: r = text_back(txt, nt, (void *)lp, (int)wp, ansi, true); break;
    case MK_LBTEXT_OUT:
        if (r < 0) break;
        if (rep.flags & XMF_ITEMDATA) {   /* a box without strings: its item data, as wide as our pointers */
            if (out.size() != 8) { r = -1; break; }
            uint64_t v; memcpy(&v, out.data(), 8);
            *(ULONG_PTR *)lp = (ULONG_PTR)v; r = (LRESULT)sizeof(ULONG_PTR);
            break;
        }
        /* never more than the receiver said it wrote: the buffer holds the item (GETTEXTLEN + 1, the caller's
         * part of the contract), not whatever another process sends */
        if ((size_t)nt > (size_t)r) nt = (int)r;
        r = text_back(txt, nt, (void *)lp, nt + 1 + (ansi ? nt * 2 : 0), ansi, true);
        break;
    case MK_EMLINE: r = text_back(txt, nt, (void *)lp, (int)req.arg[0], ansi, false); break;
    case MK_WINDOWPOS: if (out.size() == sizeof(xm_wpos)) wpos_in((const xm_wpos *)out.data(), (WINDOWPOS *)lp); break;
    case MK_FIXED: if ((fixed & XF_OUT) && out.size() == (fixed & 0xFFFF)) memcpy((void *)lp, out.data(), fixed & 0xFFFF); break;
    case MK_NCCALC:
        if (wp && out.size() == 48 + sizeof(xm_wpos)) { NCCALCSIZE_PARAMS_ *p = (NCCALCSIZE_PARAMS_ *)lp; memcpy(p->rgrc, out.data(), 48); if (((WINDOWPOS *)p->lppos_)) wpos_in((const xm_wpos *)(out.data() + 48), ((WINDOWPOS *)p->lppos_)); }
        else if (!wp && out.size() == 16) memcpy((void *)lp, out.data(), 16);
        break;
    case MK_GETSEL:
        if (out.size() == 8) { if (wp) memcpy((void *)wp, out.data(), 4); if (lp) memcpy((void *)lp, out.data() + 4, 4); }
        break;
    case MK_ARRAY_OUT:
        if (r > 0 && out.size() % 4 == 0) { size_t k = out.size() / 4; if (k > (size_t)(UINT)wp) k = (UINT)wp; if (k > (size_t)r) k = (size_t)r; memcpy((void *)lp, out.data(), k * 4); }
        break;
    }
    *res = r;
    return true;
}

/* the receiver's side: the marshaled parameters rebuilt in the allocation of the sent message. false:
 * refused (*err): the request does not fit the message (H1: such requests had lParam dereferenced as the
 * sender's raw address, and WM_SETTEXT with any address read our memory into the title) */
struct xm_built { tt_sent *s; int kind; size_t cap; };
static LRESULT lbtext_run(tt_sent *s);
static bool item_data_box(tt_window *w, UINT m)
{
    bool lb = (m >= 0x0180 && m <= 0x01A2), cb = (m >= 0x0140 && m <= 0x0158);
    if ((!lb && !cb) || m == 0x018D || m == 0x0145 || m == 0x0196) return false;   /* LB_DIR, CB_DIR, LB_ADDFILE always take a path */
    return (w->style & 0x30 /* OWNERDRAWFIXED | OWNERDRAWVARIABLE */) && !(w->style & (lb ? 0x40u : 0x200u) /* HASSTRINGS */);
}
static bool xm_build(const tt_xm_hdr *q, const uint8_t *d, size_t n, tt_window *w, xm_built *b, DWORD *err)
{
    uint32_t fixed = 0;
    int kind = xm_kind(q->msg, (WPARAM)q->wp, &fixed);
    *err = ERROR_INVALID_PARAMETER;
    if (kind == MK_REFUSE) { *err = 1159 /* ERROR_MESSAGE_SYNC_ONLY */; return false; }
    if (q->msg == 0x0229 && q->wp) return false;   /* WM_MDIGETACTIVE: wParam unused, never an address */
    bool set = kind == MK_GETSEL ? (q->wp || q->lp) : q->lp != 0;
    if (kind == MK_STR_IN && !n && q->lp && item_data_box(w, q->msg)) { kind = MK_RAW; }   /* item data: a value, decided by our own style */
    else if (kind != MK_RAW && !set) { if (n) return false; kind = MK_RAW; }   /* no parameter: nothing to rebuild (lParam 0) */
    size_t extra = 0, cap = 0;
    switch (kind) {
    case MK_RAW: if (n) return false; break;
    case MK_STR_IN: case MK_STR_OPT: if (!n || n % 2 || ((const WCHAR *)d)[n / 2 - 1]) return false; extra = n; break;
    case MK_TEXT_OUT: case MK_EMLINE:
        if (n) return false;
        cap = (size_t)q->arg[0]; if (cap > XM_MAX_CHARS) cap = XM_MAX_CHARS;   /* a huge claimed size: the text is cut there */
        extra = (cap + 2) * 2; break;
    case MK_LBTEXT_OUT: if (n) return false; break;   /* the buffer is made on the window's thread (lbtext_run) */
    case MK_COPYDATA: if (n < 12) return false; extra = sizeof(COPYDATASTRUCT_) + n; break;
    case MK_WINDOWPOS: if (n != sizeof(xm_wpos)) return false; extra = sizeof(WINDOWPOS); break;
    case MK_FIXED: if (n != (fixed & 0xFFFF)) return false; extra = n; break;
    /* NCCALCSIZE_PARAMS when wParam is set, a RECT when not: the payload says the same (H1: a RECT handed over as
     * NCCALCSIZE_PARAMS was read and written past its end, and the reply followed a garbage lppos) */
    case MK_NCCALC:
        if (q->wp ? n != 48 + sizeof(xm_wpos) : n != 16) return false;
        extra = q->wp ? sizeof(NCCALCSIZE_PARAMS_) + sizeof(WINDOWPOS) : 16; break;
    case MK_GETSEL: if (n) return false; extra = 8; break;
    /* the count in full width (R4: (UINT)wp * 4 wrapped in a 32-bit receiver, and a 64-bit one kept the high half
     * in wParam): the procedure gets exactly the count the payload holds */
    case MK_ARRAY_IN: if (q->wp > XM_MAX_CHARS / 2 || n != (size_t)q->wp * 4) return false; cap = (size_t)q->wp; extra = n; break;
    case MK_ARRAY_OUT: if (n) return false; cap = q->wp > XM_MAX_CHARS / 2 ? XM_MAX_CHARS / 2 : (size_t)q->wp; extra = (cap + 1) * 4; break;
    case MK_MSG_IN: if (n != sizeof(xm_msgw)) return false; extra = sizeof(MSG); break;
    case MK_DEVBCAST: { uint32_t sz; if (n < 12 || n > 65536) return false; memcpy(&sz, d, 4); if (sz != n) return false; extra = n; break; }
    }
    tt_sent *s = (tt_sent *)calloc(1, sizeof *s + extra + 16);
    if (!s) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    uint8_t *x = (uint8_t *)(s + 1);
    x += (16 - ((uintptr_t)x & 15)) & 15;
    s->hwnd = (HWND)(uintptr_t)q->hwnd; s->msg = q->msg; s->from = (uint8_t)(q->from == 1 ? 1 : 2);
    s->w = (WPARAM)q->wp; s->l = kind == MK_RAW ? (LPARAM)(intptr_t)(int64_t)q->lp : 0;   /* never the sender's address for a marshaled kind */
    switch (kind) {
    case MK_STR_IN: case MK_STR_OPT: memcpy(x, d, n); s->l = (LPARAM)x; break;
    case MK_TEXT_OUT: s->l = (LPARAM)x; s->w = (WPARAM)cap; break;
    case MK_LBTEXT_OUT: s->run = lbtext_run; break;
    case MK_EMLINE: { uint16_t c = cap > 0xFFFF ? 0xFFFF : (uint16_t)cap; memcpy(x, &c, 2); s->l = (LPARAM)x; break; }
    case MK_COPYDATA: {
        COPYDATASTRUCT_ *c = (COPYDATASTRUCT_ *)x;
        uint64_t dw; uint32_t cb; memcpy(&dw, d, 8); memcpy(&cb, d + 8, 4);
        if (cb > n - 12) cb = (uint32_t)(n - 12);
        c->dwData = (ULONG_PTR)dw; c->cbData = cb; c->lpData = cb ? x + sizeof *c : NULL;
        if (cb) memcpy(x + sizeof *c, d + 12, cb);
        s->l = (LPARAM)c;
        break;
    }
    case MK_WINDOWPOS: wpos_in((const xm_wpos *)d, (WINDOWPOS *)x); s->l = (LPARAM)x; break;
    case MK_FIXED: case MK_DEVBCAST: memcpy(x, d, n); s->l = (LPARAM)x; break;
    case MK_ARRAY_IN: if (n) memcpy(x, d, n); s->w = (WPARAM)cap; s->l = (LPARAM)x; break;
    case MK_NCCALC:
        if (!q->wp) { memcpy(x, d, 16); s->l = (LPARAM)x; }
        else { NCCALCSIZE_PARAMS_ *p = (NCCALCSIZE_PARAMS_ *)x; memcpy(p->rgrc, d, 48); p->lppos_ = (WINDOWPOS *)(x + sizeof *p); wpos_in((const xm_wpos *)(d + 48), ((WINDOWPOS *)p->lppos_)); s->l = (LPARAM)p; }
        break;
    case MK_GETSEL: s->w = q->wp ? (WPARAM)x : 0; s->l = q->lp ? (LPARAM)(x + 4) : 0; break;
    case MK_ARRAY_OUT: s->w = (WPARAM)cap; s->l = (LPARAM)x; break;
    case MK_MSG_IN: {
        xm_msgw g; memcpy(&g, d, sizeof g);
        MSG *m = (MSG *)x;
        m->hwnd = (HWND)(uintptr_t)g.hwnd; m->message = g.message; m->wParam = (WPARAM)g.wp; m->lParam = (LPARAM)(intptr_t)(int64_t)g.lp;
        m->time = g.time; m->pt.x = g.x; m->pt.y = g.y;
        s->l = (LPARAM)m;
        break;
    }
    }
    b->s = s; b->kind = kind; b->cap = kind == MK_FIXED ? fixed : cap;
    return true;
}
static void xm_reply_data(const tt_sent *s, int kind, size_t cap, std::vector<uint8_t> *out, uint32_t *flags)
{
    switch (kind) {
    case MK_TEXT_OUT: case MK_EMLINE: {
        const WCHAR *t = (const WCHAR *)s->l;
        if ((intptr_t)s->result < 0) break;
        size_t k = (size_t)s->result;
        if (kind != MK_EMLINE) { size_t z = 0; while (z < cap + 1 && t[z]) z++; if (k > z) k = z; }   /* what is really there */
        if (k > cap) k = cap;
        put(*out, t, k * 2);
        break;
    }
    case MK_LBTEXT_OUT:   /* lbtext_run's: the item data, or the text (xcap units) */
        if ((intptr_t)s->result < 0 || !s->xbuf) break;
        if (s->arg[1]) { *flags |= XMF_ITEMDATA; put(*out, s->xbuf, 8); }
        else put(*out, s->xbuf, (size_t)s->arg[0] * 2);
        break;
    case MK_WINDOWPOS: { xm_wpos o; wpos_out((const WINDOWPOS *)s->l, &o); put(*out, &o, sizeof o); break; }
    case MK_FIXED: if (cap & XF_OUT) put(*out, (const void *)s->l, cap & 0xFFFF); break;
    case MK_NCCALC:
        if (s->w) { const NCCALCSIZE_PARAMS_ *p = (const NCCALCSIZE_PARAMS_ *)s->l; put(*out, p->rgrc, 48); xm_wpos o; wpos_out((const WINDOWPOS *)p->lppos_, &o); put(*out, &o, sizeof o); }
        else put(*out, (const void *)s->l, 16);
        break;
    case MK_GETSEL: { uint8_t z[8] = {}; if (s->w) memcpy(z, (const void *)s->w, 4); if (s->l) memcpy(z + 4, (const void *)s->l, 4); put(*out, z, 8); break; }
    case MK_ARRAY_OUT:
        if ((intptr_t)s->result > 0) { size_t k = (size_t)s->result; if (k > cap) k = cap; put(*out, (const void *)s->l, k * 4); }
        break;
    }
}
/* LB_GETTEXT / CB_GETLBTEXT of another process, on the window's thread: the length asked here, the buffer
 * made to fit it, both in one go (H2: the sender asked the length in a round trip of its own and the
 * receiver trusted the size it then claimed: a heap overflow with a crafted size, or with an item that grew
 * in between). A box that keeps no strings gives its item data, as on Windows. xbuf: the text or the data;
 * arg[0]: its length in units; arg[1]: 1 for item data */
static LRESULT lbtext_run(tt_sent *s)
{
    tt_window *w = tt_window_get(s->hwnd);
    if (!w) return -1;
    bool lb = s->msg == 0x0189;
    if (item_data_box(w, lb ? 0x0180 : 0x0143)) {
        uint64_t *v = (uint64_t *)calloc(1, 16);
        if (!v) return -1;
        LRESULT r = call_wndproc_from(w, s->msg, s->w, (LPARAM)v, true, MAP_SEND);
        if (r >= 0) { s->xbuf = v; s->arg[1] = 1; }   /* (zero-extended: calloc) */
        else free(v);
        return r;
    }
    LRESULT len = call_wndproc_from(w, lb ? 0x018A : 0x0149, s->w, 0, true, MAP_SEND);
    if (len < 0) return len;
    if ((uint64_t)len > XM_MAX_CHARS) return -1;
    WCHAR *t = (WCHAR *)calloc((size_t)len + 2, 2);
    if (!t) return -1;
    LRESULT r = call_wndproc_from(w, s->msg, s->w, (LPARAM)t, true, MAP_SEND);
    if (r < 0) { free(t); return r; }
    size_t k = 0; while (k < (size_t)len + 1 && t[k]) k++;   /* what is really there, within the buffer */
    if ((uint64_t)r < k) k = (size_t)r;
    s->xbuf = t; s->arg[0] = k;
    return r;
}
/* the answer to another process's SEND / CALL, on the thread that ran it. It never waits for a sender that
 * does not read (M3: a full socket blocked the window's thread for good): the reply then goes to the
 * connection's thread, which sends it */
static LRESULT xc_run(tt_sent *s);
static void xm_answer(tt_sent *s)
{
    tt_xm_hdr r = {};
    r.op = s->run == xc_run ? XM_CALL : XM_SEND; r.hwnd = (uint32_t)(uintptr_t)s->hwnd; r.msg = s->msg;
    r.result = (uint64_t)(int64_t)s->result;
    std::vector<uint8_t> out;
    if (s->run != xc_run) xm_reply_data(s, s->xkind, s->xcap, &out, &r.flags);
    free(s->xbuf); s->xbuf = NULL;
    if (tt_xm_send(s->xsock - 1, &r, out.data(), out.size(), true) >= 0) return;   /* sent, or a sender that is gone: nothing to tell */
    uint8_t *p = (uint8_t *)malloc(sizeof r + out.size());
    if (!p) return;
    memcpy(p, &r, sizeof r); if (!out.empty()) memcpy(p + sizeof r, out.data(), out.size());
    s->xpend = p; s->xpend_n = sizeof r + out.size();
}
/* queue s to w's thread and wait for it (a native thread: futex on done); false: the window or its
 * thread went away, or the sender closed the connection (gave up): s is abandoned (or freed) then */
static bool xm_run_wait(tt_window *w, tt_sent *s, int sock)
{
    s->kind = SENT_WAIT; s->sender = NULL; s->xsock = sock + 1;
    if (!queue_sent(w->thread, s)) { free(s); return false; }
    for (;;) {
        int d = __atomic_load_n(&s->done, __ATOMIC_ACQUIRE);
        if (d == 1) return true;
        if (d == 4) { free(s); return false; }   /* dropped with the thread's queue */
        struct timespec ts = { 0, 20000000 };
        tt_futex_wait((uint32_t *)&s->done, (uint32_t)d, &ts);
        if ((d = __atomic_load_n(&s->done, __ATOMIC_ACQUIRE)) == 1) return true;
        if (d == 3 || d == 4) continue;   /* being answered; dropped */
        pollfd p = { sock, POLLRDHUP, 0 };
        /* a window its own handler destroys still answers (M5) */
        bool gone = (w->destroyed && !__atomic_load_n(&s->started, __ATOMIC_ACQUIRE)) || w->thread->finished
                    || (poll(&p, 1, 0) > 0 && (p.revents & (POLLRDHUP | POLLHUP | POLLERR)));
        if (gone && sent_abandon(s)) return false;
    }
}
/* XM_CALL operations, on the window's thread */
static WINAPI HWND tt_SetParent(HWND h, HWND p);
static WINAPI BOOL tt_SetWindowPos(HWND h, HWND after, int x, int y, int cx, int cy, UINT flags);
static WINAPI BOOL tt_ShowWindow(HWND h, int cmd);
static WINAPI BOOL tt_EnableWindow(HWND h, BOOL e);
static LONG_PTR set_window_long(HWND h, int idx, LONG_PTR v, bool unicode);
static WINAPI HWND tt_SetFocus(HWND h);
static HWND embed_root(tt_window *w);
static LRESULT xc_run(tt_sent *s)
{
    switch (s->msg) {
    /* HWNDs are 32-bit values: sign-extended, so HWND_MESSAGE (-3) of a 32-bit sender is -3 here too (L4:
     * it arrived as 0xFFFFFFFD in a 64-bit process, and SetParent failed) */
    case XC_SETPARENT: return (LRESULT)tt_SetParent(s->hwnd, (HWND)(intptr_t)(int32_t)s->w);
    case XC_SETWINDOWPOS: return tt_SetWindowPos(s->hwnd, (HWND)(intptr_t)(int32_t)s->w, (int32_t)s->arg[0], (int32_t)(s->arg[0] >> 32), (int32_t)s->arg[1], (int32_t)(s->arg[1] >> 32), (UINT)s->l);
    case XC_SHOWWINDOW: return tt_ShowWindow(s->hwnd, (int)s->w);
    case XC_ENABLE: return tt_EnableWindow(s->hwnd, (BOOL)s->w);
    case XC_SETLONG: return set_window_long(s->hwnd, (int)(int32_t)s->w, (LONG_PTR)s->l, true);
    case XC_DESTROY: { tt_window *w = tt_window_get(s->hwnd); return w ? destroy_window(w, DESTROY_CALL) : 0; }
    case XC_SETFOCUS: return (LRESULT)tt_SetFocus(s->hwnd);
    }
    return 0;
}
/* the window indexes another process may not set: addresses of this process (Windows: ERROR_ACCESS_DENIED).
 * Checked here, not only by the sender (H1: a client writing its own packets set any window procedure) */
static bool xc_setlong_denied(tt_window *w, int idx)
{
    if (idx == GWL_WNDPROC || idx == GWLP_HINSTANCE) return true;
    /* DWLP_DLGPROC of any dialog: a window whose class has the dialog's extra bytes (DLGWINDOWEXTRA), custom
     * dialog classes too, not only the stock one */
    return idx == (int)sizeof(LRESULT) /* DWLP_DLGPROC */ && w->cls->wnd_extra >= 30 /* DLGWINDOWEXTRA */;
}
/* another process's request about our windows (xwindow.cpp, on the connection's native thread); peer: its
 * pid (SO_PEERCRED) */
static void xm_list(HWND parent, uint32_t qflags, std::vector<uint8_t> *out);
static uint64_t prefix_key(void);
void tt_user_xm_serve(const tt_xm_hdr *q, const uint8_t *d, size_t n, tt_xm_hdr *r, std::vector<uint8_t> *out, int sock, pid_t peer)
{
    HWND h = (HWND)(uintptr_t)q->hwnd;
    if (q->op == XM_LIST) { if (n) { r->status = ERROR_INVALID_PARAMETER; return; } r->arg[0] = prefix_key(); xm_list(h, q->flags, out); return; }
    if (q->op == XM_WINEVENT) {   /* an event of the peer's (its window, or anything NotifyWinEvent named) for our hooks */
        if (n || peer <= 0) { r->status = ERROR_INVALID_PARAMETER; return; }
        wev_local(q->msg, h, (LONG)(int32_t)q->wp, (LONG)(int32_t)q->lp, (DWORD)q->arg[0], (DWORD)q->arg[1], true, (uint32_t)peer, NULL);
        return;
    }
    tt_window *w = tt_window_get(h);
    if (!w || w->destroyed) { r->status = ERROR_INVALID_WINDOW_HANDLE; return; }
    switch (q->op) {
    case XM_QUERY: {   /* the stored class name and text, without asking the window (GetWindowText of another process's window) */
        if (n) break;
        pthread_mutex_lock(&win_lock);
        if ((w = tt_window_get(h))) {
            put(*out, w->cls->name, (tt_wcslen(w->cls->name) + 1) * 2);
            static const WCHAR none[1] = { 0 };
            const WCHAR *t = w->title ? w->title : none;
            put(*out, t, (tt_wcslen(t) + 1) * 2);
        } else r->status = ERROR_INVALID_WINDOW_HANDLE;
        pthread_mutex_unlock(&win_lock);
        return;
    }
    case XM_POST: {
        if (n) break;
        /* Titania's internal messages carry function pointers: never from another process */
        if (q->msg == TT_WM_CONFIGURE || q->msg == TT_WM_CALL) return;
        /* parameters that point at memory: refused here, too (H1: they arrived with the sender's address) */
        if (pointer_message(q->msg, (WPARAM)q->wp, (LPARAM)(intptr_t)(int64_t)q->lp)) { r->status = 1159 /* ERROR_MESSAGE_SYNC_ONLY */; return; }
        /* a timer procedure from another process is never called: the message is dropped (Windows ignores it) */
        if ((q->msg == WM_TIMER || q->msg == 0x0118 /* WM_SYSTIMER */) && q->lp) return;
        if (!queue_post(w->thread, h, q->msg, (WPARAM)q->wp, (LPARAM)(intptr_t)(int64_t)q->lp)) r->status = 1816 /* ERROR_NOT_ENOUGH_QUOTA */;
        return;
    }
    case XM_NOTIFY: {
        if (n || pointer_message(q->msg, (WPARAM)q->wp, (LPARAM)(intptr_t)(int64_t)q->lp)) { r->status = 1159 /* ERROR_MESSAGE_SYNC_ONLY */; return; }
        if (q->msg == TT_WM_CONFIGURE || q->msg == TT_WM_CALL) return;
        tt_sent *s = (tt_sent *)calloc(1, sizeof *s);
        if (!s) { r->status = ERROR_NOT_ENOUGH_MEMORY; return; }
        s->hwnd = h; s->msg = q->msg; s->from = (uint8_t)(q->from == 1 ? 1 : 2); s->w = (WPARAM)q->wp; s->l = (LPARAM)(intptr_t)(int64_t)q->lp;
        s->kind = SENT_NOTIFY;
        if (!queue_sent(w->thread, s)) r->status = ERROR_INVALID_WINDOW_HANDLE;
        return;
    }
    case XM_SEND: case XM_CALL: {
        if (q->op == XM_SEND && (q->msg == TT_WM_CONFIGURE || q->msg == TT_WM_CALL)) break;
        if ((q->flags & SMTO_ABORTIFHUNG_) && thread_hung(w->thread)) { r->status = 1460 /* ERROR_TIMEOUT */; return; }
        xm_built b = {};
        if (q->op == XM_CALL) {
            if (n) break;
            if (q->msg == XC_CHILD_ADD || q->msg == XC_CHILD_REMOVE) { xchild_note(h, (HWND)(uintptr_t)q->wp, q->msg == XC_CHILD_ADD); return; }
            if ((q->msg < XC_SETPARENT || q->msg > XC_SETLONG) && q->msg != XC_SETFOCUS) break;
            /* SetFocus on our window only from the process it is embedded in (their input is shared) */
            if (q->msg == XC_SETFOCUS) {
                HWND root = embed_root(w);
                if (!root || !peer || tt_xembed_host(root) != peer || !w->visible || !w->enabled) { r->status = ERROR_ACCESS_DENIED; return; }
            }
            if (q->msg == XC_SETLONG && xc_setlong_denied(w, (int)(int32_t)q->wp)) { r->status = ERROR_ACCESS_DENIED; return; }
            /* DestroyWindow refuses another process's window; the one exception is a parent's process
             * destroying its children in this one (destroy_window): only that process may ask */
            if (q->msg == XC_DESTROY) {
                HWND par = w->parent;
                if (!par || tt_window_get(par) || !peer || tt_xwin_owner(par, NULL) != peer) { r->status = ERROR_ACCESS_DENIED; return; }
            }
            b.s = (tt_sent *)calloc(1, sizeof *b.s);
            if (!b.s) { r->status = ERROR_NOT_ENOUGH_MEMORY; return; }
            b.s->hwnd = h; b.s->msg = q->msg; b.s->w = (WPARAM)q->wp; b.s->l = (LPARAM)(intptr_t)(int64_t)q->lp;
            b.s->arg[0] = q->arg[0]; b.s->arg[1] = q->arg[1]; b.s->run = xc_run;
            if (q->flags & 0x10000 /* asynchronous (ShowWindowAsync, SWP_ASYNCWINDOWPOS) */) {
                b.s->kind = SENT_NOTIFY;
                if (!queue_sent(w->thread, b.s)) r->status = ERROR_INVALID_WINDOW_HANDLE;
                return;
            }
        } else {
            DWORD err;
            if (!xm_build(q, d, n, w, &b, &err)) { r->status = err; return; }
        }
        b.s->xkind = (uint8_t)b.kind; b.s->xcap = (uint32_t)b.cap;
        if (!xm_run_wait(w, b.s, sock)) { r->status = ERROR_INVALID_WINDOW_HANDLE; return; }
        if (b.s->xpend) {   /* the window's thread found the socket full */
            tt_xm_hdr rh; memcpy(&rh, b.s->xpend, sizeof rh);
            if (!tt_xm_write(sock, &rh, (const uint8_t *)b.s->xpend + sizeof rh, b.s->xpend_n - sizeof rh)) shutdown(sock, SHUT_RDWR);
            free(b.s->xpend);
        }
        free(b.s);
        r->op = 0;   /* answered by the window's thread (xm_answer) */
        return;
    }
    }
    r->status = ERROR_INVALID_PARAMETER;
}

/* ------------------------------------------------------------------ the watcher of other processes
 * One native thread ("tt-xwatch") waits for
 *   - the replies to SendMessageCallback on other processes' windows: the call returns at once, as on
 *     Windows (M6: it waited for the receiver, for good if it hung); the result goes to the sending
 *     thread as a SENT_REPLY, whose callback runs when that thread next retrieves messages;
 *   - the end of processes whose windows are parents of ours (a pidfd): Windows destroys the children
 *     with their parent, also when its process crashes or is killed (L6: they stayed, with a dangling
 *     parent). */
struct xwatch { int fd; tt_sent *reply; pid_t pid; };
static std::vector<xwatch> *xwatches;
static pthread_mutex_t xwatch_lock = PTHREAD_MUTEX_INITIALIZER;
static int xwatch_efd = -1;
static void xparents_check(void)
{
    std::vector<std::pair<tt_thread *, HWND>> orphans;
    pthread_mutex_lock(&win_lock);
    for (int i = 1; i < MAX_WINDOWS; i++) {
        tt_window *w = windows[i];
        if (!w || w->destroyed || !w->parent || w->parent == HWND_MESSAGE || tt_window_get(w->parent)) continue;
        if (!tt_xwin_owner(w->parent, NULL)) orphans.push_back({ w->thread, w->hwnd });
    }
    pthread_mutex_unlock(&win_lock);
    for (auto &o : orphans) {   /* destroyed by their own threads, as a parent's process asks (XC_DESTROY) */
        tt_sent *s = (tt_sent *)calloc(1, sizeof *s);
        if (!s) continue;
        s->hwnd = o.second; s->msg = XC_DESTROY; s->kind = SENT_NOTIFY; s->run = xc_run;
        queue_sent(o.first, s);
    }
}
static void *xwatch_thread(void *)
{
    pthread_setname_np(pthread_self(), "tt-xwatch");
    std::vector<xwatch> snap;
    std::vector<pollfd> p;
    for (;;) {
        pthread_mutex_lock(&xwatch_lock); snap = *xwatches; pthread_mutex_unlock(&xwatch_lock);
        p.assign(1, pollfd{ xwatch_efd, POLLIN, 0 });
        for (const xwatch &x : snap) p.push_back(pollfd{ x.fd, POLLIN, 0 });
        int k = poll(p.data(), (nfds_t)p.size(), -1);
        if (k < 0) { if (errno == EINTR) continue; return NULL; }
        if (p[0].revents) { uint64_t v; ssize_t r = read(xwatch_efd, &v, sizeof v); (void)r; }
        bool parents = false;
        for (size_t i = 1; i < p.size(); i++) {
            if (!p[i].revents) continue;
            const xwatch &x = snap[i - 1];
            pthread_mutex_lock(&xwatch_lock);
            for (size_t j = 0; j < xwatches->size(); j++) if ((*xwatches)[j].fd == x.fd) { xwatches->erase(xwatches->begin() + (long)j); break; }
            pthread_mutex_unlock(&xwatch_lock);
            if (x.reply) {
                tt_xm_hdr h; std::vector<uint8_t> in;
                if (tt_xm_read(x.fd, &h, &in) && !h.status && h.op == XM_SEND) { x.reply->result = (LRESULT)(int64_t)h.result; queue_sent(x.reply->sender, x.reply); }
                else free(x.reply);   /* the receiver went: no callback (as on Windows) */
            } else parents = true;
            close(x.fd);
        }
        if (parents) xparents_check();
    }
}
static bool xwatch_add(int fd, tt_sent *reply, pid_t pid)
{
    pthread_mutex_lock(&xwatch_lock);
    if (!xwatches) {
        xwatch_efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
        bool ok = xwatch_efd >= 0 && pthread_create(&t, &at, xwatch_thread, NULL) == 0;
        pthread_attr_destroy(&at);
        if (!ok) { if (xwatch_efd >= 0) close(xwatch_efd); xwatch_efd = -1; pthread_mutex_unlock(&xwatch_lock); return false; }
        xwatches = new std::vector<xwatch>;
    }
    bool dup = false;
    if (!reply) for (const xwatch &x : *xwatches) if (!x.reply && x.pid == pid) dup = true;
    if (!dup) xwatches->push_back({ fd, reply, pid });
    pthread_mutex_unlock(&xwatch_lock);
    if (dup) close(fd);
    uint64_t one = 1; ssize_t r = write(xwatch_efd, &one, sizeof one); (void)r;
    return true;
}
/* a window of ours got a parent in process pid: its end destroys ours */
static void xwatch_parent(pid_t pid)
{
#ifdef SYS_pidfd_open
    pthread_mutex_lock(&xwatch_lock);
    bool have = false;
    if (xwatches) for (const xwatch &x : *xwatches) if (!x.reply && x.pid == pid) have = true;
    pthread_mutex_unlock(&xwatch_lock);
    if (have) return;
    int fd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (fd < 0) { if (errno == ESRCH) xparents_check(); return; }   /* it ended already */
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (!xwatch_add(fd, NULL, pid)) close(fd);   /* (one that ended already is readable at once) */
#else
    (void)pid;
#endif
}
/* SendMessageCallback to another process's window: sent on a connection of its own, not waited for */
extern int tt_hbroker_window_messages(pid_t pid, bool enumerate, int *err);
static BOOL xproc_callback(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from, SENDASYNCPROC_ cb, ULONG_PTR data)
{
    pid_t pid = tt_xwin_owner(h, NULL);
    int fd = pid ? tt_hbroker_window_messages(pid, false, NULL) : -1;
    if (fd < 0) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt_xm_hdr req = {};
    req.op = XM_SEND; req.hwnd = (uint32_t)(uintptr_t)h; req.msg = m; req.from = from ? from : 2;
    req.wp = (uint64_t)wp; req.lp = (uint64_t)(int64_t)lp; req.timeout = XM_NO_TIMEOUT;
    tt_sent *s = (tt_sent *)calloc(1, sizeof *s);
    if (!s || !tt_xm_write(fd, &req, NULL, 0)) { free(s); close(fd); tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    s->hwnd = h; s->msg = m; s->kind = SENT_REPLY; s->cb = cb; s->cb_data = data; s->sender = tt_ensure_thread();
    tt_thread_pin(s->sender);   /* the watcher queues the reply to it whenever it comes (as send_async does) */
    if (!xwatch_add(fd, s, 0)) { free(s); close(fd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return TRUE;
}

/* Windows of other processes in lists: XM_LIST entries (top-level windows from top to bottom, or a
 * window's descendants depth-first) */
struct xm_entry { uint32_t hwnd, tid, style, parent; uint16_t ncls, ntext; };
static_assert(sizeof(xm_entry) == 20, "one layout for 32- and 64-bit processes");
/* which prefix this process runs in: lists of windows (EnumWindows, FindWindow) show only the windows of
 * processes of the same prefix, a machine of its own (an application's second instance in another prefix
 * must not hand its command line to the first one); a known HWND works across prefixes */
static uint64_t prefix_key(void)
{
    static uint64_t key;
    uint64_t k = __atomic_load_n(&key, __ATOMIC_RELAXED);
    if (k) return k;
    struct stat st;
    k = tt_prefix && !stat(tt_prefix, &st) ? ((uint64_t)st.st_dev << 40) ^ (uint64_t)st.st_ino ^ 1 : 1;
    __atomic_store_n(&key, k, __ATOMIC_RELAXED);
    return k;
}
static void xm_list(HWND parent, uint32_t qflags, std::vector<uint8_t> *out)
{
    std::vector<HWND> list;
    pthread_mutex_lock(&win_lock);
    if (!parent) sorted_children(NULL, list, (qflags & XMQ_MESSAGE_ONLY) != 0);
    else if (tt_window_get(parent)) { if (qflags & XMQ_RECURSIVE) descendants(parent, list); else sorted_children(parent, list); }
    for (HWND h : list) {
        tt_window *w = tt_window_get(h);
        if (!w) continue;
        static const WCHAR none[1] = { 0 };
        const WCHAR *t = w->title ? w->title : none;
        xm_entry e = { (uint32_t)(uintptr_t)h, (uint32_t)w->thread->tid, w->style, (uint32_t)(uintptr_t)w->parent, (uint16_t)tt_wcslen(w->cls->name), 0 };
        size_t tl = tt_wcslen(t); e.ntext = tl > 0xFFFF ? 0xFFFF : (uint16_t)tl;
        put(*out, &e, sizeof e); put(*out, w->cls->name, e.ncls * 2u); put(*out, t, e.ntext * 2u);
    }
    pthread_mutex_unlock(&win_lock);
}
static bool xm_parse(const std::vector<uint8_t> &in, std::vector<xm_win> &out)
{
    size_t o = 0;
    while (o + sizeof(xm_entry) <= in.size()) {
        xm_entry e; memcpy(&e, in.data() + o, sizeof e); o += sizeof e;
        if (o + (e.ncls + (size_t)e.ntext) * 2 > in.size()) return false;
        xm_win w; w.hwnd = (HWND)(uintptr_t)e.hwnd; w.tid = e.tid; w.style = e.style; w.parent = (HWND)(uintptr_t)e.parent;
        w.cls.assign((const WCHAR *)(in.data() + o), (const WCHAR *)(in.data() + o) + e.ncls); w.cls.push_back(0); o += e.ncls * 2u;
        w.text.assign((const WCHAR *)(in.data() + o), (const WCHAR *)(in.data() + o) + e.ntext); w.text.push_back(0); o += e.ntext * 2u;
        out.push_back(std::move(w));
    }
    return true;
}
/* the windows of process pid (parent 0: its top-level ones), or of parent's owner */
static void xm_windows(pid_t pid, HWND parent, uint32_t qflags, std::vector<xm_win> &out)
{
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_LIST;
    std::vector<uint8_t> data;
    int err, fd = tt_xm_acquire(pid, true, &err);
    if (fd < 0) return;
    req.hwnd = (uint32_t)(uintptr_t)parent; req.flags = qflags;
    /* answered by the owner's connection thread, not a window's: a process that takes long is stopped or stuck,
     * and is skipped for a while (M4: every FindWindow / EnumWindows / broadcast waited 5 s for it) */
    bool ok = tt_xm_write(fd, &req, NULL, 0) && xm_wait_reply(fd, SMTO_BLOCK_, 1000, &rep, &data);
    tt_xm_release(fd, ok);
    if (!ok) tt_xm_unreachable(pid);
    if (ok && !rep.status && (parent || rep.arg[0] == prefix_key())) xm_parse(data, out);   /* the top-level windows of this prefix only */
}
static void foreign_toplevels_ex(std::vector<xm_win> &out, bool msg_only)
{
    std::vector<pid_t> pids;
    tt_xwin_pids(&pids);
    for (pid_t p : pids) xm_windows(p, NULL, msg_only ? XMQ_MESSAGE_ONLY : 0, out);
}
static void foreign_toplevels(std::vector<HWND> &out)
{
    std::vector<xm_win> v;
    foreign_toplevels_ex(v, false);
    for (const xm_win &w : v) out.push_back(w.hwnd);
}
/* descendants of a window of another process, depth-first */
static void foreign_descendants(HWND parent, std::vector<xm_win> &out)
{
    pid_t pid = tt_xwin_owner(parent, NULL);
    if (pid) xm_windows(pid, parent, XMQ_RECURSIVE, out);
}
static bool foreign_strings(HWND h, std::vector<WCHAR> *cls, std::vector<WCHAR> *text);
static void xchildren_of(HWND parent, std::vector<HWND> &out);
/* the direct children of parent that belong to other processes: all of a foreign parent's, or the
 * windows of other processes our window was made the parent of */
static void foreign_children(HWND parent, std::vector<xm_win> &out)
{
    if (pid_t pid = tt_xwin_owner(parent, NULL)) { xm_windows(pid, parent, 0, out); return; }
    std::vector<HWND> xs; xchildren_of(parent, xs);
    for (HWND x : xs) {
        xm_win w; w.hwnd = x; w.parent = parent;
        w.tid = (uint32_t)0; tt_xwin_owner(x, &w.tid);
        tt_xwin_info xi; w.style = tt_xwin_query(x, &xi) ? xi.style : 0;
        if (foreign_strings(x, &w.cls, &w.text)) out.push_back(std::move(w));
    }
}
static void foreign_thread_toplevels(DWORD tid, std::vector<HWND> &out)
{
    std::vector<pid_t> pids;
    tt_xwin_pids(&pids);
    for (pid_t p : pids) {
        std::vector<xm_win> v;
        xm_windows(p, NULL, 0, v); xm_windows(p, NULL, XMQ_MESSAGE_ONLY, v);
        for (const xm_win &w : v) if (w.tid == tid) out.push_back(w.hwnd);
        if (!out.empty()) return;   /* a thread lives in one process */
    }
}
static int wcscmp_ci(const WCHAR *a, const WCHAR *b);
static tt_class *find_class(const void *name, bool unicode);
static bool foreign_match(const xm_win &w, const void *cls, const void *title, bool unicode)
{
    if (cls) {
        WCHAR n[128];
        if ((uintptr_t)cls < 0x10000) {   /* an atom: ours names the class (the system classes' are the same everywhere) */
            pthread_mutex_lock(&win_lock); tt_class *c = find_class(cls, unicode); if (c) memcpy(n, c->name, sizeof n); pthread_mutex_unlock(&win_lock);
            if (!c) return false;
        } else class_name_from(cls, unicode, n);
        if (wcscmp_ci(n, w.cls.data())) return false;
    }
    if (title) {
        WCHAR *t = unicode ? (WCHAR *)title : tt_acp2w((const char *)title, -1);
        bool eq = !wcscmp_ci(w.text.data(), t);
        if (!unicode) free(t);
        if (!eq) return false;
    }
    return true;
}
/* our windows' children in other processes (SetParent across processes): parent -> child, under win_lock */
struct xchild { HWND parent, child; };
static std::vector<xchild> *xchildren;
static void xchild_note(HWND parent, HWND child, bool add)
{
    pthread_mutex_lock(&win_lock);
    if (!xchildren) xchildren = new std::vector<xchild>;
    for (size_t i = 0; i < xchildren->size(); i++) if ((*xchildren)[i].child == child) { xchildren->erase(xchildren->begin() + (long)i); break; }
    if (add && tt_window_get(parent)) xchildren->push_back({ parent, child });
    pthread_mutex_unlock(&win_lock);
}
/* the other processes' windows that are children of our window parent (live ones) */
static void xchildren_of(HWND parent, std::vector<HWND> &out)
{
    std::vector<HWND> v;
    pthread_mutex_lock(&win_lock);
    if (xchildren) for (const xchild &c : *xchildren) if (c.parent == parent) v.push_back(c.child);
    pthread_mutex_unlock(&win_lock);
    for (HWND c : v) if (tt_xwin_owner(c, NULL)) out.push_back(c);
}
/* GetWindowText / GetClassName of another process's window: the stored strings, as Windows reads them
 * without asking the window */
static bool foreign_strings(HWND h, std::vector<WCHAR> *cls, std::vector<WCHAR> *text)
{
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_QUERY;
    std::vector<uint8_t> out;
    if (!xm_call(h, &req, NULL, 0, &rep, &out, SMTO_BLOCK_, 5000)) return false;
    const WCHAR *p = (const WCHAR *)out.data(); size_t n = out.size() / 2, i = 0;
    while (i < n && p[i]) i++;
    if (i >= n) return false;
    if (cls) cls->assign(p, p + i + 1);
    size_t j = i + 1;
    while (j < n && p[j]) j++;
    if (j >= n) return false;
    if (text) text->assign(p + i + 1, p + j + 1);
    return true;
}
/* an operation on another process's window run by its thread (XM_CALL); false with the error set */
static bool xcall(HWND h, uint32_t op, uint64_t wp, uint64_t lp, uint64_t a0, uint64_t a1, LRESULT *res, bool async)
{
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_CALL; req.msg = op; req.wp = wp; req.lp = lp; req.arg[0] = a0; req.arg[1] = a1;
    std::vector<uint8_t> out;
    bool book = op == XC_CHILD_ADD || op == XC_CHILD_REMOVE;   /* the owner's connection thread answers these itself */
    if (!xm_call(h, &req, NULL, 0, &rep, &out, async ? 0x10000 : book ? SMTO_BLOCK_ : 0, book ? 5000 : XM_NO_TIMEOUT)) return false;
    if (res) *res = (LRESULT)rep.result;
    return true;
}

/* SendNotifyMessage / SendMessageCallback: the own thread's window runs the message at once; another
 * thread's gets it as a sent message without the sender waiting */
static BOOL send_async(HWND h, UINT m, WPARAM w, LPARAM l, SENDASYNCPROC_ cb, ULONG_PTR data, int kind, uint8_t from)
{
    if ((uintptr_t)h == 0xFFFF) {                   /* HWND_BROADCAST: every top-level window, other processes' too */
        std::vector<HWND> list;
        pthread_mutex_lock(&win_lock); sorted_children(NULL, list); pthread_mutex_unlock(&win_lock);
        foreign_toplevels(list);
        for (HWND t : list) send_async(t, m, w, l, cb, data, kind, from);
        return TRUE;
    }
    tt_window *win = tt_window_get(h);
    if (!win && tt_xwin_owner(h, NULL)) {           /* another process's window */
        if (pointer_message(m, w, l)) { tt_set_last_error(1159 /* ERROR_MESSAGE_SYNC_ONLY */); return FALSE; }
        /* the result comes back like a reply: the callback runs when this thread next retrieves messages */
        if (kind == SENT_CALLBACK) return xproc_callback(h, m, w, l, from, cb, data);
        tt_xm_hdr req = {}, rp = {};
        req.op = XM_NOTIFY; req.msg = m; req.from = from ? from : 2; req.wp = (uint64_t)w; req.lp = (uint64_t)(int64_t)l;
        std::vector<uint8_t> out;
        return xm_call(h, &req, NULL, 0, &rp, &out, SMTO_BLOCK_, 5000);
    }
    if (!win) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }   /* bug: TRUE for any handle */
    tt_thread *me = tt_ensure_thread();
    if (win->thread == me) {
        LRESULT r = call_wndproc_from(win, m, w, l, from == 2, MAP_SEND);
        if (cb) cb(h, m, data, r);
        return TRUE;
    }
    if (pointer_message(m, w, l)) { tt_set_last_error(1159 /* ERROR_MESSAGE_SYNC_ONLY */); return FALSE; }
    /* the reply goes to the sender's queue whenever the receiver gets to the message, maybe after the sender ended:
     * pinned, so it is never recycled for another thread meanwhile (review 100 F2: a freed sender was dereferenced) */
    if (kind == SENT_CALLBACK) tt_thread_pin(me);
    tt_sent *s = (tt_sent *)calloc(1, sizeof *s);
    s->hwnd = h; s->msg = m; s->w = w; s->l = l; s->sender = me; s->kind = kind; s->cb = cb; s->cb_data = data; s->from = from;
    queue_sent(win->thread, s);
    return TRUE;
}
static WINAPI BOOL tt_SendNotifyMessageW(HWND h, UINT m, WPARAM w, LPARAM l) { return send_async(h, m, w, l, nullptr, 0, SENT_NOTIFY, 2); }
static WINAPI BOOL tt_SendNotifyMessageA(HWND h, UINT m, WPARAM w, LPARAM l) { return send_async(h, m, w, l, nullptr, 0, SENT_NOTIFY, 1); }
static WINAPI BOOL tt_SendMessageCallbackW(HWND h, UINT m, WPARAM w, LPARAM l, SENDASYNCPROC_ cb, ULONG_PTR data)
{
    return send_async(h, m, w, l, cb, data, cb ? SENT_CALLBACK : SENT_NOTIFY, 2);
}
static WINAPI BOOL tt_SendMessageCallbackA(HWND h, UINT m, WPARAM w, LPARAM l, SENDASYNCPROC_ cb, ULONG_PTR data)
{
    return send_async(h, m, w, l, cb, data, cb ? SENT_CALLBACK : SENT_NOTIFY, 1);
}
/* PostMessage to another process's window: queued there by the owner (the parameters as they are; those
 * pointing at memory are refused, ERROR_MESSAGE_SYNC_ONLY, as on Windows) */
static BOOL xproc_post(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (pointer_message(m, wp, lp)) { tt_set_last_error(1159 /* ERROR_MESSAGE_SYNC_ONLY */); return FALSE; }
    tt_xm_hdr req = {}, rp = {};
    req.op = XM_POST; req.msg = m; req.from = 2; req.wp = (uint64_t)wp; req.lp = (uint64_t)(int64_t)lp;
    std::vector<uint8_t> out;
    return xm_call(h, &req, NULL, 0, &rp, &out, SMTO_BLOCK_, 5000);
}
static WINAPI BOOL tt_PostMessageW(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (!h) return queue_post(tt_ensure_thread(), NULL, m, wp, lp);
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(w != NULL, 1)) return queue_post(w->thread, h, m, wp, lp);
    if (h == (HWND)(LONG_PTR)0xFFFF) {   /* HWND_BROADCAST: every top-level window of the session */
        std::vector<HWND> list;
        pthread_mutex_lock(&win_lock); sorted_children(NULL, list); pthread_mutex_unlock(&win_lock);
        for (HWND t : list) if (tt_window *x = tt_window_get(t)) queue_post(x->thread, t, m, wp, lp);
        std::vector<HWND> others; foreign_toplevels(others);
        for (HWND t : others) xproc_post(t, m, wp, lp);
        return TRUE;
    }
    if (tt_xwin_owner(h, NULL)) return xproc_post(h, m, wp, lp);
    tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE;
}
/* PostMessageA / PostThreadMessageA: characters are queued in UTF-16 (GetMessageA gives them back in the
 * ANSI code page); a WM_CHAR lead byte waits for its trail byte and posts nothing (Windows, Wine) */
static WINAPI BOOL tt_PostThreadMessageW(DWORD tid, UINT m, WPARAM wp, LPARAM lp);
static WINAPI BOOL tt_PostMessageA(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (value_char_msg(m) && !char_atow(m, &wp, MAP_POST)) return TRUE;
    return tt_PostMessageW(h, m, wp, lp);
}
static WINAPI BOOL tt_PostThreadMessageA(DWORD tid, UINT m, WPARAM wp, LPARAM lp)
{
    if (value_char_msg(m) && !char_atow(m, &wp, MAP_POST)) return TRUE;
    return tt_PostThreadMessageW(tid, m, wp, lp);
}
static WINAPI BOOL tt_PostThreadMessageW(DWORD tid, UINT m, WPARAM wp, LPARAM lp)
{
    pthread_mutex_lock(&tt_threads_lock);
    tt_thread *t = tt_threads;
    while (t && (DWORD)t->tid != tid) t = t->next;
    if (t) tt_thread_ref(t);   /* it may end and go once the list lock is let go */
    pthread_mutex_unlock(&tt_threads_lock);
    if (!t) { tt_set_last_error(1444 /* ERROR_INVALID_THREAD_ID */); return FALSE; }
    BOOL r = queue_post(t, NULL, m, wp, lp);
    if (!r && __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE) == &dead_queue) tt_set_last_error(1444 /* ERROR_INVALID_THREAD_ID: it ended */);
    tt_thread_unref(t);
    return r;
}
static WINAPI void tt_PostQuitMessage(int code)
{
    struct tt_msgq *q = my_queue();
    pthread_mutex_lock(&q->lock);
    q->quit = true; q->quit_code = code;
    pthread_mutex_unlock(&q->lock);
    __atomic_or_fetch(&q->changed, (uint32_t)QS_POSTED_, __ATOMIC_RELEASE);
    tt_thread_wake(q->owner);
}

static uint64_t now_ms(void) { return tt_monotonic_100ns() / 10000; }

static void timers_changed_locked(struct tt_msgq *q)
{
    uint64_t e = ~0ull;
    for (tt_timer *t = q->timers; t; t = t->next) if (t->due < e) e = t->due;
    __atomic_store_n(&q->earliest_due, e, __ATOMIC_RELAXED);
}
/* A key-down's characters travel with it (Titania works them out from the layout when the key comes,
 * dead keys included) and are posted by TranslateMessage, as on Windows: a program that does not
 * translate gets no WM_CHAR. Packed: c0 | c1 << 16 | c2 << 32, dead << 48, sys << 49, count << 50,
 * 1 << 52 (worked out, maybe no characters at all). */
static uint64_t key_chars_pack(const WCHAR *c, int n, bool dead, bool sys)
{
    uint64_t v = 0;
    for (int i = 0; i < n && i < 3; i++) v |= (uint64_t)c[i] << (16 * i);
    return v | ((uint64_t)dead << 48) | ((uint64_t)sys << 49) | ((uint64_t)(n > 3 ? 3 : n) << 50) | (1ull << 52);
}
/* the thread's recently retrieved key-downs with characters (a program may translate a copy later,
 * even one whose hwnd it changed: matched by message, wParam, lParam and time) */
struct key_stash { HWND hwnd; UINT msg; WPARAM wp; LPARAM lp; DWORD time; uint64_t xc; };
static __thread key_stash key_stashes[8];
static __thread unsigned key_stash_next;
static void key_chars_stash(const MSG *m, uint64_t xc)
{
    for (key_stash &k : key_stashes)   /* the same message seen again (PM_NOREMOVE, then PM_REMOVE) */
        if (k.xc && k.msg == m->message && k.wp == m->wParam && k.lp == m->lParam && k.time == m->time) { k.xc = xc; return; }
    key_stashes[key_stash_next++ % 8] = { m->hwnd, m->message, m->wParam, m->lParam, m->time, xc };
}
static uint64_t key_chars_take(const MSG *m)
{
    for (key_stash &k : key_stashes)
        if (k.xc && k.msg == m->message && k.wp == m->wParam && k.lp == m->lParam && k.time == m->time) {
            uint64_t v = k.xc; k.xc = 0; return v;
        }
    return 0;
}

/* PeekMessage's hWnd: NULL any, -1 only thread messages (no window), else the window or one of its children */
static bool hwnd_matches(HWND filter, HWND h)
{
    if (!filter) return true;
    if (filter == (HWND)(LONG_PTR)-1) return h == NULL;
    if (h == filter) return true;
    tt_window *w = h ? tt_window_get(h) : nullptr;
    return w && is_descendant(w, filter);
}
static bool range_matches(UINT fmin, UINT fmax, UINT m) { return (!fmin && !fmax) || (m >= fmin && m <= fmax); }
static void remove_entry(struct tt_msgq *q, int i)
{
    /* remove entry i, keeping order */
    for (int j = i; j != q->head; ) { int p = (j + QMAX - 1) % QMAX; q->ring[j] = q->ring[p]; q->hw[j] = q->hw[p]; q->qs[j] = q->qs[p]; q->xc[j] = q->xc[p]; j = p; }
    q->head = (q->head + 1) % QMAX;
}
/* an internal entry left the queue (under q->lock): the class it was reported as is no longer "new"
 * unless another entry of that class is still there (bug: the bit outlived the entry, and a wait whose
 * peeks never covered that class returned at once for ever: MsgWait + PeekMessage(PM_QS_POSTMESSAGE)
 * after one IME commit spun) */
static void internal_left_locked(struct tt_msgq *q, uint16_t qs)
{
    uint32_t rem = q->quit ? (uint32_t)QS_POSTED_ : 0;
    for (int i = q->head; i != q->tail; i = (i + 1) % QMAX) rem |= qs_report(q->qs[i]);
    uint32_t drop = qs_report(qs) & ~rem;
    if (drop) __atomic_and_fetch(&q->changed, ~drop, __ATOMIC_ACQ_REL);
}
/* fetch the next message; returns false if nothing available. Windows' order: posted messages, the
 * quit flag, hardware input, WM_PAINT, WM_TIMER (sent messages are handled before any of them).
 * qsmask (PeekMessage's PM_QS_* high word, 0: all) picks the classes; Titania's internal messages
 * pass any filter. Looking clears the "changed" bits of the classes looked for (GetQueueStatus). */
static bool peek_queue(MSG *out, HWND filter, UINT fmin, UINT fmax, bool remove, bool *hw, uint32_t qsmask)
{
    if (hw) *hw = false;
    struct tt_msgq *q = my_queue();
    uint32_t mask = qsmask ? qsmask : 0xFFFF;
    if (mask & QS_POSTMESSAGE_) mask |= QS_ALLPOSTMESSAGE_ | QS_TIMER_ | QS_HOTKEY_;   /* PM_QS_POSTMESSAGE covers timers and hot keys */
    /* the "new" bits go before the sent messages are handled: one sent meanwhile keeps its
     * QS_SENDMESSAGE (bug: cleared after, a message sent in between was neither handled nor new, and
     * MsgWaitForMultipleObjects slept while the sender waited) */
    if (__atomic_load_n(&q->changed, __ATOMIC_RELAXED) & mask) __atomic_and_fetch(&q->changed, ~(mask & 0xFFFF), __ATOMIC_ACQ_REL);
    process_sent(q);
    /* a timer is due: the lock is taken only then (games poll PeekMessage every frame, often with
     * a timer set that is not due) */
    uint64_t due = __atomic_load_n(&q->earliest_due, __ATOMIC_RELAXED), tnow = due != ~0ull ? now_ms() : 0;
    bool timer_due = due != ~0ull && tnow >= due;
    if ((mask & QS_TIMER_) && timer_due) { pthread_mutex_lock(&q->lock); q->timers_seen = tnow + 1; pthread_mutex_unlock(&q->lock); }   /* timers due now were looked at */
    int key_skipped;   /* ring position (from head) of the first key the filter skipped (below) */
    /* Empty-queue fast path: nothing posted, no quit -> skip the lock. A message posted
     * concurrently is seen on the next call; waiters read their wake sequence before peeking, so no
     * wakeup is lost. */
    if (__atomic_load_n(&q->head, __ATOMIC_ACQUIRE) == __atomic_load_n(&q->tail, __ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&q->quit, __ATOMIC_ACQUIRE))
        goto paint;
    pthread_mutex_lock(&q->lock);
    /* an input-ordered internal message passes any filter, but never a key the filter left in the
     * queue before it (bug: PeekMessage(WM_MOUSEFIRST..WM_MOUSELAST) skipped a queued key and ran the
     * input method's commit behind it: the text came before the key's character) */
    key_skipped = QMAX;
    for (int pass = 0; pass < 2; pass++) {   /* 0: posted (and internal), 1: hardware input */
        for (int i = q->head; i != q->tail; i = (i + 1) % QMAX) {
            MSG *m = &q->ring[i];
            uint16_t c = q->qs[i];
            int pos = (i - q->head + QMAX) % QMAX;
            if (c & QS_INTERNAL_) {
                if (pass != ((c & QS_KEY_) ? 1 : 0)) continue;   /* any filter; input-ordered ones with the input */
                if ((c & QS_KEY_) && key_skipped < pos) continue;
            } else {
                if (pass == 0 ? !(c & QS_POSTED_) : (c & QS_POSTED_)) continue;
                if (!(c & mask) || !hwnd_matches(filter, m->hwnd) || !range_matches(fmin, fmax, m->message)) {
                    if (key_class(c, m->message) && pos < key_skipped) key_skipped = pos;
                    continue;
                }
            }
            *out = *m;
            if (hw) *hw = q->hw[i];
            if (q->xc[i]) key_chars_stash(out, q->xc[i]);   /* for TranslateMessage */
            if (remove) { remove_entry(q, i); if (c & QS_INTERNAL_) internal_left_locked(q, c); }
            pthread_mutex_unlock(&q->lock);
            return true;
        }
        if (pass == 0 && q->quit && (mask & QS_POSTMESSAGE_) && range_matches(fmin, fmax, WM_QUIT)) {
            *out = (MSG){ NULL, WM_QUIT, (WPARAM)q->quit_code, 0, msg_time(), cursor_pos };
            if (remove) q->quit = false;
            pthread_mutex_unlock(&q->lock);
            return true;
        }
    }
    pthread_mutex_unlock(&q->lock);
paint:
    /* WM_PAINT for invalid windows of this thread. The hint is cleared before the scan and set again
     * on a hit, so a window invalidated meanwhile is never missed. */
    if ((mask & QS_PAINT_) && filter != (HWND)(LONG_PTR)-1 && range_matches(fmin, fmax, WM_PAINT) && __atomic_exchange_n(&q->paint_hint, 0, __ATOMIC_ACQ_REL)) {
        bool hit = false;
        FOR_WINDOWS(w) {
            if (!w->destroyed && w->needs_paint && w->visible && w->thread == q->owner && shown_on_screen(w)) {
                hit = true;   /* the hint stays set while any window still needs painting */
                if (!hwnd_matches(filter, w->hwnd)) continue;
                for (tt_window *p = w; (tt_is_child(p)) && (p = tt_window_get(p->parent)) && p->thread == q->owner; )
                    if (p->needs_paint && hwnd_matches(filter, p->hwnd)) w = p;
                *out = (MSG){ w->hwnd, WM_PAINT, 0, 0, msg_time(), cursor_pos };
                __atomic_store_n(&q->paint_hint, 1, __ATOMIC_RELEASE);
                return true;
            }
        }
        if (hit) __atomic_store_n(&q->paint_hint, 1, __ATOMIC_RELEASE);
    }
    /* timers last */
    if ((mask & QS_TIMER_) && timer_due && range_matches(fmin, fmax, WM_TIMER)) {
        pthread_mutex_lock(&q->lock);
        uint64_t now = now_ms();
        for (tt_timer *t = q->timers; t; t = t->next) {
            if (t->due > now || !hwnd_matches(filter, t->hwnd)) continue;
            *out = (MSG){ t->hwnd, WM_TIMER, t->id, (LPARAM)t->proc, msg_time(), cursor_pos };
            if (remove) { t->due = now + (t->ms ? t->ms : 1); timers_changed_locked(q); }
            pthread_mutex_unlock(&q->lock);
            return true;
        }
        pthread_mutex_unlock(&q->lock);
    }
    return false;
}

/* A paint batch: from the first WM_PAINT a thread retrieves until no window of the thread needs
 * painting any more (or the queue is empty), window DCs released meanwhile present together (gdi.cpp,
 * tt_gdi_defer). One WM_PAINT with nothing after it presents at the next retrieval, without delay. */
static __thread bool paint_batch;
static bool paint_pending(struct tt_msgq *q)
{
    if (!__atomic_load_n(&q->paint_hint, __ATOMIC_ACQUIRE)) return false;
    FOR_WINDOWS(w) if (!w->destroyed && w->needs_paint && w->visible && w->thread == q->owner && shown_on_screen(w)) return true;
    return false;
}
static bool peek(MSG *out, HWND filter, UINT fmin, UINT fmax, bool remove, bool *hw = nullptr, uint32_t qsmask = 0)
{
    bool hwl = false;
    bool r = peek_queue(out, filter, fmin, fmax, remove, &hwl, qsmask);
    if (hw) *hw = hwl;
    if (r && out->message == WM_PAINT) {
        if (remove && !paint_batch) { paint_batch = true; tt_gdi_defer(true); }
    } else if (paint_batch && (!r || !paint_pending(my_queue()))) { paint_batch = false; tt_gdi_defer(false); }
    return r;
}

static int64_t next_timer_ms(void)
{
    struct tt_msgq *q = my_queue();
    int64_t best = -1; uint64_t now = now_ms();
    pthread_mutex_lock(&q->lock);
    for (tt_timer *t = q->timers; t; t = t->next) { int64_t d = t->due > now ? (int64_t)(t->due - now) : 0; if (best < 0 || d < best) best = d; }
    pthread_mutex_unlock(&q->lock);
    return best;
}

/* the QS bits of what is in the queue now (GetQueueStatus' low word); a timer that came due since
 * the last look counts as "changed" once */
static uint32_t queue_wake_bits(struct tt_msgq *q)
{
    uint32_t b = 0;
    pthread_mutex_lock(&q->lock);
    bool key_before = false;
    for (int i = q->head; i != q->tail; i = (i + 1) % QMAX) {
        uint32_t r = qs_report(q->qs[i]);
        /* an input-ordered internal message behind a key cannot run yet: not one for MsgWait to run */
        if ((q->qs[i] & QS_INTERNAL_) && (q->qs[i] & QS_KEY_) && key_before) r &= ~(uint32_t)QS_INTERNAL_;
        if (key_class(q->qs[i], q->ring[i].message)) key_before = true;
        b |= r;
    }
    if (q->quit) b |= QS_POSTED_;
    if (q->sent) b |= QS_SENDMESSAGE_;
    if (q->timers) {
        uint64_t now = now_ms();
        bool fresh = false;
        for (tt_timer *t = q->timers; t; t = t->next)
            if (t->due <= now) { b |= QS_TIMER_; if (t->due >= q->timers_seen) fresh = true; }
        if (fresh) __atomic_or_fetch(&q->changed, (uint32_t)QS_TIMER_, __ATOMIC_RELEASE);
        q->timers_seen = now + 1;
    }
    pthread_mutex_unlock(&q->lock);
    if (paint_pending(q)) b |= QS_PAINT_;
    return b;
}
/* ms until the next timer comes due that was not seen due yet (-1: none) */
static int64_t next_unseen_timer_ms(struct tt_msgq *q)
{
    int64_t best = -1; uint64_t now = now_ms();
    pthread_mutex_lock(&q->lock);
    for (tt_timer *t = q->timers; t; t = t->next) {
        if (t->due < q->timers_seen) continue;
        int64_t d = t->due > now ? (int64_t)(t->due - now) : 0;
        if (best < 0 || d < best) best = d;
    }
    pthread_mutex_unlock(&q->lock);
    return best;
}

static void handle_internal(MSG *m);
static bool hit_test_input(MSG *m, bool remove);
static __thread DWORD last_msg_time;   /* GetMessageTime/GetMessagePos: the last message retrieved */
static __thread POINT last_msg_pt;
static WINAPI LONG tt_GetMessageTime(void) { return (LONG)last_msg_time; }
/* the test hook (TITANIA_TEST_HOOKS=1): a key from the compositor (evdev code), as wl_keyboard
 * delivers it to the active window; evdev 0 only says whether the hook is there */
static WINAPI BOOL tt_TitaniaInjectKey(UINT evdev, BOOL down, UINT utf32)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return FALSE;
    if (evdev && !tt_wl_test_key(evdev, down)) tt_user_on_key(tt_window_get(active_hwnd), evdev, down, 0, utf32, false);
    return TRUE;
}
/* test hooks: the compositor holds all of a toplevel's buffers (hold) or releases them; the frame
 * last committed to its surface */
static bool test_hooks_on(void) { const char *e = getenv("TITANIA_TEST_HOOKS"); return e && e[0] == '1'; }
/* test hook: one of Titania's plain internal messages (a thread call, queued like a configure) for
 * the calling thread; it does nothing when run */
bool tt_post_thread_call(tt_thread *t, void (*fn)(void *), void *arg);
static void test_noop_call(void *) {}
static WINAPI BOOL tt_TitaniaTestPostCall(void) { return test_hooks_on() && tt_post_thread_call(tt_ensure_thread(), test_noop_call, nullptr); }
static WINAPI BOOL tt_TitaniaWlTestHold(HWND h, BOOL hold)
{
    tt_window *w = test_hooks_on() ? tt_window_get(h) : nullptr;
    return w && w->wl && tt_wl_test_hold(w->wl, hold);
}
/* test hook: the last frame's pixel with alpha, the alpha multiplier sent (UINT32_MAX: none) and the input
 * region's rectangle count (-1: the whole surface) of a layered / region window */
static WINAPI BOOL tt_TitaniaWlTestCompose(HWND h, int x, int y, DWORD *argb, DWORD *mult, int *input_rects)
{
    tt_window *w = test_hooks_on() ? tt_window_get(h) : nullptr;
    uint32_t a = 0, m = 0;
    if (!w || !w->wl || !tt_wl_test_compose(w->wl, x, y, &a, &m, input_rects)) return FALSE;
    *argb = a; *mult = m;
    return TRUE;
}
static WINAPI DWORD tt_TitaniaWlFramePixel(HWND h, int x, int y)
{
    tt_window *w = test_hooks_on() ? tt_window_get(h) : nullptr;
    return w && w->wl ? tt_wl_test_frame_pixel(w->wl, x, y) : 0xFFFFFFFF;
}
/* test hooks: the frames committed to a toplevel since the last call (probe pixel, damage); pointer
 * input as the compositor sends it (motion at surface x, y; a button with its serial; button 1: the
 * pointer comes back after the compositor's move; 2 / 3: a configure with / without the resizing
 * state); the last
 * xdg_toplevel.move/resize request */
static WINAPI int tt_TitaniaWlTestFrames(HWND h, int x, int y, DWORD *px, RECT *damage, int max)
{
    tt_window *w = test_hooks_on() ? tt_window_get(h) : nullptr;
    if (max == -1) return w && w->wl ? tt_wl_test_shown(w->wl) : -1;   /* whether its own surface is mapped (asked) */
    return w && w->wl ? tt_wl_test_frames(w->wl, x, y, (uint32_t *)px, damage, max) : -1;
}
/* test hook: commit pacing (wayland.cpp tt_wl_test_pace). h NULL: the pacing logic alone on the
 * caller's state (a zeroed tt_pace): op 0 a commit, in = { now, period, next vblank, anchored,
 * modes }, out = { wait, timestamp, epoch, outstanding, commits, waits }; op 1 feedback, in =
 * { epoch, presented }, out the same. */
static WINAPI int tt_TitaniaWlTestPace(HWND h, int op, LONGLONG *out, int max, void *state, const LONGLONG *in)
{
    if (!test_hooks_on()) return -1;
    if (!h) {
        tt_pace *p = (tt_pace *)state;
        if (!p || !in || !out || max < 6 || op < 0 || op > 2) return -1;
        tt_pace_plan plan = {};
        if (op == 0) tt_pace_commit(p, in[0], in[1], in[2], in[3] != 0, (unsigned)in[4], &plan);
        else if (op == 1) tt_pace_resolved(p, (uint32_t)in[0], in[1] != 0);
        else tt_pace_restart(p);
        out[0] = plan.wait; out[1] = plan.target_ns; out[2] = op == 0 ? plan.epoch : p->epoch; out[3] = p->outstanding; out[4] = (LONGLONG)p->commits; out[5] = (LONGLONG)p->waits;
        return 6;
    }
    tt_window *w = tt_window_get(h);
    return w && w->wl ? tt_wl_test_pace(w->wl, op, (int64_t *)out, max) : -1;
}
static WINAPI BOOL tt_TitaniaWlTestPointer(HWND h, int x, int y, UINT button, BOOL down, UINT serial)
{
    tt_window *w = test_hooks_on() ? tt_window_get(h) : nullptr;
    if (!w || !w->wl) return FALSE;
    if (button == 1) { tt_wl_test_reenter(w->wl); return TRUE; }   /* the compositor's move or resize ends */
    if (button == 2 || button == 3) { tt_wl_test_resizing(w->wl, button == 2); return TRUE; }   /* a configure with / without the resizing state */
    if (button == 4) { tt_wl_test_rel_delay((unsigned)x); return TRUE; }   /* the event thread waits x ms before each relative motion */
    if (button == 5) { tt_wl_test_refuse_fullscreen(x != 0); return TRUE; }   /* x: the compositor ignores (un)fullscreen requests */
    if (button == 7) { tt_wl_test_ignore_drag(x != 0); return TRUE; }   /* x: the compositor ignores start_drag (sends nothing) */
    if (button == 8) return tt_wl_test_drag_icon();   /* (w << 16) | h of the last Wayland drag's icon */
    if (button == 6) return tt_wl_test_configure(w->wl, x, y, (int)serial);   /* a configure x*y, flags serial; FALSE: request not yet answered */
    tt_user_on_pointer_motion(w, x, y);
    if (button) tt_wl_test_button(w->wl, button, down, serial);
    return TRUE;
}
/* test hook: the compositor's keyboard focus came to (focused) or left a toplevel (tt_user_on_focus) */
static WINAPI BOOL tt_TitaniaWlTestFocus(HWND h, BOOL focused)
{
    tt_window *w = test_hooks_on() ? tt_window_get(h) : nullptr;
    if (!w) return FALSE;
    tt_user_on_focus(w, focused != FALSE);
    return TRUE;
}
static WINAPI int tt_TitaniaWlTestGrab(UINT *serial, int *edges)
{
    if (!test_hooks_on()) return -1;
    uint32_t s; int e; int n = tt_wl_test_grab(&s, &e);
    if (serial) *serial = s;
    if (edges) *edges = e;
    return n;
}
/* test hook: explicit sync of swapchains on other processes' windows (vulkan.cpp, tt_xp_test) */
static WINAPI int tt_TitaniaXpTest(HWND h, int what) { return test_hooks_on() ? tt_xp_test(h, what) : -1; }
/* test hook: what another process's embedded child shows at a point of top's surface (tt_xembed_test);
 * top NULL, x -1: the cursor shape last given to the compositor; top NULL, x -2: a crafted embed
 * channel of this process (tt_xembed_test_raw: y the scenario, out[0] the child, out[1] the parent); x -5: our
 * broker answers "did you ask" (HB_WINASK) with "no" y ms late */
static WINAPI int64_t tt_TitaniaXembedTest(HWND top, int x, int y, uint64_t *out)
{
    if (!test_hooks_on()) return -3;
    if (!top && x == -1) return tt_wl_test_cursor_idc();
    if (!top && x == -2) return out ? tt_xembed_test_raw((HWND)(uintptr_t)out[0], (HWND)(uintptr_t)out[1], y, out) : -3;
    if (!top && x == -5) { extern int tt_hb_test_winask_delay; __atomic_store_n(&tt_hb_test_winask_delay, y, __ATOMIC_RELAXED); return 0; }   /* our HB_WINASK answers y ms late */
    uint64_t o[4]; int64_t r = tt_xembed_test(top, x, y, o);
    if (out) memcpy(out, o, sizeof o);
    return r;
}
/* test hooks: linux-dmabuf feedback (wayland.cpp) and the presenter's choice of modifiers (xwindow.cpp).
 *   what 0: a feedback of two tranches (a: scan-out, b: the rest; indices, counts in bytes) over
 *           `table` (size bytes) -> the pairs in out (tt_dmabuf_fmt[max]), their number
 *   what 1: table = a tt_xp_formats' entries (size of them), a = the device's modifiers (na of them),
 *           nb = the DRM format -> the modifiers in out (uint64_t[max]), the scan-out ones first;
 *           their number, the number of scan-out ones << 16
 *   what 2: what the lists of windows look like from now on: size 0 = as they are, 1 = every pair of
 *           a fullscreen window's surface feedback is scan-out, 2 = every pair but those with the
 *           modifier *a (uint64_t), | 4 = in reverse order
 *   what 3: table, size, a, na, nb as for 1, b = uint64_t[2]: a swapchain's modifier and whether the
 *           driver refused the scan-out ones for it -> 1 if a new swapchain would be allocated better
 *           (VK_SUBOPTIMAL_KHR), else 0
 *   what 4: the newest channel another process has to window (HWND)size -> out = uint64_t[9] (max >= 9),
 *           see tt_xp_owner_info
 *   what 5: 1 if a presenter of this process on window (HWND)size keeps other processes' frames from
 *           being committed, else 0
 *   what 6: SO_SNDBUF = na for the live channels to window (HWND)size (a presenter's socket that is
 *           full soon) */
static WINAPI int tt_TitaniaDmabufTest(int what, const void *table, UINT size, const void *a, UINT na, const void *b, UINT nb, void *out, int max)
{
    if (!test_hooks_on()) return -1;
    if (what == 0) return tt_wl_test_dmabuf_feedback(table, size, a, na, b, nb, (tt_dmabuf_fmt *)out, max);
    if (what == 2) { uint64_t m = 0; if (a && na >= sizeof m) memcpy(&m, a, sizeof m); tt_wl_test_dmabuf_scanout((int)size, m); return 0; }
    if (what == 4) return out && max >= 9 && tt_xp_owner_info((HWND)(uintptr_t)size, (uint64_t *)out) ? 0 : -1;
    if (what == 5) { tt_window *w = tt_window_get((HWND)(uintptr_t)size); return w ? tt_wl_remote_blocked(w) : -1; }
    if (what == 6) return tt_xp_owner_sndbuf((HWND)(uintptr_t)size, (int)na) ? 0 : -1;
    if ((what != 1 && what != 3) || size > TT_XP_MAX_FORMATS || (what == 1 && (max < 0 || (UINT)max < na)) || (what == 3 && !b)) return -1;
    static tt_xp_formats f;
    static pthread_mutex_t l = PTHREAD_MUTEX_INITIALIZER;
    tt::ScopedLock lock(l);
    f.count = size;
    if (size) memcpy(f.f, table, size * sizeof f.f[0]);
    if (what == 3) { uint64_t sw[2]; memcpy(sw, b, sizeof sw); return tt_xp_suboptimal(&f, nb, (const uint64_t *)a, na, sw[0], sw[1] != 0); }
    uint32_t nscan = 0;
    uint32_t n = tt_xp_pick_modifiers(&f, nb, (const uint64_t *)a, na, (uint64_t *)out, &nscan);
    return (int)(n | (nscan << 16));
}
static WINAPI DWORD tt_GetMessagePos(void) { return (DWORD)(uint16_t)last_msg_pt.x | ((DWORD)(uint16_t)last_msg_pt.y << 16); }
static ULONG_PTR injected_extra;                      /* dwExtraInfo of the last SendInput event (GetMessageExtraInfo) */
static WINAPI LPARAM tt_GetMessageExtraInfo(void) { return (LPARAM)injected_extra; }

static WINAPI BOOL tt_PeekMessageW(MSG *m, HWND h, UINT a, UINT b, UINT flags)
{
    for (;;) {
        bool hw;
        uint32_t qs = flags >> 16;   /* PM_QS_*: which classes */
        if (!peek(m, h, a, b, flags & PM_REMOVE, &hw, qs)) return FALSE;
        if (m->message == TT_WM_CONFIGURE) { if (!(flags & PM_REMOVE)) peek(m, h, a, b, true, nullptr, qs); handle_internal(m); continue; }
        if (m->message == TT_WM_CALL) { if (!(flags & PM_REMOVE)) peek(m, h, a, b, true, nullptr, qs); ((void (*)(void *))m->wParam)((void *)m->lParam); continue; }
        if (hw && !hit_test_input(m, flags & PM_REMOVE)) { if (!(flags & PM_REMOVE)) peek(m, h, a, b, true, nullptr, qs); continue; }   /* nowhere to go: dropped */
        if (flags & PM_REMOVE) { last_msg_time = m->time; last_msg_pt = m->pt; }
        return TRUE;
    }
}
static WINAPI BOOL tt_GetMessageW(MSG *m, HWND h, UINT a, UINT b)
{
    tt_thread *me = tt_ensure_thread();
    for (;;) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        if (tt_PeekMessageW(m, h, a, b, PM_REMOVE)) return m->message != WM_QUIT;
        int64_t t = next_timer_ms();
        struct timespec ts = { (time_t)(t / 1000), (long)(t % 1000) * 1000000L };
        tt_futex_wait(&me->wake_seq, seq, t >= 0 ? &ts : NULL);
    }
}
/* the A forms: characters in the ANSI code page, a double-byte one as two WM_CHARs (bug: aliases of the
 * W functions; the queue held whatever post_chars had guessed for the window) */
static WINAPI BOOL tt_PeekMessageA(MSG *m, HWND h, UINT a, UINT b, UINT flags)
{
    if (get_trail_take(m, h, a, b, flags & PM_REMOVE)) return TRUE;
    if (!tt_PeekMessageW(m, h, a, b, flags)) return FALSE;
    msg_wtoa(m, flags & PM_REMOVE);
    return TRUE;
}
static WINAPI BOOL tt_GetMessageA(MSG *m, HWND h, UINT a, UINT b)
{
    if (get_trail_take(m, h, a, b, true)) return TRUE;
    BOOL r = tt_GetMessageW(m, h, a, b);
    msg_wtoa(m, true);
    return r;
}
/* MsgWaitForMultipleObjectsEx: what wakes it. New messages of the mask's classes (since GetQueueStatus /
 * PeekMessage last looked), or with MWMO_INPUTAVAILABLE any of them in the queue. Titania's internal
 * messages wake it too; they are handled here and the wait goes on. */
static __thread uint32_t mw_mask;
static __thread bool mw_available;
static bool msgwait_ready_ex(bool internal)
{
    struct tt_msgq *q = my_queue();
    uint32_t wake = queue_wake_bits(q);
    if (internal && (wake & QS_INTERNAL_)) return true;
    uint32_t ch = __atomic_load_n(&q->changed, __ATOMIC_ACQUIRE);
    return (ch & mw_mask) || (mw_available && (wake & mw_mask));
}
static bool msgwait_ready(void) { return msgwait_ready_ex(true); }
static void handle_internal(MSG *m);
/* runs Titania's internal messages (MsgWaitForMultipleObjects), but not input-ordered ones behind a
 * queued key: they wait for the program to retrieve it (bug: run at once, the input method's commit
 * overtook a key already queued; then, behind any input, a mouse move held them back too) */
static void drain_internal(struct tt_msgq *q)
{
    for (;;) {
        MSG m; bool found = false, key_before = false;
        pthread_mutex_lock(&q->lock);
        for (int i = q->head; i != q->tail; i = (i + 1) % QMAX) {
            uint16_t c = q->qs[i];
            if (!(c & QS_INTERNAL_)) { if (key_class(c, q->ring[i].message)) key_before = true; continue; }
            if ((c & QS_KEY_) && key_before) continue;
            m = q->ring[i]; remove_entry(q, i); internal_left_locked(q, c); found = true; break;
        }
        pthread_mutex_unlock(&q->lock);
        if (!found) return;
        if (m.message == TT_WM_CONFIGURE) handle_internal(&m);
        else ((void (*)(void *))m.wParam)((void *)m.lParam);
    }
}
static WINAPI DWORD tt_MsgWaitForMultipleObjectsEx(DWORD n, const HANDLE *hs, DWORD ms, DWORD mask, DWORD flags)
{
    if (n > 63 || (n && !hs)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return WAIT_FAILED; }   /* MAXIMUM_WAIT_OBJECTS - 1 */
    struct tt_msgq *q = my_queue();
    uint32_t saved_mask = mw_mask; bool saved_avail = mw_available;   /* an APC may wait too */
    mw_mask = mask & 0xFFFF & ~QS_INTERNAL_; mw_available = (flags & 4 /* MWMO_INPUTAVAILABLE */) != 0;
    bool all = flags & 1 /* MWMO_WAITALL */, alertable = flags & 2 /* MWMO_ALERTABLE */;
    uint64_t deadline = ms == INFINITE ? 0 : now_ms() + ms;
    DWORD r;
    for (;;) {
        DWORD wait = ms == INFINITE ? INFINITE : (DWORD)(deadline > now_ms() ? deadline - now_ms() : 0);
        int64_t t = next_unseen_timer_ms(q);
        bool timer_cut = t >= 0 && (wait == INFINITE || (uint64_t)t < wait);
        if (timer_cut) wait = (DWORD)t;   /* a timer coming due is a new QS_TIMER */
        if (!all && msgwait_ready()) {
            /* the objects come first, and messages before APCs */
            r = n ? tt_wait_ex(n, hs, false, 0, false, NULL) : WAIT_TIMEOUT;
            if (r == WAIT_TIMEOUT) r = WAIT_OBJECT_0 + n;
        } else
            r = tt_wait_ex(n, hs, all, wait, alertable, msgwait_ready);
        if (r == WAIT_OBJECT_0 + n && !msgwait_ready_ex(false)) { drain_internal(q); continue; }   /* only Titania's own */
        if (r == WAIT_TIMEOUT && timer_cut) continue;
        break;
    }
    mw_mask = saved_mask; mw_available = saved_avail;
    return r;
}
static WINAPI DWORD tt_MsgWaitForMultipleObjects(DWORD n, const HANDLE *hs, BOOL all, DWORD ms, DWORD mask) { return tt_MsgWaitForMultipleObjectsEx(n, hs, ms, mask, all ? 1 : 0); }
/* until something new arrives (as MsgWaitForMultipleObjectsEx(0, NULL, INFINITE, QS_ALLINPUT, 0)) */
static WINAPI BOOL tt_WaitMessage(void) { tt_MsgWaitForMultipleObjectsEx(0, NULL, INFINITE, 0x1CFF /* QS_ALLINPUT */, 0); return TRUE; }
/* MAKELONG(new since the last look, in the queue now) for the classes asked; the new ones are reported once */
static WINAPI DWORD tt_GetQueueStatus(UINT f)
{
    if (f & ~(0x1CFFu /* QS_ALLINPUT */ | QS_ALLPOSTMESSAGE_ | 0x8000 /* QS_SMRESULT */)) { tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */); return 0; }
    struct tt_msgq *q = my_queue();
    /* nothing runs here (Windows calls no window procedure from it); Titania's internal messages
     * show as the class PeekMessage retrieves them with, so a loop gated on this opens and its
     * PeekMessage runs them (bug: never reported, the gate stayed shut and the input method's text
     * never came) */
    uint32_t wake = queue_wake_bits(q) & f;
    uint32_t ch = __atomic_fetch_and(&q->changed, ~(uint32_t)f, __ATOMIC_ACQ_REL) & f;
    return (wake << 16) | ch;   /* high word: in the queue; low word: new since the last look */
}
/* keyboard or mouse-button input waiting (the input method's events count as keys; nothing runs here) */
static WINAPI BOOL tt_GetInputState(void) { return (queue_wake_bits(my_queue()) & (QS_KEY_ | QS_MOUSEBUTTON_)) != 0; }

static WINAPI int tt_ToUnicodeEx(UINT vk, UINT scan, const BYTE *st, LPWSTR buf, int n, UINT flags, HANDLE l);
/* posts the characters of a key-down: those Titania worked out when the key came, or for a key
 * message the program made itself, what the layout gives for its virtual key now. Nonzero for every
 * key message, translated or not (Windows); zero for anything else. */
static void post_chars(tt_window *w, UINT msg, const WCHAR *c, int n, LPARAM lp);
static WINAPI BOOL tt_TranslateMessage(const MSG *m)
{
    if (!m) return FALSE;
    switch (m->message) {
    case WM_KEYUP: case 0x0105 /* WM_SYSKEYUP */: return TRUE;
    case WM_KEYDOWN: case 0x0104 /* WM_SYSKEYDOWN */: break;
    default: return FALSE;
    }
    bool sys = m->message == 0x0104;
    WCHAR c[3]; int n = 0; bool dead = false;
    if (uint64_t xc = key_chars_take(m)) {
        n = (int)((xc >> 50) & 3); dead = (xc >> 48) & 1;
        for (int i = 0; i < n; i++) c[i] = (WCHAR)(xc >> (16 * i));
    } else if ((m->wParam & 0xFFFF) == 0xE7 /* VK_PACKET */) {
        if ((m->wParam >> 16) & 0xFFFF) { c[0] = (WCHAR)(m->wParam >> 16); n = 1; }   /* a program's VK_PACKET: the character in the high word */
    } else {
        BYTE st[256]; memcpy(st, key_state, sizeof st);
        WCHAR b[4];
        int r = tt_ToUnicodeEx((UINT)(m->wParam & 0xFF), (UINT)((m->lParam >> 16) & 0xFF), st, b, 4, 0, NULL);
        if (r < 0) { c[0] = b[0]; n = 1; dead = true; }
        else for (int i = 0; i < r && i < 3; i++) c[n++] = b[i];
    }
    UINT msg = dead ? (sys ? 0x0107 /* WM_SYSDEADCHAR */ : 0x0103 /* WM_DEADCHAR */) : (sys ? WM_SYSCHAR : WM_CHAR);
    LPARAM lp = m->lParam & ~((LPARAM)1 << 31);
    if (n > 0) {
        tt_window *w = tt_window_get(m->hwnd);
        if (w) post_chars(w, msg, c, n, lp);   /* an ANSI window: the ANSI code page */
        else for (int i = 0; i < n; i++) tt_PostMessageW(m->hwnd, msg, c[i], lp);
    }
    return TRUE;
}
static bool timer_proc_known(void *proc)
{
    struct tt_msgq *q = queue_of(tt_ensure_thread());
    if (q == &dead_queue) return false;
    pthread_mutex_lock(&q->lock);
    bool k = false;
    for (tt_timer *t = q->timers; t && !k; t = t->next) k = t->proc == proc;
    pthread_mutex_unlock(&q->lock);
    return k;
}
/* DispatchMessageA/W: the message translated from the retrieving API's kind to the procedure's */
static LRESULT dispatch_message(const MSG *m, bool unicode)
{
    if (m->message == WM_TIMER && m->lParam) {
        /* only a procedure a timer of this thread was set with (Windows validates it: a posted WM_TIMER, from
         * another process too, must not make DispatchMessage call any address) */
        if (!timer_proc_known((void *)m->lParam)) return 0;
        ((void (WINAPI *)(HWND, UINT, UINT_PTR, DWORD))m->lParam)(m->hwnd, WM_TIMER, m->wParam, msg_time());
        return 0;
    }
    tt_window *w = tt_window_get(m->hwnd);
    if (!w) return 0;
    if (m->message != WM_PAINT) return call_wndproc_from(w, m->message, m->wParam, m->lParam, unicode, MAP_DISPATCH);
    uint32_t seq = paint_seq;
    LRESULT r = call_wndproc(w, m->message, m->wParam, m->lParam);
    if (seq == paint_seq && (w = tt_window_get(m->hwnd))) redraw_locked(w, nullptr, RDW_VALIDATE_ | RDW_NOCHILDREN_ | RDW_NOINTERNALPAINT_);   /* no BeginPaint */
    return r;
}
static WINAPI LRESULT tt_DispatchMessageW(const MSG *m) { return dispatch_message(m, true); }
static WINAPI LRESULT tt_DispatchMessageA(const MSG *m) { return dispatch_message(m, false); }
/* IsDialogMessageA (dialog.cpp): an ANSI character message in UTF-16; false: a lead byte, kept */
bool tt_msg_char_atow(MSG *m) { return !value_char_msg(m->message) || char_atow(m->message, &m->wParam, MAP_DIALOG); }

static WINAPI UINT_PTR tt_SetTimer(HWND h, UINT_PTR id, UINT ms, void *proc)
{
    tt_window *tw = h ? tt_window_get(h) : nullptr;
    queue_ref ref(tw ? tw->thread : tt_ensure_thread());
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }   /* its thread ended */
    pthread_mutex_lock(&q->lock);
    tt_timer *t;
    for (t = q->timers; t; t = t->next) if (t->hwnd == h && t->id == id) break;
    if (!t) { t = ((tt_timer*)calloc(1, sizeof *t)); t->next = q->timers; q->timers = t; if (!h) { static UINT_PTR next = 0x7000; id = ++next; } }
    t->hwnd = h; t->id = id; t->ms = ms < 10 ? 10 : ms; t->due = now_ms() + t->ms; t->proc = proc;
    timers_changed_locked(q);
    pthread_mutex_unlock(&q->lock);
    tt_thread_wake(q->owner);
    return id ? id : 1;
}
static WINAPI BOOL tt_KillTimer(HWND h, UINT_PTR id)
{
    struct tt_msgq *q = my_queue();
    pthread_mutex_lock(&q->lock);
    for (tt_timer **pp = &q->timers; *pp; pp = &(*pp)->next) if ((*pp)->hwnd == h && (*pp)->id == id) { tt_timer *t = *pp; *pp = t->next; free(t); break; }
    timers_changed_locked(q);
    pthread_mutex_unlock(&q->lock);
    return TRUE;
}

/* ------------------------------------------------------------------ DefWindowProc */

static WINAPI BOOL tt_DestroyWindow(HWND h);
LRESULT tt_nc_hittest(HWND h, POINT pt);                        /* nonclient.cpp */
void tt_nc_paint(HWND h);
LRESULT tt_nc_mouse(HWND h, UINT m, WPARAM wp, LPARAM lp);
bool tt_nc_syscommand(HWND h, WPARAM wp, LPARAM lp);
bool tt_nc_key(HWND h, UINT m, WPARAM wp, LPARAM lp);
static WPARAM mouse_keys(void);
/* ------------------------------------------------------------------ moving and sizing toplevels
 * Wayland clients cannot place their windows: the compositor moves and resizes them
 * (xdg_toplevel.move/resize) with the serial of the button press that started the drag. Windows'
 * ways of starting one all end here:
 *  - DefWindowProc's WM_NCLBUTTONDOWN on HTCAPTION or a sizing border (a real hit test, or an
 *    application sending it from its WM_LBUTTONDOWN to drag a borderless window) becomes
 *    WM_SYSCOMMAND SC_MOVE / SC_SIZE + WMSZ_*, whose DefWindowProc runs the modal loop below;
 *  - an application that tracks the mouse itself (SetCapture, then SetWindowPos with a new position
 *    on every WM_MOUSEMOVE while the button is down) cannot move anything on Wayland: its first such
 *    SetWindowPos starts the compositor's move instead, and when the move ends the capture window gets
 *    the WM_LBUTTONUP it would have seen, so it ends its drag (drag_by_setwindowpos).
 * The loop sends WM_ENTERSIZEMOVE, takes the capture (WM_CAPTURECHANGED to the previous holder),
 * keeps dispatching everything but mouse input (painting goes on) until the compositor gives the
 * pointer back, then releases the capture and sends WM_EXITSIZEMOVE. The button release went to the
 * compositor: GetKeyState(VK_LBUTTON) is up afterwards and no WM_LBUTTONUP arrives, as on Windows.
 * The window's position as the application sees it does not change (Wayland reports none), so
 * GetWindowRect, ScreenToClient and the mouse coordinates stay consistent with each other. */
static HWND set_capture(HWND h)
{
    HWND o = capture_hwnd;
    capture_hwnd = h;
    if (o && o != h && tt_window_get(o)) send_message(o, 0x0215 /* WM_CAPTURECHANGED */, 0, (LPARAM)h);
    return o;
}
static void clear_mouse_buttons(void) { key_state[1] &= ~0x80; key_state[2] &= ~0x80; key_state[4] &= ~0x80; key_state[5] &= ~0x80; key_state[6] &= ~0x80; }
void tt_user_on_pointer_buttons_lost(void) { clear_mouse_buttons(); }
static tt_window *top_window(tt_window *w)
{
    for (int d = 0; w && d < 64 && (tt_is_child(w)); d++) { tt_window *p = tt_window_get(w->parent); if (!p) break; w = p; }
    return w;
}
static HWND drag_capture;            /* drag_by_setwindowpos: the window that tracked the mouse */
void tt_user_on_grab_end(tt_window *w)
{
    if (drag_capture) {   /* the application's own drag: the release it never got */
        HWND c = drag_capture; drag_capture = NULL;
        clear_mouse_buttons();
        if (tt_window *t = tt_window_get(c)) {
            POINT p = cursor_pos; LONG ox, oy; client_origin(t, &ox, &oy);
            queue_input(t->thread, c, WM_LBUTTONUP, mouse_keys(), (LPARAM)((((p.y - oy) & 0xFFFF) << 16) | ((p.x - ox) & 0xFFFF)));
        }
    }
    if (w->thread) tt_thread_wake(w->thread);
}
static void move_size_loop(HWND h, int wmsz)
{
    static const int edge_of_wmsz[9] = { 0, 4, 8, 1, 5, 9, 2, 6, 10 };   /* WMSZ_* -> xdg_toplevel resize edge */
    tt_window *w = tt_window_get(h);
    tt_window *top = top_window(w);
    if (!top || top != w || !top->wl || (wmsz && !(w->style & 0x00040000 /* WS_THICKFRAME */))) return;
    if (w->maximized || w->fullscreen) return;
    if (!tt_wl_begin_grab(top->wl, wmsz >= 1 && wmsz <= 8 ? edge_of_wmsz[wmsz] : 0)) return;
    send_message(h, 0x0231 /* WM_ENTERSIZEMOVE */, 0, 0);
    set_capture(h);
    tt_thread *me = tt_ensure_thread();
    bool quit = false; int quit_code = 0;
    while (tt_wl_grab_active(top->wl) && tt_window_get(h)) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        MSG m;
        if (tt_PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            if (m.message == WM_QUIT) { quit = true; quit_code = (int)m.wParam; break; }
            if ((m.message >= WM_MOUSEMOVE && m.message <= 0x020E) || (m.message >= 0x00A0 && m.message <= 0x00AD)) continue;   /* the compositor's drag */
            tt_TranslateMessage(&m);
            tt_DispatchMessageW(&m);
            continue;
        }
        if (!tt_wl_grab_active(top->wl)) break;
        struct timespec ts = { 0, 100000000 };
        tt_futex_wait(&me->wake_seq, seq, &ts);
    }
    clear_mouse_buttons();
    if (capture_hwnd == h) { capture_hwnd = NULL; if (tt_window_get(h)) send_message(h, 0x0215 /* WM_CAPTURECHANGED */, 0, 0); }
    if (tt_window_get(h)) send_message(h, 0x0232 /* WM_EXITSIZEMOVE */, 0, 0);
    if (quit) tt_PostQuitMessage(quit_code);
}
/* drag_by_setwindowpos: SetWindowPos moves a toplevel while the mouse is captured in it and the left
 * button is down (an application dragging its borderless window by hand) */
static bool drag_by_setwindowpos(tt_window *w)
{
    if (!w->wl || (tt_is_child(w))) return false;
    if (drag_capture) return tt_wl_grab_active(w->wl);   /* moves queued before the compositor took over */
    if (!(key_state[1] & 0x80)) return false;
    tt_window *c = tt_window_get(capture_hwnd);
    if (!c || top_window(c) != w || tt_wl_grab_active(w->wl)) return false;
    if (!tt_wl_begin_grab(w->wl, 0)) return false;
    drag_capture = c->hwnd;
    return true;
}
static LRESULT WINAPI tt_DefWindowProcW(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt_window *w = tt_window_get(h);
    switch (m) {
    case WM_NCCALCSIZE: if (w && lp) nc_calc(w, w->style, w->exstyle, (RECT *)lp); return 0;
    case 0x0085 /* WM_NCPAINT */: if (w) tt_nc_paint(h); return 0;
    case 0x00A0: case 0x00A1: case 0x00A2: case 0x00A3: case 0x00A4: case 0x00A6:   /* WM_NCMOUSEMOVE ... */
        return tt_nc_mouse(h, m, wp, lp);
    case WM_NCCREATE: return TRUE;
    case WM_CLOSE: tt_DestroyWindow(h); return 0;
    case WM_PAINT: {   /* validate (and erase) like BeginPaint/EndPaint */
        struct { HDC hdc; BOOL fErase; RECT rc; BOOL r1, r2; BYTE res[32]; } ps;
        typedef HDC (WINAPI *bp_t)(HWND, void *); typedef BOOL (WINAPI *ep_t)(HWND, const void *);
        static bp_t bp = (bp_t)tt_builtin_lookup("user32", "BeginPaint"); static ep_t ep = (ep_t)tt_builtin_lookup("user32", "EndPaint");
        if (w && bp && bp(h, &ps)) ep(h, &ps);
        return 0;
    }
    case WM_ERASEBKGND: { extern bool tt_gdi_erase_background(HWND, HDC); return tt_gdi_erase_background(h, (HDC)wp) ? 1 : 0; }
    case WM_NCHITTEST: { POINT pt = { (short)LOWORD_(lp), (short)HIWORD_(lp) }; return tt_nc_hittest(h, pt); }
    case WM_SETCURSOR: {
        /* a child asks its parent first, except over a sizing border */
        short hit = (short)LOWORD_(lp);
        if (w && (tt_is_child(w)) && (hit < 10 /* HTSIZEFIRST */ || hit > 17 /* HTSIZELAST */) && tt_window_get(w->parent)
            && send_message(w->parent, WM_SETCURSOR, wp, lp)) return TRUE;
        extern HCURSOR tt_set_cursor_internal(HCURSOR c);
        UINT id = 32512;   /* IDC_ARROW */
        switch (hit) {
        case -2: {   /* HTERROR: a press beeps */
            WORD m = HIWORD_(lp);
            if (m == WM_LBUTTONDOWN || m == WM_RBUTTONDOWN || m == WM_MBUTTONDOWN || m == WM_XBUTTONDOWN) { typedef BOOL (WINAPI *mb_t)(UINT); static mb_t mb = (mb_t)tt_builtin_lookup("user32", "MessageBeep"); if (mb) mb(0); }
            break;
        }
        case 1: {   /* HTCLIENT: the class cursor of the window under the pointer */
            tt_window *t = tt_window_get((HWND)wp);
            HCURSOR c = t ? t->cls->cursor : NULL;
            if (!c) return FALSE;
            tt_set_cursor_internal(c);
            return TRUE;
        }
        case 10: case 11: id = 32644; break;   /* HTLEFT, HTRIGHT: IDC_SIZEWE */
        case 12: case 15: id = 32645; break;   /* HTTOP, HTBOTTOM: IDC_SIZENS */
        case 13: case 17: id = 32642; break;   /* HTTOPLEFT, HTBOTTOMRIGHT: IDC_SIZENWSE */
        case 14: case 16: id = 32643; break;   /* HTTOPRIGHT, HTBOTTOMLEFT: IDC_SIZENESW */
        }
        typedef HCURSOR (WINAPI *lc_t)(HINSTANCE, LPCWSTR);
        static lc_t lc = (lc_t)tt_builtin_lookup("user32", "LoadCursorW");
        HCURSOR c = lc ? lc(NULL, (LPCWSTR)(uintptr_t)id) : NULL;
        HCURSOR old = tt_set_cursor_internal(c ? c : (HCURSOR)(uintptr_t)id);
        return (LRESULT)old;
    }
    case WM_GETTEXT: return title_text_w(h, (LPWSTR)lp, (int)wp);
    case WM_GETTEXTLENGTH: return title_len_w(h);
    case 0x0080 /* WM_SETICON */: return w ? tt_wlhints_set_icon(w, wp, (HICON)lp) : 0;
    case 0x007F /* WM_GETICON */: return w ? tt_wlhints_get_icon(w, wp) : 0;
    case WM_SETTEXT: if (w) set_title(w, (LPCWSTR)lp); return w != NULL;
    case WM_SYSCOMMAND:
        switch (wp & 0xFFF0) {
        case 0xF060: tt_PostMessageW(h, WM_CLOSE, 0, 0); return 0;   /* SC_CLOSE */
        case 0xF020: tt_ShowWindow(h, SW_MINIMIZE); return 0;        /* SC_MINIMIZE */
        case 0xF030: tt_ShowWindow(h, SW_SHOWMAXIMIZED); return 0;   /* SC_MAXIMIZE */
        case 0xF120: tt_ShowWindow(h, SW_RESTORE); return 0;         /* SC_RESTORE */
        case 0xF010: move_size_loop(h, 0); return 0;                  /* SC_MOVE (+ HTCAPTION from a caption drag) */
        case 0xF000: move_size_loop(h, (int)(wp & 0xF)); return 0;    /* SC_SIZE + WMSZ_* */
        }
        tt_nc_syscommand(h, wp, lp);   /* SC_VSCROLL, SC_HSCROLL, SC_MOUSEMENU, SC_KEYMENU */
        return 0;
    case WM_SYSKEYDOWN:
        if (wp == 0x73 /* VK_F4 */ && (lp & (1 << 29))) { tt_PostMessageW(h, WM_SYSCOMMAND, 0xF060, 0); return 0; }
        tt_nc_key(h, m, wp, lp);
        return 0;
    case WM_SYSKEYUP: case WM_SYSCHAR:
        if (m == WM_SYSKEYUP && wp == 0x79 /* VK_F10 */ && (key_state[0x10] & 0x80)) { send_message(h, 0x007B /* WM_CONTEXTMENU */, (WPARAM)h, (LPARAM)-1); return 0; }   /* Shift+F10 */
        tt_nc_key(h, m, wp, lp);   /* Alt, F10 and Alt+letter open the menu bar */
        return 0;
    case WM_KEYUP:   /* the context menu key */
        if (wp == 0x5D /* VK_APPS */) send_message(h, 0x007B, (WPARAM)h, (LPARAM)-1);
        return 0;
    case WM_RBUTTONUP: {   /* a right click asks for the context menu, at the screen position */
        LONG ox = 0, oy = 0;
        if (w) client_origin(w, &ox, &oy);
        LONG x = (short)LOWORD_(lp) + ox, y = (short)HIWORD_(lp) + oy;
        send_message(h, 0x007B, (WPARAM)h, (LPARAM)(((y & 0xFFFF) << 16) | (x & 0xFFFF)));
        return 0;
    }
    case 0x00A5 /* WM_NCRBUTTONUP */: send_message(h, 0x007B, (WPARAM)h, lp); return 0;
    case 0x007B /* WM_CONTEXTMENU */:   /* not handled by a child: its parent may */
        if (w && (tt_is_child(w)) && w->parent) send_message(w->parent, 0x007B, wp, lp);
        return 0;
    case 0x010F: {   /* WM_IME_COMPOSITION: a result becomes WM_IME_CHAR, one per character */
        if (!(lp & 0x800 /* GCS_RESULTSTR */)) return 0;
        typedef void *(WINAPI *gc_t)(HWND); typedef LONG (WINAPI *gcs_t)(void *, DWORD, void *, DWORD);
        void *imc = ((gc_t)tt_builtin_lookup("imm32", "ImmGetContext"))(h);
        if (!imc) return 0;
        gcs_t gcs = (gcs_t)tt_builtin_lookup("imm32", "ImmGetCompositionStringW");
        LONG n = gcs(imc, 0x800, NULL, 0);
        std::vector<WCHAR> buf((size_t)(n > 0 ? n / 2 : 0) + 1);
        if (n > 0) gcs(imc, 0x800, buf.data(), (DWORD)n);
        for (LONG i = 0; i < n / 2; i++) send_message(h, 0x0286 /* WM_IME_CHAR */, buf[(size_t)i], 1);
        return 0;
    }
    case 0x0286: { WCHAR c = (WCHAR)wp; tt_post_chars(h, WM_CHAR, &c, 1, lp); return 0; }   /* WM_IME_CHAR: the character (an ANSI application window: its ANSI bytes) */
    case 0x010D: case 0x010E: case 0x0281: case 0x0282: case 0x0283: case 0x0285: return 0;   /* the other WM_IME_*: no IME window of our own */
    case 0x000B: {   /* WM_SETREDRAW: FALSE clears WS_VISIBLE without hiding (nothing paints), TRUE sets it again */
        tt_window *w = tt_window_get(h);
        if (!w) return 0;
        w->no_redraw = !wp;
        if (wp) { if (w->visible) w->style |= WS_VISIBLE; pthread_mutex_lock(&upd_lock); upd_changed(w); pthread_mutex_unlock(&upd_lock); }
        else w->style &= ~WS_VISIBLE;
        return 0;
    }
    case WM_NCACTIVATE: return TRUE;
    case WM_MOUSEACTIVATE_: {
        /* a child lets its parent decide; caption clicks do not activate here (the frame does) */
        if (w && (tt_is_child(w)) && tt_window_get(w->parent)) { LRESULT r = send_message(w->parent, WM_MOUSEACTIVATE_, wp, lp); if (r) return r; }
        return HIWORD_(lp) == WM_LBUTTONDOWN && LOWORD_(lp) == 2 /* HTCAPTION */ ? 3 /* MA_NOACTIVATE */ : 1 /* MA_ACTIVATE */;
    }
    case WM_WINDOWPOSCHANGED: return 0;
    }
    return 0;
}
static LRESULT WINAPI tt_DefWindowProcA(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETTEXT) return title_text_a(h, (LPSTR)lp, (int)wp);
    if (m == WM_SETTEXT) {
        tt_window *w = tt_window_get(h);
        if (!w) return FALSE;
        WCHAR *u = tt_acp2w(lp ? (LPCSTR)lp : "", -1); set_title(w, u); free(u);
        return TRUE;
    }
    if (m == WM_GETTEXTLENGTH) return title_len_a(h);
    if (m == 0x010F && (lp & 0x800)) {   /* WM_IME_COMPOSITION: an ANSI window gets DBCS WM_IME_CHARs */
        typedef void *(WINAPI *gc_t)(HWND); typedef LONG (WINAPI *gcs_t)(void *, DWORD, void *, DWORD);
        void *imc = ((gc_t)tt_builtin_lookup("imm32", "ImmGetContext"))(h);
        if (!imc) return 0;
        gcs_t gcs = (gcs_t)tt_builtin_lookup("imm32", "ImmGetCompositionStringA");
        LONG n = gcs(imc, 0x800, NULL, 0);
        std::vector<BYTE> buf((size_t)(n > 0 ? n : 0) + 1);
        if (n > 0) gcs(imc, 0x800, buf.data(), (DWORD)n);
        typedef BOOL (WINAPI *lead_t)(BYTE); lead_t lead = (lead_t)tt_builtin_lookup("kernel32", "IsDBCSLeadByte");
        for (LONG i = 0; i < n; i++) {
            WPARAM c = buf[(size_t)i];
            if (lead && lead(buf[(size_t)i]) && i + 1 < n) { c = (c << 8) | buf[(size_t)i + 1]; i++; }
            send_message_from(h, 0x0286, c, 1, 1);
        }
        return 0;
    }
    if (m == 0x0286) {   /* WM_IME_CHAR: a double-byte character is two WM_CHARs (PostMessageA joins them again in the queue) */
        if (wp >> 8) tt_PostMessageA(h, WM_CHAR, (wp >> 8) & 0xFF, lp);
        tt_PostMessageA(h, WM_CHAR, wp & 0xFF, lp);
        return 0;
    }
    return tt_DefWindowProcW(h, m, wp, lp);
}
/* CallWindowProcA/W: a procedure handle (GetWindowLongPtr of a procedure of the other kind) names the
 * procedure and its kind; a plain pointer is taken to be of the caller's kind. The message is translated
 * when the kinds differ; Titania's control procedures take characters as UTF-16 (an ANSI subclass handing
 * WM_CHAR on to a builtin control: bug, the byte arrived as a UTF-16 code; topic 67) */
static LRESULT call_window_proc(WNDPROC p, HWND h, UINT m, WPARAM wp, LPARAM lp, bool unicode)
{
    bool kind = unicode;
    if (proc_is_handle((const void *)p) && !proc_from_handle((const void *)p, &p, &kind)) return 0;
    if (!p) return 0;
    tt_window *win = tt_window_get(h);   /* the procedure runs in the window's DPI context */
    auto call = [&](UINT m2, WPARAM a, LPARAM b) -> LRESULT { return win ? call_proc_in_ctx(win, p, h, m2, a, b) : p(h, m2, a, b); };
    if (xlate_msg(m)) {
        bool to = takes_unicode(win, (const void *)p, kind, m);
        if (to != unicode) return translate(win, m, wp, lp, to, MAP_CALL, call);
    }
    return call(m, wp, lp);
}
/* a runtime subclass handing a message on to the procedure it replaced, as it got it: untranslated (the
 * message is already in the window's kind; combobox.cpp) */
LRESULT tt_call_proc_raw(WNDPROC p, HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    bool kind;
    if (proc_is_handle((const void *)p) && !proc_from_handle((const void *)p, &p, &kind)) return 0;
    if (!p) return 0;
    tt_window *win = tt_window_get(h);
    return win ? call_proc_in_ctx(win, p, h, m, wp, lp) : p(h, m, wp, lp);
}
static WINAPI LRESULT tt_CallWindowProcW(WNDPROC p, HWND h, UINT m, WPARAM w, LPARAM l) { return call_window_proc(p, h, m, w, l, true); }
static WINAPI LRESULT tt_CallWindowProcA(WNDPROC p, HWND h, UINT m, WPARAM w, LPARAM l) { return call_window_proc(p, h, m, w, l, false); }

/* ------------------------------------------------------------------ backend events (Wayland thread) */

static void handle_internal(MSG *m)
{
    tt_window *w = tt_window_get(m->hwnd);
    /* a configure queued for the toplevel surface a window had before it became a child (SetParent):
     * stale (bug: a full-screen popup's late configure gave the child the monitor's size) */
    if (!w || tt_is_child(w)) return;
    int cw = (int)(m->wParam & 0xFFFF), ch = (int)((m->wParam >> 16) & 0xFFFF);
    int flags = (int)(m->lParam & 0xF);   /* fullscreen 1, maximized 2, the compositor's size 4 */
    uint32_t settled = (uint32_t)((ULONG_PTR)m->lParam >> 4) & 0x0FFFFFFF;   /* the fullscreen request answered when it came */
    bool fs = flags & 1, mx = flags & 2, sized = flags & 4;
    bool was_max = w->maximized;
    w->maximized = mx;
    /* a floating window that stays floating: the configure only echoes the size Titania gave the backend when it
     * was sent; applied later it undoes a newer SetWindowPos (bug: DirectDraw's restored window became 640x480 again) */
    if (!fs && !mx && !sized && !was_max && !w->fullscreen) return;
    RECT sr = surface_of(w);   /* the configured size is the surface's: client area, menu bar and scroll bars */
    /* Titania changed the window's fullscreen state (a window covering its monitor, or no longer): configures in the
     * other state predate that request and must not resize the window, until one confirms it (bug: DirectDraw's
     * exclusive window went back to its windowed size, its restored window to the monitor's; tests/ddraw.c). A
     * fullscreen configure takes the monitor's size now: one queued before a display mode change has the old
     * mode's (bug: the native size after SetDisplayMode). After the confirmation the compositor's own changes
     * apply; so they do once the compositor has answered the request (a configure that came after its
     * wl_display.sync, or 500 ms after it) in the other state: it refused the request (a KWin rule), and the
     * user's maximize, resize or unfullscreen must not be dropped for good (review 138 F2). */
    if (w->fs_pending) {
        bool confirms = fs == w->fullscreen;
        if (!confirms && settled != w->fs_req) return;
        w->fs_pending = false;
        /* the floating state confirmed: its size is only the echo of the size Titania had given the backend when the
         * compositor answered, possibly the fullscreen mode's (bug: the restored window became 640x480 again) */
        if (confirms && !fs) return;
    }
    if (w->fullscreen && fs) { RECT mr = monitor_rect(w->fs_monitor); cw = mr.right - mr.left; ch = mr.bottom - mr.top; }
    if (cw > 0 && ch > 0 && (cw != sr.right - sr.left || ch != sr.bottom - sr.top)) {
        RECT ins; frame_insets(w, &ins);
        if (fs || w->fullscreen) memset(&ins, 0, sizeof ins);
        if (fs) { RECT mr = monitor_rect(w->fs_monitor); w->rect.left = mr.left; w->rect.top = mr.top; }
        w->rect.right = w->rect.left + cw + ins.left + ins.right;
        w->rect.bottom = w->rect.top + ch + ins.top + ins.bottom;
        update_client(w, true);
        send_size_move(w);
        window_event(EVENT_OBJECT_LOCATIONCHANGE_, w);
        w->needs_ncpaint = true;
        mark_needs_paint(w);
    }
}

void tt_user_on_configure(tt_window *w, int width, int height, bool fullscreen, bool maximized, bool activated, bool sized, uint32_t settled)
{
    WPARAM wp = ((WPARAM)(width & 0xFFFF)) | ((WPARAM)(height & 0xFFFF) << 16);
    ULONG_PTR lp = (fullscreen ? 1 : 0) | (maximized ? 2 : 0) | (sized ? 4 : 0) | ((ULONG_PTR)(settled & 0x0FFFFFFF) << 4);
    queue_post(w->thread, w->hwnd, TT_WM_CONFIGURE, wp, (LPARAM)lp);
    (void)activated;
}
bool tt_post_native(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    tt_window *w = tt_window_get(h);
    return w && w->thread && queue_post(w->thread, h, msg, wp, lp);
}
bool tt_post_thread_call(tt_thread *t, void (*fn)(void *), void *arg) { return t && queue_post(t, NULL, TT_WM_CALL, (WPARAM)fn, (LPARAM)arg); }
/* the same, but in the order of input: it runs after the keys queued before it (the input method) */
bool tt_post_thread_call_input(tt_thread *t, void (*fn)(void *), void *arg) { return t && queue_post(t, NULL, TT_WM_CALL, (WPARAM)fn, (LPARAM)arg, false, QS_INTERNAL_ | QS_KEY_); }
/* a key the input method presses (Backspace, Delete): key-down, its character, key-up, all posted in
 * one go so they stay ahead of the text committed next; TranslateMessage adds nothing to that key-down */
bool tt_post_ime_keys_then_call(HWND h, unsigned nback, unsigned ndel, void (*fn)(void *), void *arg)
{
    tt_window *w = tt_window_get(h);
    if (!w || !w->thread) return false;
    queue_ref ref(w->thread);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return false;
    /* the block goes in at the head, where the event was (bug: appended at the tail, so input queued
     * behind the event, another IME event or a key, overtook the commit): the posted keys come out
     * first, the call is then the first input-ordered entry and stays behind the keys */
    unsigned n = nback * 3 + ndel * 2 + 1;
    pthread_mutex_lock(&q->lock);
    unsigned used = (unsigned)((q->tail - q->head + QMAX) % QMAX);
    if (used + n >= QMAX) { pthread_mutex_unlock(&q->lock); return false; }   /* no room: the caller runs the rest now */
    int i = (q->head - (int)n + QMAX) % QMAX;
    q->head = i;
    DWORD t = msg_time();
    auto put = [&](UINT m, WPARAM wp, LPARAM lp, uint16_t qs, uint64_t xc) {
        q->ring[i] = (MSG){ m == TT_WM_CALL ? NULL : h, m, wp, lp, t, cursor_pos };
        q->hw[i] = false; q->qs[i] = qs; q->xc[i] = xc;
        __atomic_or_fetch(&q->changed, qs_report(qs), __ATOMIC_RELEASE);
        i = (i + 1) % QMAX;
    };
    uint64_t none = key_chars_pack(nullptr, 0, false, false);   /* TranslateMessage adds nothing */
    for (unsigned k = 0; k < nback; k++) {
        put(WM_KEYDOWN, 0x08 /* VK_BACK */, 1, QS_POSTED_, none);
        put(WM_CHAR, 0x08, 1, QS_POSTED_, 0);
        put(WM_KEYUP, 0x08, (LPARAM)0xC0000001, QS_POSTED_, 0);
    }
    for (unsigned k = 0; k < ndel; k++) {
        put(WM_KEYDOWN, 0x2E /* VK_DELETE */, 1, QS_POSTED_, none);
        put(WM_KEYUP, 0x2E, (LPARAM)0xC0000001, QS_POSTED_, 0);
    }
    put(TT_WM_CALL, (WPARAM)fn, (LPARAM)arg, QS_INTERNAL_ | QS_KEY_, 0);
    pthread_mutex_unlock(&q->lock);
    tt_thread_wake(w->thread);
    return true;
}
void tt_user_on_close(tt_window *w) { queue_post(w->thread, w->hwnd, WM_SYSCOMMAND, 0xF060, 0); }
/* the compositor placed a popup (it may have slid or flipped it onto the screen): the window rectangle
 * follows, so hit-testing and drawing match what is on screen */
void tt_user_on_popup_configure(tt_window *w, int x, int y, int width, int height)
{
    (void)width; (void)height;
    RECT s = surface_of(w);
    int nx = x - s.left, ny = y - s.top;
    if (nx == w->rect.left && ny == w->rect.top) return;
    int ww = w->rect.right - w->rect.left, hh = w->rect.bottom - w->rect.top;
    w->rect = (RECT){ nx, ny, nx + ww, ny + hh };
}
/* dismissed (a click outside a menu): the window's thread cancels its mode */
void tt_user_on_popup_done(tt_window *w) { queue_post(w->thread, w->hwnd, 0x001F /* WM_CANCELMODE */, 0, 0); }
bool tt_window_popups_free(HWND owner)   /* menus may leave the owner's surface (xdg_popup) */
{
    tt_window *o = tt_window_get(tt_GetAncestor(owner, 2 /* GA_ROOT */));
    const char *env = getenv("TITANIA_XDG_POPUP");
    return o && o->visible && o->wl && !(env && env[0] == '0');
}
/* a combo box's drop-down list: an xdg_popup (with a grab) of the owner's toplevel while it is open,
 * else a child of the owner. The window keeps its contents; the caller hides it first and places it
 * afterwards (screen coordinates as a popup, the owner's client coordinates as a child). */
bool tt_window_set_popup(HWND h, HWND owner, bool on)
{
    tt_window *w = tt_window_get(h);
    if (!w || w->visible) return false;
    if (on) {
        if (w->wl_popup) return true;
        if (!tt_window_popups_free(owner)) return false;
        tt_window *o = tt_window_get(tt_GetAncestor(owner, 2 /* GA_ROOT */));
        pthread_mutex_lock(&win_lock);
        w->style = (w->style & ~WS_CHILD) | WS_POPUP;
        w->parent = NULL; w->owner = owner;
        w->zorder = --zorder_top;
        pthread_mutex_unlock(&win_lock);
        w->wl_popup = true;
        w->wl = tt_wl_create_popup(w, o->wl, true);
    } else {
        if (!w->wl_popup) return true;
        if (w->wl) { tt_wl_destroy(w->wl); w->wl = NULL; }
        w->wl_popup = false;
        pthread_mutex_lock(&win_lock);
        w->style = (w->style & ~WS_POPUP) | WS_CHILD;
        w->parent = owner; w->owner = NULL;
        w->zorder = ++zorder_bottom;
        pthread_mutex_unlock(&win_lock);
    }
    return true;
}
static WCHAR input_dead;     /* the dead key typed last, waiting for the next character */
static bool altgr_ctrl;      /* the left Ctrl that AltGr pressed */
static bool alt_alone;       /* Alt went down as WM_SYSKEYDOWN and no SYS key came since (post_key) */
void tt_user_on_focus(tt_window *w, bool focused)
{
    if (!w) return;
    if (focused) {
        /* a child of the window that already has the focus keeps it (the program set it before the
         * compositor activated the window, or it had it when the window was deactivated) */
        tt_window *f = tt_window_get(focus_hwnd);
        HWND keep = f && is_descendant(f, w->hwnd) ? f->hwnd : w->hwnd;
        set_active(w); focus_hwnd = keep;
        tt_wnf_foreground(true);   /* the session's foreground process (wnf.cpp: GameInput's focus policy) */
        /* a child of another process embedded under it had the focus when it was deactivated: it gets it back */
        HWND back = tt_xembed_activate(w->hwnd, true);
        if (back) focus_hwnd = back;
        __atomic_store_n(&wl_focus_hwnd, w->hwnd, __ATOMIC_RELAXED);
        __atomic_store_n(&wl_focus_seen, true, __ATOMIC_RELEASE);
        queue_post(w->thread, w->hwnd, WM_ACTIVATEAPP, TRUE, 0); queue_post(w->thread, w->hwnd, WM_ACTIVATE, 1, 0);
        if (!back) queue_post(w->thread, keep, WM_SETFOCUS, 0, 0);
    }
    else {
        for (uint8_t &k : key_state) k &= 1;   /* avoid stuck keys (Alt+Tab); Caps/Num/Scroll Lock stay toggled */
        input_dead = 0; altgr_ctrl = false; alt_alone = false;
        queue_post(w->thread, w->hwnd, WM_KILLFOCUS, 0, 0); queue_post(w->thread, w->hwnd, WM_ACTIVATE, 0, 0); queue_post(w->thread, w->hwnd, WM_ACTIVATEAPP, FALSE, 0);
        if (active_hwnd == w->hwnd) { active_hwnd = NULL; tt_wnf_foreground(false); }
        if (focus_hwnd == w->hwnd) focus_hwnd = NULL;
        /* an embedded child of another process under it loses the focus and the capture (it is told) */
        if (HWND gone = tt_xembed_activate(w->hwnd, false)) if (focus_hwnd == gone) focus_hwnd = NULL;
        if (wl_focus_hwnd == w->hwnd) __atomic_store_n(&wl_focus_hwnd, (HWND)NULL, __ATOMIC_RELAXED);
        __atomic_store_n(&wl_focus_seen, true, __ATOMIC_RELEASE);
    }
}


/* raw input ring: an HRAWINPUT is 0x52000000 | a 24-bit sequence number whose low bits index this ring
 * (so GetRawInputData works from WM_INPUT). An entry remembers its sequence number, so a handle whose
 * data was overwritten, or taken out by GetRawInputBuffer, is ERROR_INVALID_HANDLE (bug: 1024 entries,
 * no check: after a burst of high-rate mouse input an old WM_INPUT read a newer event's data). The ring
 * holds four full message queues: an entry is only made for a WM_INPUT that is queued (queue_raw), so
 * one flooded thread cannot overwrite its own queued events, and it takes four flooded queues to reach
 * another thread's. */
typedef struct { DWORD dwType, dwSize; HANDLE hDevice; WPARAM wParam; union { struct { USHORT usFlags, pad; USHORT usButtonFlags, usButtonData; ULONG ulRawButtons; LONG lLastX, lLastY; ULONG ulExtraInformation; } mouse; struct { USHORT MakeCode, Flags, Reserved, VKey; UINT Message; ULONG ExtraInformation; } kb; } d; } RAWINPUT;
#define RAW_RING (4 * QMAX)                                 /* divides 1 << 24 */
static_assert((1u << 24) % RAW_RING == 0, "the sequence numbers wrap with the ring");
static RAWINPUT raw_ring[RAW_RING];
static uint32_t raw_tag[RAW_RING];                          /* the entry's sequence number; 0: free or taken */
static uint32_t raw_next = 1;
static pthread_mutex_t raw_lock = PTHREAD_MUTEX_INITIALIZER;
static double raw_acc_x, raw_acc_y;
static __thread bool in_send_input;                         /* raw input from SendInput carries its dwExtraInfo */

static HANDLE raw_push_locked(const RAWINPUT *ri)           /* raw_lock held */
{
    uint32_t seq = raw_next++ & 0xFFFFFF;
    if (!seq) seq = raw_next++ & 0xFFFFFF;
    uint32_t i = seq % RAW_RING;
    raw_ring[i] = *ri;
    raw_tag[i] = seq;
    return (HANDLE)(uintptr_t)(0x52000000u | seq);
}
/* the ring index of a live HRAWINPUT, -1 if the handle is not (or no longer) valid (raw_lock held) */
static int raw_index_locked(uintptr_t v)
{
    if ((v & ~(uintptr_t)0xFFFFFF) != 0x52000000u || !(v & 0xFFFFFF)) return -1;
    uint32_t seq = (uint32_t)(v & 0xFFFFFF), i = seq % RAW_RING;
    return raw_tag[i] == seq ? (int)i : -1;
}
/* the data of an HRAWINPUT; false if the handle is not (or no longer) valid */
static bool raw_get(HANDLE h, RAWINPUT *out)
{
    pthread_mutex_lock(&raw_lock);
    int i = raw_index_locked((uintptr_t)h);
    if (i >= 0) *out = raw_ring[i];
    pthread_mutex_unlock(&raw_lock);
    return i >= 0;
}

enum : DWORD { RIDEV_REMOVE = 0x1, RIDEV_EXCLUDE = 0x10, RIDEV_PAGEONLY = 0x20, RIDEV_NOLEGACY = 0x30, RIDEV_INPUTSINK = 0x100,
               RIDEV_CAPTUREMOUSE = 0x200, RIDEV_NOHOTKEYS = 0x200, RIDEV_APPKEYS = 0x400, RIDEV_EXINPUTSINK = 0x1000, RIDEV_DEVNOTIFY = 0x2000 };
/* where raw mouse / keyboard input goes (from the registrations, RegisterRawInputDevices), each one
 * word so every reader gets a consistent route without a lock: bit 63 registered, bits 32-62 the
 * RIDEV_* flags, the low 32 bits the target HWND (handles are 32-bit values; tt_window_get compares
 * those). Bug: a struct read unlocked by most readers, under raw_lock by post_raw (a lock round trip
 * per event, and contention with the app's GetRawInputData) */
struct raw_route { bool on; DWORD flags; HWND target; };
static uint64_t raw_mouse_rt __attribute__((aligned(8))), raw_kbd_rt __attribute__((aligned(8)));
static uint64_t raw_route_word(const raw_route &r)
{
    return r.on ? (1ull << 63) | ((uint64_t)(r.flags & 0x7FFFFFFF) << 32) | (uint32_t)(uintptr_t)r.target : 0;
}
static raw_route raw_route_get(const uint64_t &w)
{
    uint64_t v = __atomic_load_n(&w, __ATOMIC_ACQUIRE);
    return raw_route{ (v >> 63) != 0, (DWORD)(v >> 32) & 0x7FFFFFFF, (HWND)(uintptr_t)(uint32_t)v };
}
static bool raw_on(const uint64_t &w) { return __atomic_load_n(&w, __ATOMIC_RELAXED) >> 63; }

/* the process has the keyboard focus (a surface of it has wl_keyboard focus): raw input without
 * RIDEV_(EX)INPUTSINK needs it. Set only from the compositor's focus events (tt_user_on_focus); until
 * one came (no compositor, no seat), the active window decides (bug: active_hwnd, which the program
 * writes itself: SetActiveWindow(NULL) or the destruction of the active window dropped all raw input
 * while another window kept the focus, and ShowWindow made an unfocused process "foreground") */
static bool raw_foreground(void)
{
    if (__atomic_load_n(&wl_focus_seen, __ATOMIC_ACQUIRE)) return __atomic_load_n(&wl_focus_hwnd, __ATOMIC_RELAXED) != NULL;
    return tt_window_get(active_hwnd) != NULL;
}

/* queue a WM_INPUT with its data: the ring entry is made only when the queue has room (bug: it was made
 * first, so every event the full queue dropped overwrote the data of a queued one, and after a long UI
 * stall every queued WM_INPUT had lost its data, button and key events included). On a full queue a
 * relative mouse move is added to the newest queued WM_INPUT when that is a relative move of the same
 * device too, so no motion is lost; other events are dropped. Lock order: queue, then ring. */
static bool queue_raw(tt_thread *t, HWND h, const RAWINPUT *ri)
{
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return false;   /* the thread ended (review 99 L1: no check) */
    const uint16_t qs = QS_RAWINPUT_;
    pthread_mutex_lock(&q->lock);
    int next = (q->tail + 1) % QMAX;
    if (next == q->head) {
        bool merged = false;
        if (ri->dwType == 0 && !(ri->d.mouse.usFlags & 1 /* MOUSE_MOVE_ABSOLUTE */) && !ri->d.mouse.usButtonFlags) {
            for (int r = q->tail; r != q->head; ) {
                r = (r + QMAX - 1) % QMAX;
                if (q->ring[r].message != WM_INPUT || !(q->qs[r] & QS_RAWINPUT_)) continue;
                pthread_mutex_lock(&raw_lock);
                int i = raw_index_locked((uintptr_t)q->ring[r].lParam);
                if (i >= 0 && q->ring[r].wParam == ri->wParam) {
                    RAWINPUT &o = raw_ring[i];
                    if (o.dwType == 0 && o.hDevice == ri->hDevice && !(o.d.mouse.usFlags & 1) && !o.d.mouse.usButtonFlags) {
                        o.d.mouse.lLastX += ri->d.mouse.lLastX; o.d.mouse.lLastY += ri->d.mouse.lLastY;
                        o.d.mouse.ulExtraInformation = ri->d.mouse.ulExtraInformation;
                        q->ring[r].time = msg_time(); q->ring[r].pt = cursor_pos;
                        merged = true;
                    }
                }
                pthread_mutex_unlock(&raw_lock);
                break;                                       /* only the newest WM_INPUT: events stay in order */
            }
        }
        pthread_mutex_unlock(&q->lock);
        if (!merged) TT_FIXME("message queue overflow: raw input dropped\n");
        return merged;
    }
    pthread_mutex_lock(&raw_lock);
    HANDLE hr = raw_push_locked(ri);
    pthread_mutex_unlock(&raw_lock);
    q->ring[q->tail] = (MSG){ h, WM_INPUT, ri->wParam, (LPARAM)hr, msg_time(), cursor_pos };
    q->hw[q->tail] = false;
    q->qs[q->tail] = qs;
    q->xc[q->tail] = 0;
    __atomic_store_n(&q->tail, next, __ATOMIC_RELEASE);
    __atomic_or_fetch(&q->changed, qs_report(qs), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&q->lock);
    tt_thread_wake(t);
    return true;
}

/* WM_INPUT to the registration's target (the focus window without one). A process without the
 * foreground gets raw input only with RIDEV_(EX)INPUTSINK, as RIM_INPUTSINK (bug: one target for every
 * device, the last one registered, and always RIM_INPUT) */
static void post_raw(RAWINPUT *ri)
{
    raw_route rt = raw_route_get(ri->dwType == 0 ? raw_mouse_rt : raw_kbd_rt);
    if (!rt.on) return;
    bool fg = raw_foreground();
    if (!fg && !(rt.flags & (RIDEV_INPUTSINK | RIDEV_EXINPUTSINK))) return;
    tt_window *t = rt.target ? tt_window_get(rt.target) : NULL;
    if (!t) t = tt_window_get(focus_hwnd);
    if (!t) t = tt_window_get(active_hwnd);
    if (!t) return;
    ri->wParam = fg ? 0 /* RIM_INPUT */ : 1 /* RIM_INPUTSINK */;
    if (in_send_input) { if (ri->dwType == 0) ri->d.mouse.ulExtraInformation = (ULONG)injected_extra; else ri->d.kb.ExtraInformation = (ULONG)injected_extra; }
    queue_raw(t->thread, t->hwnd, ri);
}
/* RIDEV_NOLEGACY: the device makes no window messages (WM_KEY*, WM_CHAR; WM_MOUSEMOVE, buttons, wheel,
 * also the WM_MOUSEMOVE of SetCursorPos), as in Wine's Windows-verified tests (bug: they all came) */
static bool raw_nolegacy(const uint64_t &w) { raw_route r = raw_route_get(w); return r.on && (r.flags & 0x30) == RIDEV_NOLEGACY; }

void tt_dinput_keyboard(unsigned dik, bool down);                     /* dinput.cpp */
void tt_dinput_mouse_move(double dx, double dy);
void tt_dinput_mouse_button(int b, bool down);
void tt_dinput_mouse_wheel(int delta);
static uint8_t generic_vk(uint8_t vk) { return vk == 0xA0 || vk == 0xA1 ? 0x10 : vk == 0xA2 || vk == 0xA3 ? 0x11 : vk == 0xA4 || vk == 0xA5 ? 0x12 : vk; }
static void set_key_state(uint8_t vk, bool down)
{
    bool was = key_state[vk] & 0x80;
    if (down) { key_state[vk] |= 0x80; if (!was && (vk == 0x14 || vk == 0x90 || vk == 0x91)) key_state[vk] ^= 1; }
    else key_state[vk] &= ~0x80;
    uint8_t g = generic_vk(vk);
    if (g != vk) {   /* the generic modifier VKs mirror L/R */
        uint8_t l = g == 0x10 ? 0xA0 : g == 0x11 ? 0xA2 : 0xA4;
        if ((key_state[l] | key_state[l + 1]) & 0x80) key_state[g] |= 0x80; else key_state[g] &= ~0x80;
    }
}
/* WM_(SYS)KEYDOWN/UP for a key whose state is already updated, as Windows picks them (Wine's
 * Windows-verified user32 input tests): Alt goes down as WM_SYSKEYDOWN unless Ctrl is down and
 * comes up as WM_SYSKEYUP only when no other key was handled meanwhile; Ctrl comes up as
 * WM_SYSKEYUP while Alt is held; other keys are SYS with Alt and without Ctrl, F10 always.
 * KF_ALTDOWN is set whenever Alt is down. Returns whether it was a SYS message. */
static bool key_is_sys(uint8_t vk, bool down)
{
    uint8_t g = generic_vk(vk);
    bool alt = key_state[0x12] & 0x80, ctrl = key_state[0x11] & 0x80, sys;
    if (g == 0x12) {
        if (down) { sys = !ctrl; if (sys) alt_alone = true; }
        else { sys = alt_alone; alt_alone = false; }
    } else if (g == 0x11) {
        sys = !down && alt;
        if (sys) alt_alone = false;
    } else {
        sys = (alt && !ctrl) || g == 0x79 /* F10 */;
        if (sys) alt_alone = false;
    }
    return sys;
}
static void post_key_msg(tt_window *w, uint8_t vk, uint8_t scan, bool ext, bool down, bool was, bool sys, uint64_t xc)
{
    if (!w || raw_nolegacy(raw_kbd_rt)) return;
    bool alt = key_state[0x12] & 0x80;
    LPARAM lp = 1 | ((LPARAM)scan << 16) | ((LPARAM)ext << 24) | ((LPARAM)(alt ? 1 : 0) << 29) | ((LPARAM)(was ? 1 : 0) << 30) | ((LPARAM)(down ? 0 : 1) << 31);
    UINT km = down ? (sys ? WM_SYSKEYDOWN : WM_KEYDOWN) : (sys ? WM_SYSKEYUP : WM_KEYUP);
    if (tt_xembed_route_key(focus_hwnd, km, generic_vk(vk), lp, xc)) return;   /* the focus is in a child of another process */
    queue_input(w->thread, w->hwnd, down ? (sys ? WM_SYSKEYDOWN : WM_KEYDOWN) : (sys ? WM_SYSKEYUP : WM_KEYUP), generic_vk(vk), lp, false, xc);
}
static bool post_key(tt_window *w, uint8_t vk, uint8_t scan, bool ext, bool down, bool was)
{
    bool sys = key_is_sys(vk, down);
    post_key_msg(w, vk, scan, ext, down, was, sys, 0);
    return sys;
}
static void post_raw_key(uint8_t scan, bool ext, uint8_t vk, bool down)
{
    RAWINPUT ri = { 1 /* RIM_TYPEKEYBOARD */, sizeof(RAWINPUT), (HANDLE)2, 0, { 0 } };
    ri.d.kb.MakeCode = scan; ri.d.kb.Flags = (down ? 0 : 1) | (ext ? 2 : 0); ri.d.kb.VKey = vk; ri.d.kb.Message = down ? WM_KEYDOWN : WM_KEYUP;
    post_raw(&ri);
}
/* the characters a key-down makes (TranslateMessage posts them): WM_CHAR, or WM_SYSCHAR for Alt+key;
 * a dead key makes WM_DEADCHAR and combines with the next character (or both are sent) */
static uint64_t key_chars(uint32_t evdev, uint8_t vk, uint32_t utf32, bool sys)
{
    WCHAR c[2]; bool dead = false;
    int n = tt_kbd_key_chars(NULL, evdev, vk, key_state, c, &dead);
    if (n < 0) {   /* no keymap at all: the compositor's character */
        n = 0;
        if (utf32 && utf32 != 0x7F && !((key_state[0x11] & 0x80) && utf32 >= 0x20)) {
            if (utf32 >= 0x10000) { c[0] = (WCHAR)(0xD800 + ((utf32 - 0x10000) >> 10)); c[1] = (WCHAR)(0xDC00 + ((utf32 - 0x10000) & 0x3FF)); n = 2; }
            else { c[0] = (WCHAR)utf32; n = 1; }
        }
    }
    if (n <= 0) return key_chars_pack(c, 0, false, sys);   /* none: TranslateMessage posts nothing */
    if (dead) {
        if (input_dead) { WCHAR both[2] = { input_dead, c[0] }; input_dead = 0; return key_chars_pack(both, 2, false, sys); }
        input_dead = c[0];
        return key_chars_pack(c, 1, true, sys);
    }
    if (input_dead) {
        WCHAR d = input_dead, comp = n == 1 ? tt_kbd_compose(d, c[0]) : 0;
        input_dead = 0;
        if (comp) return key_chars_pack(&comp, 1, false, sys);
        WCHAR all[3] = { d, c[0], n > 1 ? c[1] : (WCHAR)0 };
        return key_chars_pack(all, n + 1, false, sys);
    }
    return key_chars_pack(c, n, false, sys);
}
/* WM_(SYS)(DEAD)CHAR: queued in UTF-16, as Windows does; GetMessageA/PeekMessageA give an ANSI window's
 * loop the ANSI code page (a double-byte character as two messages, lead byte first) and DispatchMessageW
 * translates for an ANSI procedure (bug: post_chars queued ANSI bytes by the window's kind, which a W loop
 * then saw, and an A loop on a builtin control got UTF-16 codes from GetMessageA) */
static void post_chars(tt_window *w, UINT msg, const WCHAR *c, int n, LPARAM lp)
{
    for (int i = 0; i < n; i++) queue_post(w->thread, w->hwnd, msg, c[i], lp);
}
void tt_post_chars(HWND h, UINT msg, const WCHAR *c, int n, LPARAM lp)
{
    if (tt_window *w = tt_window_get(h)) post_chars(w, msg, c, n, lp);
    else for (int i = 0; i < n; i++) tt_PostMessageW(h, msg, c[i], lp);
}
/* ------------------------------------------------------------------ hot keys
 * RegisterHotKey: a key going down with exactly the registered modifiers (either Alt/Ctrl/Shift/Win
 * key) becomes WM_HOTKEY (wParam = id, lParam = MAKELPARAM(modifiers, vk)) for the window or, with
 * none, the registering thread; the key-down itself is not delivered (its key-up is), the key state
 * changes as usual. A combination belongs to one registration in the process. Keys reach the process
 * only while one of its windows has the keyboard focus (Wayland gives no global keyboard), so hot keys
 * fire then; system-wide shortcuts would need the desktop portal's GlobalShortcuts. */
enum { MOD_ALT_ = 1, MOD_CONTROL_ = 2, MOD_SHIFT_ = 4, MOD_WIN_ = 8, MOD_NOREPEAT_ = 0x4000 };
struct tt_hotkey { HWND hwnd; tt_thread *thread; int id; UINT mods, vk; };
static std::vector<tt_hotkey> hotkeys;
static pthread_mutex_t hotkey_lock = PTHREAD_MUTEX_INITIALIZER;
static int hotkey_count;   /* read without the lock: no registrations, no lookup per key */
static UINT current_mods(void)
{
    UINT m = 0;
    if (key_state[0x12] & 0x80) m |= MOD_ALT_;
    if (key_state[0x11] & 0x80) m |= MOD_CONTROL_;
    if (key_state[0x10] & 0x80) m |= MOD_SHIFT_;
    if ((key_state[0x5B] | key_state[0x5C]) & 0x80) m |= MOD_WIN_;
    return m;
}
/* Hot keys of threads that have ended go with them, as on Windows (review F3: a thread's hot keys stayed
 * registered, the combination taken for everyone, its key eaten and WM_HOTKEY piling up in the dead thread's
 * queue). Thread structs are never freed, so `finished` is safe to read; pruned under hotkey_lock wherever the
 * table is looked at (a thread that ends by TerminateThread or ExitThread runs none of user32's code). */
static void hotkeys_prune_locked(void)
{
    for (size_t i = hotkeys.size(); i-- > 0;)
        if (__atomic_load_n(&hotkeys[i].thread->finished, __ATOMIC_ACQUIRE)) hotkeys.erase(hotkeys.begin() + (long)i);
    __atomic_store_n(&hotkey_count, (int)hotkeys.size(), __ATOMIC_RELEASE);
}
/* a key-down: a registered combination posts WM_HOTKEY and eats the key */
static bool hotkey_pressed(uint8_t vk, bool repeat)
{
    if (!__atomic_load_n(&hotkey_count, __ATOMIC_ACQUIRE)) return false;
    UINT mods = current_mods(), g = generic_vk(vk);
    pthread_mutex_lock(&hotkey_lock);
    hotkeys_prune_locked();
    for (const tt_hotkey &k : hotkeys) {
        if ((k.mods & 0xF) != mods || (k.vk != vk && k.vk != g)) continue;
        tt_hotkey hit = k;
        pthread_mutex_unlock(&hotkey_lock);
        if (!(repeat && (hit.mods & MOD_NOREPEAT_)))
            queue_post(hit.thread, hit.hwnd, 0x0312 /* WM_HOTKEY */, (WPARAM)hit.id, (LPARAM)((hit.vk << 16) | (hit.mods & 0xF)), false, QS_POSTED_ | QS_HOTKEY_);
        return true;
    }
    pthread_mutex_unlock(&hotkey_lock);
    return false;
}
static void hotkeys_window_destroyed(HWND h)
{
    if (!__atomic_load_n(&hotkey_count, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&hotkey_lock);
    for (size_t i = hotkeys.size(); i-- > 0;) if (hotkeys[i].hwnd == h) hotkeys.erase(hotkeys.begin() + (long)i);
    __atomic_store_n(&hotkey_count, (int)hotkeys.size(), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&hotkey_lock);
}
/* the window's owner check: NULL is the thread, else a window of this thread */
static bool hotkey_owner(HWND h)
{
    if (!h) return true;
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(tt_xwin_owner(h, NULL) ? 1408 /* ERROR_WINDOW_OF_OTHER_THREAD */ : ERROR_INVALID_WINDOW_HANDLE); return false; }
    if (w->thread != tt_ensure_thread()) { tt_set_last_error(1408); return false; }
    return true;
}
static WINAPI BOOL tt_RegisterHotKey(HWND h, int id, UINT mods, UINT vk)
{
    if (!hotkey_owner(h)) return FALSE;
    if (vk > 0xFF || (mods & ~(UINT)(0xF | MOD_NOREPEAT_))) { tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */); return FALSE; }
    tt_thread *me = tt_ensure_thread();
    pthread_mutex_lock(&hotkey_lock);
    hotkeys_prune_locked();
    tt_hotkey *same = nullptr;
    for (tt_hotkey &k : hotkeys) if (k.hwnd == h && k.id == id && (h || k.thread == me)) same = &k;
    for (tt_hotkey &k : hotkeys)
        if ((k.mods & 0xF) == (mods & 0xF) && k.vk == vk) {   /* the combination is taken (by this registration too) */
            pthread_mutex_unlock(&hotkey_lock);
            tt_set_last_error(1409 /* ERROR_HOTKEY_ALREADY_REGISTERED */);
            return FALSE;
        }
    if (same) { same->mods = mods; same->vk = vk; }   /* the same window and id: a new combination */
    else { tt_thread_pin(me); hotkeys.push_back({ h, me, id, mods, vk }); }
    __atomic_store_n(&hotkey_count, (int)hotkeys.size(), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&hotkey_lock);
    return TRUE;
}
static WINAPI BOOL tt_UnregisterHotKey(HWND h, int id)
{
    if (!hotkey_owner(h)) return FALSE;
    tt_thread *me = tt_ensure_thread();
    pthread_mutex_lock(&hotkey_lock);
    for (size_t i = 0; i < hotkeys.size(); i++)
        if (hotkeys[i].hwnd == h && hotkeys[i].id == id && (h || hotkeys[i].thread == me)) {
            hotkeys.erase(hotkeys.begin() + (long)i);
            __atomic_store_n(&hotkey_count, (int)hotkeys.size(), __ATOMIC_RELEASE);
            pthread_mutex_unlock(&hotkey_lock);
            return TRUE;
        }
    pthread_mutex_unlock(&hotkey_lock);
    tt_set_last_error(1419 /* ERROR_HOTKEY_NOT_REGISTERED */);
    return FALSE;
}

/* a key from the compositor (or SendInput): virtual key and characters from the active layout.
 * force_vk: SendInput's own virtual key (VK_NUMPAD5 stays VK_NUMPAD5 without Num Lock) */
static void key_input(tt_window *w, uint32_t evdev, bool down, uint32_t utf32, bool repeat, uint8_t force_vk)
{
    uint8_t scan; bool ext;
    if (!tt_kbd_scan(evdev, &scan, &ext)) return;
    uint8_t vk = force_vk ? force_vk : tt_kbd_vk(NULL, evdev);
    if (uint8_t nav = tt_kbd_numpad_nav(evdev)) if (!force_vk && !(key_state[0x90] & 1)) vk = nav;   /* the keypad without Num Lock */
    /* keyboard messages go to the focus window (a dialog's control, a combo box's field), the
     * active window when nothing has the focus */
    if (tt_window *f = tt_window_get(focus_hwnd)) w = f;
    /* AltGr (right Alt on a layout with KLLF_ALTGR) is Ctrl+Alt on Windows: the layout injects a
     * left Ctrl before it goes down and before it comes up, so Ctrl and Alt are both down while it
     * is held. That Ctrl is a key event of its own: DirectInput reports DIK_LCONTROL and raw input
     * a WM_INPUT for it, before the right Alt (bug: only the window messages had it) */
    if (vk == 0xA5 && (down ? tt_kbd_altgr(NULL) : altgr_ctrl)) {
        bool cwas = key_state[0xA2] & 0x80;
        if (!repeat) tt_dinput_keyboard(0x1D, down);
        set_key_state(0xA2, down);
        altgr_ctrl = down;
        if (raw_on(raw_kbd_rt)) post_raw_key(0x1D, false, 0x11, down);
        post_key(w, 0xA2, 0x1D, false, down, cwas);
    }
    if (!repeat) tt_dinput_keyboard(scan | (ext ? 0x80u : 0u), down);   /* DIK codes are scan codes, 0x80 = extended */
    if (!vk) return;
    bool was = key_state[vk] & 0x80;
    set_key_state(vk, down);
    if (raw_on(raw_kbd_rt)) post_raw_key(scan, ext, generic_vk(vk), down);
    bool sys = key_is_sys(vk, down);   /* also for an eaten hot key: Alt was not pressed alone */
    if (down && hotkey_pressed(vk, repeat)) return;
    if (!w) return;
    post_key_msg(w, vk, scan, ext, down, was, sys, down ? key_chars(evdev, vk, utf32, sys) : 0);
}
void tt_user_on_key(tt_window *w, uint32_t evdev, bool down, uint32_t sym, uint32_t utf32, bool repeat)
{
    note_input();
    (void)sym;
    key_input(w, evdev, down, utf32, repeat, 0);
}
/* the compositor's lock state and layout group (wl_keyboard.modifiers) */
void tt_user_on_kb_locks(uint32_t group, bool caps, bool num)
{
    key_state[0x14] = (uint8_t)((key_state[0x14] & ~1) | (caps ? 1 : 0));
    key_state[0x90] = (uint8_t)((key_state[0x90] & ~1) | (num ? 1 : 0));
    if (HANDLE hkl = tt_kbd_set_group(group)) {   /* the user switched layouts */
        tt_window *f = tt_window_get(focus_hwnd);
        if (!f) f = tt_window_get(active_hwnd);
        if (f) queue_post(f->thread, f->hwnd, 0x0051 /* WM_INPUTLANGCHANGE */, 0, (LPARAM)hkl);
    }
}

static WPARAM mouse_keys(void)
{
    WPARAM k = 0;
    if (key_state[0x01] & 0x80) k |= 1; if (key_state[0x02] & 0x80) k |= 2; if (key_state[0x10] & 0x80) k |= 4;
    if (key_state[0x11] & 0x80) k |= 8; if (key_state[0x04] & 0x80) k |= 0x10; if (key_state[0x05] & 0x80) k |= 0x20; if (key_state[0x06] & 0x80) k |= 0x40;
    return k;
}
static bool pointer_locked;

static void clamp_clip(void)
{
    if (!clip_active) return;
    if (vcur_x < clip_rect.left) vcur_x = clip_rect.left;
    if (vcur_x > clip_rect.right - 1) vcur_x = clip_rect.right - 1;
    if (vcur_y < clip_rect.top) vcur_y = clip_rect.top;
    if (vcur_y > clip_rect.bottom - 1) vcur_y = clip_rect.bottom - 1;
}

static tt_window *deepest_child(tt_window *w, POINT pt);
/* Mouse input goes to the capture window, else to the deepest window under the pointer inside the
 * toplevel w; the latter is hit-tested when the thread retrieves it (hit_test_input). */
static void post_mouse(tt_window *w, UINT msg, WPARAM extra)
{
    if (raw_nolegacy(raw_mouse_rt)) return;
    tt_window *t = tt_window_get(capture_hwnd);
    if (w && tt_xembed_route_mouse(w->hwnd, cursor_pos, msg, mouse_keys() | extra, t != NULL)) return;   /* over a child of another process */
    bool hw = !t;
    if (!t) t = w ? deepest_child(w, cursor_pos) : NULL;
    if (!t) return;
    POINT p = cursor_pos; LONG ox, oy; client_origin(t, &ox, &oy);
    LPARAM lp = (LPARAM)((((p.y - oy) & 0xFFFF) << 16) | ((p.x - ox) & 0xFFFF));
    queue_input(t->thread, t->hwnd, msg, mouse_keys() | extra, lp, hw);
}

static void track_motion(void);
static HWND window_from_point(POINT pt);
static bool pt_in(const RECT &r, POINT p);
static void track_pointer_left(void);
void tt_user_on_pointer_enter(tt_window *w, bool entered)
{
    pointer_window = entered ? w : NULL;
    if (!entered) { track_pointer_left(); tt_xembed_pointer_left(); }                  /* WM_MOUSELEAVE only for TrackMouseEvent(TME_LEAVE) */
}
static void surface_origin(tt_window *w, LONG *x, LONG *y) { RECT r; tt_window_surface_rect(w, &r); *x = r.left; *y = r.top; }
void tt_user_on_pointer_motion(tt_window *w, double sx, double sy)
{
    note_input();
    pointer_window = w;
    LONG ox, oy; surface_origin(w, &ox, &oy);   /* surface coordinates: the menu bar and scroll bars are on the surface too */
    vcur_x = ox + sx; vcur_y = oy + sy;
    clamp_clip();
    cursor_pos.x = (LONG)vcur_x; cursor_pos.y = (LONG)vcur_y;
    post_mouse(w, WM_MOUSEMOVE, 0);
    track_motion();
}
void tt_user_on_pointer_relative(double dx, double dy, double udx, double udy, bool absolute)
{
    note_input();
    tt_dinput_mouse_move(udx, udy);                                    /* DirectInput reports unaccelerated motion */
    if (raw_on(raw_mouse_rt)) {
        /* raw input is unaccelerated, integer counts; keep fractional remainders */
        raw_acc_x += udx; raw_acc_y += udy;
        LONG ix = (LONG)raw_acc_x, iy = (LONG)raw_acc_y;
        raw_acc_x -= ix; raw_acc_y -= iy;
        if (ix || iy) {
            RAWINPUT ri = { 0 /* RIM_TYPEMOUSE */, sizeof(RAWINPUT), (HANDLE)1, 0, { 0 } };
            ri.d.mouse.usFlags = 0 /* MOUSE_MOVE_RELATIVE */; ri.d.mouse.lLastX = ix; ri.d.mouse.lLastY = iy;
            post_raw(&ri);
        }
    }
    if (pointer_locked && pointer_window && !absolute) {
        /* virtual cursor for games that warp the pointer (mouse-look) */
        vcur_x += dx; vcur_y += dy;
        clamp_clip();
        cursor_pos.x = (LONG)vcur_x; cursor_pos.y = (LONG)vcur_y;
        post_mouse(pointer_window, WM_MOUSEMOVE, 0);
    }
}
void tt_user_on_pointer_button(tt_window *w, uint32_t button, bool down)
{
    note_input();
    UINT msg; uint8_t vk; WPARAM extra = 0; USHORT raw_flag;
    switch (button) {
    case 0x110: vk = 1; msg = down ? WM_LBUTTONDOWN : WM_LBUTTONUP; raw_flag = down ? 0x1 : 0x2; break;
    case 0x111: vk = 2; msg = down ? WM_RBUTTONDOWN : WM_RBUTTONUP; raw_flag = down ? 0x4 : 0x8; break;
    case 0x112: vk = 4; msg = down ? WM_MBUTTONDOWN : WM_MBUTTONUP; raw_flag = down ? 0x10 : 0x20; break;
    case 0x113: vk = 5; msg = down ? WM_XBUTTONDOWN : WM_XBUTTONUP; extra = 1 << 16; raw_flag = down ? 0x40 : 0x80; break;
    case 0x114: vk = 6; msg = down ? WM_XBUTTONDOWN : WM_XBUTTONUP; extra = 2 << 16; raw_flag = down ? 0x100 : 0x200; break;
    default: return;
    }
    if (down) key_state[vk] |= 0x80; else key_state[vk] &= ~0x80;
    tt_dinput_mouse_button((int)(button - 0x110), down);
    if (raw_on(raw_mouse_rt)) { RAWINPUT ri = { 0, sizeof(RAWINPUT), (HANDLE)1, 0, { 0 } }; ri.d.mouse.usButtonFlags = raw_flag; post_raw(&ri); }
    post_mouse(w, msg, extra);
}
void tt_user_on_pointer_axis(tt_window *w, bool horizontal, int value120)
{
    note_input();
    if (!horizontal) tt_dinput_mouse_wheel(value120);
    if (raw_on(raw_mouse_rt)) { RAWINPUT ri = { 0, sizeof(RAWINPUT), (HANDLE)1, 0, { 0 } }; ri.d.mouse.usButtonFlags = horizontal ? 0x800 : 0x400; ri.d.mouse.usButtonData = (USHORT)(int16_t)value120; post_raw(&ri); }
    if (w && !raw_nolegacy(raw_mouse_rt) && tt_xembed_route_mouse(w->hwnd, cursor_pos, horizontal ? WM_MOUSEHWHEEL : WM_MOUSEWHEEL,
                                                                  mouse_keys() | ((WPARAM)(uint16_t)(int16_t)value120 << 16), false)) return;
    tt_window *t = tt_window_get(focus_hwnd); if (!t) t = w;
    if (!t || raw_nolegacy(raw_mouse_rt)) return;
    LPARAM lp = (LPARAM)(((cursor_pos.y & 0xFFFF) << 16) | (cursor_pos.x & 0xFFFF));   /* wheel uses screen coords */
    queue_input(t->thread, t->hwnd, horizontal ? WM_MOUSEHWHEEL : WM_MOUSEWHEEL, mouse_keys() | ((WPARAM)(uint16_t)(int16_t)value120 << 16), lp);
}

/* ------------------------------------------------------------------ input state APIs */

static bool dinput_exclusive_mouse;
static tt_window *cursor_root(void);
static void update_pointer_mode(void)
{
    /* mouse-look heuristic: hidden cursor + (clip or warp) => lock the pointer, run a virtual cursor */
    bool lock = show_cursor_count < 0 || current_cursor == NULL;
    lock = lock && (clip_active || pointer_locked) && active_hwnd;
    lock = lock || (dinput_exclusive_mouse && active_hwnd);              /* DISCL_EXCLUSIVE | DISCL_FOREGROUND mouse */
    if (lock == pointer_locked) return;
    if (!lock) {
        /* the virtual cursor moved with the user's motion while locked: the pointer comes back where
         * the cursor is now (the lock hint, warped there on unlock), not where it was locked or last
         * set. Unlocks the compositor makes (focus loss) never come here and warp nothing. */
        tt_window *t = cursor_root();
        if (t && t->wl) { LONG ox, oy; surface_origin(t, &ox, &oy); tt_wl_warp_pointer(t->wl, cursor_pos.x - ox, cursor_pos.y - oy); }
    }
    pointer_locked = lock; tt_wl_pointer_lock(lock);
}

/* for DirectInput: the active top-level window (read from the input thread too) and exclusive mouse mode */
HWND tt_user_active_window(void) { return __atomic_load_n(&active_hwnd, __ATOMIC_RELAXED); }
void tt_user_dinput_exclusive_mouse(bool on) { dinput_exclusive_mouse = on; update_pointer_mode(); }

static WINAPI SHORT tt_GetAsyncKeyState(int vk) { return (vk >= 0 && vk < 256 && (key_state[vk] & 0x80)) ? (SHORT)0x8000 : 0; }
static WINAPI SHORT tt_GetKeyState(int vk) { if (vk < 0 || vk >= 256) return 0; return (SHORT)(((key_state[vk] & 0x80) ? 0xFF80 : 0) | (key_state[vk] & 1)); }
static WINAPI BOOL tt_GetKeyboardState(BYTE *s) { if (!s) { tt_set_last_error(ERROR_NOACCESS); return FALSE; } memcpy(s, key_state, 256); return TRUE; }
static WINAPI BOOL tt_SetKeyboardState(const BYTE *s) { if (!s) { tt_set_last_error(ERROR_NOACCESS); return FALSE; } memcpy(key_state, s, 256); return TRUE; }
/* the layout functions work on the xkb keymap (kbdlayout.cpp) */
static WINAPI UINT tt_MapVirtualKeyExW(UINT c, UINT t, HANDLE l) { return tt_kbd_map_vk(l, c, t); }
static WINAPI UINT tt_MapVirtualKeyW(UINT c, UINT t) { return tt_kbd_map_vk(NULL, c, t); }
static WINAPI UINT tt_MapVirtualKeyExA(UINT c, UINT t, HANDLE l);
static WINAPI UINT tt_MapVirtualKeyA(UINT c, UINT t) { return tt_MapVirtualKeyExA(c, t, NULL); }
static WINAPI UINT tt_MapVirtualKeyExA(UINT c, UINT t, HANDLE l)
{
    UINT r = tt_kbd_map_vk(l, c, t);
    if (t == 2 && (r & 0xFFFF) >= 0x80) {   /* MAPVK_VK_TO_CHAR: the character in the ANSI code page */
        WCHAR w = (WCHAR)r; char a[8]; BOOL lossy = FALSE;
        typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
        int k = ((w2m_t)tt_builtin_lookup("kernel32", "WideCharToMultiByte"))(0 /* CP_ACP */, 0, &w, 1, a, sizeof a, NULL, &lossy);
        r = (r & 0x80000000u) | (k == 1 && !lossy ? (BYTE)a[0] : 0u);
    }
    return r;
}
/* GetKeyNameText: the names Windows' keyboard layouts give the keys without a character (by scan
 * code, extended keys separately), in the layout's language (English; German for de layouts); keys
 * that type a character are named by it, upper case. lParam bit 24: extended, bit 25: "don't care"
 * about left/right (Right Shift reads Shift). */
namespace {
struct key_name { BYTE scan; const char *en, *de; };
const key_name key_names[] = {
    { 0x01, "Esc", "Esc" }, { 0x0E, "Backspace", "R\xC3\xBC" "cktaste" }, { 0x0F, "Tab", "Tabulator" }, { 0x1C, "Enter", "Eingabe" },
    { 0x1D, "Ctrl", "Strg" }, { 0x2A, "Shift", "Umschalt" }, { 0x36, "Right Shift", "Umschalt rechts" }, { 0x37, "Num *", "* (Zehnertastatur)" },
    { 0x38, "Alt", "Alt" }, { 0x39, "Space", "Leer" }, { 0x3A, "Caps Lock", "Feststell" }, { 0x3B, "F1", "F1" }, { 0x3C, "F2", "F2" },
    { 0x3D, "F3", "F3" }, { 0x3E, "F4", "F4" }, { 0x3F, "F5", "F5" }, { 0x40, "F6", "F6" }, { 0x41, "F7", "F7" }, { 0x42, "F8", "F8" },
    { 0x43, "F9", "F9" }, { 0x44, "F10", "F10" }, { 0x45, "Pause", "Pause" }, { 0x46, "Scroll Lock", "Rollen" },
    { 0x47, "Num 7", "7 (Zehnertastatur)" }, { 0x48, "Num 8", "8 (Zehnertastatur)" }, { 0x49, "Num 9", "9 (Zehnertastatur)" },
    { 0x4A, "Num -", "- (Zehnertastatur)" }, { 0x4B, "Num 4", "4 (Zehnertastatur)" }, { 0x4C, "Num 5", "5 (Zehnertastatur)" },
    { 0x4D, "Num 6", "6 (Zehnertastatur)" }, { 0x4E, "Num +", "+ (Zehnertastatur)" }, { 0x4F, "Num 1", "1 (Zehnertastatur)" },
    { 0x50, "Num 2", "2 (Zehnertastatur)" }, { 0x51, "Num 3", "3 (Zehnertastatur)" }, { 0x52, "Num 0", "0 (Zehnertastatur)" },
    { 0x53, "Num Del", "Komma (Zehnertastatur)" }, { 0x54, "Sys Req", "S-Abf" }, { 0x57, "F11", "F11" }, { 0x58, "F12", "F12" },
    { 0x64, "F13", "F13" }, { 0x65, "F14", "F14" }, { 0x66, "F15", "F15" }, { 0x67, "F16", "F16" }, { 0x68, "F17", "F17" },
    { 0x69, "F18", "F18" }, { 0x6A, "F19", "F19" }, { 0x6B, "F20", "F20" }, { 0x6C, "F21", "F21" }, { 0x6D, "F22", "F22" },
    { 0x6E, "F23", "F23" }, { 0x76, "F24", "F24" },
};
const key_name key_names_ext[] = {
    { 0x1C, "Num Enter", "Eingabe (Zehnertastatur)" }, { 0x1D, "Right Ctrl", "Strg-Rechts" }, { 0x35, "Num /", "/ (Zehnertastatur)" },
    { 0x37, "Prnt Scrn", "Druck" }, { 0x38, "Right Alt", "Alt Gr" }, { 0x45, "Num Lock", "Num-Taste" }, { 0x46, "Break", "Untbr" },
    { 0x47, "Home", "Pos1" }, { 0x48, "Up", "Nach-oben" }, { 0x49, "Page Up", "Bild-Nach-oben" }, { 0x4B, "Left", "Nach-links" },
    { 0x4D, "Right", "Nach-rechts" }, { 0x4F, "End", "Ende" }, { 0x50, "Down", "Nach-unten" }, { 0x51, "Page Down", "Bild-Nach-unten" },
    { 0x52, "Insert", "Einfg" }, { 0x53, "Delete", "Entf" }, { 0x56, "Help", "Hilfe" }, { 0x5B, "Left Windows", "Linke Windows" },
    { 0x5C, "Right Windows", "Rechte Windows" }, { 0x5D, "Application", "Anwendung" },
};
}
static WINAPI int tt_GetKeyNameTextW(LONG lp, LPWSTR buf, int n)
{
    if (n <= 0 || !buf) return 0;
    UINT scan = (lp >> 16) & 0xFF;
    bool ext = (lp >> 24) & 1, dont_care = (lp >> 25) & 1;
    HANDLE hkl = tt_kbd_active();
    bool de = ((uintptr_t)hkl & 0x3FF) == 0x07;                 /* LANG_GERMAN */
    if (dont_care) {                                            /* left and right are one key */
        if (scan == 0x36) scan = 0x2A;
        if ((scan == 0x1D || scan == 0x38) && ext) ext = false;
    }
    const char *name = nullptr;
    const key_name *t = ext ? key_names_ext : key_names;
    size_t nt = ext ? sizeof key_names_ext / sizeof *key_names_ext : sizeof key_names / sizeof *key_names;
    for (size_t i = 0; i < nt; i++) if (t[i].scan == scan) { name = de ? t[i].de : t[i].en; break; }
    WCHAR out[64]; int len = 0;
    if (name) len = tt_utf8_to_utf16(name, -1, out, 64) - 1;
    else if (!ext) {
        /* a key that types something: its character in this layout */
        UINT vk = tt_kbd_map_vk(hkl, scan, 3 /* MAPVK_VSC_TO_VK_EX */);
        UINT ch = vk ? tt_kbd_map_vk(hkl, vk, 2 /* MAPVK_VK_TO_CHAR */) & 0xFFFF : 0;
        if (ch >= 0x20) {
            static WCHAR *(WINAPI *upper)(WCHAR *) = (WCHAR *(WINAPI *)(WCHAR *))tt_builtin_lookup("user32", "CharUpperW");
            out[0] = (WCHAR)(uintptr_t)upper((WCHAR *)(uintptr_t)ch); len = 1;   /* Unicode case mapping: ü -> Ü */
        }
    }
    if (len < 0) len = 0;
    if (len > n - 1) len = n - 1;
    memcpy(buf, out, (size_t)len * sizeof(WCHAR));
    buf[len] = 0;
    return len;
}
static WINAPI SHORT tt_VkKeyScanExW(WCHAR c, HANDLE l) { return tt_kbd_vk_scan(l, c); }
static WINAPI SHORT tt_VkKeyScanW(WCHAR c) { return tt_kbd_vk_scan(NULL, c); }
static SHORT vk_scan_a(char c, HANDLE l)
{
    WCHAR w = 0;
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    if (((m2w_t)tt_builtin_lookup("kernel32", "MultiByteToWideChar"))(0 /* CP_ACP */, 0, &c, 1, &w, 1) != 1) return -1;
    return tt_kbd_vk_scan(l, w);
}
static WINAPI SHORT tt_VkKeyScanA(char c) { return vk_scan_a(c, NULL); }
static WINAPI SHORT tt_VkKeyScanExA(char c, HANDLE l) { return vk_scan_a(c, l); }
static WINAPI HANDLE tt_GetKeyboardLayout(DWORD t) { (void)t; return tt_kbd_active(); }
static WINAPI int tt_GetKeyboardLayoutList(int n, HANDLE *l) { return tt_kbd_list(n, l); }
/* the focus window hears about a new layout (WM_INPUTLANGCHANGE: charset, HKL) */
static void layout_changed(HANDLE hkl)
{
    tt_window *f = tt_window_get(focus_hwnd);
    if (!f) f = tt_window_get(active_hwnd);
    if (!f) return;
    if (f->thread == tt_ensure_thread()) send_message(f->hwnd, 0x0051 /* WM_INPUTLANGCHANGE */, 0, (LPARAM)hkl);
    else queue_post(f->thread, f->hwnd, 0x0051, 0, (LPARAM)hkl);
}
static WINAPI HANDLE tt_ActivateKeyboardLayout(HANDLE l, UINT f)
{
    (void)f;
    HANDLE prev = tt_kbd_activate(l);
    if (!prev) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    HANDLE now = tt_kbd_active();
    if (now != prev) layout_changed(now);
    return prev;
}
static WINAPI HANDLE tt_LoadKeyboardLayoutW(LPCWSTR n, UINT f)
{
    if (!n) { tt_set_last_error(ERROR_NOACCESS); return NULL; }
    HANDLE prev = tt_kbd_active();
    HANDLE h = tt_kbd_load(n, f);
    if (!h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    if (tt_kbd_active() != prev) layout_changed(h);
    return h;
}
static WINAPI HANDLE tt_LoadKeyboardLayoutA(LPCSTR n, UINT f)
{
    if (!n) { tt_set_last_error(ERROR_NOACCESS); return NULL; }
    WCHAR w[16]; int i = 0;
    for (; n[i] && i < 15; i++) w[i] = (BYTE)n[i];
    if (n[i]) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    w[i] = 0;
    return tt_LoadKeyboardLayoutW(w, f);
}
static WINAPI BOOL tt_UnloadKeyboardLayout(HANDLE l)
{
    if (!tt_kbd_unload(l)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
/* ToUnicode keeps its own dead key state (Windows: the thread's, shared with TranslateMessage; here
 * the characters of real keys are worked out when the key comes, with the input path's own state,
 * so a program calling ToUnicode on WM_KEYDOWN sees the dead key exactly once; TranslateMessage uses
 * this state only for key messages a program made itself). flags & 4: do not change that state. */
static WCHAR tu_dead;
static WINAPI int tt_ToUnicodeEx(UINT vk, UINT scan, const BYTE *st, LPWSTR buf, int n, UINT flags, HANDLE l)
{
    if (!st || !buf || n <= 0) return 0;
    if (scan & 0x8000) return 0;   /* a key release */
    WCHAR c[2], out[3]; bool dead = false;
    int k = tt_kbd_vk_chars(l, vk, st, c, &dead), m = 0;
    if (k <= 0) return 0;
    bool keep = flags & 4;
    if (dead && !tu_dead) {
        buf[0] = c[0];
        if (n > 1) buf[1] = 0;
        if (!keep) tu_dead = c[0];
        return -1;
    }
    if (tu_dead) {
        WCHAR comp = !dead && k == 1 ? tt_kbd_compose(tu_dead, c[0]) : 0;
        if (comp) out[m++] = comp;
        else { out[m++] = tu_dead; for (int i = 0; i < k; i++) out[m++] = c[i]; }
        if (!keep) tu_dead = 0;
    } else for (int i = 0; i < k; i++) out[m++] = c[i];
    int w = m < n ? m : n;
    memcpy(buf, out, (size_t)w * sizeof(WCHAR));
    if (w < n) buf[w] = 0;
    return w;
}
static WINAPI int tt_ToUnicode(UINT vk, UINT scan, const BYTE *st, LPWSTR buf, int n, UINT f) { return tt_ToUnicodeEx(vk, scan, st, buf, n, f, NULL); }

static WINAPI BOOL tt_GetCursorPos(POINT *p)
{
    if (!p) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    *p = cursor_pos;
    return TRUE;
}
static WINAPI BOOL tt_GetPhysicalCursorPos(POINT *p) { return tt_GetCursorPos(p); }
/* the top-level window under the cursor, cheaply: the locked pointer's window, the one the pointer is
 * on, the capture's, when the cursor is inside it; only else the full lookup (window_from_point
 * scans and sorts the window table twice: ~20 us, SetCursorPos runs per mouse report in mouse-look) */
static tt_window *cursor_root(void)
{
    auto holds = [](tt_window *w) { return w && !w->destroyed && w->visible && !w->minimized && pt_in(w->rect, cursor_pos) ? w : nullptr; };
    tt_window *t = nullptr;
    /* the pointer's window first: the compositor only takes a warp on the surface that has the pointer
     * (menu tracking: the capture on the owner, the pointer on the popup) */
    if (pointer_locked) t = holds(pointer_window ? pointer_window : tt_window_get(active_hwnd));
    if (!t) t = holds(pointer_window);
    if (!t && capture_hwnd) t = holds(tt_window_get(tt_GetAncestor(capture_hwnd, 2 /* GA_ROOT */)));
    if (!t) t = tt_window_get(tt_GetAncestor(window_from_point(cursor_pos), 2 /* GA_ROOT */));
    return t;
}
/* the cursor was moved by the application (SetCursorPos) or for it (ClipCursor) from `old`: the
 * window under it gets a WM_MOUSEMOVE when it really moved (no raw input, no low-level hook, as on
 * Windows), and the Wayland pointer follows (a warp, or the locked pointer's position hint) */
static void cursor_moved(POINT old)
{
    track_motion();
    if (old.x == cursor_pos.x && old.y == cursor_pos.y) return;
    tt_window *t = cursor_root();
    if (t && t->wl) { LONG ox, oy; surface_origin(t, &ox, &oy); tt_wl_warp_pointer(t->wl, cursor_pos.x - ox, cursor_pos.y - oy); }
    post_mouse(t, WM_MOUSEMOVE, 0);
}
static WINAPI BOOL tt_SetCursorPos(int x, int y)
{
    POINT old = cursor_pos;
    /* the cursor stays on the virtual screen (Windows clamps, it never fails) */
    RECT v = monitor_rect(0);
    for (int i = 1; i < tt_wl_monitor_count(); i++) { RECT m = monitor_rect(i); v.left = std::min(v.left, m.left); v.top = std::min(v.top, m.top); v.right = std::max(v.right, m.right); v.bottom = std::max(v.bottom, m.bottom); }
    vcur_x = std::clamp((LONG)x, v.left, v.right - 1); vcur_y = std::clamp((LONG)y, v.top, v.bottom - 1);
    clamp_clip();
    cursor_pos.x = (LONG)vcur_x; cursor_pos.y = (LONG)vcur_y;
    cursor_moved(old);
    /* a hidden cursor moved by the application: mouse-look, the pointer is locked and drives a
     * virtual cursor (a warp each frame would race the user's motion) */
    if (!pointer_locked && (show_cursor_count < 0 || current_cursor == NULL) && active_hwnd) { pointer_locked = true; tt_wl_pointer_lock(true); }
    return TRUE;
}
static WINAPI BOOL tt_ClipCursor(const RECT *r)
{
    if (r) { clip_rect = *r; clip_active = true; } else clip_active = false;
    tt_window *w = tt_window_get(active_hwnd);
    if (w && !(show_cursor_count < 0 || current_cursor == NULL)) tt_wl_pointer_confine(w, clip_active);
    update_pointer_mode();
    if (clip_active) {   /* a cursor outside the new rectangle moves into it at once */
        POINT old = cursor_pos;
        clamp_clip();
        cursor_pos.x = (LONG)vcur_x; cursor_pos.y = (LONG)vcur_y;
        cursor_moved(old);
    }
    return TRUE;
}
static WINAPI BOOL tt_GetClipCursor(RECT *r) { *r = clip_active ? clip_rect : monitor_rect(0); return TRUE; }
bool tt_cursoricon_show(HCURSOR c);   /* cursoricon.cpp */
HCURSOR tt_set_cursor_internal(HCURSOR c);
static HCURSOR cursor_applied = (HCURSOR)(intptr_t)-1;   /* what tt_set_cursor_internal gave the compositor last */
static bool cursor_applied_visible;
/* an embedded child of another process showed its cursor shape while the pointer was over it: ours again
 * (review 104b M2: the cache said ours was still shown, and the child's I-beam stayed on our windows) */
static void cursor_reapply_run(void *)
{
    cursor_applied = (HCURSOR)(intptr_t)-1;
    if (!tt_xembed_pointer_inside()) tt_set_cursor_internal(current_cursor);
}
void tt_user_cursor_reapply(void)
{
    /* on a window thread of ours, not racing its SetCursor (review 104b R4) */
    tt_window *w = pointer_window ? pointer_window : tt_window_get(active_hwnd);
    if (!w || !tt_post_thread_call(w->thread, cursor_reapply_run, NULL)) cursor_reapply_run(NULL);
}
HCURSOR tt_set_cursor_internal(HCURSOR c)
{
    HCURSOR o = current_cursor;
    current_cursor = c;
    if (tt_xembed_pointer_inside())   /* the pointer is over our child in another process's window: that process shows it */
        tt_xembed_cursor((show_cursor_count < 0 || !c) ? 0 : ((uintptr_t)c < 0x10000 ? (int)(uintptr_t)c : 32512));
    /* WM_SETCURSOR sets the same cursor on every mouse move: only changes reach the compositor */
    HCURSOR &applied = cursor_applied;
    bool &applied_visible = cursor_applied_visible;
    bool visible = !(show_cursor_count < 0 || !c);
    if (c == applied && visible == applied_visible) return o;
    applied = c; applied_visible = visible;
    int idc = (show_cursor_count < 0 || !c) ? 0 : ((uintptr_t)c < 0x10000 ? (int)(uintptr_t)c : 32512);
    if (!idc || (uintptr_t)c < 0x10000 || !tt_cursoricon_show(c)) tt_wl_set_cursor_shape(idc);   /* custom images: cursoricon.cpp */
    update_pointer_mode();
    return o;
}
static WINAPI HCURSOR tt_SetCursor(HCURSOR c) { return tt_set_cursor_internal(c); }
static WINAPI HCURSOR tt_GetCursor(void) { return current_cursor; }
static WINAPI int tt_ShowCursor(BOOL show)
{
    show_cursor_count += show ? 1 : -1;
    tt_set_cursor_internal(current_cursor);
    return show_cursor_count;
}
typedef struct { DWORD cbSize, flags; HCURSOR hCursor; POINT ptScreenPos; } CURSORINFO;
static WINAPI BOOL tt_GetCursorInfo(CURSORINFO *ci) { ci->flags = show_cursor_count >= 0 ? 1 : 0; ci->hCursor = current_cursor; ci->ptScreenPos = cursor_pos; return TRUE; }
/* bitmaps from RT_BITMAP resources or .bmp files are real DDBs (CreateDIBitmap); icons and cursors are
 * stock handles for now */
static HANDLE dib_to_bitmap(const BYTE *bi, size_t avail)
{
    typedef HANDLE (WINAPI *cdib_t)(HDC, const void *, DWORD, const void *, const void *, UINT);
    typedef HDC (WINAPI *getdc_t)(HWND);
    typedef int (WINAPI *reldc_t)(HWND, HDC);
    if (avail < 12) return NULL;
    DWORD hsz = *(const DWORD *)bi;
    if (hsz == 12) return NULL;   /* BITMAPCOREHEADER: OS/2 bitmaps are not supported */
    if (hsz < 40 || hsz > avail) return NULL;
    WORD bpp = *(const WORD *)(bi + 14);
    DWORD comp = *(const DWORD *)(bi + 16), used = *(const DWORD *)(bi + 32);
    DWORD colors = used ? used : (bpp <= 8 ? 1u << bpp : 0);
    size_t off = hsz + (comp == 3 /* BI_BITFIELDS */ && hsz == 40 ? 12 : 0) + colors * 4;
    if (off > avail) return NULL;
    HDC dc = ((getdc_t)tt_builtin_lookup("user32", "GetDC"))(NULL);
    HANDLE b = ((cdib_t)tt_builtin_lookup("gdi32", "CreateDIBitmap"))(dc, bi, 4 /* CBM_INIT */, bi + off, bi, 0 /* DIB_RGB_COLORS */);
    ((reldc_t)tt_builtin_lookup("user32", "ReleaseDC"))(NULL, dc);
    return b;
}
/* LoadBitmap(NULL, OBM_CHECKBOXES): the system's check box images, 4 columns (unchecked, checked,
 * pressed unchecked, pressed checked) by 3 rows (check box, radio button, 3-state box) of 13x13
 * cells, drawn by DrawFrameControl. Delphi's VCL and Inno Setup size their check boxes from it
 * (width / 4, height / 3): without it Inno's task list drew its boxes 0 px wide. */
static HANDLE oem_checkboxes(void)
{
    const int c = 13;
    struct { DWORD size; LONG w, h; WORD planes, bpp; DWORD comp, isize; LONG xp, yp; DWORD used, imp; } bi = { 40, 4 * c, -3 * c, 1, 32, 0, 0, 0, 0, 0, 0 };
    void *bits = nullptr;
    HANDLE bm = ((HANDLE (WINAPI *)(HDC, const void *, UINT, void **, HANDLE, DWORD))tt_builtin_lookup("gdi32", "CreateDIBSection"))(nullptr, &bi, 0, &bits, nullptr, 0);
    if (!bm) return nullptr;
    memset(bits, 0xFF, (size_t)(4 * c) * (3 * c) * 4);   /* white around the round glyphs */
    HDC dc = ((HDC (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "CreateCompatibleDC"))(nullptr);
    HANDLE old = ((HANDLE (WINAPI *)(HDC, HANDLE))tt_builtin_lookup("gdi32", "SelectObject"))(dc, bm);
    auto dfc = (BOOL (WINAPI *)(HDC, RECT *, UINT, UINT))tt_builtin_lookup("user32", "DrawFrameControl");
    static const UINT kinds[3] = { 0 /* DFCS_BUTTONCHECK */, 4 /* DFCS_BUTTONRADIO */, 8 /* DFCS_BUTTON3STATE */ };
    static const UINT states[4] = { 0, 0x400 /* DFCS_CHECKED */, 0x200 /* DFCS_PUSHED */, 0x600 };
    for (int row = 0; row < 3; row++)
        for (int col = 0; col < 4; col++) {
            RECT r = { col * c, row * c, col * c + c, row * c + c };
            dfc(dc, &r, 4 /* DFC_BUTTON */, kinds[row] | states[col]);
        }
    ((HANDLE (WINAPI *)(HDC, HANDLE))tt_builtin_lookup("gdi32", "SelectObject"))(dc, old);
    ((BOOL (WINAPI *)(HDC))tt_builtin_lookup("gdi32", "DeleteDC"))(dc);
    return bm;
}
static HANDLE load_bitmap(HINSTANCE inst, LPCWSTR name, UINT flags)
{
    if (flags & 0x10 /* LR_LOADFROMFILE */) {
        tt::U8 u(name);
        char *p = tt_win_to_unix(u.c_str());
        FILE *f = p ? fopen(p, "rb") : NULL;
        free(p);
        if (!f) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return NULL; }
        fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
        BYTE *buf = n > 14 ? (BYTE *)malloc((size_t)n) : NULL;
        HANDLE b = NULL;
        if (buf && fread(buf, 1, (size_t)n, f) == (size_t)n && buf[0] == 'B' && buf[1] == 'M') b = dib_to_bitmap(buf + 14, (size_t)n - 14);
        free(buf); fclose(f);
        return b;
    }
    if (!inst && (uintptr_t)name == 32759 /* OBM_CHECKBOXES */) return oem_checkboxes();
    typedef HANDLE (WINAPI *find_t)(HMODULE, LPCWSTR, LPCWSTR);
    typedef HANDLE (WINAPI *load_t)(HMODULE, HANDLE);
    typedef DWORD (WINAPI *size_t_)(HMODULE, HANDLE);
    HANDLE r = ((find_t)tt_builtin_lookup("kernel32", "FindResourceW"))((HMODULE)inst, name, (LPCWSTR)(uintptr_t)2 /* RT_BITMAP */);
    if (!r) { tt_set_last_error(1814 /* ERROR_RESOURCE_NAME_NOT_FOUND */); return NULL; }
    const BYTE *data = (const BYTE *)((load_t)tt_builtin_lookup("kernel32", "LoadResource"))((HMODULE)inst, r);
    DWORD size = ((size_t_)tt_builtin_lookup("kernel32", "SizeofResource"))((HMODULE)inst, r);
    return data ? dib_to_bitmap(data, size) : NULL;
}
HANDLE tt_cursoricon_load(HINSTANCE inst, LPCWSTR name, UINT type, int cx, int cy, UINT flags);   /* cursoricon.cpp */
static WINAPI HANDLE tt_LoadImageW(HINSTANCE i, LPCWSTR n, UINT t, int cx, int cy, UINT f)
{
    if (t == 0 /* IMAGE_BITMAP */) return load_bitmap(i, n, f);
    if (t == 1 || t == 2) return tt_cursoricon_load(i, n, t, cx, cy, f);
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return NULL;
}
static WINAPI HANDLE tt_LoadImageA(HINSTANCE i, LPCSTR n, UINT t, int cx, int cy, UINT f)
{
    if ((uintptr_t)n < 0x10000) return tt_LoadImageW(i, (LPCWSTR)n, t, cx, cy, f);   /* MAKEINTRESOURCE ids pass through */
    WCHAR *w = tt_acp2w(n, -1); HANDLE r = tt_LoadImageW(i, w, t, cx, cy, f); free(w); return r;
}
static WINAPI HANDLE tt_LoadBitmapW(HINSTANCE i, LPCWSTR n) { return load_bitmap(i, n, 0); }
static WINAPI HANDLE tt_LoadBitmapA(HINSTANCE i, LPCSTR n)
{
    if ((uintptr_t)n < 0x10000) return load_bitmap(i, (LPCWSTR)n, 0);
    WCHAR *w = tt_acp2w(n, -1); HANDLE r = load_bitmap(i, w, 0); free(w); return r;
}
/* CopyImage: bitmaps are copied (same size; resizing is not implemented), icons/cursors are stock handles */
static WINAPI BOOL tt_DrawIcon(HDC dc, int x, int y, HICON icon)
{
    typedef BOOL (WINAPI *die_t)(HDC, int, int, HANDLE, int, int, UINT, HANDLE, UINT);
    return ((die_t)tt_builtin_lookup("user32", "DrawIconEx"))(dc, x, y, icon, 0, 0, 0, NULL, 3 /* DI_NORMAL */ | 4 /* DI_COMPAT */ | 8 /* DI_DEFAULTSIZE */);
}
HANDLE tt_cursoricon_copy(HANDLE h, UINT type, int cx, int cy, UINT flags);   /* cursoricon.cpp */
static WINAPI HANDLE tt_CopyImage(HANDLE h, UINT type, int cx, int cy, UINT flags)
{
    if (type == 1 || type == 2) return tt_cursoricon_copy(h, type, cx, cy, flags);
    if (type != 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    typedef HANDLE (WINAPI *cimg_t)(HANDLE, UINT, int, int, UINT);
    (void)(cimg_t)0;
    typedef int (WINAPI *gob_t)(HANDLE, int, void *);
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef HANDLE (WINAPI *sel_t)(HDC, HANDLE);
    typedef HANDLE (WINAPI *ccb_t)(HDC, int, int);
    typedef BOOL (WINAPI *blt_t)(HDC, int, int, int, int, HDC, int, int, DWORD);
    typedef BOOL (WINAPI *ddc_t)(HDC);
    typedef BOOL (WINAPI *dobj_t)(HANDLE);
    struct { LONG type, w, h, wb; WORD planes, bpp; void *bits; } bm = {};
    if (!((gob_t)tt_builtin_lookup("gdi32", "GetObjectW"))(h, sizeof bm, &bm)) return NULL;
    HDC src = ((ccdc_t)tt_builtin_lookup("gdi32", "CreateCompatibleDC"))(NULL), dst = ((ccdc_t)tt_builtin_lookup("gdi32", "CreateCompatibleDC"))(NULL);
    HANDLE copy = ((ccb_t)tt_builtin_lookup("gdi32", "CreateCompatibleBitmap"))(src, bm.w, bm.h);
    HANDLE os = ((sel_t)tt_builtin_lookup("gdi32", "SelectObject"))(src, h), od = ((sel_t)tt_builtin_lookup("gdi32", "SelectObject"))(dst, copy);
    ((blt_t)tt_builtin_lookup("gdi32", "BitBlt"))(dst, 0, 0, bm.w, bm.h, src, 0, 0, 0x00CC0020 /* SRCCOPY */);
    ((sel_t)tt_builtin_lookup("gdi32", "SelectObject"))(src, os); ((sel_t)tt_builtin_lookup("gdi32", "SelectObject"))(dst, od);
    ((ddc_t)tt_builtin_lookup("gdi32", "DeleteDC"))(src); ((ddc_t)tt_builtin_lookup("gdi32", "DeleteDC"))(dst);
    if (flags & 0x8 /* LR_COPYDELETEORG */) ((dobj_t)tt_builtin_lookup("gdi32", "DeleteObject"))(h);
    return copy;
}
/* ICONINFO { BOOL fIcon; DWORD xHotspot, yHotspot; HBITMAP hbmMask, hbmColor; }: 32 bytes on x64, 20 on x86 */

/* raw input */
typedef struct { USHORT usUsagePage, usUsage; DWORD dwFlags; HWND hwndTarget; } RAWINPUTDEVICE;
/* the process's registrations, sorted by usage page and usage as GetRegisteredRawInputDevices reports them */
static std::vector<RAWINPUTDEVICE> raw_regs;
/* the route of the generic desktop usage u (2 mouse, 6 keyboard): its own registration, else a
 * RIDEV_PAGEONLY registration of the page unless the usage has RIDEV_EXCLUDE (under raw_lock) */
static raw_route raw_route_of(USHORT u)
{
    raw_route r = {};
    const RAWINPUTDEVICE *page = nullptr;
    for (const RAWINPUTDEVICE &d : raw_regs) {
        if (d.usUsagePage != 1) continue;
        if (d.usUsage == u) {
            if ((d.dwFlags & 0x30) == RIDEV_EXCLUDE) return r;
            r.on = true; r.flags = d.dwFlags; r.target = d.hwndTarget;
            return r;
        }
        if (d.usUsage == 0 && (d.dwFlags & 0x30) == RIDEV_PAGEONLY) page = &d;
    }
    if (page) { r.on = true; r.flags = page->dwFlags & ~(DWORD)0x30; r.target = page->hwndTarget; }
    return r;
}
static std::vector<tt_joy_info> raw_joysticks(void);
static USHORT raw_joy_usage(const tt_joy_info &j) { return tt_joy_bit(j.keys, BTN_GAMEPAD) ? 5 : 4; }
#define RAW_JOY_BASE 0x100
/* RIDEV_DEVNOTIFY with a target: WM_INPUT_DEVICE_CHANGE (GIDC_ARRIVAL) for every device of the usage
 * that is there already, posted to the target */
static void raw_notify_present(const RAWINPUTDEVICE &d)
{
    tt_window *w = tt_window_get(d.hwndTarget);
    if (!w || d.usUsagePage != 1) return;
    if (d.usUsage == 2) queue_post(w->thread, w->hwnd, 0x00FE /* WM_INPUT_DEVICE_CHANGE */, 1 /* GIDC_ARRIVAL */, (LPARAM)1);
    else if (d.usUsage == 6) queue_post(w->thread, w->hwnd, 0x00FE, 1, (LPARAM)2);
    else if (d.usUsage == 4 || d.usUsage == 5)
        for (const tt_joy_info &j : raw_joysticks())
            if (raw_joy_usage(j) == d.usUsage) queue_post(w->thread, w->hwnd, 0x00FE, 1, (LPARAM)(uintptr_t)(RAW_JOY_BASE + j.id));
}
/* controllers that come or go later: WM_INPUT_DEVICE_CHANGE (GIDC_ARRIVAL / GIDC_REMOVAL) to the target
 * of the joystick (4) or gamepad (5) registration with RIDEV_DEVNOTIFY (bug: only the devices present at
 * registration were reported; SDL's raw input joystick driver missed every hotplug). The mouse and the
 * keyboard are one device each that never comes or goes. The routes are words like raw_mouse_rt; the
 * listener runs on the input thread with the joystick lock held, so it only reads them and posts. */
static uint64_t raw_joy_rt[2] __attribute__((aligned(8)));   /* usage 4, 5 */
static pthread_mutex_t raw_dev_lock = PTHREAD_MUTEX_INITIALIZER;   /* inside the joystick lock, never around tt_joy_* */
static struct { uint32_t id; uint8_t usage; } raw_dev_known[32];   /* which usage a controller had, for its removal */
static int raw_dev_n;
static bool raw_joy_listening;
static void raw_dev_remember(uint32_t id, uint8_t usage)   /* raw_dev_lock held */
{
    for (int i = 0; i < raw_dev_n; i++) if (raw_dev_known[i].id == id) return;
    if (raw_dev_n < 32) { raw_dev_known[raw_dev_n].id = id; raw_dev_known[raw_dev_n].usage = usage; raw_dev_n++; }
}
static void raw_on_joy(void *, uint32_t id, int type, int code, int)
{
    if (type != TT_JOY_ADDED && type >= 0) return;           /* the device's input events */
    uint8_t usage = 0;
    pthread_mutex_lock(&raw_dev_lock);
    if (type == TT_JOY_ADDED) { usage = code ? 5 : 4; raw_dev_remember(id, usage); }
    else for (int i = 0; i < raw_dev_n; i++)
        if (raw_dev_known[i].id == id) { usage = raw_dev_known[i].usage; raw_dev_known[i] = raw_dev_known[--raw_dev_n]; break; }
    pthread_mutex_unlock(&raw_dev_lock);
    if (!usage) return;
    raw_route r = raw_route_get(raw_joy_rt[usage - 4]);
    tt_window *w = r.on && (r.flags & RIDEV_DEVNOTIFY) && r.target ? tt_window_get(r.target) : NULL;
    if (w) queue_post(w->thread, w->hwnd, 0x00FE /* WM_INPUT_DEVICE_CHANGE */, type == TT_JOY_ADDED ? 1 /* GIDC_ARRIVAL */ : 2 /* GIDC_REMOVAL */,
                      (LPARAM)(uintptr_t)(RAW_JOY_BASE + id));
}
static void raw_joy_listen(void)                             /* no lock held */
{
    if (__atomic_exchange_n(&raw_joy_listening, true, __ATOMIC_ACQ_REL)) return;
    tt_joy_listen(raw_on_joy, nullptr);
    std::vector<tt_joy_info> js = raw_joysticks();           /* the ones there already (outside raw_dev_lock: lock order) */
    pthread_mutex_lock(&raw_dev_lock);
    for (const tt_joy_info &j : js) raw_dev_remember(j.id, (uint8_t)raw_joy_usage(j));
    pthread_mutex_unlock(&raw_dev_lock);
}
/* RegisterRawInputDevices: every entry is checked before any is applied, a usage registered again
 * replaces its entry, RIDEV_REMOVE drops it. The checks are the documented RAWINPUTDEVICE rules (Wine
 * checks only the first two, the rest is from the docs, not verified on Windows): RIDEV_INPUTSINK and
 * RIDEV_EXINPUTSINK need a target, RIDEV_REMOVE and RIDEV_EXCLUDE must not have one, usage page 0,
 * RIDEV_PAGEONLY with a usage, RIDEV_NOLEGACY on anything but the mouse or the keyboard are
 * ERROR_INVALID_PARAMETER; unknown flags, RIDEV_CAPTUREMOUSE (mouse) or RIDEV_APPKEYS without
 * RIDEV_NOLEGACY are ERROR_INVALID_FLAGS (bug: no checks, nothing kept per usage, the last target for
 * every device, no RIDEV_NOLEGACY / RIDEV_DEVNOTIFY / RIDEV_PAGEONLY / RIDEV_EXCLUDE; (1, 0, NOLEGACY)
 * was taken and then silently did nothing). The entries are copied before raw_lock is taken: a
 * caller's buffer that faults must not leave the lock held (all raw input would stop). */
static DWORD raw_check(const RAWINPUTDEVICE &d)
{
    DWORD f = d.dwFlags, mode = f & 0x30;
    bool mouse = d.usUsagePage == 1 && d.usUsage == 2, kbd = d.usUsagePage == 1 && d.usUsage == 6;
    if (f & ~(DWORD)0x3731) return 1004 /* ERROR_INVALID_FLAGS */;
    if (f & RIDEV_REMOVE) return d.hwndTarget || !d.usUsagePage ? ERROR_INVALID_PARAMETER : 0;
    if ((f & (RIDEV_INPUTSINK | RIDEV_EXINPUTSINK)) && !d.hwndTarget) return ERROR_INVALID_PARAMETER;
    if (!d.usUsagePage) return ERROR_INVALID_PARAMETER;
    if (mode == RIDEV_PAGEONLY && d.usUsage) return ERROR_INVALID_PARAMETER;
    if (mode == RIDEV_EXCLUDE && d.hwndTarget) return ERROR_INVALID_PARAMETER;
    if (mode == RIDEV_NOLEGACY && !mouse && !kbd) return ERROR_INVALID_PARAMETER;
    if ((f & RIDEV_CAPTUREMOUSE) && mouse && mode != RIDEV_NOLEGACY) return 1004;   /* 0x200 is RIDEV_NOHOTKEYS for a keyboard */
    if ((f & RIDEV_APPKEYS) && !(kbd && mode == RIDEV_NOLEGACY)) return 1004;
    return 0;
}
static WINAPI BOOL tt_RegisterRawInputDevices(const RAWINPUTDEVICE *d, UINT n, UINT sz)
{
    if (sz != sizeof(RAWINPUTDEVICE)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n && !d) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    if (n > 0x10000 || (n && !tt_mem_readable(d, (size_t)n * sizeof *d))) { tt_set_last_error(ERROR_NOACCESS_); return FALSE; }
    std::vector<RAWINPUTDEVICE> in(d, d + n);
    for (const RAWINPUTDEVICE &e : in)
        if (DWORD err = raw_check(e)) { tt_set_last_error(err); return FALSE; }
    std::vector<RAWINPUTDEVICE> notify;
    bool joy_notify = false;
    pthread_mutex_lock(&raw_lock);
    for (const RAWINPUTDEVICE &e : in) {
        size_t pos = 0;
        while (pos < raw_regs.size() && (raw_regs[pos].usUsagePage < e.usUsagePage ||
               (raw_regs[pos].usUsagePage == e.usUsagePage && raw_regs[pos].usUsage < e.usUsage))) pos++;
        bool same = pos < raw_regs.size() && raw_regs[pos].usUsagePage == e.usUsagePage && raw_regs[pos].usUsage == e.usUsage;
        if (e.dwFlags & RIDEV_REMOVE) { if (same) raw_regs.erase(raw_regs.begin() + (ptrdiff_t)pos); continue; }
        if ((e.dwFlags & RIDEV_DEVNOTIFY) && e.hwndTarget) notify.push_back(e);
        if (same) raw_regs[pos] = e;
        else raw_regs.insert(raw_regs.begin() + (ptrdiff_t)pos, e);
    }
    raw_route mouse = raw_route_of(2), kbd = raw_route_of(6), joy = raw_route_of(4), pad = raw_route_of(5);
    __atomic_store_n(&raw_mouse_rt, raw_route_word(mouse), __ATOMIC_RELEASE);
    __atomic_store_n(&raw_kbd_rt, raw_route_word(kbd), __ATOMIC_RELEASE);
    __atomic_store_n(&raw_joy_rt[0], raw_route_word(joy), __ATOMIC_RELEASE);
    __atomic_store_n(&raw_joy_rt[1], raw_route_word(pad), __ATOMIC_RELEASE);
    joy_notify = (joy.on && (joy.flags & RIDEV_DEVNOTIFY)) || (pad.on && (pad.flags & RIDEV_DEVNOTIFY));
    pthread_mutex_unlock(&raw_lock);
    if (joy_notify) raw_joy_listen();
    for (const RAWINPUTDEVICE &r : notify) raw_notify_present(r);
    TT_TRACE("raw input: mouse=%d (%#x) keyboard=%d (%#x)\n", mouse.on, (unsigned)mouse.flags, kbd.on, (unsigned)kbd.flags);
    return TRUE;
}
static WINAPI UINT tt_GetRegisteredRawInputDevices(RAWINPUTDEVICE *d, UINT *n, UINT sz)
{
    if (sz != sizeof(RAWINPUTDEVICE) || !n || (d && !*n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    pthread_mutex_lock(&raw_lock);
    UINT cap = *n, count = (UINT)raw_regs.size();
    *n = count;
    if (d && cap >= count && count) memcpy(d, raw_regs.data(), count * sizeof *d);
    pthread_mutex_unlock(&raw_lock);
    if (!d) return 0;
    if (cap < count) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (UINT)-1; }
    return count;
}
static UINT raw_data_size(const RAWINPUT &ri) { return ri.dwType == 0 ? 24u : 16u; }   /* RAWMOUSE / RAWKEYBOARD */
static WINAPI UINT tt_GetRawInputData(HANDLE h, UINT cmd, void *data, UINT *size, UINT hdr)
{
    /* sizes of this architecture's RAWINPUTHEADER (16/24 bytes) and RAWMOUSE/RAWKEYBOARD; a wrong
     * cbSizeHeader is ERROR_INVALID_PARAMETER (bug: the 64-bit sizes were hard-coded, so every
     * 32-bit program got ERROR_INVALID_HANDLE and no raw input). The handle is checked first, an
     * unknown command after the header size (Wine's order; bug: any command was RID_INPUT) */
    const UINT hsize = (UINT)offsetof(RAWINPUT, d);
    RAWINPUT ri;
    if (!raw_get(h, &ri)) { tt_set_last_error(ERROR_INVALID_HANDLE); return (UINT)-1; }
    if (hdr != hsize || (cmd != 0x10000005 /* RID_HEADER */ && cmd != 0x10000003 /* RID_INPUT */)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    if (!size) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
    UINT full = hsize + raw_data_size(ri), need = cmd == 0x10000005 ? hsize : full;
    if (!data) { *size = need; return 0; }
    if (*size < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (UINT)-1; }
    ri.dwSize = full;                                        /* the whole event's size, also in RID_HEADER */
    memcpy(data, &ri, need);
    return need;
}
/* GetRawInputBuffer: the WM_INPUT messages of the calling thread's queue, oldest first, taken out of
 * the queue as they are copied. As on Windows (Wine's tests and server): the blocks always have the
 * 64-bit layout (a 24-byte header; 32-bit processes are WOW64 ones here), each 8-byte aligned; without
 * a buffer *size is the size of the first block; a block that does not fit stops the copy, and the
 * call fails with ERROR_INSUFFICIENT_BUFFER (the block's size in *size) if *size is not larger than
 * it, even when blocks were copied, which are gone then; when everything was copied, *size must
 * exceed sizeof(RAWINPUT) of 64-bit Windows (48), the same quirk; GetMessageTime becomes the last
 * block's time (bug: a stub that returned nothing, so SDL3's raw input thread and other batched
 * readers never saw mouse input). The blocks are gathered in a per-thread buffer under the queue and
 * ring locks and copied to the caller's buffer after both are released: a bad buffer faults in the
 * caller's code without leaving them held (bug: copied under both locks, a fault the program's SEH
 * swallowed stopped all input for good). */
static __thread uint8_t *rib_buf;
static __thread UINT rib_cap;
static WINAPI UINT tt_GetRawInputBuffer(void *data, UINT *size, UINT hdr)
{
    if (hdr != (UINT)offsetof(RAWINPUT, d) || !size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    const UINT ohdr = 24, big = 48;                          /* RAWINPUTHEADER and sizeof(RAWINPUT) of 64-bit Windows */
    struct tt_msgq *q = my_queue();
    if (__atomic_load_n(&q->head, __ATOMIC_ACQUIRE) == __atomic_load_n(&q->tail, __ATOMIC_ACQUIRE)) { *size = 0; return 0; }   /* the polling case */
    /* a bad size or buffer is ERROR_NOACCESS, found before anything is taken out of the queue (Windows probes
     * them; bug: a fault, review 85) */
    if (!tt_mem_writable(size, sizeof *size)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (UINT)-1; }
    UINT max = *size, room = max & ~7u, total = 0, next = 0, count = 0;
    if (room > QMAX * big) room = QMAX * big;                /* more than a full queue never comes */
    if (data && !tt_mem_writable(data, room ? room : 1)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return (UINT)-1; }
    if (data && room > rib_cap) {
        UINT cap = room < 4096 ? 4096 : room;
        uint8_t *nb = (uint8_t *)realloc(rib_buf, cap);
        if (!nb) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return (UINT)-1; }
        rib_buf = nb; rib_cap = cap;
    }
    DWORD time = 0;
    bool found = false;
    pthread_mutex_lock(&q->lock);
    pthread_mutex_lock(&raw_lock);                           /* the ring, once for the whole scan (lock order: queue, ring) */
    int w = q->head;
    for (int r = q->head; r != q->tail; r = (r + 1) % QMAX) {
        bool keep = true;
        if (q->ring[r].message == WM_INPUT && (q->qs[r] & QS_RAWINPUT_) && !next) {
            int i = raw_index_locked((uintptr_t)q->ring[r].lParam);
            if (!data) {                                     /* the size of the first block only */
                if (i >= 0) { next = ohdr + raw_data_size(raw_ring[i]); found = true; }
            } else if (i < 0) keep = false;                  /* its data is gone: drop it */
            else {
                const RAWINPUT &ri = raw_ring[i];
                UINT bsize = ohdr + raw_data_size(ri);
                if (total + bsize > room) next = bsize;
                else {
                    uint8_t *o = rib_buf + total;
                    DWORD hd[2] = { ri.dwType, bsize };
                    uint64_t dev = (uint64_t)(uintptr_t)ri.hDevice, wp = (uint64_t)ri.wParam;
                    memcpy(o, hd, 8); memcpy(o + 8, &dev, 8); memcpy(o + 16, &wp, 8);
                    memcpy(o + ohdr, &ri.d, bsize - ohdr);
                    raw_tag[i] = 0;                          /* taken: GetRawInputData no longer finds it */
                    total += (bsize + 7) & ~7u;
                    time = q->ring[r].time;
                    count++;
                    keep = false;
                }
            }
        }
        if (keep) {
            if (w != r) { q->ring[w] = q->ring[r]; q->hw[w] = q->hw[r]; q->qs[w] = q->qs[r]; q->xc[w] = q->xc[r]; }
            w = (w + 1) % QMAX;
        }
    }
    pthread_mutex_unlock(&raw_lock);
    __atomic_store_n(&q->tail, w, __ATOMIC_RELEASE);
    if (data && !next) __atomic_and_fetch(&q->changed, ~(uint32_t)QS_RAWINPUT_, __ATOMIC_ACQ_REL);   /* none left */
    pthread_mutex_unlock(&q->lock);
    if (!data) { *size = found ? next : 0; return 0; }
    if (total) memcpy(data, rib_buf, total);
    if (count) last_msg_time = time;
    if (!next) {
        if (!count) { *size = 0; return 0; }
        next = big;
    }
    if (max <= next) { *size = next; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (UINT)-1; }
    return count;
}
/* a thread ends (process.cpp, on the thread, after DLL_THREAD_DETACH): its raw input scratch goes, and its
 * message queue when no window of it is left (bug: ~240 KB per thread that ever looked at messages was
 * never freed; SDL restarts its raw input thread per relative-mode toggle, review 85). Later posts to the
 * thread fail on the dead queue. Other threads hold a queue while they use it (queue_ref): a retired
 * queue is freed once nobody does, by this or a later thread end. */
static struct retired_q { struct tt_msgq *q; struct retired_q *next; } *retired;
static pthread_mutex_t retired_lock = PTHREAD_MUTEX_INITIALIZER;
static void free_queue(struct tt_msgq *q)
{
    for (tt_timer *tm = q->timers; tm; ) { tt_timer *n = tm->next; free(tm); tm = n; }
    /* sent messages nobody will handle: the queue owns notifications, callbacks and replies; a waiting
     * sender owns its SENT_WAIT and sees the thread finished (review 99 L1: the list leaked) */
    for (tt_sent *x = q->sent; x; ) {
        tt_sent *n = x->next;
        int z = 0;
        tt_thread *snd = x->sender;   /* (read first: once it says 4, the waiter may free x) */
        if (x->kind != SENT_WAIT) sent_free_unwaited(x);
        /* a waiting one: its sender (or another process's connection thread) frees it once it sees 4; one it
         * abandoned already (2: a timeout) is ours (bug: neither side freed it, with its marshaled data) */
        else if (!__atomic_compare_exchange_n(&x->done, &z, 4, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) free(x);
        else if (!snd) tt_futex_wake((uint32_t *)&x->done, 1);   /* (a futex wake on freed memory wakes nobody) */
        else tt_thread_wake(snd);
        x = n;
    }
    pthread_mutex_destroy(&q->lock);
    if (q->xwait_fd1 > 0) close(q->xwait_fd1 - 1);
    free(q);
    __atomic_sub_fetch(&queues_live, 1, __ATOMIC_RELAXED);
}
static void reap_retired(void)
{
    struct retired_q *gone = nullptr;
    pthread_mutex_lock(&retired_lock);
    /* no lookup in progress: whoever loaded a retired queue's pointer counts in its users */
    if (__atomic_load_n(&q_lookups, __ATOMIC_SEQ_CST) == 0)
        for (struct retired_q **pp = &retired; *pp; ) {
            if (__atomic_load_n(&(*pp)->q->users, __ATOMIC_ACQUIRE) == 0) { struct retired_q *r = *pp; *pp = r->next; r->next = gone; gone = r; }
            else pp = &(*pp)->next;
        }
    pthread_mutex_unlock(&retired_lock);
    while (gone) { struct retired_q *r = gone; gone = r->next; free_queue(r->q); free(r); }
}
void tt_user_thread_exit(tt_thread *t)
{
    free(rib_buf); rib_buf = nullptr; rib_cap = 0;
    tt_xm_thread_exit();   /* its connections to other processes */
    wehooks_thread_exit(t);   /* its WinEvent hooks */
    reap_retired();
    for (;;) {
        struct tt_msgq *q = __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE);
        if (q == &dead_queue) return;
        if (!q) {   /* never had one: later lookups find it dead instead of making one */
            struct tt_msgq *expected = nullptr;
            if (__atomic_compare_exchange_n(&t->msgq, &expected, &dead_queue, false, __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) return;
            continue;
        }
        FOR_WINDOWS(c) if (c->thread == t && !c->destroyed) return;   /* its windows still post to it */
        struct retired_q *r = (struct retired_q *)malloc(sizeof *r);
        if (!r) return;
        pthread_mutex_lock(&q->lock);   /* a poster inside queue_post finishes first */
        __atomic_store_n(&t->msgq, &dead_queue, __ATOMIC_SEQ_CST);
        pthread_mutex_unlock(&q->lock);
        r->q = q;
        pthread_mutex_lock(&retired_lock);
        r->next = retired; retired = r;
        pthread_mutex_unlock(&retired_lock);
        reap_retired();
        return;
    }
}
static WINAPI BOOL tt_TitaniaTestXwinSteal(HWND h) { return test_hooks_on() && tt_xwin_test_steal(h); }
int tt_xm_test_packet(pid_t pid, const tt_xm_hdr *hdr, const void *data, size_t n, uint64_t memfd_size, tt_xm_hdr *rep, std::vector<uint8_t> *out, int timeout_ms);
int tt_xm_test_conns(pid_t pid, int count);
int tt_xm_test_flood(pid_t pid, const tt_xm_hdr *hdr, int count);
void tt_xm_test_broker_path(char *out, size_t n);
bool tt_xm_test_abstract(pid_t pid);
bool tt_atom_test_lock(uint32_t *word, const uint32_t *set, uint32_t *cookie_out);
void tt_atom_test_claim(uint32_t fake_cookie);
/* test hook (TITANIA_TEST_HOOKS=1): messages and session tables across processes (tests/xwindow.c)
 *   0: a packet of our own making to h's owner: in = tt_xm_hdr + payload (n bytes), a = the size of a sparse memfd
 *      sent instead of the payload (0: inline), b = ms to wait -> out = the reply's header + payload (outmax);
 *      1 replied, 0 no reply (closed), -1 no connection
 *   1: a connections to h's owner, kept open -> how many are served; a = 0 closes them (and 2's)
 *   2: in = a request header, a copies of it on one connection whose replies are never read -> how many went
 *   3: HWND table slot a -> out = uint64_t[2] (word, tid | tag << 32); in (uint64_t[2]) is stored first if given
 *   4: the check a process makes of the table when it opens it, again
 *   5: atom table lock word: in = a value to store (or NULL) -> out = uint32_t[2] (word, instance); 1: shared table
 *   6: atom table: a = an instance to store (a dead namespace's table); 0: the check made when it is opened, again
 *   7: connections this process serves now
 *   8: tt_pid_alive(a)   9: tt_proc_alive_tag(a, b)   15: tt_proc_tag of process a's start
 *  10: this process's broker socket -> out (char[outmax])   11: is pid a reachable at the old abstract address
 *  12: kill(a, b)   13: getuid()   14: 1 in the first pid namespace
 *  16: in = a /dev/shm table name ("/titania-..."): a = 1 holds it as a user does, 0 lets it go */
static WINAPI INT_PTR tt_TitaniaXmTest(int what, HWND h, const void *in, UINT n, void *out, UINT outmax, UINT_PTR a, UINT_PTR b)
{
    if (!test_hooks_on()) return -1;
    pid_t pid = h ? tt_xwin_owner(h, NULL) : 0;
    switch (what) {
    case 0: {
        if (!pid || !in || n < sizeof(tt_xm_hdr)) return -1;
        tt_xm_hdr q, rep = {}; memcpy(&q, in, sizeof q);
        std::vector<uint8_t> o;
        int r = tt_xm_test_packet(pid, &q, (const uint8_t *)in + sizeof q, n - sizeof q, a, &rep, &o, (int)b);
        if (r == 1 && out && outmax >= sizeof rep) { memcpy(out, &rep, sizeof rep); size_t k = o.size() < outmax - sizeof rep ? o.size() : outmax - sizeof rep; memcpy((uint8_t *)out + sizeof rep, o.data(), k); }
        return r;
    }
    case 1: return a ? (pid ? tt_xm_test_conns(pid, (int)a) : -1) : tt_xm_test_conns(0, 0);
    case 2: { if (!pid || !in) return -1; tt_xm_hdr q; memcpy(&q, in, sizeof q); return tt_xm_test_flood(pid, &q, (int)a); }
    case 3: return out && tt_xwin_test_slot((int)a, (uint64_t *)out, (const uint64_t *)in);
    case 4: tt_xwin_test_reclaim(); return 1;
    case 5: { uint32_t *o = (uint32_t *)out; return o && tt_atom_test_lock(&o[0], (const uint32_t *)in, &o[1]); }
    case 6: tt_atom_test_claim((uint32_t)a); return 1;
    case 7: return tt_xm_live_connections();
    case 8: return tt_pid_alive((pid_t)a);
    case 9: return tt_proc_alive_tag((pid_t)a, (uint32_t)b);
    case 10: if (!out || !outmax) return -1; tt_xm_test_broker_path((char *)out, outmax); return 1;
    case 11: return tt_xm_test_abstract((pid_t)a);
    case 12: return kill((pid_t)a, (int)b) == 0;
    case 13: return (INT_PTR)getuid();
    case 14: return tt_pidns_id() == 0xEFFFFFFCull;
    case 15: return (INT_PTR)tt_proc_tag(tt_proc_start((pid_t)a));
    case 16: {   /* in = a /dev/shm name: a = 1 opens it as a table user does (flocked), 0 lets it go */
        static int held = -1;
        if (held >= 0) { close(held); held = -1; }
        if (a && in) held = tt_session_shm_open((const char *)in);
        return a ? held >= 0 : 1;
    }
    }
    return -1;
}
static WINAPI int tt_TitaniaTestQueues(void) { return test_hooks_on() ? __atomic_load_n(&queues_live, __ATOMIC_RELAXED) : -1; }
typedef struct { HANDLE hDevice; DWORD dwType; } RAWINPUTDEVICELIST;
/* raw input devices: the mouse (1), the keyboard (2) and every game controller as a HID device
 * (RAW_JOY_BASE + its joystick id), named like Windows names them (XInput pads with "IG_") */
static std::vector<tt_joy_info> raw_joysticks(void)
{
    tt_joy_info js[16];
    int n = tt_joy_list(js, 16);
    return std::vector<tt_joy_info>(js, js + (n < 16 ? n : 16));
}
static WINAPI UINT tt_GetRawInputDeviceList(RAWINPUTDEVICELIST *l, UINT *n, UINT sz)
{
    if (!n || sz != sizeof(RAWINPUTDEVICELIST)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (UINT)-1; }
    std::vector<tt_joy_info> js = raw_joysticks();
    UINT count = 2 + (UINT)js.size();
    if (!l) { *n = count; return 0; }
    if (*n < count) { *n = count; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (UINT)-1; }
    l[0] = (RAWINPUTDEVICELIST){ (HANDLE)1, 0 /* RIM_TYPEMOUSE */ };
    l[1] = (RAWINPUTDEVICELIST){ (HANDLE)2, 1 /* RIM_TYPEKEYBOARD */ };
    for (size_t i = 0; i < js.size(); i++) l[2 + i] = (RAWINPUTDEVICELIST){ (HANDLE)(uintptr_t)(RAW_JOY_BASE + js[i].id), 2 /* RIM_TYPEHID */ };
    return count;
}
static bool raw_device_name(HANDLE dev, char *out, size_t n)
{
    uintptr_t v = (uintptr_t)dev;
    if (v == 1) { snprintf(out, n, "\\\\?\\HID#VID_0000&PID_0001#titania&mouse#{378de44c-56ef-11d1-bc8c-00a0c91405dd}"); return true; }
    if (v == 2) { snprintf(out, n, "\\\\?\\HID#VID_0000&PID_0002#titania&keyboard#{884b96c3-56ef-11d1-bc8c-00a0c91405dd}"); return true; }
    tt_joy_info j;
    if (v < RAW_JOY_BASE || !tt_joy_info_of((uint32_t)(v - RAW_JOY_BASE), &j)) return false;
    tt_joy_hid_path(&j, out, n);
    /* raw input names are upper case up to the instance part, as on Windows ("\\?\HID#VID_..&PID_..&IG_00#..."):
     * SDL looks for "IG_" there to recognise XInput pads */
    int hashes = 0;
    for (char *c = out; *c && hashes < 2; c++) { if (*c == '#') hashes++; else *c = (char)toupper((unsigned char)*c); }
    return true;
}
static UINT raw_device_info(HANDLE dev, UINT cmd, void *data, UINT *size, bool wide)
{
    if (!size) { tt_set_last_error(ERROR_NOACCESS_); return (UINT)-1; }
    uintptr_t v = (uintptr_t)dev;
    tt_joy_info j = {};
    bool joy = v >= RAW_JOY_BASE && tt_joy_info_of((uint32_t)(v - RAW_JOY_BASE), &j);
    if (v != 1 && v != 2 && !joy) { tt_set_last_error(ERROR_INVALID_HANDLE); return (UINT)-1; }
    if (cmd == 0x20000007 /* RIDI_DEVICENAME */) {                  /* size in characters */
        char name[256];
        raw_device_name(dev, name, sizeof name);
        UINT need = (UINT)strlen(name) + 1;
        if (!data || *size < need) { *size = need; if (!data) return 0; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (UINT)-1; }
        if (wide) tt_utf8_to_utf16(name, -1, (WCHAR *)data, (int)need); else memcpy(data, name, need);
        return need - 1;
    }
    if (cmd == 0x2000000b /* RIDI_DEVICEINFO */) {
        struct RID_DEVICE_INFO_ { DWORD cbSize, dwType; union { struct { DWORD dwId, dwNumberOfButtons, dwSampleRate; BOOL fHasHorizontalWheel; } mouse;
            struct { DWORD dwType, dwSubType, dwKeyboardMode, dwNumberOfFunctionKeys, dwNumberOfIndicators, dwNumberOfKeysTotal; } keyboard;
            struct { DWORD dwVendorId, dwProductId, dwVersionNumber; USHORT usUsagePage, usUsage; } hid; }; };
        static_assert(sizeof(RID_DEVICE_INFO_) == 32);
        if (!data || *size < sizeof(RID_DEVICE_INFO_)) { *size = sizeof(RID_DEVICE_INFO_); if (!data) return 0; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (UINT)-1; }
        RID_DEVICE_INFO_ *o = (RID_DEVICE_INFO_ *)data;
        memset(o, 0, sizeof *o);
        o->cbSize = sizeof *o;
        if (v == 1) { o->dwType = 0; o->mouse.dwId = 256; o->mouse.dwNumberOfButtons = 5; o->mouse.dwSampleRate = 1000; o->mouse.fHasHorizontalWheel = TRUE; }
        else if (v == 2) { o->dwType = 1; o->keyboard.dwType = 4; o->keyboard.dwSubType = 0; o->keyboard.dwKeyboardMode = 1; o->keyboard.dwNumberOfFunctionKeys = 12;
                           o->keyboard.dwNumberOfIndicators = 3; o->keyboard.dwNumberOfKeysTotal = 101; }
        else { o->dwType = 2; o->hid.dwVendorId = j.vendor; o->hid.dwProductId = j.product; o->hid.dwVersionNumber = j.version;
               o->hid.usUsagePage = 1; o->hid.usUsage = tt_joy_bit(j.keys, BTN_GAMEPAD) ? 5 : 4; }
        *size = sizeof *o;
        return sizeof *o;
    }
    if (cmd == 0x20000005 /* RIDI_PREPARSEDDATA */) {               /* evdev controllers have no HID report descriptor here */
        *size = 0;
        return 0;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return (UINT)-1;
}
static WINAPI UINT tt_GetRawInputDeviceInfoW(HANDLE dev, UINT cmd, void *data, UINT *size) { return raw_device_info(dev, cmd, data, size, true); }
static WINAPI UINT tt_GetRawInputDeviceInfoA(HANDLE dev, UINT cmd, void *data, UINT *size) { return raw_device_info(dev, cmd, data, size, false); }
/* DefRawInputProc frees nothing here (raw input data lives in the ring); a wrong header size is -1,
 * without an error code (Wine's Windows-verified test; bug: always 0) */
static WINAPI LRESULT tt_DefRawInputProc(void *p, int n, UINT h) { (void)p; (void)n; return h == (UINT)offsetof(RAWINPUT, d) ? 0 : -1; }
/* TrackMouseEvent: WM_MOUSELEAVE when the cursor leaves the tracked window (checked on every cursor move),
 * WM_MOUSEHOVER after it rests within the hover rectangle (a timer thread; posting is thread-safe) */
struct TRACKMOUSEEVENT_ { DWORD cbSize, dwFlags; HWND hwndTrack; DWORD dwHoverTime; };
enum : DWORD { TME_HOVER = 1, TME_LEAVE = 2, TME_NONCLIENT = 0x10, TME_QUERY = 0x40000000, TME_CANCEL = 0x80000000 };
static pthread_mutex_t track_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t track_cond = PTHREAD_COND_INITIALIZER;
static struct { HWND hwnd; DWORD flags, hover_ms; POINT pt; uint64_t since; bool thread; } track;
static uint64_t mono_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
static bool cursor_inside(tt_window *w, bool nonclient)
{
    HWND at = window_from_point(cursor_pos);
    if (at != w->hwnd) return false;
    LONG ox, oy; client_origin(w, &ox, &oy);
    POINT cp = { cursor_pos.x - ox, cursor_pos.y - oy };
    RECT cr = { 0, 0, w->client.right - w->client.left, w->client.bottom - w->client.top };
    return pt_in(cr, cp) != nonclient;
}
static void post_leave_locked(tt_window *w)
{
    queue_post(w->thread, w->hwnd, (track.flags & TME_NONCLIENT) ? 0x02A2 /* WM_NCMOUSELEAVE */ : 0x02A3 /* WM_MOUSELEAVE */, 0, 0);
    track.flags = 0; track.hwnd = NULL;                    /* leaving ends hover tracking too */
}
/* every cursor move (Wayland, SendInput, SetCursorPos) */
static void track_motion(void)
{
    pthread_mutex_lock(&track_lock);
    if (track.flags) {
        tt_window *w = tt_window_get(track.hwnd);
        if (!w) track.flags = 0;
        else if ((track.flags & TME_LEAVE) && !cursor_inside(w, track.flags & TME_NONCLIENT)) post_leave_locked(w);
        else if ((track.flags & TME_HOVER) && (labs(cursor_pos.x - track.pt.x) > 2 || labs(cursor_pos.y - track.pt.y) > 2)) {
            track.pt = cursor_pos; track.since = mono_ms();
            pthread_cond_signal(&track_cond);
        }
    }
    pthread_mutex_unlock(&track_lock);
}
static void *hover_thread(void *)
{
    pthread_mutex_lock(&track_lock);
    for (;;) {
        if (!(track.flags & TME_HOVER)) { pthread_cond_wait(&track_cond, &track_lock); continue; }
        uint64_t due = track.since + track.hover_ms, now = mono_ms();
        if (now < due) {
            struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
            uint64_t ns = (uint64_t)ts.tv_nsec + (due - now) * 1000000;
            ts.tv_sec += (time_t)(ns / 1000000000); ts.tv_nsec = (long)(ns % 1000000000);
            pthread_cond_timedwait(&track_cond, &track_lock, &ts);
            continue;
        }
        tt_window *w = tt_window_get(track.hwnd);
        if (w) {
            if (track.flags & TME_NONCLIENT) queue_post(w->thread, w->hwnd, 0x02A0 /* WM_NCMOUSEHOVER */, 1 /* HTCLIENT */, (LPARAM)(((cursor_pos.y & 0xFFFF) << 16) | (cursor_pos.x & 0xFFFF)));
            else {
                LONG ox, oy; client_origin(w, &ox, &oy);
                queue_post(w->thread, w->hwnd, 0x02A1 /* WM_MOUSEHOVER */, mouse_keys(), (LPARAM)((((cursor_pos.y - oy) & 0xFFFF) << 16) | ((cursor_pos.x - ox) & 0xFFFF)));
            }
        }
        track.flags &= ~TME_HOVER;
    }
    return nullptr;
}
static void track_pointer_left(void)                    /* the pointer left Titania's surfaces */
{
    pthread_mutex_lock(&track_lock);
    tt_window *w = tt_window_get(track.hwnd);
    if (w && (track.flags & TME_LEAVE)) post_leave_locked(w);
    pthread_mutex_unlock(&track_lock);
}
static WINAPI BOOL tt_TrackMouseEvent(TRACKMOUSEEVENT_ *t)
{
    if (!t || t->cbSize != sizeof *t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&track_lock);
    if (t->dwFlags & TME_QUERY) {
        t->dwFlags = track.flags; t->hwndTrack = track.flags ? track.hwnd : NULL; t->dwHoverTime = track.flags & TME_HOVER ? track.hover_ms : 0;
        pthread_mutex_unlock(&track_lock);
        return TRUE;
    }
    tt_window *w = tt_window_get(t->hwndTrack);
    if (!w) { pthread_mutex_unlock(&track_lock); tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (t->dwFlags & TME_CANCEL) {
        if (track.hwnd == t->hwndTrack) { track.flags &= ~(t->dwFlags & (TME_HOVER | TME_LEAVE)); if (!(track.flags & (TME_HOVER | TME_LEAVE))) track.flags = 0; }
        pthread_mutex_unlock(&track_lock);
        return TRUE;
    }
    if (track.hwnd != t->hwndTrack) track.flags = 0;
    track.hwnd = t->hwndTrack;
    track.flags |= t->dwFlags & (TME_HOVER | TME_LEAVE | TME_NONCLIENT);
    if (t->dwFlags & TME_HOVER) {
        track.hover_ms = t->dwHoverTime == 0xFFFFFFFF /* HOVER_DEFAULT */ ? 400 : t->dwHoverTime;
        track.pt = cursor_pos; track.since = mono_ms();
        if (!track.thread) { pthread_t th; if (!pthread_create(&th, nullptr, hover_thread, nullptr)) { pthread_detach(th); track.thread = true; } }
        pthread_cond_signal(&track_cond);
    }
    if ((t->dwFlags & TME_LEAVE) && !cursor_inside(w, t->dwFlags & TME_NONCLIENT)) post_leave_locked(w);   /* already outside */
    pthread_mutex_unlock(&track_lock);
    return TRUE;
}
UINT tt_double_click_time = 500;   /* SetDoubleClickTime (user32_more.cpp) */
static WINAPI UINT tt_GetDoubleClickTime(void) { return __atomic_load_n(&tt_double_click_time, __ATOMIC_RELAXED); }
static WINAPI BOOL tt_SwapMouseButton(BOOL s) { (void)s; return FALSE; }
/* SendInput: injected events take the path of real input (window messages, raw input, DirectInput) */
struct KEYBDINPUT_ { WORD wVk, wScan; DWORD dwFlags, time; ULONG_PTR dwExtraInfo; };
struct MOUSEINPUT_ { LONG dx, dy; DWORD mouseData, dwFlags, time; ULONG_PTR dwExtraInfo; };
struct INPUT_ { DWORD type; union { MOUSEINPUT_ mi; KEYBDINPUT_ ki; struct { DWORD uMsg; WORD l, h; } hi; }; };
static_assert(sizeof(INPUT_) == (TT_64 ? 40 : 28));
static void inject_key(const KEYBDINPUT_ &k)
{
    bool up = k.dwFlags & 0x2 /* KEYEVENTF_KEYUP */, ext = k.dwFlags & 0x1 /* EXTENDEDKEY */;
    tt_window *w = tt_window_get(focus_hwnd);
    if (!w) w = tt_window_get(active_hwnd);
    /* the two paths without a physical key make raw input too and no window messages under a
     * RIDEV_NOLEGACY keyboard (bug: they queued WM_KEYDOWN/UP directly, past both) */
    if (k.dwFlags & 0x4 /* KEYEVENTF_UNICODE */) {       /* VK_PACKET carrying a UTF-16 unit */
        if (raw_on(raw_kbd_rt)) post_raw_key(0, false, 0xE7 /* VK_PACKET */, !up);
        if (!w || raw_nolegacy(raw_kbd_rt)) return;
        LPARAM lp = 1 | ((LPARAM)k.wScan << 16) | (up ? ((LPARAM)3 << 30) : 0);
        WCHAR ch = (WCHAR)k.wScan;
        queue_input(w->thread, w->hwnd, up ? WM_KEYUP : WM_KEYDOWN, 0xE7, lp, false, up ? 0 : key_chars_pack(&ch, 1, false, false));
        return;
    }
    int evdev = -1;
    uint8_t force_vk = 0;
    if (k.dwFlags & 0x8 /* KEYEVENTF_SCANCODE */) {
        uint8_t sc = (uint8_t)k.wScan; bool e = ext || (k.wScan & 0xFF00) == 0xE000;
        for (int i = 0; i < 256 && evdev < 0; i++) { uint8_t s; bool x; if (tt_kbd_scan((uint32_t)i, &s, &x) && s == sc && x == e && tt_kbd_vk(NULL, (uint32_t)i)) evdev = i; }
    } else {
        WORD vk = k.wVk;
        if (vk == 0x10) vk = 0xA0;                           /* generic modifiers: the left key, or the right one when extended */
        else if (vk == 0x11) vk = ext ? 0xA3 : 0xA2;
        else if (vk == 0x12) vk = ext ? 0xA5 : 0xA4;
        if (vk && vk < 256) evdev = tt_kbd_evdev(NULL, vk, ext);
        if (evdev >= 0 && tt_kbd_numpad_nav((uint32_t)evdev)) force_vk = (uint8_t)vk;   /* VK_NUMPADn or the navigation key, whatever Num Lock says */
    }
    if (evdev < 0) {                                         /* no physical key (VK_BROWSER_* and friends): messages only */
        if (k.wVk && k.wVk < 256) { if (up) key_state[k.wVk] &= ~0x80; else key_state[k.wVk] |= 0x80; }
        if (k.wVk && k.wVk < 256 && raw_on(raw_kbd_rt)) post_raw_key((uint8_t)k.wScan, ext, (uint8_t)k.wVk, !up);
        if (w && k.wVk && !raw_nolegacy(raw_kbd_rt)) queue_input(w->thread, w->hwnd, up ? WM_KEYUP : WM_KEYDOWN, k.wVk, 1 | ((LPARAM)k.wScan << 16) | (up ? ((LPARAM)3 << 30) : 0));
        return;
    }
    uint8_t vk = force_vk ? force_vk : tt_kbd_vk(NULL, (uint32_t)evdev);
    bool was = key_state[vk] & 0x80;
    key_input(w, (uint32_t)evdev, !up, 0, !up && was, force_vk);
}
static void inject_mouse(const MOUSEINPUT_ &m)
{
    DWORD f = m.dwFlags;
    tt_window *w = tt_window_get(capture_hwnd);
    if (f & 0x1 /* MOUSEEVENTF_MOVE */) {
        LONG nx, ny;
        if (f & 0x8000 /* ABSOLUTE */) {                    /* 0..65535 across the primary monitor or the virtual desktop */
            RECT r;
            if (f & 0x4000 /* VIRTUALDESK */) { r.left = r.top = 0x7FFFFFFF; r.right = r.bottom = -0x7FFFFFFF - 1;
                for (int i = 0; i < tt_wl_monitor_count(); i++) { RECT mr = monitor_rect(i); if (mr.left < r.left) r.left = mr.left; if (mr.top < r.top) r.top = mr.top; if (mr.right > r.right) r.right = mr.right; if (mr.bottom > r.bottom) r.bottom = mr.bottom; } }
            else r = monitor_rect(0);
            nx = r.left + (LONG)(((long long)m.dx * (r.right - r.left) + 32768) / 65536);
            ny = r.top + (LONG)(((long long)m.dy * (r.bottom - r.top) + 32768) / 65536);
        } else { nx = cursor_pos.x + m.dx; ny = cursor_pos.y + m.dy; }
        LONG ddx = (f & 0x8000) ? nx - cursor_pos.x : m.dx, ddy = (f & 0x8000) ? ny - cursor_pos.y : m.dy;
        if (!w) { POINT np = { nx, ny }; w = tt_window_get(tt_GetAncestor(window_from_point(np), 2 /* GA_ROOT */)); }   /* the window under the cursor */
        if (w) { LONG ox, oy; surface_origin(w, &ox, &oy); tt_user_on_pointer_motion(w, nx - ox, ny - oy); }
        else { vcur_x = nx; vcur_y = ny; clamp_clip(); cursor_pos.x = (LONG)vcur_x; cursor_pos.y = (LONG)vcur_y; track_motion(); }
        tt_dinput_mouse_move(ddx, ddy);
        if (raw_on(raw_mouse_rt) && (ddx || ddy)) {
            RAWINPUT ri = { 0, sizeof(RAWINPUT), (HANDLE)1, 0, { 0 } };
            ri.d.mouse.usFlags = (f & 0x8000) ? 1 /* MOUSE_MOVE_ABSOLUTE */ : 0;
            ri.d.mouse.lLastX = (f & 0x8000) ? m.dx : ddx; ri.d.mouse.lLastY = (f & 0x8000) ? m.dy : ddy;
            post_raw(&ri);
        }
    }
    if (!w) w = tt_window_get(tt_GetAncestor(window_from_point(cursor_pos), 2 /* GA_ROOT */));
    if (!w) w = pointer_window;
    if (!w) w = tt_window_get(active_hwnd);
    static const struct { DWORD flag; uint32_t button; bool down; } buttons[] = {
        { 0x2, 0x110, true }, { 0x4, 0x110, false }, { 0x8, 0x111, true }, { 0x10, 0x111, false }, { 0x20, 0x112, true }, { 0x40, 0x112, false } };
    for (auto &b : buttons) if (f & b.flag) tt_user_on_pointer_button(w, b.button, b.down);
    if (f & (0x80 | 0x100)) {                                /* XBUTTONDOWN / XBUTTONUP: mouseData says which */
        if (m.mouseData & 1) tt_user_on_pointer_button(w, 0x113, f & 0x80);
        if (m.mouseData & 2) tt_user_on_pointer_button(w, 0x114, f & 0x80);
    }
    if (f & 0x800) tt_user_on_pointer_axis(w, false, (int)m.mouseData);
    if (f & 0x1000) tt_user_on_pointer_axis(w, true, (int)m.mouseData);
}
static WINAPI UINT tt_SendInput(UINT n, INPUT_ *in, int sz)
{
    if (!n || sz != (int)sizeof(INPUT_)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (!in) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    note_input();
    in_send_input = true;
    for (UINT i = 0; i < n; i++) {
        if (in[i].type == 1 /* INPUT_KEYBOARD */) { injected_extra = in[i].ki.dwExtraInfo; inject_key(in[i].ki); }
        else if (in[i].type == 0 /* INPUT_MOUSE */) { injected_extra = in[i].mi.dwExtraInfo; inject_mouse(in[i].mi); }
        /* INPUT_HARDWARE: no device-specific messages to deliver */
    }
    in_send_input = false;
    return n;
}
static WINAPI void tt_keybd_event(BYTE vk, BYTE scan, DWORD f, ULONG_PTR e)
{
    INPUT_ i = {}; i.type = 1; i.ki.wVk = vk; i.ki.wScan = scan; i.ki.dwFlags = f; i.ki.dwExtraInfo = e;
    tt_SendInput(1, &i, sizeof i);
}
static WINAPI void tt_mouse_event(DWORD f, DWORD x, DWORD y, DWORD d, ULONG_PTR e)
{
    INPUT_ i = {}; i.type = 0; i.mi.dx = (LONG)x; i.mi.dy = (LONG)y; i.mi.mouseData = d; i.mi.dwFlags = f; i.mi.dwExtraInfo = e;
    tt_SendInput(1, &i, sizeof i);
}
static WINAPI BOOL tt_BlockInput(BOOL b) { (void)b; return TRUE; }

/* ------------------------------------------------------------------ monitors & display modes */

typedef struct { DWORD cbSize; RECT rcMonitor, rcWork; DWORD dwFlags; WCHAR szDevice[32]; } MONITORINFOEXW;
typedef struct { DWORD cbSize; RECT rcMonitor, rcWork; DWORD dwFlags; char szDevice[32]; } MONITORINFOEXA;
static WINAPI HMONITOR tt_MonitorFromWindow(HWND h, DWORD f)
{
    (void)f; tt_window *w = tt_window_get(h);
    tt_xwin_info xi;
    if (!w) return HMONITOR_OF(foreign(h, &xi) ? xi.monitor : 0);
    if (w->fullscreen) return HMONITOR_OF(w->fs_monitor);
    return HMONITOR_OF(monitor_from_rect(&w->rect));
}
static WINAPI HMONITOR tt_MonitorFromPoint(POINT p, DWORD f) { (void)f; RECT r = { p.x, p.y, p.x + 1, p.y + 1 }; return HMONITOR_OF(monitor_from_rect(&r)); }
static WINAPI HMONITOR tt_MonitorFromRect(const RECT *r, DWORD f) { (void)f; return HMONITOR_OF(monitor_from_rect(r)); }
static WINAPI BOOL tt_GetMonitorInfoW(HMONITOR h, MONITORINFOEXW *mi)
{
    int i = monitor_index(h);
    if (i < 0 || i >= tt_wl_monitor_count()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    mi->rcMonitor = mi->rcWork = monitor_rect(i);
    mi->dwFlags = tt_wl_monitor(i)->primary ? 1 : 0;
    if (mi->cbSize >= sizeof(MONITORINFOEXW)) memcpy(mi->szDevice, tt_wl_monitor(i)->device, 64);
    return TRUE;
}
static WINAPI BOOL tt_GetMonitorInfoA(HMONITOR h, MONITORINFOEXA *mi)
{
    MONITORINFOEXW w = { sizeof w };
    if (!tt_GetMonitorInfoW(h, &w)) return FALSE;
    mi->rcMonitor = w.rcMonitor; mi->rcWork = w.rcWork; mi->dwFlags = w.dwFlags;
    if (mi->cbSize >= sizeof(MONITORINFOEXA)) tt_utf16_to_acp(w.szDevice, -1, mi->szDevice, 32);
    return TRUE;
}
typedef BOOL (WINAPI *monenum_fn)(HMONITOR, HDC, RECT *, LPARAM);
static WINAPI BOOL tt_EnumDisplayMonitors(HDC dc, const RECT *clip, monenum_fn fn, LPARAM lp)
{
    (void)dc; (void)clip;
    for (int i = 0; i < tt_wl_monitor_count(); i++) { RECT r = monitor_rect(i); if (!fn(HMONITOR_OF(i), NULL, &r, lp)) return FALSE; }
    return TRUE;
}

/* DEVMODEW (only the display fields we use) */
typedef struct {
    WCHAR dmDeviceName[32]; WORD dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra; DWORD dmFields;
    POINT dmPosition; DWORD dmDisplayOrientation, dmDisplayFixedOutput; short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    WCHAR dmFormName[32]; WORD dmLogPixels; DWORD dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
} DEVMODEW;
typedef struct {
    char dmDeviceName[32]; WORD dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra; DWORD dmFields;
    POINT dmPosition; DWORD dmDisplayOrientation, dmDisplayFixedOutput; short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    char dmFormName[32]; WORD dmLogPixels; DWORD dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
} DEVMODEA;
#define DM_BITSPERPEL 0x40000
#define DM_PELSWIDTH 0x80000
#define DM_PELSHEIGHT 0x100000
#define DM_DISPLAYFREQUENCY 0x400000
#define DM_POSITION 0x20

/* emulated mode list: common resolutions up to the native one (aspect-preserving scaling by the compositor) */
static const int std_modes[][2] = { { 640, 480 }, { 800, 600 }, { 1024, 768 }, { 1152, 864 }, { 1280, 720 }, { 1280, 800 }, { 1280, 960 }, { 1280, 1024 },
    { 1366, 768 }, { 1440, 900 }, { 1600, 900 }, { 1600, 1200 }, { 1680, 1050 }, { 1920, 1080 }, { 1920, 1200 }, { 2560, 1080 }, { 2560, 1440 },
    { 2560, 1600 }, { 3440, 1440 }, { 3840, 2160 }, { 5120, 2880 }, { 7680, 4320 } };

static int device_monitor(const WCHAR *dev)
{
    if (!dev) return 0;
    for (int i = 0; i < tt_wl_monitor_count(); i++) { const WCHAR *a = tt_wl_monitor(i)->device, *b = dev; while (*a && towupper(*a) == towupper(*b)) { a++; b++; } if (!*a && !*b) return i; }
    return -1;
}
static bool mode_at(int mon, DWORD idx, int *w, int *h)
{
    tt_monitor *m = tt_wl_monitor(mon);
    int nw = proc_dpi_aware() ? m->native_w : m->logical_w, nh = proc_dpi_aware() ? m->native_h : m->logical_h;
    DWORD k = 0;
    for (size_t i = 0; i < sizeof std_modes / sizeof std_modes[0]; i++) {
        if (std_modes[i][0] > nw || std_modes[i][1] > nh || (std_modes[i][0] == nw && std_modes[i][1] == nh)) continue;
        if (k++ == idx) { *w = std_modes[i][0]; *h = std_modes[i][1]; return true; }
    }
    if (k == idx) { *w = nw; *h = nh; return true; }   /* native mode last (largest) */
    return false;
}
static void fill_devmode(DEVMODEW *dm, int mon, int w, int h, int bpp = 32)
{
    tt_monitor *m = tt_wl_monitor(mon);
    RECT r = monitor_rect(mon);
    dm->dmFields = DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY | DM_POSITION;
    dm->dmBitsPerPel = (DWORD)bpp; dm->dmPelsWidth = (DWORD)w; dm->dmPelsHeight = (DWORD)h;
    dm->dmDisplayFrequency = (DWORD)((m->refresh_mhz + 500) / 1000);
    if (!dm->dmDisplayFrequency) dm->dmDisplayFrequency = 60;
    dm->dmPosition.x = r.left; dm->dmPosition.y = r.top;
    dm->dmDisplayOrientation = 0;
    memcpy(dm->dmDeviceName, m->device, 64);
}
static WINAPI BOOL tt_EnumDisplaySettingsExW(LPCWSTR dev, DWORD idx, DEVMODEW *dm, DWORD flags)
{
    (void)flags;
    int mon = device_monitor(dev);
    if (mon < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_monitor *m = tt_wl_monitor(mon);
    int w, h, bpp = 32;
    if (idx == (DWORD)-1 /* ENUM_CURRENT_SETTINGS */) { w = monitor_w(m); h = monitor_h(m); if (m->emu_bpp) bpp = m->emu_bpp; }
    else if (idx == (DWORD)-2 /* ENUM_REGISTRY_SETTINGS: the mode outside any program's change */) { w = monitor_w(m); h = monitor_h(m); }
    else if (!mode_at(mon, idx, &w, &h)) { tt_set_last_error(18); return FALSE; }
    fill_devmode(dm, mon, w, h, bpp);
    return TRUE;
}
static WINAPI BOOL tt_EnumDisplaySettingsW(LPCWSTR dev, DWORD idx, DEVMODEW *dm) { return tt_EnumDisplaySettingsExW(dev, idx, dm, 0); }
static WINAPI BOOL tt_EnumDisplaySettingsA(LPCSTR dev, DWORD idx, DEVMODEA *dm)
{
    WCHAR *w = dev ? tt_acp2w(dev, -1) : NULL; DEVMODEW d = { 0 };
    BOOL ok = tt_EnumDisplaySettingsExW(w, idx, &d, 0); free(w);
    if (!ok) return FALSE;
    tt_utf16_to_acp(d.dmDeviceName, -1, dm->dmDeviceName, 32);
    dm->dmFields = d.dmFields; dm->dmPosition = d.dmPosition; dm->dmBitsPerPel = d.dmBitsPerPel; dm->dmPelsWidth = d.dmPelsWidth; dm->dmPelsHeight = d.dmPelsHeight; dm->dmDisplayFrequency = d.dmDisplayFrequency;
    return TRUE;
}
static WINAPI BOOL tt_EnumDisplaySettingsExA(LPCSTR dev, DWORD idx, DEVMODEA *dm, DWORD f) { (void)f; return tt_EnumDisplaySettingsA(dev, idx, dm); }

/* gdi32 GdiEntry13 (DdQueryDisplaySettingsUniqueness, exported under that name only): a value that changes with every
 * display mode change; WPF's renderer (wpfgfx) calls it unchecked, through GetProcAddress (bug: no export, a call of
 * NULL, review N3) */
static ULONG display_uniqueness = 1;
static WINAPI ULONG tt_GdiEntry13(void) { return __atomic_load_n(&display_uniqueness, __ATOMIC_RELAXED); }
TT_EXPORTS("gdi32", gdi_ddraw, TT_X(GdiEntry13))

static WINAPI LONG tt_ChangeDisplaySettingsExW(LPCWSTR dev, DEVMODEW *dm, HWND h, DWORD flags, void *p)
{
    (void)h; (void)p;
    int mon = device_monitor(dev);
    if (mon < 0) return -5;   /* DISP_CHANGE_BADPARAM */
    tt_monitor *m = tt_wl_monitor(mon);
    int nw = proc_dpi_aware() ? m->native_w : m->logical_w, nh = proc_dpi_aware() ? m->native_h : m->logical_h;
    int w = 0, hh = 0, bpp = 0;
    if (dm && (dm->dmFields & DM_PELSWIDTH) && (dm->dmFields & DM_PELSHEIGHT)) { w = (int)dm->dmPelsWidth; hh = (int)dm->dmPelsHeight; }
    /* the colour depth (DirectDraw's 8/16-bit modes): reported to this process (GetDeviceCaps, ENUM_CURRENT_SETTINGS,
     * WM_DISPLAYCHANGE); drawing stays 32-bit, the compositor's mode is untouched */
    if (dm && (dm->dmFields & DM_BITSPERPEL) && dm->dmBitsPerPel) {
        bpp = (int)dm->dmBitsPerPel;
        if (bpp != 8 && bpp != 16 && bpp != 24 && bpp != 32) return -2;   /* DISP_CHANGE_BADMODE */
        if (bpp == 32) bpp = 0;
    }
    if (flags & 2 /* CDS_TEST */) return 0;
    if (w == nw && hh == nh) w = hh = 0;
    if (m->emu_w == w && m->emu_h == hh && m->emu_bpp == bpp) return 0;
    m->emu_w = w; m->emu_h = hh; m->emu_bpp = bpp;
    __atomic_add_fetch(&display_uniqueness, 1, __ATOMIC_RELAXED);
    TT_TRACE("display mode on %s: %dx%d %d bpp (emulated via viewport)\n", m->name, w ? w : nw, hh ? hh : nh, bpp ? bpp : 32);
    /* notify all top-level windows */
    RECT r = monitor_rect(mon);
    FOR_WINDOWS(c) if (!c->destroyed && !(tt_is_child(c)))
        tt_PostMessageW(c->hwnd, WM_DISPLAYCHANGE, (WPARAM)(bpp ? bpp : 32), (LPARAM)(((r.bottom - r.top) << 16) | ((r.right - r.left) & 0xFFFF)));
    return 0;   /* DISP_CHANGE_SUCCESSFUL */
}
static WINAPI LONG tt_ChangeDisplaySettingsW(DEVMODEW *dm, DWORD f) { return tt_ChangeDisplaySettingsExW(NULL, dm, NULL, f, NULL); }
static WINAPI LONG tt_ChangeDisplaySettingsExA(LPCSTR dev, DEVMODEA *dm, HWND h, DWORD f, void *p)
{
    WCHAR *w = dev ? tt_acp2w(dev, -1) : NULL; DEVMODEW d = { 0 };
    if (dm) { d.dmFields = dm->dmFields; d.dmPelsWidth = dm->dmPelsWidth; d.dmPelsHeight = dm->dmPelsHeight; d.dmBitsPerPel = dm->dmBitsPerPel; d.dmDisplayFrequency = dm->dmDisplayFrequency; }
    LONG r = tt_ChangeDisplaySettingsExW(w, dm ? &d : NULL, h, f, p); free(w); return r;
}
static WINAPI LONG tt_ChangeDisplaySettingsA(DEVMODEA *dm, DWORD f) { return tt_ChangeDisplaySettingsExA(NULL, dm, NULL, f, NULL); }

/* Display devices and the display configuration. Adapter and monitor identity come from
 * src/display.cpp; the IDs and interface paths are the ones setupapi/cfgmgr32 report (src/devenum.cpp). */
typedef struct { DWORD cb; WCHAR DeviceName[32]; WCHAR DeviceString[128]; DWORD StateFlags; WCHAR DeviceID[128]; WCHAR DeviceKey[128]; } DISPLAY_DEVICEW;
static void put_w(WCHAR *dst, int cap, const char *s) { int n = tt_utf8_to_utf16(s, -1, dst, cap); if (n <= 0 || n > cap) dst[cap - 1] = 0; }
static const char kMonitorClass[] = "{4d36e96e-e325-11ce-bfc1-08002be10318}";
static std::string adapter_video_guid(const tt_display_adapter &a)
{
    char b[64];
    snprintf(b, sizeof b, "{%08X-%04X-%04X-%04X-%04X%08X}", a.hash, a.ven, a.dev, 0x5454, a.sven, (unsigned)a.sdev << 16 | a.rev);
    return b;
}
static WINAPI BOOL tt_EnumDisplayDevicesW(LPCWSTR dev, DWORD idx, DISPLAY_DEVICEW *dd, DWORD flags)
{
    if (!dd || dd->cb < offsetof(DISPLAY_DEVICEW, DeviceID)) return FALSE;
    bool full = dd->cb >= sizeof(DISPLAY_DEVICEW);
    char b[256];
    if (dev && *dev) {   /* the monitor attached to a display */
        int mon = device_monitor(dev);
        if (mon < 0 || idx > 0) return FALSE;
        tt_display_mon m;
        tt_display_monitor(mon, &m);
        char *dn = tt_w2u(tt_wl_monitor(mon)->device, -1);
        snprintf(b, sizeof b, "%s\\Monitor0", dn);
        free(dn);
        put_w(dd->DeviceName, 32, b);
        put_w(dd->DeviceString, 128, m.edid_ok ? "Generic PnP Monitor" : "Generic Non-PnP Monitor");
        dd->StateFlags = 3;   /* DISPLAY_DEVICE_ACTIVE | DISPLAY_DEVICE_ATTACHED */
        if (full) {
            std::string id = tt_display_monitor_id(m);
            int drv = tt_devenum_driver_index(id);
            if (flags & 1 /* EDD_GET_DEVICE_INTERFACE_NAME */) put_w(dd->DeviceID, 128, tt_devenum_iface_path(id).c_str());
            else { snprintf(b, sizeof b, "MONITOR\\%s\\%s\\%04d", m.hwid, kMonitorClass, drv); put_w(dd->DeviceID, 128, b); }
            snprintf(b, sizeof b, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Class\\%s\\%04d", kMonitorClass, drv);
            put_w(dd->DeviceKey, 128, b);
        }
        return TRUE;
    }
    if ((int)idx >= tt_wl_monitor_count()) return FALSE;
    tt_display_adapter a;
    tt_display_adapter_info(&a);
    memcpy(dd->DeviceName, tt_wl_monitor((int)idx)->device, 64);
    put_w(dd->DeviceString, 128, a.name);
    dd->StateFlags = 1 /* ATTACHED_TO_DESKTOP */ | (idx == 0 ? 4 /* PRIMARY_DEVICE */ : 0);
    if (full) {
        put_w(dd->DeviceID, 128, tt_display_adapter_hwid(a).c_str());
        snprintf(b, sizeof b, "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\%s\\%04u", adapter_video_guid(a).c_str(), idx);
        put_w(dd->DeviceKey, 128, b);
    }
    return TRUE;
}
static WINAPI BOOL tt_EnumDisplayDevicesA(LPCSTR dev, DWORD idx, void *dd, DWORD f)
{
    struct A { DWORD cb; char DeviceName[32]; char DeviceString[128]; DWORD StateFlags; char DeviceID[128]; char DeviceKey[128]; } *a = (A *)dd;
    if (!a || a->cb < offsetof(A, DeviceID)) return FALSE;
    DISPLAY_DEVICEW w; memset(&w, 0, sizeof w); w.cb = sizeof w;
    WCHAR *d = dev ? tt_acp2w(dev, -1) : NULL;
    BOOL ok = tt_EnumDisplayDevicesW(d, idx, &w, f);
    free(d);
    if (!ok) return FALSE;
    tt_utf16_to_acp(w.DeviceName, -1, a->DeviceName, 32);
    tt_utf16_to_acp(w.DeviceString, -1, a->DeviceString, 128);
    a->StateFlags = w.StateFlags;
    if (a->cb >= sizeof *a) { tt_utf16_to_acp(w.DeviceID, -1, a->DeviceID, 128); tt_utf16_to_acp(w.DeviceKey, -1, a->DeviceKey, 128); }
    return TRUE;
}

/* ---- QueryDisplayConfig: one source and one target per monitor on the D3DKMT adapter (misc.cpp's LUID) ---- */
namespace {
struct DC_LUID { DWORD LowPart; LONG HighPart; };
const DC_LUID dc_luid = { 0x54540001, 0 };
struct DC_RATIONAL { UINT Numerator, Denominator; };
struct DC_PATH {
    struct { DC_LUID adapterId; UINT id, modeInfoIdx, statusFlags; } src;
    struct { DC_LUID adapterId; UINT id, modeInfoIdx, outputTechnology, rotation, scaling; DC_RATIONAL refreshRate; UINT scanLineOrdering; BOOL targetAvailable; UINT statusFlags; } tgt;
    UINT flags;
};
struct DC_SIGNAL {
    uint64_t pixelRate;
    DC_RATIONAL hSyncFreq, vSyncFreq;
    UINT activeW, activeH, totalW, totalH;
    UINT videoStandard, scanLineOrdering;
};
struct DC_MODE {
    UINT infoType, id;
    DC_LUID adapterId;
    union { DC_SIGNAL target; struct { UINT width, height, pixelFormat; LONG x, y; } source; UINT raw[12]; } u;
};
static_assert(sizeof(DC_PATH) == 72 && sizeof(DC_SIGNAL) == 48 && sizeof(DC_MODE) == 64, "wingdi.h DISPLAYCONFIG layouts");
struct DC_HEADER { UINT type, size; DC_LUID adapterId; UINT id; };
enum { QDC_ALL_PATHS = 1, QDC_ONLY_ACTIVE_PATHS = 2, QDC_DATABASE_CURRENT = 4, QDC_VIRTUAL_MODE_AWARE = 0x10 };

bool qdc_flags_ok(UINT f)
{
    UINT base = f & 7;
    if (base != QDC_ALL_PATHS && base != QDC_ONLY_ACTIVE_PATHS && base != QDC_DATABASE_CURRENT) return false;
    return !(f & ~(7u | 0x10 | 0x20 | 0x40));
}
/* the signal of monitor i's current (physical) mode; EDID timings when it runs the preferred mode */
DC_SIGNAL signal_of(int i, int w, int h)
{
    tt_monitor *m = tt_wl_monitor(i);
    tt_display_mon dm;
    tt_display_monitor(i, &dm);
    DC_SIGNAL s;
    memset(&s, 0, sizeof s);
    UINT refresh = m->refresh_mhz ? (UINT)m->refresh_mhz : 60000;
    s.activeW = (UINT)w; s.activeH = (UINT)h;
    if (dm.pref_w == w && dm.pref_h == h && dm.pref_pixel_rate) {
        s.totalW = (UINT)dm.pref_htotal; s.totalH = (UINT)dm.pref_vtotal; s.pixelRate = dm.pref_pixel_rate;
    } else {
        s.totalW = (UINT)w; s.totalH = (UINT)h; s.pixelRate = (uint64_t)w * h * refresh / 1000;
    }
    s.hSyncFreq = { (UINT)s.pixelRate, s.totalW ? s.totalW : 1 };
    s.vSyncFreq = { refresh, 1000 };
    s.videoStandard = 255;   /* D3DKMDT_VSS_OTHER */
    s.scanLineOrdering = 1;  /* progressive */
    return s;
}
}

static WINAPI LONG tt_GetDisplayConfigBufferSizes(UINT f, UINT *np, UINT *nm)
{
    if (!np || !nm) return ERROR_INVALID_PARAMETER;
    *np = 0;
    if (!qdc_flags_ok(f)) return ERROR_INVALID_PARAMETER;
    *np = (UINT)tt_wl_monitor_count();
    *nm = *np * 2;
    return 0;
}
static WINAPI LONG tt_QueryDisplayConfig(UINT f, UINT *np, DC_PATH *pi, UINT *nm, DC_MODE *mi, UINT *topo)
{
    if (!np || !nm || !pi || !mi || !qdc_flags_ok(f)) return ERROR_INVALID_PARAMETER;
    if (!(f & QDC_DATABASE_CURRENT) != !topo) return ERROR_INVALID_PARAMETER;   /* the topology only with QDC_DATABASE_CURRENT */
    if (!*np || !*nm) return ERROR_INVALID_PARAMETER;
    UINT n = (UINT)tt_wl_monitor_count();
    if (*np < n || *nm < 2 * n) return ERROR_INSUFFICIENT_BUFFER;
    bool virt = f & QDC_VIRTUAL_MODE_AWARE;
    bool internal = false;
    for (UINT i = 0; i < n; i++) {
        tt_monitor *m = tt_wl_monitor((int)i);
        tt_display_mon dm;
        tt_display_monitor((int)i, &dm);
        if (dm.otech == 6 || dm.otech == 11 || dm.otech == (int)0x80000000) internal = true;
        RECT r = monitor_rect((int)i);
        DC_PATH *p = &pi[i];
        memset(p, 0, sizeof *p);
        p->src.adapterId = dc_luid; p->src.id = i;
        p->src.modeInfoIdx = virt ? (2 * i) << 16 | 0xffff /* no clone group */ : 2 * i;
        p->src.statusFlags = 1;   /* DISPLAYCONFIG_SOURCE_IN_USE */
        p->tgt.adapterId = dc_luid; p->tgt.id = i;
        p->tgt.modeInfoIdx = virt ? (2 * i + 1) << 16 | 0xffff /* no desktop image mode */ : 2 * i + 1;
        p->tgt.outputTechnology = (UINT)dm.otech;
        p->tgt.rotation = 1; p->tgt.scaling = 1;   /* identity */
        p->tgt.refreshRate = { m->refresh_mhz ? (UINT)m->refresh_mhz : 60000, 1000 };
        p->tgt.scanLineOrdering = 1;
        p->tgt.targetAvailable = TRUE;
        p->tgt.statusFlags = 1;   /* DISPLAYCONFIG_TARGET_IN_USE */
        p->flags = 1 | (virt ? 8 : 0);   /* DISPLAYCONFIG_PATH_ACTIVE | DISPLAYCONFIG_PATH_SUPPORT_VIRTUAL_MODE */
        DC_MODE *s = &mi[2 * i], *t = &mi[2 * i + 1];
        memset(s, 0, sizeof *s); memset(t, 0, sizeof *t);
        s->infoType = 1; s->id = i; s->adapterId = dc_luid;
        s->u.source.width = (UINT)(r.right - r.left); s->u.source.height = (UINT)(r.bottom - r.top);
        s->u.source.pixelFormat = 4;   /* DISPLAYCONFIG_PIXELFORMAT_32BPP */
        s->u.source.x = r.left; s->u.source.y = r.top;
        t->infoType = 2; t->id = i; t->adapterId = dc_luid;
        t->u.target = signal_of((int)i, m->native_w, m->native_h);
    }
    *np = n; *nm = 2 * n;
    if (topo) *topo = n > 1 ? 4 /* EXTEND */ : internal ? 1 /* INTERNAL */ : 8 /* EXTERNAL */;
    return 0;
}
static WINAPI LONG tt_DisplayConfigGetDeviceInfo(DC_HEADER *h)
{
    if (!h || h->size < sizeof *h) return 31;   /* ERROR_GEN_FAILURE */
    static const struct { UINT type, size; } sizes[] = { { 1, 84 }, { 2, 420 }, { 3, 80 }, { 4, 276 }, { 6, 24 }, { 9, 32 }, { 11, 24 } };
    bool known = false;
    for (auto &s : sizes) if (s.type == h->type) { if (s.size != h->size) return ERROR_INVALID_PARAMETER; known = true; }
    if (!known) return ERROR_INVALID_PARAMETER;
    if (h->adapterId.LowPart != dc_luid.LowPart || h->adapterId.HighPart != dc_luid.HighPart) return 31;
    int n = tt_wl_monitor_count();
    if (h->type != 4 && h->id >= (UINT)n) return ERROR_INVALID_PARAMETER;
    uint8_t *body = (uint8_t *)(h + 1);
    tt_display_mon dm;
    if (h->type != 4) tt_display_monitor((int)h->id, &dm);
    switch (h->type) {
    case 1:   /* GET_SOURCE_NAME */
        memcpy(body, tt_wl_monitor((int)h->id)->device, 64);
        return 0;
    case 2: {   /* GET_TARGET_NAME */
        struct T { UINT flags, outputTechnology; USHORT edidManufactureId, edidProductCodeId; UINT connectorInstance; WCHAR friendly[64]; WCHAR path[128]; } *t = (T *)body;
        memset(t, 0, sizeof *t);
        t->flags = (dm.edid_ok ? 4 /* edidIdsValid */ : 0) | (dm.name[0] ? 1 /* friendlyNameFromEdid */ : 0);
        t->outputTechnology = (UINT)dm.otech;
        if (dm.edid_ok) { t->edidManufactureId = dm.mfg_raw; t->edidProductCodeId = dm.product; }
        t->connectorInstance = dm.conn_instance;
        put_w(t->friendly, 64, dm.name);
        put_w(t->path, 128, tt_devenum_iface_path(tt_display_monitor_id(dm)).c_str());
        return 0;
    }
    case 3: {   /* GET_TARGET_PREFERRED_MODE */
        /* the mode's 64-bit pixel rate aligns it to 8 (offset 32 from the header) on Win32 as well */
        struct P { UINT width, height, pad; DC_SIGNAL mode; } __attribute__((packed)) *p = (P *)body;
        tt_monitor *m = tt_wl_monitor((int)h->id);
        int w = dm.pref_w ? dm.pref_w : m->native_w, hh = dm.pref_h ? dm.pref_h : m->native_h;
        p->width = (UINT)w; p->height = (UINT)hh;
        p->mode = signal_of((int)h->id, w, hh);
        return 0;
    }
    case 4: {   /* GET_ADAPTER_NAME */
        tt_display_adapter a;
        tt_display_adapter_info(&a);
        put_w((WCHAR *)body, 128, tt_devenum_iface_path(tt_display_adapter_id(a)).c_str());
        return 0;
    }
    case 6:   /* GET_TARGET_BASE_TYPE */
        *(UINT *)body = (UINT)dm.otech;
        return 0;
    case 9:   /* GET_ADVANCED_COLOR_INFO: SDR, RGB, 8 bits */
        ((UINT *)body)[0] = 0; ((UINT *)body)[1] = 0; ((UINT *)body)[2] = 8;
        return 0;
    case 11:   /* GET_SDR_WHITE_LEVEL: 1000 = 80 nits */
        *(ULONG *)body = 1000;
        return 0;
    }
    return ERROR_INVALID_PARAMETER;
}

/* ------------------------------------------------------------------ DPI & metrics */

/* DPI awareness contexts, as Windows 10 1803+ hands them out: awareness | version << 4 | dpi << 8 |
 * flags (0x6010 unaware, 0x11 | system dpi << 8 system aware, 0x12 / 0x22 per monitor v1 / v2,
 * 0x40006010 unaware GDI-scaled; 0x80000000 marks "the process context" in SetThreadDpiAwarenessContext's
 * result). The pseudo handles DPI_AWARENESS_CONTEXT_* (-1 .. -5) map to these. The process context is
 * set once (API or manifest); a thread may override it, a window keeps the context it was created
 * with, and its window procedure runs in that context.
 * Titania's coordinate space follows the process awareness (proc_dpi_aware), and only once a program
 * asked for it (SetProcessDpiAwareness*, SetProcessDPIAware): an awareness declared only by the
 * manifest is reported (contexts, GetAwarenessFromDpiAwarenessContext) but geometry and every DPI
 * value stay those of an unaware process (96, logical units; system aware contexts carry DPI 96),
 * until DPI coordinate virtualisation exists. A thread whose context differs from the process's gets
 * that context's DPI values (96 throughout while the process is not aware by API), but no per-thread
 * coordinate virtualisation. */
#define DPI_CTX_UNAWARE 0x6010u
#define DPI_CTX_GDISCALED_FLAG 0x40000000u
#define DPI_CTX_PROCESS_FLAG 0x80000000u
#define DPI_CTX_PMV1 0x12u
#define DPI_CTX_PMV2 0x22u
static int proc_dpi_manifest;                 /* 0 not read, 1 reading, 2 done */
static bool proc_dpi_api;                     /* the program made the process aware by API (not the manifest, not unaware) */
static UINT real_system_dpi(void) { UINT d = (UINT)lround(96 * tt_wl_monitor(0)->scale); return d ? d : 96; }
/* the system DPI the process sees: the output's only once it is aware by API (see above) */
static UINT system_dpi(void) { return __atomic_load_n(&proc_dpi_api, __ATOMIC_ACQUIRE) ? real_system_dpi() : 96; }
static uint32_t ctx_system_at(UINT dpi) { return 0x11u | (dpi << 8); }
static uint32_t ctx_system(void) { return ctx_system_at(system_dpi()); }
static uint32_t dpi_ctx_value(HANDLE h)
{
    switch ((intptr_t)h) {
    case -1: return DPI_CTX_UNAWARE;
    case -2: return ctx_system();
    case -3: return DPI_CTX_PMV1;
    case -4: return DPI_CTX_PMV2;
    case -5: return DPI_CTX_UNAWARE | DPI_CTX_GDISCALED_FLAG;
    }
    return (uint32_t)(uintptr_t)h;   /* real contexts are 32-bit values */
}
/* dpi: 0 accepts any system DPI (IsValidDpiAwarenessContext), else only that one */
static bool dpi_ctx_valid(uint32_t c, UINT dpi)
{
    uint32_t flags = c & 0xfffe0000u, ver = (c >> 4) & 0xf, d = (c >> 8) & 0x1ff;
    if (flags & ~(DPI_CTX_PROCESS_FLAG | DPI_CTX_GDISCALED_FLAG)) return false;
    switch (c & 0xf) {
    case 0: return ver == 1 && d == 96;
    case 1: return !(flags & DPI_CTX_GDISCALED_FLAG) && ver == 1 && (!dpi || d == dpi);
    case 2: return !(flags & DPI_CTX_GDISCALED_FLAG) && (ver == 1 || ver == 2) && !d;
    }
    return false;
}
/* the manifest's <dpiAwareness> (Windows 10 1607+, wins) or <dpiAware> sets the process context
 * before the program runs: a later SetProcessDpiAwareness* fails with ERROR_ACCESS_DENIED */
static uint32_t manifest_dpi_ctx(void)
{
    typedef BOOL (WINAPI *qs_t)(DWORD, HANDLE, LPCWSTR, LPCWSTR, LPWSTR, SIZE_T, SIZE_T *);
    qs_t qs = (qs_t)tt_builtin_lookup("kernel32", "QueryActCtxSettingsW");
    if (!qs) return 0;
    WCHAR buf[256]; SIZE_T n;
    DWORD err = tt_get_last_error();
    uint32_t r = 0;
    if (qs(0, NULL, (LPCWSTR)u"http://schemas.microsoft.com/SMI/2016/WindowsSettings", (LPCWSTR)u"dpiAwareness", buf, 255, &n)) {
        /* a comma-separated list: the first value this Windows knows wins */
        static const char *const types[] = { "unaware", "system", "permonitor", "permonitorv2" };
        static const uint32_t ctxs[] = { 0, 0, DPI_CTX_PMV1, DPI_CTX_PMV2 };
        buf[255] = 0;
        char *u = tt_w2u(buf, -1);
        for (char *tok = u; tok && !r; ) {
            char *next = strchr(tok, ',');
            if (next) *next++ = 0;
            while (*tok == ' ' || *tok == '\t' || *tok == '\r' || *tok == '\n') tok++;
            char *e = tok + strcspn(tok, " \t\r\n"); *e = 0;
            for (int i = 0; i < 4 && !r; i++)
                if (!strcasecmp(tok, types[i])) r = i == 0 ? DPI_CTX_UNAWARE : i == 1 ? ctx_system() : ctxs[i];
            tok = next;
        }
        free(u);
    } else if (qs(0, NULL, (LPCWSTR)u"http://schemas.microsoft.com/SMI/2005/WindowsSettings", (LPCWSTR)u"dpiAware", buf, 255, &n)) {
        buf[255] = 0;
        char *u = tt_w2u(buf, -1);
        char *t = u; while (*t == ' ' || *t == '\t' || *t == '\r' || *t == '\n') t++;
        char *e = t + strlen(t); while (e > t && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) *--e = 0;
        if (!strcasecmp(t, "true")) r = ctx_system();
        else if (!strcasecmp(t, "true/pm") || !strcasecmp(t, "per monitor")) r = DPI_CTX_PMV1;
        else r = DPI_CTX_UNAWARE;   /* "false" or anything else: explicitly unaware */
        free(u);
    }
    tt_set_last_error(err);
    return r;
}
static void dpi_init(void)
{
    if (__builtin_expect(__atomic_load_n(&proc_dpi_manifest, __ATOMIC_ACQUIRE) == 2, 1)) return;
    if (!tt_thread_has_teb()) return;   /* the Wayland thread: reading the manifest touches the TEB (last error); a Windows thread does it */
    int zero = 0;
    if (__atomic_compare_exchange_n(&proc_dpi_manifest, &zero, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        uint32_t m = manifest_dpi_ctx(), z = 0;
        if (m) __atomic_compare_exchange_n(&proc_dpi_ctx, &z, m, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
        __atomic_store_n(&proc_dpi_manifest, 2, __ATOMIC_RELEASE);
    } else
        while (__atomic_load_n(&proc_dpi_manifest, __ATOMIC_ACQUIRE) != 2) sched_yield();
}
static uint32_t process_dpi_ctx(void)
{
    dpi_init();
    uint32_t c = __atomic_load_n(&proc_dpi_ctx, __ATOMIC_ACQUIRE);
    return c ? c : DPI_CTX_UNAWARE;
}
static int proc_dpi_aware(void) { return __atomic_load_n(&proc_dpi_api, __ATOMIC_ACQUIRE) ? (int)(process_dpi_ctx() & 0xf) : 0; }
static uint32_t current_dpi_ctx(void) { return thread_dpi_ctx ? thread_dpi_ctx : process_dpi_ctx(); }
/* the program's own choice: from here on geometry and DPI values follow it (system aware contexts
 * carry the output's DPI) */
static BOOL set_process_dpi_ctx(uint32_t c)
{
    if (!dpi_ctx_valid(c, real_system_dpi()) || (c & DPI_CTX_PROCESS_FLAG)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    dpi_init();
    uint32_t z = 0;
    if (!__atomic_compare_exchange_n(&proc_dpi_ctx, &z, c, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    /* aware by API: an unaware context set by API keeps 96 and logical units (bug: any context
     * set by API switched the DPI values to the output's while the geometry stayed logical) */
    if (c & 0xf) __atomic_store_n(&proc_dpi_api, true, __ATOMIC_RELEASE);
    return TRUE;
}
/* the pseudo handle DPI_AWARENESS_CONTEXT_SYSTEM_AWARE as the process sets it: the output's DPI */
static uint32_t dpi_ctx_value_for_process(HANDLE h) { return (intptr_t)h == -2 ? ctx_system_at(real_system_dpi()) : dpi_ctx_value(h); }
/* the DPI a context sees: 96 unaware, the system DPI system aware, 0 per monitor (no fixed DPI) */
static UINT ctx_dpi(uint32_t c) { return (c >> 8) & 0x1ff; }
static UINT monitor_dpi(int i)
{
    if (!__atomic_load_n(&proc_dpi_api, __ATOMIC_ACQUIRE)) return 96;   /* logical units: see above */
    tt_monitor *m = tt_wl_monitor(i < 0 ? 0 : i); UINT d = (UINT)lround(96 * m->scale); return d ? d : 96;
}

/* a window procedure runs in its window's DPI context, and the caller's is back afterwards, whatever
 * the procedure set meanwhile. The process context is known here: creating the window decided it. */
static LRESULT call_proc_in_ctx(tt_window *w, WNDPROC p, HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    uint32_t saved = thread_dpi_ctx, pc = __atomic_load_n(&proc_dpi_ctx, __ATOMIC_RELAXED);
    thread_dpi_ctx = w->dpi_ctx == (pc ? pc : DPI_CTX_UNAWARE) ? 0 : w->dpi_ctx;
    LRESULT r = p(h, m, wp, lp);
    thread_dpi_ctx = saved;
    return r;
}

static WINAPI BOOL tt_SetProcessDpiAwarenessContext(HANDLE c) { return set_process_dpi_ctx(dpi_ctx_value_for_process(c)); }
/* never fails: a process that is aware already stays as it is */
static WINAPI BOOL tt_SetProcessDPIAware(void) { set_process_dpi_ctx(ctx_system_at(real_system_dpi())); return TRUE; }
/* the calling thread's awareness, as on Windows, but only where it applies: a process aware by its
 * manifest alone works in logical units and is told so (programs scale their drawing by this) */
static WINAPI BOOL tt_IsProcessDPIAware(void) { return (current_dpi_ctx() & 0xf) != 0 && __atomic_load_n(&proc_dpi_api, __ATOMIC_ACQUIRE); }
static WINAPI HANDLE tt_GetThreadDpiAwarenessContext(void) { return (HANDLE)(uintptr_t)current_dpi_ctx(); }
static WINAPI HANDLE tt_SetThreadDpiAwarenessContext(HANDLE h)
{
    uint32_t c = dpi_ctx_value(h);
    /* a system aware context with 96 stays valid: one a thread took before the process became aware
     * by API can be restored (bug: SetThreadDpiAwarenessContext(saved 0x6011) failed afterwards) */
    if (!dpi_ctx_valid(c, system_dpi()) && !dpi_ctx_valid(c, 96)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    uint32_t prev = thread_dpi_ctx ? thread_dpi_ctx : (process_dpi_ctx() | DPI_CTX_PROCESS_FLAG);
    thread_dpi_ctx = (c & DPI_CTX_PROCESS_FLAG) ? 0 : c;   /* 0x80000000 | a valid context: back to the process context */
    return (HANDLE)(uintptr_t)prev;
}
static WINAPI HANDLE tt_GetWindowDpiAwarenessContext(HWND h)
{
    if (h == tt_GetDesktopWindow()) return (HANDLE)(uintptr_t)DPI_CTX_PMV1;
    tt_window *w = tt_window_get(h);
    if (w) return (HANDLE)(uintptr_t)w->dpi_ctx;
    tt_xwin_info xi;
    if (foreign(h, &xi)) return (HANDLE)(uintptr_t)DPI_CTX_UNAWARE;   /* another process's window: its context is not shared */
    tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    return NULL;
}
static WINAPI int tt_GetAwarenessFromDpiAwarenessContext(HANDLE h)
{
    uint32_t c = dpi_ctx_value(h);
    return dpi_ctx_valid(c, 0) ? (int)(c & 0xf) : -1 /* DPI_AWARENESS_INVALID */;
}
static WINAPI UINT tt_GetDpiFromDpiAwarenessContext(HANDLE h) { return ctx_dpi(dpi_ctx_value(h)); }
static WINAPI BOOL tt_AreDpiAwarenessContextsEqual(HANDLE a, HANDLE b)
{
    uint32_t x = dpi_ctx_value(a), y = dpi_ctx_value(b);
    if (!x || !y) return FALSE;
    return (x & ~DPI_CTX_PROCESS_FLAG) == (y & ~DPI_CTX_PROCESS_FLAG);
}
static WINAPI BOOL tt_IsValidDpiAwarenessContext(HANDLE h) { return dpi_ctx_valid(dpi_ctx_value(h), 0); }
static WINAPI BOOL tt_SetProcessDpiAwarenessInternal(int awareness)
{
    static const uint32_t ctxs[] = { DPI_CTX_UNAWARE, 0, DPI_CTX_PMV1 };
    if (awareness < 0 || awareness > 2) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_process_dpi_ctx(awareness == 1 ? ctx_system_at(real_system_dpi()) : ctxs[awareness]);
}
/* another process's context is not shared: that process counts as unaware */
static bool own_process(HANDLE p, bool *valid)
{
    *valid = true;
    if (!p || p == (HANDLE)(intptr_t)-1) return true;
    typedef DWORD (WINAPI *gpi_t)(HANDLE);
    gpi_t gpi = (gpi_t)tt_builtin_lookup("kernel32", "GetProcessId");
    DWORD err = tt_get_last_error();
    DWORD pid = gpi ? gpi(p) : 0;
    tt_set_last_error(err);
    if (!pid) { *valid = false; return false; }
    return pid == (DWORD)getpid();
}
static WINAPI BOOL tt_GetProcessDpiAwarenessInternal(HANDLE p, int *awareness)
{
    if (!awareness) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool valid;
    bool own = own_process(p, &valid);
    if (!valid) { *awareness = -1; tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *awareness = own ? (int)(process_dpi_ctx() & 0xf) : 0;
    return TRUE;
}
static WINAPI HANDLE tt_GetDpiAwarenessContextForProcess(HANDLE p)
{
    bool valid;
    bool own = own_process(p, &valid);
    if (!valid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    return (HANDLE)(uintptr_t)(own ? process_dpi_ctx() : DPI_CTX_UNAWARE);
}
static WINAPI UINT tt_GetSystemDpiForProcess(HANDLE p)
{
    bool valid;
    bool own = own_process(p, &valid);
    if (!valid) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return own && (process_dpi_ctx() & 0xf) ? system_dpi() : 96;
}
static WINAPI int tt_GetThreadDpiHostingBehavior(void) { return thread_dpi_hosting; }
static WINAPI int tt_SetThreadDpiHostingBehavior(int v)
{
    if (v != 0 && v != 1) return -1;   /* DPI_HOSTING_BEHAVIOR_INVALID; nothing changes */
    int prev = thread_dpi_hosting;
    thread_dpi_hosting = v;
    return prev;
}
static WINAPI int tt_GetWindowDpiHostingBehavior(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return -1; }
    return w->dpi_hosting;
}
static WINAPI UINT tt_GetDpiForWindow(HWND h)
{
    if (h == tt_GetDesktopWindow()) return system_dpi();
    tt_window *w = tt_window_get(h);
    if (!w) {
        tt_xwin_info xi;
        if (foreign(h, &xi)) return 96;
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0;
    }
    if ((w->dpi_ctx & 0xf) != 2) return ctx_dpi(w->dpi_ctx);
    return monitor_dpi(w->fullscreen ? w->fs_monitor : monitor_from_rect(&w->rect));
}
/* a system aware context answers its own DPI (one with 96 taken before the process became aware stays
 * at 96), per monitor ones the system DPI */
static WINAPI UINT tt_GetDpiForSystem(void)
{
    uint32_t c = current_dpi_ctx();
    return (c & 0xf) == 1 ? ctx_dpi(c) : (c & 0xf) ? system_dpi() : 96;
}
/* MDT_EFFECTIVE_DPI / MDT_ANGULAR_DPI / MDT_RAW_DPI, as the calling thread's context sees them */
static WINAPI BOOL tt_GetDpiForMonitorInternal(HMONITOR h, UINT type, UINT *x, UINT *y)
{
    if (type > 2) { tt_set_last_error(160 /* ERROR_BAD_ARGUMENTS */); return FALSE; }
    if (!x || !y) { tt_set_last_error(487 /* ERROR_INVALID_ADDRESS */); return FALSE; }
    int i = monitor_index(h);
    if (i < 0 || i >= tt_wl_monitor_count()) { tt_set_last_error(1461 /* ERROR_INVALID_MONITOR_HANDLE */); return FALSE; }
    uint32_t c = current_dpi_ctx();
    *x = *y = (c & 0xf) == 2 ? monitor_dpi(i) : (c & 0xf) == 1 ? system_dpi() : 96;
    return TRUE;
}
static WINAPI LONG tt_GetDpiForMonitor(HMONITOR h, int t, UINT *x, UINT *y)
{
    if (tt_GetDpiForMonitorInternal(h, (UINT)t, x, y)) return 0;
    DWORD e = tt_get_last_error();
    return (LONG)(0x80070000u | (e & 0xffff));   /* HRESULT_FROM_WIN32 */
}
/* MulDiv: rounded half away from zero, -1 for a zero divisor */
static int MulDiv_(int a, int b, int c)
{
    if (!c) return -1;
    int64_t p = (int64_t)a * b, d = c;
    if (d < 0) { p = -p; d = -d; }
    return (int)(p >= 0 ? (p + d / 2) / d : -((-p + d / 2) / d));
}
/* points between a window's logical coordinates and the physical pixels of its monitor: with an
 * unaware process the desktop is in the compositor's logical units, aware processes see pixels */
static bool phys_map(HWND h, POINT *pt, bool to_phys)
{
    tt_window *w = tt_window_get(h);
    if (!w || !pt) { tt_set_last_error(w ? ERROR_INVALID_PARAMETER : ERROR_INVALID_WINDOW_HANDLE); return false; }
    RECT r = w->rect;
    if (tt_window *p = tt_window_get(w->parent)) { LONG x, y; client_origin(p, &x, &y); OffsetRect_(&r, x, y); }
    int mi = w->fullscreen ? w->fs_monitor : monitor_from_rect(&r);
    tt_monitor *m = tt_wl_monitor(mi), *p0 = tt_wl_monitor(0);
    double s = proc_dpi_aware() ? 1.0 : m->scale;
    long lx = m->x - p0->x, ly = m->y - p0->y, px = lround(lx * m->scale), py = lround(ly * m->scale);
    auto fwd = [&](LONG x, LONG y, LONG *ox, LONG *oy) {
        if (s == 1.0) { *ox = x; *oy = y; return; }
        *ox = (LONG)(px + lround((x - lx) * s)); *oy = (LONG)(py + lround((y - ly) * s));
    };
    if (to_phys) {
        if (pt->x < r.left || pt->y < r.top || pt->x > r.right || pt->y > r.bottom) return false;
        fwd(pt->x, pt->y, &pt->x, &pt->y);
    } else {
        RECT pr; fwd(r.left, r.top, &pr.left, &pr.top); fwd(r.right, r.bottom, &pr.right, &pr.bottom);
        if (pt->x < pr.left || pt->y < pr.top || pt->x > pr.right || pt->y > pr.bottom) return false;
        if (s != 1.0) { pt->x = (LONG)(lx + lround((pt->x - px) / s)); pt->y = (LONG)(ly + lround((pt->y - py) / s)); }
    }
    return true;
}
static WINAPI BOOL tt_LogicalToPhysicalPointForPerMonitorDPI(HWND h, POINT *pt) { return phys_map(h, pt, true); }
static WINAPI BOOL tt_PhysicalToLogicalPointForPerMonitorDPI(HWND h, POINT *pt) { return phys_map(h, pt, false); }
static WINAPI BOOL tt_LogicalToPhysicalPoint(HWND h, POINT *pt) { return phys_map(h, pt, true); }
static WINAPI BOOL tt_PhysicalToLogicalPoint(HWND h, POINT *pt) { return phys_map(h, pt, false); }
/* DEVICE_SCALE_FACTOR: the nearest of the values Windows uses */
static WINAPI LONG tt_GetScaleFactorForMonitor(HMONITOR h, int *scale)
{
    if (!scale) return (LONG)0x80070057;
    UINT x, y; tt_GetDpiForMonitor(h, 0, &x, &y);
    static const int steps[] = { 100, 120, 125, 140, 150, 160, 175, 180, 200, 225, 250, 300, 350, 400, 450, 500 };
    int want = (int)(x * 100 / 96), best = 100;
    for (int v : steps) if (abs(v - want) < abs(best - want)) best = v;
    *scale = best;
    return 0;
}
static WINAPI LONG tt_SetProcessDpiAwareness(int v)
{
    if (tt_SetProcessDpiAwarenessInternal(v)) return 0;
    return (LONG)(0x80070000u | (tt_get_last_error() & 0xffff));   /* E_INVALIDARG / E_ACCESSDENIED */
}
static WINAPI LONG tt_GetProcessDpiAwareness(HANDLE p, int *v)
{
    if (tt_GetProcessDpiAwarenessInternal(p, v)) return 0;
    return (LONG)(0x80070000u | (tt_get_last_error() & 0xffff));
}
static WINAPI BOOL tt_EnableNonClientDpiScaling(HWND h) { (void)h; return TRUE; }

static WINAPI int tt_GetSystemMetrics(int i)
{
    RECT p = monitor_rect(0);
    switch (i) {
    case 0: return p.right - p.left;                   /* SM_CXSCREEN */
    case 1: return p.bottom - p.top;                   /* SM_CYSCREEN */
    case 2: case 3: return 17;                         /* scrollbars */
    case 4: return 23;                                 /* SM_CYCAPTION */
    case 5: case 6: return 1;                          /* SM_CXBORDER */
    case 7: case 8: return 3;                          /* SM_CXDLGFRAME */
    case 9: case 10: return 17;                        /* SM_CYVTHUMB, SM_CXHTHUMB */
    case 20: case 21: return 17;                       /* SM_CYVSCROLL, SM_CXHSCROLL: arrow buttons */
    case 45: case 46: return 2;                        /* SM_CXEDGE */
    case 51: return 17;                                /* SM_CYSMCAPTION */
    case 54: case 55: return 19;                       /* SM_CXMENUSIZE */
    case 71: case 72: return 15;                       /* SM_CXMENUCHECK */
    case 11: case 12: return 32;                       /* SM_CXICON */
    case 13: case 14: return 32;                       /* SM_CXCURSOR */
    case 15: return 20;                                /* SM_CYMENU */
    case 16: return p.right - p.left;                  /* SM_CXFULLSCREEN */
    case 17: return p.bottom - p.top - 23;
    case 19: return 1;                                 /* SM_MOUSEPRESENT */
    case 23: return 0;                                 /* SM_SWAPBUTTON */
    case 28: case 29: return 1;                        /* SM_CXMIN */
    case 30: case 31: return 23;
    case 32: case 33: return 8;                        /* SM_CXFRAME */
    case 36: case 37: return 4;                        /* double click */
    case 43: return 5;                                 /* SM_CMOUSEBUTTONS */
    case 38: case 39: return 75;                       /* SM_CXICONSPACING */
    case 56: return 8;                                 /* SM_ARRANGE: ARW_HIDE */
    case 57: return 160;                               /* SM_CXMINIMIZED */
    case 58: return 28;
    case 63: return 3;                                 /* SM_NETWORK: present */
    case 68: case 69: return 4;                        /* SM_CXDRAG, SM_CYDRAG (bug: 0, every move was a drag) */
    case 83: case 84: return 1;                        /* SM_CXFOCUSBORDER */
    case 91: return 1;                                 /* SM_MOUSEHORIZONTALWHEELPRESENT */
    case 49: case 50: return 16;                       /* SM_CXSMICON */
    case 59: case 60: return 32767;                    /* SM_CXMAXTRACK */
    case 61: return p.right - p.left;                  /* SM_CXMAXIMIZED */
    case 62: return p.bottom - p.top;
    case 75: return 1;                                 /* SM_MOUSEWHEELPRESENT */
    case 76: case 77: { int mx = 0, my = 0; for (int k = 0; k < tt_wl_monitor_count(); k++) { RECT r = monitor_rect(k); if (r.left < mx) mx = r.left; if (r.top < my) my = r.top; } return i == 76 ? mx : my; }
    case 78: case 79: { int mx = 0, my = 0; for (int k = 0; k < tt_wl_monitor_count(); k++) { RECT r = monitor_rect(k); if (r.right > mx) mx = r.right; if (r.bottom > my) my = r.bottom; } return i == 78 ? mx : my; }
    case 80: return tt_wl_monitor_count();             /* SM_CMONITORS */
    case 81: return 1;                                 /* SM_SAMEDISPLAYFORMAT */
    case 92: return 4;                                 /* SM_CXPADDEDBORDER */
    case 0x1000: return 0;                             /* SM_REMOTESESSION */
    default: return 0;
    }
}
/* the size metrics at another DPI (Windows scales them from their 96 DPI values): captions and the
 * menu bar keep their 1-pixel line, cursors come in 32/48/64, small icons are even */
static int metric_for_dpi(int i, int v96, UINT dpi)
{
    if (dpi == 96) return v96;
    switch (i) {
    case 2: case 3: case 9: case 10: case 11: case 12: case 20: case 21: case 30: case 31: case 32: case 33:
    case 38: case 39: case 45: case 46: case 52: case 53: case 54: case 55: case 71: case 72: case 92:
    case 5: case 6: case 7: case 8:
        return MulDiv_(v96, (int)dpi, 96);           /* scroll bars, icons, frames, buttons, edges, check marks */
    case 4: case 15: case 51:                         /* SM_CYCAPTION, SM_CYMENU, SM_CYSMCAPTION */
        return MulDiv_(v96 - 1, (int)dpi, 96) + 1;
    case 13: case 14: { int c = MulDiv_(32, (int)dpi, 96); return c >= 64 ? 64 : c >= 48 ? 48 : 32; }
    case 49: case 50: return MulDiv_(16, (int)dpi, 96) & ~1;
    }
    return v96;                                       /* screen sizes, counts, flags: no DPI */
}
static WINAPI int tt_GetSystemMetricsForDpi(int i, UINT d) { return metric_for_dpi(i, tt_GetSystemMetrics(i), d); }
typedef struct { LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight; BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet,
                 lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily; WCHAR lfFaceName[32]; } LOGFONTW;
static_assert(sizeof(LOGFONTW) == 92, "LOGFONTW");
/* the system UI font: Segoe UI 9 pt (height -12 at 96 DPI); captions are normal weight on Windows 10 */
static void default_logfont(LOGFONTW *lf, bool caption)
{
    (void)caption;
    memset(lf, 0, sizeof *lf);
    lf->lfHeight = -12; lf->lfWeight = 400; lf->lfCharSet = 1 /* DEFAULT_CHARSET */; lf->lfQuality = 5 /* CLEARTYPE_QUALITY */;
    static const char16_t face[] = u"Segoe UI";
    memcpy(lf->lfFaceName, face, sizeof face);
}
static WINAPI BOOL tt_SystemParametersInfoW(UINT a, UINT b, void *p, UINT f)
{
    (void)b; (void)f;
    switch (a) {
    case 0x30: /* SPI_GETWORKAREA */ *(RECT *)p = monitor_rect(0); return TRUE;
    case 0x0A: /* SPI_GETKEYBOARDSPEED */ *(UINT *)p = 31; return TRUE;
    case 0x16: /* SPI_GETKEYBOARDDELAY */ *(UINT *)p = 1; return TRUE;
    case 0x68: /* SPI_GETWHEELSCROLLLINES */ *(UINT *)p = 3; return TRUE;
    case 0x6C: *(UINT *)p = 3; return TRUE;
    case 0x3A: /* SPI_GETSTICKYKEYS */ case 0x34: /* TOGGLEKEYS */ case 0x32: /* FILTERKEYS */ return TRUE;
    case 0x3B: case 0x35: case 0x33: return TRUE;
    case 0x29: { /* SPI_GETNONCLIENTMETRICS: Windows 10 at 96 DPI */
        if (!p) return FALSE;
        UINT sz = *(UINT *)p;
        if (sz < 4 + 5 * 4 + 92) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        BYTE *o = (BYTE *)p;
        memset(o + 4, 0, sz - 4);
        int *iv = (int *)(o + 4);
        iv[0] = 1; iv[1] = 17; iv[2] = 17; iv[3] = 36; iv[4] = 22;            /* border, scroll w/h, caption w/h */
        default_logfont((LOGFONTW *)(o + 24), true);                             /* lfCaptionFont */
        int *sm = (int *)(o + 24 + 92); sm[0] = 22; sm[1] = 22;                  /* small caption */
        default_logfont((LOGFONTW *)(o + 124), false);                           /* lfSmCaptionFont */
        int *mn = (int *)(o + 216); mn[0] = 19; mn[1] = 19;                      /* menu */
        default_logfont((LOGFONTW *)(o + 224), false);                           /* lfMenuFont */
        default_logfont((LOGFONTW *)(o + 316), false);                           /* lfStatusFont */
        default_logfont((LOGFONTW *)(o + 408), false);                           /* lfMessageFont */
        if (sz >= 504) *(int *)(o + 500) = 4;                                    /* iPaddedBorderWidth */
        return TRUE;
    }
    case 0x1F: /* SPI_GETICONTITLELOGFONT */ if (!p) return FALSE; default_logfont((LOGFONTW *)p, false); return TRUE;
    case 0x2D: { /* SPI_GETICONMETRICS: { cbSize, iHorzSpacing, iVertSpacing, iTitleWrap, LOGFONTW } */
        if (!p) return FALSE;
        int *im = (int *)p; im[1] = 75; im[2] = 75; im[3] = 1;
        default_logfont((LOGFONTW *)(im + 4), false);
        return TRUE;
    }
    case 0x4A: /* SPI_GETFONTSMOOTHING */ if (p) *(BOOL *)p = TRUE; return TRUE;
    case 0x200A: /* SPI_GETFONTSMOOTHINGTYPE */ if (p) *(UINT *)p = 2 /* FE_FONTSMOOTHINGCLEARTYPE */; return TRUE;
    case 0x200C: /* SPI_GETFONTSMOOTHINGCONTRAST */ if (p) *(UINT *)p = 1200; return TRUE;
    case 0x200E: /* SPI_GETFONTSMOOTHINGORIENTATION */ if (p) *(UINT *)p = 1 /* RGB */; return TRUE;
    case 0x42: /* SPI_GETHIGHCONTRAST: { cbSize, dwFlags, lpszDefaultScheme } */ if (p) { ((DWORD *)p)[1] = 0; *(void **)((BYTE *)p + sizeof(void *)) = NULL; } return TRUE;
    case 0x66: /* SPI_GETMOUSEHOVERTIME */ case 0x6A: /* SPI_GETMENUSHOWDELAY */ if (p) *(UINT *)p = 400; return TRUE;
    case 0x62: /* SPI_GETMOUSEHOVERWIDTH */ case 0x64: /* SPI_GETMOUSEHOVERHEIGHT */ if (p) *(UINT *)p = 4; return TRUE;
    case 0x26: /* SPI_GETDRAGFULLWINDOWS */ if (p) *(BOOL *)p = TRUE; return TRUE;
    case 0x1B: /* SPI_GETMENUDROPALIGNMENT */ if (p) *(BOOL *)p = FALSE; return TRUE;
    case 0x1042: case 0x104E: *(BOOL *)p = FALSE; return TRUE;
    default: return TRUE;
    }
}
/* the ANSI form differs where LOGFONTs are embedded (LOGFONTA is 60 bytes) */
static void logfont_w2a(const BYTE *w, BYTE *a)
{
    memcpy(a, w, 28);
    char *u = tt_w2acp((const WCHAR *)(w + 28), -1);   /* LOGFONTA's face name: the ANSI code page */
    memset(a + 28, 0, 32); snprintf((char *)a + 28, 32, "%s", u); free(u);
}
static WINAPI BOOL tt_SystemParametersInfoA(UINT a, UINT b, void *p, UINT f)
{
    if (a == 0x29 && p) {   /* NONCLIENTMETRICSA: 5 ints, LOGFONTA, 2 ints, LOGFONTA, 2 ints, 3 LOGFONTA, padded border */
        BYTE w[504]; *(UINT *)w = 504;
        tt_SystemParametersInfoW(a, b, w, f);
        BYTE *o = (BYTE *)p; UINT sz = *(UINT *)o;
        if (sz < 344) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        memset(o + 4, 0, sz - 4);
        memcpy(o + 4, w + 4, 20); logfont_w2a(w + 24, o + 24);
        memcpy(o + 84, w + 116, 8); logfont_w2a(w + 124, o + 92);
        memcpy(o + 152, w + 216, 8); logfont_w2a(w + 224, o + 160); logfont_w2a(w + 316, o + 220); logfont_w2a(w + 408, o + 280);
        if (sz >= 344) *(int *)(o + 340) = 4;
        return TRUE;
    }
    if (a == 0x1F && p) { BYTE w[92]; tt_SystemParametersInfoW(a, b, w, f); logfont_w2a(w, (BYTE *)p); return TRUE; }
    if (a == 0x2D && p) { BYTE w[108]; *(UINT *)w = 108; tt_SystemParametersInfoW(a, b, w, f); memcpy((BYTE *)p + 4, w + 4, 12); logfont_w2a(w + 16, (BYTE *)p + 16); return TRUE; }
    return tt_SystemParametersInfoW(a, b, p, f);
}
/* only the three DPI-dependent queries; their sizes and font heights scale from 96 DPI */
static WINAPI BOOL tt_SystemParametersInfoForDpi(UINT a, UINT b, void *p, UINT f, UINT d)
{
    auto sc = [d](int *v) { *v = MulDiv_(*v, (int)d, 96); };
    switch (a) {
    case 0x1F:   /* SPI_GETICONTITLELOGFONT */
        if (!p || !tt_SystemParametersInfoW(a, b, p, f)) return FALSE;
        sc((int *)p);
        return TRUE;
    case 0x29: {   /* SPI_GETNONCLIENTMETRICS */
        if (!p || !tt_SystemParametersInfoW(a, b, p, f)) return FALSE;
        BYTE *o = (BYTE *)p; UINT sz = *(UINT *)o;
        for (int k = 0; k < 5; k++) sc((int *)(o + 4) + k);   /* border, scroll w/h, caption w/h */
        sc((int *)(o + 24));                                   /* lfCaptionFont.lfHeight */
        sc((int *)(o + 116)); sc((int *)(o + 120));            /* small caption w/h */
        sc((int *)(o + 124));
        sc((int *)(o + 216)); sc((int *)(o + 220));            /* menu w/h */
        sc((int *)(o + 224)); sc((int *)(o + 316)); sc((int *)(o + 408));
        if (sz >= 504) sc((int *)(o + 500));                   /* iPaddedBorderWidth */
        return TRUE;
    }
    case 0x2D: {   /* SPI_GETICONMETRICS */
        if (!p || *(UINT *)p != 108) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt_SystemParametersInfoW(a, b, p, f)) return FALSE;
        int *im = (int *)p; sc(im + 1); sc(im + 2); sc(im + 4);   /* spacing, lfFont.lfHeight (iTitleWrap is a flag) */
        return TRUE;
    }
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

/* ------------------------------------------------------------------ misc user32 */

/* The message box policy, one switch for every box (MessageBox, SHMessageBoxCheck, ...):
 * TITANIA_MSGBOX=auto (the process environment or the host's) answers without showing anything (the box is logged; the test runner sets it),
 * TITANIA_MSGBOX=dialog shows it; unset: auto when there is no compositor (headless windows nobody
 * could click), a real box otherwise. */
bool tt_msgbox_auto(void)
{
    /* the process environment (a program or test may set it for its children), else the host's: the block has no
     * TITANIA_* host setting (process.cpp) */
    char *k = tt_env_get("TITANIA_MSGBOX");
    if (!k) if (const char *h = getenv("TITANIA_MSGBOX")) k = strdup(h);
    int v = !k ? -1 : !strcmp(k, "auto") ? 1 : !strcmp(k, "dialog") ? 0 : -1;
    free(k);
    return v >= 0 ? v == 1 : !tt_wl_available();
}
static WINAPI BOOL tt_MessageBeep(UINT t) { (void)t; return TRUE; }
/* the session's user atom table (atom.cpp): the same value in every process, shared with
 * RegisterClipboardFormat, separate from the global atom table */
static WINAPI UINT tt_RegisterWindowMessageW(LPCWSTR n)
{
    if (!n || ((uintptr_t)n >= 0x10000 && !*n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return tt_user_atom_add(n);
}
static WINAPI UINT tt_RegisterWindowMessageA(LPCSTR n)
{
    if (!n || ((uintptr_t)n >= 0x10000 && !*n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if ((uintptr_t)n < 0x10000) return tt_user_atom_add((LPCWSTR)n);
    WCHAR *w = tt_acp2w(n, -1); UINT r = tt_RegisterWindowMessageW(w); free(w); return r;
}
static WINAPI HANDLE tt_RegisterPowerSettingNotification(HANDLE r, const void *g, DWORD f) { (void)r; (void)g; (void)f; return (HANDLE)(uintptr_t)0x4D01; }
static WINAPI BOOL tt_UnregisterPowerSettingNotification(HANDLE h) { (void)h; return TRUE; }
static WINAPI BOOL tt_RegisterTouchWindow(HWND h, ULONG f) { (void)h; (void)f; return TRUE; }
static WINAPI BOOL tt_AllowSetForegroundWindow(DWORD p) { (void)p; return TRUE; }
static WINAPI BOOL tt_LockSetForegroundWindow(UINT c) { (void)c; return TRUE; }
/* Window stations and desktops: one interactive station "WinSta0" with the desktop "Default";
 * sandboxes create others, which exist as names only (all windows stay on the Wayland session).
 * Handles are small pseudo values: 0x4E00 + index. */
namespace {
struct user_object { char name[96]; bool desktop; bool used; };
user_object user_objects[64] = { { "WinSta0", false, true }, { "Default", true, true } };
pthread_mutex_t user_objects_lock = PTHREAD_MUTEX_INITIALIZER;
HANDLE process_winsta = (HANDLE)(uintptr_t)0x4E00;
thread_local HANDLE thread_desktop;
user_object *user_obj(HANDLE h) { uintptr_t i = (uintptr_t)h - 0x4E00; return (uintptr_t)h >= 0x4E00 && i < 64 && user_objects[i].used ? &user_objects[i] : NULL; }
HANDLE user_obj_open(const WCHAR *wname, bool desktop, bool create)
{
    char *n = wname ? tt_w2u(wname, -1) : strdup(desktop ? "Default" : "WinSta0");
    tt::ScopedLock l(user_objects_lock);
    int free_slot = -1;
    for (int i = 0; i < 64; i++) {
        if (user_objects[i].used && user_objects[i].desktop == desktop && !strcasecmp(user_objects[i].name, n)) { free(n); return (HANDLE)(uintptr_t)(0x4E00 + i); }
        if (!user_objects[i].used && free_slot < 0) free_slot = i;
    }
    if (!create || free_slot < 0) { free(n); tt_set_last_error(create ? 8 /* ERROR_NOT_ENOUGH_MEMORY */ : 2 /* ERROR_FILE_NOT_FOUND */); return NULL; }
    snprintf(user_objects[free_slot].name, sizeof user_objects[free_slot].name, "%s", n);
    user_objects[free_slot].desktop = desktop; user_objects[free_slot].used = true;
    free(n);
    return (HANDLE)(uintptr_t)(0x4E00 + free_slot);
}
}
static WINAPI HANDLE tt_GetProcessWindowStation(void) { return process_winsta; }
static WINAPI BOOL tt_SetProcessWindowStation(HANDLE h) { if (!user_obj(h) || user_obj(h)->desktop) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; } process_winsta = h; return TRUE; }
static WINAPI HANDLE tt_GetThreadDesktop(DWORD t) { (void)t; return thread_desktop ? thread_desktop : (HANDLE)(uintptr_t)0x4E01; }
static WINAPI BOOL tt_SetThreadDesktop(HANDLE h) { if (!user_obj(h) || !user_obj(h)->desktop) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; } thread_desktop = h; return TRUE; }
static WINAPI HANDLE tt_CreateWindowStationW(const WCHAR *name, DWORD flags, DWORD access, void *sa) { (void)flags; (void)access; (void)sa; return user_obj_open(name, false, true); }
static WINAPI HANDLE tt_OpenWindowStationW(const WCHAR *name, BOOL inherit, DWORD access) { (void)inherit; (void)access; return user_obj_open(name, false, false); }
static WINAPI HANDLE tt_CreateDesktopW(const WCHAR *name, const WCHAR *dev, void *mode, DWORD flags, DWORD access, void *sa) { (void)dev; (void)mode; (void)flags; (void)access; (void)sa; return user_obj_open(name, true, true); }
static WINAPI HANDLE tt_OpenDesktopW(const WCHAR *name, DWORD flags, BOOL inherit, DWORD access) { (void)flags; (void)inherit; (void)access; return user_obj_open(name, true, false); }
static WINAPI HANDLE tt_OpenInputDesktop(DWORD flags, BOOL inherit, DWORD access) { (void)flags; (void)inherit; (void)access; return (HANDLE)(uintptr_t)0x4E01; }
static WINAPI BOOL tt_SwitchDesktop(HANDLE h) { return user_obj(h) != NULL; }
/* the built-in pair stays; created objects are released by name lifetime (never reused while named) */
static WINAPI BOOL tt_CloseWindowStation(HANDLE h) { if (!user_obj(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; } return TRUE; }
static WINAPI BOOL tt_CloseDesktop(HANDLE h) { if (!user_obj(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; } return TRUE; }
typedef BOOL (WINAPI *name_enum_w)(WCHAR *, LPARAM);
static BOOL enum_user_objects(bool desktop, name_enum_w cb, LPARAM lp)
{
    for (int i = 0; i < 64; i++) {
        user_object o;
        { tt::ScopedLock l(user_objects_lock); o = user_objects[i]; }
        if (!o.used || o.desktop != desktop) continue;
        WCHAR *w = tt_u2w(o.name, -1); BOOL go = cb(w, lp); free(w);
        if (!go) return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_EnumWindowStationsW(name_enum_w cb, LPARAM lp) { return cb ? enum_user_objects(false, cb, lp) : FALSE; }
static WINAPI BOOL tt_EnumDesktopsW(HANDLE ws, name_enum_w cb, LPARAM lp) { (void)ws; return cb ? enum_user_objects(true, cb, lp) : FALSE; }
/* UOI_FLAGS 1, UOI_NAME 2, UOI_TYPE 3, UOI_USER_SID 4, UOI_HEAPSIZE 5, UOI_IO 6 */
static WINAPI BOOL tt_GetUserObjectInformationW(HANDLE h, int index, void *buf, DWORD len, DWORD *needed)
{
    user_object *o = user_obj(h);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    BYTE tmp[256]; DWORD n = 0;
    switch (index) {
    case 1: { DWORD f[3] = { FALSE, FALSE, o->desktop ? 0u : 1u /* WSF_VISIBLE */ }; memcpy(tmp, f, 12); n = 12; break; }
    case 2: case 3: {
        const char *s = index == 2 ? o->name : o->desktop ? "Desktop" : "WindowStation";
        WCHAR *w = tt_u2w(s, -1); n = (DWORD)(tt_wcslen(w) + 1) * 2; memcpy(tmp, w, n < sizeof tmp ? n : sizeof tmp); free(w);
        break;
    }
    case 4: n = 0; break;   /* no logon SID is attached */
    case 5: *(DWORD *)tmp = 3072; n = 4; break;
    case 6: *(DWORD *)tmp = o->desktop && (uintptr_t)h == 0x4E01; n = 4; break;
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (needed) *needed = n;
    if (len < n || (n && !buf)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (n) memcpy(buf, tmp, n);
    return TRUE;
}
static WINAPI BOOL tt_GetUserObjectInformationA(HANDLE h, int index, void *buf, DWORD len, DWORD *needed)
{
    if (index != 2 && index != 3) return tt_GetUserObjectInformationW(h, index, buf, len, needed);
    WCHAR w[128]; DWORD wn = 0;
    if (!tt_GetUserObjectInformationW(h, index, w, sizeof w, &wn)) return FALSE;
    char *a = tt_w2acp(w, -1); DWORD n = (DWORD)strlen(a) + 1;
    if (needed) *needed = n;
    BOOL ok = buf && len >= n;
    if (ok) memcpy(buf, a, n); else tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
    free(a);
    return ok;
}
static WINAPI BOOL tt_SetUserObjectInformationW(HANDLE h, int index, void *buf, DWORD len) { (void)index; (void)buf; (void)len; return user_obj(h) != NULL; }
static WINAPI BOOL tt_GetUserObjectSecurity(HANDLE h, DWORD *what, void *sd, DWORD len, DWORD *needed)
{
    (void)what;
    if (!user_obj(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    /* an absolute descriptor without owner or DACL: unrestricted */
    const DWORD sz = TT_64 ? 40 : 20;   /* SECURITY_DESCRIPTOR: revision, control, 4 pointers */
    if (needed) *needed = sz;
    if (!sd || len < sz) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memset(sd, 0, sz); ((BYTE *)sd)[0] = 1;
    return TRUE;
}
static WINAPI BOOL tt_SetUserObjectSecurity(HANDLE h, DWORD *what, void *sd) { (void)what; (void)sd; return user_obj(h) != NULL; }
TT_EXPORTS("user32", user32_winsta,
    TT_X(SetProcessWindowStation), TT_X(SetThreadDesktop), TT_X(CreateWindowStationW), TT_X(OpenWindowStationW), TT_X(CreateDesktopW),
    TT_X(OpenDesktopW), TT_X(OpenInputDesktop), TT_X(SwitchDesktop), TT_X(CloseWindowStation), TT_X(CloseDesktop),
    TT_X(EnumWindowStationsW), TT_X(EnumDesktopsW), TT_X(GetUserObjectInformationA), TT_X(SetUserObjectInformationW),
    TT_X(GetUserObjectSecurity), TT_X(SetUserObjectSecurity))
static WINAPI BOOL tt_IsHungAppWindow(HWND h) { (void)h; return FALSE; }
static WINAPI DWORD tt_WaitForInputIdle(HANDLE p, DWORD ms) { (void)p; (void)ms; return 0; }
/* LASTINPUTINFO { cbSize, dwTime }; bug: dwTime was the time of the call. A NULL pointer fails here (Windows faults) */
static WINAPI BOOL tt_GetLastInputInfo(DWORD *li)
{
    if (!li || li[0] != 8) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint64_t last = __atomic_load_n(last_input_word(), __ATOMIC_RELAXED);   /* on GetTickCount's clock: */
    li[1] = (DWORD)((last * 10000 + tt_tick_offset_100ns + (uint64_t)((int64_t)__atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED) * 10000)) / 10000);
    return TRUE;
}
static WINAPI BOOL tt_ChangeWindowMessageFilter(UINT m, DWORD f) { (void)m; (void)f; return TRUE; }
static WINAPI BOOL tt_ChangeWindowMessageFilterEx(HWND h, UINT m, DWORD a, void *s) { (void)h; (void)m; (void)a; (void)s; return TRUE; }
/* Window properties. A name is a string (compared case-insensitively, like the atom table) or an
 * atom from MAKEINTATOM (a "pointer" below 0x10000). UI toolkits keep per-window state here:
 * AccessKit (Godot's accessibility layer) finds its subclass data with GetPropW. */
struct tt_prop { tt_prop *next; uintptr_t atom; WCHAR *name; HANDLE data; };
static pthread_mutex_t prop_lock = PTHREAD_MUTEX_INITIALIZER;
static bool prop_is_atom(LPCWSTR n) { return (uintptr_t)n < 0x10000; }
static bool prop_match(const tt_prop *p, LPCWSTR n)
{
    if (prop_is_atom(n)) return !p->name && p->atom == (uintptr_t)n;
    if (!p->name) return false;
    const WCHAR *a = p->name, *b = n;
    for (; *a && *b; a++, b++) if (towlower(*a) != towlower(*b)) return false;
    return *a == *b;
}
static tt_prop **prop_find(tt_window *w, LPCWSTR n)
{
    tt_prop **pp = &w->props;
    while (*pp && !prop_match(*pp, n)) pp = &(*pp)->next;
    return pp;
}
static WINAPI BOOL tt_SetPropW(HWND h, LPCWSTR n, HANDLE d)
{
    tt_window *w = tt_window_get(h);
    if (!w || !n) { tt_set_last_error(w ? ERROR_INVALID_PARAMETER : ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    tt::ScopedLock l(prop_lock);
    tt_prop **pp = prop_find(w, n);
    if (!*pp) {
        tt_prop *p = (tt_prop *)calloc(1, sizeof *p);
        if (prop_is_atom(n)) p->atom = (uintptr_t)n;
        else { size_t len = tt_wcslen(n); p->name = (WCHAR *)malloc((len + 1) * 2); memcpy(p->name, n, (len + 1) * 2); }
        p->next = w->props; w->props = p; pp = &w->props;
    }
    (*pp)->data = d;
    return TRUE;
}
static WINAPI HANDLE tt_GetPropW(HWND h, LPCWSTR n)
{
    tt_window *w = tt_window_get(h);
    if (!w || !n) return NULL;
    tt::ScopedLock l(prop_lock);
    tt_prop *p = *prop_find(w, n);
    return p ? p->data : NULL;
}
static WINAPI HANDLE tt_RemovePropW(HWND h, LPCWSTR n)
{
    tt_window *w = tt_window_get(h);
    if (!w || !n) return NULL;
    tt::ScopedLock l(prop_lock);
    tt_prop **pp = prop_find(w, n), *p = *pp;
    if (!p) return NULL;
    HANDLE d = p->data;
    *pp = p->next; free(p->name); free(p);
    return d;
}
static void props_free(tt_window *w)
{
    tt::ScopedLock l(prop_lock);
    for (tt_prop *p = w->props, *n; p; p = n) { n = p->next; free(p->name); free(p); }
    w->props = NULL;
}
static WINAPI BOOL tt_SetPropA(HWND h, LPCSTR n, HANDLE d)
{
    if (!n || (uintptr_t)n < 0x10000) return tt_SetPropW(h, (LPCWSTR)n, d);
    WCHAR *w = tt_acp2w(n, -1); BOOL r = tt_SetPropW(h, w, d); free(w); return r;
}
static WINAPI HANDLE tt_GetPropA(HWND h, LPCSTR n)
{
    if (!n || (uintptr_t)n < 0x10000) return tt_GetPropW(h, (LPCWSTR)n);
    WCHAR *w = tt_acp2w(n, -1); HANDLE r = tt_GetPropW(h, w); free(w); return r;
}
static WINAPI HANDLE tt_RemovePropA(HWND h, LPCSTR n)
{
    if (!n || (uintptr_t)n < 0x10000) return tt_RemovePropW(h, (LPCWSTR)n);
    WCHAR *w = tt_acp2w(n, -1); HANDLE r = tt_RemovePropW(h, w); free(w); return r;
}
static WINAPI BOOL tt_GetWindowInfo(HWND h, void *wi)
{
    tt_window *w = tt_window_get(h); if (!w) return FALSE;
    uint8_t *b = ((uint8_t*)wi); RECT cr; LONG ox, oy; client_origin(w, &ox, &oy);
    memcpy(b + 4, &w->rect, 16);
    cr = (RECT){ ox, oy, ox + w->client.right - w->client.left, oy + w->client.bottom - w->client.top }; memcpy(b + 20, &cr, 16);
    *(DWORD *)(b + 36) = w->style; *(DWORD *)(b + 40) = w->exstyle; *(DWORD *)(b + 44) = active_hwnd == h;
    return TRUE;
}
static WINAPI BOOL tt_GetTitleBarInfo(HWND h, void *ti) { (void)h; memset((uint8_t *)ti + 4, 0, 40); return TRUE; }
/* hit-testing: window rects are screen coordinates for top-level windows and parent-client ones for children */
static bool pt_in(const RECT &r, POINT p) { return p.x >= r.left && p.x < r.right && p.y >= r.top && p.y < r.bottom; }
/* p (in the coordinates of c's rect) is on window c: inside its rect and its window region (SetWindowRgn) */
pthread_mutex_t tt_wrgn_lock = PTHREAD_MUTEX_INITIALIZER;   /* w->wrgn: replaced by SetWindowRgn while other threads hit-test */
static bool on_window(tt_window *c, POINT p)
{
    if (!pt_in(c->rect, p)) return false;
    if (!__atomic_load_n(&c->wrgn, __ATOMIC_RELAXED)) return true;
    pthread_mutex_lock(&tt_wrgn_lock);
    bool in = !c->wrgn || pixman_region32_contains_point(c->wrgn, p.x - c->rect.left, p.y - c->rect.top, nullptr);
    pthread_mutex_unlock(&tt_wrgn_lock);
    return in;
}
static bool is_groupbox(tt_window *w)
{
    static const WCHAR button[] = { 'B', 'u', 't', 't', 'o', 'n', 0 };
    return w->cls && !wcscmp_ci(w->cls->name, button) && (w->style & 0xF) == 7 /* BS_GROUPBOX */;
}
static HWND child_from_point(HWND parent, POINT pt, UINT flags, bool real)
{
    tt_window *p = tt_window_get(parent);
    if (!p) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    RECT cr = { 0, 0, p->client.right - p->client.left, p->client.bottom - p->client.top };
    if (!pt_in(cr, pt)) return NULL;
    std::vector<HWND> kids;
    pthread_mutex_lock(&win_lock); sorted_children(parent, kids); pthread_mutex_unlock(&win_lock);
    for (HWND k : kids) {
        tt_window *c = tt_window_get(k);
        if (!c) continue;
        if ((flags & 1 /* CWP_SKIPINVISIBLE */) && !c->visible) continue;
        if ((flags & 2 /* CWP_SKIPDISABLED */) && !c->enabled) continue;
        if ((flags & 4 /* CWP_SKIPTRANSPARENT */) && (c->exstyle & 0x20 /* WS_EX_TRANSPARENT */)) continue;
        if (real && is_groupbox(c)) continue;
        if (on_window(c, pt)) return k;
    }
    return parent;
}
static HWND window_from_point(POINT pt)
{
    tt_window *w = topmost_child(NULL, [&](tt_window *c) {
        return c->visible && !c->minimized && on_window(c, pt) &&
               !((c->exstyle & 0x20 /* WS_EX_TRANSPARENT */) && (c->exstyle & 0x80000 /* WS_EX_LAYERED */));   /* click-through */
    });
    if (!w) return NULL;
    for (int depth = 0; depth < 64; depth++) {             /* the deepest visible, enabled child under the point */
        LONG ox, oy; client_origin(w, &ox, &oy);
        POINT cp = { pt.x - ox, pt.y - oy };
        tt_window *next = topmost_child(w->hwnd, [&](tt_window *c) { return c->visible && on_window(c, cp); });
        if (!next || !next->enabled) break;
        w = next;
    }
    return w->hwnd;
}
static WINAPI HWND tt_WindowFromPoint(POINT p) { return window_from_point(p); }
/* the deepest visible, enabled descendant of w (or w) whose client area holds pt (screen coordinates) */
static tt_window *deepest_child(tt_window *w, POINT pt)
{
    tt_window *cur = w;
    for (int depth = 0; depth < 64; depth++) {
        LONG ox, oy; client_origin(cur, &ox, &oy);
        POINT cp = { pt.x - ox, pt.y - oy };
        if (cp.x < 0 || cp.y < 0 || cp.x >= cur->client.right - cur->client.left || cp.y >= cur->client.bottom - cur->client.top) break;
        tt_window *next = topmost_child(cur->hwnd, [&](tt_window *c) { return c->visible && on_window(c, cp); });
        if (!next || !next->enabled) break;
        cur = next;
    }
    return cur;
}
/* the window under a surface point of top that takes dropped files: the deepest window there, or
 * the nearest ancestor with WS_EX_ACCEPTFILES (DragAcceptFiles) */
HWND tt_user_drop_target(tt_window *top, double sx, double sy)
{
    if (!top) return NULL;
    RECT sr; tt_window_surface_rect(top, &sr);
    POINT pt = { sr.left + (LONG)sx, sr.top + (LONG)sy };
    for (tt_window *w = deepest_child(top, pt); w; w = (tt_is_child(w)) ? tt_window_get(w->parent) : NULL)
        if (w->exstyle & 0x10 /* WS_EX_ACCEPTFILES */) return w->hwnd;
    return NULL;
}
/* the deepest window at a surface point of top (OLE drop targets) */
HWND tt_user_window_at(tt_window *top, double sx, double sy, POINT *screen)
{
    if (!top) return NULL;
    RECT sr; tt_window_surface_rect(top, &sr);
    POINT pt = { sr.left + (LONG)sx, sr.top + (LONG)sy };
    if (screen) *screen = pt;
    tt_window *w = deepest_child(top, pt);
    return w ? w->hwnd : top->hwnd;
}
/* ------------------------------------------------------------------ children embedded across processes (xembed.cpp, xwindow.cpp) */
/* the window under which w sits in another process's window: its topmost local ancestor whose parent is
 * another process's (w itself possibly), NULL when w is not embedded */
static HWND embed_root(tt_window *w)
{
    for (int d = 0; w && d < 64; d++) {
        if (!tt_is_child(w) || !w->parent) return NULL;
        tt_window *p = tt_window_get(w->parent);
        if (!p) return w->parent != HWND_MESSAGE && tt_xembed_host(w->hwnd) ? w->hwnd : NULL;
        w = p;
    }
    return NULL;
}
/* the child's side: its place relative to the parent's client area and its visibility go to the
 * parent's process (a parent of our own or none: the channel closes) */
static void embed_sync(tt_window *w)
{
    if (!w) return;
    bool foreign_parent = tt_is_child(w) && w->parent && w->parent != HWND_MESSAGE && !w->destroyed && !tt_window_get(w->parent) && tt_xwin_owner(w->parent, NULL);
    if (!foreign_parent && !tt_xembed_host(w->hwnd)) return;
    tt_xembed_update(w->hwnd, foreign_parent ? w->parent : NULL, w->rect, w->visible && !w->no_redraw);
}
HWND tt_user_embed_root(HWND h)
{
    tt::ScopedLock l(win_lock);
    tt_window *w = tt_window_get(h);
    return w && !w->destroyed ? embed_root(w) : NULL;
}
/* E's process (topic 107): where h's client area is inside root (our embedded window), for the process
 * that composes root and children of other processes under h */
bool tt_user_sub_geometry(HWND h, HWND root, RECT *client, RECT *clip, bool *visible)
{
    tt::ScopedLock l(win_lock);
    tt_window *w = tt_window_get(h), *r = tt_window_get(root);
    if (!w || !r || w->destroyed || r->destroyed || embed_root(w) != root) return false;
    LONG rx, ry; client_origin(r, &rx, &ry);
    rx -= r->client.left; ry -= r->client.top;   /* root's window origin */
    LONG cx, cy; client_origin(w, &cx, &cy);
    *client = { cx - rx, cy - ry, cx - rx + (LONG)client_w(w), cy - ry + (LONG)client_h(w) };
    *clip = *client;
    *visible = true;
    for (tt_window *a = w; a; a = a == r ? NULL : tt_window_get(a->parent)) {
        if (a != r && (!a->visible || a->no_redraw)) *visible = false;
        LONG ax, ay; client_origin(a, &ax, &ay);
        ax -= rx; ay -= ry;
        clip->left = std::max(clip->left, ax); clip->top = std::max(clip->top, ay);
        clip->right = std::min(clip->right, ax + (LONG)client_w(a)); clip->bottom = std::min(clip->bottom, ay + (LONG)client_h(a));
    }
    if (clip->right < clip->left) clip->right = clip->left;
    if (clip->bottom < clip->top) clip->bottom = clip->top;
    return true;
}
/* A window that becomes a child of another process's window (SetParent or a WS_CHILD style across
 * processes: Chromium makes its browser window a top-level one and re-parents it into the WebView2 host)
 * has no surface of its own any more: it is composed by the parent's process (embed_sync). Bug: it kept
 * its xdg_toplevel; ShowWindow mapped it as a window of its own (a black rectangle over the host) and its
 * GDI frames went there instead of to the host. Made a top-level window again, it gets a surface again.
 * The surface goes as in destroy_window (review 107 M4): its EGL surface first (the pixel format stays), the
 * pointer's window. A Vulkan surface made on it uses the Wayland surface: then it stays, unmapped (the
 * swapchain on it presents to nothing; a swapchain made after the re-parent goes to the host). */
static void sync_toplevel(tt_window *w)
{
    if (!w || w->destroyed || w->overlay || w->wl_popup || w->message_only) return;
    bool foreign = w->parent && w->parent != HWND_MESSAGE && !tt_window_get(w->parent) && tt_xwin_owner(w->parent, NULL);
    bool embedded = tt_is_child(w) && foreign;
    if (embedded && w->wl) {
        extern bool tt_vk_window_has_wayland_surface(HWND);
        if (tt_vk_window_has_wayland_surface(w->hwnd)) {
            TT_TRACE("window %p: embedded in another process's window, its surface (a Vulkan surface's) unmapped\n", w->hwnd);
            tt_wl_show(w->wl, false);
            w->wl_parked = true;   /* and stays unmapped across ShowWindow (review 107 R-L4: the black toplevel came back) */
            return;
        }
        TT_TRACE("window %p: embedded in another process's window, its own surface goes\n", w->hwnd);
        { extern void tt_gl_window_destroyed(HWND, bool); tt_gl_window_destroyed(w->hwnd, true); }
        tt_wlhints_destroyed(w);
        tt_wl_destroy(w->wl);
        w->wl = NULL;
        w->wl_parked = false;   /* (a surface made later is shown and hidden again: review 107 R2-L3) */
        if (wl_focus_hwnd == w->hwnd) __atomic_store_n(&wl_focus_hwnd, (HWND)NULL, __ATOMIC_RELAXED);
        if (pointer_window == w) pointer_window = NULL;   /* no leave event comes for the surface that went */
    } else if (!embedded && w->wl && w->wl_parked && (!w->parent || foreign)) {   /* a top-level window again: its kept surface maps again
                                                                                  * (not under a window of its own process: stays parked, R2-L4) */
        w->wl_parked = false;
        if (w->visible) { sync_backend(w); tt_wlhints_before_show(w); tt_wl_show(w->wl, true); }
    } else if (!embedded && !w->wl && (!w->parent || foreign) && tt_wl_available()) {
        /* review 107 L1: a top-level window again, also with WS_CHILD left set (SetParent(h, NULL): the desktop's
         * child), or a non-child window under another process's window */
        w->wl = tt_wl_create_toplevel(w);
        if (w->wl && w->visible) { sync_backend(w); tt_wlhints_before_show(w); tt_wl_show(w->wl, true); }
    }
}
/* the parent's side (any thread): where the embedded child goes on the toplevel's surface */
bool tt_user_embed_geometry(HWND parent, RECT rel, bool visible, HWND *top, RECT *pos, RECT *vis, POINT *origin, bool *input)
{
    tt::ScopedLock l(win_lock);
    tt_window *p = tt_window_get(parent);
    if (!p || p->destroyed) return false;
    /* input over it only while P and its ancestors are enabled (review 104b L6: the child stayed clickable
     * under our modal dialog) */
    *input = true;
    for (tt_window *a = p; a; a = tt_is_child(a) ? tt_window_get(a->parent) : NULL) if (!a->enabled) { *input = false; break; }
    LONG cx, cy; client_origin(p, &cx, &cy);
    *origin = { cx, cy };
    tt_window *t = p;
    for (int d = 0; d < 64 && tt_is_child(t) && tt_window_get(t->parent); d++) t = tt_window_get(t->parent);
    *top = t->hwnd;
    RECT sr; tt_window_surface_rect(t, &sr);
    RECT win = { cx + rel.left, cy + rel.top, cx + rel.right, cy + rel.bottom };
    RECT clip = { std::max(sr.left, win.left), std::max(sr.top, win.top), std::min(sr.right, win.right), std::min(sr.bottom, win.bottom) };
    /* inside the client area of the parent and of every ancestor up to the toplevel, as a local child is */
    for (tt_window *a = p; a; a = tt_is_child(a) ? tt_window_get(a->parent) : NULL) {
        LONG ax, ay; client_origin(a, &ax, &ay);
        clip.left = std::max(clip.left, ax); clip.top = std::max(clip.top, ay);
        clip.right = std::min(clip.right, ax + (LONG)client_w(a)); clip.bottom = std::min(clip.bottom, ay + (LONG)client_h(a));
        if (!tt_is_child(a)) break;
    }
    *pos = { win.left - sr.left, win.top - sr.top, win.right - sr.left, win.bottom - sr.top };
    if (!visible || !shown_on_screen(p) || clip.right <= clip.left || clip.bottom <= clip.top) *vis = {};
    else *vis = { clip.left - win.left, clip.top - win.top, clip.right - win.left, clip.bottom - win.top };
    return true;
}
/* the child's side, on the embed channel's native thread: input the parent's process routed to E */
void tt_user_xembed_input(HWND eh, const tt_xp_msg *m)
{
    tt_window *e = tt_window_get(eh);
    if (!e || e->destroyed) return;
    note_input();
    if (m->op == XE_LEAVE) { track_pointer_left(); return; }
    if (m->op == XE_KEY) {
        UINT msg = m->id;
        if (msg < 0x0100 || msg > 0x0109) return;   /* key messages only */
        WPARAM wp = (WPARAM)m->modifier; LPARAM lp = (LPARAM)(int64_t)m->point;
        tt_window *f = tt_window_get(focus_hwnd);
        if (!f || embed_root(f) != eh) f = e;   /* the focus under E, else E */
        uint8_t vk = (uint8_t)wp;
        if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN) set_key_state(vk, true);
        else if (msg == WM_KEYUP || msg == WM_SYSKEYUP) set_key_state(vk, false);
        queue_input(f->thread, f->hwnd, msg, wp, lp, false, m->stamp);
        return;
    }
    UINT msg = m->id;
    if (msg < WM_MOUSEMOVE || msg > 0x020E) return;
    WPARAM wp = (WPARAM)m->flags;
    static const struct { WPARAM mk; uint8_t vk; } bt[] = { { 1, 1 }, { 2, 2 }, { 0x10, 4 }, { 0x20, 5 }, { 0x40, 6 } };
    for (auto &b : bt) { if (wp & b.mk) key_state[b.vk] |= 0x80; else key_state[b.vk] &= ~0x80; }
    bool wheel = msg == WM_MOUSEWHEEL || msg == WM_MOUSEHWHEEL;
    LONG ox, oy; client_origin(e, &ox, &oy);
    ox -= e->client.left; oy -= e->client.top;   /* E's window origin on the screen */
    POINT pt = wheel ? POINT{ (int32_t)m->offset, (int32_t)m->stride } : POINT{ ox + (int32_t)m->offset, oy + (int32_t)m->stride };
    cursor_pos = pt; vcur_x = pt.x; vcur_y = pt.y;
    if (wheel) {   /* to the focus under E, else the window under the pointer */
        tt_window *t = tt_window_get(focus_hwnd);
        if (!t || embed_root(t) != eh) t = deepest_child(e, pt);
        queue_input(t->thread, t->hwnd, msg, wp, (LPARAM)(((pt.y & 0xFFFF) << 16) | (pt.x & 0xFFFF)));
        return;
    }
    tt_window *t = tt_window_get(capture_hwnd);
    if (!t) t = deepest_child(e, pt);
    LONG cx, cy; client_origin(t, &cx, &cy);
    queue_input(t->thread, t->hwnd, msg, wp, (LPARAM)((((pt.y - cy) & 0xFFFF) << 16) | ((pt.x - cx) & 0xFFFF)), true);
    if (msg == WM_MOUSEMOVE) track_motion();
}
/* the parent's process took the keyboard focus back: the focus under E goes (on its thread) */
static void xembed_killfocus_run(void *arg)
{
    HWND eh = (HWND)arg;
    if (embed_root(tt_window_get(focus_hwnd)) == eh) tt_SetFocus(NULL);
}
void tt_user_xembed_killfocus(HWND eh)
{
    tt_window *f = tt_window_get(focus_hwnd);
    if (f && embed_root(f) == eh) tt_post_thread_call(f->thread, xembed_killfocus_run, (void *)eh);
}
/* the parent's side: a window under an embedded child took the focus (GetFocus returns it, as with the
 * input queues Windows attaches for parent and child threads), or gave it up. Taken only while the
 * parent's toplevel is the active window and the parent and its ancestors are visible and enabled
 * (review 104b M1). The focus window changes at once (keys typed now go to the child, H2); the window of
 * ours that had it gets WM_KILLFOCUS on its thread. */
struct xembed_kill { HWND o, f; };
static void xembed_kill_run(void *arg)
{
    xembed_kill *k = (xembed_kill *)arg;
    if (tt_window_get(k->o)) send_message(k->o, WM_KILLFOCUS, (WPARAM)k->f, 0);
    delete k;
}
int tt_user_xembed_focus_changed(HWND parent, HWND focus)
{
    if (!focus) {
        HWND o = focus_hwnd;
        if (o && !tt_window_get(o)) __atomic_compare_exchange_n(&focus_hwnd, &o, (HWND)NULL, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
        return 1;
    }
    tt_window *top = NULL;
    {
        tt::ScopedLock l(win_lock);
        tt_window *p = tt_window_get(parent);
        for (int d = 0; p && d < 64; d++) {
            if (p->destroyed || !p->visible || !p->enabled) return 0;
            if (!tt_is_child(p)) { top = p; break; }
            p = tt_window_get(p->parent);
        }
    }
    if (!top) return 0;
    if (top->hwnd != active_hwnd) return -1;
    HWND o = focus_hwnd;
    if (o == focus) return 1;
    focus_hwnd = focus;
    tt_window *ow = tt_window_get(o);
    if (ow) { xembed_kill *k = new xembed_kill{ o, focus }; if (!tt_post_thread_call(ow->thread, xembed_kill_run, k)) delete k; }
    return 1;
}
/* the child's side: XE_FOCUSIN, the parent's toplevel was activated again: the window under E that had
 * the focus gets it back (on its thread; still under E, visible and enabled) */
struct xembed_in { HWND e, f; };
static void xembed_focusin_run(void *arg)
{
    xembed_in *a = (xembed_in *)arg;
    tt_window *f = tt_window_get(a->f);
    if (f && !f->destroyed && f->visible && f->enabled && embed_root(f) == a->e) tt_SetFocus(a->f);
    delete a;
}
void tt_user_xembed_focusin(HWND eh, HWND fh)
{
    tt_window *f = tt_window_get(fh);
    if (!f || embed_root(f) != eh) return;
    xembed_in *a = new xembed_in{ eh, fh };
    if (!tt_post_thread_call(f->thread, xembed_focusin_run, a)) delete a;
}
static void retarget(MSG *m, tt_window *w)
{
    LONG ox, oy; client_origin(w, &ox, &oy);
    m->hwnd = w->hwnd;
    m->lParam = (LPARAM)((((m->pt.y - oy) & 0xFFFF) << 16) | ((m->pt.x - ox) & 0xFFFF));
}
/* WM_PARENTNOTIFY for a button press: up the WS_CHILD chain until WS_EX_NOPARENTNOTIFY, the point in
 * each parent's client coordinates */
static void send_parent_notify(tt_window *w, UINT event, POINT spt)
{
    for (int depth = 0; w && depth < 64; depth++) {
        if (!(tt_is_child(w)) || (w->exstyle & 0x4 /* WS_EX_NOPARENTNOTIFY */)) break;
        tt_window *p = tt_window_get(w->parent);
        if (!p) break;
        LONG ox, oy; client_origin(p, &ox, &oy);
        send_message(p->hwnd, 0x0210 /* WM_PARENTNOTIFY */, (WPARAM)event, (LPARAM)((((spt.y - oy) & 0xFFFF) << 16) | ((spt.x - ox) & 0xFFFF)));
        w = p;
    }
}
/* MA_ACTIVATE on a click into an inactive toplevel: it becomes the active window (WM_NCACTIVATE,
 * WM_ACTIVATE with WA_CLICKACTIVE); the compositor's focus event that follows finds it active */
static void mouse_activate(tt_window *top)
{
    if (!top || active_hwnd == top->hwnd) return;
    HWND prev = active_hwnd;
    tt_window *pw = tt_window_get(prev);
    set_active(top);
    if (pw && pw->thread == top->thread) { send_message(prev, WM_NCACTIVATE, FALSE, 0); send_message(prev, WM_ACTIVATE, 0 /* WA_INACTIVE */, (LPARAM)top->hwnd); }
    send_message(top->hwnd, WM_NCACTIVATE, TRUE, 0);
    send_message(top->hwnd, WM_ACTIVATE, 2 /* WA_CLICKACTIVE */, (LPARAM)prev);
    tt_wl_activate(top->wl);
}
/* the last button press of this thread, for double clicks */
static __thread struct { UINT msg; HWND hwnd; DWORD time; POINT pt; WPARAM x; } last_click;
/* Mouse input is hit-tested on the receiving thread, as Windows does: WM_NCHITTEST picks client or
 * non-client messages (WM_NCLBUTTONDOWN with the hit code and screen coordinates), HTTRANSPARENT
 * passes the input to the parent. When the message is removed (and the mouse is not captured) a
 * press becomes a double click for CS_DBLCLKS windows and non-client areas, sends WM_PARENTNOTIFY
 * and WM_MOUSEACTIVATE (MA_* decides about activation and whether the click is eaten), and every
 * message is preceded by WM_SETCURSOR(hwnd, MAKELONG(hit, message)). HTNOWHERE and HTERROR only get
 * WM_SETCURSOR. False: the input is dropped. */
static bool hit_test_input(MSG *m, bool remove)
{
    UINT msg = m->message;
    if (msg < WM_MOUSEMOVE || msg > 0x020D || msg == WM_MOUSEWHEEL) return true;
    tt_window *w = tt_window_get(m->hwnd);
    if (!w) return false;
    if (tt_window *c = tt_window_get(capture_hwnd)) { retarget(m, c); return true; }   /* captured since it was queued */
    LPARAM spt = (LPARAM)(((m->pt.y & 0xFFFF) << 16) | (m->pt.x & 0xFFFF));
    LRESULT ht = 0;
    for (int depth = 0;; depth++) {
        if (depth >= 64) return false;
        ht = send_message(w->hwnd, WM_NCHITTEST, 0, spt);
        if (ht == -1 /* HTTRANSPARENT */) { tt_window *p = (tt_is_child(w)) ? tt_window_get(w->parent) : NULL; if (!p) return false; w = p; continue; }
        break;
    }
    if (ht == -2 /* HTERROR */ || ht == 0 /* HTNOWHERE */) {
        send_message(w->hwnd, WM_SETCURSOR, (WPARAM)w->hwnd, (LPARAM)(((DWORD)msg << 16) | (WORD)ht));
        return false;
    }
    UINT out = msg;   /* the message delivered: double clicks, then the client or non-client form */
    bool press = msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN || msg == WM_XBUTTONDOWN;
    if (press) {
        bool update = remove;
        if ((w->cls->style & 0x8 /* CS_DBLCLKS */) || ht != 1) {
            UINT dt = tt_GetDoubleClickTime();
            int cx = tt_GetSystemMetrics(36 /* SM_CXDOUBLECLK */) / 2, cy = tt_GetSystemMetrics(37 /* SM_CYDOUBLECLK */) / 2;
            if (last_click.msg == msg && last_click.hwnd == w->hwnd && m->time - last_click.time < dt && abs(m->pt.x - last_click.pt.x) < cx
                && abs(m->pt.y - last_click.pt.y) < cy && (msg != WM_XBUTTONDOWN || (last_click.x >> 16) == (m->wParam >> 16))) {
                out = msg + 2;   /* WM_xBUTTONDBLCLK */
                if (update) { last_click.msg = 0; update = false; }
            }
        }
        if (update) { last_click.msg = msg; last_click.hwnd = w->hwnd; last_click.time = m->time; last_click.pt = m->pt; last_click.x = m->wParam; }
    }
    if (ht == 1 /* HTCLIENT */) { retarget(m, w); m->message = out; }
    else {
        m->hwnd = w->hwnd;
        m->message = out - WM_MOUSEMOVE + 0x00A0;   /* WM_NCMOUSEMOVE ... WM_NCXBUTTONDBLCLK */
        m->wParam = (WPARAM)(UINT)ht | (msg >= WM_XBUTTONDOWN ? (m->wParam & 0xFFFF0000) : 0);
        m->lParam = spt;
    }
    if (!remove) return true;
    bool eat = false;
    if (press) {
        send_parent_notify(w, msg | (msg == WM_XBUTTONDOWN ? (UINT)(m->wParam & 0xFFFF0000) : 0), m->pt);
        if (!tt_window_get(w->hwnd)) return false;
        if (w->hwnd != active_hwnd) {
            tt_window *top = w;
            while ((tt_is_child(top)) && tt_window_get(top->parent)) top = tt_window_get(top->parent);
            if ((top->style & (WS_POPUP | WS_CHILD)) != WS_CHILD) {
                LRESULT ma = send_message(w->hwnd, 0x0021 /* WM_MOUSEACTIVATE */, (WPARAM)top->hwnd, (LPARAM)(((DWORD)msg << 16) | (WORD)ht));
                switch (ma) {
                case 4: eat = true; break;                      /* MA_NOACTIVATEANDEAT */
                case 3: break;                                  /* MA_NOACTIVATE */
                case 2: eat = true; mouse_activate(top); break; /* MA_ACTIVATEANDEAT */
                default: mouse_activate(top); break;            /* MA_ACTIVATE, 0 */
                }
            }
        }
    }
    if (!tt_window_get(w->hwnd)) return false;
    /* the raw message, even for non-client input */
    send_message(w->hwnd, WM_SETCURSOR, (WPARAM)w->hwnd, (LPARAM)(((DWORD)msg << 16) | (WORD)ht));
    return !eat;
}
static WINAPI HWND tt_ChildWindowFromPoint(HWND h, POINT p) { return child_from_point(h, p, 0, false); }
static WINAPI HWND tt_ChildWindowFromPointEx(HWND h, POINT p, UINT f) { return child_from_point(h, p, f, false); }
static WINAPI HWND tt_RealChildWindowFromPoint(HWND h, POINT p) { return child_from_point(h, p, 1, true); }
static WINAPI BOOL tt_OffsetRect(RECT *r, int dx, int dy) { OffsetRect_(r, dx, dy); return TRUE; }
static WINAPI BOOL tt_SetRect(RECT *r, int a, int b, int c, int d) { *r = (RECT){ a, b, c, d }; return TRUE; }
static WINAPI BOOL tt_SetRectEmpty(RECT *r) { memset(r, 0, sizeof *r); return TRUE; }
static WINAPI BOOL tt_IsRectEmpty(const RECT *r) { return r->left >= r->right || r->top >= r->bottom; }
static WINAPI BOOL tt_CopyRect(RECT *d, const RECT *s) { *d = *s; return TRUE; }
static WINAPI BOOL tt_EqualRect(const RECT *a, const RECT *b) { return !memcmp(a, b, sizeof *a); }
static WINAPI BOOL tt_PtInRect(const RECT *r, POINT p) { return p.x >= r->left && p.x < r->right && p.y >= r->top && p.y < r->bottom; }
static WINAPI BOOL tt_InflateRect(RECT *r, int dx, int dy) { r->left -= dx; r->right += dx; r->top -= dy; r->bottom += dy; return TRUE; }
static WINAPI BOOL tt_IntersectRect(RECT *d, const RECT *a, const RECT *b)
{
    d->left = a->left > b->left ? a->left : b->left; d->top = a->top > b->top ? a->top : b->top;
    d->right = a->right < b->right ? a->right : b->right; d->bottom = a->bottom < b->bottom ? a->bottom : b->bottom;
    if (d->left >= d->right || d->top >= d->bottom) { memset(d, 0, sizeof *d); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_UnionRect(RECT *d, const RECT *a, const RECT *b)
{
    d->left = a->left < b->left ? a->left : b->left; d->top = a->top < b->top ? a->top : b->top;
    d->right = a->right > b->right ? a->right : b->right; d->bottom = a->bottom > b->bottom ? a->bottom : b->bottom;
    return TRUE;
}
static WINAPI DWORD tt_CharLowerBuffW(LPWSTR s, DWORD n) { for (DWORD i = 0; i < n; i++) s[i] = (WCHAR)towlower(s[i]); return n; }
static WINAPI DWORD tt_CharUpperBuffW(LPWSTR s, DWORD n) { for (DWORD i = 0; i < n; i++) s[i] = (WCHAR)towupper(s[i]); return n; }
static WINAPI LPWSTR tt_CharNextW(LPCWSTR s) { return (LPWSTR)(*s ? s + 1 : s); }
static WINAPI BOOL tt_IsCharAlphaW(WCHAR c) { return iswalpha(c); }
static WINAPI BOOL tt_IsCharAlphaNumericW(WCHAR c) { return iswalnum(c); }
static WINAPI BOOL tt_IsCharUpperW(WCHAR c) { return iswupper(c); }
static WINAPI BOOL tt_IsCharLowerW(WCHAR c) { return iswlower(c); }

TT_EXPORTS("user32", user32_testhooks, TT_X(TitaniaInjectKey), TT_X(TitaniaTestPostCall), TT_X(TitaniaTestQueues), TT_X(TitaniaTestXwinSteal), TT_X(TitaniaXmTest), TT_X(TitaniaWlTestHold), TT_X(TitaniaWlFramePixel), TT_X(TitaniaWlTestCompose), TT_X(TitaniaWlTestFrames), TT_X(TitaniaWlTestPointer), TT_X(TitaniaWlTestGrab), TT_X(TitaniaWlTestPace), TT_X(TitaniaXpTest), TT_X(TitaniaXembedTest), TT_X(TitaniaWlTestFocus), TT_X(TitaniaDmabufTest))
TT_EXPORTS("user32", user32,
    TT_X(RegisterClassExW), TT_X(RegisterClassExA), TT_X(RegisterClassW), TT_X(RegisterClassA), TT_X(UnregisterClassW), TT_X(UnregisterClassA),
    TT_X(GetClassInfoExW), TT_X(GetClassInfoW), TT_X(GetMessageTime), TT_X(GetMessagePos), TT_X(GetMessageExtraInfo), TT_X(GetClassInfoExA), TT_X(GetClassNameW), TT_X(GetClassNameA), TT_X(GetClassLongPtrW), TT_X(SetClassLongPtrW),
    TT_X(GetClassLongW), TT_X(SetClassLongW), TT_X(GetClassWord), TT_X(SetClassWord), TT_X(GetClassLongPtrA),
    TT_X(CreateWindowExW), TT_X(CreateWindowExA), TT_X(GetClassInfoA), TT_X(LoadBitmapW), TT_X(LoadBitmapA),
    TT_X(DrawIcon), TT_X(CopyImage), TT_X(DestroyWindow), TT_X(ShowWindow), TT_X(ShowWindowAsync), TT_X(IsWindow),
    TT_X(IsWindowVisible), TT_X(IsWindowEnabled), TT_X(EnableWindow), TT_X(IsIconic), TT_X(IsZoomed), TT_X(IsWindowUnicode), TT_X(IsChild),
    TT_X(GetParent), TT_X(GetAncestor), TT_X(SetParent), TT_X(GetDesktopWindow), TT_X(GetShellWindow), TT_X(GetWindow), TT_X(GetTopWindow),
    TT_X(GetLastActivePopup), TT_X(GetWindowThreadProcessId), TT_X(FindWindowW), TT_X(FindWindowA), TT_X(FindWindowExW), TT_X(FindWindowExA), TT_X(EnumWindows),
    TT_X(EnumThreadWindows), TT_X(EnumChildWindows),
    TT_X(SetWindowTextW), TT_X(SetWindowTextA), TT_X(GetWindowTextW), TT_X(GetWindowTextA), TT_X(GetWindowTextLengthW), TT_X(GetWindowTextLengthA),
    TT_X(GetWindowRect), TT_X(GetClientRect), TT_X(ClientToScreen), TT_X(ScreenToClient), TT_X(MapWindowPoints),
    TT_X(AdjustWindowRectEx), TT_X(AdjustWindowRect), TT_X(AdjustWindowRectExForDpi), TT_X(SetWindowPos), TT_X(MoveWindow),
    TT_X(BringWindowToTop), TT_X(SetForegroundWindow), TT_X(GetForegroundWindow), TT_X(GetActiveWindow), TT_X(SetActiveWindow),
    TT_X(GetFocus), TT_X(SetFocus), TT_X(SetCapture), TT_X(ReleaseCapture), TT_X(GetCapture), TT_X(FlashWindow), TT_X(FlashWindowEx),
    TT_X(UpdateWindow), TT_X(InvalidateRect), TT_X(ValidateRect), TT_X(RedrawWindow), TT_X(GetWindowPlacement), TT_X(SetWindowPlacement),
    TT_X(GetWindowLongPtrW), TT_X(SetWindowLongPtrW), TT_X(GetWindowLongPtrA), TT_X(SetWindowLongPtrA),
    TT_X(GetWindowLongW), TT_X(SetWindowLongW), TT_X(GetWindowLongA), TT_X(SetWindowLongA),
    TT_X(SendMessageW), TT_X(SendMessageA), TT_X(SendMessageTimeoutW), TT_X(SendMessageTimeoutA),
    TT_X(SendNotifyMessageW), TT_X(SendNotifyMessageA), TT_X(SendMessageCallbackW), TT_X(SendMessageCallbackA), TT_X(PostMessageW), TT_X(PostMessageA), TT_X(PostThreadMessageW),
    TT_X(PostThreadMessageA), TT_X(PostQuitMessage),
    TT_X(PeekMessageW), TT_X(PeekMessageA), TT_X(GetMessageW), TT_X(GetMessageA), TT_X(WaitMessage),
    TT_X(MsgWaitForMultipleObjects), TT_X(MsgWaitForMultipleObjectsEx), TT_X(GetQueueStatus), TT_X(GetInputState),
    TT_X(TranslateMessage), TT_X(DispatchMessageW), TT_X(DispatchMessageA), TT_X(SetTimer), TT_X(KillTimer),
    TT_X(DefWindowProcW), TT_X(DefWindowProcA), TT_X(CallWindowProcW), TT_X(CallWindowProcA),
    TT_X(GetAsyncKeyState), TT_X(GetKeyState), TT_X(GetKeyboardState), TT_X(SetKeyboardState), TT_X(MapVirtualKeyW), TT_X(MapVirtualKeyExW),
    TT_X(MapVirtualKeyA), TT_X(MapVirtualKeyExA), TT_X(GetKeyNameTextW), TT_X(VkKeyScanW), TT_X(GetKeyboardLayout),
    TT_X(GetKeyboardLayoutList), TT_X(ActivateKeyboardLayout), TT_X(LoadKeyboardLayoutW), TT_X(LoadKeyboardLayoutA), TT_X(UnloadKeyboardLayout), TT_X(VkKeyScanA), TT_X(VkKeyScanExA),
    TT_X(VkKeyScanExW), TT_X(ToUnicode), TT_X(ToUnicodeEx),
    TT_X(GetCursorPos), TT_X(GetPhysicalCursorPos), TT_X(SetCursorPos), { "SetPhysicalCursorPos", (void *)tt_SetCursorPos }, TT_X(ClipCursor),
    TT_X(GetClipCursor), TT_X(SetCursor), TT_X(GetCursor), TT_X(ShowCursor), TT_X(GetCursorInfo), TT_X(LoadImageW), TT_X(LoadImageA),
    TT_X(RegisterRawInputDevices), TT_X(GetRawInputData), TT_X(GetRawInputBuffer), TT_X(GetRawInputDeviceList), TT_X(GetRawInputDeviceInfoW),
    TT_X(GetRawInputDeviceInfoA), TT_X(GetRegisteredRawInputDevices), TT_X(DefRawInputProc),
    TT_X(TrackMouseEvent), TT_X(GetDoubleClickTime), TT_X(SwapMouseButton), TT_X(mouse_event), TT_X(keybd_event), TT_X(SendInput), TT_X(BlockInput),
    TT_X(MonitorFromWindow), TT_X(MonitorFromPoint), TT_X(MonitorFromRect), TT_X(GetMonitorInfoW), TT_X(GetMonitorInfoA), TT_X(EnumDisplayMonitors),
    TT_X(EnumDisplaySettingsW), TT_X(EnumDisplaySettingsExW), TT_X(EnumDisplaySettingsA), TT_X(EnumDisplaySettingsExA),
    TT_X(ChangeDisplaySettingsExW), TT_X(ChangeDisplaySettingsW), TT_X(ChangeDisplaySettingsExA), TT_X(ChangeDisplaySettingsA),
    TT_X(EnumDisplayDevicesW), TT_X(EnumDisplayDevicesA), TT_X(GetDisplayConfigBufferSizes), TT_X(QueryDisplayConfig), TT_X(DisplayConfigGetDeviceInfo),
    TT_X(SetProcessDPIAware), TT_X(IsProcessDPIAware), TT_X(SetProcessDpiAwarenessContext), TT_X(SetThreadDpiAwarenessContext),
    TT_X(GetThreadDpiAwarenessContext), TT_X(GetWindowDpiAwarenessContext), TT_X(GetAwarenessFromDpiAwarenessContext),
    TT_X(AreDpiAwarenessContextsEqual), TT_X(IsValidDpiAwarenessContext), TT_X(GetDpiForWindow), TT_X(GetDpiForSystem), TT_X(GetDpiForMonitor), TT_X(GetScaleFactorForMonitor),
    TT_X(SetProcessDpiAwareness), TT_X(GetProcessDpiAwareness), TT_X(EnableNonClientDpiScaling),
    TT_X(GetDpiFromDpiAwarenessContext), TT_X(GetDpiForMonitorInternal), TT_X(SetProcessDpiAwarenessInternal), TT_X(GetProcessDpiAwarenessInternal),
    TT_X(GetDpiAwarenessContextForProcess), TT_X(GetSystemDpiForProcess), TT_X(GetThreadDpiHostingBehavior), TT_X(SetThreadDpiHostingBehavior),
    TT_X(GetWindowDpiHostingBehavior), TT_X(LogicalToPhysicalPointForPerMonitorDPI), TT_X(PhysicalToLogicalPointForPerMonitorDPI),
    TT_X(LogicalToPhysicalPoint), TT_X(PhysicalToLogicalPoint),
    TT_X(GetSystemMetrics), TT_X(GetSystemMetricsForDpi), TT_X(SystemParametersInfoW), TT_X(SystemParametersInfoA), TT_X(SystemParametersInfoForDpi),
    TT_X(MessageBeep), TT_X(RegisterHotKey), TT_X(UnregisterHotKey),
    TT_X(SetWindowsHookExW), TT_X(SetWindowsHookExA), TT_X(UnhookWindowsHookEx), TT_X(CallNextHookEx), TT_X(SetWinEventHook), TT_X(UnhookWinEvent), TT_X(NotifyWinEvent), TT_X(IsWinEventHookInstalled),
    TT_X(RegisterWindowMessageW), TT_X(RegisterWindowMessageA),
   
    TT_X(RegisterPowerSettingNotification), TT_X(UnregisterPowerSettingNotification), TT_X(RegisterTouchWindow),
    TT_X(AllowSetForegroundWindow), TT_X(LockSetForegroundWindow), TT_X(GetUserObjectInformationW), TT_X(GetProcessWindowStation), TT_X(GetThreadDesktop), TT_X(IsHungAppWindow),
    TT_X(WaitForInputIdle), TT_X(GetLastInputInfo),
    TT_X(ChangeWindowMessageFilter), TT_X(ChangeWindowMessageFilterEx), TT_X(SetPropW), TT_X(GetPropW), TT_X(RemovePropW), TT_X(SetPropA), TT_X(GetPropA), TT_X(RemovePropA),
    TT_X(GetWindowInfo), TT_X(GetTitleBarInfo), TT_X(WindowFromPoint), TT_X(ChildWindowFromPoint), TT_X(ChildWindowFromPointEx),
    TT_X(RealChildWindowFromPoint), TT_X(OffsetRect), TT_X(SetRect), TT_X(SetRectEmpty), TT_X(IsRectEmpty), TT_X(CopyRect), TT_X(EqualRect),
    TT_X(PtInRect), TT_X(InflateRect), TT_X(IntersectRect), TT_X(UnionRect), TT_X(CharLowerBuffW), TT_X(CharUpperBuffW), TT_X(CharNextW),
    TT_X(IsCharAlphaW), TT_X(IsCharAlphaNumericW), TT_X(IsCharUpperW), TT_X(IsCharLowerW))

/* ------------------------------------------------------------------ DeferWindowPos, thread info and small helpers */

struct defer_entry { HWND h, after; int x, y, cx, cy; UINT flags; };
struct defer_set { DWORD magic; std::vector<defer_entry> v; };
#define ERROR_INVALID_DWP_HANDLE 1405
static std::vector<defer_set *> dwp_live;                    /* valid HDWPs (win_lock): never dereference a bad one */
static defer_set *dwp_of(HANDLE d)
{
    pthread_mutex_lock(&win_lock);
    defer_set *r = nullptr;
    for (defer_set *s : dwp_live) if ((HANDLE)s == d) r = s;
    pthread_mutex_unlock(&win_lock);
    return r;
}
static void dwp_free(defer_set *s)
{
    pthread_mutex_lock(&win_lock);
    for (size_t i = 0; i < dwp_live.size(); i++) if (dwp_live[i] == s) { dwp_live.erase(dwp_live.begin() + (long)i); break; }
    pthread_mutex_unlock(&win_lock);
    delete s;
}
static WINAPI HANDLE tt_BeginDeferWindowPos(int n)
{
    if (n < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    defer_set *s = new defer_set(); s->magic = 0x50574420; s->v.reserve((size_t)n);
    pthread_mutex_lock(&win_lock); dwp_live.push_back(s); pthread_mutex_unlock(&win_lock);
    return (HANDLE)s;
}
static WINAPI HANDLE tt_DeferWindowPos(HANDLE d, HWND h, HWND after, int x, int y, int cx, int cy, UINT flags)
{
    defer_set *s = dwp_of(d);
    if (!s) { tt_set_last_error(ERROR_INVALID_DWP_HANDLE); return NULL; }
    if (!tt_window_get(h)) {                                    /* Windows frees the whole set on a bad window */
        dwp_free(s);
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return NULL;
    }
    for (auto &e : s->v) if (e.h == h) {                      /* the same window again: the new values win */
        if (!(flags & 0x0001 /* SWP_NOSIZE */)) { e.cx = cx; e.cy = cy; e.flags &= ~0x0001u; }
        if (!(flags & 0x0002 /* SWP_NOMOVE */)) { e.x = x; e.y = y; e.flags &= ~0x0002u; }
        if (!(flags & 0x0004 /* SWP_NOZORDER */)) { e.after = after; e.flags &= ~0x0004u; }
        e.flags |= flags & ~0x0007u;
        return d;
    }
    s->v.push_back({ h, after, x, y, cx, cy, flags });
    return d;
}
static WINAPI BOOL tt_EndDeferWindowPos(HANDLE d)
{
    defer_set *s = dwp_of(d);
    if (!s) { tt_set_last_error(ERROR_INVALID_DWP_HANDLE); return FALSE; }
    BOOL ok = TRUE;
    std::vector<defer_entry> v; v.swap(s->v);
    dwp_free(s);                                                /* freed first: a window procedure may defer again */
    for (auto &e : v) if (tt_window_get(e.h) && !tt_SetWindowPos(e.h, e.after, e.x, e.y, e.cx, e.cy, e.flags)) ok = FALSE;
    return ok;
}

bool tt_caret_info(HWND *h, RECT *r, bool *visible);   /* stdctrls.cpp */
struct GUITHREADINFO_ { DWORD cbSize, flags; HWND hwndActive, hwndFocus, hwndCapture, hwndMenuOwner, hwndMoveSize, hwndCaret; RECT rcCaret; };
static bool thread_exists(DWORD tid)
{
    pthread_mutex_lock(&tt_threads_lock);
    bool found = false;
    for (tt_thread *t = tt_threads; t && !found; t = t->next) found = !t->finished && (DWORD)t->tid == tid;
    pthread_mutex_unlock(&tt_threads_lock);
    return found;
}
static WINAPI BOOL tt_GetGUIThreadInfo(DWORD tid, GUITHREADINFO_ *gi)
{
    if (!gi || gi->cbSize != sizeof *gi) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_window *act = tt_window_get(active_hwnd);
    if (!tid) tid = act ? (DWORD)act->thread->tid : 0;          /* 0: the foreground thread */
    if (!tid || !thread_exists(tid)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto mine = [&](HWND h) -> HWND { tt_window *w = tt_window_get(h); return w && (DWORD)w->thread->tid == tid ? h : NULL; };
    memset((char *)gi + sizeof(DWORD), 0, sizeof *gi - sizeof(DWORD));
    gi->hwndActive = mine(active_hwnd); gi->hwndFocus = mine(focus_hwnd); gi->hwndCapture = mine(capture_hwnd);
    HWND ch; RECT cr; bool vis;
    if (tid == (DWORD)syscall(SYS_gettid) && tt_caret_info(&ch, &cr, &vis)) {
        gi->hwndCaret = ch; gi->rcCaret = cr;
        if (vis) gi->flags |= 0x1 /* GUI_CARETBLINKING */;
    }
    return TRUE;
}
static WINAPI BOOL tt_AttachThreadInput(DWORD from, DWORD to, BOOL attach)
{
    (void)attach;
    /* Titania keeps one input state (keys, focus, active window, capture) per process, so every
     * thread already shares it; the call only validates its arguments */
    if (from == to || !thread_exists(from) || !thread_exists(to)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_InvalidateRgn(HWND h, HANDLE rgn, BOOL erase) { return tt_RedrawWindow(h, NULL, rgn, RDW_INVALIDATE_ | (erase ? RDW_ERASE_ : 0)); }
static WINAPI BOOL tt_ValidateRgn(HWND h, HANDLE rgn) { return tt_RedrawWindow(h, NULL, rgn, RDW_VALIDATE_ | RDW_NOCHILDREN_); }
/* SubtractRect: a minus b when the rest is still a rectangle, else a itself */
static WINAPI BOOL tt_SubtractRect(RECT *d, const RECT *a, const RECT *b)
{
    if (!d || !a || !b) return FALSE;
    RECT r = *a;
    if (a->left >= a->right || a->top >= a->bottom) { *d = (RECT){ 0, 0, 0, 0 }; return FALSE; }
    RECT i = { a->left > b->left ? a->left : b->left, a->top > b->top ? a->top : b->top,
               a->right < b->right ? a->right : b->right, a->bottom < b->bottom ? a->bottom : b->bottom };
    if (i.left < i.right && i.top < i.bottom) {
        if (i.left == a->left && i.right == a->right) {             /* a horizontal band */
            if (i.top == a->top) r.top = i.bottom;
            else if (i.bottom == a->bottom) r.bottom = i.top;
        } else if (i.top == a->top && i.bottom == a->bottom) {      /* a vertical band */
            if (i.left == a->left) r.left = i.right;
            else if (i.right == a->right) r.right = i.left;
        }
    }
    if (r.left >= r.right || r.top >= r.bottom) { *d = (RECT){ 0, 0, 0, 0 }; return FALSE; }
    *d = r;
    return TRUE;
}
static WINAPI int tt_GetKeyboardType(int what)
{
    switch (what) { case 0: return 4; /* IBM enhanced 101/102-key */ case 1: return 0; case 2: return 12; /* function keys */ }
    return 0;
}
static WINAPI UINT tt_RealGetWindowClassW(HWND h, LPWSTR buf, UINT n) { return (UINT)tt_GetClassNameW(h, buf, (int)n); }
static WINAPI UINT tt_RealGetWindowClassA(HWND h, LPSTR buf, UINT n) { return (UINT)tt_GetClassNameA(h, buf, (int)n); }
/* ToAscii: the characters ToUnicode makes, in the ANSI code page (one byte each when they fit) */
static WINAPI int tt_ToAsciiEx(UINT vk, UINT scan, const BYTE *state, WORD *out, UINT flags, HANDLE layout)
{
    if (!out) return 0;
    WCHAR w[4];
    int n = tt_ToUnicodeEx(vk, scan, state, w, 4, flags, layout);
    if (n < 0) { *out = w[0] < 0x80 ? w[0] : 0; return n; }   /* a dead key */
    if (n == 0) return 0;
    int got = 0; BYTE b[2] = { 0, 0 };
    for (int i = 0; i < n && got < 2; i++) {
        if (w[i] < 0x80) b[got++] = (BYTE)w[i];
        else {
            char tmp[8]; BOOL lossy = FALSE;
            typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
            int k = ((w2m_t)tt_builtin_lookup("kernel32", "WideCharToMultiByte"))(0 /* CP_ACP */, 0, &w[i], 1, tmp, sizeof tmp, NULL, &lossy);
            if (k == 1 && !lossy) b[got++] = (BYTE)tmp[0];
        }
    }
    *out = (WORD)(b[0] | (b[1] << 8));
    return got;
}
static WINAPI int tt_ToAscii(UINT vk, UINT scan, const BYTE *state, WORD *out, UINT flags) { return tt_ToAsciiEx(vk, scan, state, out, flags, NULL); }

TT_EXPORTS("user32", user32_more,
    TT_X(BeginDeferWindowPos), TT_X(DeferWindowPos), TT_X(EndDeferWindowPos), TT_X(GetGUIThreadInfo), TT_X(AttachThreadInput),
    TT_X(InvalidateRgn), TT_X(ValidateRgn), TT_X(SubtractRect), TT_X(GetKeyboardType), TT_X(RealGetWindowClassW), TT_X(RealGetWindowClassA),
    TT_X(ToAscii), TT_X(ToAsciiEx))
