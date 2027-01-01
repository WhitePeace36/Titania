/* user32_internal.h: declarations shared by the user32.cpp group (user32, user32_xlate, user32_window, user32_geom,
 * user32_xproc, user32_msg, user32_events, user32_input, user32_rawinput, user32_display, user32_misc; see user32.cpp) */
#pragma once

#include "user.h"
#include "util/kernel_callback.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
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
#include "util/sent_text.h"
#include "util/try_alloc.h"
#include <limits.h>
extern __thread bool tt_actctx_used;

void tt_dcomp_window_changed(void);   /* dcomp.cpp: animations in a hidden, minimized or empty window wait for this */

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
/* Titania's own messages, known by the QS_INTERNAL_ of their entry: a program's message may have the same number */
#define TT_WM_CONFIGURE 0x7F01   /* apply a Wayland configure on the owner thread */
#define TT_WM_CALL 0x7F02        /* wParam(lParam) on the receiving thread (tt_post_thread_call) */

#define WS_CHILD 0x40000000
#define WS_VISIBLE 0x10000000
#define WS_DISABLED 0x08000000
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

enum { QMIN = 64, QMAX = 32768 };   /* the ring's entries: at first, and what it grows to (doubling) */
static_assert((QMAX & (QMAX - 1)) == 0 && (QMIN & (QMIN - 1)) == 0, "powers of two");
/* the posted messages a thread's queue takes from programs, and the places of input beside them (recorded on Windows 11 26100,
 * questions 220 and 260): neither takes the other's, all input still arrives in a queue full of posted messages */
enum { QPOST_MAX = 10000, QINPUT_MAX = 10000 };
enum : UINT { MSG_LAST = 0x1FFFF };   /* the numbers above are refused (recorded, question 261) */
static_assert(QINPUT_MAX + QPOST_MAX < QMAX);
typedef struct tt_timer {
    HWND hwnd;
    UINT_PTR id;
    UINT ms;
    uint64_t due;
    void *proc;
    uint32_t heap_idx;
    uint32_t set_no;           /* counts the SetTimer calls of the queue: the newest of the timers due together comes first */
    struct tt_timer *hwnd_prev, *hwnd_next;
    bool sys;
} tt_timer;
struct tt_timer_store;
struct tt_paint_dirty;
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
 * (timeout, the receiver ended): whoever moves it on second frees it; 4 dropped unhandled at the end of the
 * window or the receiving thread (sent_drop): the waiter frees it. A SENT_WAIT without a sender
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
                         uint32_t xrefs;       /* cross-process XM_SEND/XM_CALL refcount (2: connection thread + receiver frame) */
                         uint8_t xkind; uint32_t xcap;
                         volatile uint8_t started;   /* the receiving thread runs it: a window it destroys meanwhile does not end the wait */
                         void *xbuf;           /* LB_GETTEXT / CB_GETLBTEXT of another process: the text the receiver made (malloc) */
                         void *xpend; size_t xpend_n;   /* the reply the receiving thread could not send (the socket was full): its connection thread sends it */
                       } tt_sent;
enum {
    IMDT_UNAVAILABLE_ = 0x00, IMDT_KEYBOARD_ = 0x01, IMDT_MOUSE_ = 0x02,
    IMDT_TOUCH_ = 0x04, IMDT_PEN_ = 0x08, IMDT_TOUCHPAD_ = 0x10,
};
enum {
    IMO_UNAVAILABLE_ = 0x00, IMO_HARDWARE_ = 0x01, IMO_INJECTED_ = 0x02, IMO_SYSTEM_ = 0x04,
};
static inline uint16_t input_src_pack(uint8_t dev, uint8_t org)
{
    return (uint16_t)dev | ((uint16_t)org << 8);
}
struct msgq_entry {
    MSG msg;
    LPARAM extra;              /* dwExtraInfo for hardware input entries (GetMessageExtraInfo) */
    alignas(8) uint64_t xc;    /* a key-down's characters for TranslateMessage (key_chars_pack), 0: none */
    uint32_t pointer_frame_id; /* pointer frameId for QS_POINTER_ entries (0 for non-pointer messages) */
    uint16_t qs;               /* the entry's QS_* class: posted (QS_POSTMESSAGE | QS_ALLPOSTMESSAGE) or input */
    uint16_t input_src;        /* packed (device | (origin << 8)) (GetCurrentInputMessageSource) */
    uint8_t hw;                /* 1: mouse input still to be hit-tested (WM_NCHITTEST) when retrieved */
};
struct tt_msgq {
    /* Cache-line isolation (H36-CONT-08): explicit >=64B padding rather than alignas(64) because
     * user32.cpp allocates tt_msgq via calloc(1, sizeof *q) (8B aligned on i386, 16B on x64),
     * guaranteeing distinct 64B cache lines on both arches with zero over-aligned UB. */
    uint32_t qlock;            /* 3-state futex mutex (0=free, 1=held, 2=contended; msgq_lock/unlock) */
    uint8_t qlock_pad_[60];
    int head, tail;            /* (equal: empty; read without the lock, too) */
    int mask;                  /* entries of the ring - 1 */
    struct msgq_entry *e;      /* the ring (malloc; msgq_grow): only under the lock */
    int n_of[14];              /* entries in the ring per QS_* bit (msgq_count) */
    int coalesce_mm_idx;       /* ring slot of last coalescable hardware WM_MOUSEMOVE (-1: none) */
    bool coalesce_mm_peeked;   /* true once PeekMessage(PM_NOREMOVE) exposed coalesce_mm_idx (blocks RIDEV_NOLEGACY drop while keeping coalescing) */
    uint32_t changed;          /* QS_* bits that arrived since GetQueueStatus / PeekMessage last looked (GetQueueStatus' low word) */
    uint8_t changed_pad_[60];
    /* (times: tt_awake_fast_100ns, which stands still while the PC sleeps) */
    alignas(8) uint64_t earliest_due;     /* the soonest timer's due time (~0: none), kept under lock, read without it */
    alignas(8) uint64_t timers_seen;      /* timers due before this time were reported in `changed` already */
    alignas(8) uint64_t last_pump_100ns;  /* last queue pump / retrieval */
    bool quit; int quit_code;
    struct tt_timer_store *timer_store;
    struct tt_paint_dirty *paint_dirty;
    int timer_count;
    int timer_writers;         /* Dekker counter: active timer_set_q callers paired with tw->destroyed */
    HWND active_hwnd;          /* per-thread active window (GetActiveWindow / SetActiveWindow, distinct from global foreground) */
    uint32_t fg_gen;           /* monotonic generation for async cross-thread activate/deactivate cancellation */
    uint32_t fg_deact_pending; /* 1 when an async cross-thread deactivation is queued on this thread */
    tt_sent *sent, *sent_tail;  /* in the order sent (the tail: appending does not walk the list) */
    struct tt_sent_frame *active_frames;  /* active sent_frames received from this queue (under qlock) */
    int wev_n;                 /* SENT_WINEVENTs among them (capped: wev_queue) */
    tt_sent *wev_loc;          /* the last LOCATIONCHANGE queued, while it waits (coalescing) */
    tt_thread *owner;
    int paint_hint;            /* set when a window of this thread may need WM_PAINT (see peek) */
    uint8_t users_pad_[60];
    int users;                 /* other threads using it now (queue_ref): a retired queue is freed at 0 */
    int xwait_fd1;             /* eventfd + 1 (0: none yet; fd 0 is valid): wakes the thread while it waits for another process's reply */
    int xwaiting;              /* 1 while it does: queue_sent writes xwait_fd */
    uint8_t sync_keys[256];    /* thread's synchronous key state (GetKeyState / GetKeyboardState / SetKeyboardState) */
    uint64_t sync_key_seq[256];/* last global key_async_seq[] observed or queued for this thread */
    void *active_menu;         /* active menu tracker (menu.cpp, OS-thread-scoped under menu_lock) */
};
static_assert(alignof(tt_msgq) <= 8, "tt_msgq is calloc-allocated (8B i386 / 16B x64); do not over-align");
static_assert(__builtin_offsetof(tt_msgq, head) - __builtin_offsetof(tt_msgq, qlock) >= 64, "tt_msgq::qlock must not share a cache line with head/tail/n_of");
static_assert(__builtin_offsetof(tt_msgq, earliest_due) - __builtin_offsetof(tt_msgq, changed) >= 64, "tt_msgq::earliest_due must not share a cache line with changed");
static_assert(__builtin_offsetof(tt_msgq, users) - __builtin_offsetof(tt_msgq, paint_hint) >= 64, "tt_msgq::users must not share a cache line with paint_hint");

#define MAX_WINDOWS TT_XWIN_MAX   /* indexes of the session's HWND table (xwindow.cpp): this process's windows are filled in */
#define FOR_WINDOWS(c) for (tt_window *c = __atomic_load_n(&win_first, __ATOMIC_ACQUIRE); c; c = __atomic_load_n(&c->lnext, __ATOMIC_ACQUIRE))
#define HWND_FROM_INDEX(i) ((HWND)(uintptr_t)(0x10000u | (uint32_t)(i)))   /* generation 1 */
#define MESSAGE_INDEX 0   /* HWND_MESSAGE root parent (0x10000): slot 0 is never allocated to a window */
#define DESKTOP_INDEX 16  /* GetDesktopWindow() is HWND_FROM_INDEX(16) (0x10010) everywhere: that slot never holds a window */
typedef struct {
    UINT cbSize, style; WNDPROC lpfnWndProc; int cbClsExtra, cbWndExtra; HINSTANCE hInstance;
    HICON hIcon; HCURSOR hCursor; HBRUSH hbrBackground; const void *lpszMenuName; const void *lpszClassName; HICON hIconSm;
} WNDCLASSEXW;
typedef struct { UINT style; WNDPROC lpfnWndProc; int cbClsExtra, cbWndExtra; HINSTANCE hInstance; HICON hIcon; HCURSOR hCursor; HBRUSH hbrBackground; const void *lpszMenuName; const void *lpszClassName; } WNDCLASSW;

#define HMONITOR_OF(i) ((HMONITOR)(uintptr_t)(0x6D000 + tt_wl_monitor(i)->id))   /* the monitor at position i now */
typedef struct {
    void *lpCreateParams; HINSTANCE hInstance; HMENU hMenu; HWND hwndParent;
    int cy, cx, y, x; LONG style; const void *lpszName; const void *lpszClass; DWORD dwExStyle;
} CREATESTRUCTW;
typedef struct { POINT ptReserved, ptMaxSize, ptMaxPosition, ptMinTrackSize, ptMaxTrackSize; } MINMAXINFO;
typedef struct { HWND hwnd, hwndInsertAfter; int x, y, cx, cy; UINT flags; } WINDOWPOS;

typedef struct { DWORD dwType, dwSize; HANDLE hDevice; WPARAM wParam; union { struct { USHORT usFlags, pad; USHORT usButtonFlags, usButtonData; ULONG ulRawButtons; LONG lLastX, lLastY; ULONG ulExtraInformation; } mouse; struct { USHORT MakeCode, Flags, Reserved, VKey; UINT Message; ULONG ExtraInformation; } kb; } d; } RAWINPUT;
#define RAW_RING 16384                                      /* divides 1 << 24 */
static_assert((1u << 24) % RAW_RING == 0 && RAW_RING > QINPUT_MAX, "the sequence numbers wrap with the ring; a full queue fits");
struct raw_route { bool on; DWORD flags; HWND target; };
#define SMTO_BLOCK_ 0x1
#define SMTO_ABORTIFHUNG_ 0x2
#define SMTO_NOTIMEOUTIFNOTHUNG_ 0x8
#define SMTO_ERRORONEXIT_ 0x20
#define XM_NO_TIMEOUT 0xFFFFFFFFu
/* QS_* queue status bits */
enum { QS_KEY_ = 0x1, QS_MOUSEMOVE_ = 0x2, QS_MOUSEBUTTON_ = 0x4, QS_POSTMESSAGE_ = 0x8, QS_TIMER_ = 0x10, QS_PAINT_ = 0x20,
       QS_SENDMESSAGE_ = 0x40, QS_HOTKEY_ = 0x80, QS_ALLPOSTMESSAGE_ = 0x100, QS_RAWINPUT_ = 0x400, QS_TOUCH_ = 0x800,
       QS_POINTER_ = 0x1000, QS_INPUT_ = 0x1C07, QS_POSTED_ = QS_POSTMESSAGE_ | QS_ALLPOSTMESSAGE_,
       QS_INTERNAL_ = 0x2000 /* Titania's own TT_WM_* messages: no QS class of Windows' (| QS_KEY_: in the order of input) */ };
enum { MAP_SEND, MAP_POST, MAP_DISPATCH, MAP_CALL, MAP_DIALOG, MAP_N };
extern const void *const tt_defdlgproc_a, *const tt_defdlgproc_w;            /* dialog.cpp */
extern const void *const tt_defmdichildproc_a, *const tt_defmdichildproc_w;  /* controls.cpp */
enum { EVENT_SYSTEM_FOREGROUND_ = 0x0003, EVENT_SYSTEM_MINIMIZESTART_ = 0x0016, EVENT_SYSTEM_MINIMIZEEND_ = 0x0017,
       EVENT_OBJECT_CREATE_ = 0x8000, EVENT_OBJECT_DESTROY_ = 0x8001, EVENT_OBJECT_SHOW_ = 0x8002, EVENT_OBJECT_HIDE_ = 0x8003, EVENT_OBJECT_FOCUS_ = 0x8005,
       EVENT_OBJECT_LOCATIONCHANGE_ = 0x800B, EVENT_OBJECT_NAMECHANGE_ = 0x800C };
/* how a window goes: DestroyWindow; a creation whose WM_CREATE returned -1 (WM_DESTROY and WM_NCDESTROY as
 * Windows sends them, no veto); one whose WM_NCCREATE returned FALSE (WM_NCDESTROY only) */
enum destroy_how { DESTROY_CALL, DESTROY_CREATE_FAILED, DESTROY_NCCREATE_FAILED, DESTROY_THREAD_END, DESTROY_QUIET /* no messages, but its thread lives on */,
                    DESTROY_WITH_PARENT /* asked by its parent's process */ };
enum { RDW_INVALIDATE_ = 0x1, RDW_INTERNALPAINT_ = 0x2, RDW_ERASE_ = 0x4, RDW_VALIDATE_ = 0x8, RDW_NOINTERNALPAINT_ = 0x10,
       RDW_NOERASE_ = 0x20, RDW_NOCHILDREN_ = 0x40, RDW_ALLCHILDREN_ = 0x80, RDW_UPDATENOW_ = 0x100, RDW_ERASENOW_ = 0x200,
       RDW_FRAME_ = 0x400, RDW_NOFRAME_ = 0x800 };
enum : DWORD { RIDEV_REMOVE = 0x1, RIDEV_EXCLUDE = 0x10, RIDEV_PAGEONLY = 0x20, RIDEV_NOLEGACY = 0x30, RIDEV_INPUTSINK = 0x100,
               RIDEV_CAPTUREMOUSE = 0x200, RIDEV_NOHOTKEYS = 0x200, RIDEV_APPKEYS = 0x400, RIDEV_EXINPUTSINK = 0x1000, RIDEV_DEVNOTIFY = 0x2000 };
void tt_dinput_mouse_move(double dx, double dy);
typedef struct { void *params; HINSTANCE inst; HMENU menu; HWND parent; int cy, cx, y, x; LONG style; const void *name, *cls; DWORD ex; } xl_cs;
typedef struct { const void *cls, *title; HANDLE owner; int x, y, cx, cy; DWORD style; LPARAM lp; } xl_mdics;
/* declared inside functions that are tt_user32::name now (a block-scope extern there would name tt_user32::x) */
extern void *tt_session_page(const char *name, int *fd_out);   /* file_lock.cpp: ours only, a whole page */
extern void tt_scroll_forget(HWND);
extern void tt_listbox_forget(HWND);   /* controls.cpp, combobox.cpp, dialog.cpp: the window went without a WM_NCDESTROY */
extern void tt_combo_forget(HWND);
extern void tt_dialog_forget(HWND);
extern pthread_mutex_t tt_wrgn_lock;
extern void tt_gl_window_destroyed(HWND, bool);
extern void tt_gdi_window_destroyed(tt_window *);
extern bool tt_gdi_erase_background(HWND, HDC);
extern "C" uint32_t tt_gdi_held_dirty;
extern "C" WINAPI __attribute__((noinline, cold)) void tt_gdi_flush_held_ms(void);
extern HCURSOR tt_set_cursor_internal(HCURSOR c, bool reapply = false, bool sync_thread = true);
extern bool tt_vk_window_has_wayland_surface(HWND);
extern void tt_vk_window_minimized(void);   /* vulkan.cpp: after every change of tt_window::minimized */
extern "C" const void *tt_builtin_thunk_target(const void *p);
extern "C" WINAPI uint64_t tt_qpc_fast_100ns(void);   /* kernel32.cpp: leaf invariant-TSC 100 ns timestamp (0 XMM spills) */
extern "C" WINAPI uint64_t tt_awake_fast_100ns(void); /* the same without the time the PC slept: every time limit and timer here */
static inline uint64_t awake_ms(void) { return tt_awake_fast_100ns() / 10000; }

namespace tt_user32 {
extern uint32_t monitor_topology_id;
/* defined in one file of the user32.cpp group and used by the others */
int a2w_cut(const char *s, int n, WCHAR *out, int cap);
/* window hooks (user32_hooks.cpp): a bit per type while one is installed anywhere in the process */
enum { WH_MSGFILTER_ = -1, WH_KEYBOARD_ = 2, WH_GETMESSAGE_ = 3, WH_CALLWNDPROC_ = 4, WH_CBT_ = 5, WH_SYSMSGFILTER_ = 6, WH_MOUSE_ = 7,
       WH_CALLWNDPROCRET_ = 12, WH_KEYBOARD_LL_ = 13, WH_MOUSE_LL_ = 14 };
enum { HCBT_MOVESIZE_ = 0, HCBT_MINMAX_ = 1, HCBT_CREATEWND_ = 3, HCBT_DESTROYWND_ = 4, HCBT_ACTIVATE_ = 5, HCBT_CLICKSKIPPED_ = 6,
       HCBT_KEYSKIPPED_ = 7, HCBT_SYSCOMMAND_ = 8, HCBT_SETFOCUS_ = 9 };
constexpr uint32_t HOOK_BIT(int id) { return 1u << (id + 1); }
constexpr uint32_t HOOK_LL_BUSY = 1u << 31;   /* input waits in the low-level hooks' queue (ll_defer) */
extern uint32_t hook_mask;
static inline bool hooked(int id) { return __builtin_expect(__atomic_load_n(&hook_mask, __ATOMIC_RELAXED) & HOOK_BIT(id), 0); }
static inline bool sent_hooked(void) { return __builtin_expect(__atomic_load_n(&hook_mask, __ATOMIC_RELAXED) & (HOOK_BIT(WH_CALLWNDPROC_) | HOOK_BIT(WH_CALLWNDPROCRET_)), 0); }
LRESULT call_hooks(int id, int code, WPARAM wp, LPARAM lp, bool unicode = true);
WINAPI LRESULT call_wndproc_hooked(tt_window *w, UINT m, WPARAM wp, LPARAM lp, uint8_t from, int slot, bool same_thread);
WINAPI __attribute__((noinline)) LRESULT call_wndproc_hooked_kernel(tt_window *w, UINT m, WPARAM wp, LPARAM lp, uint8_t from, int slot);
bool cbt_refuses_activation(HWND h, bool mouse);   /* HCBT_ACTIVATE; callers test hooked(WH_CBT_) */
void hooks_thread_exit(tt_thread *t);
/* orig: the queue entry as peeked; *queued: still in the queue (dropped here when eaten, then false) */
bool input_hook_eats(const MSG *m, bool remove, LPARAM extra, const MSG *orig, bool *queued);
bool mouse_hook_eats(const MSG *m, LRESULT ht, bool remove, LPARAM extra, const MSG *orig, bool *queued);
bool ll_key_eaten(uint8_t vk, DWORD scan, bool ext, bool down, bool sys, bool alt);
bool ll_mouse_eaten(UINT msg, POINT pt, WORD data);
/* (w may be destroyed when it runs; its struct stays) */
struct ll_event { void (*run)(const ll_event &e); tt_window *w; uint32_t a, b, c, d; double x, y; uint32_t epoch; HANDLE hkl; };
enum ll_merge { LL_KEEP, LL_REPLACE, LL_ADD, LL_REPEAT };   /* into the last waiting event of the same kind, window, a and epoch: not, its x/y, their sum, dropped */
bool ll_defer(const ll_event &e, uint32_t mask, ll_merge merge = LL_KEEP);
static inline bool ll_waits(uint32_t mask) { return __builtin_expect(__atomic_load_n(&hook_mask, __ATOMIC_RELAXED) & mask, 0); }
LRESULT call_wndproc_user(tt_window *w, UINT m, WPARAM wp, LPARAM lp);   /* as SendMessage in user mode: an exception reaches the sender's handler */
LRESULT call_wndproc(tt_window *w, UINT m, WPARAM wp, LPARAM lp);        /* a message Windows' kernel sends (tt::KernelCallback) */
LRESULT send_same_thread(tt_window *w, UINT m, WPARAM wp, LPARAM lp, uint8_t from);
__attribute__((noinline)) LRESULT call_wndproc_xlate(tt_window *w, WNDPROC p, UINT m, WPARAM wp, LPARAM lp, bool to, int slot);
int char_acp(WCHAR c, unsigned char out[2]);
bool char_atow(UINT m, WPARAM *wp, int slot);
WPARAM char_wtoa(WPARAM wp);
void clamp_clip(void);
bool class_name_from(const void *name, bool unicode, WCHAR *out);
int client_h(const tt_window *w);
void client_origin(tt_window *w, LONG *x, LONG *y);
int client_w(const tt_window *w);
extern HCURSOR current_cursor;
uint32_t current_dpi_ctx(void);
void window_dpi_scale_rect(const tt_window *w, RECT *rc, bool screen_coords);
void window_dpi_rect_in(const tt_window *w, RECT *rc, bool screen_coords);
void window_dpi_client_to_screen(const tt_window *w, POINT *p);
void window_dpi_screen_to_client(const tt_window *w, POINT *p);
void window_dpi_map_origin(const tt_window *w, LONG *x, LONG *y, LONG *cw);
void window_dpi_swp_in(const tt_window *w, int *x, int *y, int *cx, int *cy, UINT flags);
POINT window_dpi_point_for(const tt_window *w, POINT p);
alignas(8) extern POINT cursor_pos;
extern pthread_mutex_t input_state_lock;   /* leaf lock for cursor_pos, vcur_x/y, clip_rect/active, pointer_locked/lock_from_warp/pointer_window; NEVER held across tt_wl_* */
extern struct tt_msgq dead_queue;
tt_window *deepest_child(tt_window *w, POINT pt);
tt_window *wheel_target(tt_window *w, POINT pt, tt_window *focus, bool *under);
bool on_window(tt_window *c, POINT p);
void descendants(HWND parent, std::vector<HWND> &out);
BOOL destroy_window(tt_window *w, destroy_how how);
bool drag_by_setwindowpos(tt_window *w);
HWND embed_root(tt_window *w);
void embed_sync(tt_window *w);
HINSTANCE class_inst(HINSTANCE i);   /* the module a class or window belongs to: NULL names the exe */
/* a class name or atom as the class list is searched by: made before win_lock is taken (it reads program memory) */
struct class_key {
    ATOM atom = 0;
    bool too_long = false;
    WCHAR name[257];
    HINSTANCE inst;   /* the module whose own classes come first */
    class_key(const void *n, bool unicode, HINSTANCE i = NULL) : inst(class_inst(i)) {
        if ((uintptr_t)n < 0x10000) atom = (ATOM)(uintptr_t)n;
        too_long = !class_name_from(n, unicode, name);
    }
};
/* any: with another module's class when there is no better one (Windows: not found) */
tt_class *find_class(const class_key &k, bool any);   /* win_lock held */
tt_class *find_or_system_class(const class_key &k, bool any, tt_class *copy);   /* copy: the class as found, under win_lock */
tt_class *find_class_of(const void *name, HINSTANCE inst, bool unicode, tt_class *copy);   /* (win32u_ext.cpp) */
WNDPROC dual_proc(WNDPROC p, bool unicode);
WNDPROC dual_defproc_only(WNDPROC p, bool unicode);
WNDPROC dual_ctrl_proc(WNDPROC p, bool unicode);
WNDPROC dual_thunk_base(WNDPROC p, bool *is_w = nullptr);
DWORD fix_exstyle(DWORD style, DWORD ex);
WINAPI bool foreign(HWND h, tt_xwin_info *i);
void foreign_children(HWND parent, std::vector<xm_win> &out);
void foreign_descendants(HWND parent, std::vector<xm_win> &out);
bool foreign_match(const xm_win &w, const void *cls, const void *title, bool unicode);
bool foreign_parent_origin(const tt_window *w, LONG *x, LONG *y);
bool foreign_strings(HWND h, std::vector<WCHAR> *cls, std::vector<WCHAR> *text);
void foreign_thread_toplevels(DWORD tid, std::vector<HWND> &out);
void foreign_toplevels(std::vector<HWND> &out);
void foreign_toplevels_ex(std::vector<xm_win> &out, bool msg_only);
void foreign_toplevels_both(std::vector<xm_win> &top_out, std::vector<xm_win> &msg_out);
void frame_insets(DWORD style, DWORD exstyle, RECT *ins, bool child);
int padded_border();
int toplevel_border(DWORD style, DWORD exstyle, int border, int pad);
extern __thread MSG get_trail;
bool get_trail_take(MSG *m, HWND h, UINT first, UINT last, bool remove);
void handle_internal(MSG *m);
bool hit_test_input(MSG *m, bool remove, uint16_t input_src, LPARAM extra, const MSG *orig, bool *queued);
void drop_input(const MSG *m);
void hotkeys_window_destroyed(HWND h);
void pointer_window_destroyed(HWND h);
void rawinput_window_destroyed(HWND h);
void pointer_defwndproc_touch(LPARAM lp);
void pointer_note_retrieved(uint32_t frame_id, uint16_t pointer_id);
void pointer_record_mouse(HWND target, POINT pt, DWORD mouse_flags, DWORD mouse_data = 0);
bool hwnd_matches(HWND filter, HWND h);
template <class T>
struct FiberProxy {
    tt::FiberVal<T> v;
    FiberProxy() = default;
    FiberProxy(const FiberProxy &) = delete;
    FiberProxy &operator=(const FiberProxy &) = delete;
    __attribute__((always_inline)) operator T() const { return v.get(); }
    __attribute__((always_inline)) T operator=(T x) { v.set(x); return x; }
};
extern FiberProxy<ULONG_PTR> injected_extra;
extern __thread LPARAM last_msg_extra;
extern FiberProxy<bool> in_send_input;
extern __thread bool in_system_cursor_move;
extern __thread uint32_t cur_input_src_device;
extern __thread uint32_t cur_input_src_origin;
/* Per-fiber small-buffer stack: zero heap/vector ops at common nesting depths (<= InlineN),
 * dynamic realloc growth on deeper nesting with zero artificial limits and OOM safety. */
template <class T, size_t InlineN = 8>
struct small_fiber_stack {
    size_t n = 0;
    size_t cap = 0;
    T *extra = nullptr;
    T fixed[InlineN];
    ~small_fiber_stack() { free(extra); }
    static WINAPI __attribute__((noinline, cold)) bool grow_slow(small_fiber_stack *s, size_t need)
    {
        size_t ncap = s->cap ? s->cap : 8u;
        while (ncap < need) {
            if (ncap > (SIZE_MAX / 2u)) { ncap = need; break; }
            ncap *= 2u;
        }
        size_t bytes = 0;
        if (!tt::checked_mul(ncap, sizeof(T), &bytes)) return false;
        T *p = (T *)realloc(s->extra, bytes);
        if (!p) return false;
        s->extra = p;
        s->cap = ncap;
        return true;
    }
    __attribute__((always_inline)) bool push(const T &v, size_t *depth_out)
    {
        size_t d = n;
        if (__builtin_expect(d < InlineN, 1)) {
            fixed[d] = v;
            n = d + 1u;
            *depth_out = d;
            return true;
        }
        size_t idx = d - InlineN;
        if (__builtin_expect(idx >= cap, 0) && !grow_slow(this, idx + 1u)) return false;
        extra[idx] = v;
        n = d + 1u;
        *depth_out = d;
        return true;
    }
    __attribute__((always_inline)) T at(size_t i) const
    {
        return i < InlineN ? fixed[i] : extra[i - InlineN];
    }
    __attribute__((always_inline)) void truncate(size_t target)
    {
        if (n > target) n = target;
    }
};
struct input_src_frame { uint32_t dev, orig; uint64_t owner; };
extern tt::FiberObj<small_fiber_stack<input_src_frame>> input_src_stack;
/* GetCurrentInputMessageSource's values while the program handles one message; the outer ones are back afterwards, also when
 * an exception or a longjmp leaves the handler. Only where one of them is not 0: the common send and dispatch have none.
 * Stored OS-thread-scoped (Win11 THREADINFO); restores are gated on originating thread serial so fiber migration cannot clobber another thread. */
void input_src_restore(void *p);
struct input_src_scope {
    uint32_t prev_dev = 0, prev_orig = 0;
    uint64_t owner = 0;
    size_t depth = 0;
    bool pushed = false;
    tt::UnwindUndo on_unwind;
    __attribute__((always_inline)) explicit input_src_scope(uint16_t src)
        : owner(tt_issuer()),
          on_unwind([this]() -> void * {
              prev_dev = cur_input_src_device;
              prev_orig = cur_input_src_origin;
              if (auto *st = input_src_stack.get()) {
                  if (st->push({ prev_dev, prev_orig, owner }, &depth)) {
                      pushed = true;
                      return (void *)(uintptr_t)(depth + 1u);
                  }
              }
              return nullptr;
          }, input_src_restore)
    { cur_input_src_device = src & 0xFFu; cur_input_src_origin = (src >> 8) & 0xFFu; }
    __attribute__((always_inline)) ~input_src_scope()
    {
        on_unwind.back();
        if (pushed) {
            if (auto *st = input_src_stack.peek()) st->truncate(depth);
        }
        if (tt_issuer() == owner) {
            cur_input_src_device = prev_dev;
            cur_input_src_origin = prev_orig;
        }
    }
};
void mouse_move_record(LONG x, LONG y, ULONG_PTR extra);
bool is_descendant(const tt_window *c, HWND root);
uint64_t key_chars_pack(const WCHAR *c, int n, bool dead, bool sys);
bool key_class(uint16_t qs, UINT msg);
void key_input(tt_window *w, uint32_t evdev, bool down, uint32_t utf32, bool repeat, uint8_t force_vk);
bool hotkey_pressed(uint8_t vk, bool repeat);
extern WCHAR input_dead;
extern bool altgr_ctrl;
extern bool alt_alone;
extern uint8_t key_state[256];
extern uint8_t key_pressed_async[256];   /* went down since the last GetAsyncKeyState (its bit 0) */
extern uint64_t key_async_seq[256];      /* bumped on async key_state changes; drives lazy GetKeyState sync on other threads */
WINAPI SHORT tt_GetKeyState(int vk);
volatile uint64_t *last_input_word(void);
extern __thread DWORD last_msg_time;
bool lb_strings(tt_window *w, UINT m);
void mark_needs_paint(tt_window *w);
int monitor_from_rect(const RECT *r, bool *on_screen = nullptr);
int window_monitor(const tt_window *w, bool *on_screen = nullptr);
WINAPI int monitor_h(tt_monitor *m);
int monitor_index(HMONITOR h);
WINAPI uint32_t current_dpi_ctx_pub(void);
WINAPI UINT monitor_dpi_pub(int i);
WINAPI UINT system_dpi_pub(void);
[[gnu::noinline]] void check_window_dpi_changed(tt_window *w, UINT new_dpi_override = 0);
WINAPI RECT monitor_phys_rect(int i);
WINAPI RECT monitor_rect(int i);
WINAPI RECT virtual_desktop_rect(void);
WINAPI int monitor_w(tt_monitor *m);
WPARAM mouse_keys(void);
DWORD msg_time(void);
void msg_wtoa(MSG *m, bool remove);
WINAPI int MulDiv_(int a, int b, int c);
void nc_calc(tt_window *w, DWORD style, DWORD ex, RECT *r);
void note_input(void);
extern __thread int input_batch_depth;
extern __thread bool input_batch_noted;
void OffsetRect_(RECT *r, int dx, int dy);
void overlay_uncover(tt_window *ov);
extern __thread uint32_t paint_seq;
extern bool pointer_locked;
extern bool locked_moved;
extern uint32_t cursor_epoch, lock_epoch;   /* the program moved the cursor or the pointer lock changed; the latter alone (motion that waited for a hook) */
void set_pointer_locked(bool locked);   /* caller holds input_state_lock */
static inline void cursor_moved_by_program(void) { __atomic_store_n(&cursor_epoch, cursor_epoch + 1, __ATOMIC_RELAXED); }   /* caller holds input_state_lock */
extern bool lock_from_warp;
void update_pointer_mode(void);   /* the pointer lock and ClipCursor confinement the cursor, the clip and the active window ask for */
void pointer_mode_cache_invalidate_locked(void);   /* caller holds input_state_lock */
bool pointer_message(UINT m, WPARAM wp, LPARAM lp);
extern tt_window *pointer_window;
void post_chars(tt_window *w, UINT msg, const WCHAR *c, int n, LPARAM lp);
void post_mouse(tt_window *w, UINT msg, WPARAM extra);
void post_raw(RAWINPUT *ri, bool remote_fg_consumed = false);
void post_raw_key(uint8_t scan, bool ext, uint8_t vk, bool down, bool remote_fg_consumed = false);
WINAPI int proc_dpi_aware(void);   /* the process DPI awareness (0 unaware, 1 system, 2 per monitor): the coordinate space */
extern uint32_t proc_dpi_ctx;
[[gnu::noinline]] void process_sent(struct tt_msgq *q);
WNDPROC proc_for(WNDPROC p, bool unicode, bool want_unicode, bool force_handle = false);
bool proc_from_handle(const void *h, WNDPROC *p, bool *unicode);
void props_free(tt_window *w);
bool pt_in(const RECT &r, POINT p);
void put(std::vector<uint8_t> &v, const void *p, size_t n);
static inline uint32_t qs_report(uint16_t qs)
{
    if (!(qs & QS_INTERNAL_)) return qs;
    return QS_INTERNAL_ | ((qs & QS_KEY_) ? (uint32_t)QS_KEY_ : (uint32_t)QS_POSTED_);
}
bool queue_input(tt_thread *t, HWND h, UINT m, WPARAM w, LPARAM l, bool hw = false, uint64_t xc = 0, uint16_t input_src = 0);
WINAPI __attribute__((noinline, cold)) struct tt_msgq *queue_of_slow(tt_thread *t);
static inline __attribute__((always_inline)) struct tt_msgq *queue_of(tt_thread *t)
{
    if (__builtin_expect(!t, 0)) return &dead_queue;
    struct tt_msgq *q = __atomic_load_n(&t->msgq, __ATOMIC_SEQ_CST);
    if (__builtin_expect(q != nullptr, 1)) return q;
    return queue_of_slow(t);
}
WINAPI __attribute__((noinline, cold)) void msgq_lock_slow(uint32_t *lk);
WINAPI bool msgq_grow(struct tt_msgq *q);
WINAPI __attribute__((noinline, cold)) void msgq_unlock_wake(uint32_t *lk);
WINAPI __attribute__((noinline, cold)) void msgq_nosuspend_leave_slow(void);
WINAPI __attribute__((noinline, cold)) BOOL queue_post_slow_ms(tt_thread *t, HWND h, UINT m, WPARAM w, LPARAM l);
void paint_dirty_set(struct tt_msgq *q, tt_window *w, bool dirty);
void msgq_aux_free(struct tt_msgq *q);
/* program: a program's PostMessage, which counts against QPOST_MAX (false: no room, or the thread ended) */
bool queue_post(tt_thread *t, HWND h, UINT m, WPARAM w, LPARAM l, bool hw = false, uint16_t qs = 0, uint64_t xc = 0, uint32_t pointer_frame_id = 0, uint16_t input_src = 0, bool program = false);
static inline bool queue_post_program(tt_thread *t, HWND h, UINT m, WPARAM w, LPARAM l) { return queue_post(t, h, m, w, l, false, 0, 0, 0, 0, true); }
bool queue_sent(tt_thread *t, tt_sent *s);
void remove_entry(struct tt_msgq *q, int i);   /* from the ring, under its lock; the others stay in order */
extern int queues_live;
bool raw_get(HANDLE h, RAWINPUT *out);
void raw_invalidate(HANDLE h);
int raw_index_locked(uintptr_t v);
extern pthread_mutex_t raw_lock;
bool raw_nolegacy(const uint64_t &w);
bool raw_on(const uint64_t &w);
extern RAWINPUT raw_ring[RAW_RING];
raw_route raw_route_get(const uint64_t &w);
uint64_t raw_route_word(const raw_route &r);
extern uint32_t raw_tag[RAW_RING];
void redraw_locked(tt_window *w, const pixman_region32_t *rgn, UINT f);
void redraw_parent_area(tt_window *child, RECT r);
void redraw_parent_on_child_resize(tt_window *child, const RECT &old_r);
void clip_update_tree(tt_window *w);
void propagate_child_move_update(tt_window *w, const RECT &old_rect, bool z_changed = false);
void invalidate_resize_update(tt_window *w, LONG old_cw, LONG old_ch, bool erased_now, bool full_redraw);
void scroll_window_update(tt_window *w, int dx, int dy, const RECT &moved, const RECT &clip, pixman_region32_t *out_rgn);
bool ancestor_needs_paint(const tt_window *w);
void redraw_tree(tt_window *root);
void erase_now(HWND h);
bool focus_within(HWND top);
ATOM register_class(const WNDCLASSEXW *wc, bool unicode, bool dual = false, int fixed = -1);
bool is_defproc(const void *p, bool *is_w = nullptr);
__attribute__((noinline)) bool runtime_takes_unicode(const tt_window *w, const void *p, bool unicode, UINT m);
LRESULT send_message(HWND h, UINT m, WPARAM wp, LPARAM lp);
bool send_message_ex(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from, UINT flags, UINT timeout, LRESULT *res);
WINAPI LRESULT send_message_from(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from);
void send_notify(HWND h, UINT m, WPARAM wp, LPARAM lp);
WINAPI bool same_input_queue(DWORD a, DWORD b);
WINAPI bool is_interactive_winsta(void);
void clip_cursor_reset(void);
void clip_cursor_reset_owned(void);
void xproc_focus_lost(void);
tt_window *zlist_first_locked(HWND parent);
bool is_unlinked_window(const tt_window *w);
void attached_queue_tids(DWORD tid, std::vector<DWORD> &out);
void cursor_on_attach(DWORD from, DWORD to);
bool allows_layered_child(void);
bool paintable_on_screen(const tt_window *w);
extern uint32_t idle_peek_notified;
extern uint64_t idle_peek_fast_100ns;
void *idle_enter(void);
void idle_leave(void *shm);
WINAPI __attribute__((noinline)) void idle_peek_empty(uint64_t awake100);
WINAPI __attribute__((noinline)) void idle_peek_got_msg(void);
void cursor_thread_exit(DWORD tid);
void sync_queue_cursor_state(DWORD tid);
void attach_thread_exit(DWORD tid);
void send_size_move(tt_window *w);
void send_create_size(tt_window *w, bool shown);
bool sent_abandon(tt_sent *s);
void sent_drop_waiting(struct tt_msgq *q, HWND h);
void sent_frames_ended(tt_thread *t);
void sent_free_unwaited(tt_sent *s);
tt_sent *sent_async_alloc(void);
void sent_async_free(tt_sent *s);
void set_active(tt_window *w);
bool set_active_cas(tt_window *w, HWND expected);
extern bool desktop_fg;   /* SetForegroundWindow(GetDesktopWindow()): SetFocus/SetActiveWindow stay thread-local until foreground returns */
WINAPI HWND set_capture(HWND h);
void set_key_state(uint8_t vk, bool down);
void set_title(tt_window *w, const WCHAR *t);
WINAPI LONG_PTR set_window_long(HWND h, int idx, LONG_PTR v, bool unicode, unsigned size = sizeof(LONG_PTR));   /* size: 4 for SetWindowLong */
#ifndef ERROR_INVALID_INDEX
#define ERROR_INVALID_INDEX 1413u
#endif
bool extra_ok(const tt_window *w, int idx, size_t size);   /* a program may touch these window extra bytes */
/* w->extra goes with its window: destroy_window, which runs on the window's own thread, frees it under win_lock.
 * That thread copies the bytes (extra_ok checked) directly, another one under win_lock: false once it went */
WINAPI __attribute__((noinline, cold)) bool extra_copy_xthread(tt_window *w, int idx, void *get, const void *set, size_t n);
WINAPI __attribute__((noinline, cold)) LONG_PTR extra_read_xthread(tt_window *w, int idx, size_t n);
static inline bool extra_copy(tt_window *w, int idx, void *get, const void *set, size_t n)
{
    if (__builtin_expect(w->thread != tt_current(), 0)) return extra_copy_xthread(w, idx, get, set, n);
    if (get) memcpy(get, w->extra + idx, n);
    if (set) memcpy(w->extra + idx, set, n);
    return true;
}
static inline LONG_PTR extra_read(tt_window *w, int idx, size_t n)
{
    if (__builtin_expect(w->thread != tt_current(), 0)) return extra_read_xthread(w, idx, n);
    if (n == sizeof(LONG)) { LONG lv; memcpy(&lv, w->extra + idx, sizeof lv); return lv; }
    LONG_PTR v; memcpy(&v, w->extra + idx, sizeof v); return v;
}
void zlist_sync_locked(tt_window *w);
void set_window_owner_locked(tt_window *w, HWND new_owner);
extern uint32_t total_owned_count;
extern uint32_t foreign_parent_child_count;
bool set_zorder(tt_window *w, HWND after, bool no_owner_zorder = false, std::vector<HWND> *owned_notified = nullptr);
void activate_change(tt_window *nw, bool click_active = false);
void activate_local_change(tt_window *prev_w, tt_window *next_w);
HWND queue_active_window(tt_window *w);
HWND queue_bg_focus_window(tt_window *w);
bool queue_focus_within(tt_window *w, HWND top);
void queue_set_focus(tt_window *w, HWND to);
void activate_app(tt_thread *t, bool on, DWORD other_tid);   /* WM_ACTIVATEAPP to every top-level window of the thread */
WINAPI BOOL set_window_pos_internal(HWND h, HWND after, int x, int y, int cx, int cy, UINT flags, bool force_move, bool check_unlinked = true);
void placement_forget(HWND h);
void placement_on_show(tt_window *w, bool was_min, bool was_max, int cmd = 0);
bool placement_restore_to_max(HWND h);
RECT compute_min_rect(tt_window *w);
bool placement_get_min_pos(HWND h, POINT *pt);
extern int show_cursor_count;
bool shown_on_screen(const tt_window *w);
bool parent_shown(const tt_window *w);
SIZE parent_client_size(const tt_window *w);
void sorted_children(HWND parent, std::vector<HWND> &out, bool msg_only = false);
RECT surface_of(tt_window *w);
void surface_origin(tt_window *w, LONG *x, LONG *y);
bool rect_covers_monitor(const tt_window *w, const RECT *r, int *mon = nullptr);
bool sync_backend(tt_window *w);
bool set_fs_mode(int mon, int w, int h);
void restore_fs_mode(int mon);
void sync_toplevel(tt_window *w);
BOOL show_window(HWND h, int cmd, bool from_swp, bool *size_needed_out, bool from_api = false);
bool test_hooks_on(void);
int text_back(const WCHAR *src, int n, void *buf, int cap, bool ansi, bool term);
extern __thread uint32_t thread_dpi_ctx;
static inline uint32_t current_dpi_ctx_fast(void)
{
    uint32_t t = thread_dpi_ctx;
    if (t) return t;
    uint32_t p = __atomic_load_n(&proc_dpi_ctx, __ATOMIC_RELAXED);
    return p ? p : 0x6010u /* DPI_CTX_UNAWARE */;
}
extern uint32_t win_actctx_count;
extern void *win_actctx[MAX_WINDOWS];
/* (WINAPI: the program's procedure gets the first four as they came) */
WINAPI __attribute__((noinline)) LRESULT call_proc_in_other_ctx(HWND h, UINT m, WPARAM wp, LPARAM lp, WNDPROC p, uint32_t ctx, tt_window *w);
void call_timer_in_ctx(tt_window *w, void (WINAPI *proc)(HWND, UINT, UINT_PTR, DWORD), HWND h, UINT m, UINT_PTR id, DWORD time);
/* a window procedure runs in its window's DPI and activation context, and the caller's is back afterwards.
 * The process context is known here: creating the window decided it. */
static inline __attribute__((always_inline)) LRESULT call_proc_in_ctx(tt_window *w, WNDPROC p, HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    uint32_t saved = thread_dpi_ctx, pc = __atomic_load_n(&proc_dpi_ctx, __ATOMIC_RELAXED);
    uint32_t ctx = w->dpi_ctx == (pc ? pc : 0x6010u /* DPI_CTX_UNAWARE */) ? 0 : w->dpi_ctx;
    if (__builtin_expect(ctx != saved || (saved && tt_undos.top != tt_undos.e) ||
                         __atomic_load_n(&win_actctx_count, __ATOMIC_RELAXED) || ::tt_actctx_used, 0))
        return call_proc_in_other_ctx(h, m, wp, lp, p, ctx, w);
    uint64_t owner = tt_issuer();
    LRESULT r = p(h, m, wp, lp);
    if (__builtin_expect(thread_dpi_ctx != saved && tt_issuer() == owner, 0))
        thread_dpi_ctx = saved;
    return r;
}
extern __thread int thread_dpi_hosting;
bool thread_hung(tt_thread *t);
int title_len_a(HWND h);
int title_len_w(HWND h);
int title_text_a(HWND h, LPSTR buf, int n);
int title_text_w(HWND h, LPWSTR buf, int n);
void track_motion(void);
void track_hover_timer(HWND h);
bool window_timer(HWND h, UINT_PTR id, UINT ms, void *proc, bool sys, bool arm);
void track_pointer_left(void);
LRESULT WINAPI tt_DefWindowProcA(HWND h, UINT m, WPARAM wp, LPARAM lp);
LRESULT WINAPI tt_DefWindowProcW(HWND h, UINT m, WPARAM wp, LPARAM lp);
WINAPI BOOL tt_DestroyWindow(HWND h);
WINAPI LRESULT tt_DispatchMessageW(const MSG *m);
WINAPI BOOL tt_EnableWindow(HWND h, BOOL e);
WINAPI HWND tt_GetAncestor(HWND h, UINT f);
WINAPI int tt_GetClassNameA(HWND h, LPSTR buf, int n);
WINAPI int tt_GetClassNameW(HWND h, LPWSTR buf, int n);
WINAPI HWND tt_GetDesktopWindow(void);
WINAPI UINT tt_GetDoubleClickTime(void);
WINAPI int tt_GetSystemMetrics(int i);
WINAPI BOOL tt_PeekMessageW(MSG *m, HWND h, UINT a, UINT b, UINT flags);
WINAPI BOOL tt_PostMessageA(HWND h, UINT m, WPARAM wp, LPARAM lp);
WINAPI BOOL tt_PostMessageW(HWND h, UINT m, WPARAM wp, LPARAM lp);
WINAPI void tt_PostQuitMessage(int code);
WINAPI BOOL tt_RedrawWindow(HWND h, const RECT *r, void *rgn, UINT f);
WINAPI LRESULT tt_SendMessageW(HWND h, UINT m, WPARAM w, LPARAM l);
WINAPI BOOL tt_SetCursorPos(int x, int y);
WINAPI HWND tt_SetFocus(HWND h);
HWND drop_focus(HWND to);   /* SetFocus(NULL); to: what WM_KILLFOCUS names */
HWND get_active_window(void);
WINAPI HWND tt_SetParent(HWND h, HWND p);
WINAPI BOOL tt_SetWindowPos(HWND h, HWND after, int x, int y, int cx, int cy, UINT flags);
WINAPI BOOL tt_ShowOwnedPopups(HWND h, BOOL show);
WINAPI BOOL tt_ShowWindow(HWND h, int cmd);
int to_unicode_ex_impl(UINT vk, UINT scan, const BYTE *st, LPWSTR buf, int n, UINT flags, HANDLE l);
WINAPI int tt_ToUnicodeEx(UINT vk, UINT scan, const BYTE *st, LPWSTR buf, int n, UINT flags, HANDLE l);
WINAPI BOOL tt_TranslateMessage(const MSG *m);
void update_client(tt_window *w, bool ask = false, bool use_params = false,
                   const RECT *old_rect = nullptr, const RECT *old_client = nullptr,
                   const WINDOWPOS *wp = nullptr);
bool upd_has_client_dirty(const tt_window *w);
void upd_changed(tt_window *w);
extern pthread_mutex_t upd_lock;
bool value_char_msg(UINT m);
std::vector<tt_window *> visible_children(tt_window *w);
void wake_painters(tt_window *w, const tt_thread *painted, int depth = 0);   /* under upd_lock */
int w2a_cut(const WCHAR *s, int n, char *out, int cap);
int wcscmp_ci(const WCHAR *a, const WCHAR *b);
void wehooks_thread_exit(tt_thread *t);
void windows_thread_exit(tt_thread *t);
void kbd_thread_exit(tt_thread *t);
void desktop_thread_exit(tt_thread *t);
HANDLE get_input_desktop(void);
int get_input_desktop_obj(void);
WINAPI int get_thread_desktop_obj(tt_thread *t);
bool thread_on_input_desktop(void);
void desktop_window_created(HWND h, tt_thread *t);
void desktop_window_destroyed(HWND h);
int desktop_window_obj(HWND h);
HANDLE thread_hkl_of(tt_thread *t);
void wev_local(DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time, bool remote, uint32_t pid, tt_thread *me);
void wev_run(tt_sent *s);
void window_event(DWORD ev, tt_window *w);
void client_event(DWORD ev, tt_window *w);   /* OBJID_CLIENT */
HWND window_from_point(POINT pt);
HWND window_from_point_geom(POINT pt);
extern tt_window *windows[MAX_WINDOWS];
void win_link(tt_window *w);
extern pthread_mutex_t win_lock;
void win_unlink(tt_window *w);
extern HWND wl_focus_hwnd;
extern bool wl_focus_seen;
bool xcall(HWND h, uint32_t op, uint64_t wp, uint64_t lp, uint64_t a0, uint64_t a1, LRESULT *res, bool async);
void xchild_note(HWND parent, HWND child, bool add);
bool xc_notify(tt_thread *t, HWND h, UINT op, WPARAM w, LPARAM l, uint64_t a0 = 0, uint64_t a1 = 0);
void destroy_on_thread(tt_thread *t, HWND h, bool quiet = false);   /* t destroys its window when it next handles sent messages; quiet: the window gets none */
void xchildren_of(HWND parent, std::vector<HWND> &out);
void *xl_str(const void *s, bool to_uni);
void xm_answer(tt_sent *s, DWORD status = 0);   /* status: not the result but this error */
bool xm_call(HWND h, tt_xm_hdr *req, const void *data, size_t n, tt_xm_hdr *rep, std::vector<uint8_t> *out, UINT flags = 0, UINT timeout = XM_NO_TIMEOUT);
BOOL xproc_callback(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from, SENDASYNCPROC_ cb, ULONG_PTR data);
bool xproc_send(HWND h, UINT m, WPARAM wp, LPARAM lp, uint8_t from, UINT flags, UINT timeout, LRESULT *res);
void xwatch_parent(pid_t pid);
extern tt_window *win_first, *win_last;
extern uint32_t win_live_count;
extern uint32_t win_peak_count;
extern bool has_custom_desktop;
extern int q_lookups;
extern double vcur_x, vcur_y;
extern int64_t zorder_top, zorder_bottom;
extern HWND focus_hwnd, active_hwnd, capture_hwnd;
extern RECT clip_rect;
extern bool clip_active;
extern uint64_t raw_mouse_rt, raw_kbd_rt;
void frame_insets(DWORD style, DWORD exstyle, RECT *ins);
void frame_insets(const tt_window *w, RECT *ins);
enum pe_defproc_id { PE_DEFWND_A, PE_DEFWND_W, PE_DEFDLG_A, PE_DEFDLG_W };
WNDPROC pe_defproc(int id, WNDPROC fallback);
WNDPROC host_proc_out(WNDPROC p);
struct xm_placement {
    uint32_t length, flags, showCmd;
    int32_t min_x, min_y, max_x, max_y;
    int32_t norm_l, norm_t, norm_r, norm_b;
};
static_assert(sizeof(xm_placement) == 44, "one layout for 32- and 64-bit processes");
bool placement_local_query(HWND h, xm_placement *out);
bool xproc_get_placement(HWND h, xm_placement *out);
BOOL attach_thread_input_internal(DWORD from, DWORD to, BOOL attach);
HANDLE load_keyboard_layout_ex_impl(HANDLE hkl, LPCWSTR klid, UINT flags);
void WINAPI tme_hover_timer_proc(HWND h, UINT, UINT_PTR, DWORD);
void WINAPI flash_timer_proc(HWND h, UINT, UINT_PTR, DWORD);   /* FlashWindowEx goes on */
void track_nc_leave_if_idle(HWND h);
extern uint64_t xproc_fg;   /* alignas(8) packed (pid << 32) | (uint32_t)hwnd of peer owning foreground */
void xproc_fg_clear(void);
void xproc_notify_foreground(HWND h);
bool xproc_broadcast_raw_mouse(LONG dx, LONG dy, USHORT usFlags, bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash);
bool xproc_other_fg_active(HWND *out_hwnd = nullptr, pid_t *out_pid = nullptr);
void desktop_init_for_rawinput(void);
uint32_t get_thread_desktop_hash(tt_thread *t);
uint32_t desktop_window_hash(HWND h);
bool raw_foreground_active(void);
void raw_focus_clear(HWND h);   /* h loses the compositor's keyboard: wl_focus_hwnd and the shared foreground go to the active window (unasked) or none */
bool post_raw_remote_mouse(LONG dx, LONG dy, USHORT usFlags, bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash);
bool xproc_print_window(HWND h, HDC dc, UINT flags);
} // namespace tt_user32
using namespace tt_user32;
void tt_user_on_focus_keys(tt_window *w, const uint32_t *evdev, size_t n);   /* keys held at wl_keyboard.enter (user32_events.cpp) */
extern uint32_t tt_richedit_dirty_scroll_count;   /* richedit.cpp: RichEdits with deferred scrollbar/style layout */
WINAPI __attribute__((noinline, cold)) void tt_richedit_flush_scroll_if_dirty(HWND h);
void tt_richedit_window_destroyed(tt_window *w);

/* hot helpers, inline in every file */
static_assert(sizeof(POINT) == sizeof(uint64_t) && offsetof(POINT, x) == 0 && offsetof(POINT, y) == 4, "POINT packed layout");
typedef uint64_t __attribute__((may_alias)) tt_u64_alias_t;
static inline POINT cursor_pos_get(void)
{
    uint64_t v = __atomic_load_n((const tt_u64_alias_t *)&cursor_pos, __ATOMIC_ACQUIRE);
    return POINT{ (LONG)(uint32_t)v, (LONG)(uint32_t)(v >> 32) };
}
static inline void cursor_pos_store_locked(LONG x, LONG y)
{
    uint64_t v = (uint64_t)(uint32_t)x | ((uint64_t)(uint32_t)y << 32);
    __atomic_store_n((tt_u64_alias_t *)&cursor_pos, v, __ATOMIC_RELEASE);
}
static inline void cursor_pos_store(LONG x, LONG y)
{
    cursor_pos_store_locked(x, y);
    mouse_move_record(x, y, in_send_input ? (ULONG_PTR)injected_extra : 0);
}
/* the end of a no-suspend region, inline up to the rare stop */
static inline __attribute__((always_inline)) void msgq_region_leave(void)
{
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(--tt_nosuspend == 0, 1)) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (__builtin_expect(tt_suspend_pending != 0, 0))
            msgq_nosuspend_leave_slow();
    }
}
extern "C" WINAPI bool tt_thread_has_teb_ms(void);
static inline __attribute__((always_inline)) tt_thread *ensure_thread_ms(void)
{
    return __builtin_expect(tt_thread_has_teb_ms(), 1) ? tt_current() : tt_ensure_thread_slow();
}
/* A no-suspend region as long as it lives, except where its holder calls the program (calls_out): a thread ended in between left
 * its counts raised, and the queue, or those of all ended threads, was never freed */
struct queue_ref {
    struct tt_msgq *q;
    bool held, region;
    /* the calling thread's own queue cannot be retired while it runs: no counting (review 99 N1) */
    explicit queue_ref(tt_thread *t, bool calls_out = false) : held(false), region(false)
    {
        if (tt_thread_has_teb_ms() && tt_current() == t) { q = queue_of(t); return; }
        tt_nosuspend_enter();
        __atomic_add_fetch(&q_lookups, 1, __ATOMIC_SEQ_CST);
        q = queue_of(t);
        held = q != &dead_queue;
        if (held) __atomic_add_fetch(&q->users, 1, __ATOMIC_SEQ_CST);
        __atomic_sub_fetch(&q_lookups, 1, __ATOMIC_SEQ_CST);
        if (!(region = !calls_out)) msgq_region_leave();
    }
    ~queue_ref()
    {
        if (held) __atomic_sub_fetch(&q->users, 1, __ATOMIC_RELEASE);
        if (region) msgq_region_leave();
    }
    queue_ref(const queue_ref &) = delete;
    queue_ref &operator=(const queue_ref &) = delete;
};
static inline void sent_xunref(tt_sent *s)
{
    if (__atomic_sub_fetch(&s->xrefs, 1, __ATOMIC_ACQ_REL) == 0) {
        free(s->xbuf);
        free(s->xpend);
        free(s);
    }
}
static inline __attribute__((always_inline)) void msgq_lock(struct tt_msgq *q)
{
    tt_nosuspend_enter();
    uint32_t c = 0;
    if (__builtin_expect(!__atomic_compare_exchange_n(&q->qlock, &c, 1u, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
        msgq_lock_slow(&q->qlock);
}
static inline __attribute__((always_inline)) void msgq_unlock(struct tt_msgq *q)
{
    /* (SEQ_CST: a poster looks at msg_waiting next; on x86 any exchange is a full barrier) */
    if (__builtin_expect(__atomic_exchange_n(&q->qlock, 0u, __ATOMIC_SEQ_CST) != 1u, 0))
        msgq_unlock_wake(&q->qlock);
    msgq_region_leave();
}
struct msgq_guard {
    struct tt_msgq *q;
    explicit msgq_guard(struct tt_msgq *q_) : q(q_) { msgq_lock(q); }
    ~msgq_guard() { msgq_unlock(q); }
    msgq_guard(const msgq_guard &) = delete;
    msgq_guard &operator=(const msgq_guard &) = delete;
};
/* The ring's entries, under the queue's lock. n_of counts them per QS_* bit, so that no call walks the ring to learn that nothing
 * of a class is there (QS_POSTED_'s two bits always come together: counted as QS_POSTMESSAGE_). */
static inline int msgq_n(const struct tt_msgq *q, uint32_t bit) { return __atomic_load_n(&q->n_of[__builtin_ctz(bit)], __ATOMIC_ACQUIRE); }
static inline void msgq_count(struct tt_msgq *q, uint16_t qs, int d)
{
    if (__builtin_expect(qs == QS_POSTED_, 1)) {
        int *n = &q->n_of[__builtin_ctz(QS_POSTMESSAGE_)];
        __atomic_store_n(n, *n + d, __ATOMIC_RELEASE);
        return;
    }
    for (unsigned b = qs & ~QS_ALLPOSTMESSAGE_; b; b &= b - 1) {
        int *n = &q->n_of[__builtin_ctz(b)];
        __atomic_store_n(n, *n + d, __ATOMIC_RELEASE);
    }
}
static inline int msgq_used(const struct tt_msgq *q) { return (q->tail - q->head) & q->mask; }
/* room for n more entries of class qs (the ring grows for them). Posted ones (Titania posts the system's past QPOST_MAX) and
 * Titania's own leave the others' places alone */
static inline bool msgq_room(struct tt_msgq *q, uint16_t qs, unsigned n = 1)
{
    unsigned used = (unsigned)msgq_used(q);
    int other = (int)used - msgq_n(q, QS_POSTMESSAGE_);
    if (used + n >= QMAX || (!(qs & QS_POSTED_) && other >= (qs & QS_INTERNAL_ ? QMAX - 1 - QPOST_MAX : QINPUT_MAX))) return false;
    while (used + n > (unsigned)q->mask) if (!msgq_grow(q)) return false;
    return true;
}
/* takes out every entry i with drop(i), in one pass; the others stay in order. The classes of those that went */
template <class F> static uint16_t msgq_drop_if(struct tt_msgq *q, F drop)
{
    uint16_t gone = 0;
    int w = q->head, mm = -1;
    for (int r = q->head; r != q->tail; r = (r + 1) & q->mask) {
        if (drop(r)) { gone |= q->e[r].qs; msgq_count(q, q->e[r].qs, -1); continue; }
        if (r == q->coalesce_mm_idx) mm = w;
        if (w != r) q->e[w] = q->e[r];
        w = (w + 1) & q->mask;
    }
    q->coalesce_mm_idx = mm;
    if (mm < 0) q->coalesce_mm_peeked = false;
    __atomic_store_n(&q->tail, w, __ATOMIC_RELEASE);
    return gone;
}
static inline struct tt_msgq *my_queue(void) { return queue_of(tt_ensure_thread()); }
static inline int hwnd_index(HWND h) { return tt_xwin_index(h); }
/* tt_window_get: inline in the user32 group (PeekMessage, hit-testing and paint call it per window); user32.cpp
 * keeps the out-of-line copy for every other file */
static inline tt_window *window_get_inline(HWND h)
{
    int i = hwnd_index(h);
    if (i < 0) return NULL;
    tt_window *w = __atomic_load_n(&windows[i], __ATOMIC_ACQUIRE);
    /* the generation must match too: a stale handle never reaches the window that reused its slot */
    return (w && !__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE) && (uint32_t)(uintptr_t)w->hwnd == (uint32_t)(uintptr_t)h) ? w : NULL;
}
#define tt_window_get(h) window_get_inline(h)
extern "C" char __executable_start[], etext[];
static inline bool runtime_proc_elf(const void *p) { return (const char *)p >= __executable_start && (const char *)p < etext; }
static inline bool runtime_proc(const void *p)
{
    return runtime_proc_elf(p) || runtime_proc_elf(tt_builtin_thunk_target(p));
}
/* Window procedures at the program's boundary (cold paths: class and window queries and setters). Titania's own
 * class procedures stay host pointers inside (dispatch calls them straight); what a program reads is the thunk in
 * the owning DLL's image (TT_IMAGE_PROCS), and such a thunk handed back in names the host procedure again. */
static inline WNDPROC proc_out(WNDPROC p) { return runtime_proc_elf((const void *)p) ? host_proc_out(p) : p; }
static inline WNDPROC proc_in(WNDPROC p) { return (WNDPROC)tt_image_proc_host((const void *)p); }
static inline bool is_builtin_proc(const void *p, const void *target)
{
    return tt_builtin_thunk_target(p) == target;
}
static inline bool is_char_msg(UINT m) { return m == WM_CHAR || m == 0x0103 /* WM_DEADCHAR */ || m == WM_SYSCHAR || m == 0x0107 /* WM_SYSDEADCHAR */; }
static inline bool is_value_char_msg(UINT m) { return is_char_msg(m) || m == 0x0286 || m == 0x002F || m == 0x0120 || m == 0x00CC; }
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
static inline bool takes_unicode(const tt_window *w, const void *p, bool unicode, UINT m)
{
    return runtime_proc(p) ? runtime_takes_unicode(w, p, unicode, m) : unicode;
}
static inline bool proc_is_handle(const void *p) { return ((uintptr_t)p >> 16) == 0xFFFF; }
static inline LRESULT call_wndproc_from_nohook(tt_window *w, UINT m, WPARAM wp, LPARAM lp, bool from_unicode, int slot)
{
    if (!w || !w->proc) return 0;
    WNDPROC p = w->proc;
    if (__builtin_expect(xlate_msg(m), 0)) {
        bool to = takes_unicode(w, (const void *)p, w->proc_unicode, m);
        if (to != from_unicode) return call_wndproc_xlate(w, p, m, wp, lp, to, slot);
    }
    return call_proc_in_ctx(w, p, w->hwnd, m, wp, lp);
}
static inline LRESULT call_wndproc_from(tt_window *w, UINT m, WPARAM wp, LPARAM lp, bool from_unicode, int slot)
{
    if (sent_hooked() && w && slot != MAP_DISPATCH) return call_wndproc_hooked_kernel(w, m, wp, lp, from_unicode ? 2 : 1, slot);
    return call_wndproc_from_nohook(w, m, wp, lp, from_unicode, slot);
}
/* Convert ANSI/Unicode Static resource-ordinal title escapes ({0xFF, lo, hi} <-> {0xFFFF, id, 0}) with safe probing. */
static inline void *xl_ansi_ordinal(const void *p, bool to_uni)
{
    if (!((ULONG_PTR)p >> 16)) return nullptr;
    if (to_uni) {
        const unsigned char *b = (const unsigned char *)p;
        if (!tt_mem_readable(b, 2) || b[0] != 0xFF) return nullptr;
        unsigned lo = b[1];
        bool has3 = tt_mem_readable(b, 3);
        unsigned hi = has3 ? b[2] : 0;
        if (!lo && !hi) return nullptr;
        WCHAR *o = (WCHAR *)malloc(3 * sizeof(WCHAR));
        if (!o) return nullptr;
        o[0] = 0xFFFF; o[1] = (WCHAR)(lo | (hi << 8)); o[2] = 0;
        return o;
    }
    const WCHAR *ws = (const WCHAR *)p;
    if (!tt_mem_readable(ws, 2 * sizeof(WCHAR)) || ws[0] != 0xFFFF) return nullptr;
    unsigned char *o = (unsigned char *)malloc(4);
    if (!o) return nullptr;
    o[0] = 0xFF; o[1] = (unsigned char)(ws[1] & 0xFF); o[2] = (unsigned char)(ws[1] >> 8); o[3] = 0;
    return o;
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
        if (!lp || !tt_mem_readable((const void *)lp, sizeof(MSG)) || !value_char_msg(((const MSG *)lp)->message)) return call(m, wp, lp);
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
        void *name = xl_ansi_ordinal(cs.name, to_uni);
        if (!name) name = xl_str(cs.name, to_uni);
        void *cls = xl_str(cs.cls, to_uni);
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
        void *title = xl_ansi_ordinal(mdi.title, to_uni);
        if (!title) title = xl_str(mdi.title, to_uni);
        void *cls = xl_str(mdi.cls, to_uni);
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
            if (rn > (size_t)INT_MAX) rn = (size_t)INT_MAX;
        }
        int out = n - 1 > 0x7FFFFFFE ? 0x7FFFFFFE : (int)(n - 1);   /* the sender's buffer, its NUL aside (n > 0 below) */
        size_t alloc_bytes = 0;
        void *t = (!__builtin_mul_overflow(rn + 1, (size_t)(to_uni ? 2 : 1), &alloc_bytes) &&
                   tt::can_alloc_hw(alloc_bytes))
                      ? calloc(rn + 1, to_uni ? 2 : 1)
                      : nullptr;
        if (!t) return 0;
        LRESULT r = call(m, (WPARAM)rn, (LPARAM)t);
        if (n && lp && !(tt_user_in_send_message_ex(NULL) & 0x8u /* ISMEX_REPLIED */)) {
            int k = 0;
            if (r > (LRESULT)rn) r = (LRESULT)rn;
            if (to_uni) {
                if (r > 0) k = w2a_cut((const WCHAR *)t, (int)r, (char *)lp, out);
                ((char *)lp)[k] = 0;
            } else {
                /* Win11 26100 (GetWindowTextW / WM_GETTEXT of an ANSI window): the receiver fills a 2*wParam-byte
                 * ANSI buffer, its converted length is returned, and a text that does not fit fills the caller's
                 * buffer to its end without a NUL */
                WCHAR *u = r > 0 ? tt_acp2w((const char *)t, (int)r) : nullptr;
                size_t len = u ? tt_wcslen(u) : 0, cap = n > 0x7FFFFFFF ? 0x7FFFFFFF : n;
                if (len) memcpy((void *)lp, u, (len < cap ? len : cap) * 2);
                if (len < cap) ((WCHAR *)lp)[len] = 0;
                free(u);
                k = (int)len;
            }
            r = k;
        }
        free(t);
        return r;
    }
    case 0x000E: case 0x0149: case 0x018A: {   /* the lengths: an ANSI sender gets the length in bytes */
        LRESULT r = call(m, wp, lp);
        if (!to_uni || r <= 0 || (m != 0x000E && !lb_strings(w, m)) || (tt_user_in_send_message_ex(NULL) & 0x8u /* ISMEX_REPLIED */)) return r;
        /* an ANSI procedure of the program in front of a combo box is told the bytes of the Unicode text (Windows 11, sweep173
         * text.CB_GETLBTEXT.SendMessageW_to_an_ansi_window.length_says_true.writes_30_characters: 4 characters are 8) */
        if (m == 0x0149 && w && !w->proc_unicode && !runtime_proc((const void *)w->proc)) return r * 2;
        UINT gm = m == 0x000E ? 0x000D : m == 0x0149 ? 0x0148 : 0x0189;
        tt::ItemText b(r);
        WCHAR *t = (WCHAR *)b.data;
        if (!t) return r;
        LRESULT k = call(gm, m == 0x000E ? (WPARAM)r + 1 : wp, (LPARAM)t);
        if (k > 0) { if (k > r) k = r; t[k] = 0; char *a = tt_w2acp(t, (int)k); if (a) { r = (LRESULT)strlen(a); free(a); } }
        return r;
    }
    case 0x0148: case 0x0189: {   /* CB_GETLBTEXT, LB_GETTEXT: the buffer is as long as the item's text */
        if (!lp || !lb_strings(w, m)) return call(m, wp, lp);
        tt::ItemText b(call, m, wp, to_uni, INTPTR_MAX, true);
        void *const t = b.data;
        if (!t) return -1;
        LRESULT r = b.r;
        const int k = (int)std::min<size_t>(r < 0 ? 0 : (size_t)r, std::min<size_t>(b.room, INT_MAX));
        /* the bytes the caller gets, without a NUL when the text fills them (Windows 11, sweep173 text.*) */
        const size_t cap = std::max<size_t>(8, (size_t)b.len * 2 + (to_uni ? 1 : 2));
        if (r >= 0 && !(tt_user_in_send_message_ex(NULL) & 0x8u /* ISMEX_REPLIED */)) {
            if (to_uni) {
                char *a = tt_w2acp((const WCHAR *)t, k);
                if (a) {
                    size_t n = std::min(strlen(a), cap), bytes = std::min(n + 1, cap);
                    if (tt_mem_writable((void *)lp, bytes)) { memcpy((void *)lp, a, bytes); r = (LRESULT)n; }
                    else r = -1;
                    free(a);
                }
            } else {
                WCHAR *u = tt_acp2w((const char *)t, k);
                if (u) {
                    size_t n = std::min(tt_wcslen(u), cap / 2), bytes = std::min((n + 1) * 2, cap);
                    if (tt_mem_writable((void *)lp, bytes)) { memcpy((void *)lp, u, bytes); r = (LRESULT)n; }
                    else r = -1;
                    free(u);
                }
            }
        }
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
        if (r > 0 && !(tt_user_in_send_message_ex(NULL) & 0x8u /* ISMEX_REPLIED */)) {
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
BOOL tt_user_get_beep(void);
HWND tt_user_focus_window(void);

/* Windows' stacking order: topmost top-level windows above the others, then the z-order key */
static inline bool z_above(const tt_window *a, const tt_window *b)
{
    if (!a->parent && !b->parent) { bool ta = a->exstyle & WS_EX_TOPMOST, tb = b->exstyle & WS_EX_TOPMOST; if (ta != tb) return ta; }
    return a->zorder < b->zorder;
}
/* the topmost of parent's children (NULL: the top-level windows, without message-only ones) that
 * take() accepts: the first sorted_children would list, without building and sorting the list (hit
 * tests run per mouse move and per SetCursorPos) */
template <class F> static tt_window *topmost_child(HWND parent, F take)
{
    tt_window *best = NULL;
    pthread_mutex_lock(&win_lock);
    for (tt_window *c = zlist_first_locked(parent); c; c = c->next_sib) {
        if (__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) ||
            (parent ? c->parent != parent : (c->parent || tt_is_child(c) || c->message_only))) continue;
        if (!parent) {
            if ((!best || z_above(c, best)) && take(c)) {
                best = c;
                if (c->exstyle & WS_EX_TOPMOST) break;
            }
        } else {
            if (take(c)) { best = c; break; }
        }
    }
    pthread_mutex_unlock(&win_lock);
    return best;
}
