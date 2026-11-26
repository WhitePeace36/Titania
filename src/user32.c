/*
 * user32: window classes, windows, message queues, input, monitors and display modes.
 * Windows are owned by the creating thread; Wayland events arrive on the backend thread and
 * are posted into the owner's queue, so WndProcs always run on the right thread.
 */
#include "hc_user.h"
#include <unistd.h>
#include <time.h>
#include <math.h>
#include <errno.h>
#include <wctype.h>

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
#define HC_WM_CONFIGURE 0x7F01   /* internal: apply a Wayland configure on the owner thread */
#define HC_WM_SENT      0x7F02   /* internal: cross-thread SendMessage */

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
#define MONITOR_DEFAULTTONULL 0
#define MONITOR_DEFAULTTOPRIMARY 1

#define WM_MOUSEACTIVATE_ 0x21
#define LOWORD_(x) ((WORD)((uintptr_t)(x) & 0xFFFF))
static int wcscmp_ci(const WCHAR *a, const WCHAR *b);
static void OffsetRect_(RECT *r, int dx, int dy);

/* ------------------------------------------------------------------ message queues */

#define QMAX 4096
typedef struct hc_timer { HWND hwnd; UINT_PTR id; UINT ms; uint64_t due; void *proc; struct hc_timer *next; } hc_timer;
typedef struct hc_sent { HWND hwnd; UINT msg; WPARAM w; LPARAM l; LRESULT result; volatile int done; hc_thread *sender; struct hc_sent *next; } hc_sent;
struct hc_msgq {
    pthread_mutex_t lock;
    MSG ring[QMAX];
    int head, tail;
    bool quit; int quit_code;
    hc_timer *timers;
    hc_sent *sent;
    hc_thread *owner;
};

static struct hc_msgq *queue_of(hc_thread *t)
{
    if (!t->msgq) {
        struct hc_msgq *q = calloc(1, sizeof *q);
        pthread_mutex_init(&q->lock, NULL);
        q->owner = t;
        if (!__sync_bool_compare_and_swap(&t->msgq, NULL, q)) free(q);
    }
    return t->msgq;
}
static struct hc_msgq *my_queue(void) { return queue_of(hc_ensure_thread()); }

static DWORD msg_time(void) { return (DWORD)(hc_monotonic_100ns() / 10000); }
static POINT cursor_pos;                   /* virtual cursor in screen coordinates */
static double vcur_x, vcur_y;

static bool queue_post(hc_thread *t, HWND h, UINT m, WPARAM w, LPARAM l)
{
    struct hc_msgq *q = queue_of(t);
    pthread_mutex_lock(&q->lock);
    int next = (q->tail + 1) % QMAX;
    if (next == q->head) {
        /* coalesce: drop the oldest mouse move to make room (input floods) */
        pthread_mutex_unlock(&q->lock);
        HC_FIXME("message queue overflow\n");
        return false;
    }
    /* coalesce consecutive WM_MOUSEMOVE like Windows does */
    if (m == WM_MOUSEMOVE && q->tail != q->head) {
        int last = (q->tail + QMAX - 1) % QMAX;
        if (q->ring[last].message == WM_MOUSEMOVE && q->ring[last].hwnd == h) {
            q->ring[last].wParam = w; q->ring[last].lParam = l; q->ring[last].time = msg_time(); q->ring[last].pt = cursor_pos;
            pthread_mutex_unlock(&q->lock);
            hc_thread_wake(t);
            return true;
        }
    }
    q->ring[q->tail] = (MSG){ h, m, w, l, msg_time(), cursor_pos, 0 };
    q->tail = next;
    pthread_mutex_unlock(&q->lock);
    hc_thread_wake(t);
    return true;
}

/* ------------------------------------------------------------------ window table */

#define MAX_WINDOWS 4096
static hc_window *windows[MAX_WINDOWS];
static pthread_mutex_t win_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
static hc_class *classes;
static ATOM next_atom = 0xC000;
static HWND focus_hwnd, active_hwnd, capture_hwnd;
static int show_cursor_count = 0;
static HCURSOR current_cursor = (HCURSOR)(uintptr_t)32512;
static RECT clip_rect; static bool clip_active;
static bool raw_mouse, raw_keyboard; static HWND raw_target;
static uint8_t key_state[256];             /* bit 7 = down, bit 0 = toggled */
static int dpi_aware;

#define HWND_FROM_INDEX(i) ((HWND)(uintptr_t)(0x10000 + (i) * 4))
static int hwnd_index(HWND h) { uintptr_t v = (uintptr_t)h; if (v < 0x10000 || (v & 3)) return -1; v = (v - 0x10000) / 4; return v < MAX_WINDOWS ? (int)v : -1; }

hc_window *hc_window_get(HWND h)
{
    int i = hwnd_index(h);
    if (i < 0) return NULL;
    hc_window *w = windows[i];
    return (w && !w->destroyed) ? w : NULL;
}

static LRESULT call_wndproc(hc_window *w, UINT m, WPARAM wp, LPARAM lp)
{
    if (!w || !w->proc) return 0;
    return w->proc(w->hwnd, m, wp, lp);
}

static LRESULT send_message(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    hc_window *w = hc_window_get(h);
    if (!w) return 0;
    hc_thread *me = hc_ensure_thread();
    if (w->thread == me) return call_wndproc(w, m, wp, lp);
    /* cross-thread: queue to the owner and wait (processing our own sent messages meanwhile) */
    hc_sent *s = calloc(1, sizeof *s);
    s->hwnd = h; s->msg = m; s->w = wp; s->l = lp; s->sender = me;
    struct hc_msgq *q = queue_of(w->thread);
    pthread_mutex_lock(&q->lock); s->next = q->sent; q->sent = s; pthread_mutex_unlock(&q->lock);
    hc_thread_wake(w->thread);
    while (!__atomic_load_n(&s->done, __ATOMIC_ACQUIRE)) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&s->done, __ATOMIC_ACQUIRE)) break;
        struct timespec ts = { 0, 5000000 };
        hc_futex_wait(&me->wake_seq, seq, &ts);
        if (w->destroyed || w->thread->finished) break;
    }
    LRESULT r = s->result;
    if (s->done) free(s);   /* otherwise leaked intentionally: the receiver may still touch it */
    return r;
}

static void process_sent(struct hc_msgq *q)
{
    for (;;) {
        pthread_mutex_lock(&q->lock);
        hc_sent *s = q->sent;
        if (s) q->sent = s->next;
        pthread_mutex_unlock(&q->lock);
        if (!s) return;
        s->result = call_wndproc(hc_window_get(s->hwnd), s->msg, s->w, s->l);
        __atomic_store_n(&s->done, 1, __ATOMIC_RELEASE);
        hc_thread_wake(s->sender);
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
    if (unicode) { size_t n = hc_wcslen(name); if (n > 127) n = 127; memcpy(out, name, n * 2); out[n] = 0; }
    else { hc_utf8_to_utf16(name, -1, out, 127); out[127] = 0; }
}

static hc_class *find_class(const void *name, bool unicode)
{
    if ((uintptr_t)name < 0x10000) { for (hc_class *c = classes; c; c = c->next) if (c->atom == (ATOM)(uintptr_t)name) return c; }
    WCHAR n[128]; class_name_from(name, unicode, n);
    for (hc_class *c = classes; c; c = c->next) {
        size_t i = 0;
        while (n[i] && towlower(n[i]) == towlower(c->name[i])) i++;
        if (!n[i] && !c->name[i]) return c;
    }
    return NULL;
}

static LRESULT WINAPI hc_DefWindowProcW(HWND h, UINT m, WPARAM wp, LPARAM lp);
static ATOM register_class(const WNDCLASSEXW *wc, bool unicode)
{
    pthread_mutex_lock(&win_lock);
    if (find_class(wc->lpszClassName, unicode)) { pthread_mutex_unlock(&win_lock); hc_set_last_error(ERROR_CLASS_ALREADY_EXISTS); return 0; }
    hc_class *c = calloc(1, sizeof *c);
    class_name_from(wc->lpszClassName, unicode, c->name);
    c->atom = next_atom++;
    c->proc = wc->lpfnWndProc; c->style = wc->style; c->cls_extra = wc->cbClsExtra; c->wnd_extra = wc->cbWndExtra;
    c->inst = wc->hInstance; c->icon = wc->hIcon; c->cursor = wc->hCursor; c->background = wc->hbrBackground; c->icon_sm = wc->hIconSm;
    c->unicode = unicode;
    c->extra = calloc(1, c->cls_extra + 8);
    c->next = classes; classes = c;
    pthread_mutex_unlock(&win_lock);
    return c->atom;
}
static WINAPI ATOM hc_RegisterClassExW(const WNDCLASSEXW *wc) { return register_class(wc, true); }
static WINAPI ATOM hc_RegisterClassExA(const WNDCLASSEXW *wc) { return register_class(wc, false); }
static WINAPI ATOM hc_RegisterClassW(const WNDCLASSW *w) { WNDCLASSEXW e = { sizeof e, w->style, w->lpfnWndProc, w->cbClsExtra, w->cbWndExtra, w->hInstance, w->hIcon, w->hCursor, w->hbrBackground, w->lpszMenuName, w->lpszClassName, NULL }; return register_class(&e, true); }
static WINAPI ATOM hc_RegisterClassA(const WNDCLASSW *w) { WNDCLASSEXW e = { sizeof e, w->style, w->lpfnWndProc, w->cbClsExtra, w->cbWndExtra, w->hInstance, w->hIcon, w->hCursor, w->hbrBackground, w->lpszMenuName, w->lpszClassName, NULL }; return register_class(&e, false); }
static WINAPI BOOL hc_UnregisterClassW(const void *n, HINSTANCE i) { (void)i; pthread_mutex_lock(&win_lock); for (hc_class **pp = &classes; *pp; pp = &(*pp)->next) if (*pp == find_class(n, true)) { *pp = (*pp)->next; break; } pthread_mutex_unlock(&win_lock); return TRUE; }
static WINAPI BOOL hc_UnregisterClassA(const void *n, HINSTANCE i) { (void)i; pthread_mutex_lock(&win_lock); hc_class *c = find_class(n, false); for (hc_class **pp = &classes; *pp; pp = &(*pp)->next) if (*pp == c) { *pp = c->next; break; } pthread_mutex_unlock(&win_lock); return TRUE; }
static WINAPI BOOL hc_GetClassInfoExW(HINSTANCE i, const void *n, WNDCLASSEXW *wc)
{
    (void)i; hc_class *c = find_class(n, true);
    if (!c) { hc_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; }
    wc->style = c->style; wc->lpfnWndProc = c->proc; wc->cbClsExtra = c->cls_extra; wc->cbWndExtra = c->wnd_extra; wc->hInstance = c->inst;
    wc->hIcon = c->icon; wc->hCursor = c->cursor; wc->hbrBackground = c->background; wc->lpszMenuName = NULL; wc->lpszClassName = n; wc->hIconSm = c->icon_sm;
    return TRUE;
}
static WINAPI BOOL hc_GetClassInfoExA(HINSTANCE i, const void *n, WNDCLASSEXW *wc)
{ hc_class *c = find_class(n, false); if (!c) { hc_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return FALSE; } (void)i; wc->lpfnWndProc = c->proc; wc->style = c->style; wc->hInstance = c->inst; wc->cbWndExtra = c->wnd_extra; wc->hCursor = c->cursor; return TRUE; }
static WINAPI int hc_GetClassNameW(HWND h, LPWSTR buf, int n)
{ hc_window *w = hc_window_get(h); if (!w || n <= 0) return 0; int l = (int)hc_wcslen(w->cls->name); if (l >= n) l = n - 1; memcpy(buf, w->cls->name, l * 2); buf[l] = 0; return l; }
static WINAPI int hc_GetClassNameA(HWND h, LPSTR buf, int n)
{ hc_window *w = hc_window_get(h); if (!w || n <= 0) return 0; int l = hc_utf16_to_utf8(w->cls->name, -1, NULL, 0) - 1; char *s = hc_w2u(w->cls->name, -1); if (l >= n) l = n - 1; memcpy(buf, s, l); buf[l] = 0; free(s); return l; }
static WINAPI ULONG_PTR hc_GetClassLongPtrW(HWND h, int idx)
{
    hc_window *w = hc_window_get(h); if (!w) return 0;
    switch (idx) { case -12: return (ULONG_PTR)w->cls->cursor; case -14: return (ULONG_PTR)w->cls->icon; case -10: return (ULONG_PTR)w->cls->background; case -26: return w->cls->style; case -24: return (ULONG_PTR)w->cls->proc; default: return 0; }
}
static WINAPI ULONG_PTR hc_SetClassLongPtrW(HWND h, int idx, LONG_PTR v)
{
    hc_window *w = hc_window_get(h); if (!w) return 0; ULONG_PTR o = hc_GetClassLongPtrW(h, idx);
    switch (idx) { case -12: w->cls->cursor = (HCURSOR)v; break; case -14: w->cls->icon = (HICON)v; break; case -10: w->cls->background = (HBRUSH)v; break; case -26: w->cls->style = (UINT)v; break; }
    return o;
}

/* ------------------------------------------------------------------ monitors */

static int monitor_w(hc_monitor *m) { return m->emu_w ? m->emu_w : (dpi_aware ? m->native_w : m->logical_w); }
static int monitor_h(hc_monitor *m) { return m->emu_h ? m->emu_h : (dpi_aware ? m->native_h : m->logical_h); }
static RECT monitor_rect(int i)
{
    hc_monitor *m = hc_wl_monitor(i), *p = hc_wl_monitor(0);
    double s = dpi_aware ? m->scale : 1.0;
    /* Windows guarantees the primary monitor's origin is (0,0): translate the desktop */
    int x = (int)lround((m->x - p->x) * s), y = (int)lround((m->y - p->y) * s);
    return (RECT){ x, y, x + monitor_w(m), y + monitor_h(m) };
}
#define HMONITOR_OF(i) ((HMONITOR)(uintptr_t)(0x6D000 + (i)))
static int monitor_index(HMONITOR h) { uintptr_t v = (uintptr_t)h; return (v >= 0x6D000 && v < 0x6D000 + 16) ? (int)(v - 0x6D000) : -1; }

static int monitor_from_rect(const RECT *r)
{
    int best = 0; long best_area = -1;
    for (int i = 0; i < hc_wl_monitor_count(); i++) {
        RECT m = monitor_rect(i);
        long w = (r->right < m.right ? r->right : m.right) - (r->left > m.left ? r->left : m.left);
        long hh = (r->bottom < m.bottom ? r->bottom : m.bottom) - (r->top > m.top ? r->top : m.top);
        long a = (w > 0 && hh > 0) ? w * hh : 0;
        if (a > best_area) { best_area = a; best = i; }
    }
    return best;
}

void hc_user_on_monitors_changed(void) {}

/* ------------------------------------------------------------------ geometry helpers */

static void frame_insets(DWORD style, DWORD exstyle, RECT *ins)
{
    memset(ins, 0, sizeof *ins);
    if (style & WS_CHILD) return;
    int b = 0, cap = 0;
    if ((style & WS_CAPTION) == WS_CAPTION) cap = 23;
    if (style & WS_THICKFRAME) b = 8; else if (style & (WS_BORDER | WS_DLGFRAME)) b = 3;
    ins->left = b; ins->right = b; ins->top = b + cap; ins->bottom = b;
}

static void update_client(hc_window *w)
{
    RECT ins; frame_insets(w->style, w->exstyle, &ins);
    if (w->fullscreen) memset(&ins, 0, sizeof ins);
    int ww = w->rect.right - w->rect.left, hh = w->rect.bottom - w->rect.top;
    w->client.left = ins.left; w->client.top = ins.top;
    w->client.right = ww - ins.right; w->client.bottom = hh - ins.bottom;
    if (w->client.right < w->client.left) w->client.right = w->client.left;
    if (w->client.bottom < w->client.top) w->client.bottom = w->client.top;
}

/* A borderless window covering a whole monitor is treated as fullscreen (what Windows' DWM
 * calls fullscreen optimizations; DXVK/VKD3D's exclusive fullscreen ends up here too). */
static bool covers_monitor(hc_window *w, int *mon)
{
    if (w->style & WS_CHILD) return false;
    if ((w->style & WS_CAPTION) == WS_CAPTION || (w->style & WS_THICKFRAME)) return false;
    int i = monitor_from_rect(&w->rect);
    RECT m = monitor_rect(i);
    *mon = i;
    return w->rect.left <= m.left && w->rect.top <= m.top && w->rect.right >= m.right && w->rect.bottom >= m.bottom;
}

static void sync_backend(hc_window *w)
{
    if (!w->wl) return;
    int mon = 0;
    bool fs = covers_monitor(w, &mon);
    if (fs != w->fullscreen || (fs && mon != w->fs_monitor)) {
        w->fullscreen = fs; w->fs_monitor = mon;
        update_client(w);
        hc_wl_set_decorated(w->wl, !fs && (w->style & WS_CAPTION) == WS_CAPTION);
        hc_wl_set_fullscreen(w->wl, fs, mon);
    }
    hc_wl_set_app_size(w->wl, w->client.right - w->client.left, w->client.bottom - w->client.top, (w->style & WS_THICKFRAME) || fs);
}

/* ------------------------------------------------------------------ CreateWindow */

typedef struct {
    void *lpCreateParams; HINSTANCE hInstance; HMENU hMenu; HWND hwndParent;
    int cy, cx, y, x; LONG style; const void *lpszName; const void *lpszClass; DWORD dwExStyle;
} CREATESTRUCTW;
typedef struct { POINT ptReserved, ptMaxSize, ptMaxPosition, ptMinTrackSize, ptMaxTrackSize; } MINMAXINFO;
typedef struct { HWND hwnd, hwndInsertAfter; int x, y, cx, cy; UINT flags; } WINDOWPOS;

static void send_size_move(hc_window *w)
{
    LONG cw = w->client.right - w->client.left, ch = w->client.bottom - w->client.top;
    WINDOWPOS wp = { w->hwnd, NULL, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top, 0 };
    call_wndproc(w, WM_WINDOWPOSCHANGED, 0, (LPARAM)&wp);
    call_wndproc(w, WM_SIZE, w->minimized ? 1 : w->maximized ? 2 : 0, (LPARAM)((ch << 16) | (cw & 0xFFFF)));
    call_wndproc(w, WM_MOVE, 0, (LPARAM)(((w->rect.top + w->client.top) << 16) | ((w->rect.left + w->client.left) & 0xFFFF)));
}

static WINAPI BOOL hc_ShowWindow(HWND h, int cmd);

static HWND create_window(DWORD ex, const void *cls_name, const void *title, DWORD style, int x, int y, int cx, int cy,
                          HWND parent, HMENU menu, HINSTANCE inst, void *param, bool unicode)
{
    hc_thread *me = hc_ensure_thread();
    hc_class *cls = find_class(cls_name, unicode);
    if (!cls) {
        /* system classes used by games/launchers for hidden helper windows */
        WNDCLASSEXW wc = { sizeof wc, 0, hc_DefWindowProcW, 0, 0, NULL, NULL, NULL, NULL, NULL, cls_name, NULL };
        if (!register_class(&wc, unicode)) { hc_set_last_error(ERROR_CLASS_DOES_NOT_EXIST); return NULL; }
        cls = find_class(cls_name, unicode);
    }
    pthread_mutex_lock(&win_lock);
    int idx = -1;
    for (int i = 1; i < MAX_WINDOWS; i++) if (!windows[i]) { idx = i; break; }
    if (idx < 0) { pthread_mutex_unlock(&win_lock); hc_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    hc_window *w = calloc(1, sizeof *w);
    w->hwnd = HWND_FROM_INDEX(idx);
    w->cls = cls; w->proc = cls->proc; w->style = style; w->exstyle = ex; w->thread = me; w->inst = inst; w->menu = menu;
    w->unicode = unicode; w->enabled = true;
    w->extra = calloc(1, cls->wnd_extra + 8);
    if (parent == HWND_MESSAGE) parent = NULL;
    if (style & WS_CHILD) { w->parent = parent; w->id = (LONG_PTR)menu; } else w->owner = parent;
    if (title) w->title = unicode ? (WCHAR *)hc_u2w("", 0) : NULL;
    if (title) { free(w->title); w->title = unicode ? memcpy(malloc((hc_wcslen(title) + 1) * 2), title, (hc_wcslen(title) + 1) * 2) : hc_u2w(title, -1); }
    RECT mr = monitor_rect(0);
    if (x == CW_USEDEFAULT) { x = mr.left + 64; y = mr.top + 64; }
    if (cx == CW_USEDEFAULT) { cx = (mr.right - mr.left) * 3 / 4; cy = (mr.bottom - mr.top) * 3 / 4; }
    if (cx < 0) cx = 0;
    if (cy < 0) cy = 0;
    w->rect = (RECT){ x, y, x + cx, y + cy };
    update_client(w);
    windows[idx] = w;
    pthread_mutex_unlock(&win_lock);

    w->in_create = true;
    MINMAXINFO mmi = { { 0, 0 }, { mr.right - mr.left, mr.bottom - mr.top }, { 0, 0 }, { 1, 1 }, { 32767, 32767 } };
    call_wndproc(w, WM_GETMINMAXINFO, 0, (LPARAM)&mmi);
    CREATESTRUCTW cs = { param, inst, menu, parent, cy, cx, y, x, (LONG)style, title, cls_name, ex };
    if (!call_wndproc(w, WM_NCCREATE, 0, (LPARAM)&cs)) {
        HC_TRACE("WM_NCCREATE returned FALSE\n");
        w->destroyed = true; return NULL;
    }
    RECT r = w->rect;
    call_wndproc(w, WM_NCCALCSIZE, 0, (LPARAM)&r);
    if (call_wndproc(w, WM_CREATE, 0, (LPARAM)&cs) == -1) { w->destroyed = true; return NULL; }
    w->in_create = false;
    if (!(style & WS_CHILD)) w->wl = hc_wl_available() ? hc_wl_create_toplevel(w) : NULL;
    send_size_move(w);
    HC_TRACE("CreateWindow %p class=%s style=%#x %dx%d\n", w->hwnd, hc_w2u(cls->name, -1), style, cx, cy);
    if (style & WS_VISIBLE) { w->style &= ~WS_VISIBLE; hc_ShowWindow(w->hwnd, (style & WS_MAXIMIZE) ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL); }
    return w->hwnd;
}

static WINAPI HWND hc_CreateWindowExW(DWORD ex, LPCWSTR cls, LPCWSTR title, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, void *param)
{ return create_window(ex, cls, title, style, x, y, w, h, parent, menu, inst, param, true); }
static WINAPI HWND hc_CreateWindowExA(DWORD ex, LPCSTR cls, LPCSTR title, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, void *param)
{ return create_window(ex, cls, title, style, x, y, w, h, parent, menu, inst, param, false); }

static WINAPI BOOL hc_DestroyWindow(HWND h)
{
    hc_window *w = hc_window_get(h);
    if (!w) { hc_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    /* children first */
    for (int i = 0; i < MAX_WINDOWS; i++) if (windows[i] && !windows[i]->destroyed && (windows[i]->parent == h || windows[i]->owner == h)) hc_DestroyWindow(windows[i]->hwnd);
    if (w->visible) call_wndproc(w, WM_SHOWWINDOW, FALSE, 0);
    call_wndproc(w, WM_DESTROY, 0, 0);
    call_wndproc(w, WM_NCDESTROY, 0, 0);
    w->destroyed = true;
    if (w->wl) { hc_wl_destroy(w->wl); w->wl = NULL; }
    if (focus_hwnd == h) focus_hwnd = NULL;
    if (active_hwnd == h) active_hwnd = NULL;
    /* the slot is reused later; keep the struct for in-flight backend events */
    pthread_mutex_lock(&win_lock);
    int i = hwnd_index(h); if (i >= 0) windows[i] = NULL;
    pthread_mutex_unlock(&win_lock);
    return TRUE;
}

static WINAPI BOOL hc_ShowWindow(HWND h, int cmd)
{
    hc_window *w = hc_window_get(h);
    if (!w) return FALSE;
    bool was = w->visible;
    bool show = cmd != SW_HIDE;
    if (show != was) call_wndproc(w, WM_SHOWWINDOW, show, 0);
    w->visible = show;
    if (show) w->style |= WS_VISIBLE; else w->style &= ~WS_VISIBLE;
    if (cmd == SW_SHOWMAXIMIZED || cmd == SW_MINIMIZE || cmd == SW_SHOWMINIMIZED) {
        if (cmd == SW_SHOWMAXIMIZED) { w->maximized = true; hc_wl_set_maximized(w->wl, true); }
        else { w->minimized = true; hc_wl_set_minimized(w->wl); }
    } else if (cmd == SW_RESTORE) { w->minimized = false; if (w->maximized) { w->maximized = false; hc_wl_set_maximized(w->wl, false); } }
    if (w->wl) {
        if (show) sync_backend(w);
        hc_wl_show(w->wl, show);
    }
    if (show && !was && !(w->style & WS_CHILD)) {
        w->needs_paint = true;
        HWND prev = active_hwnd;
        active_hwnd = h; focus_hwnd = h;
        call_wndproc(w, WM_ACTIVATEAPP, TRUE, 0);
        call_wndproc(w, WM_NCACTIVATE, TRUE, 0);
        call_wndproc(w, WM_ACTIVATE, 1, (LPARAM)prev);
        call_wndproc(w, WM_SETFOCUS, (WPARAM)prev, 0);
    }
    return was;
}
static WINAPI BOOL hc_ShowWindowAsync(HWND h, int cmd) { return hc_ShowWindow(h, cmd); }
static WINAPI BOOL hc_IsWindow(HWND h) { return hc_window_get(h) != NULL; }
static WINAPI BOOL hc_IsWindowVisible(HWND h) { hc_window *w = hc_window_get(h); return w && w->visible; }
static WINAPI BOOL hc_IsWindowEnabled(HWND h) { hc_window *w = hc_window_get(h); return w && w->enabled; }
static WINAPI BOOL hc_EnableWindow(HWND h, BOOL e) { hc_window *w = hc_window_get(h); if (!w) return FALSE; BOOL o = !w->enabled; w->enabled = e; return o; }
static WINAPI BOOL hc_IsIconic(HWND h) { hc_window *w = hc_window_get(h); return w && w->minimized; }
static WINAPI BOOL hc_IsZoomed(HWND h) { hc_window *w = hc_window_get(h); return w && w->maximized; }
static WINAPI BOOL hc_IsWindowUnicode(HWND h) { hc_window *w = hc_window_get(h); return w && w->unicode; }
static WINAPI BOOL hc_IsChild(HWND p, HWND c) { hc_window *w = hc_window_get(c); while (w) { if (w->parent == p) return TRUE; w = hc_window_get(w->parent); } return FALSE; }
static WINAPI HWND hc_GetParent(HWND h) { hc_window *w = hc_window_get(h); return w ? (w->parent ? w->parent : w->owner) : NULL; }
static WINAPI HWND hc_GetAncestor(HWND h, UINT f) { hc_window *w = hc_window_get(h); if (!w) return NULL; if (f == 3 /* GA_ROOTOWNER */) { while (w->owner && hc_window_get(w->owner)) w = hc_window_get(w->owner); } while (w->parent && hc_window_get(w->parent)) w = hc_window_get(w->parent); return w->hwnd; }
static WINAPI HWND hc_SetParent(HWND h, HWND p) { hc_window *w = hc_window_get(h); if (!w) return NULL; HWND o = w->parent; w->parent = p; return o; }
static WINAPI HWND hc_GetDesktopWindow(void) { return (HWND)(uintptr_t)0x10010; }
static WINAPI HWND hc_GetShellWindow(void) { return NULL; }
static WINAPI HWND hc_GetWindow(HWND h, UINT cmd) { (void)h; (void)cmd; return NULL; }
static WINAPI HWND hc_GetTopWindow(HWND h) { (void)h; return NULL; }
static WINAPI HWND hc_GetLastActivePopup(HWND h) { return h; }
static WINAPI DWORD hc_GetWindowThreadProcessId(HWND h, DWORD *pid)
{
    hc_window *w = hc_window_get(h);
    if (pid) *pid = w ? (DWORD)getpid() : 0;
    return w ? (DWORD)w->thread->tid : 0;
}

static bool title_match(hc_window *w, const void *cls, const void *title, bool unicode)
{
    if (cls && find_class(cls, unicode) != w->cls) return false;
    if (title) {
        WCHAR *t = unicode ? (WCHAR *)title : hc_u2w(title, -1);
        bool eq = w->title && !wcscmp_ci(w->title, t);
        if (!unicode) free(t);
        if (!eq) return false;
    }
    return true;
}
static int wcscmp_ci(const WCHAR *a, const WCHAR *b) { for (; *a && towlower(*a) == towlower(*b); a++, b++) {} return towlower(*a) - towlower(*b); }
static HWND find_window(const void *cls, const void *title, bool unicode)
{
    for (int i = 1; i < MAX_WINDOWS; i++) if (windows[i] && !windows[i]->destroyed && !(windows[i]->style & WS_CHILD) && title_match(windows[i], cls, title, unicode)) return windows[i]->hwnd;
    return NULL;
}
static WINAPI HWND hc_FindWindowW(LPCWSTR c, LPCWSTR t) { return find_window(c, t, true); }
static WINAPI HWND hc_FindWindowA(LPCSTR c, LPCSTR t) { return find_window(c, t, false); }
static WINAPI HWND hc_FindWindowExW(HWND p, HWND a, LPCWSTR c, LPCWSTR t) { (void)p; (void)a; return find_window(c, t, true); }
typedef BOOL (WINAPI *wndenum_fn)(HWND, LPARAM);
static WINAPI BOOL hc_EnumWindows(wndenum_fn fn, LPARAM lp)
{
    for (int i = 1; i < MAX_WINDOWS; i++) if (windows[i] && !windows[i]->destroyed && !(windows[i]->style & WS_CHILD)) if (!fn(windows[i]->hwnd, lp)) break;
    return TRUE;
}
static WINAPI BOOL hc_EnumThreadWindows(DWORD tid, wndenum_fn fn, LPARAM lp)
{
    for (int i = 1; i < MAX_WINDOWS; i++) if (windows[i] && !windows[i]->destroyed && (DWORD)windows[i]->thread->tid == tid) if (!fn(windows[i]->hwnd, lp)) break;
    return TRUE;
}
static WINAPI BOOL hc_EnumChildWindows(HWND p, wndenum_fn fn, LPARAM lp)
{
    for (int i = 1; i < MAX_WINDOWS; i++) if (windows[i] && !windows[i]->destroyed && windows[i]->parent == p) if (!fn(windows[i]->hwnd, lp)) break;
    return TRUE;
}

/* ------------------------------------------------------------------ text */

static WINAPI BOOL hc_SetWindowTextW(HWND h, LPCWSTR t)
{
    hc_window *w = hc_window_get(h); if (!w) return FALSE;
    size_t n = t ? hc_wcslen(t) : 0;
    WCHAR *c = malloc((n + 1) * 2); if (t) memcpy(c, t, n * 2); c[n] = 0;
    free(w->title); w->title = c;
    if (w->wl) { char *u = hc_w2u(c, -1); hc_wl_set_title(w->wl, u); free(u); }
    return TRUE;
}
static WINAPI BOOL hc_SetWindowTextA(HWND h, LPCSTR t) { WCHAR *w = hc_u2w(t ? t : "", -1); BOOL r = hc_SetWindowTextW(h, w); free(w); return r; }
static WINAPI int hc_GetWindowTextW(HWND h, LPWSTR buf, int n)
{ hc_window *w = hc_window_get(h); if (!w || n <= 0) return 0; int l = w->title ? (int)hc_wcslen(w->title) : 0; if (l >= n) l = n - 1; if (l) memcpy(buf, w->title, l * 2); buf[l] = 0; return l; }
static WINAPI int hc_GetWindowTextA(HWND h, LPSTR buf, int n)
{ hc_window *w = hc_window_get(h); if (!w || n <= 0) return 0; char *s = w->title ? hc_w2u(w->title, -1) : strdup(""); int l = (int)strlen(s); if (l >= n) l = n - 1; memcpy(buf, s, l); buf[l] = 0; free(s); return l; }
static WINAPI int hc_GetWindowTextLengthW(HWND h) { hc_window *w = hc_window_get(h); return w && w->title ? (int)hc_wcslen(w->title) : 0; }
static WINAPI int hc_GetWindowTextLengthA(HWND h) { hc_window *w = hc_window_get(h); if (!w || !w->title) return 0; char *s = hc_w2u(w->title, -1); int l = (int)strlen(s); free(s); return l; }

/* ------------------------------------------------------------------ geometry APIs */

static WINAPI BOOL hc_GetWindowRect(HWND h, RECT *r)
{
    if (h == hc_GetDesktopWindow() || !h) { *r = monitor_rect(0); return TRUE; }
    hc_window *w = hc_window_get(h); if (!w) { hc_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    *r = w->rect;
    if (w->parent) { hc_window *p = hc_window_get(w->parent); if (p) { OffsetRect_(r, p->rect.left + p->client.left, p->rect.top + p->client.top); } }
    return TRUE;
}
static void OffsetRect_(RECT *r, int dx, int dy) { r->left += dx; r->right += dx; r->top += dy; r->bottom += dy; }
static WINAPI BOOL hc_GetClientRect(HWND h, RECT *r)
{
    if (h == hc_GetDesktopWindow() || !h) { RECT m = monitor_rect(0); *r = (RECT){ 0, 0, m.right - m.left, m.bottom - m.top }; return TRUE; }
    hc_window *w = hc_window_get(h); if (!w) { hc_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    *r = (RECT){ 0, 0, w->client.right - w->client.left, w->client.bottom - w->client.top };
    return TRUE;
}
static void client_origin(hc_window *w, LONG *x, LONG *y)
{
    *x = w->rect.left + w->client.left; *y = w->rect.top + w->client.top;
    for (hc_window *p = hc_window_get(w->parent); p; p = hc_window_get(p->parent)) { *x += p->rect.left + p->client.left; *y += p->rect.top + p->client.top; }
}
static WINAPI BOOL hc_ClientToScreen(HWND h, POINT *p) { hc_window *w = hc_window_get(h); if (!w) return FALSE; LONG x, y; client_origin(w, &x, &y); p->x += x; p->y += y; return TRUE; }
static WINAPI BOOL hc_ScreenToClient(HWND h, POINT *p) { hc_window *w = hc_window_get(h); if (!w) return FALSE; LONG x, y; client_origin(w, &x, &y); p->x -= x; p->y -= y; return TRUE; }
static WINAPI int hc_MapWindowPoints(HWND from, HWND to, POINT *pts, UINT n)
{
    LONG fx = 0, fy = 0, tx = 0, ty = 0; hc_window *w;
    if ((w = hc_window_get(from))) client_origin(w, &fx, &fy);
    if ((w = hc_window_get(to))) client_origin(w, &tx, &ty);
    for (UINT i = 0; i < n; i++) { pts[i].x += fx - tx; pts[i].y += fy - ty; }
    return (int)(((fy - ty) << 16) | ((fx - tx) & 0xFFFF));
}

static WINAPI BOOL hc_AdjustWindowRectEx(RECT *r, DWORD style, BOOL menu, DWORD ex)
{
    RECT ins; frame_insets(style, ex, &ins);
    r->left -= ins.left; r->top -= ins.top + (menu ? 20 : 0); r->right += ins.right; r->bottom += ins.bottom;
    return TRUE;
}
static WINAPI BOOL hc_AdjustWindowRect(RECT *r, DWORD style, BOOL menu) { return hc_AdjustWindowRectEx(r, style, menu, 0); }
static WINAPI BOOL hc_AdjustWindowRectExForDpi(RECT *r, DWORD style, BOOL menu, DWORD ex, UINT dpi) { (void)dpi; return hc_AdjustWindowRectEx(r, style, menu, ex); }

static WINAPI BOOL hc_SetWindowPos(HWND h, HWND after, int x, int y, int cx, int cy, UINT flags)
{
    hc_window *w = hc_window_get(h); if (!w) { hc_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    (void)after;
    RECT old = w->rect;
    WINDOWPOS wp = { h, after, x, y, cx, cy, flags };
    call_wndproc(w, WM_WINDOWPOSCHANGING, 0, (LPARAM)&wp);
    x = wp.x; y = wp.y; cx = wp.cx; cy = wp.cy; flags = wp.flags;
    if (!(flags & SWP_NOMOVE)) { int ww = w->rect.right - w->rect.left, hh = w->rect.bottom - w->rect.top; w->rect = (RECT){ x, y, x + ww, y + hh }; }
    if (!(flags & SWP_NOSIZE)) { w->rect.right = w->rect.left + (cx < 0 ? 0 : cx); w->rect.bottom = w->rect.top + (cy < 0 ? 0 : cy); }
    update_client(w);
    bool changed = memcmp(&old, &w->rect, sizeof old) != 0 || (flags & SWP_FRAMECHANGED);
    if (flags & SWP_SHOWWINDOW) hc_ShowWindow(h, SW_SHOWNORMAL);
    else if (flags & SWP_HIDEWINDOW) hc_ShowWindow(h, SW_HIDE);
    if (changed) { if (w->visible) sync_backend(w); send_size_move(w); }
    return TRUE;
}
static WINAPI BOOL hc_MoveWindow(HWND h, int x, int y, int cx, int cy, BOOL repaint) { (void)repaint; return hc_SetWindowPos(h, NULL, x, y, cx, cy, SWP_NOZORDER | SWP_NOACTIVATE); }
static WINAPI BOOL hc_BringWindowToTop(HWND h) { (void)h; return TRUE; }
static WINAPI BOOL hc_SetForegroundWindow(HWND h) { hc_window *w = hc_window_get(h); if (!w) return FALSE; active_hwnd = h; hc_wl_activate(w->wl); return TRUE; }
static WINAPI HWND hc_GetForegroundWindow(void) { return active_hwnd; }
static WINAPI HWND hc_GetActiveWindow(void) { return active_hwnd; }
static WINAPI HWND hc_SetActiveWindow(HWND h) { HWND o = active_hwnd; active_hwnd = h; return o; }
static WINAPI HWND hc_GetFocus(void) { return focus_hwnd; }
static WINAPI HWND hc_SetFocus(HWND h)
{
    HWND o = focus_hwnd;
    if (o == h) return o;
    hc_window *ow = hc_window_get(o), *nw = hc_window_get(h);
    focus_hwnd = h;
    if (ow) send_message(o, WM_KILLFOCUS, (WPARAM)h, 0);
    if (nw) send_message(h, WM_SETFOCUS, (WPARAM)o, 0);
    return o;
}
static WINAPI HWND hc_SetCapture(HWND h) { HWND o = capture_hwnd; capture_hwnd = h; return o; }
static WINAPI BOOL hc_ReleaseCapture(void) { capture_hwnd = NULL; return TRUE; }
static WINAPI HWND hc_GetCapture(void) { return capture_hwnd; }
static WINAPI BOOL hc_FlashWindow(HWND h, BOOL b) { (void)h; (void)b; return TRUE; }
static WINAPI BOOL hc_FlashWindowEx(void *f) { (void)f; return TRUE; }
static WINAPI BOOL hc_UpdateWindow(HWND h) { hc_window *w = hc_window_get(h); if (w && w->needs_paint) { w->needs_paint = false; call_wndproc(w, WM_PAINT, 0, 0); } return TRUE; }
static WINAPI BOOL hc_InvalidateRect(HWND h, const RECT *r, BOOL e) { (void)r; (void)e; hc_window *w = hc_window_get(h); if (w) { w->needs_paint = true; hc_thread_wake(w->thread); } return TRUE; }
static WINAPI BOOL hc_ValidateRect(HWND h, const RECT *r) { (void)r; hc_window *w = hc_window_get(h); if (w) w->needs_paint = false; return TRUE; }
static WINAPI BOOL hc_RedrawWindow(HWND h, const RECT *r, void *rgn, UINT f) { (void)rgn; (void)f; return hc_InvalidateRect(h, r, TRUE); }
static WINAPI BOOL hc_GetWindowPlacement(HWND h, void *p)
{
    hc_window *w = hc_window_get(h); if (!w) return FALSE;
    uint8_t *b = p; *(UINT *)(b + 4) = 0; *(UINT *)(b + 8) = w->minimized ? 2 : w->maximized ? 3 : 1;
    memcpy(b + 28, &w->rect, sizeof(RECT));
    return TRUE;
}
static WINAPI BOOL hc_SetWindowPlacement(HWND h, const void *p) { (void)h; (void)p; return TRUE; }

static WINAPI LONG_PTR hc_GetWindowLongPtrW(HWND h, int idx)
{
    hc_window *w = hc_window_get(h); if (!w) { hc_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    switch (idx) {
    case GWL_WNDPROC: return (LONG_PTR)w->proc;
    case GWLP_HINSTANCE: return (LONG_PTR)w->inst;
    case GWLP_HWNDPARENT: return (LONG_PTR)(w->parent ? w->parent : w->owner);
    case GWL_ID: return w->id;
    case GWL_STYLE: return (LONG)w->style;
    case GWL_EXSTYLE: return (LONG)w->exstyle;
    case GWLP_USERDATA: return w->userdata;
    default:
        if (idx >= 0 && idx + 8 <= w->cls->wnd_extra) return *(LONG_PTR *)(w->extra + idx);
        if (idx >= 0 && idx + 4 <= w->cls->wnd_extra) return *(LONG *)(w->extra + idx);
        hc_set_last_error(1413); return 0;
    }
}
static WINAPI LONG_PTR hc_SetWindowLongPtrW(HWND h, int idx, LONG_PTR v)
{
    hc_window *w = hc_window_get(h); if (!w) { hc_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    LONG_PTR old = hc_GetWindowLongPtrW(h, idx);
    switch (idx) {
    case GWL_WNDPROC: w->proc = (WNDPROC)v; break;
    case GWLP_HINSTANCE: w->inst = (HINSTANCE)v; break;
    case GWLP_HWNDPARENT: w->owner = (HWND)v; break;
    case GWL_ID: w->id = v; break;
    case GWL_STYLE: w->style = (DWORD)v; update_client(w); if (w->visible && w->wl) hc_wl_set_decorated(w->wl, !w->fullscreen && (w->style & WS_CAPTION) == WS_CAPTION); break;
    case GWL_EXSTYLE: w->exstyle = (DWORD)v; break;
    case GWLP_USERDATA: w->userdata = v; break;
    default:
        if (idx >= 0 && idx + 8 <= w->cls->wnd_extra) *(LONG_PTR *)(w->extra + idx) = v;
        else if (idx >= 0 && idx + 4 <= w->cls->wnd_extra) *(LONG *)(w->extra + idx) = (LONG)v;
        break;
    }
    return old;
}
static WINAPI LONG hc_GetWindowLongW(HWND h, int i) { return (LONG)hc_GetWindowLongPtrW(h, i); }
static WINAPI LONG hc_SetWindowLongW(HWND h, int i, LONG v) { return (LONG)hc_SetWindowLongPtrW(h, i, v); }

/* ------------------------------------------------------------------ messages */

static WINAPI LRESULT hc_SendMessageW(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (h == (HWND)(LONG_PTR)0xFFFF) { for (int i = 1; i < MAX_WINDOWS; i++) if (windows[i] && !windows[i]->destroyed && !(windows[i]->style & WS_CHILD)) send_message(windows[i]->hwnd, m, w, l); return 0; }
    return send_message(h, m, w, l);
}
static WINAPI LRESULT hc_SendMessageTimeoutW(HWND h, UINT m, WPARAM w, LPARAM l, UINT f, UINT t, DWORD_PTR *r) { (void)f; (void)t; LRESULT x = send_message(h, m, w, l); if (r) *r = (DWORD_PTR)x; return 1; }
static WINAPI BOOL hc_SendNotifyMessageW(HWND h, UINT m, WPARAM w, LPARAM l) { send_message(h, m, w, l); return TRUE; }
static WINAPI BOOL hc_PostMessageW(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (!h) return queue_post(hc_ensure_thread(), NULL, m, wp, lp);
    hc_window *w = hc_window_get(h);
    if (!w) { hc_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    return queue_post(w->thread, h, m, wp, lp);
}
static WINAPI BOOL hc_PostThreadMessageW(DWORD tid, UINT m, WPARAM wp, LPARAM lp)
{
    pthread_mutex_lock(&hc_threads_lock);
    hc_thread *t = hc_threads;
    while (t && (DWORD)t->tid != tid) t = t->next;
    pthread_mutex_unlock(&hc_threads_lock);
    if (!t) { hc_set_last_error(1444 /* ERROR_INVALID_THREAD_ID */); return FALSE; }
    return queue_post(t, NULL, m, wp, lp);
}
static WINAPI void hc_PostQuitMessage(int code) { struct hc_msgq *q = my_queue(); q->quit = true; q->quit_code = code; hc_thread_wake(q->owner); }

static uint64_t now_ms(void) { return hc_monotonic_100ns() / 10000; }

/* fetch the next message; returns false if nothing available */
static bool peek(MSG *out, HWND filter, UINT fmin, UINT fmax, bool remove)
{
    struct hc_msgq *q = my_queue();
    process_sent(q);
    pthread_mutex_lock(&q->lock);
    for (int i = q->head; i != q->tail; i = (i + 1) % QMAX) {
        MSG *m = &q->ring[i];
        if (filter && filter != (HWND)(LONG_PTR)-1 && m->hwnd != filter) continue;
        if ((fmin || fmax) && (m->message < fmin || m->message > fmax)) continue;
        *out = *m;
        if (remove) {
            /* remove entry i, keeping order */
            for (int j = i; j != q->head; ) { int p = (j + QMAX - 1) % QMAX; q->ring[j] = q->ring[p]; j = p; }
            q->head = (q->head + 1) % QMAX;
        }
        pthread_mutex_unlock(&q->lock);
        return true;
    }
    if (q->quit && (!fmin || (fmin <= WM_QUIT && fmax >= WM_QUIT))) {
        *out = (MSG){ NULL, WM_QUIT, (WPARAM)q->quit_code, 0, msg_time(), cursor_pos, 0 };
        if (remove) q->quit = false;
        pthread_mutex_unlock(&q->lock);
        return true;
    }
    /* timers (low priority) */
    uint64_t now = now_ms();
    for (hc_timer *t = q->timers; t; t = t->next) {
        if (t->due > now) continue;
        if (filter && filter != (HWND)(LONG_PTR)-1 && t->hwnd != filter) continue;
        if ((fmin || fmax) && (WM_TIMER < fmin || WM_TIMER > fmax)) continue;
        *out = (MSG){ t->hwnd, WM_TIMER, t->id, (LPARAM)t->proc, msg_time(), cursor_pos, 0 };
        if (remove) t->due = now + (t->ms ? t->ms : 1);
        pthread_mutex_unlock(&q->lock);
        return true;
    }
    pthread_mutex_unlock(&q->lock);
    /* WM_PAINT for invalid windows of this thread (lowest priority) */
    if (!fmin || (fmin <= WM_PAINT && fmax >= WM_PAINT))
        for (int i = 1; i < MAX_WINDOWS; i++) {
            hc_window *w = windows[i];
            if (w && !w->destroyed && w->needs_paint && w->visible && w->thread == q->owner && (!filter || filter == (HWND)(LONG_PTR)-1 || filter == w->hwnd)) {
                *out = (MSG){ w->hwnd, WM_PAINT, 0, 0, msg_time(), cursor_pos, 0 };
                return true;
            }
        }
    return false;
}

static int64_t next_timer_ms(void)
{
    struct hc_msgq *q = my_queue();
    int64_t best = -1; uint64_t now = now_ms();
    pthread_mutex_lock(&q->lock);
    for (hc_timer *t = q->timers; t; t = t->next) { int64_t d = t->due > now ? (int64_t)(t->due - now) : 0; if (best < 0 || d < best) best = d; }
    pthread_mutex_unlock(&q->lock);
    return best;
}

static bool queue_ready(void)
{
    MSG m;
    return peek(&m, NULL, 0, 0, false);
}

static void handle_internal(MSG *m);

static WINAPI BOOL hc_PeekMessageW(MSG *m, HWND h, UINT a, UINT b, UINT flags)
{
    for (;;) {
        if (!peek(m, h, a, b, flags & PM_REMOVE)) return FALSE;
        if (m->message == HC_WM_CONFIGURE) { if (!(flags & PM_REMOVE)) peek(m, h, a, b, true); handle_internal(m); continue; }
        return TRUE;
    }
}
static WINAPI BOOL hc_GetMessageW(MSG *m, HWND h, UINT a, UINT b)
{
    hc_thread *me = hc_ensure_thread();
    for (;;) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        if (hc_PeekMessageW(m, h, a, b, PM_REMOVE)) return m->message != WM_QUIT;
        int64_t t = next_timer_ms();
        struct timespec ts = { t / 1000, (t % 1000) * 1000000L };
        hc_futex_wait(&me->wake_seq, seq, t >= 0 ? &ts : NULL);
    }
}
static WINAPI BOOL hc_WaitMessage(void)
{
    hc_thread *me = hc_ensure_thread();
    uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
    if (queue_ready()) return TRUE;
    int64_t t = next_timer_ms();
    struct timespec ts = { t / 1000, (t % 1000) * 1000000L };
    hc_futex_wait(&me->wake_seq, seq, t >= 0 ? &ts : NULL);
    return TRUE;
}
static WINAPI DWORD hc_MsgWaitForMultipleObjectsEx(DWORD n, const HANDLE *hs, DWORD ms, DWORD mask, DWORD flags)
{
    (void)mask;
    int64_t t = next_timer_ms();
    if (t >= 0 && (ms == INFINITE || t < ms)) ms = (DWORD)t;   /* wake for timers */
    return hc_wait_ex(n, hs, (flags & 1) /* MWMO_WAITALL */, ms, (flags & 2) /* ALERTABLE */, queue_ready);
}
static WINAPI DWORD hc_MsgWaitForMultipleObjects(DWORD n, const HANDLE *hs, BOOL all, DWORD ms, DWORD mask) { return hc_MsgWaitForMultipleObjectsEx(n, hs, ms, mask, all ? 1 : 0); }
static WINAPI DWORD hc_GetQueueStatus(UINT f) { (void)f; return queue_ready() ? 0x00FF00FF : 0; }
static WINAPI BOOL hc_GetInputState(void) { return queue_ready(); }

static WINAPI BOOL hc_TranslateMessage(const MSG *m) { (void)m; return FALSE; /* WM_CHAR is generated directly from xkb */ }
static WINAPI LRESULT hc_DispatchMessageW(const MSG *m)
{
    if (m->message == WM_TIMER && m->lParam) { ((void (WINAPI *)(HWND, UINT, UINT_PTR, DWORD))m->lParam)(m->hwnd, WM_TIMER, m->wParam, msg_time()); return 0; }
    hc_window *w = hc_window_get(m->hwnd);
    if (!w) return 0;
    LRESULT r = call_wndproc(w, m->message, m->wParam, m->lParam);
    if (m->message == WM_PAINT) w->needs_paint = false;   /* if the app did not BeginPaint */
    return r;
}

static WINAPI UINT_PTR hc_SetTimer(HWND h, UINT_PTR id, UINT ms, void *proc)
{
    struct hc_msgq *q = h && hc_window_get(h) ? queue_of(hc_window_get(h)->thread) : my_queue();
    pthread_mutex_lock(&q->lock);
    hc_timer *t;
    for (t = q->timers; t; t = t->next) if (t->hwnd == h && t->id == id) break;
    if (!t) { t = calloc(1, sizeof *t); t->next = q->timers; q->timers = t; if (!h) { static UINT_PTR next = 0x7000; id = ++next; } }
    t->hwnd = h; t->id = id; t->ms = ms < 10 ? 10 : ms; t->due = now_ms() + t->ms; t->proc = proc;
    pthread_mutex_unlock(&q->lock);
    hc_thread_wake(q->owner);
    return id ? id : 1;
}
static WINAPI BOOL hc_KillTimer(HWND h, UINT_PTR id)
{
    struct hc_msgq *q = my_queue();
    pthread_mutex_lock(&q->lock);
    for (hc_timer **pp = &q->timers; *pp; pp = &(*pp)->next) if ((*pp)->hwnd == h && (*pp)->id == id) { hc_timer *t = *pp; *pp = t->next; free(t); break; }
    pthread_mutex_unlock(&q->lock);
    return TRUE;
}

/* ------------------------------------------------------------------ DefWindowProc */

static WINAPI BOOL hc_DestroyWindow(HWND h);
static LRESULT WINAPI hc_DefWindowProcW(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    hc_window *w = hc_window_get(h);
    switch (m) {
    case WM_NCCREATE: return TRUE;
    case WM_CLOSE: hc_DestroyWindow(h); return 0;
    case WM_PAINT: if (w) w->needs_paint = false; return 0;
    case WM_ERASEBKGND: return 1;
    case WM_NCHITTEST: return 1;  /* HTCLIENT */
    case WM_SETCURSOR:
        if (w && (LOWORD_(lp) == 1)) { extern HCURSOR hc_set_cursor_internal(HCURSOR c); hc_set_cursor_internal(w->cls->cursor); return TRUE; }
        return FALSE;
    case WM_GETTEXT: return hc_GetWindowTextW(h, (LPWSTR)lp, (int)wp);
    case WM_GETTEXTLENGTH: return hc_GetWindowTextLengthW(h);
    case WM_SETTEXT: return hc_SetWindowTextW(h, (LPCWSTR)lp);
    case WM_SYSCOMMAND:
        switch (wp & 0xFFF0) {
        case 0xF060: hc_PostMessageW(h, WM_CLOSE, 0, 0); return 0;   /* SC_CLOSE */
        case 0xF020: hc_ShowWindow(h, SW_MINIMIZE); return 0;        /* SC_MINIMIZE */
        case 0xF030: hc_ShowWindow(h, SW_SHOWMAXIMIZED); return 0;   /* SC_MAXIMIZE */
        case 0xF120: hc_ShowWindow(h, SW_RESTORE); return 0;         /* SC_RESTORE */
        }
        return 0;
    case WM_SYSKEYDOWN:
        if (wp == 0x73 /* VK_F4 */ && (lp & (1 << 29))) { hc_PostMessageW(h, WM_SYSCOMMAND, 0xF060, 0); }
        return 0;
    case WM_NCACTIVATE: return TRUE;
    case WM_MOUSEACTIVATE_: return 1;
    case WM_WINDOWPOSCHANGED: return 0;
    }
    return 0;
}
static LRESULT WINAPI hc_DefWindowProcA(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETTEXT) return hc_GetWindowTextA(h, (LPSTR)lp, (int)wp);
    if (m == WM_SETTEXT) return hc_SetWindowTextA(h, (LPCSTR)lp);
    if (m == WM_GETTEXTLENGTH) return hc_GetWindowTextLengthA(h);
    return hc_DefWindowProcW(h, m, wp, lp);
}
static WINAPI LRESULT hc_CallWindowProcW(WNDPROC p, HWND h, UINT m, WPARAM w, LPARAM l) { return p ? p(h, m, w, l) : 0; }

/* ------------------------------------------------------------------ backend events (Wayland thread) */

static void handle_internal(MSG *m)
{
    hc_window *w = hc_window_get(m->hwnd);
    if (!w) return;
    int cw = (int)(m->wParam & 0xFFFF), ch = (int)((m->wParam >> 16) & 0xFFFF);
    int flags = (int)(m->wParam >> 32);
    bool fs = flags & 1, mx = flags & 2;
    w->maximized = mx;
    if (cw > 0 && ch > 0 && (cw != w->client.right - w->client.left || ch != w->client.bottom - w->client.top)) {
        RECT ins; frame_insets(w->style, w->exstyle, &ins);
        if (fs || w->fullscreen) memset(&ins, 0, sizeof ins);
        if (fs) { RECT mr = monitor_rect(w->fs_monitor); w->rect.left = mr.left; w->rect.top = mr.top; }
        w->rect.right = w->rect.left + cw + ins.left + ins.right;
        w->rect.bottom = w->rect.top + ch + ins.top + ins.bottom;
        update_client(w);
        send_size_move(w);
        w->needs_paint = true;
    }
}

void hc_user_on_configure(hc_window *w, int width, int height, bool fullscreen, bool maximized, bool activated)
{
    WPARAM wp = ((WPARAM)(width & 0xFFFF)) | ((WPARAM)(height & 0xFFFF) << 16) | ((WPARAM)((fullscreen ? 1 : 0) | (maximized ? 2 : 0)) << 32);
    queue_post(w->thread, w->hwnd, HC_WM_CONFIGURE, wp, 0);
    (void)activated;
}
void hc_user_on_close(hc_window *w) { queue_post(w->thread, w->hwnd, WM_SYSCOMMAND, 0xF060, 0); }
void hc_user_on_focus(hc_window *w, bool focused)
{
    if (!w) return;
    if (focused) { active_hwnd = focus_hwnd = w->hwnd; queue_post(w->thread, w->hwnd, WM_ACTIVATEAPP, TRUE, 0); queue_post(w->thread, w->hwnd, WM_ACTIVATE, 1, 0); queue_post(w->thread, w->hwnd, WM_SETFOCUS, 0, 0); }
    else {
        memset(key_state, 0, sizeof key_state);   /* avoid stuck keys (Alt+Tab) */
        queue_post(w->thread, w->hwnd, WM_KILLFOCUS, 0, 0); queue_post(w->thread, w->hwnd, WM_ACTIVATE, 0, 0); queue_post(w->thread, w->hwnd, WM_ACTIVATEAPP, FALSE, 0);
        if (active_hwnd == w->hwnd) active_hwnd = NULL;
        if (focus_hwnd == w->hwnd) focus_hwnd = NULL;
    }
}

/* evdev -> (VK, scancode, extended) for layout-independent keys */
static const struct { uint8_t vk, scan, ext; } keymap_tab[256] = {
    [1] = { 0x1B, 0x01 }, [2] = { '1', 2 }, [3] = { '2', 3 }, [4] = { '3', 4 }, [5] = { '4', 5 }, [6] = { '5', 6 }, [7] = { '6', 7 },
    [8] = { '7', 8 }, [9] = { '8', 9 }, [10] = { '9', 10 }, [11] = { '0', 11 }, [12] = { 0xBD, 12 }, [13] = { 0xBB, 13 }, [14] = { 0x08, 14 },
    [15] = { 0x09, 15 }, [16] = { 'Q', 16 }, [17] = { 'W', 17 }, [18] = { 'E', 18 }, [19] = { 'R', 19 }, [20] = { 'T', 20 }, [21] = { 'Y', 21 },
    [22] = { 'U', 22 }, [23] = { 'I', 23 }, [24] = { 'O', 24 }, [25] = { 'P', 25 }, [26] = { 0xDB, 26 }, [27] = { 0xDD, 27 }, [28] = { 0x0D, 28 },
    [29] = { 0xA2, 29 }, [30] = { 'A', 30 }, [31] = { 'S', 31 }, [32] = { 'D', 32 }, [33] = { 'F', 33 }, [34] = { 'G', 34 }, [35] = { 'H', 35 },
    [36] = { 'J', 36 }, [37] = { 'K', 37 }, [38] = { 'L', 38 }, [39] = { 0xBA, 39 }, [40] = { 0xDE, 40 }, [41] = { 0xC0, 41 }, [42] = { 0xA0, 42 },
    [43] = { 0xDC, 43 }, [44] = { 'Z', 44 }, [45] = { 'X', 45 }, [46] = { 'C', 46 }, [47] = { 'V', 47 }, [48] = { 'B', 48 }, [49] = { 'N', 49 },
    [50] = { 'M', 50 }, [51] = { 0xBC, 51 }, [52] = { 0xBE, 52 }, [53] = { 0xBF, 53 }, [54] = { 0xA1, 54 }, [55] = { 0x6A, 55 }, [56] = { 0xA4, 56 },
    [57] = { 0x20, 57 }, [58] = { 0x14, 58 }, [59] = { 0x70, 59 }, [60] = { 0x71, 60 }, [61] = { 0x72, 61 }, [62] = { 0x73, 62 }, [63] = { 0x74, 63 },
    [64] = { 0x75, 64 }, [65] = { 0x76, 65 }, [66] = { 0x77, 66 }, [67] = { 0x78, 67 }, [68] = { 0x79, 68 }, [69] = { 0x90, 69 }, [70] = { 0x91, 70 },
    [71] = { 0x67, 71 }, [72] = { 0x68, 72 }, [73] = { 0x69, 73 }, [74] = { 0x6D, 74 }, [75] = { 0x64, 75 }, [76] = { 0x65, 76 }, [77] = { 0x66, 77 },
    [78] = { 0x6B, 78 }, [79] = { 0x61, 79 }, [80] = { 0x62, 80 }, [81] = { 0x63, 81 }, [82] = { 0x60, 82 }, [83] = { 0x6E, 83 }, [86] = { 0xE2, 86 },
    [87] = { 0x7A, 87 }, [88] = { 0x7B, 88 }, [96] = { 0x0D, 0x1C, 1 }, [97] = { 0xA3, 0x1D, 1 }, [98] = { 0x6F, 0x35, 1 }, [99] = { 0x2C, 0x37, 1 },
    [100] = { 0xA5, 0x38, 1 }, [102] = { 0x24, 0x47, 1 }, [103] = { 0x26, 0x48, 1 }, [104] = { 0x21, 0x49, 1 }, [105] = { 0x25, 0x4B, 1 },
    [106] = { 0x27, 0x4D, 1 }, [107] = { 0x23, 0x4F, 1 }, [108] = { 0x28, 0x50, 1 }, [109] = { 0x22, 0x51, 1 }, [110] = { 0x2D, 0x52, 1 },
    [111] = { 0x2E, 0x53, 1 }, [113] = { 0xAD, 0x20, 1 }, [114] = { 0xAE, 0x2E, 1 }, [115] = { 0xAF, 0x30, 1 }, [119] = { 0x13, 0x45 },
    [125] = { 0x5B, 0x5B, 1 }, [126] = { 0x5C, 0x5C, 1 }, [127] = { 0x5D, 0x5D, 1 },
    [163] = { 0xB0, 0x19, 1 }, [164] = { 0xB3, 0x22, 1 }, [165] = { 0xB1, 0x10, 1 }, [166] = { 0xB2, 0x24, 1 },
};

/* raw input ring: HRAWINPUT = index into this ring (so GetRawInputData works from WM_INPUT) */
typedef struct { DWORD dwType, dwSize; HANDLE hDevice; WPARAM wParam; union { struct { USHORT usFlags, pad; USHORT usButtonFlags, usButtonData; ULONG ulRawButtons; LONG lLastX, lLastY; ULONG ulExtraInformation; } mouse; struct { USHORT MakeCode, Flags, Reserved, VKey; UINT Message; ULONG ExtraInformation; } kb; } d; } RAWINPUT;
#define RAW_RING 1024
static RAWINPUT raw_ring[RAW_RING];
static uint32_t raw_next;
static pthread_mutex_t raw_lock = PTHREAD_MUTEX_INITIALIZER;
static double raw_acc_x, raw_acc_y;

static HANDLE raw_push(const RAWINPUT *ri)
{
    pthread_mutex_lock(&raw_lock);
    uint32_t i = raw_next++ % RAW_RING;
    raw_ring[i] = *ri;
    pthread_mutex_unlock(&raw_lock);
    return (HANDLE)(uintptr_t)(0x52000000u + i);
}

static void post_raw(RAWINPUT *ri)
{
    hc_window *t = hc_window_get(raw_target ? raw_target : focus_hwnd);
    if (!t) t = hc_window_get(active_hwnd);
    if (!t) return;
    HANDLE h = raw_push(ri);
    queue_post(t->thread, t->hwnd, WM_INPUT, 0 /* RIM_INPUT */, (LPARAM)h);
}

void hc_user_on_key(hc_window *w, uint32_t evdev, bool down, uint32_t sym, uint32_t utf32, bool repeat)
{
    if (evdev >= 256) return;
    uint8_t vk = keymap_tab[evdev].vk, scan = keymap_tab[evdev].scan, ext = keymap_tab[evdev].ext;
    /* layout-aware VK for letters/digits from the keysym of level 0 (AZERTY etc.) */
    if (sym >= 'a' && sym <= 'z') vk = (uint8_t)(sym - 'a' + 'A');
    else if (sym >= '0' && sym <= '9' && evdev >= 2 && evdev <= 11) vk = (uint8_t)sym;
    if (!vk) return;
    bool was = key_state[vk] & 0x80;
    if (down) { key_state[vk] |= 0x80; if (!was && (vk == 0x14 || vk == 0x90 || vk == 0x91)) key_state[vk] ^= 1; }
    else key_state[vk] &= ~0x80;
    /* generic modifier VKs mirror L/R */
    uint8_t generic = vk;
    if (vk == 0xA0 || vk == 0xA1) generic = 0x10;
    else if (vk == 0xA2 || vk == 0xA3) generic = 0x11;
    else if (vk == 0xA4 || vk == 0xA5) generic = 0x12;
    if (generic != vk) { if ((key_state[generic & 0xFE ? (generic == 0x10 ? 0xA0 : generic == 0x11 ? 0xA2 : 0xA4) : 0] | key_state[generic == 0x10 ? 0xA1 : generic == 0x11 ? 0xA3 : 0xA5]) & 0x80) key_state[generic] |= 0x80; else key_state[generic] &= ~0x80; }
    if (raw_keyboard) {
        RAWINPUT ri = { 1 /* RIM_TYPEKEYBOARD */, sizeof(RAWINPUT), (HANDLE)2, 0, { 0 } };
        ri.d.kb.MakeCode = scan; ri.d.kb.Flags = (down ? 0 : 1) | (ext ? 2 : 0); ri.d.kb.VKey = generic; ri.d.kb.Message = down ? WM_KEYDOWN : WM_KEYUP;
        post_raw(&ri);
    }
    if (!w) return;
    bool alt = key_state[0x12] & 0x80;
    bool sys = (alt && !(key_state[0x11] & 0x80)) || generic == 0x79 /* F10 */ || (generic == 0x12);
    LPARAM lp = 1 | ((LPARAM)scan << 16) | ((LPARAM)ext << 24) | ((LPARAM)(alt ? 1 : 0) << 29) | ((LPARAM)(was ? 1 : 0) << 30) | ((LPARAM)(down ? 0 : 1) << 31);
    UINT msg = down ? (sys ? WM_SYSKEYDOWN : WM_KEYDOWN) : (sys ? WM_SYSKEYUP : WM_KEYUP);
    queue_post(w->thread, w->hwnd, msg, generic, lp);
    if (down && utf32 && utf32 != 0x7F && !(key_state[0x11] & 0x80 && utf32 >= 0x20)) {
        WCHAR u[2]; int n = 1;
        if (utf32 >= 0x10000) { u[0] = (WCHAR)(0xD800 + ((utf32 - 0x10000) >> 10)); u[1] = (WCHAR)(0xDC00 + ((utf32 - 0x10000) & 0x3FF)); n = 2; }
        else u[0] = (WCHAR)utf32;
        for (int i = 0; i < n; i++) queue_post(w->thread, w->hwnd, sys && alt ? WM_SYSCHAR : WM_CHAR, u[i], lp);
    }
    (void)repeat;
}

static WPARAM mouse_keys(void)
{
    WPARAM k = 0;
    if (key_state[0x01] & 0x80) k |= 1; if (key_state[0x02] & 0x80) k |= 2; if (key_state[0x10] & 0x80) k |= 4;
    if (key_state[0x11] & 0x80) k |= 8; if (key_state[0x04] & 0x80) k |= 0x10; if (key_state[0x05] & 0x80) k |= 0x20; if (key_state[0x06] & 0x80) k |= 0x40;
    return k;
}
static hc_window *pointer_window;
static bool pointer_locked;

static void clamp_clip(void)
{
    if (!clip_active) return;
    if (vcur_x < clip_rect.left) vcur_x = clip_rect.left;
    if (vcur_x > clip_rect.right - 1) vcur_x = clip_rect.right - 1;
    if (vcur_y < clip_rect.top) vcur_y = clip_rect.top;
    if (vcur_y > clip_rect.bottom - 1) vcur_y = clip_rect.bottom - 1;
}

static void post_mouse(hc_window *w, UINT msg, WPARAM extra)
{
    hc_window *t = hc_window_get(capture_hwnd); if (!t) t = w;
    if (!t) return;
    POINT p = cursor_pos; LONG ox, oy; client_origin(t, &ox, &oy);
    LPARAM lp = (LPARAM)((((p.y - oy) & 0xFFFF) << 16) | ((p.x - ox) & 0xFFFF));
    queue_post(t->thread, t->hwnd, msg, mouse_keys() | extra, lp);
}

void hc_user_on_pointer_enter(hc_window *w, bool entered) { pointer_window = entered ? w : NULL; if (!entered && w) queue_post(w->thread, w->hwnd, WM_MOUSELEAVE, 0, 0); }
void hc_user_on_pointer_motion(hc_window *w, double sx, double sy)
{
    pointer_window = w;
    LONG ox, oy; client_origin(w, &ox, &oy);
    vcur_x = ox + sx; vcur_y = oy + sy;
    clamp_clip();
    cursor_pos.x = (LONG)vcur_x; cursor_pos.y = (LONG)vcur_y;
    post_mouse(w, WM_MOUSEMOVE, 0);
}
void hc_user_on_pointer_relative(double dx, double dy, double udx, double udy)
{
    if (raw_mouse) {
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
    if (pointer_locked && pointer_window) {
        /* virtual cursor for games that warp the pointer (mouse-look) */
        vcur_x += dx; vcur_y += dy;
        clamp_clip();
        cursor_pos.x = (LONG)vcur_x; cursor_pos.y = (LONG)vcur_y;
        post_mouse(pointer_window, WM_MOUSEMOVE, 0);
    }
}
void hc_user_on_pointer_button(hc_window *w, uint32_t button, bool down)
{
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
    if (raw_mouse) { RAWINPUT ri = { 0, sizeof(RAWINPUT), (HANDLE)1, 0, { 0 } }; ri.d.mouse.usButtonFlags = raw_flag; post_raw(&ri); }
    post_mouse(w, msg, extra);
}
void hc_user_on_pointer_axis(hc_window *w, bool horizontal, int value120)
{
    if (raw_mouse) { RAWINPUT ri = { 0, sizeof(RAWINPUT), (HANDLE)1, 0, { 0 } }; ri.d.mouse.usButtonFlags = horizontal ? 0x800 : 0x400; ri.d.mouse.usButtonData = (USHORT)(int16_t)value120; post_raw(&ri); }
    hc_window *t = hc_window_get(focus_hwnd); if (!t) t = w;
    if (!t) return;
    LPARAM lp = (LPARAM)(((cursor_pos.y & 0xFFFF) << 16) | (cursor_pos.x & 0xFFFF));   /* wheel uses screen coords */
    queue_post(t->thread, t->hwnd, horizontal ? WM_MOUSEHWHEEL : WM_MOUSEWHEEL, mouse_keys() | ((WPARAM)(uint16_t)(int16_t)value120 << 16), lp);
}

/* ------------------------------------------------------------------ input state APIs */

static void update_pointer_mode(void)
{
    /* mouse-look heuristic: hidden cursor + (clip or warp) => lock the pointer, run a virtual cursor */
    bool lock = show_cursor_count < 0 || current_cursor == NULL;
    lock = lock && (clip_active || pointer_locked) && active_hwnd;
    if (lock != pointer_locked) { pointer_locked = lock; hc_wl_pointer_lock(lock); }
}

static WINAPI SHORT hc_GetAsyncKeyState(int vk) { return (vk >= 0 && vk < 256 && (key_state[vk] & 0x80)) ? (SHORT)0x8000 : 0; }
static WINAPI SHORT hc_GetKeyState(int vk) { if (vk < 0 || vk >= 256) return 0; return (SHORT)(((key_state[vk] & 0x80) ? 0xFF80 : 0) | (key_state[vk] & 1)); }
static WINAPI BOOL hc_GetKeyboardState(BYTE *s) { memcpy(s, key_state, 256); return TRUE; }
static WINAPI BOOL hc_SetKeyboardState(const BYTE *s) { memcpy(key_state, s, 256); return TRUE; }
static WINAPI UINT hc_MapVirtualKeyW(UINT code, UINT type)
{
    switch (type) {
    case 0: case 2: /* VK -> scan / char */
        for (int i = 0; i < 256; i++) if (keymap_tab[i].vk == code || (code == 0x10 && keymap_tab[i].vk == 0xA0) || (code == 0x11 && keymap_tab[i].vk == 0xA2) || (code == 0x12 && keymap_tab[i].vk == 0xA4))
            return type == 0 ? keymap_tab[i].scan : ((code >= 'A' && code <= 'Z') || (code >= '0' && code <= '9') ? code : 0);
        return 0;
    case 1: case 3: /* scan -> VK */
        for (int i = 0; i < 256; i++) if (keymap_tab[i].scan == code && !keymap_tab[i].ext) { uint8_t v = keymap_tab[i].vk; if (type == 1) { if (v == 0xA0 || v == 0xA1) v = 0x10; else if (v == 0xA2 || v == 0xA3) v = 0x11; else if (v == 0xA4 || v == 0xA5) v = 0x12; } return v; }
        return 0;
    }
    return 0;
}
static WINAPI UINT hc_MapVirtualKeyExW(UINT c, UINT t, void *l) { (void)l; return hc_MapVirtualKeyW(c, t); }
static WINAPI UINT hc_MapVirtualKeyA(UINT c, UINT t) { return hc_MapVirtualKeyW(c, t); }
static WINAPI int hc_GetKeyNameTextW(LONG lp, LPWSTR buf, int n)
{
    UINT scan = (lp >> 16) & 0xFF; char name[32] = "";
    UINT vk = hc_MapVirtualKeyW(scan, 1);
    if ((vk >= 'A' && vk <= 'Z') || (vk >= '0' && vk <= '9')) snprintf(name, sizeof name, "%c", vk);
    else if (vk >= 0x70 && vk <= 0x7B) snprintf(name, sizeof name, "F%u", vk - 0x6F);
    else switch (vk) { case 0x20: strcpy(name, "Space"); break; case 0x0D: strcpy(name, "Enter"); break; case 0x1B: strcpy(name, "Esc"); break; case 0x10: strcpy(name, "Shift"); break; case 0x11: strcpy(name, "Ctrl"); break; case 0x12: strcpy(name, "Alt"); break; case 0x09: strcpy(name, "Tab"); break; default: snprintf(name, sizeof name, "Key %u", scan); }
    return hc_utf8_to_utf16(name, -1, buf, n) - 1;
}
static WINAPI SHORT hc_VkKeyScanW(WCHAR c) { if (c >= 'a' && c <= 'z') return (SHORT)(c - 'a' + 'A'); if (c >= 'A' && c <= 'Z') return (SHORT)(c | 0x100); if (c >= '0' && c <= '9') return (SHORT)c; if (c == ' ') return 0x20; return -1; }
static WINAPI HANDLE hc_GetKeyboardLayout(DWORD t) { (void)t; return (HANDLE)(uintptr_t)0x04090409; }
static WINAPI int hc_GetKeyboardLayoutList(int n, HANDLE *l) { if (n > 0 && l) l[0] = (HANDLE)(uintptr_t)0x04090409; return 1; }
static WINAPI HANDLE hc_ActivateKeyboardLayout(HANDLE l, UINT f) { (void)f; return l; }
static WINAPI HANDLE hc_LoadKeyboardLayoutW(LPCWSTR n, UINT f) { (void)n; (void)f; return (HANDLE)(uintptr_t)0x04090409; }
static WINAPI int hc_ToUnicode(UINT vk, UINT scan, const BYTE *st, LPWSTR buf, int n, UINT f)
{
    (void)scan; (void)f;
    if (n < 1) return 0;
    if (vk >= 'A' && vk <= 'Z') { buf[0] = (WCHAR)((st && (st[0x10] & 0x80)) ? vk : vk + 32); return 1; }
    if (vk >= '0' && vk <= '9') { buf[0] = (WCHAR)vk; return 1; }
    if (vk == ' ') { buf[0] = ' '; return 1; }
    return 0;
}
static WINAPI int hc_ToUnicodeEx(UINT vk, UINT scan, const BYTE *st, LPWSTR buf, int n, UINT f, HANDLE l) { (void)l; return hc_ToUnicode(vk, scan, st, buf, n, f); }

static WINAPI BOOL hc_GetCursorPos(POINT *p) { *p = cursor_pos; return TRUE; }
static WINAPI BOOL hc_GetPhysicalCursorPos(POINT *p) { *p = cursor_pos; return TRUE; }
static WINAPI BOOL hc_SetCursorPos(int x, int y)
{
    /* Wayland clients cannot warp the pointer: emulate with a virtual cursor + pointer lock */
    vcur_x = x; vcur_y = y; clamp_clip();
    cursor_pos.x = (LONG)vcur_x; cursor_pos.y = (LONG)vcur_y;
    if (!pointer_locked && (show_cursor_count < 0 || current_cursor == NULL) && active_hwnd) { pointer_locked = true; hc_wl_pointer_lock(true); }
    return TRUE;
}
static WINAPI BOOL hc_ClipCursor(const RECT *r)
{
    if (r) { clip_rect = *r; clip_active = true; } else clip_active = false;
    hc_window *w = hc_window_get(active_hwnd);
    if (w && !(show_cursor_count < 0 || current_cursor == NULL)) hc_wl_pointer_confine(w, clip_active);
    update_pointer_mode();
    return TRUE;
}
static WINAPI BOOL hc_GetClipCursor(RECT *r) { *r = clip_active ? clip_rect : monitor_rect(0); return TRUE; }
HCURSOR hc_set_cursor_internal(HCURSOR c)
{
    HCURSOR o = current_cursor;
    current_cursor = c;
    int idc = (show_cursor_count < 0 || !c) ? 0 : ((uintptr_t)c < 0x10000 ? (int)(uintptr_t)c : 32512);
    hc_wl_set_cursor_shape(idc);
    update_pointer_mode();
    return o;
}
static WINAPI HCURSOR hc_SetCursor(HCURSOR c) { return hc_set_cursor_internal(c); }
static WINAPI HCURSOR hc_GetCursor(void) { return current_cursor; }
static WINAPI int hc_ShowCursor(BOOL show)
{
    show_cursor_count += show ? 1 : -1;
    hc_set_cursor_internal(current_cursor);
    return show_cursor_count;
}
typedef struct { DWORD cbSize, flags; HCURSOR hCursor; POINT ptScreenPos; } CURSORINFO;
static WINAPI BOOL hc_GetCursorInfo(CURSORINFO *ci) { ci->flags = show_cursor_count >= 0 ? 1 : 0; ci->hCursor = current_cursor; ci->ptScreenPos = cursor_pos; return TRUE; }
static WINAPI HCURSOR hc_LoadCursorW(HINSTANCE i, LPCWSTR n) { (void)i; return (uintptr_t)n < 0x10000 ? (HCURSOR)n : (HCURSOR)(uintptr_t)32512; }
static WINAPI HCURSOR hc_LoadCursorA(HINSTANCE i, LPCSTR n) { (void)i; return (uintptr_t)n < 0x10000 ? (HCURSOR)n : (HCURSOR)(uintptr_t)32512; }
static WINAPI HICON hc_LoadIconW(HINSTANCE i, LPCWSTR n) { (void)i; (void)n; return (HICON)(uintptr_t)32512; }
static WINAPI HICON hc_LoadIconA(HINSTANCE i, LPCSTR n) { (void)i; (void)n; return (HICON)(uintptr_t)32512; }
static WINAPI HANDLE hc_LoadImageW(HINSTANCE i, LPCWSTR n, UINT t, int cx, int cy, UINT f) { (void)i; (void)n; (void)cx; (void)cy; (void)f; return (HANDLE)(uintptr_t)(t == 2 ? 32512 : 32512); }
static WINAPI HANDLE hc_LoadImageA(HINSTANCE i, LPCSTR n, UINT t, int cx, int cy, UINT f) { (void)i; (void)n; (void)t; (void)cx; (void)cy; (void)f; return (HANDLE)(uintptr_t)32512; }
static WINAPI HCURSOR hc_CreateCursor(HINSTANCE i, int x, int y, int w, int h, const void *a, const void *b) { (void)i; (void)x; (void)y; (void)w; (void)h; (void)a; (void)b; return (HCURSOR)(uintptr_t)32512; }
static WINAPI HICON hc_CreateIconIndirect(void *ii) { (void)ii; HC_FIXME("custom cursor images are not implemented (default arrow used)\n"); return (HICON)(uintptr_t)32512; }
static WINAPI BOOL hc_DestroyCursor(HCURSOR c) { (void)c; return TRUE; }
static WINAPI BOOL hc_DestroyIcon(HICON c) { (void)c; return TRUE; }
static WINAPI HCURSOR hc_CopyIcon(HICON c) { return c; }
static WINAPI BOOL hc_GetIconInfo(HICON c, void *ii) { (void)c; memset(ii, 0, 32); return TRUE; }

/* raw input */
typedef struct { USHORT usUsagePage, usUsage; DWORD dwFlags; HWND hwndTarget; } RAWINPUTDEVICE;
static WINAPI BOOL hc_RegisterRawInputDevices(const RAWINPUTDEVICE *d, UINT n, UINT sz)
{
    (void)sz;
    for (UINT i = 0; i < n; i++) {
        if (d[i].usUsagePage != 1) continue;
        bool remove = d[i].dwFlags & 0x1;   /* RIDEV_REMOVE */
        if (d[i].usUsage == 2) raw_mouse = !remove;
        if (d[i].usUsage == 6) raw_keyboard = !remove;
        if (d[i].hwndTarget) raw_target = d[i].hwndTarget;
    }
    HC_TRACE("raw input: mouse=%d keyboard=%d\n", raw_mouse, raw_keyboard);
    return TRUE;
}
static WINAPI UINT hc_GetRawInputData(HANDLE h, UINT cmd, void *data, UINT *size, UINT hdr)
{
    uintptr_t v = (uintptr_t)h;
    if (v < 0x52000000u || v >= 0x52000000u + RAW_RING || hdr != 24) { hc_set_last_error(ERROR_INVALID_HANDLE); return (UINT)-1; }
    RAWINPUT *ri = &raw_ring[v - 0x52000000u];
    UINT need = cmd == 0x10000005 /* RID_HEADER */ ? 24 : (ri->dwType == 0 ? 48 : 40);
    if (!data) { *size = need; return 0; }
    if (*size < need) { hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (UINT)-1; }
    memcpy(data, ri, need);
    ((RAWINPUT *)data)->dwSize = need;
    return need;
}
static WINAPI UINT hc_GetRawInputBuffer(void *data, UINT *size, UINT hdr) { (void)data; (void)hdr; *size = 0; return 0; }
typedef struct { HANDLE hDevice; DWORD dwType; } RAWINPUTDEVICELIST;
static WINAPI UINT hc_GetRawInputDeviceList(RAWINPUTDEVICELIST *l, UINT *n, UINT sz)
{
    (void)sz;
    if (!l) { *n = 2; return 0; }
    if (*n < 2) { *n = 2; hc_set_last_error(ERROR_INSUFFICIENT_BUFFER); return (UINT)-1; }
    l[0] = (RAWINPUTDEVICELIST){ (HANDLE)1, 0 }; l[1] = (RAWINPUTDEVICELIST){ (HANDLE)2, 1 };
    return 2;
}
static WINAPI UINT hc_GetRawInputDeviceInfoW(HANDLE dev, UINT cmd, void *data, UINT *size)
{
    if (cmd == 0x2000000b /* RIDI_DEVICEINFO */) {
        if (!data || *size < 32) { *size = 32; return data ? (UINT)-1 : 0; }
        memset(data, 0, 32); ((DWORD *)data)[0] = 32; ((DWORD *)data)[1] = (DWORD)((uintptr_t)dev == 1 ? 0 : 1);
        if ((uintptr_t)dev == 1) { ((DWORD *)data)[3] = 5; ((DWORD *)data)[4] = 1000; } else { ((DWORD *)data)[2] = 4; ((DWORD *)data)[5] = 12; ((DWORD *)data)[7] = 101; }
        return 32;
    }
    if (cmd == 0x20000007 /* RIDI_DEVICENAME */) {
        const char *n = (uintptr_t)dev == 1 ? "\\\\?\\HID#VID_0000&PID_0001#mouse" : "\\\\?\\HID#VID_0000&PID_0002#keyboard";
        UINT need = (UINT)strlen(n) + 1;
        if (!data || *size < need) { *size = need; return data ? (UINT)-1 : 0; }
        hc_utf8_to_utf16(n, -1, data, (int)need);
        return need;
    }
    *size = 0; return 0;
}
static WINAPI UINT hc_GetRegisteredRawInputDevices(RAWINPUTDEVICE *d, UINT *n, UINT sz) { (void)d; (void)sz; *n = 0; return 0; }
static WINAPI LRESULT hc_DefRawInputProc(void *p, int n, UINT h) { (void)p; (void)n; (void)h; return 0; }
static WINAPI BOOL hc_TrackMouseEvent(void *t) { (void)t; return TRUE; }
static WINAPI UINT hc_GetDoubleClickTime(void) { return 500; }
static WINAPI BOOL hc_SwapMouseButton(BOOL s) { (void)s; return FALSE; }
static WINAPI void hc_mouse_event(DWORD f, DWORD x, DWORD y, DWORD d, ULONG_PTR e) { (void)f; (void)x; (void)y; (void)d; (void)e; }
static WINAPI void hc_keybd_event(BYTE vk, BYTE scan, DWORD f, ULONG_PTR e) { (void)vk; (void)scan; (void)f; (void)e; }
static WINAPI UINT hc_SendInput(UINT n, void *in, int sz) { (void)in; (void)sz; HC_FIXME("SendInput\n"); return n; }
static WINAPI BOOL hc_BlockInput(BOOL b) { (void)b; return TRUE; }

/* ------------------------------------------------------------------ monitors & display modes */

typedef struct { DWORD cbSize; RECT rcMonitor, rcWork; DWORD dwFlags; WCHAR szDevice[32]; } MONITORINFOEXW;
typedef struct { DWORD cbSize; RECT rcMonitor, rcWork; DWORD dwFlags; char szDevice[32]; } MONITORINFOEXA;
static WINAPI HMONITOR hc_MonitorFromWindow(HWND h, DWORD f)
{
    (void)f; hc_window *w = hc_window_get(h);
    if (!w) return HMONITOR_OF(0);
    if (w->fullscreen) return HMONITOR_OF(w->fs_monitor);
    return HMONITOR_OF(monitor_from_rect(&w->rect));
}
static WINAPI HMONITOR hc_MonitorFromPoint(POINT p, DWORD f) { (void)f; RECT r = { p.x, p.y, p.x + 1, p.y + 1 }; return HMONITOR_OF(monitor_from_rect(&r)); }
static WINAPI HMONITOR hc_MonitorFromRect(const RECT *r, DWORD f) { (void)f; return HMONITOR_OF(monitor_from_rect(r)); }
static WINAPI BOOL hc_GetMonitorInfoW(HMONITOR h, MONITORINFOEXW *mi)
{
    int i = monitor_index(h);
    if (i < 0 || i >= hc_wl_monitor_count()) { hc_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    mi->rcMonitor = mi->rcWork = monitor_rect(i);
    mi->dwFlags = hc_wl_monitor(i)->primary ? 1 : 0;
    if (mi->cbSize >= sizeof(MONITORINFOEXW)) memcpy(mi->szDevice, hc_wl_monitor(i)->device, 64);
    return TRUE;
}
static WINAPI BOOL hc_GetMonitorInfoA(HMONITOR h, MONITORINFOEXA *mi)
{
    MONITORINFOEXW w = { sizeof w };
    if (!hc_GetMonitorInfoW(h, &w)) return FALSE;
    mi->rcMonitor = w.rcMonitor; mi->rcWork = w.rcWork; mi->dwFlags = w.dwFlags;
    if (mi->cbSize >= sizeof(MONITORINFOEXA)) hc_utf16_to_utf8(w.szDevice, -1, mi->szDevice, 32);
    return TRUE;
}
typedef BOOL (WINAPI *monenum_fn)(HMONITOR, HDC, RECT *, LPARAM);
static WINAPI BOOL hc_EnumDisplayMonitors(HDC dc, const RECT *clip, monenum_fn fn, LPARAM lp)
{
    (void)dc; (void)clip;
    for (int i = 0; i < hc_wl_monitor_count(); i++) { RECT r = monitor_rect(i); if (!fn(HMONITOR_OF(i), NULL, &r, lp)) return FALSE; }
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
    for (int i = 0; i < hc_wl_monitor_count(); i++) { const WCHAR *a = hc_wl_monitor(i)->device, *b = dev; while (*a && towupper(*a) == towupper(*b)) { a++; b++; } if (!*a && !*b) return i; }
    return -1;
}
static bool mode_at(int mon, DWORD idx, int *w, int *h)
{
    hc_monitor *m = hc_wl_monitor(mon);
    int nw = dpi_aware ? m->native_w : m->logical_w, nh = dpi_aware ? m->native_h : m->logical_h;
    DWORD k = 0;
    for (size_t i = 0; i < sizeof std_modes / sizeof std_modes[0]; i++) {
        if (std_modes[i][0] > nw || std_modes[i][1] > nh || (std_modes[i][0] == nw && std_modes[i][1] == nh)) continue;
        if (k++ == idx) { *w = std_modes[i][0]; *h = std_modes[i][1]; return true; }
    }
    if (k == idx) { *w = nw; *h = nh; return true; }   /* native mode last (largest) */
    return false;
}
static void fill_devmode(DEVMODEW *dm, int mon, int w, int h)
{
    hc_monitor *m = hc_wl_monitor(mon);
    RECT r = monitor_rect(mon);
    dm->dmFields = DM_BITSPERPEL | DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY | DM_POSITION;
    dm->dmBitsPerPel = 32; dm->dmPelsWidth = (DWORD)w; dm->dmPelsHeight = (DWORD)h;
    dm->dmDisplayFrequency = (DWORD)((m->refresh_mhz + 500) / 1000);
    if (!dm->dmDisplayFrequency) dm->dmDisplayFrequency = 60;
    dm->dmPosition.x = r.left; dm->dmPosition.y = r.top;
    dm->dmDisplayOrientation = 0;
    memcpy(dm->dmDeviceName, m->device, 64);
}
static WINAPI BOOL hc_EnumDisplaySettingsExW(LPCWSTR dev, DWORD idx, DEVMODEW *dm, DWORD flags)
{
    (void)flags;
    int mon = device_monitor(dev);
    if (mon < 0) { hc_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    hc_monitor *m = hc_wl_monitor(mon);
    int w, h;
    if (idx == (DWORD)-1 /* ENUM_CURRENT_SETTINGS */ || idx == (DWORD)-2 /* REGISTRY */) { w = monitor_w(m); h = monitor_h(m); }
    else if (!mode_at(mon, idx, &w, &h)) { hc_set_last_error(18); return FALSE; }
    fill_devmode(dm, mon, w, h);
    return TRUE;
}
static WINAPI BOOL hc_EnumDisplaySettingsW(LPCWSTR dev, DWORD idx, DEVMODEW *dm) { return hc_EnumDisplaySettingsExW(dev, idx, dm, 0); }
static WINAPI BOOL hc_EnumDisplaySettingsA(LPCSTR dev, DWORD idx, DEVMODEA *dm)
{
    WCHAR *w = dev ? hc_u2w(dev, -1) : NULL; DEVMODEW d = { 0 };
    BOOL ok = hc_EnumDisplaySettingsExW(w, idx, &d, 0); free(w);
    if (!ok) return FALSE;
    hc_utf16_to_utf8(d.dmDeviceName, -1, dm->dmDeviceName, 32);
    dm->dmFields = d.dmFields; dm->dmPosition = d.dmPosition; dm->dmBitsPerPel = d.dmBitsPerPel; dm->dmPelsWidth = d.dmPelsWidth; dm->dmPelsHeight = d.dmPelsHeight; dm->dmDisplayFrequency = d.dmDisplayFrequency;
    return TRUE;
}
static WINAPI BOOL hc_EnumDisplaySettingsExA(LPCSTR dev, DWORD idx, DEVMODEA *dm, DWORD f) { (void)f; return hc_EnumDisplaySettingsA(dev, idx, dm); }

static WINAPI LONG hc_ChangeDisplaySettingsExW(LPCWSTR dev, DEVMODEW *dm, HWND h, DWORD flags, void *p)
{
    (void)h; (void)p;
    int mon = device_monitor(dev);
    if (mon < 0) return -5;   /* DISP_CHANGE_BADPARAM */
    hc_monitor *m = hc_wl_monitor(mon);
    int nw = dpi_aware ? m->native_w : m->logical_w, nh = dpi_aware ? m->native_h : m->logical_h;
    int w = 0, hh = 0;
    if (dm && (dm->dmFields & DM_PELSWIDTH) && (dm->dmFields & DM_PELSHEIGHT)) { w = (int)dm->dmPelsWidth; hh = (int)dm->dmPelsHeight; }
    if (flags & 2 /* CDS_TEST */) return 0;
    if (w == nw && hh == nh) w = hh = 0;
    if (m->emu_w == w && m->emu_h == hh) return 0;
    m->emu_w = w; m->emu_h = hh;
    HC_TRACE("display mode on %s: %dx%d (emulated via viewport)\n", m->name, w ? w : nw, hh ? hh : nh);
    /* notify all top-level windows */
    RECT r = monitor_rect(mon);
    for (int i = 1; i < MAX_WINDOWS; i++) if (windows[i] && !windows[i]->destroyed && !(windows[i]->style & WS_CHILD))
        hc_PostMessageW(windows[i]->hwnd, WM_DISPLAYCHANGE, 32, (LPARAM)(((r.bottom - r.top) << 16) | ((r.right - r.left) & 0xFFFF)));
    return 0;   /* DISP_CHANGE_SUCCESSFUL */
}
static WINAPI LONG hc_ChangeDisplaySettingsW(DEVMODEW *dm, DWORD f) { return hc_ChangeDisplaySettingsExW(NULL, dm, NULL, f, NULL); }
static WINAPI LONG hc_ChangeDisplaySettingsExA(LPCSTR dev, DEVMODEA *dm, HWND h, DWORD f, void *p)
{
    WCHAR *w = dev ? hc_u2w(dev, -1) : NULL; DEVMODEW d = { 0 };
    if (dm) { d.dmFields = dm->dmFields; d.dmPelsWidth = dm->dmPelsWidth; d.dmPelsHeight = dm->dmPelsHeight; d.dmBitsPerPel = dm->dmBitsPerPel; d.dmDisplayFrequency = dm->dmDisplayFrequency; }
    LONG r = hc_ChangeDisplaySettingsExW(w, dm ? &d : NULL, h, f, p); free(w); return r;
}
static WINAPI LONG hc_ChangeDisplaySettingsA(DEVMODEA *dm, DWORD f) { return hc_ChangeDisplaySettingsExA(NULL, dm, NULL, f, NULL); }

typedef struct { DWORD cb; WCHAR DeviceName[32]; WCHAR DeviceString[128]; DWORD StateFlags; WCHAR DeviceID[128]; WCHAR DeviceKey[128]; } DISPLAY_DEVICEW;
static WINAPI BOOL hc_EnumDisplayDevicesW(LPCWSTR dev, DWORD idx, DISPLAY_DEVICEW *dd, DWORD flags)
{
    (void)flags;
    if (dev) {   /* monitor attached to an adapter */
        int mon = device_monitor(dev);
        if (mon < 0 || idx > 0) return FALSE;
        char name[160]; snprintf(name, sizeof name, "%s\\Monitor0", "\\\\.\\DISPLAY1");
        hc_utf8_to_utf16(name, -1, dd->DeviceName, 32);
        hc_utf8_to_utf16(hc_wl_monitor(mon)->name[0] ? hc_wl_monitor(mon)->name : "Generic Monitor", -1, dd->DeviceString, 128);
        dd->StateFlags = 3;
        hc_utf8_to_utf16("MONITOR\\HCN0001", -1, dd->DeviceID, 128);
        return TRUE;
    }
    if ((int)idx >= hc_wl_monitor_count()) return FALSE;
    memcpy(dd->DeviceName, hc_wl_monitor((int)idx)->device, 64);
    hc_utf8_to_utf16("Halcyon Wayland Display", -1, dd->DeviceString, 128);
    dd->StateFlags = 1 /* ATTACHED_TO_DESKTOP */ | (hc_wl_monitor((int)idx)->primary ? 4 : 0);
    hc_utf8_to_utf16("PCI\\VEN_0000&DEV_0000", -1, dd->DeviceID, 128);
    dd->DeviceKey[0] = 0;
    return TRUE;
}
static WINAPI BOOL hc_EnumDisplayDevicesA(LPCSTR dev, DWORD idx, void *dd, DWORD f)
{
    DISPLAY_DEVICEW w = { sizeof w }; WCHAR *d = dev ? hc_u2w(dev, -1) : NULL;
    BOOL ok = hc_EnumDisplayDevicesW(d, idx, &w, f); free(d);
    if (!ok) return FALSE;
    uint8_t *o = dd; hc_utf16_to_utf8(w.DeviceName, -1, (char *)o + 4, 32); hc_utf16_to_utf8(w.DeviceString, -1, (char *)o + 36, 128);
    *(DWORD *)(o + 164) = w.StateFlags;
    return TRUE;
}
static WINAPI LONG hc_GetDisplayConfigBufferSizes(UINT f, UINT *np, UINT *nm) { (void)f; *np = (UINT)hc_wl_monitor_count(); *nm = (UINT)hc_wl_monitor_count() * 2; return 0; }
static WINAPI LONG hc_QueryDisplayConfig(UINT f, UINT *np, void *p, UINT *nm, void *m, void *t) { (void)f; (void)p; (void)m; (void)t; *np = 0; *nm = 0; return 0; }
static WINAPI LONG hc_DisplayConfigGetDeviceInfo(void *p) { (void)p; return 50; }

/* ------------------------------------------------------------------ DPI & metrics */

static WINAPI BOOL hc_SetProcessDPIAware(void) { dpi_aware = 1; return TRUE; }
static WINAPI BOOL hc_IsProcessDPIAware(void) { return dpi_aware != 0; }
static WINAPI BOOL hc_SetProcessDpiAwarenessContext(HANDLE c) { (void)c; dpi_aware = 2; return TRUE; }
static WINAPI HANDLE hc_SetThreadDpiAwarenessContext(HANDLE c) { (void)c; return (HANDLE)(LONG_PTR)(dpi_aware ? -4 : -1); }
static WINAPI HANDLE hc_GetThreadDpiAwarenessContext(void) { return (HANDLE)(LONG_PTR)(dpi_aware ? -4 : -1); }
static WINAPI HANDLE hc_GetWindowDpiAwarenessContext(HWND h) { (void)h; return hc_GetThreadDpiAwarenessContext(); }
static WINAPI int hc_GetAwarenessFromDpiAwarenessContext(HANDLE c) { (void)c; return dpi_aware ? 2 : 0; }
static WINAPI BOOL hc_AreDpiAwarenessContextsEqual(HANDLE a, HANDLE b) { return a == b; }
static WINAPI BOOL hc_IsValidDpiAwarenessContext(HANDLE c) { (void)c; return TRUE; }
static WINAPI UINT hc_GetDpiForWindow(HWND h) { hc_window *w = hc_window_get(h); int m = w ? monitor_from_rect(&w->rect) : 0; return dpi_aware ? (UINT)lround(96 * hc_wl_monitor(m)->scale) : 96; }
static WINAPI UINT hc_GetDpiForSystem(void) { return dpi_aware ? (UINT)lround(96 * hc_wl_monitor(0)->scale) : 96; }
static WINAPI LONG hc_GetDpiForMonitor(HMONITOR h, int t, UINT *x, UINT *y) { (void)t; int i = monitor_index(h); UINT d = dpi_aware ? (UINT)lround(96 * hc_wl_monitor(i < 0 ? 0 : i)->scale) : 96; *x = *y = d; return 0; }
static WINAPI LONG hc_SetProcessDpiAwareness(int v) { dpi_aware = v; return 0; }
static WINAPI LONG hc_GetProcessDpiAwareness(HANDLE p, int *v) { (void)p; *v = dpi_aware; return 0; }
static WINAPI BOOL hc_EnableNonClientDpiScaling(HWND h) { (void)h; return TRUE; }

static WINAPI int hc_GetSystemMetrics(int i)
{
    RECT p = monitor_rect(0);
    switch (i) {
    case 0: return p.right - p.left;                   /* SM_CXSCREEN */
    case 1: return p.bottom - p.top;                   /* SM_CYSCREEN */
    case 2: case 3: return 17;                         /* scrollbars */
    case 4: return 23;                                 /* SM_CYCAPTION */
    case 5: case 6: return 1;                          /* SM_CXBORDER */
    case 7: case 8: return 3;                          /* SM_CXDLGFRAME */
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
    case 49: case 50: return 16;                       /* SM_CXSMICON */
    case 59: case 60: return 32767;                    /* SM_CXMAXTRACK */
    case 61: return p.right - p.left;                  /* SM_CXMAXIMIZED */
    case 62: return p.bottom - p.top;
    case 75: return 1;                                 /* SM_MOUSEWHEELPRESENT */
    case 76: case 77: { int mx = 0, my = 0; for (int k = 0; k < hc_wl_monitor_count(); k++) { RECT r = monitor_rect(k); if (r.left < mx) mx = r.left; if (r.top < my) my = r.top; } return i == 76 ? mx : my; }
    case 78: case 79: { int mx = 0, my = 0; for (int k = 0; k < hc_wl_monitor_count(); k++) { RECT r = monitor_rect(k); if (r.right > mx) mx = r.right; if (r.bottom > my) my = r.bottom; } return i == 78 ? mx : my; }
    case 80: return hc_wl_monitor_count();             /* SM_CMONITORS */
    case 81: return 1;                                 /* SM_SAMEDISPLAYFORMAT */
    case 92: return 4;                                 /* SM_CXPADDEDBORDER */
    case 0x1000: return 0;                             /* SM_REMOTESESSION */
    default: return 0;
    }
}
static WINAPI int hc_GetSystemMetricsForDpi(int i, UINT d) { (void)d; return hc_GetSystemMetrics(i); }
static WINAPI BOOL hc_SystemParametersInfoW(UINT a, UINT b, void *p, UINT f)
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
    case 0x29: /* SPI_GETNONCLIENTMETRICS */ { UINT sz = *(UINT *)p; memset((uint8_t *)p + 4, 0, sz - 4); return TRUE; }
    case 0x1042: case 0x104E: *(BOOL *)p = FALSE; return TRUE;
    default: return TRUE;
    }
}
static WINAPI BOOL hc_SystemParametersInfoA(UINT a, UINT b, void *p, UINT f) { return hc_SystemParametersInfoW(a, b, p, f); }
static WINAPI BOOL hc_SystemParametersInfoForDpi(UINT a, UINT b, void *p, UINT f, UINT d) { (void)d; return hc_SystemParametersInfoW(a, b, p, f); }
static WINAPI DWORD hc_GetSysColor(int i) { (void)i; return 0x00F0F0F0; }
static WINAPI HBRUSH hc_GetSysColorBrush(int i) { return (HBRUSH)(uintptr_t)(0x30000 + i); }

/* ------------------------------------------------------------------ misc user32 */

static WINAPI int hc_MessageBoxW(HWND h, LPCWSTR text, LPCWSTR cap, UINT type)
{
    (void)h;
    char *t = hc_w2u(text ? text : (LPCWSTR)u"", -1), *c = hc_w2u(cap ? cap : (LPCWSTR)u"", -1);
    hc_log("MessageBox [%s]: %s\n", c, t);
    free(t); free(c);
    /* return the affirmative default: IDOK / IDYES */
    switch (type & 0xF) { case 4: case 3: return 6; case 2: return 5; default: return 1; }
}
static WINAPI int hc_MessageBoxA(HWND h, LPCSTR text, LPCSTR cap, UINT type) { WCHAR *t = hc_u2w(text ? text : "", -1), *c = hc_u2w(cap ? cap : "", -1); int r = hc_MessageBoxW(h, t, c, type); free(t); free(c); return r; }
static WINAPI int hc_MessageBoxExW(HWND h, LPCWSTR t, LPCWSTR c, UINT ty, WORD l) { (void)l; return hc_MessageBoxW(h, t, c, ty); }
static WINAPI int hc_MessageBoxTimeoutW(HWND h, LPCWSTR t, LPCWSTR c, UINT ty, WORD l, DWORD ms) { (void)l; (void)ms; return hc_MessageBoxW(h, t, c, ty); }
static WINAPI BOOL hc_MessageBeep(UINT t) { (void)t; return TRUE; }
static WINAPI HANDLE hc_SetWindowsHookExW(int id, void *fn, HINSTANCE m, DWORD tid) { (void)id; (void)fn; (void)m; (void)tid; return (HANDLE)(uintptr_t)0x4B00; }
static WINAPI HANDLE hc_SetWindowsHookExA(int id, void *fn, HINSTANCE m, DWORD tid) { return hc_SetWindowsHookExW(id, fn, m, tid); }
static WINAPI BOOL hc_UnhookWindowsHookEx(HANDLE h) { (void)h; return TRUE; }
static WINAPI LRESULT hc_CallNextHookEx(HANDLE h, int c, WPARAM w, LPARAM l) { (void)h; (void)c; (void)w; (void)l; return 0; }
static WINAPI HANDLE hc_SetWinEventHook(DWORD a, DWORD b, HMODULE m, void *f, DWORD p, DWORD t, DWORD fl) { (void)a; (void)b; (void)m; (void)f; (void)p; (void)t; (void)fl; return (HANDLE)(uintptr_t)0x4B01; }
static WINAPI BOOL hc_UnhookWinEvent(HANDLE h) { (void)h; return TRUE; }
static WINAPI UINT hc_RegisterWindowMessageW(LPCWSTR n) { (void)n; static UINT next = 0xC000; return ++next; }
static WINAPI UINT hc_RegisterWindowMessageA(LPCSTR n) { (void)n; static UINT next = 0xD000; return ++next; }
static WINAPI UINT hc_RegisterClipboardFormatW(LPCWSTR n) { (void)n; static UINT next = 0xC100; return ++next; }
static WINAPI BOOL hc_OpenClipboard(HWND h) { (void)h; return TRUE; }
static WINAPI BOOL hc_CloseClipboard(void) { return TRUE; }
static WINAPI BOOL hc_EmptyClipboard(void) { return TRUE; }
static WINAPI HANDLE hc_GetClipboardData(UINT f) { (void)f; return NULL; }
static WINAPI HANDLE hc_SetClipboardData(UINT f, HANDLE h) { (void)f; return h; }
static WINAPI BOOL hc_IsClipboardFormatAvailable(UINT f) { (void)f; return FALSE; }
static WINAPI HANDLE hc_RegisterDeviceNotificationW(HANDLE r, void *f, DWORD fl) { (void)r; (void)f; (void)fl; return (HANDLE)(uintptr_t)0x4D00; }
static WINAPI BOOL hc_UnregisterDeviceNotification(HANDLE h) { (void)h; return TRUE; }
static WINAPI HANDLE hc_RegisterPowerSettingNotification(HANDLE r, const void *g, DWORD f) { (void)r; (void)g; (void)f; return (HANDLE)(uintptr_t)0x4D01; }
static WINAPI BOOL hc_UnregisterPowerSettingNotification(HANDLE h) { (void)h; return TRUE; }
static WINAPI BOOL hc_RegisterTouchWindow(HWND h, ULONG f) { (void)h; (void)f; return TRUE; }
static WINAPI BOOL hc_AllowSetForegroundWindow(DWORD p) { (void)p; return TRUE; }
static WINAPI BOOL hc_LockSetForegroundWindow(UINT c) { (void)c; return TRUE; }
static WINAPI HMENU hc_GetMenu(HWND h) { (void)h; return NULL; }
static WINAPI HMENU hc_GetSystemMenu(HWND h, BOOL r) { (void)h; (void)r; return NULL; }
static WINAPI BOOL hc_SetMenu(HWND h, HMENU m) { (void)h; (void)m; return TRUE; }
static WINAPI BOOL hc_DestroyMenu(HMENU m) { (void)m; return TRUE; }
static WINAPI BOOL hc_EnableMenuItem(HMENU m, UINT i, UINT e) { (void)m; (void)i; (void)e; return TRUE; }
static WINAPI BOOL hc_DrawMenuBar(HWND h) { (void)h; return TRUE; }
static WINAPI HANDLE hc_LoadAcceleratorsW(HINSTANCE i, LPCWSTR n) { (void)i; (void)n; return NULL; }
static WINAPI int hc_TranslateAcceleratorW(HWND h, HANDLE a, MSG *m) { (void)h; (void)a; (void)m; return 0; }
static WINAPI BOOL hc_IsDialogMessageW(HWND h, MSG *m) { (void)h; (void)m; return FALSE; }
static WINAPI int hc_LoadStringW(HINSTANCE i, UINT id, LPWSTR b, int n) { (void)i; (void)id; if (n > 0 && b) b[0] = 0; return 0; }
static WINAPI int hc_LoadStringA(HINSTANCE i, UINT id, LPSTR b, int n) { (void)i; (void)id; if (n > 0 && b) b[0] = 0; return 0; }
static WINAPI BOOL hc_GetUserObjectInformationW(HANDLE h, int i, void *p, DWORD l, DWORD *n) { (void)h; (void)i; (void)p; (void)l; if (n) *n = 0; return FALSE; }
static WINAPI HANDLE hc_GetProcessWindowStation(void) { return (HANDLE)(uintptr_t)0x4E00; }
static WINAPI HANDLE hc_GetThreadDesktop(DWORD t) { (void)t; return (HANDLE)(uintptr_t)0x4E01; }
static WINAPI BOOL hc_IsHungAppWindow(HWND h) { (void)h; return FALSE; }
static WINAPI DWORD hc_WaitForInputIdle(HANDLE p, DWORD ms) { (void)p; (void)ms; return 0; }
static WINAPI BOOL hc_GetLastInputInfo(DWORD *li) { li[1] = (DWORD)(hc_monotonic_100ns() / 10000); return TRUE; }
static WINAPI BOOL hc_EndDialog(HWND h, INT_PTR r) { (void)r; return hc_DestroyWindow(h); }
static WINAPI INT_PTR hc_DialogBoxParamW(HINSTANCE i, LPCWSTR t, HWND p, void *f, LPARAM l) { (void)i; (void)t; (void)p; (void)f; (void)l; HC_FIXME("dialog boxes not implemented\n"); return -1; }
static WINAPI INT_PTR hc_DialogBoxParamA(HINSTANCE i, LPCSTR t, HWND p, void *f, LPARAM l) { (void)i; (void)t; (void)p; (void)f; (void)l; HC_FIXME("dialog boxes not implemented\n"); return -1; }
static WINAPI HWND hc_CreateDialogParamW(HINSTANCE i, LPCWSTR t, HWND p, void *f, LPARAM l) { (void)i; (void)t; (void)p; (void)f; (void)l; return NULL; }
static WINAPI BOOL hc_ChangeWindowMessageFilter(UINT m, DWORD f) { (void)m; (void)f; return TRUE; }
static WINAPI BOOL hc_ChangeWindowMessageFilterEx(HWND h, UINT m, DWORD a, void *s) { (void)h; (void)m; (void)a; (void)s; return TRUE; }
static WINAPI BOOL hc_SetPropW(HWND h, LPCWSTR n, HANDLE d) { (void)h; (void)n; (void)d; return TRUE; }
static WINAPI HANDLE hc_GetPropW(HWND h, LPCWSTR n) { (void)h; (void)n; return NULL; }
static WINAPI HANDLE hc_RemovePropW(HWND h, LPCWSTR n) { (void)h; (void)n; return NULL; }
static WINAPI BOOL hc_SetLayeredWindowAttributes(HWND h, DWORD k, BYTE a, DWORD f) { (void)h; (void)k; (void)a; (void)f; return TRUE; }
static WINAPI BOOL hc_GetWindowInfo(HWND h, void *wi)
{
    hc_window *w = hc_window_get(h); if (!w) return FALSE;
    uint8_t *b = wi; RECT cr; LONG ox, oy; client_origin(w, &ox, &oy);
    memcpy(b + 4, &w->rect, 16);
    cr = (RECT){ ox, oy, ox + w->client.right - w->client.left, oy + w->client.bottom - w->client.top }; memcpy(b + 20, &cr, 16);
    *(DWORD *)(b + 36) = w->style; *(DWORD *)(b + 40) = w->exstyle; *(DWORD *)(b + 44) = active_hwnd == h;
    return TRUE;
}
static WINAPI BOOL hc_GetTitleBarInfo(HWND h, void *ti) { (void)h; memset((uint8_t *)ti + 4, 0, 40); return TRUE; }
static WINAPI HWND hc_WindowFromPoint(POINT p) { (void)p; return active_hwnd; }
static WINAPI HWND hc_ChildWindowFromPoint(HWND h, POINT p) { (void)p; return h; }
static WINAPI HWND hc_RealChildWindowFromPoint(HWND h, POINT p) { (void)p; return h; }
static WINAPI BOOL hc_OffsetRect(RECT *r, int dx, int dy) { OffsetRect_(r, dx, dy); return TRUE; }
static WINAPI BOOL hc_SetRect(RECT *r, int a, int b, int c, int d) { *r = (RECT){ a, b, c, d }; return TRUE; }
static WINAPI BOOL hc_SetRectEmpty(RECT *r) { memset(r, 0, sizeof *r); return TRUE; }
static WINAPI BOOL hc_IsRectEmpty(const RECT *r) { return r->left >= r->right || r->top >= r->bottom; }
static WINAPI BOOL hc_CopyRect(RECT *d, const RECT *s) { *d = *s; return TRUE; }
static WINAPI BOOL hc_EqualRect(const RECT *a, const RECT *b) { return !memcmp(a, b, sizeof *a); }
static WINAPI BOOL hc_PtInRect(const RECT *r, POINT p) { return p.x >= r->left && p.x < r->right && p.y >= r->top && p.y < r->bottom; }
static WINAPI BOOL hc_InflateRect(RECT *r, int dx, int dy) { r->left -= dx; r->right += dx; r->top -= dy; r->bottom += dy; return TRUE; }
static WINAPI BOOL hc_IntersectRect(RECT *d, const RECT *a, const RECT *b)
{
    d->left = a->left > b->left ? a->left : b->left; d->top = a->top > b->top ? a->top : b->top;
    d->right = a->right < b->right ? a->right : b->right; d->bottom = a->bottom < b->bottom ? a->bottom : b->bottom;
    if (d->left >= d->right || d->top >= d->bottom) { memset(d, 0, sizeof *d); return FALSE; }
    return TRUE;
}
static WINAPI BOOL hc_UnionRect(RECT *d, const RECT *a, const RECT *b)
{
    d->left = a->left < b->left ? a->left : b->left; d->top = a->top < b->top ? a->top : b->top;
    d->right = a->right > b->right ? a->right : b->right; d->bottom = a->bottom > b->bottom ? a->bottom : b->bottom;
    return TRUE;
}
static WINAPI DWORD hc_CharLowerBuffW(LPWSTR s, DWORD n) { for (DWORD i = 0; i < n; i++) s[i] = (WCHAR)towlower(s[i]); return n; }
static WINAPI DWORD hc_CharUpperBuffW(LPWSTR s, DWORD n) { for (DWORD i = 0; i < n; i++) s[i] = (WCHAR)towupper(s[i]); return n; }
static WINAPI LPWSTR hc_CharNextW(LPCWSTR s) { return (LPWSTR)(*s ? s + 1 : s); }
static WINAPI LPSTR hc_CharNextA(LPCSTR s) { return (LPSTR)(*s ? s + 1 : s); }
static WINAPI LPSTR hc_CharPrevA(LPCSTR st, LPCSTR s) { return (LPSTR)(s > st ? s - 1 : st); }
static WINAPI BOOL hc_IsCharAlphaW(WCHAR c) { return iswalpha(c); }
static WINAPI BOOL hc_IsCharAlphaNumericW(WCHAR c) { return iswalnum(c); }
static WINAPI BOOL hc_IsCharUpperW(WCHAR c) { return iswupper(c); }
static WINAPI BOOL hc_IsCharLowerW(WCHAR c) { return iswlower(c); }

/* XInput: gamepads are not wired up yet (roadmap: SDL3 gamepad backend over hidraw/evdev) */
static WINAPI DWORD hc_XInputGetState(DWORD i, void *s) { (void)i; (void)s; return 1167; /* ERROR_DEVICE_NOT_CONNECTED */ }
static WINAPI DWORD hc_XInputSetState(DWORD i, void *v) { (void)i; (void)v; return 1167; }
static WINAPI DWORD hc_XInputGetCapabilities(DWORD i, DWORD f, void *c) { (void)i; (void)f; (void)c; return 1167; }
static WINAPI DWORD hc_XInputGetBatteryInformation(DWORD i, BYTE t, void *b) { (void)i; (void)t; (void)b; return 1167; }
static WINAPI DWORD hc_XInputGetKeystroke(DWORD i, DWORD r, void *k) { (void)i; (void)r; (void)k; return 1167; }
static WINAPI void hc_XInputEnable(BOOL e) { (void)e; }
static WINAPI DWORD hc_XInputGetDSoundAudioDeviceGuids(DWORD i, void *a, void *b) { (void)i; (void)a; (void)b; return 1167; }

HC_EXPORTS("user32", user32,
    HC_X(RegisterClassExW), HC_X(RegisterClassExA), HC_X(RegisterClassW), HC_X(RegisterClassA), HC_X(UnregisterClassW), HC_X(UnregisterClassA),
    HC_X(GetClassInfoExW), HC_X(GetClassInfoExA), HC_X(GetClassNameW), HC_X(GetClassNameA), HC_X(GetClassLongPtrW), HC_X(SetClassLongPtrW),
    { "GetClassLongW", (void *)hc_GetClassLongPtrW }, { "SetClassLongW", (void *)hc_SetClassLongPtrW }, { "GetClassLongPtrA", (void *)hc_GetClassLongPtrW },
    HC_X(CreateWindowExW), HC_X(CreateWindowExA), HC_X(DestroyWindow), HC_X(ShowWindow), HC_X(ShowWindowAsync), HC_X(IsWindow),
    HC_X(IsWindowVisible), HC_X(IsWindowEnabled), HC_X(EnableWindow), HC_X(IsIconic), HC_X(IsZoomed), HC_X(IsWindowUnicode), HC_X(IsChild),
    HC_X(GetParent), HC_X(GetAncestor), HC_X(SetParent), HC_X(GetDesktopWindow), HC_X(GetShellWindow), HC_X(GetWindow), HC_X(GetTopWindow),
    HC_X(GetLastActivePopup), HC_X(GetWindowThreadProcessId), HC_X(FindWindowW), HC_X(FindWindowA), HC_X(FindWindowExW), HC_X(EnumWindows),
    HC_X(EnumThreadWindows), HC_X(EnumChildWindows),
    HC_X(SetWindowTextW), HC_X(SetWindowTextA), HC_X(GetWindowTextW), HC_X(GetWindowTextA), HC_X(GetWindowTextLengthW), HC_X(GetWindowTextLengthA),
    HC_X(GetWindowRect), HC_X(GetClientRect), HC_X(ClientToScreen), HC_X(ScreenToClient), HC_X(MapWindowPoints),
    HC_X(AdjustWindowRectEx), HC_X(AdjustWindowRect), HC_X(AdjustWindowRectExForDpi), HC_X(SetWindowPos), HC_X(MoveWindow),
    HC_X(BringWindowToTop), HC_X(SetForegroundWindow), HC_X(GetForegroundWindow), HC_X(GetActiveWindow), HC_X(SetActiveWindow),
    HC_X(GetFocus), HC_X(SetFocus), HC_X(SetCapture), HC_X(ReleaseCapture), HC_X(GetCapture), HC_X(FlashWindow), HC_X(FlashWindowEx),
    HC_X(UpdateWindow), HC_X(InvalidateRect), HC_X(ValidateRect), HC_X(RedrawWindow), HC_X(GetWindowPlacement), HC_X(SetWindowPlacement),
    HC_X(GetWindowLongPtrW), HC_X(SetWindowLongPtrW), { "GetWindowLongPtrA", (void *)hc_GetWindowLongPtrW }, { "SetWindowLongPtrA", (void *)hc_SetWindowLongPtrW },
    HC_X(GetWindowLongW), HC_X(SetWindowLongW), { "GetWindowLongA", (void *)hc_GetWindowLongW }, { "SetWindowLongA", (void *)hc_SetWindowLongW },
    HC_X(SendMessageW), { "SendMessageA", (void *)hc_SendMessageW }, HC_X(SendMessageTimeoutW), { "SendMessageTimeoutA", (void *)hc_SendMessageTimeoutW },
    HC_X(SendNotifyMessageW), HC_X(PostMessageW), { "PostMessageA", (void *)hc_PostMessageW }, HC_X(PostThreadMessageW),
    { "PostThreadMessageA", (void *)hc_PostThreadMessageW }, HC_X(PostQuitMessage),
    HC_X(PeekMessageW), { "PeekMessageA", (void *)hc_PeekMessageW }, HC_X(GetMessageW), { "GetMessageA", (void *)hc_GetMessageW }, HC_X(WaitMessage),
    HC_X(MsgWaitForMultipleObjects), HC_X(MsgWaitForMultipleObjectsEx), HC_X(GetQueueStatus), HC_X(GetInputState),
    HC_X(TranslateMessage), HC_X(DispatchMessageW), { "DispatchMessageA", (void *)hc_DispatchMessageW }, HC_X(SetTimer), HC_X(KillTimer),
    HC_X(DefWindowProcW), HC_X(DefWindowProcA), HC_X(CallWindowProcW), { "CallWindowProcA", (void *)hc_CallWindowProcW },
    HC_X(GetAsyncKeyState), HC_X(GetKeyState), HC_X(GetKeyboardState), HC_X(SetKeyboardState), HC_X(MapVirtualKeyW), HC_X(MapVirtualKeyExW),
    HC_X(MapVirtualKeyA), { "MapVirtualKeyExA", (void *)hc_MapVirtualKeyExW }, HC_X(GetKeyNameTextW), HC_X(VkKeyScanW), HC_X(GetKeyboardLayout),
    HC_X(GetKeyboardLayoutList), HC_X(ActivateKeyboardLayout), HC_X(LoadKeyboardLayoutW), HC_X(ToUnicode), HC_X(ToUnicodeEx),
    HC_X(GetCursorPos), HC_X(GetPhysicalCursorPos), HC_X(SetCursorPos), { "SetPhysicalCursorPos", (void *)hc_SetCursorPos }, HC_X(ClipCursor),
    HC_X(GetClipCursor), HC_X(SetCursor), HC_X(GetCursor), HC_X(ShowCursor), HC_X(GetCursorInfo), HC_X(LoadCursorW), HC_X(LoadCursorA),
    HC_X(LoadIconW), HC_X(LoadIconA), HC_X(LoadImageW), HC_X(LoadImageA), HC_X(CreateCursor), HC_X(CreateIconIndirect), HC_X(DestroyCursor),
    HC_X(DestroyIcon), HC_X(CopyIcon), HC_X(GetIconInfo),
    HC_X(RegisterRawInputDevices), HC_X(GetRawInputData), HC_X(GetRawInputBuffer), HC_X(GetRawInputDeviceList), HC_X(GetRawInputDeviceInfoW),
    { "GetRawInputDeviceInfoA", (void *)hc_GetRawInputDeviceInfoW }, HC_X(GetRegisteredRawInputDevices), HC_X(DefRawInputProc),
    HC_X(TrackMouseEvent), HC_X(GetDoubleClickTime), HC_X(SwapMouseButton), HC_X(mouse_event), HC_X(keybd_event), HC_X(SendInput), HC_X(BlockInput),
    HC_X(MonitorFromWindow), HC_X(MonitorFromPoint), HC_X(MonitorFromRect), HC_X(GetMonitorInfoW), HC_X(GetMonitorInfoA), HC_X(EnumDisplayMonitors),
    HC_X(EnumDisplaySettingsW), HC_X(EnumDisplaySettingsExW), HC_X(EnumDisplaySettingsA), HC_X(EnumDisplaySettingsExA),
    HC_X(ChangeDisplaySettingsExW), HC_X(ChangeDisplaySettingsW), HC_X(ChangeDisplaySettingsExA), HC_X(ChangeDisplaySettingsA),
    HC_X(EnumDisplayDevicesW), HC_X(EnumDisplayDevicesA), HC_X(GetDisplayConfigBufferSizes), HC_X(QueryDisplayConfig), HC_X(DisplayConfigGetDeviceInfo),
    HC_X(SetProcessDPIAware), HC_X(IsProcessDPIAware), HC_X(SetProcessDpiAwarenessContext), HC_X(SetThreadDpiAwarenessContext),
    HC_X(GetThreadDpiAwarenessContext), HC_X(GetWindowDpiAwarenessContext), HC_X(GetAwarenessFromDpiAwarenessContext),
    HC_X(AreDpiAwarenessContextsEqual), HC_X(IsValidDpiAwarenessContext), HC_X(GetDpiForWindow), HC_X(GetDpiForSystem), HC_X(GetDpiForMonitor),
    HC_X(SetProcessDpiAwareness), HC_X(GetProcessDpiAwareness), HC_X(EnableNonClientDpiScaling),
    HC_X(GetSystemMetrics), HC_X(GetSystemMetricsForDpi), HC_X(SystemParametersInfoW), HC_X(SystemParametersInfoA), HC_X(SystemParametersInfoForDpi),
    HC_X(GetSysColor), HC_X(GetSysColorBrush),
    HC_X(MessageBoxW), HC_X(MessageBoxA), HC_X(MessageBoxExW), HC_X(MessageBoxTimeoutW), HC_X(MessageBeep),
    HC_X(SetWindowsHookExW), HC_X(SetWindowsHookExA), HC_X(UnhookWindowsHookEx), HC_X(CallNextHookEx), HC_X(SetWinEventHook), HC_X(UnhookWinEvent),
    HC_X(RegisterWindowMessageW), HC_X(RegisterWindowMessageA), HC_X(RegisterClipboardFormatW), HC_X(OpenClipboard), HC_X(CloseClipboard),
    HC_X(EmptyClipboard), HC_X(GetClipboardData), HC_X(SetClipboardData), HC_X(IsClipboardFormatAvailable),
    HC_X(RegisterDeviceNotificationW), { "RegisterDeviceNotificationA", (void *)hc_RegisterDeviceNotificationW }, HC_X(UnregisterDeviceNotification),
    HC_X(RegisterPowerSettingNotification), HC_X(UnregisterPowerSettingNotification), HC_X(RegisterTouchWindow),
    HC_X(AllowSetForegroundWindow), HC_X(LockSetForegroundWindow), HC_X(GetMenu), HC_X(GetSystemMenu), HC_X(SetMenu), HC_X(DestroyMenu),
    HC_X(EnableMenuItem), HC_X(DrawMenuBar), HC_X(LoadAcceleratorsW), HC_X(TranslateAcceleratorW), HC_X(IsDialogMessageW), HC_X(LoadStringW),
    HC_X(LoadStringA), HC_X(GetUserObjectInformationW), HC_X(GetProcessWindowStation), HC_X(GetThreadDesktop), HC_X(IsHungAppWindow),
    HC_X(WaitForInputIdle), HC_X(GetLastInputInfo), HC_X(EndDialog), HC_X(DialogBoxParamW), HC_X(DialogBoxParamA), HC_X(CreateDialogParamW),
    HC_X(ChangeWindowMessageFilter), HC_X(ChangeWindowMessageFilterEx), HC_X(SetPropW), HC_X(GetPropW), HC_X(RemovePropW),
    HC_X(SetLayeredWindowAttributes), HC_X(GetWindowInfo), HC_X(GetTitleBarInfo), HC_X(WindowFromPoint), HC_X(ChildWindowFromPoint),
    HC_X(RealChildWindowFromPoint), HC_X(OffsetRect), HC_X(SetRect), HC_X(SetRectEmpty), HC_X(IsRectEmpty), HC_X(CopyRect), HC_X(EqualRect),
    HC_X(PtInRect), HC_X(InflateRect), HC_X(IntersectRect), HC_X(UnionRect), HC_X(CharLowerBuffW), HC_X(CharUpperBuffW), HC_X(CharNextW),
    HC_X(CharNextA), HC_X(CharPrevA), HC_X(IsCharAlphaW), HC_X(IsCharAlphaNumericW), HC_X(IsCharUpperW), HC_X(IsCharLowerW),
    HC_X(XInputGetState), HC_X(XInputSetState), HC_X(XInputGetCapabilities), HC_X(XInputGetBatteryInformation), HC_X(XInputGetKeystroke),
    HC_X(XInputEnable), HC_X(XInputGetDSoundAudioDeviceGuids))
