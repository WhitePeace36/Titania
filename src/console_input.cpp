/*
 * Console input events (kernel32): ReadConsoleInput, PeekConsoleInput, GetNumberOfConsoleInputEvents,
 * FlushConsoleInputBuffer, WriteConsoleInput, and ReadConsoleW on top of the same queue.
 *
 * Bytes from the terminal become Windows KEY_EVENT records (a key-down and a key-up per key) with
 * virtual-key codes, scan codes, the character and the modifier state: letters, digits, punctuation
 * (the OEM keys of a US layout), Enter, Tab, Backspace, Escape, Ctrl/Alt/Shift combinations, and the
 * xterm escape sequences of arrows, Home/End, Insert/Delete, Page Up/Down and F1-F12 (with modifier
 * parameters). Terminal resizes become WINDOW_BUFFER_SIZE_EVENTs when the mode asks for them. The
 * terminal is switched to raw mode only while input events are read, so keys arrive at once even
 * when the console is in line mode, as on Windows; WriteConsoleInput injects records.
 */
#include "titania.h"
#include "util/nested_suspend.h"
#include "console_session.h"
#include "kbdlayout.h"
#include "nt_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/keep_errno.h"
#include "util/mb_tail.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/poll_eintr.h"
#include "util/retire_obj.h"
#include "util/sig_entry.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <errno.h>
#include <limits.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <deque>
#include <initializer_list>
#include <vector>
#include <mutex>
#include <string>
extern ssize_t tt_pipe_raw_read(int fd, void *buf, size_t n, bool *rest);   /* pipe.cpp */

extern DWORD tt_console_input_mode(void);
extern int tt_console_kind_ref(HANDLE h, tt_object **out_obj);   /* kernel32.cpp */
extern void tt_ctrl_terminal_closed(void);     /* kernel32_more.cpp */
extern void tt_obj_wake(tt_object *o);         /* sync.cpp */
extern void tt_sio_on_unlink(tt_sio_on *s);    /* iocp.cpp */

/* the error of console I/O (ReadConsole*, WriteConsole) on a handle that is no console: Windows hands the request
 * to the handle's device, a pipe refuses it (ERROR_INVALID_FUNCTION), a file fails with file_err (ReadConsole:
 * ERROR_INVALID_PARAMETER, WriteConsole: ERROR_INVALID_HANDLE); anything else is no console handle */
static bool is_null_dev(const struct stat &st)
{
    if (!S_ISCHR(st.st_mode)) return false;
    static const dev_t null_rdev = []() -> dev_t {
        tt::KeepErrno ke;
        struct stat ns;
        return stat("/dev/null", &ns) == 0 && S_ISCHR(ns.st_mode) ? ns.st_rdev : (dev_t)-1;
    }();
    return null_rdev != (dev_t)-1 && st.st_rdev == null_rdev;
}

DWORD tt_console_io_error(HANDLE h, DWORD file_err)
{
    tt::KeepErrno ke;
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    struct stat st;
    if (!o || o->u.file.fd < 0 || fstat(o->u.file.fd, &st)) return o && o->u.file.pipe ? ERROR_INVALID_FUNCTION : ERROR_INVALID_HANDLE;
    if (o->u.file.pipe || S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode) || is_null_dev(st)) return ERROR_INVALID_FUNCTION;
    return S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) ? file_err : ERROR_INVALID_HANDLE;
}

namespace {

struct KEY_EVENT_RECORD_ { BOOL bKeyDown; WORD wRepeatCount, wVirtualKeyCode, wVirtualScanCode; union { WCHAR UnicodeChar; char AsciiChar; } uChar; DWORD dwControlKeyState; };
struct INPUT_RECORD_ { WORD EventType; WORD pad; union { KEY_EVENT_RECORD_ Key; struct { short X, Y; } Size; BYTE raw[16]; } Event; };
static_assert(sizeof(INPUT_RECORD_) == 20, "INPUT_RECORD");
enum : WORD { KEY_EVENT = 1, MOUSE_EVENT = 2, WINDOW_BUFFER_SIZE_EVENT = 4 };
constexpr DWORD RIGHT_ALT = 1, LEFT_ALT = 2, RIGHT_CTRL = 4, LEFT_CTRL = 8, SHIFT = 0x10, ENHANCED = 0x100;
constexpr DWORD ENABLE_PROCESSED_INPUT = 1, ENABLE_LINE_INPUT = 2, ENABLE_ECHO_INPUT = 4, ENABLE_WINDOW_INPUT = 8, ENABLE_VIRTUAL_TERMINAL_INPUT = 0x200;
struct CONSOLE_READCONSOLE_CONTROL_ { ULONG nLength, nInitialChars, dwCtrlWakeupMask, dwControlKeyState; };

pthread_mutex_t qlock = PTHREAD_MUTEX_INITIALIZER;
std::deque<INPUT_RECORD_> priv_queue;          /* fallback only when detached / no shared console memory */
WORD push_pad = 0;                             /* qlock: pad applied to pushed records (SHOWN in take_shown) */
static_assert(sizeof(INPUT_RECORD_) == sizeof(tt_console_in_rec), "shared input record size");

struct SessRef {
    tt_console_sess *s;
    SessRef() : s(tt_console_sess_peek()) {}
    ~SessRef() { tt_console_sess_release(s); }
    tt_console_shm *shm() const { return s ? s->shm : nullptr; }
    SessRef(const SessRef &) = delete;
    SessRef &operator=(const SessRef &) = delete;
};

class InqLock {
    static constexpr uint32_t WAITERS = 0x80000000u;
    static constexpr uint32_t ID_MASK = 0x7FFFFFFFu;
    tt_console_inq *const q;
    uint32_t me = 0;
    [[gnu::noinline, gnu::cold]] void lock_slow(uint32_t v)
    {
        for (int spin = 0; spin < 64 && !(v & WAITERS); spin++) {
            __builtin_ia32_pause();
            v = 0;
            if (__atomic_compare_exchange_n(&q->lock, &v, me, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
        }
        const uint64_t t0 = tt_monotonic_100ns();
        const uint64_t steal_at = t0 + 5000000ull; /* 500 ms */
        uint32_t seen_owner = v & ID_MASK;
        uint64_t next_check = t0 + 200000ull;      /* 20 ms dead-owner probe */
        for (;;) {
            v = __atomic_load_n(&q->lock, __ATOMIC_RELAXED);
            if (!v) {
                if (__atomic_compare_exchange_n(&q->lock, &v, me | WAITERS, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
                continue;
            }
            const uint32_t owner = v & ID_MASK;
            const uint64_t now = tt_monotonic_100ns();
            if (owner != seen_owner) { seen_owner = owner; next_check = now + 200000ull; }
            if (owner && ((now >= next_check && !tt_tty_pid_alive(owner)) || now >= steal_at)) {
                if (__atomic_compare_exchange_n(&q->lock, &v, me | WAITERS, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
                continue;
            }
            if (now >= next_check) next_check = now + 200000ull;
            if (!(v & WAITERS)) {
                if (!__atomic_compare_exchange_n(&q->lock, &v, v | WAITERS, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) continue;
                v |= WAITERS;
            }
            const struct timespec wait = { 0, 20000000 }; /* 20 ms dead-owner recheck */
            tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend();
            syscall(SYS_futex, &q->lock, FUTEX_WAIT, v, &wait, nullptr, 0);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
        }
    }
    [[gnu::noinline, gnu::cold]] void unlock_slow(uint32_t v)
    {
        while ((v & ID_MASK) == me) {
            if (__atomic_compare_exchange_n(&q->lock, &v, 0u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
                if (v & WAITERS)
                    syscall(SYS_futex, &q->lock, FUTEX_WAKE, 1, nullptr, nullptr, 0);
                break;
            }
        }
    }
public:
    __attribute__((always_inline)) explicit InqLock(tt_console_inq *inq) : q(inq)
    {
        if (!q) return;
        me = (uint32_t)syscall(SYS_gettid) & ID_MASK;
        tt_nosuspend_enter();
        uint32_t v = 0;
        if (__builtin_expect(!__atomic_compare_exchange_n(&q->lock, &v, me, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED), 0))
            lock_slow(v);
    }
    __attribute__((always_inline)) ~InqLock()
    {
        if (!q) return;
        uint32_t v = me;
        if (__builtin_expect(!__atomic_compare_exchange_n(&q->lock, &v, 0u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED), 0))
            unlock_slow(v);
        tt_nosuspend_leave();
    }
    InqLock(const InqLock &) = delete;
    InqLock &operator=(const InqLock &) = delete;
};

static inline void inq_wake(tt_console_shm *s)
{
    if (s && __atomic_load_n(&s->inq.waiters, __ATOMIC_SEQ_CST))
        syscall(SYS_futex, &s->inq.seq, FUTEX_WAKE, INT_MAX, nullptr, nullptr, 0);
}
static inline void inq_sync_locked(tt_console_shm *s)
{
    __atomic_store_n(&s->input_count, s->inq.count, __ATOMIC_RELEASE);
    __atomic_add_fetch(&s->inq.seq, 1u, __ATOMIC_RELEASE);
}
static inline size_t q_size()
{
    SessRef sr;
    if (tt_console_shm *s = sr.shm()) return __atomic_load_n(&s->inq.count, __ATOMIC_ACQUIRE) + priv_queue.size();
    return priv_queue.size();
}
static inline bool inq_drain_overflow_locked(tt_console_shm *s)
{
    bool moved = false;
    while (!priv_queue.empty() && s->inq.count < TT_CONSOLE_SHM_INQ_CAP) {
        uint32_t idx = (s->inq.head + s->inq.count) % (uint32_t)TT_CONSOLE_SHM_INQ_CAP;
        INPUT_RECORD_ r = priv_queue.front();
        priv_queue.pop_front();
        memcpy(&s->inq.recs[idx], &r, sizeof r);
        __atomic_store_n(&s->inq.count, s->inq.count + 1u, __ATOMIC_RELEASE);
        moved = true;
    }
    return moved;
}
static inline bool q_empty() { return q_size() == 0; }
static inline void q_push_back(INPUT_RECORD_ r)
{
    if (push_pad) r.pad = push_pad;
    SessRef sr;
    if (tt_console_shm *s = sr.shm()) {
        bool pushed = false;
        {
            InqLock il(&s->inq);
            if (inq_drain_overflow_locked(s)) pushed = true;
            if (priv_queue.empty() && s->inq.count < TT_CONSOLE_SHM_INQ_CAP) {
                uint32_t idx = (s->inq.head + s->inq.count) % (uint32_t)TT_CONSOLE_SHM_INQ_CAP;
                memcpy(&s->inq.recs[idx], &r, sizeof r);
                __atomic_store_n(&s->inq.count, s->inq.count + 1u, __ATOMIC_RELEASE);
                pushed = true;
            } else if (tt::try_deque_push_ok(priv_queue)) {
                priv_queue.push_back(r);
            }
            if (pushed) inq_sync_locked(s);
        }
        if (pushed) inq_wake(s);
        return;
    }
    if (tt::try_deque_push_ok(priv_queue)) priv_queue.push_back(r);
}
static inline void q_push_front(INPUT_RECORD_ r)
{
    SessRef sr;
    if (tt_console_shm *s = sr.shm()) {
        bool pushed = false;
        {
            InqLock il(&s->inq);
            if (s->inq.count == TT_CONSOLE_SHM_INQ_CAP) {
                if (!tt::try_deque_push_ok(priv_queue)) return;
                uint32_t last = (s->inq.head + s->inq.count - 1u) % (uint32_t)TT_CONSOLE_SHM_INQ_CAP;
                INPUT_RECORD_ tail;
                memcpy(&tail, &s->inq.recs[last], sizeof tail);
                priv_queue.push_front(tail);
                __atomic_store_n(&s->inq.count, s->inq.count - 1u, __ATOMIC_RELEASE);
            }
            s->inq.head = (s->inq.head + (uint32_t)TT_CONSOLE_SHM_INQ_CAP - 1u) % (uint32_t)TT_CONSOLE_SHM_INQ_CAP;
            memcpy(&s->inq.recs[s->inq.head], &r, sizeof r);
            __atomic_store_n(&s->inq.count, s->inq.count + 1u, __ATOMIC_RELEASE);
            inq_sync_locked(s);
            pushed = true;
        }
        if (pushed) inq_wake(s);
        return;
    }
    if (tt::try_deque_push_ok(priv_queue)) priv_queue.push_front(r);
}
static inline void q_clear()
{
    priv_queue.clear();
    SessRef sr;
    if (tt_console_shm *s = sr.shm()) {
        InqLock il(&s->inq);
        s->inq.head = 0;
        __atomic_store_n(&s->inq.count, 0u, __ATOMIC_RELEASE);
        inq_sync_locked(s);
    }
}
std::vector<WCHAR> line_rem;                   /* unread tail of a completed line in ENABLE_LINE_INPUT mode */
std::vector<WCHAR> line_cur;                   /* the line being typed: all line reads that wait collect the same one */
size_t line_init;                              /* its first characters are a reader's nInitialChars */
std::string mb_rem;                            /* bytes of a character that did not fit a ReadFile/ReadConsoleA buffer */
std::deque<INPUT_RECORD_> ansi_rem;            /* the same for the records of ReadConsoleInputA (a record holds one byte) */
std::deque<INPUT_RECORD_> ansi_peek;           /* PeekConsoleInputA(1) twice on one character: 82, then A0 (sweep148
                                                * con2.cp932.kana.PeekConsoleInputA_1). A read starts at its first byte */
std::string pending;                           /* terminal bytes not yet complete as a key */
volatile sig_atomic_t resized;
void efd_signal(int fd) { uint64_t one = 1; ssize_t r; do { r = write(fd, &one, sizeof one); } while (r < 0 && errno == EINTR); }
void efd_drain(int fd) { uint64_t v; ssize_t r; do { r = read(fd, &v, sizeof v); } while (r < 0 && errno == EINTR); }
int wake_efd = -1;                             /* a signal (on_winch) for the thread that waits for input */
pthread_once_t wake_once = PTHREAD_ONCE_INIT;
void init_wake()
{
    int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    __atomic_store_n(&wake_efd, fd, __ATOMIC_RELEASE);
}
int get_wake_fd() { pthread_once(&wake_once, init_wake); return __atomic_load_n(&wake_efd, __ATOMIC_ACQUIRE); }
/* CONIN$ of a console without a terminal on stdin (redirected stdio: a CI runner, a service, a test harness):
 * conhost's input buffer with no keyboard, fed by WriteConsoleInput. One object for all its handles; a wait on it
 * is satisfied while events are queued (sync.cpp obj_signaled reads cib_events, published under the object lock) */
constexpr int CIB_KIND = TT_CIB_KIND;
tt_object *cib_cur;
void cib_destroy(void *p) { tt_console_sess_release((tt_console_sess *)p); }
static bool is_pcon() { return tt_pcon_in_fd() >= 0; }
/* no terminal on stdin: the input is the queue alone; fd 0 holds the program's data and is never read as keys */
bool headless() { if (is_pcon()) return false; static const bool h = [] { tt::KeepErrno ke; return !isatty(0); }(); return h; }

/* ---- waits on console handles (WaitForSingleObject): a handle is signaled while events are queued. sync.cpp reports the
 * objects threads wait for (waited: one entry each, valid while it is there because its waiter holds a reference).
 * Locks: qlock -> waited_lock, an object's lock -> waited_lock; never an object's lock under qlock. ---- */
pthread_mutex_t waited_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<tt_object *> waited;
uint32_t waits;                                /* atomic: waited.size(), changed before `queued` is read and read after it is changed */
uint32_t queued;                               /* atomic: queue.size() for waits on the terminal's handles */
bool wake_due;                                 /* qlock: events for `waited` */
bool any_waited() { return __atomic_load_n(&waits, __ATOMIC_SEQ_CST) != 0; }
void wake_waited()
{
    std::vector<tt_object *> objs;
    {
        tt::SysvScopedLock l(waited_lock);
        objs = waited;
        for (tt_object *o : objs) __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    }
    for (tt_object *o : objs) {
        tt_obj_wake(o);
        tt_object_release(o);
    }
}
/* A wait does not see the terminal itself: while one is open and nobody reads, a thread looks at it (watch_main). */
uint32_t ready;                                /* atomic: the terminal holds input that nobody reads; a wait is over, the input stays there */
int watch_efd = -1;
void *watch_main(void *);
void watch_start()
{
    __atomic_store_n(&watch_efd, eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC), __ATOMIC_RELEASE);
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);
    if (watch_efd >= 0 && pthread_create(&t, &a, watch_main, nullptr)) { close(watch_efd); watch_efd = -1; }
    pthread_attr_destroy(&a);
}
void watch_kick() { int fd = __atomic_load_n(&watch_efd, __ATOMIC_ACQUIRE); if (fd >= 0) efd_signal(fd); }
uint32_t inq_watch_arm = 0;                    /* FUTEX_WAIT_PRIVATE word when idle */
uint32_t inq_watch_gen = 0;                    /* bumped when a local waiter or reader starts */
uint32_t readers_waiting = 0;                  /* atomic count of threads blocked in read_wait */
void *inq_watch_main(void *);
void inq_watch_start()
{
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&a, 256 << 10);
    pthread_create(&t, &a, inq_watch_main, nullptr);
    pthread_attr_destroy(&a);
}
void inq_watch_kick()
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, inq_watch_start);
    __atomic_add_fetch(&inq_watch_gen, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&inq_watch_arm, 1u, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &inq_watch_arm, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0);
    SessRef sr;
    if (tt_console_shm *s = sr.shm()) inq_wake(s);
}
/* qlock; its end shows the echo of reads and wakes the waiters publish_locked found */
void flush_echo();
struct Read;
Read *retired_reads = nullptr;                 /* qlock; at_end=true read_undo defers tt_sio_on unlink+delete here */
void drain_retired_reads();
TT_RETIRE_DRAIN_HOOK(g_console_reads_drain_hook, drain_retired_reads)
class QueueLock {
    [[gnu::noinline, gnu::cold]] static void bind_console_slow()
    {
        if (tt_console_sess *s = tt_console_sess_current()) tt_console_sess_release(s);
    }
public:
    __attribute__((always_inline)) QueueLock()
    {
        if (__builtin_expect(__atomic_load_n(&retired_reads, __ATOMIC_ACQUIRE) != nullptr, 0))
            drain_retired_reads();
        if (__builtin_expect(!tt_tty_bound() && tt_console_attached(), 0))    /* bind shared console memory for both terminal & headless consoles */
            bind_console_slow();
        pthread_mutex_lock(&qlock);
    }
    __attribute__((always_inline)) ~QueueLock()
    {
        const bool w = wake_due;
        wake_due = false;
        pthread_mutex_unlock(&qlock);
        flush_echo();
        if (__builtin_expect(w, 0)) wake_waited();
    }
    QueueLock(const QueueLock &) = delete;
    QueueLock &operator=(const QueueLock &) = delete;
};
/* the queue's length for waits on the input object; qlock held */
void publish_locked()
{
    const uint32_t cnt = (uint32_t)q_size();
    {
        SessRef sr;
        if (!sr.shm()) tt_console_sess_set_input_count(cnt);
    }
    __atomic_store_n(&queued, cnt, __ATOMIC_SEQ_CST);
    wake_due = any_waited() && cnt;
    if (!cnt && any_waited()) watch_kick();
}

/* US layout: VK and scan code of a character, and whether Shift produces it */
struct keydef { WORD vk, scan; bool shift; };
keydef key_of(unsigned c)
{
    static const char shifted_digits[] = ")!@#$%^&*(";
    static const WORD digit_scan[] = { 0x0B, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A };
    static const WORD letter_scan[] = { 0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32,
                                        0x31, 0x18, 0x19, 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C };
    if (c >= 'a' && c <= 'z') return { (WORD)('A' + c - 'a'), letter_scan[c - 'a'], false };
    if (c >= 'A' && c <= 'Z') return { (WORD)c, letter_scan[c - 'A'], true };
    if (c >= '0' && c <= '9') return { (WORD)c, digit_scan[c - '0'], false };
    for (int i = 0; i < 10; i++) if ((unsigned char)shifted_digits[i] == c) return { (WORD)('0' + i), digit_scan[i], true };
    static const struct { char plain, shifted; WORD vk, scan; } oem[] = {
        { '-', '_', 0xBD, 0x0C }, { '=', '+', 0xBB, 0x0D }, { '[', '{', 0xDB, 0x1A }, { ']', '}', 0xDD, 0x1B }, { ';', ':', 0xBA, 0x27 },
        { '\'', '"', 0xDE, 0x28 }, { '`', '~', 0xC0, 0x29 }, { '\\', '|', 0xDC, 0x2B }, { ',', '<', 0xBC, 0x33 }, { '.', '>', 0xBE, 0x34 },
        { '/', '?', 0xBF, 0x35 },
    };
    for (auto &o : oem) { if ((unsigned char)o.plain == c) return { o.vk, o.scan, false }; if ((unsigned char)o.shifted == c) return { o.vk, o.scan, true }; }
    if (c == ' ') return { 0x20, 0x39, false };
    return { 0, 0, false };                    /* other characters: VK 0 with the character, as for typed Unicode */
}
void push_key(WORD vk, WORD scan, WCHAR ch, DWORD state)
{
    INPUT_RECORD_ r = {};
    r.EventType = KEY_EVENT;
    r.Event.Key = { TRUE, 1, vk, scan, { ch }, state };
    q_push_back(r);
    r.Event.Key.bKeyDown = FALSE;
    q_push_back(r);
}
DWORD modifiers_from_param(int m)               /* xterm: 1 + (shift 1, alt 2, ctrl 4) */
{
    m -= 1;
    return (m & 1 ? SHIFT : 0) | (m & 2 ? LEFT_ALT : 0) | (m & 4 ? LEFT_CTRL : 0);
}
/* one escape sequence after ESC; returns bytes used, 0 if incomplete, -1 if not a known sequence */
int parse_escape(const std::string &s, size_t i)
{
    if (i + 1 >= s.size()) return 0;
    char k = s[i + 1];
    if (k == 'O') {                                                        /* SS3: F1-F4, keypad arrows */
        if (i + 2 >= s.size()) return 0;
        static const struct { char c; WORD vk, scan; } ss3[] = { { 'P', 0x70, 0x3B }, { 'Q', 0x71, 0x3C }, { 'R', 0x72, 0x3D }, { 'S', 0x73, 0x3E },
            { 'A', 0x26, 0x48 }, { 'B', 0x28, 0x50 }, { 'C', 0x27, 0x4D }, { 'D', 0x25, 0x4B }, { 'H', 0x24, 0x47 }, { 'F', 0x23, 0x4F } };
        for (auto &e : ss3) if (e.c == s[i + 2]) { push_key(e.vk, e.scan, 0, e.vk >= 0x70 ? 0 : ENHANCED); return 3; }
        return -1;
    }
    if (k != '[') return -1;
    size_t j = i + 2;
    int p[4] = { 0, 0, 0, 0 }, np = 0;
    while (j < s.size() && ((s[j] >= '0' && s[j] <= '9') || s[j] == ';')) {
        if (s[j] == ';') { if (np < 3) np++; }
        else if (p[np] < 100000) p[np] = p[np] * 10 + (s[j] - '0');
        j++;
    }
    if (j >= s.size()) return 0;
    char fin = s[j];
    DWORD mods = np ? modifiers_from_param(p[1]) : 0;
    static const struct { char c; WORD vk, scan; } csi[] = { { 'A', 0x26, 0x48 }, { 'B', 0x28, 0x50 }, { 'C', 0x27, 0x4D }, { 'D', 0x25, 0x4B },
        { 'H', 0x24, 0x47 }, { 'F', 0x23, 0x4F }, { 'P', 0x70, 0x3B }, { 'Q', 0x71, 0x3C }, { 'R', 0x72, 0x3D }, { 'S', 0x73, 0x3E } };
    for (auto &e : csi) if (e.c == fin) { push_key(e.vk, e.scan, 0, mods | (e.vk < 0x70 ? ENHANCED : 0)); return (int)(j - i + 1); }
    if (fin == '~') {
        static const struct { int n; WORD vk, scan; bool enh; } tilde[] = {
            { 1, 0x24, 0x47, true }, { 2, 0x2D, 0x52, true }, { 3, 0x2E, 0x53, true }, { 4, 0x23, 0x4F, true }, { 5, 0x21, 0x49, true },
            { 6, 0x22, 0x51, true }, { 7, 0x24, 0x47, true }, { 8, 0x23, 0x4F, true }, { 11, 0x70, 0x3B, false }, { 12, 0x71, 0x3C, false },
            { 13, 0x72, 0x3D, false }, { 14, 0x73, 0x3E, false }, { 15, 0x74, 0x3F, false }, { 17, 0x75, 0x40, false }, { 18, 0x76, 0x41, false },
            { 19, 0x77, 0x42, false }, { 20, 0x78, 0x43, false }, { 21, 0x79, 0x44, false }, { 23, 0x7A, 0x57, false }, { 24, 0x7B, 0x58, false } };
        for (auto &e : tilde) if (e.n == p[0]) { push_key(e.vk, e.scan, 0, mods | (e.enh ? ENHANCED : 0)); return (int)(j - i + 1); }
    }
    return (int)(j - i + 1);                                              /* unknown sequence: consumed, no key */
}
}   /* namespace */
namespace {
/* ConPTY VT100 input parser: emits Win10/11 KEY_EVENT records (including synthesized modifier key-downs/ups) */
static void push_pcon_key(WCHAR ch, WORD vk, DWORD ctrl)
{
    auto emit = [&](WCHAR c, WORD k, BOOL down, DWORD st) {
        WORD sc = k ? (WORD)tt_kbd_map_vk(nullptr, k, 0) : 0;
        INPUT_RECORD_ r = {};
        r.EventType = KEY_EVENT;
        r.Event.Key = { down, 1, k, sc, { c }, st };
        q_push_back(r);
    };
    if (ctrl & SHIFT) emit(0, 0x10 /* VK_SHIFT */, TRUE, SHIFT);
    if (ctrl & LEFT_ALT) emit(0, 0x12 /* VK_MENU */, TRUE, LEFT_ALT | (ctrl & SHIFT));
    if (ctrl & RIGHT_ALT) emit(0, 0x12, TRUE, RIGHT_ALT | LEFT_CTRL | ENHANCED | (ctrl & SHIFT));
    else if (ctrl & LEFT_CTRL) emit(0, 0x11 /* VK_CONTROL */, TRUE, LEFT_CTRL | (ctrl & (SHIFT | LEFT_ALT)));
    emit(ch, vk, TRUE, ctrl);
    emit(ch, vk, FALSE, ctrl);
    if (ctrl & RIGHT_ALT) emit(0, 0x12, FALSE, ENHANCED | (ctrl & SHIFT));
    else if (ctrl & LEFT_CTRL) emit(0, 0x11, FALSE, ctrl & (SHIFT | LEFT_ALT));
    if (ctrl & LEFT_ALT) emit(0, 0x12, FALSE, ctrl & SHIFT);
    if (ctrl & SHIFT) emit(0, 0x10, FALSE, 0);
}
static void push_pcon_char(WCHAR ch, DWORD extra_ctrl)
{
    DWORD ctrl = extra_ctrl;
    WORD vk = 0;
    SHORT s = tt_kbd_vk_scan(nullptr, ch);
    if (s != -1) {
        vk = (WORD)(s & 0xFF);
        if (s & 0x0100) ctrl |= SHIFT;
        if ((s & 0x0600) == 0x0600 && !(ctrl & LEFT_ALT)) ctrl |= RIGHT_ALT;
        if (s & 0x0200) ctrl |= LEFT_CTRL;
    }
    push_pcon_key(ch, vk, ctrl);
}
static bool pcon_has_incomplete_esc(const std::string &s)
{
    if (s.empty() || (unsigned char)s[0] != 0x1B) return false;
    if (s.size() == 1) return true;
    if (s[1] == 'O') return s.size() < 3;
    if (s[1] == '[') {
        size_t j = 2;
        while (j < s.size() && ((s[j] >= '0' && s[j] <= '9') || s[j] == ';')) j++;
        return j >= s.size();
    }
    return false;
}
static void parse_pending_pcon(bool flush_escape)
{
    size_t i = 0;
    while (i < pending.size()) {
        unsigned char c = (unsigned char)pending[i];
        if (c == 0x1B) {
            if (i + 1 >= pending.size()) {
                if (!flush_escape) break;
                push_pcon_char(0x1B, 0);
                i++;
                continue;
            }
            unsigned char k = (unsigned char)pending[i + 1];
            if (k == 0x1B) {
                push_pcon_char(0x1B, LEFT_ALT);
                i += 2;
                continue;
            }
            if (k == 'O') {
                if (i + 2 >= pending.size()) {
                    if (!flush_escape) break;
                    push_pcon_char('O', LEFT_ALT);
                    i += 2;
                    continue;
                }
                static const struct { char c; WORD vk; } ss3[] = {
                    { 'P', 0x70 }, { 'Q', 0x71 }, { 'R', 0x72 }, { 'S', 0x73 },
                    { 'A', 0x26 }, { 'B', 0x28 }, { 'C', 0x27 }, { 'D', 0x25 }, { 'H', 0x24 }, { 'F', 0x23 }
                };
                bool hit = false;
                for (auto &e : ss3) if (e.c == pending[i + 2]) { push_pcon_key(0, e.vk, 0); hit = true; break; }
                if (hit) { i += 3; continue; }
                push_pcon_char('O', LEFT_ALT);
                i += 2;
                continue;
            }
            if (k == '[') {
                size_t j = i + 2;
                int p[4] = { 0, 0, 0, 0 }, np = 0;
                while (j < pending.size() && ((pending[j] >= '0' && pending[j] <= '9') || pending[j] == ';')) {
                    if (pending[j] == ';') { if (np < 4) np++; }
                    else if (np < 4 && p[np] < 100000) p[np] = p[np] * 10 + (pending[j] - '0');
                    j++;
                }
                if (j >= pending.size()) {
                    if (!flush_escape) break;
                    push_pcon_char('[', LEFT_ALT);
                    i += 2;
                    continue;
                }
                char fin = pending[j];
                DWORD mods = (np == 1 && p[1] > 0) ? modifiers_from_param(((p[1] - 1) & 7) + 1) : 0;
                if (fin == 'Z') {
                    push_pcon_char(0x09, SHIFT);
                    i = j + 1;
                    continue;
                }
                static const struct { char c; WORD vk; } csi[] = {
                    { 'A', 0x26 }, { 'B', 0x28 }, { 'C', 0x27 }, { 'D', 0x25 },
                    { 'H', 0x24 }, { 'F', 0x23 }, { 'P', 0x70 }, { 'Q', 0x71 }, { 'R', 0x72 }, { 'S', 0x73 }
                };
                bool hit = false;
                for (auto &e : csi) if (e.c == fin) { push_pcon_key(0, e.vk, mods); hit = true; break; }
                if (!hit && fin == '~') {
                    static const struct { int n; WORD vk; } tilde[] = {
                        { 1, 0x24 }, { 2, 0x2D }, { 3, 0x2E }, { 4, 0x23 }, { 5, 0x21 }, { 6, 0x22 },
                        { 7, 0x24 }, { 8, 0x23 }, { 11, 0x70 }, { 12, 0x71 }, { 13, 0x72 }, { 14, 0x73 },
                        { 15, 0x74 }, { 17, 0x75 }, { 18, 0x76 }, { 19, 0x77 }, { 20, 0x78 }, { 21, 0x79 },
                        { 23, 0x7A }, { 24, 0x7B }
                    };
                    for (auto &e : tilde) if (e.n == p[0]) { push_pcon_key(0, e.vk, mods); break; }
                }
                i = j + 1;
                continue;
            }
            if (k >= 0x20 && k < 0x7F) {
                push_pcon_char((WCHAR)k, LEFT_ALT);
                i += 2;
                continue;
            }
            push_pcon_char(0x1B, 0);
            i++;
            continue;
        }
        if (c == '\r') { push_pcon_key('\r', 0x0D, 0); i++; continue; }
        if (c == '\n') { push_pcon_key('\n', 0x0D, LEFT_CTRL); i++; continue; }
        if (c == 0x08) { push_pcon_key('\b', 'H', LEFT_CTRL); i++; continue; }
        if (c == 0x7F) { push_pcon_char('\b', 0); i++; continue; }
        if (c < 0x80) { push_pcon_char((WCHAR)c, 0); i++; continue; }
        /* UTF-8: discard invalid standalone bytes (>= 0x80) without emitting keys or output */
        if ((c & 0xC0) == 0x80 || c < 0xC2 || c >= 0xF5) { i++; continue; }
        int len = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : 2;
        if (i + (size_t)len > pending.size()) {
            if (!flush_escape) break;
            i++;
            continue;
        }
        bool valid = true;
        for (int k = 1; k < len; k++)
            if (((unsigned char)pending[i + (size_t)k] & 0xC0) != 0x80) { valid = false; break; }
        if (!valid) { i++; continue; }
        WCHAR w[2];
        int n = tt_utf8_to_utf16(pending.data() + i, len, w, 2);
        for (int k = 0; k < n; k++) push_pcon_char(w[k], 0);
        i += (size_t)len;
    }
    pending.erase(0, i);
}
/* turn the pending bytes into key records; a lone ESC is a key only once nothing follows it */
void parse_pending(bool flush_escape)
{
    if (is_pcon()) { parse_pending_pcon(flush_escape); return; }
    size_t i = 0;
    while (i < pending.size()) {
        unsigned char c = (unsigned char)pending[i];
        if (c == 0x1B) {
            int used = parse_escape(pending, i);
            if (used > 0) { i += (size_t)used; continue; }
            if (used == 0 && !flush_escape) break;                      /* wait for the rest */
            if (i + 1 < pending.size() && (unsigned char)pending[i + 1] >= 0x20) {   /* Alt+key */
                unsigned ch = (unsigned char)pending[i + 1];
                keydef k = key_of(ch);
                push_key(k.vk, k.scan, (WCHAR)ch, LEFT_ALT | (k.shift ? SHIFT : 0));
                i += 2;
                continue;
            }
            push_key(0x1B, 0x01, 0x1B, 0);
            i++;
            continue;
        }
        if (c == '\r' || c == '\n') { push_key(0x0D, 0x1C, '\r', 0); i++; if (c == '\r' && i < pending.size() && pending[i] == '\n') i++; continue; }
        if (c == '\t') { push_key(0x09, 0x0F, '\t', 0); i++; continue; }
        if (c == 0x7F || c == 0x08) { push_key(0x08, 0x0E, 8, 0); i++; continue; }
        if (c == 0) { push_key(0x20, 0x39, 0, LEFT_CTRL); i++; continue; }   /* Ctrl+Space */
        if (c < 0x20) { keydef k = key_of('a' + c - 1); push_key(k.vk, k.scan, (WCHAR)c, LEFT_CTRL); i++; continue; }
        if (c < 0x80) { keydef k = key_of(c); push_key(k.vk, k.scan, (WCHAR)c, k.shift ? SHIFT : 0); i++; continue; }
        /* UTF-8. A byte that is none is a replacement character alone: the keys after it stay (bug: they were its rest) */
        const size_t len = c < 0xC2 || c >= 0xF5 ? 0 : c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : 2;
        size_t have = 1;
        while (have < len && i + have < pending.size() && ((unsigned char)pending[i + have] & 0xC0) == 0x80) have++;
        if (have < len && i + have == pending.size()) break;
        WCHAR w[2] = { 0xFFFD };
        const int n = have == len ? tt_utf8_to_utf16(pending.data() + i, (int)len, w, 2) : 0;
        if (n <= 0) { push_key(0, 0, 0xFFFD, 0); i++; continue; }
        for (int k = 0; k < n; k++) push_key(0, 0, w[k], 0);
        i += len;
    }
    pending.erase(0, i);
}
constexpr WORD SHOWN = 1;                      /* INPUT_RECORD_::pad: the terminal edited and echoed the character */
/* one character as a key-down without a virtual key */
INPUT_RECORD_ char_record(WCHAR c, WORD pad = 0)
{
    INPUT_RECORD_ r = {};
    r.EventType = KEY_EVENT;
    r.pad = pad;
    r.Event.Key = { TRUE, 1, 0, 0, { c }, 0 };
    return r;
}
void push_char(WCHAR c) { q_push_back(char_record(c)); }
/* the pending bytes as the characters they are: a line the terminal edited (line: it ends in '\n'), or
 * ENABLE_VIRTUAL_TERMINAL_INPUT, where the program wants the sequences; a cut-off character waits for its rest */
void take_pending_text(bool line)
{
    const size_t end = pending.size() - tt_mb_tail(65001, pending.data(), pending.size());
    const int wn = end ? tt_utf8_to_utf16(pending.data(), (int)end, nullptr, 0) : 0;
    std::vector<WCHAR> w((size_t)(wn > 0 ? wn : 0));
    if (wn > 0) tt_utf8_to_utf16(pending.data(), (int)end, w.data(), wn);
    for (WCHAR c : w) q_push_back(char_record(line && c == '\n' ? (WCHAR)'\r' : c, line ? SHOWN : 0));
    pending.erase(0, end);
}
bool vt_input() { return !is_pcon() && (tt_console_input_mode() & ENABLE_VIRTUAL_TERMINAL_INPUT); }
void take_pending(bool line, bool flush)
{
    if (pending.empty()) return;
    if (line || vt_input()) take_pending_text(line);
    else parse_pending(flush);
}
static bool try_str_append(std::string &dst, const char *src, size_t n) noexcept
{
    size_t need = 0;
    if (!n) return true;
    if (!tt::checked_add(dst.size(), n, &need) || !tt::try_str_reserve(dst, need)) return false;
    dst.append(src, n);
    return true;
}
/* a line, or its beginning, that was typed ahead and is read as keys: the terminal edited and echoed it (bug: shown twice) */
void take_shown(const char *b, size_t n)
{
    if (!n) return;
    const WORD prev_pad = push_pad;
    push_pad = SHOWN;
    if (try_str_append(pending, b, n)) {
        if (vt_input()) take_pending_text(true);
        else parse_pending(true);
    }
    push_pad = prev_pad;
}
std::string answer_rest;                       /* the beginning of an answer, whose rest did not come yet */
/* takes late answers of the terminal out of what came (tt_tty_asked). shown: the bytes at the beginning that the terminal edited
 * and echoed; the number of them that is left. qlock held */
size_t drop_answers(std::string &s, size_t shown)
{
    if (s.empty()) return 0;
    if (!answer_rest.empty()) {
        size_t need = 0;
        if (tt::checked_add(s.size(), answer_rest.size(), &need) && tt::try_str_reserve(s, need)) {
            s.insert(0, answer_rest);
            if (shown) shown += answer_rest.size();
        }
        answer_rest.clear();
    }
    int x, y;
    for (size_t before = s.size(), at; (at = tt_tty_answer(s, &x, &y)) != std::string::npos; before = s.size())
        if (at < shown) shown -= before - s.size();
    const size_t e = tt_tty_owes() ? s.rfind("\033[") : std::string::npos;
    /* (only with a digit: Alt+[ is a key of its own; bug: it came with the next one) */
    if (e != std::string::npos && e + 2 < s.size() && s.find_first_not_of("0123456789;", e + 2) == std::string::npos) {
        if (tt::try_str_reserve(answer_rest, s.size() - e)) answer_rest.assign(s, e);
        s.erase(e);
    }
    return shown < s.size() ? shown : s.size();
}
}   /* namespace */
/* console_output.cpp: what was typed while it asked for the cursor position. It read that in raw mode: keys, which a line read
 * edits and shows (bug: Backspace was a character of the line, and nothing was shown) */
void tt_console_input_unread(const char *bytes, size_t n)
{
    std::string s;
    if (n) {
        if (!tt::try_str_reserve(s, n)) return;
        s.assign(bytes, n);
    }
    tt::SysvScopedLock l(qlock);                   /* no QueueLock: its end waits for show_lock, whose holder may wait for the caller's lock (bug: deadlock) */
    const size_t shown = drop_answers(s, n - tt_tty_took(bytes, n, false));
    take_shown(s.data(), shown);
    if (shown < s.size()) (void)try_str_append(pending, s.data() + shown, s.size() - shown);
    take_pending(false, false);
    publish_locked();
    if (wake_due) watch_kick();                /* the watcher wakes them */
}
void tt_console_input_signal(void)             /* async-signal-safe */
{
    int saved = errno;
    resized = 1;                               /* (also after SIGCONT: no SIGWINCH came in the background) */
    tt_console_output_winch();
    int fd = __atomic_load_n(&wake_efd, __ATOMIC_ACQUIRE);
    if (fd >= 0) efd_signal(fd);
    watch_kick();
    errno = saved;
}
namespace {
void on_winch(int, siginfo_t *, void *) { tt_console_input_signal(); }
void install_winch_only()
{
    static bool done;
    if (__atomic_exchange_n(&done, true, __ATOMIC_RELAXED)) return;
    struct sigaction sa = {};
    sa.sa_sigaction = tt_sig_entry<on_winch>;
    sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
    sigaction(SIGWINCH, &sa, nullptr);
}
void ensure_winch()
{
    install_winch_only();
    tt_tty_signals();                          /* fg: a wait that left the terminal alone in the background may read it now */
}
void window_event_if_resized()
{
    if (!resized) return;
    resized = 0;
    if (!(tt_console_input_mode() & ENABLE_WINDOW_INPUT)) return;
    struct winsize ws = {};
    { tt::KeepErrno ke; if (ioctl(1, TIOCGWINSZ, &ws) || !ws.ws_col) return; }
    INPUT_RECORD_ r = {};
    r.EventType = WINDOW_BUFFER_SIZE_EVENT;
    r.Event.Size.X = (short)ws.ws_col; r.Event.Size.Y = (short)ws.ws_row;
    q_push_back(r);
}
/* this process's one use of the terminal: a read, watch_main or console_output.cpp's query_cursor */
bool fd0_busy = false;
tt_thread *fd0_thread;                         /* the program's thread that reads it */
bool reads_keys = false;                       /* the program asked for keys once (tt_tty_claim: a wait behind a pipe) */
bool fd0_watch = false;                        /* it is watch_main, which gives way to a program's read */
/* A read that waits. What arrives goes to the oldest one that can use it, before the call that brought it returns, as conhost
 * does it inside WriteConsoleInput: a later read, or a look at the queue, never gets in first (sweep133/135 con.waiting_in_*). */
struct Read {
    bool line = false;                         /* a line, which the terminal edits */
    bool text = false;                         /* ReadFile, ReadConsole */
    bool ended = false;                        /* the terminal hung up */
    bool done = false;
    bool linked = false;                       /* currently in readers (qlock) */
    bool waiting = false;                      /* counted in readers_waiting (qlock) */
    bool owns_fd0 = false;                     /* holds fd0_busy for this thread (qlock) */
    int refs = 1;                              /* qlock: 1 (waiter/undo) + 1 while linked */
    int efd = -1;                              /* done, or it is this thread's turn to read the terminal */
    tt_sio_on *sio = nullptr;                  /* heap-owned CancelIoEx registration (survives SetThreadContext) */
    Read *prev = nullptr, *next = nullptr;     /* qlock: intrusive readers list (oldest first) */
    Read *next_retired = nullptr;              /* qlock: retired_reads intrusive list */
    tt_thread *const thread = tt_current();
    tt_object *obj = nullptr;                  /* the handle's: CancelIoEx */
    virtual ~Read() = default;
    virtual bool attempt() = 0;                /* takes its data; false: it has to wait. qlock held */
};
Read *readers_head = nullptr, *readers_tail = nullptr;   /* qlock; the oldest first */
void readers_push_back(Read *r)
{
    r->prev = readers_tail;
    r->next = nullptr;
    if (readers_tail) readers_tail->next = r;
    else readers_head = r;
    readers_tail = r;
    r->linked = true;
}
void readers_unlink(Read *r)
{
    if (!r->linked) return;
    if (r->prev) r->prev->next = r->next;
    else readers_head = r->next;
    if (r->next) r->next->prev = r->prev;
    else readers_tail = r->prev;
    r->prev = r->next = nullptr;
    r->linked = false;
}
void serve_readers()
{
    for (Read *r = readers_head; r;) {
        if (!r->attempt()) { r = r->next; continue; }
        Read *nxt = r->next;
        /* only a TextRead leaving line_rem/mb_rem can satisfy an older reader that already returned false */
        bool restart = (r->prev != nullptr) && r->text && (!line_rem.empty() || !mb_rem.empty());
        r->done = true;
        if (r->efd >= 0) efd_signal(r->efd);
        readers_unlink(r);
        if (--r->refs == 0) delete r;
        r = restart ? readers_head : nxt;
    }
}
void repush_retired_reads(void *p)
{
    Read *list = static_cast<Read *>(p);
    if (!list) return;
    Read *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(qlock);
        tail->next_retired = retired_reads;
        __atomic_store_n(&retired_reads, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_console_reads_drain_hook);
}
void drain_retired_reads()
{
    if (__builtin_expect(!__atomic_load_n(&retired_reads, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_console_reads_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_reads, /*at_end=*/true);
    Read *list = nullptr;
    {
        tt::SysvScopedLock l(qlock);
        list = retired_reads;
        __atomic_store_n(&retired_reads, (Read *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        Read *r = list;
        {
            tt::NoStop ns;
            list = r->next_retired;
            repush.held(list);
            r->next_retired = nullptr;
        }
        if (r->sio) {
            tt_sio_on_unlink(r->sio);
            delete r->sio;
            r->sio = nullptr;
        }
        delete r;
    }
    repush.end();
}
void read_sio_undo(void *p)
{
    Read *r = (Read *)p;
    if (!r) return;
    tt_sio_on *s = nullptr;
    {
        tt::SysvScopedLock l(qlock);
        s = r->sio;
        r->sio = nullptr;
    }
    if (s) {
        tt_sio_on_unlink(s);
        delete s;
    }
}
void pass_on();
void read_undo(void *p)
{
    Read *r = (Read *)p;
    if (!r) return;
    tt::PlainLock l(qlock);
    if (r->linked) {
        readers_unlink(r);
        r->refs--;
    }
    if (r->waiting) {
        r->waiting = false;
        __atomic_sub_fetch(&readers_waiting, 1u, __ATOMIC_SEQ_CST);
    }
    if (r->efd >= 0) {
        close(r->efd);
        r->efd = -1;
    }
    if (r->owns_fd0 && fd0_busy && fd0_thread == r->thread) {
        tt_tty_claim(TT_TTY_NONE);
        fd0_busy = false;
        fd0_watch = false;
        fd0_thread = nullptr;
    }
    r->owns_fd0 = false;
    if (--r->refs == 0) {
        /* Defer tt_sio_on unlink+delete and heap delete off at_end=true / TerminateThread. */
        r->next_retired = retired_reads;
        __atomic_store_n(&retired_reads, r, __ATOMIC_RELEASE);
        tt_retire_drain_mark(&g_console_reads_drain_hook);
    }
    if (!fd0_busy) {
        if (readers_head) efd_signal(readers_head->efd);
        else if (any_waited()) watch_kick();
    }
}
/* nobody reads the terminal now: the oldest read does, or the thread for waits. qlock held */
void pass_on()
{
    if (fd0_busy) return;
    if (readers_head) efd_signal(readers_head->efd);
    else if (q_empty() && any_waited()) watch_kick();
}
constexpr short GONE = POLLHUP | POLLERR | POLLNVAL;   /* the terminal was closed: the end of the input, which no wait may miss */
short polled(int fd) { short rev = 0; return tt_poll_fd_eintr(fd, POLLIN, 0, &rev) > 0 ? rev : (short)0; }
bool input_there(int fd) { return polled(fd) & POLLIN; }
/* Moves what the terminal has to the queue. A read r waits for it, or for r->efd; without r it is only a look. Called and
 * returns with qlock held, not across the wait; only the one thread that claims fd0_busy reads fd 0. false:
 * CancelSynchronousIo or CancelIoEx ended the wait */
bool pump_locked(Read *r, bool there = false)   /* there: tt_tty_look said so already */
{
    const int wake = get_wake_fd();
    ensure_winch();
    /* the rest of a line whose beginning is here already: the terminal cannot edit that any more (bug: Backspace was lost). While an
     * answer is due the console edits too: the terminal would show the answer as typed */
    const bool line = r && r->line && line_cur.empty() && !tt_tty_owes();
    window_event_if_resized();
    take_pending(line, true);
    if (r && !q_empty()) return true;
    const bool pcon = is_pcon(), drive = !fd0_busy;
    const int rfd = pcon ? tt_pcon_in_fd() : 0;
    if (!r && !pcon && !headless() && !(drive && (there || tt_tty_look()))) return true;   /* (most looks find nothing) */
    /* a background process leaves the keys to the shell; a read of text stops it (SIGTTIN), as any program's */
    const bool fg = pcon || headless() || !r || tt_tty_fg() || (polled(0) & GONE);
    const bool term = drive && !(r && r->ended) && (pcon || (!headless() && (fg || r->text)));
    if (!term && !r) return true;
    if (r && fd0_busy && fd0_watch) watch_kick();   /* (it passes the terminal on) */
    if (drive) { fd0_busy = true; fd0_watch = false; fd0_thread = r ? r->thread : nullptr; if (r) r->owns_fd0 = true; }
    const bool is_tty = term && !pcon && fg && tt_tty_claim(line ? TT_TTY_LINE : TT_TTY_KEYS);
    pthread_mutex_unlock(&qlock);
    flush_echo();

    struct pollfd pf[3];
    nfds_t nfds = 0;
    if (term) pf[nfds++] = { rfd, POLLIN, 0 };
    if (r) pf[nfds++] = { r->efd, POLLIN, 0 };
    if (r && drive) pf[nfds++] = { wake, POLLIN, 0 };
    tt::SyncIo sio(r != nullptr);
    const int pr = sio.poll(pf, nfds, r ? -1 : 0);
    const bool cancelled = pr < 0 && errno == ECANCELED;
    std::string chunk;
    bool ended = false;
    size_t shown = 0;                          /* bytes that the terminal edited and echoed; the others were typed in raw mode */
    if (term && pr > 0) {
        ssize_t n = -1;
        bool failed = false;                   /* EIO: in the background, and no shell is there that could continue the process */
        if (pf[0].revents & POLLIN) {
            char buf[2048];   /* (a line of a terminal is never longer) */
            for (;;) {
                bool rest;                     /* (of a message) */
                n = tt_pipe_raw_read(rfd, buf, sizeof buf, &rest);
                if (n < 0 && errno == EINTR) continue;
                failed = n < 0 && errno != EAGAIN;
                if (n <= 0) break;
                if (!try_str_append(chunk, buf, (size_t)n)) break;
                if (!rest && ((!pcon && (!is_tty || line)) || !input_there(rfd))) break;
            }
        }
        /* Ctrl+D typed before the read, which made the end of the input of it. A console has no such key: it is character 4
         * (sweep165 console.line_read.*). shortcut: without it after other characters of the line, or before a Peek; the terminal does not tell */
        const bool ctrl_d = n == 0 && is_tty && line && !(polled(rfd) & GONE);
        if (ctrl_d) chunk = "\x04";
        shown = ctrl_d ? 0 : is_tty && !chunk.empty() ? chunk.size() - tt_tty_took(chunk.data(), chunk.size(), line) : line ? chunk.size() : 0;
        ended = chunk.empty() && (failed || (n == 0 && (!is_tty || line)) || (pf[0].revents & GONE));
        if (ended && r && !pcon && (pf[0].revents & GONE)) tt_ctrl_terminal_closed();
    }

    pthread_mutex_lock(&qlock);
    if (r && r->efd >= 0) efd_drain(r->efd);
    if (r && drive && pr > 0 && (pf[nfds - 1].revents & POLLIN)) efd_drain(wake);
    if (!pcon) shown = drop_answers(chunk, shown);
    if (line) (void)try_str_append(pending, chunk.data(), shown);
    else { take_shown(chunk.data(), shown); if (shown < chunk.size()) (void)try_str_append(pending, chunk.data() + shown, chunk.size() - shown); }
    if (term) __atomic_store_n(&ready, 0u, __ATOMIC_SEQ_CST);
    if (pcon) parse_pending(false);
    const bool need_esc_wait = !line && (pcon ? pcon_has_incomplete_esc(pending) : (pending.size() == 1 && pending[0] == 0x1B));
    if (need_esc_wait && term && !cancelled) {                             /* ESC/CSI: flush unless more bytes follow within 30 ms */
        pthread_mutex_unlock(&qlock);
        short erev = 0;
        int ep = tt_poll_fd_eintr(rfd, POLLIN, 30, &erev);
        char buf[64];
        ssize_t n = 0;
        std::string more;
        if (ep > 0 && (erev & POLLIN)) {
            bool rest = true;
            while (rest) {
                do { n = tt_pipe_raw_read(rfd, buf, sizeof buf, &rest); } while (n < 0 && errno == EINTR);
                if (n > 0 && !try_str_append(more, buf, (size_t)n)) break;
            }
        }
        pthread_mutex_lock(&qlock);
        (void)try_str_append(pending, more.data(), more.size());
        if (n > 0 && !pcon) drop_answers(pending, 0);
    }
    if (!cancelled) take_pending(line, true);
    if (line && shown < chunk.size() && try_str_append(pending, chunk.data() + shown, chunk.size() - shown)) take_pending(false, true);
    window_event_if_resized();
    if (is_tty) tt_tty_claim(TT_TTY_NONE);
    if (drive) { fd0_busy = fd0_watch = false; fd0_thread = nullptr; if (r) r->owns_fd0 = false; }
    if (r && ended) r->ended = true;
    if (!r) {
        serve_readers();
        pass_on();
    }
    return !cancelled;
}
/* r's data, waiting for it. qlock held (not across the wait). false: *err */
bool read_wait(Read *r, tt::UnwindUndo &undo, tt::UnwindUndo &sio_undo, DWORD *err)
{
    if (!r->text) reads_keys = true;
    if (r->attempt()) return true;
    r->sio = new (std::nothrow) tt_sio_on(r->obj);
    if (!r->sio) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    sio_undo.held(r);
    r->efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (r->efd < 0) {
        sio_undo.held(nullptr);
        tt_sio_on *s = r->sio;
        r->sio = nullptr;
        delete s;
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    /* on purpose: CloseHandle does not wait for this read (sweep148 con2.cancelled_line_read.CloseHandle.ReadConsoleW hangs) */
    r->waiting = true;
    r->refs = 2;   /* 1 for readers + 1 for waiter/undo */
    readers_push_back(r);
    __atomic_add_fetch(&readers_waiting, 1u, __ATOMIC_SEQ_CST);
    undo.held(r);
    inq_watch_kick();
    while (!r->done && pump_locked(r)) serve_readers();
    if (r->waiting) {
        r->waiting = false;
        __atomic_sub_fetch(&readers_waiting, 1u, __ATOMIC_SEQ_CST);
    }
    if (r->efd >= 0) {
        close(r->efd);
        r->efd = -1;
    }
    if (r->linked) {
        readers_unlink(r);
        r->refs--;
    }
    sio_undo.held(nullptr);
    tt_sio_on *s = r->sio;
    r->sio = nullptr;
    delete s;
    undo.held(nullptr);
    if (!r->done) *err = 995 /* ERROR_OPERATION_ABORTED */;
    pass_on();
    return r->done;
}
/* Is there input for a wait: in the queue, or in the terminal, where it stays: another process of the console may be the one
 * that reads it (bug: a parent that waited for its child and stdin took the child's input). qlock held */
bool look_for_wait()
{
    window_event_if_resized();
    take_pending(false, true);
    bool there = false;
    const bool pcon = is_pcon();
    if (q_empty() && (!fd0_busy || fd0_watch) && !headless()) {
        there = pcon ? input_there(tt_pcon_in_fd()) : tt_tty_look();
        if (there && !pcon && !fd0_busy && !(polled(0) & GONE) && tt_tty_owes() && !tt_tty_others()) {   /* perhaps only the answer: this once it is read here */
            pump_locked(nullptr, true);
            there = false;
        }
    }
    __atomic_store_n(&ready, (uint32_t)there, __ATOMIC_SEQ_CST);
    return there || !q_empty();
}
/* watches shm->inq.seq for records written by another process sharing the console */
void *inq_watch_main(void *)
{
    uint32_t last_seq = 0, last_gen = 0;
    bool have_seq = false;
    for (;;) {
        if (!any_waited() && !__atomic_load_n(&readers_waiting, __ATOMIC_ACQUIRE)) {
            __atomic_store_n(&inq_watch_arm, 0u, __ATOMIC_SEQ_CST);
            if (!any_waited() && !__atomic_load_n(&readers_waiting, __ATOMIC_ACQUIRE))
                syscall(SYS_futex, &inq_watch_arm, FUTEX_WAIT_PRIVATE, 0u, nullptr, nullptr, 0);
            have_seq = false;
            continue;
        }
        tt_console_sess *cs = tt_console_sess_current();
        tt_console_shm *s = cs ? cs->shm : nullptr;
        if (!s) {
            if (cs) tt_console_sess_release(cs);
            const struct timespec ts = { 0, 20000000 };
            nanosleep(&ts, nullptr);
            continue;
        }
        const uint32_t gen = __atomic_load_n(&inq_watch_gen, __ATOMIC_ACQUIRE);
        const uint32_t seq = __atomic_load_n(&s->inq.seq, __ATOMIC_ACQUIRE);
        const uint32_t cnt = __atomic_load_n(&s->inq.count, __ATOMIC_ACQUIRE);
        if (cnt && (!have_seq || seq != last_seq || gen != last_gen)) {
            tt_console_sess_release(cs);
            last_seq = seq; last_gen = gen; have_seq = true;
            QueueLock l;
            serve_readers();
            publish_locked();
            continue;
        }
        last_seq = seq; last_gen = gen; have_seq = true;
        __atomic_fetch_add(&s->inq.waiters, 1u, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&s->inq.seq, __ATOMIC_ACQUIRE) == seq &&
            __atomic_load_n(&inq_watch_gen, __ATOMIC_ACQUIRE) == gen &&
            (any_waited() || __atomic_load_n(&readers_waiting, __ATOMIC_ACQUIRE))) {
            const struct timespec ts = { 0, 100000000 };
            syscall(SYS_futex, &s->inq.seq, FUTEX_WAIT, seq, &ts, nullptr, 0);
        }
        __atomic_fetch_sub(&s->inq.waiters, 1u, __ATOMIC_SEQ_CST);
        tt_console_sess_release(cs);
    }
    return nullptr;
}
/* looks at the terminal for threads in a wait on the console's input. It reads nothing */
void *watch_main(void *)
{
    for (;;) {
        efd_drain(watch_efd);
        struct pollfd pf[2] = { { watch_efd, POLLIN, 0 }, { 0, POLLIN, 0 } };
        bool look = false;
        int ms = -1;
        {
            QueueLock l;
            if (any_waited() && !readers_head && !fd0_busy) {
                if (look_for_wait()) {         /* (or it came just before the wait began) */
                    if (!q_empty()) publish_locked();   /* (it kicks this thread for an empty one: no pause below) */
                    wake_due = true;
                    if (q_empty()) ms = 100;   /* another process may take it while a wait for all objects goes on */
                } else if (is_pcon() || (!headless() && tt_tty_fg())) {
                    look = true;
                    if (is_pcon()) pf[1].fd = tt_pcon_in_fd();
                    fd0_busy = fd0_watch = true;
                    const bool keys = reads_keys || !(tt_console_input_mode() & ENABLE_LINE_INPUT);
                    tt_tty_claim(keys ? TT_TTY_WATCH_KEYS : TT_TTY_WATCH);
                    /* a terminal that edits (tt_tty_edits) tells of a line only when it is finished.
                     * 1000: another process may change the console's mode.
                     * shortcut: Backspace does not take back what was typed before a look; a mode of its own would, for the price of that */
                    if (!is_pcon()) ms = tt_tty_edits(keys) ? 50 : 1000;
                }
            }
        }
        if (tt_poll_eintr(pf, look ? 2 : 1, ms) < 0 || !look) continue;
        bool theirs;
        {
            QueueLock l;
            theirs = pf[1].revents && !(pf[1].revents & GONE) && tt_tty_others();
            if (pf[1].revents && !theirs && ((pf[1].revents & GONE) || is_pcon() || !tt_tty_owes())) {   /* (else look_for_wait reads it) */
                __atomic_store_n(&ready, 1u, __ATOMIC_SEQ_CST);
                wake_due = true;
            }
            tt_tty_claim(TT_TTY_NONE);
            fd0_busy = fd0_watch = false;
            if (readers_head) pass_on();
        }
        if (theirs) tt_poll_fd_eintr(watch_efd, POLLIN, 20);   /* another process reads what came */
    }
    return nullptr;
}

/* io: a read of console input (ReadConsole, ReadConsoleInput), which fails on other handles as tt_console_io_error says */
bool input_handle(HANDLE h, bool io = false, tt_object **obj = nullptr)   /* *obj: a reference, when it succeeds */
{
    if (tt_console_kind_ref(h, obj) == 'i') return true;
    if (obj && *obj) { tt_object_release(*obj); *obj = nullptr; }
    tt_set_last_error(io ? tt_console_io_error(h, ERROR_INVALID_PARAMETER) : ERROR_INVALID_HANDLE);
    return false;
}
/* the character(s) in a code page; half a surrogate pair is the replacement character */
std::string to_bytes(unsigned cp, const WCHAR *w, int n)
{
    if (cp == 65001 && n == 1 && w[0] >= 0xD800 && w[0] <= 0xDFFF) return "\xEF\xBF\xBD";
    std::string s;
    char b[8];
    for (int i = 0, step = cp == 65001 || cp == 54936 /* GB18030 */ ? n : 1; i < n; i += step) {
        const int k = tt_utf16_to_mb(cp, w + i, step, b, sizeof b);
        if (k > 0) s.append(b, (size_t)k);
    }
    return s;
}
/* a record for an A function: one for each byte of its character in the input code page */
bool append_ansi(std::vector<INPUT_RECORD_> &out, INPUT_RECORD_ r)
{
    if (r.EventType != KEY_EVENT) {
        if (!tt::try_vec_grow(out, out.size() + 1)) return false;
        out.push_back(r);
        return true;
    }
    const WCHAR c = r.Event.Key.uChar.UnicodeChar;
    const std::string bytes = c < 0x80 ? std::string(1, (char)c) : to_bytes(tt_console_cp(false), &c, 1);
    if (!tt::try_vec_grow(out, out.size() + bytes.size())) return false;
    for (char b : bytes) {
        r.Event.Key.uChar.UnicodeChar = 0;
        r.Event.Key.uChar.AsciiChar = b;
        out.push_back(r);
    }
    return true;
}
/* records read: a few without an allocation */
struct Records {
    INPUT_RECORD_ few[8];
    std::vector<INPUT_RECORD_> many;
    size_t n = 0;
    const INPUT_RECORD_ *data() const { return many.empty() ? few : many.data(); }
};
/* n records from the queue; with `ansi` the other bytes of a removed character wait in ansi_rem */
void take_events(Records &out, DWORD n, bool remove, bool ansi)
{
    size_t taken = 0;
    {
        SessRef sr;
        tt_console_shm *s = sr.shm();
        bool drained_only = false;
        {
            InqLock il(s ? &s->inq : nullptr);
            if (s && inq_drain_overflow_locked(s)) drained_only = true;
            auto sz = [&]() -> size_t { return s ? (s->inq.count + priv_queue.size()) : priv_queue.size(); };
            auto get_at = [&](size_t idx) -> INPUT_RECORD_ {
                if (!s) return priv_queue[idx];
                if (idx >= s->inq.count) return priv_queue[idx - s->inq.count];
                INPUT_RECORD_ r;
                memcpy(&r, &s->inq.recs[(s->inq.head + idx) % TT_CONSOLE_SHM_INQ_CAP], sizeof r);
                return r;
            };
            const size_t avail = sz();
            if (ansi) {
                const auto &src = (remove || ansi_peek.empty()) ? ansi_rem : ansi_peek;
                std::vector<INPUT_RECORD_> a;
                bool ok = true;
                if (!src.empty()) {
                    if (!tt::try_vec_grow(a, src.size())) ok = false;
                    else a.assign(src.begin(), src.end());
                }
                if (ok) {
                    while (a.size() < n && taken < avail) {
                        if (!append_ansi(a, get_at(taken))) break;
                        taken++;
                    }
                    out.n = a.size() < n ? a.size() : n;
                    if (out.n <= sizeof out.few / sizeof *out.few) {
                        for (size_t i = 0; i < out.n; i++) out.few[i] = a[i];
                    } else if (tt::try_vec_grow(out.many, out.n)) {
                        out.many.assign(a.begin(), a.begin() + (ptrdiff_t)out.n);
                    } else {
                        out.n = sizeof out.few / sizeof *out.few;
                        for (size_t i = 0; i < out.n; i++) out.few[i] = a[i];
                    }
                    if (remove || taken) {
                        auto &dst = remove ? ansi_rem : ansi_peek;
                        size_t rem_n = a.size() - out.n;
                        if (!rem_n) {
                            dst.clear();
                        } else if (tt::try_deque_push_n_ok(dst, rem_n)) {
                            dst.clear();
                            dst.assign(a.begin() + (ptrdiff_t)out.n, a.end());
                        }
                    }
                } else {
                    out.n = 0;
                }
            } else {
                out.n = taken = avail < n ? avail : n;
                if (taken > sizeof out.few / sizeof *out.few) {
                    if (tt::try_vec_grow(out.many, taken)) {
                        out.many.resize(taken);
                        for (size_t i = 0; i < taken; i++) out.many[i] = get_at(i);
                    } else {
                        out.n = taken = sizeof out.few / sizeof *out.few;
                        for (size_t i = 0; i < taken; i++) out.few[i] = get_at(i);
                    }
                } else {
                    for (size_t i = 0; i < taken; i++) out.few[i] = get_at(i);
                }
            }
            for (INPUT_RECORD_ *p = out.many.empty() ? out.few : out.many.data(), *e = p + out.n; p < e; p++) p->pad = 0;
            if (remove || !ansi) ansi_peek.clear();
            if (remove && taken) {
                if (s) {
                    size_t from_shm = taken < s->inq.count ? taken : s->inq.count;
                    size_t from_priv = taken - from_shm;
                    s->inq.head = (s->inq.head + (uint32_t)from_shm) % (uint32_t)TT_CONSOLE_SHM_INQ_CAP;
                    __atomic_store_n(&s->inq.count, s->inq.count - (uint32_t)from_shm, __ATOMIC_RELEASE);
                    if (from_priv) priv_queue.erase(priv_queue.begin(), priv_queue.begin() + (ptrdiff_t)from_priv);
                    inq_drain_overflow_locked(s);
                    inq_sync_locked(s);
                    drained_only = false;
                } else {
                    priv_queue.erase(priv_queue.begin(), priv_queue.begin() + (ptrdiff_t)taken);
                }
            } else if (s && drained_only) {
                inq_sync_locked(s);
            }
        }
        if (s && drained_only) inq_wake(s);
    }
    publish_locked();
}
struct EventRead : Read {                      /* ReadConsoleInput */
    Records out;
    const DWORD n;
    const bool ansi;
    EventRead(DWORD count, bool a) : n(count), ansi(a) {}
    bool attempt() override
    {
        if (q_empty() && (!ansi || ansi_rem.empty())) return ended;   /* (the terminal is closed) */
        take_events(out, n, true, ansi);
        return true;
    }
};
BOOL read_events(HANDLE h, INPUT_RECORD_ *buf, DWORD n, DWORD *got, bool remove, bool ansi)
{
    tt_object *obj = nullptr;
    const bool bad = n && ((size_t)n > SIZE_MAX / sizeof *buf || !tt_mem_writable(buf, (size_t)n * sizeof *buf));
    tt::RetireObjPin o;
    bool ok = false;
    {
        tt::NoStop ns;
        ok = input_handle(h, remove, remove ? &obj : nullptr);
        if (ok && obj) o.take_locked(obj);
    }
    if (!ok) {
        if (!remove && !h && bad) tt_set_last_error(ERROR_NOACCESS);   /* (sweep148 con3.PeekConsoleInputW.null_handle.*; ReadConsoleInputW: 6) */
        return tt_console_report(got, 0, FALSE);
    }
    Records out;
    DWORD err = 0;
    {
        if (!n) {}                             /* (success with a null buffer too: sweep118 296-302) */
        else if (bad) err = ERROR_NOACCESS;
        else {
            tt::UnwindUndo r_undo(nullptr, read_undo, true);
            tt::UnwindUndo sio_undo(nullptr, read_sio_undo, /*at_end=*/false);
            QueueLock l;
            if (remove) {
                auto *r = new (std::nothrow) EventRead(n, ansi);
                if (!r) { err = ERROR_NOT_ENOUGH_MEMORY; }
                else {
                    r->obj = obj;
                    if (read_wait(r, r_undo, sio_undo, &err) && !r->out.n) err = ERROR_INVALID_HANDLE;   /* the terminal was closed: as in every later call (bug: it waited for ever) */
                    out = std::move(r->out);
                    delete r;
                }
            } else {
                reads_keys = true;
                pump_locked(nullptr);
                take_events(out, n, false, ansi);
            }
        }
        o.reset();                             /* (gone before a bad pointer raises) */
    }
    if (err) { tt_set_last_error(err); return tt_console_report(got, 0, FALSE); }
    if (out.n && !tt_poke_copy(buf, out.data(), out.n * sizeof *buf)) {
        tt_set_last_error(ERROR_NOACCESS);
        return tt_console_report(got, 0, FALSE);
    }
    return tt_console_report(got, (DWORD)out.n, TRUE);
}

} // namespace

static WINAPI BOOL tt_ReadConsoleInputW(HANDLE h, INPUT_RECORD_ *b, DWORD n, DWORD *got) { return read_events(h, b, n, got, true, false); }
static WINAPI BOOL tt_ReadConsoleInputA(HANDLE h, INPUT_RECORD_ *b, DWORD n, DWORD *got) { return read_events(h, b, n, got, true, true); }
static WINAPI BOOL tt_PeekConsoleInputW(HANDLE h, INPUT_RECORD_ *b, DWORD n, DWORD *got) { return read_events(h, b, n, got, false, false); }
static WINAPI BOOL tt_PeekConsoleInputA(HANDLE h, INPUT_RECORD_ *b, DWORD n, DWORD *got) { return read_events(h, b, n, got, false, true); }
static WINAPI BOOL tt_GetNumberOfConsoleInputEvents(HANDLE h, DWORD *n)
{
    if (!input_handle(h)) return FALSE;
    DWORD cnt = 0;
    {
        QueueLock l;
        reads_keys = true;
        pump_locked(nullptr);
        publish_locked();
        cnt = (DWORD)q_size();
    }
    return tt_console_report(n, cnt, TRUE);
}
/* qlock held */
static void forget_input()
{
    q_clear(); line_rem.clear(); mb_rem.clear(); ansi_rem.clear(); ansi_peek.clear(); pending.clear();
    __atomic_store_n(&ready, 0u, __ATOMIC_SEQ_CST);
}
static WINAPI BOOL tt_FlushConsoleInputBuffer(HANDLE h)
{
    if (!input_handle(h)) return FALSE;
    QueueLock l;
    if (tt_tty_owes() && tt_tty_fg()) pump_locked(nullptr, true);   /* an answer that is thrown away has come (bug: the program's own one was taken for it) */
    forget_input();
    if (!is_pcon() && !headless() && tt_tty_fg()) { tcflush(0, TCIFLUSH); tt_tty_took(nullptr, 0, false); }
    publish_locked();
    return TRUE;
}
/* ENABLE_VIRTUAL_TERMINAL_INPUT: conhost turns a key written to the input into the characters of its xterm sequence
 * (TerminalInput::HandleKey), each a key-down without a virtual key; key-ups go (libuv tty_duplicate_vt100_fn_key_winvt).
 * qlock held. */
static void push_vt_key(const KEY_EVENT_RECORD_ &k)
{
    if (!k.bKeyDown) return;
    DWORD st = k.dwControlKeyState;
    bool alt = st & (LEFT_ALT | RIGHT_ALT), ctrl = st & (LEFT_CTRL | RIGHT_CTRL);
    int m = 1 + ((st & SHIFT) ? 1 : 0) + (alt ? 2 : 0) + (ctrl ? 4 : 0);   /* xterm modifier parameter */
    char seq[16] = "";
    WCHAR c = k.uChar.UnicodeChar;
    if (!c) {
        static const struct { WORD vk; char fin; BYTE n; } keys[] = {
            { 0x26, 'A', 0 }, { 0x28, 'B', 0 }, { 0x27, 'C', 0 }, { 0x25, 'D', 0 }, { 0x24, 'H', 0 }, { 0x23, 'F', 0 },
            { 0x70, 'P', 1 }, { 0x71, 'Q', 1 }, { 0x72, 'R', 1 }, { 0x73, 'S', 1 },   /* F1-F4: SS3 without modifiers */
            { 0x2D, '~', 2 }, { 0x2E, '~', 3 }, { 0x21, '~', 5 }, { 0x22, '~', 6 }, { 0x74, '~', 15 }, { 0x75, '~', 17 },
            { 0x76, '~', 18 }, { 0x77, '~', 19 }, { 0x78, '~', 20 }, { 0x79, '~', 21 }, { 0x7A, '~', 23 }, { 0x7B, '~', 24 } };
        for (const auto &e : keys) {
            if (e.vk != k.wVirtualKeyCode) continue;
            if (e.fin == '~') snprintf(seq, sizeof seq, m > 1 ? "\x1b[%d;%d~" : "\x1b[%d~", e.n, m);
            else if (m > 1) snprintf(seq, sizeof seq, "\x1b[1;%d%c", m, e.fin);
            else snprintf(seq, sizeof seq, e.n ? "\x1bO%c" : "\x1b[%c", e.fin);
            break;
        }
        for (const char *p = seq; *p; p++) push_char((WCHAR)*p);
        return;
    }
    if (alt && !ctrl) push_char(0x1B);   /* Alt+key: ESC first (Ctrl+Alt is AltGr) */
    push_char(c);
}
static BOOL write_events(HANDLE h, const INPUT_RECORD_ *b, DWORD n, DWORD *done, bool ansi)
{
    const bool bad = n && ((size_t)n > SIZE_MAX / sizeof *b || !tt_mem_readable(b, (size_t)n * sizeof *b));
    if (!input_handle(h) || bad) {
        /* (the records are looked at before a null handle, not before others: Wine kernel32 console.c:1936, 2173 on 10.0.26100) */
        if (bad && (!h || tt_console_kind(h) == 'i')) tt_set_last_error(ERROR_NOACCESS);
        return tt_console_report(done, 0, FALSE);
    }
    std::vector<INPUT_RECORD_> in;
    if (n) {
        if (!tt::try_vec_grow(in, n)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return tt_console_report(done, 0, FALSE);
        }
        in.resize(n);
        if (!tt_peek_copy(in.data(), b, (size_t)n * sizeof *b)) {
            tt_set_last_error(ERROR_NOACCESS);
            return tt_console_report(done, 0, FALSE);
        }
    }
    bool vt = tt_console_input_mode() & ENABLE_VIRTUAL_TERMINAL_INPUT;
    {
        QueueLock l;
        for (DWORD i = 0; i < n; i++) {
            INPUT_RECORD_ r = in[i];
            r.pad = 0;
            if (ansi && r.EventType == KEY_EVENT) { char c = r.Event.Key.uChar.AsciiChar; WCHAR w = (unsigned char)c; if ((unsigned char)c >= 0x80) tt_mb_to_utf16(tt_console_cp(false), &c, 1, &w, 1); r.Event.Key.uChar.UnicodeChar = w; }
            if (vt && r.EventType == KEY_EVENT) push_vt_key(r.Event.Key);
            else if (n == 1 && r.EventType == MOUSE_EVENT) {
                SessRef sr;
                tt_console_shm *s = sr.shm();
                bool coalesced = false, drained = false;
                if (s) {
                    InqLock il(&s->inq);
                    drained = inq_drain_overflow_locked(s);
                    if (!priv_queue.empty()) {
                        if (priv_queue.back().EventType == MOUSE_EVENT) { priv_queue.back() = r; coalesced = true; }
                    } else if (s->inq.count > 0) {
                        uint32_t last = (s->inq.head + s->inq.count - 1u) % (uint32_t)TT_CONSOLE_SHM_INQ_CAP;
                        if (s->inq.recs[last].EventType == MOUSE_EVENT) {
                            memcpy(&s->inq.recs[last], &r, sizeof r);
                            coalesced = true;
                        }
                    }
                    if (drained || coalesced) inq_sync_locked(s);
                } else if (!priv_queue.empty() && priv_queue.back().EventType == MOUSE_EVENT) {
                    priv_queue.back() = r;
                    coalesced = true;
                }
                if (drained || coalesced) inq_wake(s);
                if (!coalesced) q_push_back(r);
            } else q_push_back(r);
        }
        serve_readers();
        publish_locked();
    }
    return tt_console_report(done, n, TRUE);
}
BOOL tt_console_flush_input(HANDLE h) { return tt_FlushConsoleInputBuffer(h); }
static WINAPI BOOL tt_WriteConsoleInputW(HANDLE h, const INPUT_RECORD_ *b, DWORD n, DWORD *done) { return write_events(h, b, n, done, false); }
static WINAPI BOOL tt_WriteConsoleInputA(HANDLE h, const INPUT_RECORD_ *b, DWORD n, DWORD *done) { return write_events(h, b, n, done, true); }
static WINAPI BOOL tt_GetNumberOfConsoleMouseButtons(DWORD *n) { return tt_console_report(n, 3, TRUE); }

namespace {
/* ---- text (ReadFile, ReadConsole). What conhost does, as recorded on Windows 11 (sweep120 conread, sweep133/135 con):
 * a line belongs to the reads until it is used up, whatever the mode is by then; a read without ENABLE_LINE_INPUT takes the
 * characters that are there and waits only for the first; events without a character are dropped by both. ---- */

/* is there a character in the queue? The events before it are dropped. qlock held */
bool next_char()
{
    SessRef sr;
    if (tt_console_shm *s = sr.shm()) {
        bool found = false, drained = false;
        {
            InqLock il(&s->inq);
            bool changed = inq_drain_overflow_locked(s);
            drained = changed;
            while (s->inq.count > 0) {
                INPUT_RECORD_ r;
                memcpy(&r, &s->inq.recs[s->inq.head], sizeof r);
                const KEY_EVENT_RECORD_ &k = r.Event.Key;
                if (r.EventType == KEY_EVENT && k.uChar.UnicodeChar && (k.bKeyDown || k.wVirtualKeyCode == 0x12 /* VK_MENU */)) {
                    found = true;
                    break;
                }
                s->inq.head = (s->inq.head + 1u) % (uint32_t)TT_CONSOLE_SHM_INQ_CAP;
                __atomic_store_n(&s->inq.count, s->inq.count - 1u, __ATOMIC_RELEASE);
                inq_drain_overflow_locked(s);
                changed = true;
            }
            if (changed) inq_sync_locked(s);
        }
        if (drained) inq_wake(s);
        return found;
    }
    for (; !priv_queue.empty(); priv_queue.pop_front()) {
        const KEY_EVENT_RECORD_ &k = priv_queue.front().Event.Key;
        /* (the character of Alt and digits comes with the release of Alt) */
        if (priv_queue.front().EventType == KEY_EVENT && k.uChar.UnicodeChar && (k.bKeyDown || k.wVirtualKeyCode == 0x12 /* VK_MENU */)) return true;
    }
    return false;
}
/* takes it; *shown: the terminal showed it already */
bool pop_char(WCHAR *c, bool *shown, DWORD *state)
{
    SessRef sr;
    if (tt_console_shm *s = sr.shm()) {
        bool found = false, drained = false;
        {
            InqLock il(&s->inq);
            bool changed = inq_drain_overflow_locked(s);
            drained = changed;
            while (s->inq.count > 0) {
                INPUT_RECORD_ r;
                memcpy(&r, &s->inq.recs[s->inq.head], sizeof r);
                KEY_EVENT_RECORD_ &k = r.Event.Key;
                if (r.EventType == KEY_EVENT && k.uChar.UnicodeChar && (k.bKeyDown || k.wVirtualKeyCode == 0x12 /* VK_MENU */)) {
                    *c = k.uChar.UnicodeChar; *shown = r.pad == SHOWN; *state = k.dwControlKeyState;
                    if (k.bKeyDown && k.wRepeatCount > 1) {
                        k.wRepeatCount--;
                        memcpy(&s->inq.recs[s->inq.head], &r, sizeof r);
                    } else {
                        s->inq.head = (s->inq.head + 1u) % (uint32_t)TT_CONSOLE_SHM_INQ_CAP;
                        __atomic_store_n(&s->inq.count, s->inq.count - 1u, __ATOMIC_RELEASE);
                        inq_drain_overflow_locked(s);
                    }
                    changed = true;
                    found = true;
                    break;
                }
                s->inq.head = (s->inq.head + 1u) % (uint32_t)TT_CONSOLE_SHM_INQ_CAP;
                __atomic_store_n(&s->inq.count, s->inq.count - 1u, __ATOMIC_RELEASE);
                inq_drain_overflow_locked(s);
                changed = true;
            }
            if (changed) inq_sync_locked(s);
        }
        if (drained) inq_wake(s);
        return found;
    }
    if (!next_char()) return false;
    INPUT_RECORD_ &r = priv_queue.front();
    KEY_EVENT_RECORD_ &k = r.Event.Key;
    *c = k.uChar.UnicodeChar; *shown = r.pad == SHOWN; *state = k.dwControlKeyState;
    if (k.bKeyDown && k.wRepeatCount > 1) k.wRepeatCount--;
    else priv_queue.pop_front();
    return true;
}
/* what line reads show of characters the terminal did not echo. A read returns, and a waiting thread goes on, when it is out */
std::vector<WCHAR> show;                       /* qlock */
bool showing;                                  /* atomic: show has text, or a thread writes it */
pthread_mutex_t show_lock = PTHREAD_MUTEX_INITIALIZER;   /* the order of the writes; before qlock and console_output's lock */
void flush_echo()
{
    if (!__atomic_load_n(&showing, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(show_lock);
    std::vector<WCHAR> t;
    { tt::SysvScopedLock q(qlock); t.swap(show); }
    tt_console_echo(t.data(), t.size());
    tt::SysvScopedLock q(qlock);
    if (show.empty()) __atomic_store_n(&showing, false, __ATOMIC_RELEASE);
}
struct Wakeup { DWORD mask = 0, state = 0; };   /* CONSOLE_READCONSOLE_CONTROL */
/* moves queued characters to line_cur, a finished line to line_rem. The terminal edits what is typed at it. qlock held */
void collect_line(DWORD mode, Wakeup *wake)
{
    WCHAR c; bool shown; DWORD state;
    auto echo = [&](std::initializer_list<WCHAR> t) {
        if (shown || !(mode & ENABLE_ECHO_INPUT)) return;
        size_t need = 0;
        if (__builtin_add_overflow(show.size(), t.size(), &need) || !tt::try_vec_grow(show, need)) return;
        show.insert(show.end(), t);
        __atomic_store_n(&showing, true, __ATOMIC_RELEASE);
    };
    auto width = [](WCHAR w) { return w < 32 ? 2 : 1; };   /* ^A */
    while (line_rem.empty() && pop_char(&c, &shown, &state)) {
        bool done = false;
        if (c < 32 && (wake->mask & (1u << c))) {
            if (!tt::try_vec_grow(line_cur, line_cur.size() + 1u)) break;
            line_cur.push_back(c);
            wake->state = state;
            done = true;
        } else if (c == '\r') {
            const size_t add = (mode & ENABLE_PROCESSED_INPUT) ? 2u : 1u;
            size_t need = 0;
            if (__builtin_add_overflow(line_cur.size(), add, &need) || !tt::try_vec_grow(line_cur, need)) break;
            line_cur.push_back('\r');
            if (mode & ENABLE_PROCESSED_INPUT) line_cur.push_back('\n');
            echo({ '\r', '\n' });
            done = true;
        } else if (c == '\b' && !shown && (mode & ENABLE_PROCESSED_INPUT)) {
            if (line_cur.empty()) continue;
            const WCHAR last = line_cur.back();
            line_cur.pop_back();
            if (last >= 0xDC00 && last <= 0xDFFF && !line_cur.empty() && line_cur.back() >= 0xD800 && line_cur.back() <= 0xDBFF) line_cur.pop_back();
            for (int i = 0; i < width(last); i++) echo({ '\b', ' ', '\b' });
        } else {
            if (!tt::try_vec_grow(line_cur, line_cur.size() + 1u)) break;
            line_cur.push_back(c);
            if (c < 32) echo({ '^', (WCHAR)('@' + c) }); else echo({ c });
        }
        if (done) { line_rem.swap(line_cur); line_cur.clear(); line_init = 0; }
    }
}
struct TextRead : Read {
    const DWORD mode = tt_console_input_mode();
    const DWORD n;
    Wakeup wake;
    explicit TextRead(DWORD count) : n(count) { text = true; line = (mode & ENABLE_LINE_INPUT) && !is_pcon(); }
    /* is there text: the rest of a line (line_rem) or, in raw mode, a queued character. True without any when the input ended */
    bool ready()
    {
        if (!line_rem.empty()) return true;
        if (mode & ENABLE_LINE_INPUT) collect_line(mode, &wake);
        else if (next_char()) return true;
        publish_locked();
        if (line_rem.empty() && ended && !headless()) { line_rem.swap(line_cur); line_init = 0; return true; }
        return !line_rem.empty();
    }
    bool run(tt::UnwindUndo &undo, tt::UnwindUndo &sio_undo, DWORD *err)
    {
        if (read_wait(this, undo, sio_undo, err)) return true;
        /* what was typed stays for the next read. On purpose: conhost goes on with the cancelled read, which swallows the next
         * line (sweep148 con2.cancelled_line_read.*) */
        if (mode & ENABLE_LINE_INPUT) {
            for (size_t i = line_cur.size(); i > line_init; i--) q_push_front(char_record(line_cur[i - 1], SHOWN));
            line_cur.clear(); line_init = 0;
            serve_readers();
            publish_locked();
        }
        return false;
    }
};
/* up to n bytes in the input code page. A character that does not fit gives its first bytes and leaves the others to the
 * next read of bytes */
struct ByteRead : TextRead {
    std::string out;
    const unsigned cp = tt_console_cp(false);
    explicit ByteRead(DWORD count) : TextRead(count) {}
    bool attempt() override
    {
        if (mb_rem.empty() && !ready()) return false;
        const cp_table *t = tt_cp_find(cp);
        /* a double-byte character at the end of a pseudoconsole's read: its length counts, its rest is gone */
        const bool dbcs = is_pcon() && t && t->maxchar == 2;
        out = mb_rem.substr(0, n);
        mb_rem.erase(0, out.size());
        const bool rest = !line_rem.empty();
        size_t at = 0, characters = 0;
        while (out.size() < n) {
            WCHAR w[2]; int wn = 1; bool shown; DWORD state;
            if (rest) {
                if (at == line_rem.size()) break;
                w[0] = line_rem[at];
                if (w[0] >= 0xD800 && w[0] <= 0xDBFF && at + 1 < line_rem.size() && line_rem[at + 1] >= 0xDC00 && line_rem[at + 1] <= 0xDFFF) w[wn++] = line_rem[at + 1];
            } else if ((mode & ENABLE_LINE_INPUT) || !pop_char(w, &shown, &state)) break;   /* (raw: each half of a pair for itself) */
            const std::string b = to_bytes(cp, w, wn);
            const size_t fits = b.size() < n - out.size() ? b.size() : n - out.size();
            at += (size_t)wn;
            characters++;
            if (dbcs) out += b;
            else { out.append(b, 0, fits); mb_rem.assign(b, fits, std::string::npos); }
        }
        /* conhost counts a pair as one when it could not give the whole line: the next read starts one too early for each, with
         * its second half or the last character once more (sweep148 con2.utf8.emoji_abc.line.*) */
        if (rest) line_rem.erase(line_rem.begin(), line_rem.begin() + (ptrdiff_t)(at == line_rem.size() && mb_rem.empty() ? at : characters));
        publish_locked();
        return true;
    }
};
struct WideRead : TextRead {
    std::vector<WCHAR> out;
    WideRead(DWORD count, DWORD wakeup_mask) : TextRead(count) { wake.mask = wakeup_mask; if (wakeup_mask) line = false; /* (the terminal gives an edited line only at Enter) */ }
    bool attempt() override
    {
        if (!ready()) return false;
        mb_rem.clear();
        const size_t k = n < line_rem.size() ? n : line_rem.size();
        out.assign(line_rem.begin(), line_rem.begin() + (ptrdiff_t)k);
        line_rem.erase(line_rem.begin(), line_rem.begin() + (ptrdiff_t)k);
        WCHAR c; bool shown; DWORD state;
        if (!k && !(mode & ENABLE_LINE_INPUT)) while (out.size() < n && pop_char(&c, &shown, &state)) out.push_back(c);
        publish_locked();
        return true;
    }
};
}   /* namespace */

/* ReadFile on the console's input (file) and ReadConsoleA: the bytes read, -1 with errno. A result that starts with Ctrl+Z
 * is the end of the input to ReadFile: 0 bytes, the others are gone */
ssize_t tt_console_read_bytes(tt_object *o, void *buf, DWORD n, bool file)
{
    if (!n) return 0;
    if (!buf || !tt_mem_writable(buf, n)) { errno = EFAULT; return -1; }
    std::string s;   /* (the program's buffer is written after the lock) */
    DWORD err = 0;
    {
        tt::UnwindUndo r_undo(nullptr, read_undo, true);
        tt::UnwindUndo sio_undo(nullptr, read_sio_undo, /*at_end=*/false);
        QueueLock l;
        auto *r = new (std::nothrow) ByteRead(n);
        if (!r) { err = ERROR_NOT_ENOUGH_MEMORY; }
        else {
            r->obj = o;
            r->run(r_undo, sio_undo, &err);
            s = std::move(r->out);
            delete r;
        }
    }
    if (err) { errno = err == ERROR_NOT_ENOUGH_MEMORY ? ENOMEM : ECANCELED; return -1; }
    if (file && !s.empty() && s[0] == 0x1A) return 0;
    const size_t copy_n = s.size() < n ? s.size() : n;
    if (copy_n && !tt_poke_copy(buf, s.data(), copy_n)) { errno = EFAULT; return -1; }
    return (ssize_t)s.size();
}
/* is this ReadFile's descriptor the console's input: the terminal on stdin */
bool tt_console_is_input_fd(int fd) { return fd == 0 && !headless() && tt_console_attached(); }
/* file.cpp: ReadFile on the headless input object; false when h is not that object */
bool tt_console_input_read(HANDLE h, void *buf, DWORD n, DWORD *nread, BOOL *ok)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || (o->u.custom.kind != CIB_KIND && o->u.custom.kind != TT_CONDRV_IN_KIND)) return false;
    *ok = FALSE;
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return true; }
    if (nread) *nread = 0;
    const ssize_t r = tt_console_read_bytes(o.get(), buf, n, true);
    if (r < 0) { tt_set_last_error(tt_errno_to_win(errno)); return true; }
    if (nread) {
        DWORD v = (DWORD)r;
        if (!tt_poke_copy(nread, &v, sizeof v)) { tt_set_last_error(ERROR_NOACCESS); return true; }
    }
    *ok = TRUE;
    return true;
}
bool tt_console_tty_claim(bool take)
{
    tt::SysvScopedLock l(qlock);
    if (take && (fd0_busy || tt_tty_others() || !tt_tty_claim(TT_TTY_ASK))) return false;
    if (!take) tt_tty_claim(TT_TTY_NONE);
    fd0_busy = take;
    if (!take) pass_on();
    return true;
}
/* process_thread.cpp: TerminateThread stopped t for good, perhaps in a read. Input would go to that read, and nobody else
 * would read the terminal (bug: every later console read hung) */
void tt_console_thread_gone(tt_thread *t)
{
    {
        tt::SysvScopedLock l(qlock);
        for (Read *r = readers_head, *nxt; r; r = nxt) {
            nxt = r->next;
            if (r->thread == t) {
                if (r->waiting) {
                    r->waiting = false;
                    __atomic_sub_fetch(&readers_waiting, 1u, __ATOMIC_SEQ_CST);
                }
                if (r->efd >= 0) { close(r->efd); r->efd = -1; }
                readers_unlink(r);
                r->owns_fd0 = false;
                if (--r->refs == 0) {
                    if (r->sio) {
                        r->next_retired = retired_reads;
                        __atomic_store_n(&retired_reads, r, __ATOMIC_RELEASE);
                        tt_retire_drain_mark(&g_console_reads_drain_hook);
                    } else {
                        delete r;
                    }
                }
            }
        }
        if (fd0_busy && fd0_thread == t) {
            tt_tty_claim(TT_TTY_NONE);
            fd0_busy = false; fd0_watch = false; fd0_thread = nullptr;
            pass_on();
        }
    }
    drain_retired_reads();
}
/* the codes _getch gives for a key without a character, first | second << 8 (0: none): keys with ENHANCED_KEY and function
 * keys, for the key alone, with Shift, Ctrl and Alt (ucrt getwch.cpp) */
static unsigned key_codes(const KEY_EVENT_RECORD_ &k)
{
    const DWORD st = k.dwControlKeyState;
    const int m = (st & (LEFT_ALT | RIGHT_ALT)) ? 3 : (st & (LEFT_CTRL | RIGHT_CTRL)) ? 2 : (st & SHIFT) ? 1 : 0;
    static const struct { BYTE scan, lead, code[4]; } keys[] = {   /* lead 0xE0; with Alt it is 0 */
        { 71, 0xE0, { 71, 71, 119, 151 } }, { 72, 0xE0, { 72, 72, 141, 152 } }, { 73, 0xE0, { 73, 73, 134, 153 } },
        { 75, 0xE0, { 75, 75, 115, 155 } }, { 77, 0xE0, { 77, 77, 116, 157 } }, { 79, 0xE0, { 79, 79, 117, 159 } },
        { 80, 0xE0, { 80, 80, 145, 160 } }, { 81, 0xE0, { 81, 81, 118, 161 } }, { 82, 0xE0, { 82, 82, 146, 162 } },
        { 83, 0xE0, { 83, 83, 147, 163 } } };
    const WORD s = k.wVirtualScanCode;
    if (st & ENHANCED) {
        for (const auto &e : keys) if (e.scan == s) return (m == 3 ? 0u : e.lead) | (unsigned)e.code[m] << 8;
        return 0;
    }
    static const BYTE f1[4] = { 59, 84, 94, 104 };
    if (s >= 59 && s <= 68) return (unsigned)(f1[m] + s - 59) << 8;   /* F1-F10, lead 0 */
    if (s == 87 || s == 88) return 0xE0u | (unsigned)(133 + 2 * m + s - 87) << 8;
    return 0;
}
/* crt_c99.cpp _kbhit (look: is a key there, 1 or 0) and _getwch, _getch (a byte in the input code page): the key's
 * character, or its two codes with bit 31. They take the same events as the console calls (bug: they read the terminal
 * beside the queue). -1: no key; -2: a console without a keyboard and without events */
int64_t tt_console_getch(bool wide, bool look)
{
    if (!tt_console_attached()) return -2;
    tt::UnwindUndo r_undo(nullptr, read_undo, true);
    tt::UnwindUndo sio_undo(nullptr, read_sio_undo, /*at_end=*/false);
    QueueLock l;
    if (headless() && q_empty() && ansi_rem.empty()) return -2;
    auto has_key = [](const INPUT_RECORD_ &r) { return r.EventType == KEY_EVENT && r.Event.Key.bKeyDown && (r.Event.Key.uChar.UnicodeChar || key_codes(r.Event.Key)); };
    if (look) {
        reads_keys = true;
        pump_locked(nullptr);
        publish_locked();
        bool found = std::any_of(ansi_rem.begin(), ansi_rem.end(), has_key);
        if (!found) {
            SessRef sr;
            if (tt_console_shm *s = sr.shm()) {
                bool drained = false;
                {
                    InqLock il(&s->inq);
                    if (inq_drain_overflow_locked(s)) { inq_sync_locked(s); drained = true; }
                    for (uint32_t i = 0; i < s->inq.count; i++) {
                        INPUT_RECORD_ r;
                        memcpy(&r, &s->inq.recs[(s->inq.head + i) % (uint32_t)TT_CONSOLE_SHM_INQ_CAP], sizeof r);
                        if (has_key(r)) { found = true; break; }
                    }
                    if (!found) found = std::any_of(priv_queue.begin(), priv_queue.end(), has_key);
                }
                if (drained) inq_wake(s);
            } else {
                found = std::any_of(priv_queue.begin(), priv_queue.end(), has_key);
            }
        }
        return found;
    }
    for (;;) {
        DWORD err = 0;
        auto *r = new (std::nothrow) EventRead(1, !wide);
        if (!r) return -1;
        bool ok = read_wait(r, r_undo, sio_undo, &err);
        Records one = std::move(r->out);
        delete r;
        if (!ok || !one.n) return -1;
        if (!has_key(*one.data())) continue;
        const KEY_EVENT_RECORD_ &k = one.data()->Event.Key;
        if (!k.uChar.UnicodeChar) return (int64_t)1 << 31 | key_codes(k);
        return wide ? k.uChar.UnicodeChar : (unsigned char)k.uChar.AsciiChar;
    }
}
/* ---- sync.cpp: waits on the console's input ---- */
bool tt_console_is_object(const tt_object *o)
{
    if (o->type != TT_OBJ_CUSTOM) return false;
    const int k = o->u.custom.kind;
    return k == TT_CIB_KIND || k == TT_CSB_KIND || k == TT_CONDRV_IN_KIND || k == TT_CONDRV_OUT_KIND;
}
bool tt_console_input_ready(void) { return __atomic_load_n(&ready, __ATOMIC_SEQ_CST) != 0; }
static bool wait_is_input(const tt_object *o)
{
    if (o->type == TT_OBJ_FILE) return tt_console_is_input_fd(o->u.file.fd);
    return tt_console_is_object(o);
}
/* a file object: signaled unless it is the terminal's input without events */
extern "C" WINAPI bool tt_console_file_signaled(const tt_object *o)
{
    if (!wait_is_input(o)) return true;
    return __atomic_load_n(&queued, __ATOMIC_SEQ_CST) != 0 ||
           tt_console_sess_peek_input_count() != 0 ||
           tt_console_input_ready();
}
/* the same before a wait: with what was typed meanwhile (no lock held) */
extern "C" WINAPI bool tt_console_look(const tt_object *o)
{
    if (!wait_is_input(o)) return true;
    QueueLock l;
    const bool there = look_for_wait();
    publish_locked();
    return there;
}
/* a thread starts or ends its wait for o. o is locked */
extern "C" WINAPI void tt_console_wait_changed(tt_object *o, bool starts)
{
    if (!wait_is_input(o)) return;
    {
        tt::SysvScopedLock l(waited_lock);
        if (starts) {
            if (tt::try_vec_grow(waited, waited.size() + 1u)) waited.push_back(o);
        } else {
            for (size_t i = waited.size(); i-- > 0;) if (waited[i] == o) { waited.erase(waited.begin() + (ptrdiff_t)i); break; }
        }
        __atomic_store_n(&waits, (uint32_t)waited.size(), __ATOMIC_SEQ_CST);
    }
    if (!starts) return;
    inq_watch_kick();
    if (headless() && !__atomic_load_n(&queued, __ATOMIC_SEQ_CST) && !tt_console_sess_peek_input_count()) return;
    static pthread_once_t once = PTHREAD_ONCE_INIT;   /* looks at the terminal, or wakes for events that came just now */
    pthread_once(&once, watch_start);
    watch_kick();
}
void tt_console_ensure_winch(void) { install_winch_only(); }
void tt_console_input_clear(void)
{
    tt_object *old = nullptr;
    {
        QueueLock l;
        forget_input();
        old = cib_cur;
        cib_cur = nullptr;
        publish_locked();
    }
    if (old) tt_object_release(old);
}
/* file.cpp CreateFile("CONIN$"): the input object of a console without a terminal on stdin; NULL: open the terminal */
HANDLE tt_console_open_conin(void)
{
    if ((!headless() && !is_pcon()) || !tt_console_attached()) return nullptr;
    tt_console_sess *s = tt_console_sess_current();
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    tt_object *o = nullptr, *old = nullptr;
    {
        QueueLock l;
        if (cib_cur && cib_cur->u.custom.data == s) {
            o = cib_cur;
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
            tt_console_sess_release(s);
        } else {
            o = tt_object_new(TT_OBJ_CUSTOM);
            if (!o) { tt_console_sess_release(s); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
            o->u.custom.kind = CIB_KIND;
            o->u.custom.data = s;
            o->u.custom.destroy = cib_destroy;
            old = cib_cur;
            cib_cur = o;
            __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);   /* cib_cur holds 1 ref, handle gets 1 ref */
        }
    }
    if (old) tt_object_release(old);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_TOO_MANY_OPEN_FILES); return INVALID_HANDLE_VALUE; }
    return h;
}

static WINAPI BOOL tt_ReadConsoleW(HANDLE h, WCHAR *buf, DWORD n, DWORD *nread, void *ctl)
{
    tt_object *obj = nullptr;
    tt::RetireObjPin o;
    bool ok = false;
    {
        tt::NoStop ns;
        ok = input_handle(h, true, &obj);
        if (ok && obj) o.take_locked(obj);
    }
    if (!ok) return FALSE;
    if (n) {
        size_t bytes = 0;
        if (!buf || !tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (nread) {
        if (!tt_mem_writable(nread, sizeof *nread)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        *nread = 0;
    }
    CONSOLE_READCONSOLE_CONTROL_ crc = {};
    if (ctl) {
        if (!tt_mem_readable(ctl, sizeof crc) || !tt_mem_writable(ctl, sizeof crc)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        memcpy(&crc, ctl, sizeof crc);
        if (crc.nLength != sizeof crc || crc.nInitialChars > n) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (!n) return TRUE;
    std::vector<WCHAR> out;
    std::vector<WCHAR> init;
    if (crc.nInitialChars) {
        if (!tt::try_vec_grow(init, crc.nInitialChars)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        init.resize(crc.nInitialChars);
        if (!tt_peek_copy(init.data(), buf, (size_t)crc.nInitialChars * sizeof(WCHAR))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    DWORD err = 0, state = 0;
    {
        tt::UnwindUndo r_undo(nullptr, read_undo, true);
        tt::UnwindUndo sio_undo(nullptr, read_sio_undo, /*at_end=*/false);
        QueueLock l;
        auto *r = new (std::nothrow) WideRead(n, crc.dwCtrlWakeupMask);
        if (!r) { err = ERROR_NOT_ENOUGH_MEMORY; }
        else {
            r->obj = o.get();
            if ((r->mode & ENABLE_LINE_INPUT) && line_rem.empty() && line_cur.empty()) { line_init = init.size(); line_cur = std::move(init); }
            r->run(r_undo, sio_undo, &err);
            state = r->wake.state;
            out = std::move(r->out);
            delete r;
        }
    }
    /* a cancelled read succeeds without a character, in line and raw mode (sweep158 cancel.*.ReadConsoleW: 1/995/0) */
    if (err) { tt_set_last_error(err); return err == 995 /* ERROR_OPERATION_ABORTED */; }
    if (!out.empty() && !tt_poke_copy(buf, out.data(), out.size() * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (ctl && !tt_poke_copy((BYTE *)ctl + offsetof(CONSOLE_READCONSOLE_CONTROL_, dwControlKeyState), &state, sizeof state)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (nread) {
        DWORD v = (DWORD)out.size();
        if (!tt_poke_copy(nread, &v, sizeof v)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    return TRUE;
}
/* (its count pointer behaves as ReadConsoleW's; the control structure is for ReadConsoleW alone) */
static WINAPI BOOL tt_ReadConsoleA(HANDLE h, char *buf, DWORD n, DWORD *nread, void *)
{
    tt_object *obj = nullptr;
    tt::RetireObjPin o;
    bool ok = false;
    {
        tt::NoStop ns;
        ok = input_handle(h, true, &obj);
        if (ok && obj) o.take_locked(obj);
    }
    if (!ok) return FALSE;
    if (n && (!buf || !tt_mem_writable(buf, n))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (nread) {
        if (!tt_mem_writable(nread, sizeof *nread)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        *nread = 0;
    }
    const ssize_t r = tt_console_read_bytes(o.get(), buf, n, false);
    if (r < 0) {
        const DWORD err = tt_errno_to_win(errno);
        tt_set_last_error(err);
        return err == 995;                     /* (sweep158 cancel.*.ReadConsoleA: 1/995/0; ReadFile: 0/995) */
    }
    if (nread) {
        DWORD v = (DWORD)r;
        if (!tt_poke_copy(nread, &v, sizeof v)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    return TRUE;
}

TT_EXPORTS("kernel32", console_input,
    TT_X(ReadConsoleInputW), TT_X(ReadConsoleInputA), TT_X(PeekConsoleInputW), TT_X(PeekConsoleInputA), TT_X(GetNumberOfConsoleInputEvents),
    TT_X(FlushConsoleInputBuffer), TT_X(WriteConsoleInputW), TT_X(WriteConsoleInputA), TT_X(GetNumberOfConsoleMouseButtons), TT_X(ReadConsoleW), TT_X(ReadConsoleA))
