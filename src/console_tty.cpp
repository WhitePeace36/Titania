/* console_tty.cpp: the mode of the terminal on stdin, which all processes of a console share.
 * Each process says in the console's shared memory what it does with the terminal (tt_console_tty::claims); the mode
 * follows from all of these and the console's input mode, whoever changes it. Nobody restores what he found: a child that
 * found its waiting parent's raw mode left the terminal raw when the parent had ended first. The last process puts the
 * user's mode back, as does each way out by a signal. All of it also runs in signal handlers. */
#include "titania.h"
#include "console_session.h"
#include "util/keep_errno.h"
#include "util/open_eintr.h"
#include "util/sig_entry.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <linux/futex.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static_assert(sizeof(struct termios) == 60, "the same in 32-bit and 64-bit processes");
extern void tt_console_input_signal(void);   /* console_input.cpp */

namespace {
enum : DWORD { PROCESSED_INPUT = 1, LINE_INPUT = 2, ECHO_INPUT = 4, VT_INPUT = 0x200 };
constexpr size_t HEAD = offsetof(tt_console_shm, cells);
tt_console_shm *view;                          /* HEAD bytes of the console's memory, never unmapped: handlers read it */
bool bound;                                    /* atomic: view is of the console this process is attached to */
pid_t self, group;                             /* getpid(), getpgrp(): asked once, a look at the input is called in loops */

tt_console_shm *console() { return __atomic_load_n(&bound, __ATOMIC_ACQUIRE) && tt_pcon_in_fd() < 0 ? view : nullptr; }
/* a process that did not end (a zombie did) */
bool alive(uint32_t pid)
{
    tt::KeepErrno ke;
    if (pid == (uint32_t)self) return true;
    if (kill((pid_t)pid, 0) && errno == ESRCH) return false;
    char path[32] = "/proc/", digits[12], buf[512];
    size_t n = 0, at = 6;
    for (uint32_t p = pid; p; p /= 10) digits[n++] = (char)('0' + p % 10);
    while (n) path[at++] = digits[--n];
    memcpy(path + at, "/stat", 6);
    const int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno != ENOENT;
    ssize_t r;
    do { r = read(fd, buf, sizeof buf); } while (r < 0 && errno == EINTR);
    close(fd);
    for (ssize_t i = r - 3; i >= 0; i--) if (buf[i] == ')') return buf[i + 2] != 'Z' && buf[i + 2] != 'X';
    return true;
}
/* Between the processes: the claims and the mode change together (a process that ended set the mode of a claim that was gone
 * already). Short; signals wait, so that no handler finds its own thread in here. A holder that was killed or stopped has lost it */
class Lock {
    tt_console_tty *const t;
    sigset_t mask;
public:
    const uint32_t me = (uint32_t)self;
    explicit Lock(tt_console_shm *s) : t(&s->tty)
    {
        sigset_t all;
        sigfillset(&all);
        pthread_sigmask(SIG_BLOCK, &all, &mask);
        for (int tries = 1;; tries++) {
            uint32_t v = 0;
            if (__atomic_compare_exchange_n(&t->lock, &v, me, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
            if ((tries % 20 == 0 && !alive(v)) || tries > 1000)
                if (__atomic_compare_exchange_n(&t->lock, &v, me, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
            const struct timespec wait = { 0, 100000 };
            nanosleep(&wait, nullptr);
        }
    }
    ~Lock()
    {
        uint32_t v = me;
        __atomic_compare_exchange_n(&t->lock, &v, 0u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
        pthread_sigmask(SIG_SETMASK, &mask, nullptr);
    }
    Lock(const Lock &) = delete;
    Lock &operator=(const Lock &) = delete;
};
/* the strongest claim of all processes but skip */
uint32_t claimed(tt_console_tty *t, uint32_t skip)
{
    uint32_t best = TT_TTY_NONE;
    for (uint64_t &c : t->claims) {
        uint64_t v = __atomic_load_n(&c, __ATOMIC_ACQUIRE);
        const uint32_t pid = (uint32_t)(v >> 32), what = (uint32_t)v;
        if (what <= best || pid == skip) continue;
        if (alive(pid)) best = what;
        else __atomic_compare_exchange_n(&c, &v, (uint64_t)0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
    return best;
}
/* false: the slots are full */
bool set_claim(tt_console_tty *t, uint32_t pid, uint32_t what)
{
    const uint64_t me = (uint64_t)pid << 32;
    for (uint64_t &c : t->claims)
        if ((__atomic_load_n(&c, __ATOMIC_ACQUIRE) & ~0xFFFFFFFFull) == me) {
            __atomic_store_n(&c, what ? me | what : 0, __ATOMIC_RELEASE);
            return true;
        }
    if (!what) return true;
    for (uint64_t &c : t->claims) {
        uint64_t v = __atomic_load_n(&c, __ATOMIC_ACQUIRE);
        if ((!v || !alive((uint32_t)(v >> 32))) && __atomic_compare_exchange_n(&c, &v, me | what, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return true;
    }
    return false;
}
/* is it the user's own mode that the console wants now? Without a read or a wait it is the console mode's: what is typed
 * ahead is not shown without ENABLE_ECHO_INPUT, and Ctrl+C is a key without ENABLE_PROCESSED_INPUT */
bool plain(tt_console_shm *s, uint32_t what)
{
    /* on Windows a wait neither edits nor echoes. Behind a pipe it is raw only for a program that asked for keys: less saves the
     * mode after its first input, and would leave the shell in ours */
    const uint32_t others = __atomic_load_n(&s->tty.others, __ATOMIC_ACQUIRE);
    if (others && what < (others == TT_TTY_PIPE ? TT_TTY_WATCH_KEYS : TT_TTY_ASK)) return true;
    const DWORD all = PROCESSED_INPUT | LINE_INPUT | ECHO_INPUT;
    return what == TT_TTY_NONE && (__atomic_load_n(&s->in_mode, __ATOMIC_ACQUIRE) & all) == all;
}
void adapt(tt_console_shm *s, uint32_t what, struct termios *t)
{
    const DWORD mode = __atomic_load_n(&s->in_mode, __ATOMIC_ACQUIRE);
    if (!(mode & PROCESSED_INPUT)) t->c_lflag &= ~(tcflag_t)ISIG;
    if (what && what != TT_TTY_ASK) t->c_cc[VSUSP] = _POSIX_VDISABLE;   /* Ctrl+Z is a character, the end of input */
    /* the terminal edits the line. Not what is typed ahead without echo: whether that is shown is decided by the read that
     * takes it (sweep158 echo.typed_ahead.echo_off_while_typing.*) */
    if (what == TT_TTY_LINE || (!what && (mode & LINE_INPUT) && (mode & ECHO_INPUT))) {
        t->c_lflag |= ICANON | ECHO;
        t->c_iflag |= ICRNL;
        if (what == TT_TTY_LINE) t->c_cc[VEOF] = _POSIX_VDISABLE;        /* Ctrl+D is a character (sweep165 console.line_read.*) */
        if (!(mode & LINE_INPUT) || !(mode & ECHO_INPUT)) t->c_lflag &= ~(tcflag_t)ECHO;
    } else {                                                             /* canonical input holds keys until Enter */
        t->c_lflag &= ~(tcflag_t)(ICANON | ECHO);
        t->c_iflag &= ~(tcflag_t)(ICRNL | IXON);
        /* Enter ends a line for the shell too, when the process ends without a read (bug: the script's read never returned) */
        if (what < TT_TTY_ASK && (mode & LINE_INPUT) && !(mode & VT_INPUT)) t->c_iflag |= ICRNL;
        t->c_cc[VMIN] = what == TT_TTY_KEYS ? 0 : 1; t->c_cc[VTIME] = 0;
    }
}
int tty_tcgetattr(int fd, struct termios *t) { tt::KeepErrno ke; int r; do { r = tcgetattr(fd, t); } while (r < 0 && errno == EINTR); return r; }
int tty_tcsetattr(int fd, int act, const struct termios *t) { tt::KeepErrno ke; int r; do { r = tcsetattr(fd, act, t); } while (r < 0 && errno == EINTR); return r; }
int tty_poll0(struct pollfd *p) { tt::KeepErrno ke; int r; do { r = poll(p, 1, 0); } while (r < 0 && errno == EINTR); return r; }
int held() { tt::KeepErrno ke; int n = 0, r; do { r = ioctl(0, FIONREAD, &n); } while (r < 0 && errno == EINTR); return r || n < 0 ? 0 : n; }   /* bytes; in canonical mode of whole lines */
bool raw(const struct termios &t) { return !(t.c_lflag & (ICANON | ECHO)); }
int test_wait_ms;                              /* test hook: bytes come between the change of the mode and the count; a child reads while its parent ends */
void test_wait() { if (test_wait_ms) { const struct timespec w = { test_wait_ms / 1000, test_wait_ms % 1000 * 1000000L }; nanosleep(&w, nullptr); } }
uint32_t count(tt_console_tty *t, bool to_raw, uint32_t before)
{
    test_wait();
    const uint32_t n = (uint32_t)held();
    if (!to_raw) { t->typed = before; t->late = n > before ? n - before : 0; }
    else if (!n || n != t->typed + t->late) t->edited = n;   /* (the same: what was typed in raw mode the last time is still there) */
    return n;
}
bool set_mode(tt_console_tty *t, const struct termios &now, const struct termios &m)
{
    if (!memcmp(&now, &m, sizeof m)) return true;
    if (raw(now) == raw(m)) return !tty_tcsetattr(0, TCSANOW, &m);
    /* '\r' says which bytes were typed in raw mode while they are counted (tt_tty_took): without ICRNL then */
    struct termios step = raw(m) ? m : now;
    const bool two = step.c_iflag & ICRNL;
    step.c_iflag &= ~(tcflag_t)ICRNL;
    if (!raw(m) && two && tty_tcsetattr(0, TCSANOW, &step)) return false;
    const uint32_t before = raw(m) ? 0 : (uint32_t)held();
    if (tty_tcsetattr(0, TCSANOW, raw(m) ? &step : &m)) return false;
    count(t, raw(m), before);
    return !raw(m) || !two || !tty_tcsetattr(0, TCSANOW, &m);
}
/* the user's mode, whatever is claimed; Lock held */
void give_back(tt_console_shm *s)
{
    struct termios now = {};
    if (s->tty.ours && tt_tty_fg() && !tty_tcgetattr(0, &now) && set_mode(&s->tty, now, s->tty.user)) s->tty.ours = 0;
}
/* has the job ended for the shell? Its leader did, which was the console's first process: the shell takes the terminal back, a
 * moment later, and a mode that a child sets until then stays for it (bug: the shell was without echo). over: the leader is on
 * its way out; without it kill -9 ended the leader, or it had left the console before. 2: PROGRAM | cat, where the shell waits
 * for cat as well: the child still has the terminal (bug: _getch had echo and came with Enter). Lock held */
bool job_over(tt_console_shm *s)
{
    const uint32_t c = s->tty.creator;
    return group == (pid_t)c && s->tty.over != 2 && (s->tty.over || !alive(c));
}
/* the mode for what all processes claim now; Lock held. false: not our terminal, or not now */
bool apply(tt_console_shm *s)
{
    tt_console_tty *t = &s->tty;
    const uint32_t what = claimed(t, 0);
    const bool back = plain(s, what);
    if (back && !t->ours) return true;
    if (job_over(s)) { give_back(s); return false; }
    struct termios now = {};
    if (!tt_tty_fg() || tty_tcgetattr(0, &now)) return false;
    if (!t->ours) t->user = now;
    struct termios m = t->user;
    if (!back) adapt(s, what, &m);
    t->ours = 1;
    if (!set_mode(t, now, m)) return false;
    t->ours = !back;
    return true;
}
void raise_default(int sig)
{
    signal(sig, SIG_DFL);
    sigset_t s; sigemptyset(&s); sigaddset(&s, sig);
    pthread_sigmask(SIG_UNBLOCK, &s, nullptr);
    raise(sig);
}
extern "C" bool tt_debug_signal_dump(int sig);
void on_end(int sig, siginfo_t *, void *)
{
    tt_console_exit();
    if ((sig == SIGTERM || sig == SIGHUP) && tt_debug_signal_dump(sig)) return;
    raise_default(sig);
}
void on_stop(int sig, siginfo_t *, void *)
{
    const int e = errno;
    if (tt_console_shm *s = console()) { Lock l(s); give_back(s); }
    struct sigaction own;
    sigset_t mask;
    sigaction(sig, nullptr, &own);
    pthread_sigmask(SIG_BLOCK, nullptr, &mask);
    raise_default(sig);                                                  /* stops here */
    pthread_sigmask(SIG_SETMASK, &mask, nullptr);
    sigaction(sig, &own, nullptr);
    if (tt_console_shm *s = console()) { Lock l(s); apply(s); }                  /* (an orphaned job does not stop: no SIGCONT) */
    errno = e;
}
/* fg. After SIGSTOP the shell has set a mode of its own */
void on_continue(int, siginfo_t *, void *)
{
    const int e = errno;
    if (tt_console_shm *s = console()) { Lock l(s); apply(s); }
    tt_console_input_signal();
    errno = e;
}
void handle(int sig, void (*fn)(int, siginfo_t *, void *))   /* a tt_sig_entry<> */
{
    struct sigaction sa = {}, old;
    if (sigaction(sig, nullptr, &old) || (old.sa_flags & SA_SIGINFO) || old.sa_handler != SIG_DFL) return;   /* (nohup) */
    sa.sa_sigaction = fn;
    sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
    sigaction(sig, &sa, nullptr);
}
}   /* namespace */

/* may this process change the terminal: not a job in the background, which that would stop */
bool tt_tty_fg(void)
{
    tt::KeepErrno ke;
    pid_t fg;
    do { fg = tcgetpgrp(0); } while (fg < 0 && errno == EINTR);
    return fg < 0 ? isatty(0) : fg == (group ? group : getpgrp());
}
void tt_tty_signals(void)
{
    tt::KeepErrno ke;
    static bool done;
    if (__atomic_exchange_n(&done, true, __ATOMIC_RELAXED)) return;
    for (int sig : { SIGTERM, SIGHUP, SIGALRM, SIGUSR1, SIGUSR2, SIGXCPU, SIGVTALRM, SIGPROF }) handle(sig, tt_sig_entry<on_end>);
    handle(SIGTSTP, tt_sig_entry<on_stop>);
    handle(SIGCONT, tt_sig_entry<on_continue>);
}
static void leave(bool ends);
/* console_output.cpp, under its lock: the process has the console with this shared memory now (-1: none) */
void tt_tty_bind(int fd)
{
    tt::KeepErrno ke;
    leave(false);
    __atomic_store_n(&bound, false, __ATOMIC_RELEASE);
    if (view && __atomic_load_n(&view->inq.waiters, __ATOMIC_ACQUIRE))
        syscall(SYS_futex, &view->inq.seq, FUTEX_WAKE, INT_MAX, nullptr, nullptr, 0);
    if (fd < 0) return;
    if (!self) {
        group = getpgrp();
        self = getpid();
        pthread_atfork(nullptr, nullptr, [] { __atomic_store_n(&bound, false, __ATOMIC_RELEASE); });   /* a host library's fork: not a process of the console */
    }
#ifdef __x86_64__
    extern bool tt_anticheat_eos_game(void);
    void *m = tt_anticheat_eos_game()
        ? (void *)syscall(SYS_mmap, (void *)view, (size_t)HEAD, PROT_READ | PROT_WRITE, MAP_SHARED | (view ? MAP_FIXED : 0), fd, (off_t)0)
        : mmap(view, HEAD, PROT_READ | PROT_WRITE, MAP_SHARED | (view ? MAP_FIXED : 0), fd, 0);
#else
    void *m = mmap(view, HEAD, PROT_READ | PROT_WRITE, MAP_SHARED | (view ? MAP_FIXED : 0), fd, 0);
#endif
    if (m == MAP_FAILED) return;
    view = (tt_console_shm *)m;
    uint32_t none = 0;
    if (__atomic_compare_exchange_n(&view->tty.creator, &none, (uint32_t)self, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) || none == (uint32_t)self) {   /* (or it is back: FreeConsole, AttachConsole) */
        uint32_t others = TT_TTY_ALONE;
        struct stat st;
        for (int out : { 1, 2 }) if (!fstat(out, &st) && (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode))) others = TT_TTY_PIPE;
        __atomic_store_n(&view->tty.others, others, __ATOMIC_RELEASE);
        view->tty.over = others == TT_TTY_PIPE ? 2 : 0;
    }
    const char *hooks = getenv("TITANIA_TEST_HOOKS"), *ms = getenv("TITANIA_TEST_TTY_WAIT");
    test_wait_ms = hooks && *hooks == '1' && ms ? atoi(ms) : 0;
    __atomic_store_n(&bound, true, __ATOMIC_RELEASE);
}
bool tt_tty_bound(void) { return __atomic_load_n(&bound, __ATOMIC_ACQUIRE); }
bool tt_tty_pid_alive(uint32_t pid) { return alive(pid); }
/* what this process does with the terminal from now on. false: the terminal is not its to change, and nothing is claimed */
bool tt_tty_claim(uint32_t what)
{
    tt::KeepErrno ke;
    tt_console_shm *s = console();
    if (!s) return false;
    tt_tty_signals();
    Lock l(s);
    if (!console() || !set_claim(&s->tty, l.me, what)) return false;     /* (the process ends) */
    if (apply(s)) return true;
    if (what) set_claim(&s->tty, l.me, TT_TTY_NONE);
    return false;
}
/* Without a line's end the terminal tells what is typed only in raw mode. Between the reads of a script that goes on it stays as
 * it is (its user could not edit the line any more), but for a program that reads keys */
static bool may_look(tt_console_shm *s) { return __atomic_load_n(&s->tty.others, __ATOMIC_ACQUIRE) != TT_TTY_LEFT || !(__atomic_load_n(&s->in_mode, __ATOMIC_ACQUIRE) & LINE_INPUT); }
static uint32_t now_ms() { return (uint32_t)(tt_monotonic_100ns() / 10000); }
/* The terminal is asked for the cursor position (console_output.cpp). Its answer comes as if it was typed, over a slow connection
 * after the asker stopped waiting: whoever reads it takes it out (bug: the program got characters that nobody typed).
 * shortcut: none is expected after 10 s; the first ESC[n;mR until then is taken for it, also if it is a key (Shift+F3 of xterm) */
void tt_tty_asked(void)
{
    tt_console_shm *s = console();
    if (!s) return;
    if (!tt_tty_owes()) __atomic_store_n(&s->tty.owed, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&s->tty.asked, now_ms(), __ATOMIC_RELAXED);
    __atomic_fetch_add(&s->tty.owed, 1u, __ATOMIC_RELEASE);
}
bool tt_tty_owes(void)
{
    tt::KeepErrno ke;
    tt_console_shm *s = console();
    return s && __atomic_load_n(&s->tty.owed, __ATOMIC_ACQUIRE) && now_ms() - __atomic_load_n(&s->tty.asked, __ATOMIC_RELAXED) < 10000 && isatty(0);   /* (a file on stdin has none) */
}
/* takes one answer out of s and tells where it was (npos: none is in it) */
size_t tt_tty_answer(std::string &s, int *x, int *y)
{
    tt_console_shm *c = console();
    if (!c || !tt_tty_owes()) return std::string::npos;
    for (size_t e = s.find("\033["); e != std::string::npos; e = s.find("\033[", e + 2)) {   /* (a key can be a sequence too) */
        int row = 0, col = 0, len = 0;
        if (sscanf(s.c_str() + e, "\033[%d;%dR%n", &row, &col, &len) != 2 || !len || row <= 0 || col <= 0) continue;
        *x = col - 1; *y = row - 1;
        s.erase(e, (size_t)len);
        uint32_t *owed = &c->tty.owed, v = __atomic_load_n(owed, __ATOMIC_RELAXED);
        while (v && !__atomic_compare_exchange_n(owed, &v, v - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {}
        return e;
    }
    return std::string::npos;
}
/* Is there something typed that no other process reads, also in a line that is not finished yet? The terminal has its mode again
 * when this returns, and changes it for that at most every 10 ms: other programs use it too (bug: it stayed raw, for the shell
 * after a pager or SIGKILL as well; in a busy loop a program that started then took the wrong mode for the user's) */
bool tt_tty_look(void)
{
    tt::KeepErrno ke;
    tt_console_shm *s = console();
    if (!s) return false;
    tt_console_tty *t = &s->tty;
    struct pollfd p = { 0, POLLIN, 0 };
    const bool there = tty_poll0(&p) > 0;                                /* (Ctrl+D too, which FIONREAD does not count) */
    if (p.revents & (POLLHUP | POLLERR | POLLNVAL)) return true;         /* closed: the end of the input; it has no foreground */
    const uint32_t ms = now_ms();
    if (!there && (ms - __atomic_load_n(&t->looked, __ATOMIC_RELAXED) < 10 || !may_look(s))) return false;
    if (claimed(t, (uint32_t)self) >= TT_TTY_ASK || !tt_tty_fg()) return false;
    if (there) return true;
    Lock l(s);
    __atomic_store_n(&t->looked, ms, __ATOMIC_RELAXED);
    struct termios now = {};
    if (!console() || claimed(t, l.me) >= TT_TTY_ASK || job_over(s) || !tt_tty_fg() || tty_tcgetattr(0, &now) || !(now.c_lflag & ICANON)) return false;
    struct termios m = now;
    m.c_lflag &= ~(tcflag_t)ICANON;                                      /* (a key typed now is shown as before) */
    const bool mine = !t->ours;
    if (mine) { t->user = now; t->ours = 1; }                            /* killed here: the next process puts it back */
    const int n = tty_tcsetattr(0, TCSANOW, &m) ? 0 : held();
    if (!tty_tcsetattr(0, TCSANOW, &now) && mine) t->ours = 0;
    return n > 0;
}
/* a wait (keys: WATCH_KEYS) has to look again and again for a line that is not finished: the terminal is not raw */
bool tt_tty_edits(bool keys)
{
    tt_console_shm *s = console();
    if (!s) return false;
    const uint32_t others = __atomic_load_n(&s->tty.others, __ATOMIC_ACQUIRE);
    return others == TT_TTY_PIPE ? !keys : others && may_look(s);
}
/* does another process of the console read the terminal? What is typed is for that read */
bool tt_tty_others(void) { tt_console_shm *s = console(); return s && claimed(&s->tty, (uint32_t)self) >= TT_TTY_ASK; }
/* n bytes were read (0: all are gone), in the mode for a line or in raw mode. How many of them, at the end, were typed in raw
 * mode? The terminal ends an edited line with '\n', a key is '\r': that says it of what came while the mode changed.
 * shortcut: other keys that came in the moment after a change to raw mode are not shown; the terminal cannot tell */
size_t tt_tty_took(const char *b, size_t n, bool line)
{
    tt_console_shm *s = console();
    tt_console_tty *t = s ? &s->tty : nullptr;
    if (!t || !(__atomic_load_n(&t->typed, __ATOMIC_ACQUIRE) | __atomic_load_n(&t->edited, __ATOMIC_ACQUIRE) | __atomic_load_n(&t->late, __ATOMIC_ACQUIRE))) return line ? 0 : n;
    Lock l(s);
    size_t edited = t->edited < n ? t->edited : n;
    const size_t typed = t->typed, late = t->late;
    t->edited -= n && !line ? (uint32_t)edited : t->edited;
    t->typed = t->late = 0;
    if (const char *key = n ? (const char *)memchr(b, '\r', edited) : nullptr) {
        const char *end = (const char *)memrchr(b, '\n', (size_t)(key - b));
        edited = end ? (size_t)(end + 1 - b) : 0;
    }
    return !line || typed > edited || (late && n && b[n - 1] != '\n') ? n - edited : 0;
}
/* SetConsoleMode: what is typed from now on is shown or not (bug: only a read changed that) */
void tt_tty_mode_changed(void)
{
    tt::KeepErrno ke;
    tt_console_shm *s = console();
    if (!s || !isatty(0)) return;
    if (!plain(s, TT_TTY_NONE)) tt_tty_signals();
    Lock l(s);
    if (console()) apply(s);
}
/* the process leaves the console. The last one gives the terminal back, and so does the one that a job control shell waits for:
 * the shell takes the terminal then, whoever still uses it. On every way out of the process, and in
 * FreeConsole. Async-signal-safe */
static void leave(bool ends)
{
    tt_console_shm *s = console();
    if (!s) return;
    const int e = errno;
    {
        Lock l(s);
        bool last = true;
        for (uint32_t &p : s->pids) {
            uint32_t v = l.me;
            if (__atomic_compare_exchange_n(&p, &v, 0u, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED) || !v) continue;
            if (s->tty.ours && last && alive(v)) last = false;
        }
        set_claim(&s->tty, l.me, TT_TTY_NONE);
        if (s->tty.creator == l.me) __atomic_store_n(&s->tty.others, TT_TTY_LEFT, __ATOMIC_RELEASE);
        const bool leader = s->tty.over != 2 && group == self && getpgid(getppid()) != group;
        if (ends && leader && s->tty.creator == l.me && !s->tty.over) s->tty.over = 1;
        if (last || leader) give_back(s);
        else apply(s);
        __atomic_store_n(&bound, false, __ATOMIC_RELEASE);               /* (a thread that still reads changes nothing any more) */
    }
    if (ends) test_wait();
    errno = e;
}
void tt_console_exit(void) { leave(true); }
