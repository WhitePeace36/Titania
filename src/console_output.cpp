/*
 * Console screen buffers (kernel32): the Windows cell grid of characters and attributes with a
 * cursor, kept as a model and drawn on the terminal with escape sequences, as conhost does on a
 * VT terminal.
 *
 *  - The primary buffer belongs to the terminal of stdout/stderr: the terminal's size, the cursor
 *    position it reports (CSI 6n) when stdin is the same terminal. Text written to it (WriteConsole,
 *    WriteFile) reaches the terminal unchanged and the model follows it (processed output: CR, LF,
 *    BS, TAB, wrapping, scrolling; escape sequences are passed over).
 *  - Cell operations (Write/Read/FillConsoleOutput*, ScrollConsoleScreenBuffer) change the model
 *    and redraw the cells they touch; cursor position/visibility, text attributes and the title
 *    become escape sequences.
 *  - CreateConsoleScreenBuffer makes off-screen buffers (memory only); SetConsoleActiveScreenBuffer
 *    shows one on the terminal's alternate screen and switches back.
 */
#include "titania.h"
#include "util/handle_rights.h"
#include "console_session.h"
#include "nt_io.h"
#include "util/poll_eintr.h"
#include "util/str_conv.h"
#include "util/fd_io.h"
#include "util/host_io.h"
#include "util/guest_array.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/keep_errno.h"
#include "util/sa_copy.h"
#include "util/mb_tail.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
extern bool tt_anticheat_eos_game(void);
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <new>
#include <string>
#include <vector>

extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);   /* sync.cpp */

extern int tt_console_tty_kind(HANDLE h);   /* kernel32.cpp: 'o' for a terminal output handle */
extern void tt_console_input_unread(const char *bytes, size_t n);   /* console_input.cpp */

namespace {

struct COORD_ { short X, Y; };
struct SMALL_RECT_ { short Left, Top, Right, Bottom; };
struct CHAR_INFO_ { union { WCHAR U; char A; } Char; WORD Attributes; };
struct CSBI_ { COORD_ dwSize, dwCursorPosition; WORD wAttributes; SMALL_RECT_ srWindow; COORD_ dwMaximumWindowSize; };
struct CSBIEX_ { ULONG cbSize; COORD_ dwSize, dwCursorPosition; WORD wAttributes; SMALL_RECT_ srWindow; COORD_ dwMaximumWindowSize; WORD wPopupAttributes; BOOL bFullscreenSupported; DWORD ColorTable[16]; };
static_assert(sizeof(CSBI_) == 22 && sizeof(CSBIEX_) == 96 && sizeof(CHAR_INFO_) == 4, "console structures");
struct CURSOR_INFO_ { DWORD dwSize; BOOL bVisible; };

constexpr DWORD ENABLE_PROCESSED_OUTPUT = 1, ENABLE_WRAP_AT_EOL_OUTPUT = 2;
constexpr int CSB_KIND = TT_CSB_KIND;
const DWORD default_colors[16] = { 0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0xc0c0c0,
                                   0x808080, 0xff0000, 0x00ff00, 0xffff00, 0x0000ff, 0xff00ff, 0x00ffff, 0xffffff };

using Cell = tt_console_cell;
/* NH-05: fixed-width shared-memory backing for exported non-primary CreateConsoleScreenBuffer buffers (32<->64 safe). */
constexpr uint32_t TT_ALT_BUF_MAGIC = 0x54435342u; /* "TCSB" */
struct tt_alt_buf_shm {
    uint32_t magic;
    uint32_t dims;
    int32_t top, cx, cy;
    int16_t win_l, win_t, win_r, win_b;
    uint16_t attr, popup;
    uint32_t mode;
    uint32_t cursor_size, cursor_visible;
    uint32_t colors[16];
    uint32_t pad;
    Cell cells[1];
};
static_assert(offsetof(tt_alt_buf_shm, cells) == 112, "tt_alt_buf_shm 32/64 ABI");

int rests;               /* atomic: how many buffers have Buffer::rest */
struct Buffer {
    int w = 80, h = 25;
    Cell *cells = nullptr;   /* rows in a ring starting at row `top`: scrolling moves no memory */
    int top = 0;
    int cx = 0, cy = 0;
    WORD attr = 0x07, popup = 0xF5;
    DWORD cursor_size = 25;
    bool cursor_visible = true;
    SMALL_RECT_ window = { 0, 0, 79, 24 };
    DWORD mode = 0x7;   /* PROCESSED | WRAP | VIRTUAL_TERMINAL_PROCESSING */
    DWORD colors[16];
    int fd = -1;        /* the terminal it is drawn on while active */
    bool primary = false;
    bool shm_backed = false;
    bool delayed_eol = false;
    bool sync_cursor = false;
    bool vt_bold = false;
    void *shm_map = nullptr;
    size_t shm_map_bytes = 0;
    int alt_fd = -1;
    tt_alt_buf_shm *alt_shm = nullptr;
    size_t alt_map_bytes = 0;
    tt_console_sess *sess = nullptr;
    int refs = 1;       /* handle references under console lock */
    unsigned rest_cp = 0;   /* the first bytes of a character that a write cut off (stream_text), in this code page */
    std::string rest;
    ~Buffer()
    {
        if (alt_shm) munmap(alt_shm, alt_map_bytes);
        if (alt_fd >= 0) close(alt_fd);
        if (shm_map) munmap(shm_map, shm_map_bytes);
        else if (!shm_backed) free(cells);
        tt_console_sess_release(sess);
    }
    bool alt_ensure_cells(size_t total, bool grow_fd)
    {
        if (alt_fd < 0 || !total) return false;
        size_t cells_bytes = 0, need = 0;
        if (!tt::checked_mul(total, sizeof(Cell), &cells_bytes) ||
            !tt::checked_add(offsetof(tt_alt_buf_shm, cells), cells_bytes, &need) ||
            need > (size_t)INT64_MAX) return false;
        struct stat st;
        if (fstat(alt_fd, &st) != 0) return false;
        if (st.st_size < 0 || (uint64_t)st.st_size < (uint64_t)need) {
            if (!grow_fd || !tt_fd_fill(alt_fd, need)) return false;
        }
        if (alt_map_bytes < need) {
            void *m = mmap(nullptr, need, PROT_READ | PROT_WRITE, MAP_SHARED, alt_fd, 0);
            if (m == MAP_FAILED) return false;
            if (alt_shm) munmap(alt_shm, alt_map_bytes);
            alt_shm = (tt_alt_buf_shm *)m;
            alt_map_bytes = need;
        }
        cells = alt_shm->cells;
        shm_backed = true;
        return true;
    }
    bool ensure_alt_shm()
    {
        if (primary) return false;
        if (alt_fd >= 0 && alt_shm) return true;
        size_t total = 0, cells_bytes = 0, need = 0;
        if (w <= 0 || h <= 0 || !tt::checked_mul((size_t)w, (size_t)h, &total) ||
            !tt::checked_mul(total, sizeof(Cell), &cells_bytes) ||
            !tt::checked_add(offsetof(tt_alt_buf_shm, cells), cells_bytes, &need) ||
            need > (size_t)INT64_MAX) return false;
        int mfd = (int)syscall(SYS_memfd_create, "titania-csb", 1u /* MFD_CLOEXEC */);
        if (mfd < 0) return false;
        if (!tt_fd_fill(mfd, need)) { close(mfd); return false; }
        void *m = mmap(nullptr, need, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
        if (m == MAP_FAILED) { close(mfd); return false; }
        auto *ashm = (tt_alt_buf_shm *)m;
        ashm->magic = TT_ALT_BUF_MAGIC;
        ashm->top = top; ashm->cx = cx; ashm->cy = cy;
        ashm->win_l = window.Left; ashm->win_t = window.Top;
        ashm->win_r = window.Right; ashm->win_b = window.Bottom;
        ashm->attr = attr; ashm->popup = popup;
        ashm->mode = mode;
        ashm->cursor_size = cursor_size;
        ashm->cursor_visible = cursor_visible ? 1u : 0u;
        memcpy(ashm->colors, colors, sizeof ashm->colors);
        if (cells) memcpy(ashm->cells, cells, cells_bytes);
        __atomic_store_n(&ashm->dims, (uint32_t)(uint16_t)w | ((uint32_t)(uint16_t)h << 16), __ATOMIC_RELEASE);
        if (!shm_backed) free(cells);
        alt_fd = mfd;
        alt_shm = ashm;
        alt_map_bytes = need;
        cells = ashm->cells;
        shm_backed = true;
        return true;
    }
    bool shm_ensure_cells(size_t total, bool grow_fd)
    {
        if (!sess || !sess->shm || !total) return false;
        if (total <= TT_CONSOLE_SHM_CELLS) {
            if (shm_map) { munmap(shm_map, shm_map_bytes); shm_map = nullptr; shm_map_bytes = 0; }
            if (!shm_backed) { free(cells); shm_backed = true; }
            cells = sess->shm->cells;
            return true;
        }
        size_t cells_bytes = 0, need = 0;
        if (!tt::checked_mul(total, sizeof(Cell), &cells_bytes) ||
            !tt::checked_add(offsetof(tt_console_shm, cells), cells_bytes, &need) ||
            need > (size_t)INT64_MAX) return false;
        struct stat st;
        if (fstat(sess->fd, &st) != 0) return false;
        if (st.st_size < 0 || (uint64_t)st.st_size < (uint64_t)need) {
            if (!grow_fd || !tt_fd_fill(sess->fd, need)) return false;
        }
        if (shm_map_bytes < need) {
            void *m = mmap(nullptr, need, PROT_READ | PROT_WRITE, MAP_SHARED, sess->fd, 0);
            if (m == MAP_FAILED) return false;
            if (shm_map) munmap(shm_map, shm_map_bytes);
            shm_map = m;
            shm_map_bytes = need;
        }
        if (!shm_backed) { free(cells); shm_backed = true; }
        cells = ((tt_console_shm *)shm_map)->cells;
        return true;
    }
    bool resize(int nw, int nh)
    {
        if (nw <= 0 || nh <= 0 || nw > 32767 || nh > 32767) return false;
        size_t total = 0, bytes = 0;
        if (!tt::checked_mul((size_t)nw, (size_t)nh, &total) ||
            !tt::checked_mul(total, sizeof(Cell), &bytes)) return false;
        Cell *n = (Cell *)malloc(bytes);
        if (!n) return false;
        for (size_t i = 0; i < total; i++) n[i] = Cell{ ' ', attr };
        for (int y = 0; y < h && y < nh; y++) for (int x = 0; x < w && x < nw; x++) n[(size_t)y * nw + x] = at(x, y);
        if (!primary && alt_fd >= 0 && alt_shm) {
            if (!alt_ensure_cells(total, true)) { free(n); return false; }
            memcpy(cells, n, total * sizeof(Cell));
            free(n);
        } else if ((shm_backed || primary) && sess && sess->shm) {
            if (!shm_ensure_cells(total, true)) { free(n); return false; }
            memcpy(cells, n, total * sizeof(Cell));
            free(n);
        } else {
            if (!shm_backed) free(cells);
            cells = n;
            shm_backed = false;
        }
        w = nw; h = nh; top = 0;
        if (cx >= w) cx = w - 1;
        if (cy >= h) cy = h - 1;
        delayed_eol = false;
        window = { 0, 0, (short)(w - 1), (short)(h - 1) };
        return true;
    }
    Cell &at(int x, int y) { return cells[(size_t)((top + y) % h) * w + x]; }
};

pthread_mutex_t lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
/* recursive for the console's own nesting, never held across the program's code: a no-suspend region */
__attribute__((constructor)) static void console_lock_region(void) { tt_mutex_region(&lock); }
Buffer *primary_buf;
Buffer *active;
pthread_mutex_t sess_cnt_lock = PTHREAD_MUTEX_INITIALIZER;   /* strict leaf lock: guards g_sess pointer for tt_console_sess_set_input_count (lock < qlock < sess_cnt_lock) */
tt_console_sess *g_sess;
tt_console_sess *g_last_freed_sess;
std::u16string title, original_title;

static void sess_add_pid(tt_console_shm *shm, uint32_t pid)
{
    tt::KeepErrno ke;
    if (!shm || !pid) return;
    for (size_t i = 0; i < TT_CONSOLE_SHM_MAXPIDS; i++)
        if (__atomic_load_n(&shm->pids[i], __ATOMIC_ACQUIRE) == pid) return;
    for (size_t i = 0; i < TT_CONSOLE_SHM_MAXPIDS; i++) {
        uint32_t cur = __atomic_load_n(&shm->pids[i], __ATOMIC_ACQUIRE);
        if (cur == 0 || (cur != pid && kill((pid_t)cur, 0) != 0 && errno == ESRCH)) {
            if (__atomic_compare_exchange_n(&shm->pids[i], &cur, pid, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
                return;
        }
    }
}
static void sess_remove_pid(tt_console_shm *shm, uint32_t pid)
{
    if (!shm || !pid) return;
    for (size_t i = 0; i < TT_CONSOLE_SHM_MAXPIDS; i++) {
        uint32_t cur = __atomic_load_n(&shm->pids[i], __ATOMIC_ACQUIRE);
        if (cur == pid) __atomic_compare_exchange_n(&shm->pids[i], &cur, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
}
static tt_console_sess *sess_ref(tt_console_sess *s)
{
    if (s) __atomic_add_fetch(&s->refs, 1, __ATOMIC_ACQ_REL);
    return s;
}
static void *con_mmap(void *a, size_t n, int p, int f, int fd, off_t o)
{
#ifdef __x86_64__
    if (::tt_anticheat_eos_game()) return (void *)syscall(SYS_mmap, a, n, p, f, fd, o);
#endif
    return mmap(a, n, p, f, fd, o);
}
static tt_console_sess *sess_from_fd(int fd)
{
    tt::KeepErrno ke;
    if (fd < 0) return nullptr;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(tt_console_shm)) {
        close(fd);
        return nullptr;
    }
    void *m = con_mmap(nullptr, sizeof(tt_console_shm), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) { close(fd); return nullptr; }
    auto *shm = (tt_console_shm *)m;
    if (shm->magic != TT_CONSOLE_SHM_MAGIC) { munmap(m, sizeof(tt_console_shm)); close(fd); return nullptr; }
    auto *s = new (std::nothrow) tt_console_sess{ fd, shm, 1 };
    if (!s) { munmap(m, sizeof(tt_console_shm)); close(fd); return nullptr; }
    return s;
}
static inline uint32_t pack_dims(int w, int h) { return (uint32_t)(uint16_t)w | ((uint32_t)(uint16_t)h << 16); }
static inline void wake_shm_inq(tt_console_sess *s)
{
    if (s && s->shm && __atomic_load_n(&s->shm->inq.waiters, __ATOMIC_ACQUIRE))
        syscall(SYS_futex, &s->shm->inq.seq, FUTEX_WAKE, INT_MAX, nullptr, nullptr, 0);
}
static tt_console_sess *sess_create_new(int w, int h, bool has_window)
{
    tt::KeepErrno ke;
    if (w <= 0 || h <= 0 || w > 32767 || h > 32767 || (uint64_t)w * (uint64_t)h > TT_CONSOLE_SHM_CELLS) { w = 80; h = 25; }
    int fd = (int)syscall(SYS_memfd_create, "titania-con2", 1u /* MFD_CLOEXEC */);
    if (fd < 0) return nullptr;
    if (!tt_fd_fill(fd, sizeof(tt_console_shm))) { close(fd); return nullptr; }
    void *m = con_mmap(nullptr, sizeof(tt_console_shm), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) { close(fd); return nullptr; }
    auto *shm = (tt_console_shm *)m;
    shm->magic = TT_CONSOLE_SHM_MAGIC;
    shm->orphaned = 0;
    shm->input_count = 0;
    shm->has_window = has_window ? 1u : 0u;
    shm->dims = pack_dims(w, h);
    shm->cx = 0; shm->cy = 0; shm->top = 0;
    shm->win_l = 0; shm->win_t = 0; shm->win_r = (int16_t)(w - 1); shm->win_b = (int16_t)(h - 1);
    shm->attr = 0x07; shm->popup = 0xF5;
    shm->out_mode = 0x7; shm->in_mode = 0x1F7;
    memcpy(shm->colors, default_colors, sizeof shm->colors);
    size_t total = (size_t)w * (size_t)h;
    for (size_t i = 0; i < total; i++) shm->cells[i] = Cell{ ' ', 0x07 };
    sess_add_pid(shm, (uint32_t)getpid());
    auto *s = new (std::nothrow) tt_console_sess{ fd, shm, 1 };
    if (!s) { munmap(m, sizeof(tt_console_shm)); close(fd); return nullptr; }
    return s;
}
static void shm_pull(Buffer *b)
{
    if (!b) return;
    if (!b->primary && b->alt_shm) {
        tt_alt_buf_shm *shm = b->alt_shm;
        const uint32_t dims = __atomic_load_n(&shm->dims, __ATOMIC_ACQUIRE);
        const int sw = (int)(dims & 0xFFFFu), sh = (int)(dims >> 16);
        size_t total = 0;
        if (sw > 0 && sh > 0 && sw <= 32767 && sh <= 32767 && tt::checked_mul((size_t)sw, (size_t)sh, &total) &&
            b->alt_ensure_cells(total, false)) {
            shm = b->alt_shm;
            b->w = sw; b->h = sh;
            b->top = shm->top % b->h;
            if (b->top < 0) b->top = 0;
            b->cx = shm->cx; if (b->cx < 0) b->cx = 0; if (b->cx >= b->w) b->cx = b->w - 1;
            b->cy = shm->cy; if (b->cy < 0) b->cy = 0; if (b->cy >= b->h) b->cy = b->h - 1;
            b->window = { shm->win_l, shm->win_t, shm->win_r, shm->win_b };
            b->attr = shm->attr;
            b->popup = shm->popup;
            b->mode = shm->mode;
            b->cursor_size = shm->cursor_size ? shm->cursor_size : 25;
            b->cursor_visible = shm->cursor_visible != 0;
            memcpy(b->colors, shm->colors, sizeof b->colors);
        }
        return;
    }
    if (!b->primary || !b->sess || !b->sess->shm) return;
    tt_console_shm *shm = b->sess->shm;
    const uint32_t dims = __atomic_load_n(&shm->dims, __ATOMIC_ACQUIRE);
    const int sw = (int)(dims & 0xFFFFu), sh = (int)(dims >> 16);
    size_t total = 0;
    if (sw > 0 && sh > 0 && sw <= 32767 && sh <= 32767 && tt::checked_mul((size_t)sw, (size_t)sh, &total) &&
        b->shm_ensure_cells(total, false)) {
        b->w = sw; b->h = sh;
        b->top = shm->top % b->h;
        if (b->top < 0) b->top = 0;
        b->cx = shm->cx; if (b->cx < 0) b->cx = 0; if (b->cx >= b->w) b->cx = b->w - 1;
        b->cy = shm->cy; if (b->cy < 0) b->cy = 0; if (b->cy >= b->h) b->cy = b->h - 1;
        b->window = { shm->win_l, shm->win_t, shm->win_r, shm->win_b };
        b->attr = shm->attr;
        b->popup = shm->popup;
        b->mode = shm->out_mode;
        memcpy(b->colors, shm->colors, sizeof b->colors);
    }
}
static void shm_push(Buffer *b)
{
    if (!b) return;
    if (!b->primary && b->alt_shm) {
        tt_alt_buf_shm *shm = b->alt_shm;
        shm->top = b->top;
        shm->cx = b->cx; shm->cy = b->cy;
        shm->win_l = b->window.Left; shm->win_t = b->window.Top;
        shm->win_r = b->window.Right; shm->win_b = b->window.Bottom;
        shm->attr = b->attr;
        shm->popup = b->popup;
        shm->mode = b->mode;
        shm->cursor_size = b->cursor_size;
        shm->cursor_visible = b->cursor_visible ? 1u : 0u;
        memcpy(shm->colors, b->colors, sizeof shm->colors);
        __atomic_store_n(&shm->dims, pack_dims(b->w, b->h), __ATOMIC_RELEASE);
        return;
    }
    if (!b->primary || !b->sess || !b->sess->shm) return;
    tt_console_shm *shm = b->sess->shm;
    if (b->shm_backed) {
        shm->top = b->top;
        shm->cx = b->cx; shm->cy = b->cy;
        shm->win_l = b->window.Left; shm->win_t = b->window.Top;
        shm->win_r = b->window.Right; shm->win_b = b->window.Bottom;
        shm->attr = b->attr;
        shm->popup = b->popup;
        shm->out_mode = b->mode;
        memcpy(shm->colors, b->colors, sizeof shm->colors);
        __atomic_store_n(&shm->dims, pack_dims(b->w, b->h), __ATOMIC_RELEASE);
    }
}
static tt_console_sess *ensure_sess_locked(int def_w = 80, int def_h = 25)
{
    if (!g_sess) {
        uint32_t sflags = 0;
        int pw = 0, ph = 0;
        bool has_sinfo = tt_spawn_console_info(&sflags, &pw, &ph);
        if (has_sinfo && (sflags & TT_SCON_PSEUDOCONSOLE) && pw > 0 && ph > 0) {
            def_w = pw; def_h = ph;
        }
        bool has_win = !(has_sinfo && (sflags & TT_SCON_NO_WINDOW));
        tt_console_sess *ns = sess_create_new(def_w, def_h, has_win);
        pthread_mutex_lock(&sess_cnt_lock);
        g_sess = ns;
        pthread_mutex_unlock(&sess_cnt_lock);
        tt_tty_bind(ns ? ns->fd : -1);
    }
    return g_sess;
}

/* ---- ConPTY VT100 output state (under `lock`) ---- */
struct PconVt {
    bool inited = false;
    bool broken = false;
    int cx = 0, cy = 0;
    WORD attr = 0x07;
    WCHAR pending_hi = 0;      /* trailing UTF-16 high surrogate awaiting low surrogate in next write */
} pcon_vt;

static void pcon_flush_hi(std::string &out)
{
    if (!pcon_vt.pending_hi) return;
    pcon_vt.pending_hi = 0;
    out += "\xEF\xBF\xBD";
}
static void pcon_append_surrogate_pair(std::string &out, WCHAR hi, WCHAR lo)
{
    const uint32_t cp = 0x10000u + (((uint32_t)(hi - 0xD800u) << 10) | (uint32_t)(lo - 0xDC00u));
    const char utf8[4] = {
        (char)(0xF0u | (cp >> 18)),
        (char)(0x80u | ((cp >> 12) & 0x3Fu)),
        (char)(0x80u | ((cp >> 6) & 0x3Fu)),
        (char)(0x80u | (cp & 0x3Fu)),
    };
    out.append(utf8, 4);
}

static int pcon_out_fd()
{
    if (pcon_vt.broken) return -1;
    return tt_pcon_out_fd();
}
static void pcon_write(const std::string &out)
{
    tt::KeepErrno ke;
    int fd = pcon_out_fd();
    if (fd < 0 || out.empty()) return;
    size_t off = 0;
    while (off < out.size()) {
        ssize_t r = write(fd, out.data() + off, out.size() - off);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            short rev = 0;
            int pr = tt_poll_fd_eintr(fd, POLLOUT, 500, &rev);
            if (pr > 0 && (rev & POLLOUT) && !(rev & (POLLERR | POLLHUP | POLLNVAL))) continue;
            if (pr < 0 || (rev & (POLLERR | POLLHUP | POLLNVAL))) pcon_vt.broken = true;
            break;   /* transient backpressure (pr == 0): bail on this flush without permanently silencing output */
        }
        if (r <= 0) { pcon_vt.broken = true; break; }
        off += (size_t)r;
    }
}
static bool pcon_ensure_init(std::string &out)
{
    if (pcon_vt.inited) return false;
    pcon_vt.inited = true;
    pcon_vt.cx = 0; pcon_vt.cy = 0;
    pcon_vt.attr = 0x07;
    out += "\033[2J\033[m\033[H";
    return true;
}
static void pcon_sgr(std::string &out, WORD a)
{
    WORD old_a = pcon_vt.attr & 0xFFu, new_a = a & 0xFFu;
    if (new_a == old_a) return;
    pcon_flush_hi(out);
    pcon_vt.attr = new_a;
    if (new_a == 0x07u) { out += "\033[m"; return; }
    auto ansi = [](int c) { return (c & 4 ? 1 : 0) | (c & 2 ? 2 : 0) | (c & 1 ? 4 : 0); };
    if ((new_a & 0x0Fu) != (old_a & 0x0Fu)) {
        int fg = new_a & 0x0Fu;
        char b[16]; snprintf(b, sizeof b, "\033[%dm", (fg & 8 ? 90 : 30) + ansi(fg));
        out += b;
    }
    if ((new_a & 0xF0u) != (old_a & 0xF0u)) {
        int bg = (new_a >> 4) & 0x0Fu;
        char b[16]; snprintf(b, sizeof b, "\033[%dm", (bg & 8 ? 100 : 40) + ansi(bg));
        out += b;
    }
}
static void pcon_move_abs(std::string &out, Buffer *b, int x, int y)
{
    pcon_flush_hi(out);
    int ry = y - b->window.Top;
    if (x == 0 && ry == 0) out += "\033[H";
    else { char s[32]; snprintf(s, sizeof s, "\033[%d;%dH", ry + 1, x + 1); out += s; }
    pcon_vt.cx = x; pcon_vt.cy = ry;
}
static inline void append_cell_u16(std::u16string &run, Buffer *b, int &x, int y, int x1)
{
    WCHAR ch = b->at(x, y).ch;
    if (ch >= 0xD800 && ch <= 0xDBFF && x + 1 <= x1 && x + 1 < b->w) {
        WCHAR lo = b->at(x + 1, y).ch;
        if (lo >= 0xDC00 && lo <= 0xDFFF) {
            run.push_back((char16_t)ch);
            run.push_back((char16_t)lo);
            x++;
            return;
        }
    }
    if (ch >= 0xD800 && ch <= 0xDFFF) run.push_back((char16_t)0xFFFD);
    else run.push_back((char16_t)(ch >= 0x20 ? ch : ' '));
}
static void pcon_emit_cells(std::string &out, Buffer *b, int y, int x0, int x1)
{
    pcon_flush_hi(out);
    std::u16string run;
    for (int x = x0; x <= x1 && x < b->w; x++) {
        Cell &c = b->at(x, y);
        if ((c.attr & 0xFFu) != (pcon_vt.attr & 0xFFu)) {
            if (!run.empty()) { out += tt_u16_to_utf8(run); run.clear(); }
            pcon_sgr(out, c.attr);
        }
        append_cell_u16(run, b, x, y, x1);
    }
    if (!run.empty()) out += tt_u16_to_utf8(run);
    pcon_vt.cx = x1 + 1;
}
static void pcon_draw_span(Buffer *b, int cx0, int cy0, DWORD wrote)
{
    if (b != active || pcon_out_fd() < 0 || !wrote) return;
    int last_idx = cy0 * b->w + cx0 + (int)wrote - 1;
    int y0 = cy0, y1 = last_idx / b->w, x1 = last_idx % b->w;
    if (y0 < b->window.Top) { y0 = b->window.Top; cx0 = 0; }
    if (y1 > b->window.Bottom) { y1 = b->window.Bottom; x1 = b->w - 1; }
    if (y0 > y1) return;
    std::string out;
    pcon_ensure_init(out);
    out += "\033[?25l";
    if (y0 == y1) {
        pcon_sgr(out, b->at(cx0, y0).attr);
        if (cx0 != pcon_vt.cx || (y0 - b->window.Top) != pcon_vt.cy) pcon_move_abs(out, b, cx0, y0);
        pcon_emit_cells(out, b, y0, cx0, x1);
    } else {
        pcon_sgr(out, b->at(0, y0).attr);
        pcon_move_abs(out, b, 0, y0);
        for (int y = y0; y < y1; y++) {
            pcon_emit_cells(out, b, y, 0, b->w - 1);
            out += "\r\n";
            pcon_vt.cx = 0; pcon_vt.cy = y + 1 - b->window.Top;
        }
        int end_x = x1;
        for (int x = b->w - 1; x > end_x; x--) {
            Cell &c = b->at(x, y1);
            if (c.ch != ' ' || (c.attr & 0xFFu) != 0x07u) { end_x = x; break; }
        }
        pcon_emit_cells(out, b, y1, 0, end_x);
        if (end_x < b->w - 1) out += "\033[K";
    }
    if (pcon_vt.cx != b->cx || pcon_vt.cy != b->cy - b->window.Top) pcon_move_abs(out, b, b->cx, b->cy);
    out += "\033[?25h";
    pcon_write(out);
}
static void pcon_draw_rect(Buffer *b, int l0, int t0, int r0, int b0)
{
    if (b != active || pcon_out_fd() < 0) return;
    if (t0 < b->window.Top) t0 = b->window.Top;
    if (b0 > b->window.Bottom) b0 = b->window.Bottom;
    if (l0 < 0) l0 = 0;
    if (r0 >= b->w) r0 = b->w - 1;
    if (l0 > r0 || t0 > b0) return;
    std::string out;
    pcon_ensure_init(out);
    out += "\033[?25l";
    pcon_sgr(out, b->at(l0, t0).attr);
    for (int y = t0; y <= b0; y++) {
        if (y == t0 || l0 > 0) pcon_move_abs(out, b, l0, y);
        else { out += "\r\n"; pcon_vt.cx = 0; pcon_vt.cy = y - b->window.Top; }
        pcon_emit_cells(out, b, y, l0, r0);
    }
    pcon_move_abs(out, b, b->cx, b->cy);
    out += "\033[?25h";
    pcon_write(out);
}
static void pcon_draw_screen(Buffer *b)
{
    if (b != active || pcon_out_fd() < 0) return;
    std::string out;
    pcon_ensure_init(out);
    out += "\033[?25l";
    if (pcon_vt.cx != 0 || pcon_vt.cy != 0) pcon_move_abs(out, b, 0, b->window.Top);
    for (int y = b->window.Top; y <= b->window.Bottom && y < b->h; y++) {
        int end_x = -1;
        for (int x = b->w - 1; x >= 0; x--) {
            Cell &c = b->at(x, y);
            if (c.ch != ' ' || (c.attr & 0xFFu) != 0x07u) { end_x = x; break; }
        }
        if (end_x >= 0) pcon_emit_cells(out, b, y, 0, end_x);
        if (end_x < b->w - 1) { pcon_sgr(out, 0x07); out += "\033[K"; }
        if (y < b->window.Bottom && y + 1 < b->h) out += "\r\n";
    }
    pcon_move_abs(out, b, b->cx, b->cy);
    out += "\033[?25h";
    pcon_write(out);
}
static void pcon_set_cursor(Buffer *b)
{
    if (b != active || pcon_out_fd() < 0) return;
    int ry = b->cy - b->window.Top;
    if (b->cx == pcon_vt.cx && ry == pcon_vt.cy) return;
    std::string out;
    pcon_ensure_init(out);
    pcon_flush_hi(out);
    if (ry == pcon_vt.cy && b->cx == pcon_vt.cx - 1) {
        out += '\b';
        pcon_vt.cx = b->cx;
        pcon_write(out);
        return;
    }
    out += "\033[?25l";
    if (ry == pcon_vt.cy && b->cx > pcon_vt.cx) {
        char s[32]; snprintf(s, sizeof s, "\033[%dC", b->cx - pcon_vt.cx);
        out += s; pcon_vt.cx = b->cx;
    } else {
        pcon_move_abs(out, b, b->cx, b->cy);
    }
    out += "\033[?25h";
    pcon_write(out);
}

/* ---- terminal output ---- */
/* SGR for a Windows attribute (BGR color bits -> ANSI RGB) */
void sgr(std::string &out, WORD a)
{
    auto ansi = [](int c) { return (c & 4 ? 1 : 0) | (c & 2 ? 2 : 0) | (c & 1 ? 4 : 0); };
    int fg = a & 0xF, bg = (a >> 4) & 0xF;
    char b[48];
    snprintf(b, sizeof b, "\033[0;%d;%d%s%sm", (fg & 8 ? 90 : 30) + ansi(fg), (bg & 8 ? 100 : 40) + ansi(bg),
             a & 0x4000 ? ";7" : "", a & 0x8000 ? ";4" : "");
    out += b;
}
void move(std::string &out, Buffer *b, int x, int y) { char s[32]; snprintf(s, sizeof s, "\033[%d;%dH", y - b->window.Top + 1, x + 1); out += s; }
void flush_fd(int fd, const std::string &out)
{
    tt::KeepErrno ke;
    if (fd < 0 || out.empty()) return;
    size_t off = 0;
    while (off < out.size()) {
        ssize_t r = write(fd, out.data() + off, out.size() - off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        off += (size_t)r;
    }
}
void flush(Buffer *b, const std::string &out)
{
    if (b != active || b->fd < 0 || out.empty()) return;
    flush_fd(b->fd, out);
}
/* build redraw bytes for cells (x0..x1 on rows y0..y1, inclusive) and cursor */
void build_draw(std::string &out, Buffer *b, int x0, int y0, int x1, int y1)
{
    int top = b->window.Top, bottom = b->window.Bottom;
    WORD cur = 0xFFFF;
    std::u16string run;
    for (int y = y0 < top ? top : y0; y <= y1 && y <= bottom && y < b->h; y++) {
        move(out, b, x0, y);
        run.clear();
        for (int x = x0; x <= x1 && x < b->w; x++) {
            Cell &c = b->at(x, y);
            if (c.attr != cur) {
                if (!run.empty()) { out += tt_u16_to_utf8(run); run.clear(); }
                sgr(out, c.attr);
                cur = c.attr;
            }
            append_cell_u16(run, b, x, y, x1);
        }
        if (!run.empty()) out += tt_u16_to_utf8(run);
    }
    sgr(out, b->attr);
    move(out, b, b->cx, b->cy);
}
/* redraw cells (x0..x1 on rows y0..y1, inclusive) and put the cursor back */
void draw(Buffer *b, int x0, int y0, int x1, int y1)
{
    if (b != active || b->fd < 0) return;
    b->sync_cursor = false;
    std::string out;
    build_draw(out, b, x0, y0, x1, y1);
    flush(b, out);
}
void build_draw_all(std::string &out, Buffer *b)
{
    if (b != active || b->fd < 0) return;
    b->sync_cursor = false;
    out += "\033[2J";
    build_draw(out, b, 0, b->window.Top, b->w - 1, b->window.Bottom);
    out += b->cursor_visible ? "\033[?25h" : "\033[?25l";
}
void draw_all(Buffer *b)
{
    if (b != active || b->fd < 0) return;
    std::string out;
    build_draw_all(out, b);
    flush(b, out);
}

/* the cursor position the terminal reports, when stdin is the same terminal */
bool query_cursor(int fd, int *x, int *y)
{
    tt::KeepErrno ke;
    if (!isatty(0) || !isatty(fd)) return false;
    if (!tt_console_tty_claim(true)) return false;   /* a thread or another process reads the keys: the report would be one */
    bool ok = false;
    ssize_t wr;
    do { wr = write(fd, "\033[6n", 4); } while (wr < 0 && errno == EINTR);
    if (wr == 4) {
        tt_tty_asked();                        /* (this claim keeps the other readers away until here) */
        std::string got;
        for (int tries = 0; tries < 20 && tt_tty_owes(); tries++) {   /* an earlier question can be open too: the last answer counts */
            if (tt_poll_fd_eintr(0, POLLIN, 10) <= 0) continue;
            char buf[64];
            ssize_t n;
            do { n = read(0, buf, sizeof buf); } while (n < 0 && errno == EINTR);
            if (n > 0) got.append(buf, (size_t)n);
            while (tt_tty_answer(got, x, y) != std::string::npos) ok = !tt_tty_owes();
        }
        if (!got.empty()) tt_console_input_unread(got.data(), got.size());   /* keys typed meanwhile */
    }
    tt_console_tty_claim(false);
    return ok;
}

Buffer *new_buffer(int w, int h)
{
    if (w <= 0 || h <= 0 || w > 32767 || h > 32767) { w = 80; h = 25; }
    size_t total = 0, bytes = 0;
    if (!tt::checked_mul((size_t)w, (size_t)h, &total) || !tt::checked_mul(total, sizeof(Cell), &bytes)) return nullptr;
    Buffer *b = new (std::nothrow) Buffer;
    if (!b) return nullptr;
    b->cells = (Cell *)malloc(bytes);
    if (!b->cells) { delete b; return nullptr; }
    memcpy(b->colors, default_colors, sizeof b->colors);
    for (size_t i = 0; i < total; i++) b->cells[i] = Cell{ ' ', b->attr };
    b->w = w; b->h = h;
    b->window = { 0, 0, (short)(w - 1), (short)(h - 1) };
    return b;
}
volatile sig_atomic_t out_resized = 0;

static void sync_winch(Buffer *b)
{
    tt::KeepErrno ke;
    if (!b || !b->primary || b->fd < 0 || pcon_out_fd() >= 0) return;
    if (!__atomic_load_n(&out_resized, __ATOMIC_ACQUIRE)) return;
    __atomic_store_n(&out_resized, 0, __ATOMIC_RELEASE);
    if (isatty(0) && !tt_tty_fg()) return;
    struct winsize ws = {};
    if (ioctl(b->fd, TIOCGWINSZ, &ws) || !ws.ws_col || !ws.ws_row) return;
    int nw = ws.ws_col, nh = ws.ws_row;
    if (nw > 32767 || nh > 32767) return;
    int old_ww = b->window.Right - b->window.Left + 1;
    int old_wh = b->window.Bottom - b->window.Top + 1;
    if (nw == old_ww && nh == old_wh) return;
    bool track_term = (b->w == old_ww && b->h == old_wh);
    int bw = track_term ? nw : (nw > b->w ? nw : b->w);
    int bh = track_term ? nh : (nh > b->h ? nh : b->h);
    SMALL_RECT_ prev_win = b->window;
    if (bw != b->w || bh != b->h) {
        if (!b->resize(bw, bh)) return;
    }
    int wl = track_term ? 0 : prev_win.Left;
    int wt = track_term ? 0 : prev_win.Top;
    if (wl + nw > b->w) wl = b->w - nw;
    if (wl < 0) wl = 0;
    if (wt + nh > b->h) wt = b->h - nh;
    if (wt < 0) wt = 0;
    b->window = { (short)wl, (short)wt, (short)(wl + nw - 1), (short)(wt + nh - 1) };
    shm_push(b);
}

/* the terminal's buffer, made on first use */
Buffer *primary(int fd)
{
    tt::KeepErrno ke;
    if (!primary_buf) {
        struct winsize ws = {};
        int w = 80, h = 25;
        uint32_t sflags = 0; int pw = 0, ph = 0;
        if (fd >= 0 && isatty(fd) && pcon_out_fd() < 0) tt_console_ensure_winch();
        if (tt_spawn_console_info(&sflags, &pw, &ph) && (sflags & TT_SCON_PSEUDOCONSOLE) && pw > 0 && ph > 0) {
            w = pw; h = ph;
        } else if (fd >= 0 && !ioctl(fd, TIOCGWINSZ, &ws) && ws.ws_col && ws.ws_row &&
                   ws.ws_col <= 32767 && ws.ws_row <= 32767) {
            w = ws.ws_col; h = ws.ws_row;
        }
        tt_console_sess *s = ensure_sess_locked(w, h);
        const uint32_t sdims = (s && s->shm) ? __atomic_load_n(&s->shm->dims, __ATOMIC_ACQUIRE) : 0;
        const int sw = (int)(sdims & 0xFFFFu), sh = (int)(sdims >> 16);
        if (s && s->shm && sw > 0 && sh > 0 && sw <= 32767 && sh <= 32767) {
            primary_buf = new (std::nothrow) Buffer;
            if (!primary_buf) return nullptr;
            primary_buf->primary = true;
            primary_buf->shm_backed = true;
            primary_buf->sess = sess_ref(s);
            primary_buf->cells = s->shm->cells;
            primary_buf->w = 80; primary_buf->h = 25;
            shm_pull(primary_buf);
        } else {
            primary_buf = new_buffer(w, h);
            if (!primary_buf) return nullptr;
            primary_buf->primary = true;
            primary_buf->sess = sess_ref(s);
        }
        primary_buf->fd = (fd >= 0 && isatty(fd)) ? fd : -1;
        int x, y;
        if (primary_buf->fd >= 0 && query_cursor(primary_buf->fd, &x, &y)) {
            primary_buf->cx = x < primary_buf->w ? x : primary_buf->w - 1;
            primary_buf->cy = y < primary_buf->h ? y : primary_buf->h - 1;
            shm_push(primary_buf);
        }
        if (!active) active = primary_buf;
    } else {
        shm_pull(primary_buf);
        sync_winch(primary_buf);
    }
    return primary_buf;
}

/* the buffer of a handle: an off-screen buffer object, ConDrv\Output, or the terminal's */
Buffer *buffer_of(HANDLE h, DWORD *rights = nullptr)
{
    tt::KeepErrno ke;
    if (rights) *rights = 0;
    if (!tt_console_attached()) return nullptr;
    DWORD acc = 0;
    tt::Ref o = rights ? tt_ref_rights(h, TT_OBJ_CUSTOM, &acc) : tt::handle(h, TT_OBJ_CUSTOM);
    if (o) {
        if (o->u.custom.kind == CSB_KIND) {
            if (rights) *rights = acc;
            Buffer *b = (Buffer *)o->u.custom.data;
            if (b) {
                if (b->primary) { shm_pull(b); sync_winch(b); }
                else if (b->alt_shm) shm_pull(b);
            }
            return b;
        }
        if (o->u.custom.kind == TT_CONDRV_OUT_KIND) {
            if (rights) *rights = acc;
            Buffer *b = active ? active : primary(isatty(1) ? 1 : -1);
            if (b) {
                if (b->primary) { shm_pull(b); sync_winch(b); }
                else if (b->alt_shm) shm_pull(b);
            }
            return b;
        }
        return nullptr;
    }
    if (tt_console_tty_kind(h) != 'o') return nullptr;
    HANDLE s = h;
    if (h == (HANDLE)(LONG_PTR)-11) s = tt_std_handle(1); else if (h == (HANDLE)(LONG_PTR)-12) s = tt_std_handle(2);
    tt::Ref f = rights ? tt_ref_rights(s, TT_OBJ_FILE, &acc) : tt::handle(s, TT_OBJ_FILE);
    if (rights) *rights = acc;
    return primary(f ? f->u.file.fd : 1);
}
/* the buffer for an API call; sets ERROR_INVALID_HANDLE */
Buffer *get(HANDLE h, DWORD *rights = nullptr)
{
    Buffer *b = buffer_of(h, rights);
    if (!b) tt_set_last_error(ERROR_INVALID_HANDLE);
    return b;
}

void scroll_up(Buffer *b)
{
    b->top = (b->top + 1) % b->h;
    b->delayed_eol = false;
    for (int x = 0; x < b->w; x++) b->at(x, b->h - 1) = Cell{ ' ', b->attr };
}
void newline(Buffer *b) { b->cx = 0; b->delayed_eol = false; if (++b->cy >= b->h) { b->cy = b->h - 1; scroll_up(b); } }

/* apply CSI cursor moves (CUP/HVP/CUU/CUD/CUF/CUB/CNL/CPL/CHA/VPA), erase (ED/EL), and SGR to the buffer model */
static void apply_csi(Buffer *b, const WCHAR *params, size_t plen, WCHAR fin, int *x0, int *y0, int *x1, int *y1)
{
    if (plen > 0 && (params[0] == '?' || params[0] == '>' || params[0] == '<' || params[0] == '=')) return;
    int p[16] = {};
    size_t np = 0;
    bool in_num = false;
    for (size_t k = 0; k < plen; k++) {
        WCHAR ch = params[k];
        if (ch >= '0' && ch <= '9') {
            if (!in_num) { if (np < 16) { p[np] = 0; in_num = true; } }
            if (in_num && np < 16 && p[np] < 100000) p[np] = p[np] * 10 + (ch - '0');
        } else if (ch == ';') {
            if (!in_num && np < 16) p[np] = 0;
            if (np < 16) np++;
            in_num = false;
        } else {
            return;   /* intermediate or unknown parameter byte */
        }
    }
    if (in_num && np < 16) np++;
    auto p1 = [&](size_t idx) -> int { return (idx < np && p[idx] > 0) ? p[idx] : 1; };
    auto p0 = [&](size_t idx) -> int { return idx < np ? p[idx] : 0; };
    const int wt = b->window.Top < 0 ? 0 : (b->window.Top < b->h ? b->window.Top : b->h - 1);
    const int wb = b->window.Bottom < wt ? wt : (b->window.Bottom < b->h ? b->window.Bottom : b->h - 1);
    auto clamp_i = [](int v, int lo, int hi) -> int { return v < lo ? lo : (v > hi ? hi : v); };
    auto mark = [&](int x, int y) {
        if (!x0 || !y0 || !x1 || !y1) return;
        if (*y0 > y || (*y0 == y && *x0 > x)) { *x0 = x; *y0 = y; }
        if (*y1 < y || (*y1 == y && *x1 < x)) { *x1 = x; *y1 = y; }
    };
    auto clear_range = [&](int sx, int sy, int ex, int ey) {
        for (int y = sy; y <= ey; y++) {
            int lx = (y == sy) ? sx : 0;
            int rx = (y == ey) ? ex : (b->w - 1);
            for (int x = lx; x <= rx; x++) b->at(x, y) = Cell{ ' ', b->attr };
            if (lx <= rx) { mark(lx, y); mark(rx, y); }
        }
    };
    switch (fin) {
    case 'H': case 'f':
        b->cy = clamp_i(wt + p1(0) - 1, wt, wb);
        b->cx = clamp_i(p1(1) - 1, 0, b->w - 1);
        b->delayed_eol = false;
        break;
    case 'A':
        b->cy = clamp_i(b->cy - p1(0), wt, wb);
        b->delayed_eol = false;
        break;
    case 'B':
        b->cy = clamp_i(b->cy + p1(0), wt, wb);
        b->delayed_eol = false;
        break;
    case 'C':
        b->cx = clamp_i(b->cx + p1(0), 0, b->w - 1);
        b->delayed_eol = false;
        break;
    case 'D':
        b->cx = clamp_i(b->cx - p1(0), 0, b->w - 1);
        b->delayed_eol = false;
        break;
    case 'E':
        b->cy = clamp_i(b->cy + p1(0), wt, wb);
        b->cx = 0;
        b->delayed_eol = false;
        break;
    case 'F':
        b->cy = clamp_i(b->cy - p1(0), wt, wb);
        b->cx = 0;
        b->delayed_eol = false;
        break;
    case 'G': case '`':
        b->cx = clamp_i(p1(0) - 1, 0, b->w - 1);
        b->delayed_eol = false;
        break;
    case 'd':
        b->cy = clamp_i(wt + p1(0) - 1, wt, wb);
        b->delayed_eol = false;
        break;
    case 'J': {
        int m = p0(0);
        b->delayed_eol = false;
        if (m == 0) clear_range(b->cx, b->cy, b->w - 1, wb);
        else if (m == 1) clear_range(0, wt, b->cx, b->cy);
        else if (m == 2 || m == 3) clear_range(0, wt, b->w - 1, wb);
        break;
    }
    case 'K': {
        int m = p0(0);
        b->delayed_eol = false;
        if (m == 0) clear_range(b->cx, b->cy, b->w - 1, b->cy);
        else if (m == 1) clear_range(0, b->cy, b->cx, b->cy);
        else if (m == 2) clear_range(0, b->cy, b->w - 1, b->cy);
        break;
    }
    case 'm': {
        auto win_col = [](int c) -> WORD { return (WORD)((c & 1 ? 4 : 0) | (c & 2 ? 2 : 0) | (c & 4 ? 1 : 0)); };
        if (np == 0) { b->attr = 0x07; b->vt_bold = false; break; }
        for (size_t k = 0; k < np; k++) {
            int v = p[k];
            if (v == 0) { b->attr = 0x07; b->vt_bold = false; }
            else if (v == 1) { b->vt_bold = true; b->attr |= 0x08; }
            else if (v == 4) b->attr |= 0x8000;
            else if (v == 7) b->attr |= 0x4000;
            else if (v == 22) { b->vt_bold = false; b->attr &= ~0x08; }
            else if (v == 24) b->attr &= ~0x8000;
            else if (v == 27) b->attr &= ~0x4000;
            else if (v >= 30 && v <= 37) b->attr = (WORD)((b->attr & ~0x0Fu) | win_col(v - 30) | (b->vt_bold ? 0x08 : 0));
            else if (v == 39) b->attr = (WORD)((b->attr & ~0x0Fu) | 0x07 | (b->vt_bold ? 0x08 : 0));
            else if (v >= 40 && v <= 47) b->attr = (WORD)((b->attr & ~0xF0u) | (win_col(v - 40) << 4));
            else if (v == 49) b->attr = (WORD)(b->attr & ~0xF0u);
            else if (v >= 90 && v <= 97) b->attr = (WORD)((b->attr & ~0x0Fu) | win_col(v - 90) | 0x08);
            else if (v >= 100 && v <= 107) b->attr = (WORD)((b->attr & ~0xF0u) | ((win_col(v - 100) | 0x08) << 4));
            else if ((v == 38 || v == 48) && k + 1 < np) {
                if (p[k + 1] == 5) k += 2;
                else if (p[k + 1] == 2) k += 4;
            }
        }
        break;
    }
    default:
        break;
    }
}

/* text into the model as processed output would place it; VT CSI cursor/erase/SGR update the model */
void put_text(Buffer *b, const WCHAR *s, size_t n, int *x0, int *y0, int *x1, int *y1)
{
    bool processed = b->mode & ENABLE_PROCESSED_OUTPUT, wrap = b->mode & ENABLE_WRAP_AT_EOL_OUTPUT;
    bool vt_delay = wrap && (b->mode & 4) && pcon_out_fd() >= 0;
    int top_scrolls = 0, start_x = b->cx;
    for (size_t i = 0; i < n; i++) {
        WCHAR c = s[i];
        if (processed && c == 0x1B && (b->mode & 4) && i + 1 < n) {   /* VT sequence: CSI ... final, OSC ... BEL/ST, ESC x */
            if (s[i + 1] == '[') {
                size_t p0 = i + 2;
                i += 2;
                while (i < n && !(s[i] >= 0x40 && s[i] <= 0x7E)) i++;
                if (i < n) apply_csi(b, s + p0, i - p0, s[i], x0, y0, x1, y1);
                continue;
            }
            if (s[i + 1] == ']') { i += 2; while (i < n && s[i] != 7 && !(s[i] == 0x1B && i + 1 < n && s[i + 1] == '\\')) i++; if (i < n && s[i] == 0x1B) i++; continue; }
            i++;
            continue;
        }
        if (processed) {
            if (c == '\r') { b->cx = 0; b->delayed_eol = false; start_x = 0; continue; }
            if (c == '\n') { int was = b->cy; newline(b); start_x = 0; if (b->cy == was) top_scrolls++; continue; }
            if (c == '\b') { b->delayed_eol = false; if (b->cx > 0) b->cx--; continue; }
            if (c == '\t') { b->delayed_eol = false; int to = (b->cx / 8 + 1) * 8; if (to >= b->w) to = b->w - 1; while (b->cx < to) { b->at(b->cx, b->cy) = Cell{ ' ', b->attr }; b->cx++; } continue; }
            if (c == 7) continue;
        }
        if (b->delayed_eol) {
            int was = b->cy;
            newline(b);
            start_x = 0;
            if (b->cy == was) top_scrolls++;
        }
        b->at(b->cx, b->cy) = Cell{ c, b->attr };
        if (*y0 > b->cy || (*y0 == b->cy && *x0 > b->cx)) { *x0 = b->cx; *y0 = b->cy; }
        if (*y1 < b->cy || (*y1 == b->cy && *x1 < b->cx)) { *x1 = b->cx; *y1 = b->cy; }
        /* the last column: with wrapping + VT mode (ConPTY), cursor stays at w-1 with delayed EOL;
         * with wrapping without VT mode, cursor moves to the next line at once;
         * without wrapping, conhost wraps X back to the start of the write run on the same row */
        if (b->cx + 1 < b->w) {
            b->cx++;
        } else if (wrap) {
            if (vt_delay) b->delayed_eol = true;
            else { int was = b->cy; newline(b); start_x = 0; if (b->cy == was) top_scrolls++; }
        } else {
            b->cx = start_x;
        }
    }
    if (top_scrolls) { *y0 = 0; *x0 = 0; *y1 = b->h - 1; *x1 = b->w - 1; }
}

/* ConPTY WriteConsoleW emitter: updates model and emits Win10/11 ConPTY VT sequences */
static void pcon_write_console(Buffer *b, const WCHAR *s, size_t n)
{
    if (!n) return;
    bool processed = (b->mode & ENABLE_PROCESSED_OUTPUT) != 0;
    bool wrap = (b->mode & ENABLE_WRAP_AT_EOL_OUTPUT) != 0;
    bool vt_mode = (b->mode & 4) != 0;
    int orig_cx = b->cx, orig_cy = b->cy;
    bool was_delayed = b->delayed_eol;

    /* Detect complex redraw patterns: non-wrap overwrite, mid-line CR+overwrite, or non-bottom wrap with VT */
    bool has_cr_overwrite = false;
    bool wrote_before_cr = false, saw_cr = false;
    bool has_nowrap_wrap = false, nowrap_pending = false;
    bool has_midscreen_wrap = false;
    {
        int tx = b->cx, ty = b->cy;
        bool tdel = b->delayed_eol;
        int sx = tx;
        for (size_t i = 0; i < n; i++) {
            WCHAR c = s[i];
            if (processed && c == 0x1B && vt_mode && i + 1 < n) {
                if (s[i + 1] == '[') { i += 2; while (i < n && !(s[i] >= 0x40 && s[i] <= 0x7E)) i++; continue; }
                if (s[i + 1] == ']') { i += 2; while (i < n && s[i] != 7 && !(s[i] == 0x1B && i + 1 < n && s[i + 1] == '\\')) i++; if (i < n && s[i] == 0x1B) i++; continue; }
                i++;
                continue;
            }
            if (processed && c == '\r') { tx = 0; tdel = false; sx = 0; nowrap_pending = false; if (wrote_before_cr) saw_cr = true; continue; }
            if (processed && c == '\n') { tx = 0; tdel = false; sx = 0; nowrap_pending = false; if (ty + 1 < b->h) ty++; wrote_before_cr = false; saw_cr = false; continue; }
            if (processed && c == '\b') { tdel = false; nowrap_pending = false; if (tx > 0) tx--; continue; }
            if (processed && c == '\t') { tdel = false; nowrap_pending = false; int to = (tx / 8 + 1) * 8; if (to >= b->w) to = b->w - 1; tx = to; continue; }
            if (processed && c == 7) continue;
            if (saw_cr) has_cr_overwrite = true;
            if (nowrap_pending) has_nowrap_wrap = true;
            if (tdel) {
                tdel = false; tx = 0; sx = 0;
                if (ty + 1 < b->h) {
                    if (!was_delayed && orig_cx > 0 && vt_mode && ty == orig_cy) has_midscreen_wrap = true;
                    ty++;
                }
            }
            wrote_before_cr = true;
            if (tx + 1 < b->w) tx++;
            else if (wrap) {
                if (vt_mode) tdel = true;
                else { tx = 0; sx = 0; if (ty + 1 < b->h) ty++; }
            } else {
                tx = sx;
                nowrap_pending = true;
            }
        }
    }

    std::string out;
    bool active_pcon = (b == active && pcon_out_fd() >= 0);
    if (active_pcon) pcon_ensure_init(out);

    if (has_cr_overwrite || has_nowrap_wrap || has_midscreen_wrap) {
        int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
        put_text(b, s, n, &x0, &y0, &x1, &y1);
        shm_push(b);
        if (!active_pcon) return;
        pcon_sgr(out, b->attr);
        if (has_cr_overwrite && b->cy == orig_cy) {
            int max_x = x1 >= orig_cx ? x1 : orig_cx;
            out += "\033[?25l\r";
            pcon_vt.cx = 0;
            pcon_emit_cells(out, b, orig_cy, 0, max_x);
            pcon_move_abs(out, b, b->cx, b->cy);
            out += "\033[?25h";
        } else if (has_midscreen_wrap && b->cy > orig_cy) {
            out += "\r";
            pcon_vt.cx = 0;
            for (int y = orig_cy; y < b->cy; y++) {
                pcon_emit_cells(out, b, y, 0, b->w - 1);
                out += "\r\n";
                pcon_vt.cx = 0; pcon_vt.cy = y + 1 - b->window.Top;
            }
            if (b->cx > 0) pcon_emit_cells(out, b, b->cy, 0, b->cx - 1);
            if (b->cx < b->w) out += "\033[K";
            pcon_vt.cx = b->cx;
        } else if (has_nowrap_wrap) {
            if (b->cy == orig_cy) {
                int span = b->w - orig_cx;
                if (b->cx == orig_cx + 1 && span == 2) {
                    pcon_emit_cells(out, b, orig_cy, orig_cx, b->w - 1);
                    out += '\b';
                    pcon_vt.cx = b->cx;
                } else {
                    out += "\033[?25l";
                    pcon_emit_cells(out, b, orig_cy, orig_cx, b->w - 1);
                    int back = b->w - b->cx;
                    char mv[24]; snprintf(mv, sizeof mv, "\033[%dD", back);
                    out += mv;
                    pcon_vt.cx = b->cx;
                    out += "\033[?25h";
                }
            } else {
                out += "\033[?25l\r";
                pcon_vt.cx = 0;
                pcon_emit_cells(out, b, orig_cy, 0, b->w - 1);
                for (int y = orig_cy + 1; y <= b->cy; y++) {
                    out += "\r\n";
                    pcon_vt.cx = 0; pcon_vt.cy = y - b->window.Top;
                    pcon_emit_cells(out, b, y, 0, b->w - 1);
                }
                if (b->cx < b->w) {
                    char mv[24]; snprintf(mv, sizeof mv, "\033[%dD", b->w - b->cx);
                    out += mv;
                }
                pcon_vt.cx = b->cx;
                out += "\033[?25h";
            }
        } else {
            /* Fallback (e.g. combined CR-overwrite + newline across rows): redraw dirty rows y0..y1 cleanly */
            int fy0 = (y0 >= 0 && y0 < b->h) ? y0 : orig_cy;
            int fy1 = (y1 >= fy0 && y1 < b->h) ? y1 : b->cy;
            if (fy0 < b->window.Top) fy0 = b->window.Top;
            if (fy1 > b->window.Bottom) fy1 = b->window.Bottom;
            if (fy0 <= fy1) {
                out += "\033[?25l";
                pcon_move_abs(out, b, 0, fy0);
                for (int y = fy0; y <= fy1; y++) {
                    int end_x = -1;
                    for (int x = b->w - 1; x >= 0; x--) {
                        Cell &c = b->at(x, y);
                        if (c.ch != ' ' || (c.attr & 0xFFu) != 0x07u) { end_x = x; break; }
                    }
                    if (end_x >= 0) pcon_emit_cells(out, b, y, 0, end_x);
                    if (end_x < b->w - 1) out += "\033[K";
                    if (y < fy1) { out += "\r\n"; pcon_vt.cx = 0; pcon_vt.cy = y + 1 - b->window.Top; }
                }
                pcon_move_abs(out, b, b->cx, b->cy);
                out += "\033[?25h";
            }
        }
        pcon_write(out);
        return;
    }

    /* Streaming path: update model and emit VT sequences directly */
    if (active_pcon) pcon_sgr(out, b->attr);
    int start_x = b->cx;
    bool prev_cr = false;
    for (size_t i = 0; i < n; i++) {
        WCHAR c = s[i];
        if (processed && c == 0x1B && vt_mode && i + 1 < n) {
            if (active_pcon) pcon_flush_hi(out);
            size_t st = i;
            if (s[i + 1] == '[') {
                size_t p0 = i + 2;
                i += 2;
                while (i < n && !(s[i] >= 0x40 && s[i] <= 0x7E)) i++;
                if (i < n) {
                    apply_csi(b, s + p0, i - p0, s[i], nullptr, nullptr, nullptr, nullptr);
                    if (active_pcon) { pcon_vt.cx = b->cx; pcon_vt.cy = b->cy - b->window.Top; pcon_vt.attr = b->attr & 0xFFu; }
                }
            }
            else if (s[i + 1] == ']') { i += 2; while (i < n && s[i] != 7 && !(s[i] == 0x1B && i + 1 < n && s[i + 1] == '\\')) i++; if (i < n && s[i] == 0x1B) i++; }
            else i++;
            if (active_pcon) out += tt_u16_to_utf8(s + st, (i < n ? i : n - 1) - st + 1);
            prev_cr = false;
            continue;
        }
        if (processed) {
            if (c == '\r') {
                if (active_pcon) pcon_flush_hi(out);
                b->cx = 0; b->delayed_eol = false; start_x = 0;
                if (active_pcon) { out += '\r'; pcon_vt.cx = 0; }
                prev_cr = true;
                continue;
            }
            if (c == '\n') {
                if (active_pcon) pcon_flush_hi(out);
                newline(b); start_x = 0;
                if (active_pcon) {
                    out += prev_cr ? "\n" : "\r\n";
                    pcon_vt.cx = 0;
                    if (pcon_vt.cy < b->window.Bottom - b->window.Top) pcon_vt.cy++;
                }
                prev_cr = false;
                continue;
            }
            if (c == '\b') {
                if (active_pcon) pcon_flush_hi(out);
                b->delayed_eol = false;
                if (b->cx > 0) {
                    b->cx--;
                    if (active_pcon) { out += '\b'; if (pcon_vt.cx > 0) pcon_vt.cx--; }
                }
                prev_cr = false;
                continue;
            }
            if (c == '\t') {
                if (active_pcon) pcon_flush_hi(out);
                b->delayed_eol = false;
                int to = (b->cx / 8 + 1) * 8; if (to >= b->w) to = b->w - 1;
                while (b->cx < to) {
                    b->at(b->cx, b->cy) = Cell{ ' ', b->attr };
                    b->cx++;
                    if (active_pcon) { out += ' '; pcon_vt.cx++; }
                }
                prev_cr = false;
                continue;
            }
            if (c == 7) { prev_cr = false; continue; }
        }
        prev_cr = false;
        if (b->delayed_eol) {
            if (active_pcon) pcon_flush_hi(out);
            newline(b); start_x = 0;
            if (active_pcon) {
                out += "\r\n";
                pcon_vt.cx = 0;
                if (pcon_vt.cy < b->window.Bottom - b->window.Top) pcon_vt.cy++;
            }
        }
        b->at(b->cx, b->cy) = Cell{ c, b->attr };
        if (active_pcon) {
            if (pcon_vt.pending_hi) {
                if (c >= 0xDC00 && c <= 0xDFFF) {
                    pcon_append_surrogate_pair(out, pcon_vt.pending_hi, c);
                    pcon_vt.pending_hi = 0;
                } else {
                    pcon_flush_hi(out);
                    if (c >= 0xD800 && c <= 0xDBFF) pcon_vt.pending_hi = c;
                    else { char16_t u16 = (char16_t)(c >= 0x20 ? c : ' '); out += tt_u16_to_utf8(&u16, 1); }
                }
            } else if (c >= 0xD800 && c <= 0xDBFF) {
                pcon_vt.pending_hi = c;
            } else if (c >= 0xDC00 && c <= 0xDFFF) {
                out += "\xEF\xBF\xBD";
            } else {
                char16_t u16 = (char16_t)(c >= 0x20 ? c : ' ');
                out += tt_u16_to_utf8(&u16, 1);
            }
        }
        if (b->cx + 1 < b->w) {
            b->cx++;
            if (active_pcon) pcon_vt.cx = b->cx;
        } else if (wrap) {
            if (vt_mode) {
                b->delayed_eol = true;
                if (active_pcon) pcon_vt.cx = b->cx;
            } else {
                newline(b); start_x = 0;
                if (active_pcon) {
                    out += "\r\n";
                    pcon_vt.cx = 0;
                    if (pcon_vt.cy < b->window.Bottom - b->window.Top) pcon_vt.cy++;
                }
            }
        } else {
            b->cx = start_x;
        }
    }
    shm_push(b);
    if (active_pcon) pcon_write(out);
}

/* back from an off-screen buffer: leaving the alternate screen restores what the terminal showed
 * (the model does not know what was there before the program started), then the cursor */
void build_show_primary(std::string &out, Buffer *b)
{
    out += "\033[?1049l";
    sgr(out, b->attr);
    move(out, b, b->cx, b->cy);
    out += b->cursor_visible ? "\033[?25h" : "\033[?25l";
}
void show_primary(Buffer *b)
{
    std::string out;
    build_show_primary(out, b);
    flush(b, out);
}
extern "C" void tt_console_nls_destroy(const void *key);
void destroy(void *p)
{
    tt::SysvScopedLock l(lock);
    Buffer *b = (Buffer *)p;
    if (--b->refs > 0) return;
    if (b == primary_buf) return;
    if (active == b) {
        active = primary_buf;
        if (primary_buf) show_primary(primary_buf);
    }
    tt_console_nls_destroy(b);
    if (!b->rest.empty()) __atomic_sub_fetch(&rests, 1, __ATOMIC_RELAXED);
    delete b;
}

/* kernelbase itself reads and writes the structures of console calls: a null or unreadable one raises, a result's after
 * the console answered (sweep125 conbuf, sweep119 concount). No lock held */
template <class T> bool put(T *p, const T &v)
{
    if (!tt_mem_writable(p, sizeof v) || !tt_poke_copy(p, &v, sizeof v)) { tt_raise_guest_fault(true); return false; }
    return true;
}
template <class T> bool take(const T *p, T *v)
{
    if (!tt_mem_readable(p, sizeof *v) || !tt_peek_copy(v, p, sizeof *v)) { tt_raise_guest_fault(false); return false; }
    return true;
}
/* a console A function's text, or bytes written to the terminal: the console output code page */
/* one cell's character for a console A function (a double-byte one does not fit: '?') */
char to_ansi_cell(WCHAR w) { char b[4]; return w < 0x80 ? (char)w : tt_utf16_to_mb(tt_console_cp(true), &w, 1, b, 4) == 1 ? b[0] : '?'; }
WCHAR from_ansi_char(char ch)
{
    WCHAR w = 0;
    int k = tt_mb_to_utf16(tt_console_cp(true), &ch, 1, &w, 1);
    return k > 0 ? w : (WCHAR)(unsigned char)ch;
}
struct AnsiBuf {
    WCHAR *data = nullptr;
    size_t len = 0;
    ~AnsiBuf() { free(data); }
    AnsiBuf() = default;
    AnsiBuf(const AnsiBuf &) = delete;
    AnsiBuf &operator=(const AnsiBuf &) = delete;
};
/* non-throwing ANSI -> UTF-16 conversion in <= 2048 B chunks with overflow-checked fallible allocation */
bool from_ansi_safe(const char *s, size_t n, AnsiBuf *out, unsigned cp = tt_console_cp(true))
{
    out->data = nullptr; out->len = 0;
    if (!n || !s) return true;
    size_t wcap = 0, wbytes = 0;
    if (!tt::checked_add(n, (size_t)1u, &wcap) || !tt::checked_mul(wcap, sizeof(WCHAR), &wbytes))
        return false;
    WCHAR *w = (WCHAR *)malloc(wbytes);
    if (!w) return false;
    size_t pos = 0, wlen = 0;
    while (pos < n) {
        size_t chunk = n - pos;
        if (chunk > 2048u) {
            chunk = 2048u;
            size_t tail = tt_mb_tail(cp, s + pos, chunk);
            if (tail < chunk) chunk -= tail;
        }
        size_t rem = (wcap - 1u) - wlen;
        int out_cap = rem > (size_t)INT_MAX ? INT_MAX : (int)rem;
        int k = tt_mb_to_utf16(cp, s + pos, (int)chunk, w + wlen, out_cap);
        if (k > 0) wlen += (size_t)k;
        pos += chunk;
    }
    w[wlen] = 0;
    out->data = w;
    out->len = wlen;
    return true;
}

/* bytes written to a buffer: a character may be cut between two writes, as conhost knows it (bug: U+FFFD for both parts).
 * `find` gives the buffer, under lock. false: out of memory */
template <class F> bool stream_text(F find, const char *s, size_t n, AnsiBuf *out)
{
    const bool rest = __atomic_load_n(&rests, __ATOMIC_RELAXED);
    if (!n || (!rest && (uint8_t)s[n - 1] < 0x80)) return from_ansi_safe(s, n, out);   /* (such a byte ends or is a character) */
    const unsigned cp = tt_console_cp(true);
    if (!rest && !tt_mb_tail(cp, s, n)) return from_ansi_safe(s, n, out, cp);
    std::string t;
    if (!tt::try_str_reserve(t, n)) return false;
    t.assign(s, n);                       /* (the program's memory is not read under lock) */
    {
        tt::SysvScopedLock l(lock);
        if (Buffer *b = find()) {
            const bool prepend = !b->rest.empty() && b->rest_cp == cp;
            if (prepend) {
                size_t need_t = 0;
                if (!tt::checked_add(t.size(), b->rest.size(), &need_t) || !tt::try_str_reserve(t, need_t))
                    return false;
            }
            if (!b->rest.empty()) {
                __atomic_sub_fetch(&rests, 1, __ATOMIC_RELAXED);
                if (prepend) t.insert(0, b->rest);
            }
            const size_t cut = tt_mb_tail(cp, t.data(), t.size());
            if (!tt::try_str_reserve(b->rest, cut)) {
                b->rest.clear();
                return false;
            }
            b->rest.assign(t, t.size() - cut, cut);
            b->rest_cp = cp;
            if (cut) __atomic_add_fetch(&rests, 1, __ATOMIC_RELAXED);
            t.resize(t.size() - cut);
        }
    }
    return from_ansi_safe(t.data(), t.size(), out, cp);
}

}   /* namespace */

BOOL tt_console_report(DWORD *count, DWORD v, BOOL ok)
{
    if (ok) return put(count, v);
    if (count) (void)tt_poke(count, v);
    return FALSE;
}
/* kernel32.cpp's console_kind: screen buffers and ConDrv\Output are console output handles,
 * CIB1 and ConDrv\Input are console input handles. Returns 0 when no console is attached. */
int tt_console_raw_kind(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o) return 0;
    int k = o->u.custom.kind;
    if (k == TT_CSB_KIND || k == TT_CONDRV_OUT_KIND) return 'o';
    if (k == TT_CIB_KIND || k == TT_CONDRV_IN_KIND) return 'i';
    return 0;
}
bool tt_console_is_any_handle(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-10 || h == (HANDLE)(LONG_PTR)-11 || h == (HANDLE)(LONG_PTR)-12)
        return false;
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (o) {
        int k = o->u.custom.kind;
        if (k == TT_CSB_KIND || k == TT_CIB_KIND || k == TT_CONDRV_IN_KIND || k == TT_CONDRV_OUT_KIND || k == TT_CONDRV_SRV_KIND)
            return true;
    }
    return tt_console_tty_kind(h) != 0;
}
int tt_console_buffer_kind_ref(HANDLE h, tt_object **out_obj)
{
    if (out_obj) *out_obj = nullptr;
    if (!tt_console_attached()) return 0;
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o) return 0;
    int ck = o->u.custom.kind;
    int k = (ck == TT_CSB_KIND || ck == TT_CONDRV_OUT_KIND) ? 'o' : (ck == TT_CIB_KIND || ck == TT_CONDRV_IN_KIND) ? 'i' : 0;
    if (!k) return 0;
    if (out_obj) *out_obj = o.release();
    return k;
}
int tt_console_buffer_kind(HANDLE h) { return tt_console_buffer_kind_ref(h, nullptr); }
/* file.cpp: bytes written to a terminal std handle: the model follows */
void tt_console_written(int fd, const void *buf, size_t n)
{
    tt::KeepErrno ke;
    static int tty[3] = { -1, -1, -1 };
    if (fd < 1 || fd > 2 || !buf || !n) return;
    if (tty[fd] < 0) tty[fd] = isatty(fd) ? 1 : 0;
    if (!tty[fd]) return;
    extern __thread bool tt_console_raw;
    const char *p = (const char *)buf;
    size_t pos = 0;
    while (pos < n) {
        size_t chunk = n - pos;
        if (tt_console_raw && chunk > (size_t)INT_MAX) chunk = (size_t)INT_MAX;
        AnsiBuf w;
        std::u16string raw_u;
        const WCHAR *wdata = nullptr;
        size_t wlen = 0;
        if (tt_console_raw) {
            if (!tt_utf8_to_u16(p + pos, chunk, raw_u)) return;
            wdata = (const WCHAR *)raw_u.data();
            wlen = raw_u.size();
        } else {
            if (!stream_text([fd] { return primary(fd); }, p + pos, chunk, &w)) return;
            wdata = w.data;
            wlen = w.len;
        }
        {
            tt::SysvScopedLock l(lock);
            Buffer *b = primary(fd);
            if (b && wdata && wlen) {
                int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
                put_text(b, wdata, wlen, &x0, &y0, &x1, &y1);
                shm_push(b);
            }
        }
        pos += chunk;
    }
}
static void write_active_tty(Buffer *b, const WCHAR *s, size_t n)
{
    if (!s || !n) return;
    std::string out;
    if (b->sync_cursor) { b->sync_cursor = false; move(out, b, b->cx, b->cy); }
    out += tt_u16_to_utf8(s, n);
    flush_fd(b->fd, out);
    int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
    put_text(b, s, n, &x0, &y0, &x1, &y1);
    shm_push(b);
}

void tt_console_output_winch(void) { __atomic_store_n(&out_resized, 1, __ATOMIC_RELEASE); }

/* file.cpp: WriteFile on an off-screen buffer or ConDrv\Output handle; false when h is neither */
bool tt_console_buffer_write(HANDLE h, const void *buf, DWORD n, DWORD *written, BOOL *ok)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || (o->u.custom.kind != CSB_KIND && o->u.custom.kind != TT_CONDRV_OUT_KIND)) return false;
    if (written && !tt_mem_writable(written, sizeof *written)) { tt_set_last_error(ERROR_NOACCESS); *ok = FALSE; return true; }
    if (n && (!buf || !tt_mem_readable(buf, n))) { tt_set_last_error(ERROR_NOACCESS); *ok = FALSE; return true; }
    AnsiBuf w;
    if (!stream_text([h] { return buffer_of(h); }, (const char *)buf, n, &w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); *ok = FALSE; return true; }
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = buffer_of(h);
        if (!b) { tt_set_last_error(ERROR_INVALID_HANDLE); *ok = FALSE; return true; }
        if (pcon_out_fd() >= 0) {
            if (w.data && w.len) pcon_write_console(b, w.data, w.len);
        } else if (b == active && b->primary && b->fd >= 0) {
            write_active_tty(b, w.data, w.len);
        } else {
            int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
            if (w.data && w.len) put_text(b, w.data, w.len, &x0, &y0, &x1, &y1);
            shm_push(b);
            if (x1 >= 0) draw(b, 0, y0, b->w - 1, y1);
        }
    }
    if (written) *written = n;
    *ok = TRUE;
    return true;
}

/* ================================================================== API */

static BOOL write_console_w_host(HANDLE h, const WCHAR *s, DWORD n, DWORD *written, void *reserved)
{
    (void)reserved;
    tt::SysvScopedLock l(lock);
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (o && (o->u.custom.kind == CSB_KIND || o->u.custom.kind == TT_CONDRV_OUT_KIND)) {
        Buffer *b = buffer_of(h);
        if (!b) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (pcon_out_fd() >= 0) {
            if (n) pcon_write_console(b, s, n);
        } else if (b == active && b->primary && b->fd >= 0) {
            write_active_tty(b, s, n);
        } else {
            int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
            if (n) put_text(b, s, n, &x0, &y0, &x1, &y1);
            shm_push(b);
            if (x1 >= 0) draw(b, 0, y0, b->w - 1, y1);
        }
        if (written) *written = n;
        return TRUE;
    }
    /* no console (a file, a pipe): fails as on Windows, where programs then take WriteFile */
    if (tt_console_tty_kind(h) != 'o') {
        extern DWORD tt_console_io_error(HANDLE h, DWORD file_err);
        tt_set_last_error(tt_console_io_error(h, ERROR_INVALID_HANDLE));
        return FALSE;
    }
    /* the terminal: the bytes go out unchanged */
    DWORD done = 0;
    BOOL ok = TRUE;
    extern __thread bool tt_console_raw;
    while (done < n) {
        DWORD chunk = n - done;
        if (chunk > (DWORD)(1u << 28)) chunk = (DWORD)(1u << 28);
        std::string u;
        if (!tt_u16_to_utf8(s + done, chunk, u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); ok = FALSE; break; }
        DWORD x;
        tt_console_raw = true;   /* UTF-8 for the terminal as it is, whatever the console code page */
        ok = tt_file_write_host(h, u.data(), (DWORD)u.size(), &x, nullptr);   /* updates the model of a terminal */
        tt_console_raw = false;
        if (!ok) break;
        done += chunk;
    }
    if (ok && written) *written = done;
    return ok;
}
static WINAPI BOOL tt_WriteConsoleW(HANDLE h, const WCHAR *s, DWORD n, DWORD *written, void *reserved)
{
    size_t bytes = 0;
    if (n && (!s || !tt::checked_mul((size_t)n, sizeof(WCHAR), &bytes) || !tt_mem_readable(s, bytes))) {
        tt_set_last_error(ERROR_NOACCESS);   /* a bad buffer, null too, leaves the count as it was (sweep118 304, 306) */
        return FALSE;
    }
    if (written && tt_mem_writable(written, sizeof *written)) *written = 0;
    WCHAR *copy = nullptr;
    if (n) {
        copy = (WCHAR *)malloc(bytes);
        if (!copy) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tt_peek_copy(copy, s, bytes)) { free(copy); tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    DWORD wn = 0;
    BOOL ok = write_console_w_host(h, copy ? copy : (const WCHAR *)u"", n, &wn, reserved);
    free(copy);
    return written ? tt_console_report(written, wn, ok) : ok;
}
static WINAPI BOOL tt_WriteConsoleA(HANDLE h, const char *s, DWORD n, DWORD *written, void *reserved)
{
    if (n && (!s || !tt_mem_readable(s, n))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (written && tt_mem_writable(written, sizeof *written)) *written = 0;
    AnsiBuf w;
    if (!stream_text([h] { return buffer_of(h); }, s, n, &w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD wn = 0;
    BOOL ok = write_console_w_host(h, w.data ? w.data : (const WCHAR *)u"", (DWORD)w.len, &wn, reserved);
    return written ? tt_console_report(written, ok ? n : 0, ok) : ok;
}

static void console_largest_cells(HANDLE h, int *out_w, int *out_h)
{
    tt::KeepErrno ke;
    extern bool tt_console_font_cell(HANDLE h, SHORT *x, SHORT *y);
    SHORT fx = 8, fy = 16;
    tt_console_font_cell(h, &fx, &fy);
    if (fx <= 0) fx = 8;
    if (fy <= 0) fy = 16;
    int wa_w = 1920, wa_h = 1040 - 23;
    struct { LONG left, top, right, bottom; } rc = {};
    typedef BOOL (WINAPI *spi_t)(UINT, UINT, void *, UINT);
    typedef int (WINAPI *gsm_t)(int);
    static void *s_spi, *s_gsm;
    spi_t spi = (spi_t)tt_cached_builtin(&s_spi, "user32", "SystemParametersInfoW");
    gsm_t gsm = (gsm_t)tt_cached_builtin(&s_gsm, "user32", "GetSystemMetrics");
    if (spi && spi(0x30 /* SPI_GETWORKAREA */, 0, &rc, 0) && rc.right > rc.left && rc.bottom > rc.top) {
        int cap = gsm ? gsm(4 /* SM_CYCAPTION */) : 23;
        wa_w = (int)(rc.right - rc.left);
        wa_h = (int)(rc.bottom - rc.top) - cap;
    }
    int mw = wa_w > 0 ? wa_w / fx : 80;
    int mh = wa_h > 0 ? wa_h / fy : 25;
    if (mw < 1) mw = 1;
    if (mh < 1) mh = 1;
    *out_w = mw;
    *out_h = mh;
}

bool tt_console_get_win_dims(HANDLE h, int *win_w, int *win_h, int *max_w, int *max_h)
{
    int bw = 0, bh = 0, ww = 0, wh = 0;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = buffer_of(h);
        if (!b) return false;
        bw = b->w; bh = b->h;
        ww = b->window.Right - b->window.Left + 1;
        wh = b->window.Bottom - b->window.Top + 1;
    }
    int lw = 80, lh = 25;
    console_largest_cells(h, &lw, &lh);
    if (win_w) *win_w = ww;
    if (win_h) *win_h = wh;
    if (max_w) *max_w = lw < bw ? lw : bw;
    if (max_h) *max_h = lh < bh ? lh : bh;
    return true;
}

static WINAPI BOOL tt_GetConsoleScreenBufferInfo(HANDLE h, CSBI_ *i)
{
    CSBI_ out = {};
    int lw = 80, lh = 25;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        out.dwSize = { (short)b->w, (short)b->h };
        out.dwCursorPosition = { (short)b->cx, (short)b->cy };
        out.wAttributes = b->attr;
        out.srWindow = b->window;
    }
    console_largest_cells(h, &lw, &lh);
    out.dwMaximumWindowSize = { (short)(lw < out.dwSize.X ? lw : out.dwSize.X), (short)(lh < out.dwSize.Y ? lh : out.dwSize.Y) };
    return put(i, out);
}
static WINAPI BOOL tt_GetConsoleScreenBufferInfoEx(HANDLE h, CSBIEX_ *i)
{
    ULONG cb;
    if (!take(i ? &i->cbSize : nullptr, &cb)) return FALSE;
    if (cb != sizeof *i) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    CSBIEX_ out = {};
    out.cbSize = sizeof out;
    int lw = 80, lh = 25;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        out.dwSize = { (short)b->w, (short)b->h };
        out.dwCursorPosition = { (short)b->cx, (short)b->cy };
        out.wAttributes = b->attr;
        out.srWindow = b->window;
        out.wPopupAttributes = b->popup;
        out.bFullscreenSupported = FALSE;
        memcpy(out.ColorTable, b->colors, sizeof b->colors);
    }
    console_largest_cells(h, &lw, &lh);
    out.dwMaximumWindowSize = { (short)(lw < out.dwSize.X ? lw : out.dwSize.X), (short)(lh < out.dwSize.Y ? lh : out.dwSize.Y) };
    return put(i, out);
}
static WINAPI BOOL tt_SetConsoleScreenBufferInfoEx(HANDLE h, const CSBIEX_ *i)
{
    CSBIEX_ in;
    if (!take(i, &in)) return FALSE;
    if (in.cbSize != sizeof in) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (in.dwSize.X <= 0 || in.dwSize.Y <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (in.dwSize.X != b->w || in.dwSize.Y != b->h) {
        if (!b->resize(in.dwSize.X, in.dwSize.Y)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (in.dwCursorPosition.X >= 0 && in.dwCursorPosition.X < b->w && in.dwCursorPosition.Y >= 0 && in.dwCursorPosition.Y < b->h) { b->cx = in.dwCursorPosition.X; b->cy = in.dwCursorPosition.Y; }
    b->attr = in.wAttributes; b->popup = in.wPopupAttributes; b->vt_bold = false;
    memcpy(b->colors, in.ColorTable, sizeof b->colors);
    shm_push(b);
    draw_all(b);
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleTextAttribute(HANDLE h, WORD a)
{
    tt::SysvScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (a & 0x2000) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* the one bit no attribute has (conhost) */
    b->attr = a;
    b->vt_bold = false;
    shm_push(b);
    std::string out; sgr(out, a); flush(b, out);
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleCursorPosition(HANDLE h, COORD_ c)
{
    tt::SysvScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (c.X < 0 || c.Y < 0 || c.X >= b->w || c.Y >= b->h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    b->cx = c.X; b->cy = c.Y;
    b->delayed_eol = false;
    b->sync_cursor = false;
    if (b->cy < b->window.Top || b->cy > b->window.Bottom) {   /* the window follows the cursor */
        int hgt = b->window.Bottom - b->window.Top;
        b->window.Top = (short)(b->cy < b->window.Top ? b->cy : b->cy - hgt);
        b->window.Bottom = (short)(b->window.Top + hgt);
        if (pcon_out_fd() >= 0) pcon_draw_screen(b);
        else draw_all(b);
    }
    shm_push(b);
    if (pcon_out_fd() >= 0) {
        pcon_set_cursor(b);
    } else {
        std::string out; move(out, b, b->cx, b->cy); flush(b, out);
    }
    return TRUE;
}
static WINAPI BOOL tt_GetConsoleCursorInfo(HANDLE h, CURSOR_INFO_ *ci)
{
    CURSOR_INFO_ out = {};
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        out.dwSize = b->cursor_size; out.bVisible = b->cursor_visible;
    }
    return put(ci, out);
}
static WINAPI BOOL tt_SetConsoleCursorInfo(HANDLE h, const CURSOR_INFO_ *ci)
{
    CURSOR_INFO_ in;
    if (!take(ci, &in)) return FALSE;
    tt::SysvScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (in.dwSize < 1 || in.dwSize > 100) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    b->cursor_size = in.dwSize; b->cursor_visible = in.bVisible != 0;
    shm_push(b);
    flush(b, b->cursor_visible ? "\033[?25h" : "\033[?25l");
    return TRUE;
}

/* cells from a coordinate, wrapping at the end of rows; returns how many fit */
template <class F> static DWORD each_cell(Buffer *b, COORD_ c, DWORD n, F fn)
{
    if (c.X < 0 || c.Y < 0 || c.X >= b->w || c.Y >= b->h) return 0;
    size_t pos = (size_t)c.Y * b->w + c.X, end = (size_t)b->w * b->h;
    DWORD k = 0;
    for (; k < n && pos < end; k++, pos++) fn(b->at((int)(pos % b->w), (int)(pos / b->w)), k);
    return k;
}
static BOOL fill(HANDLE h, bool chars, WCHAR ch, WORD attr, DWORD n, COORD_ c, DWORD *done)
{
    if (done && tt_mem_writable(done, sizeof *done)) *done = 0;
    DWORD wrote = 0;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        wrote = each_cell(b, c, n, [&](Cell &cell, DWORD) { if (chars) cell.ch = ch; else cell.attr = attr; });
        if (wrote) {
            if (pcon_out_fd() >= 0) pcon_draw_span(b, c.X, c.Y, wrote);
            else { int last = c.Y * b->w + c.X + (int)wrote - 1; draw(b, 0, c.Y, b->w - 1, last / b->w); }
        }
    }
    return tt_console_report(done, wrote, TRUE);
}
static WINAPI BOOL tt_FillConsoleOutputCharacterW(HANDLE h, WCHAR ch, DWORD n, COORD_ c, DWORD *done) { return fill(h, true, ch, 0, n, c, done); }
static WINAPI BOOL tt_FillConsoleOutputCharacterA(HANDLE h, char ch, DWORD n, COORD_ c, DWORD *done)
{
    return fill(h, true, from_ansi_char(ch), 0, n, c, done);
}
static WINAPI BOOL tt_FillConsoleOutputAttribute(HANDLE h, WORD a, DWORD n, COORD_ c, DWORD *done) { return fill(h, false, 0, a, n, c, done); }

static BOOL write_cells_host(HANDLE h, const WCHAR *chars, const WORD *attrs, DWORD n, COORD_ c, DWORD *done)
{
    DWORD wrote = 0;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        wrote = each_cell(b, c, n, [&](Cell &cell, DWORD k) { if (chars) cell.ch = chars[k]; else cell.attr = attrs[k]; });
        if (wrote) {
            if (pcon_out_fd() >= 0) pcon_draw_span(b, c.X, c.Y, wrote);
            else { int last = c.Y * b->w + c.X + (int)wrote - 1; draw(b, 0, c.Y, b->w - 1, last / b->w); }
        }
    }
    return tt_console_report(done, wrote, TRUE);
}
static BOOL write_cells(HANDLE h, const WCHAR *chars, const WORD *attrs, DWORD n, COORD_ c, DWORD *done)
{
    if (done) (void)tt_poke(done, (DWORD)0);
    size_t avail = 0;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        if (c.X >= 0 && c.Y >= 0 && c.X < b->w && c.Y < b->h)
            avail = (size_t)b->w * b->h - ((size_t)c.Y * b->w + c.X);
    }
    size_t count = (size_t)n < avail ? (size_t)n : avail;
    if (!count) return tt_console_report(done, 0, TRUE);
    const void *src = chars ? (const void *)chars : (const void *)attrs;
    if (!tt_mem_readable(src, count * sizeof(WORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    WORD *host = (WORD *)malloc(count * sizeof(WORD));
    if (!host) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_peek_copy(host, src, count * sizeof(WORD))) { free(host); tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    BOOL ok = write_cells_host(h, chars ? (const WCHAR *)host : nullptr, attrs ? host : nullptr, (DWORD)count, c, done);
    free(host);
    return ok;
}
static WINAPI BOOL tt_WriteConsoleOutputCharacterW(HANDLE h, const WCHAR *s, DWORD n, COORD_ c, DWORD *done)
{
    if (done) (void)tt_poke(done, (DWORD)0);
    if (n && !s) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return write_cells(h, s ? s : (const WCHAR *)u"", nullptr, n, c, done);
}
static WINAPI BOOL tt_WriteConsoleOutputCharacterA(HANDLE h, const char *s, DWORD n, COORD_ c, DWORD *done)
{
    if (done) (void)tt_poke(done, (DWORD)0);
    if (n && !s) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    size_t avail = 0;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        if (c.X >= 0 && c.Y >= 0 && c.X < b->w && c.Y < b->h)
            avail = (size_t)b->w * b->h - ((size_t)c.Y * b->w + c.X);
    }
    if (!n || !avail) return tt_console_report(done, 0, TRUE);
    size_t max_in = 0;
    if (!tt::checked_mul(avail, (size_t)4u, &max_in)) max_in = SIZE_MAX;
    size_t in_n = (size_t)n < max_in ? (size_t)n : max_in;
    if (!tt_mem_readable(s, in_n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    char *host = (char *)malloc(in_n);
    if (!host) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_peek_copy(host, s, in_n)) { free(host); tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    AnsiBuf w;
    bool ok = from_ansi_safe(host, in_n, &w);
    free(host);
    if (!ok) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return write_cells_host(h, w.data ? w.data : (const WCHAR *)u"", nullptr, (DWORD)w.len, c, done);
}
static WINAPI BOOL tt_WriteConsoleOutputAttribute(HANDLE h, const WORD *a, DWORD n, COORD_ c, DWORD *done)
{
    if (done) (void)tt_poke(done, (DWORD)0);
    if (n && !a) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    static const WORD none = 0;
    return write_cells(h, nullptr, a ? a : &none, n, c, done);
}

static BOOL read_cells(HANDLE h, void *out, bool chars, bool ansi, DWORD n, COORD_ c, DWORD *done)
{
    if (done) (void)tt_poke(done, (DWORD)0);
    if (n && !out) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }   /* (sweep125 43-62) */
    size_t avail = 0;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        if (c.X >= 0 && c.Y >= 0 && c.X < b->w && c.Y < b->h)
            avail = (size_t)b->w * b->h - ((size_t)c.Y * b->w + c.X);
    }
    size_t count = (size_t)n < avail ? (size_t)n : avail;
    if (!count) return tt_console_report(done, 0, TRUE);
    size_t alloc_bytes = 0;
    if (!tt::checked_mul(count, sizeof(WORD), &alloc_bytes)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t out_bytes = ansi ? count : alloc_bytes;
    if (!tt_mem_writable(out, out_bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    WORD *host = (WORD *)malloc(alloc_bytes);
    if (!host) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD got = 0;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) { free(host); return FALSE; }
        got = each_cell(b, c, (DWORD)count, [&](Cell &cell, DWORD k) { host[k] = chars ? (WORD)cell.ch : cell.attr; });
    }
    if (got) {
        size_t bytes = ansi ? (size_t)got : (size_t)got * sizeof(WORD);
        if (ansi) {
            /* host holds got WORDs (2*got bytes); convert in-place to got ANSI bytes, then fault-safe poke. */
            char *abuf = (char *)host;
            for (DWORD i = 0; i < got; i++) abuf[i] = to_ansi_cell((WCHAR)host[i]);
            if (!tt_poke_copy(out, abuf, bytes)) { free(host); tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        } else {
            if (!tt_poke_copy(out, host, bytes)) { free(host); tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        }
    }
    free(host);
    return tt_console_report(done, got, TRUE);
}
static WINAPI BOOL tt_ReadConsoleOutputCharacterW(HANDLE h, WCHAR *s, DWORD n, COORD_ c, DWORD *done) { return read_cells(h, s, true, false, n, c, done); }
static WINAPI BOOL tt_ReadConsoleOutputCharacterA(HANDLE h, char *s, DWORD n, COORD_ c, DWORD *done) { return read_cells(h, s, true, true, n, c, done); }
static WINAPI BOOL tt_ReadConsoleOutputAttribute(HANDLE h, WORD *a, DWORD n, COORD_ c, DWORD *done) { return read_cells(h, a, false, false, n, c, done); }

/* rectangle transfers between a CHAR_INFO array and the buffer; the region is clipped and returned */
static BOOL rect_io(HANDLE h, CHAR_INFO_ *ci, COORD_ size, COORD_ at, SMALL_RECT_ *r, bool write, bool wide)
{
    SMALL_RECT_ want;
    if (!take(r, &want) || !put(r, want)) return FALSE;
    if (want.Right >= want.Left && want.Bottom >= want.Top &&
        size.X >= 0 && size.Y >= 0 && at.X >= 0 && at.Y >= 0 && at.X <= size.X && at.Y <= size.Y) {
        int max_r = (int)want.Left + ((int)size.X - (int)at.X) - 1;
        int max_b = (int)want.Top + ((int)size.Y - (int)at.Y) - 1;
        if (max_r >= -32768 && max_r < want.Right) want.Right = (short)max_r;
        if (max_b >= -32768 && max_b < want.Bottom) want.Bottom = (short)max_b;
    }
    if (want.Right < want.Left || want.Bottom < want.Top ||
        size.X <= 0 || size.Y <= 0 || at.X < 0 || at.Y < 0 || at.X >= size.X || at.Y >= size.Y) {
        if (!write) {
            if (!put(r, want)) return FALSE;
            tt_set_last_error(ERROR_INVALID_FUNCTION);
        } else {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
        }
        return FALSE;
    }
    int bw = 0, bh = 0;
    bool found = false;
    {
        tt::SysvScopedLock l(lock);
        if (Buffer *b = get(h)) {
            found = true;
            bw = b->w; bh = b->h;
        }
    }
    if (!found) { put(r, want); return FALSE; }
    int l0 = want.Left < 0 ? 0 : want.Left, t0 = want.Top < 0 ? 0 : want.Top;
    int r0 = want.Right >= bw ? bw - 1 : want.Right, b0 = want.Bottom >= bh ? bh - 1 : want.Bottom;
    if (r0 < l0 || b0 < t0) {
        SMALL_RECT_ empty_r = { want.Left, want.Top, (short)(want.Left - 1), (short)(want.Top - 1) };
        if (!put(r, empty_r)) return FALSE;
        if (!write) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        return TRUE;   /* nothing to transfer */
    }
    size_t rw = (size_t)(r0 - l0 + 1), rh = (size_t)(b0 - t0 + 1);
    size_t cells = 0, total_bytes = 0, row_bytes = 0;
    if (!tt::checked_mul(rw, rh, &cells) || !tt::checked_mul(cells, sizeof(CHAR_INFO_), &total_bytes) ||
        !tt::checked_mul(rw, sizeof(CHAR_INFO_), &row_bytes)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    /* kernelbase copies the cells itself: a null, unreadable or read-only buffer raises (10.0.26100, sweep125 7-42) */
    bool whole = rw == (size_t)size.X;   /* the rows follow each other: one probe */
    for (size_t dy = 0; dy < (whole ? 1 : rh); dy++) {
        CHAR_INFO_ *row = ci ? ci + (size_t)(at.Y + dy) * (size_t)size.X + (size_t)at.X : nullptr;
        size_t bytes = whole ? total_bytes : row_bytes;
        if (!(write ? tt_mem_readable(row, bytes) : tt_mem_writable(row, bytes))) { tt_raise_guest_fault(!write); return FALSE; }
    }
    CHAR_INFO_ *host = (CHAR_INFO_ *)malloc(total_bytes);
    if (!host) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (write) {
        for (size_t dy = 0; dy < rh; dy++) {
            CHAR_INFO_ *row = ci + (size_t)(at.Y + dy) * (size_t)size.X + (size_t)at.X;
            if (!tt_peek_copy(host + dy * rw, row, row_bytes)) {
                free(host);
                tt_raise_guest_fault(false);
                return FALSE;
            }
        }
    }
    bool empty = false;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) { free(host); return FALSE; }
        if (r0 >= b->w) r0 = b->w - 1;
        if (b0 >= b->h) b0 = b->h - 1;
        if (r0 < l0 || b0 < t0) {
            empty = true;
        } else {
            for (int y = t0; y <= b0; y++)
                for (int x = l0; x <= r0; x++) {
                    CHAR_INFO_ &c = host[(size_t)(y - t0) * rw + (size_t)(x - l0)];
                    Cell &cell = b->at(x, y);
                    if (write) {
                        WCHAR ch = wide ? c.Char.U : from_ansi_char(c.Char.A);
                        cell = Cell{ ch, c.Attributes };
                    } else {
                        if (wide) c.Char.U = cell.ch; else { c.Char.U = 0; c.Char.A = to_ansi_cell(cell.ch); }
                        c.Attributes = cell.attr;
                    }
                }
            if (write) {
                if (pcon_out_fd() >= 0) pcon_draw_rect(b, l0, t0, r0, b0);
                else draw(b, l0, t0, r0, b0);
            }
        }
    }
    if (empty) {
        free(host);
        SMALL_RECT_ empty_r = { want.Left, want.Top, (short)(want.Left - 1), (short)(want.Top - 1) };
        return put(r, empty_r);
    }
    if (!write) {
        size_t copy_w = (size_t)(r0 - l0 + 1), copy_h = (size_t)(b0 - t0 + 1);
        size_t copy_bytes = copy_w * sizeof(CHAR_INFO_);
        for (size_t dy = 0; dy < copy_h; dy++) {
            CHAR_INFO_ *row = ci + (size_t)(at.Y + dy) * (size_t)size.X + (size_t)at.X;
            if (!tt_poke_copy(row, host + dy * rw, copy_bytes)) {
                free(host);
                tt_raise_guest_fault(true);
                return FALSE;
            }
        }
    }
    free(host);
    SMALL_RECT_ out_r = { (short)l0, (short)t0, (short)r0, (short)b0 };
    return put(r, out_r);
}
static WINAPI BOOL tt_WriteConsoleOutputW(HANDLE h, const CHAR_INFO_ *ci, COORD_ size, COORD_ at, SMALL_RECT_ *r) { return rect_io(h, (CHAR_INFO_ *)ci, size, at, r, true, true); }
static WINAPI BOOL tt_WriteConsoleOutputA(HANDLE h, const CHAR_INFO_ *ci, COORD_ size, COORD_ at, SMALL_RECT_ *r) { return rect_io(h, (CHAR_INFO_ *)ci, size, at, r, true, false); }
static WINAPI BOOL tt_ReadConsoleOutputW(HANDLE h, CHAR_INFO_ *ci, COORD_ size, COORD_ at, SMALL_RECT_ *r) { return rect_io(h, ci, size, at, r, false, true); }
static WINAPI BOOL tt_ReadConsoleOutputA(HANDLE h, CHAR_INFO_ *ci, COORD_ size, COORD_ at, SMALL_RECT_ *r) { return rect_io(h, ci, size, at, r, false, false); }

/* moves a rectangle; what it leaves behind (inside the clip) takes the fill */
static BOOL scroll(HANDLE h, const SMALL_RECT_ *src, const SMALL_RECT_ *clip, COORD_ dest, const CHAR_INFO_ *fillc, bool wide)
{
    SMALL_RECT_ s, clip_in = {};
    CHAR_INFO_ fill_in;
    if (!take(src, &s) || (clip && !take(clip, &clip_in)) || !take(fillc, &fill_in)) return FALSE;
    tt::SysvScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (s.Left < 0) s.Left = 0;
    if (s.Top < 0) s.Top = 0;
    if (s.Right >= b->w) s.Right = (short)(b->w - 1);
    if (s.Bottom >= b->h) s.Bottom = (short)(b->h - 1);
    if (s.Right < s.Left || s.Bottom < s.Top) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    SMALL_RECT_ c = clip ? clip_in : SMALL_RECT_{ 0, 0, (short)(b->w - 1), (short)(b->h - 1) };
    if (c.Left < 0) c.Left = 0;
    if (c.Top < 0) c.Top = 0;
    if (c.Right >= b->w) c.Right = (short)(b->w - 1);
    if (c.Bottom >= b->h) c.Bottom = (short)(b->h - 1);
    WCHAR fch = wide ? fill_in.Char.U : from_ansi_char(fill_in.Char.A);
    Cell f{ fch, fill_in.Attributes };
    size_t total = 0, bytes = 0;
    if (!tt::checked_mul((size_t)b->w, (size_t)b->h, &total) ||
        !tt::checked_mul(total, sizeof(Cell), &bytes)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    Cell *copy = (Cell *)malloc(bytes);
    if (!copy) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (int y = 0; y < b->h; y++) for (int x = 0; x < b->w; x++) copy[(size_t)y * b->w + x] = b->at(x, y);
    auto in = [](const SMALL_RECT_ &r, int x, int y) { return x >= r.Left && x <= r.Right && y >= r.Top && y <= r.Bottom; };
    /* clear the source (inside the clip), then place the copy at dest (inside the clip) */
    for (int y = s.Top; y <= s.Bottom; y++) for (int x = s.Left; x <= s.Right; x++) if (in(c, x, y)) b->at(x, y) = f;
    for (int y = s.Top; y <= s.Bottom; y++)
        for (int x = s.Left; x <= s.Right; x++) {
            int dx = dest.X + (x - s.Left), dy = dest.Y + (y - s.Top);
            if (dx < 0 || dy < 0 || dx >= b->w || dy >= b->h || !in(c, dx, dy)) continue;
            b->at(dx, dy) = copy[(size_t)y * b->w + x];
        }
    free(copy);
    if (pcon_out_fd() >= 0) {
        int dl = b->w, dt = b->h, dr = -1, db = -1;
        auto mark = [&](int x, int y) {
            if (!in(c, x, y)) return;
            if (x < dl) dl = x; if (x > dr) dr = x;
            if (y < dt) dt = y; if (y > db) db = y;
        };
        for (int y = s.Top; y <= s.Bottom; y++)
            for (int x = s.Left; x <= s.Right; x++) {
                mark(x, y);
                mark(dest.X + (x - s.Left), dest.Y + (y - s.Top));
            }
        if (dr >= dl && db >= dt) pcon_draw_rect(b, dl, dt, dr, db);
    } else {
        draw(b, c.Left, c.Top, c.Right, c.Bottom);
    }
    return TRUE;
}
static WINAPI BOOL tt_ScrollConsoleScreenBufferW(HANDLE h, const SMALL_RECT_ *s, const SMALL_RECT_ *c, COORD_ d, const CHAR_INFO_ *f) { return scroll(h, s, c, d, f, true); }
static WINAPI BOOL tt_ScrollConsoleScreenBufferA(HANDLE h, const SMALL_RECT_ *s, const SMALL_RECT_ *c, COORD_ d, const CHAR_INFO_ *f) { return scroll(h, s, c, d, f, false); }

static WINAPI HANDLE tt_CreateConsoleScreenBuffer(DWORD access, DWORD share, const void *sa, DWORD flags, void *data)
{
    (void)data;
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return INVALID_HANDLE_VALUE; }
    /* every other flag value makes a text buffer (Windows takes 0 too); conhost has no graphics buffers */
    if ((share & ~7u) || (flags & 2 /* CONSOLE_GRAPHICS_BUFFER */)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    /* the console object does not grant GENERIC_ALL (Win11 26100: ERROR_ACCESS_DENIED) */
    if (access & 0x10000000u /* GENERIC_ALL */) { tt_set_last_error(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
    struct sec_attr_probe { DWORD n; void *sd; BOOL inh; };
    if (sa && !tt_mem_readable(sa, sizeof(sec_attr_probe))) { tt_set_last_error(ERROR_NOACCESS); return INVALID_HANDLE_VALUE; }
    tt_sa_copy own;
    DWORD se = own.check(sa, true, false, true);
    if (own.sacl && (!se || se == 1314 /* ERROR_PRIVILEGE_NOT_HELD */)) se = ERROR_ACCESS_DENIED;   /* with the privilege too */
    if (se) { tt_set_last_error(se); return INVALID_HANDLE_VALUE; }
    bool inh = sa && tt_sa_inherit(sa);
    int w = 80, hgt = 25;
    WORD init_attr = 0x07;
    SMALL_RECT_ init_win = { 0, 0, 79, 24 };
    DWORD init_colors[16];
    memcpy(init_colors, default_colors, sizeof init_colors);
    bool have_src = false;
    tt::KeepErrno ke;
    {
        tt::SysvScopedLock l(lock);
        Buffer *src = active ? active : primary_buf;
        if (src) {
            w = src->w; hgt = src->h;
            init_attr = src->attr;
            init_win = src->window;
            memcpy(init_colors, src->colors, sizeof init_colors);
            have_src = true;
        } else {
            struct winsize ws = {};
            if (isatty(1) && !ioctl(1, TIOCGWINSZ, &ws) && ws.ws_col && ws.ws_row) {
                w = ws.ws_col; hgt = ws.ws_row;
                init_win = { 0, 0, (short)(w - 1), (short)(hgt - 1) };
            }
        }
    }
    Buffer *b = new_buffer(w, hgt);
    if (!b) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    {
        tt::SysvScopedLock l(lock);
        b->sess = sess_ref(ensure_sess_locked(w, hgt));
    }
    if (have_src) {
        b->attr = init_attr;
        b->popup = init_attr;   /* Windows sets new buffer's wPopupAttributes to inherited wAttributes */
        b->window = init_win;
        memcpy(b->colors, init_colors, sizeof b->colors);
        size_t total = (size_t)b->w * (size_t)b->h;
        for (size_t k = 0; k < total; k++) b->cells[k].attr = init_attr;
    } else {
        b->popup = b->attr;
    }
    b->mode = ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT;   /* a new buffer's mode: no VT processing (Windows) */
    if (isatty(1)) b->fd = 1; else if (isatty(2)) b->fd = 2;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { destroy(b); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    o->u.custom.data = b; o->u.custom.destroy = destroy; o->u.custom.kind = CSB_KIND;
    tt_object_created(o, sa);
    DWORD granted = access;
    if (granted & 0x80000000u) granted |= 0x00120089u;
    if (granted & 0x40000000u) granted |= 0x00120116u;
    HANDLE h = tt_handle_alloc_flags_access(o, inh ? 1u : 0u, granted);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_TOO_MANY_OPEN_FILES);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}
static WINAPI BOOL tt_SetConsoleActiveScreenBuffer(HANDLE h)
{
    std::string out;
    int wfd = -1;
    {
        tt::SysvScopedLock l(lock);
        DWORD acc = 0;
        Buffer *b = get(h, &acc);
        if (!b) return FALSE;
        if (acc && !(acc & (0x40000000u /* GENERIC_WRITE */ | 2u /* FILE_WRITE_DATA */))) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        if (b == active) return TRUE;
        Buffer *was = active;
        active = b;
        b->delayed_eol = false;
        if (pcon_out_fd() >= 0) {
            pcon_draw_screen(b);
            return TRUE;
        }
        wfd = b->fd;
        if (b->primary) {
            if (wfd >= 0) build_show_primary(out, b);
        } else {
            if ((!was || was->primary) && wfd >= 0 && tt::try_str_reserve(out, out.size() + 8)) out += "\033[?1049h";
            build_draw_all(out, b);
        }
    }
    flush_fd(wfd, out);
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleScreenBufferSize(HANDLE h, COORD_ size)
{
    tt::SysvScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    int ww = b->window.Right - b->window.Left + 1, wh = b->window.Bottom - b->window.Top + 1;
    if (size.X < ww || size.Y < wh) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    SMALL_RECT_ keep = b->window;
    if (!b->resize(size.X, size.Y)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    b->window = keep;
    shm_push(b);
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleWindowInfo(HANDLE h, BOOL absolute, const SMALL_RECT_ *r)
{
    SMALL_RECT_ in;
    if (!take(r, &in)) return FALSE;
    std::string out;
    int wfd = -1;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        SMALL_RECT_ n = absolute ? in : SMALL_RECT_{ (short)(b->window.Left + in.Left), (short)(b->window.Top + in.Top), (short)(b->window.Right + in.Right), (short)(b->window.Bottom + in.Bottom) };
        if (n.Left < 0 || n.Top < 0 || n.Right >= b->w || n.Bottom >= b->h || n.Right < n.Left || n.Bottom < n.Top) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        /* a terminal's size is the user's: the window may move, not grow */
        if (b->fd >= 0 && (n.Right - n.Left != b->window.Right - b->window.Left || n.Bottom - n.Top != b->window.Bottom - b->window.Top) && b->primary) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        b->window = n;
        shm_push(b);
        if (b == active && b->fd >= 0) { wfd = b->fd; build_draw_all(out, b); }
    }
    flush_fd(wfd, out);
    return TRUE;
}
static WINAPI DWORD tt_GetLargestConsoleWindowSize(HANDLE h)
{
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return 0;
    }
    int w = 80, hh = 25;
    console_largest_cells(h, &w, &hh);
    return (DWORD)(w & 0xFFFF) | ((DWORD)(hh & 0xFFFF) << 16);
}

/* ---- titles: OSC 0 on the terminal ---- */
static bool title_inited = false;
[[gnu::noinline]] static void ensure_title_inited();
static WINAPI BOOL tt_SetConsoleTitleW(const WCHAR *t)
{
    tt::KeepErrno ke;
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    size_t n = 0;
    if (!t || !tt_safe_wcsnlen(t, 65536, &n)) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return FALSE; }   /* (sweep125) */
    if (n > 32767) n = 32767;   /* Win11 64 KiB console title limit */
    tt::guest_array<WCHAR, 128> copy(n + 1);
    if (!copy.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (n && !tt_peek_copy(copy.p, t, n * sizeof(WCHAR))) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return FALSE; }
    copy.p[n] = 0;
    ensure_title_inited();
    size_t cn = 0;
    std::string title_u8;
    int tty_fd = -1;
    bool may_pcon = pcon_out_fd() >= 0;
    if (!may_pcon) tty_fd = isatty(1) ? 1 : isatty(2) ? 2 : -1;
    if (may_pcon || tty_fd >= 0) {
        tt::guest_array<WCHAR, 128> clean(n);
        if (clean.p) {
            for (size_t i = 0; i < n; i++) if (copy.p[i] >= 0x20) clean.p[cn++] = copy.p[i];
            title_u8 = tt_u16_to_utf8(clean.p, cn);
        }
    }
    std::string pcon_out;
    if (may_pcon && !tt::try_str_reserve(pcon_out, 32u + title_u8.size())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(lock);
        if (!tt::try_str_reserve(title, n)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        title.assign((const char16_t *)copy.p, n);
        if (pcon_out_fd() >= 0) {
            if (tt::try_str_reserve(pcon_out, 32u + title_u8.size())) {
                bool first = pcon_ensure_init(pcon_out);
                pcon_out += "\033]0;";
                pcon_out += title_u8;
                pcon_out += "\007";
                if (first) pcon_out += "\033[?25h";
                pcon_write(pcon_out);
            }
            return TRUE;
        }
    }
    if (tty_fd >= 0) {
        std::string out;
        if (tt::try_str_reserve(out, 5u + title_u8.size())) {
            out += "\033]0;";
            out += title_u8;
            out += "\007";
            size_t off = 0;
            while (off < out.size()) {
                ssize_t w = write(tty_fd, out.data() + off, out.size() - off);
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) break;
                off += (size_t)w;
            }
        }
    }
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleTitleA(const char *t)
{
    size_t len = 0;
    if (!t || !tt_safe_strnlen(t, 1, 65536, &len)) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return FALSE; }   /* sweep148 con3.SetConsoleTitleA.* */
    AnsiBuf w;
    if (!from_ansi_safe(t, len, &w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (w.data && w.len > 32767) w.data[32767] = 0;
    return tt_SetConsoleTitleW(w.data ? w.data : (const WCHAR *)u"");
}
/* the title starts as STARTUPINFO.lpTitle (PEB WindowTitle, even if empty), else the program's path */
[[gnu::noinline]] static void ensure_title_inited()
{
    if (__atomic_load_n(&title_inited, __ATOMIC_ACQUIRE)) return;
    std::u16string tmp;
    bool from_peb = false;
    uint8_t *teb = tt_thread_has_teb() ? tt_teb() : nullptr;
    void *peb_v = nullptr;
    uint8_t *peb = (teb && tt_peek_ptr(teb + TEB_Peb, &peb_v)) ? (uint8_t *)peb_v : tt_peb;
    void *pp_v = nullptr;
    if (peb && tt_peek_ptr(peb + PEB_ProcessParameters, &pp_v) && pp_v) {
        UNICODE_STRING wt{};
        if (tt_peek_copy(&wt, &((RTL_USER_PROCESS_PARAMETERS *)pp_v)->WindowTitle, sizeof wt) && wt.Buffer) {
            size_t chars = wt.Length / sizeof(WCHAR);
            if (chars > 32767) chars = 32767;
            if (tt::try_str_reset_resize(tmp, chars)) {
                if (!chars || tt_peek_copy(tmp.data(), wt.Buffer, chars * sizeof(WCHAR))) {
                    from_peb = true;
                } else {
                    tmp.clear();
                }
            }
        }
    }
    if (!from_peb) {
        typedef DWORD (WINAPI *gmfn_t)(HANDLE, WCHAR *, DWORD);
        static void *gmfn_slot_ = nullptr;
        if (auto fn = (gmfn_t)tt_cached_builtin(&gmfn_slot_, "kernel32", "GetModuleFileNameW")) {
            size_t cap = 512;
            for (;;) {
                if (!tt::try_str_reset_resize(tmp, cap)) { tmp.clear(); break; }
                DWORD got = fn(nullptr, (WCHAR *)tmp.data(), (DWORD)cap);
                if (got == 0) { tmp.clear(); break; }
                if (got < cap) { tmp.resize(got); break; }
                if (cap == (size_t)UINT32_MAX) { tmp.clear(); break; }
                cap = cap <= (size_t)UINT32_MAX / 2u ? cap * 2u : (size_t)UINT32_MAX;
            }
        }
    }
    tt::SysvScopedLock l(lock);
    if (!__atomic_load_n(&title_inited, __ATOMIC_RELAXED)) {
        if (tt::try_str_reserve(title, tmp.size()) && tt::try_str_reserve(original_title, tmp.size())) {
            title = tmp;
            original_title = std::move(tmp);
        }
        __atomic_store_n(&title_inited, true, __ATOMIC_RELEASE);
    }
}
static DWORD get_title_safe(const std::u16string &src_field, void *buf, DWORD n, bool wide)
{
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (!buf) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    ensure_title_inited();
    std::u16string copy;
    {
        tt::SysvScopedLock l(lock);
        if (!tt::try_str_reserve(copy, src_field.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        copy = src_field;
    }
    if (wide) {
        size_t len = copy.size();
        if (!len) return 0;
        size_t k = len < n - 1 ? len : n - 1;
        if (!tt_mem_writable(buf, (k + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        WCHAR nul = 0;
        if ((k && !tt_poke_copy(buf, copy.data(), k * sizeof(WCHAR))) ||
            !tt_poke_copy((WCHAR *)buf + k, &nul, sizeof nul)) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        return (DWORD)len;
    }
    char *u = tt_w2a((const WCHAR *)copy.c_str(), -1, tt_console_cp(true));
    if (!u) return 0;
    size_t ulen = strlen(u);
    if (!ulen) { free(u); return 0; }
    size_t k = ulen < n - 1 ? ulen : n - 1;
    if (!tt_mem_writable(buf, k + 1)) { free(u); tt_set_last_error(ERROR_NOACCESS); return 0; }
    char nul = 0;
    bool ok = (!k || tt_poke_copy(buf, u, k)) && tt_poke_copy((char *)buf + k, &nul, 1);
    free(u);
    if (!ok) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    return (DWORD)k;
}
static WINAPI DWORD tt_GetConsoleTitleW(WCHAR *b, DWORD n) { return get_title_safe(title, b, n, true); }
static WINAPI DWORD tt_GetConsoleTitleA(char *b, DWORD n) { return get_title_safe(title, b, n, false); }
static WINAPI DWORD tt_GetConsoleOriginalTitleW(WCHAR *b, DWORD n) { return get_title_safe(original_title, b, n, true); }
static WINAPI DWORD tt_GetConsoleOriginalTitleA(char *b, DWORD n) { return get_title_safe(original_title, b, n, false); }

/* CONOUT$: a new handle to the active console screen buffer when one exists (even if stdout is a pipe), else NULL.
 * A console without a terminal (stdout and stderr redirected: a CI runner, a service, a test harness) still has
 * conhost's screen buffer: a primary buffer nobody draws, made here (bug: CONOUT$ was stdout, a file, so GetConsoleMode
 * failed on it; libuv tty tests) */
HANDLE tt_console_open_conout(void)
{
    tt::KeepErrno ke;
    if (!tt_console_attached()) return nullptr;
    bool headless = (tt_pcon_out_fd() >= 0) || (!isatty(1) && !isatty(2));
    tt::SysvScopedLock l(lock);
    if (!active && !primary_buf && headless) primary(-1);
    if (active) {
        tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
        if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
        active->refs++;
        o->u.custom.data = active;
        o->u.custom.destroy = destroy;
        o->u.custom.kind = CSB_KIND;
        HANDLE h = tt_handle_alloc(o);
        if (!h) {
            tt_object_release(o);
            tt_set_last_error(ERROR_TOO_MANY_OPEN_FILES);
            return INVALID_HANDLE_VALUE;
        }
        return h;
    }
    return nullptr;   /* none: file.cpp opens the terminal */
}

/* the output mode lives in the buffer (processed output and wrapping change how text lands) */
bool tt_console_buffer_mode(HANDLE h, DWORD *get_mode, const DWORD *set_mode)
{
    if (get_mode && !tt_mem_writable(get_mode, sizeof *get_mode)) { tt_set_last_error(ERROR_NOACCESS); return false; }
    DWORD in = 0;
    if (set_mode) {
        if (!tt_mem_readable(set_mode, sizeof *set_mode)) { tt_set_last_error(ERROR_NOACCESS); return false; }
        in = *set_mode;
    }
    DWORD out = 0;
    {
        tt::SysvScopedLock l(lock);
        Buffer *b = buffer_of(h);
        if (!b) return false;
        out = b->mode;
        if (set_mode) { b->mode = in; shm_push(b); }
    }
    if (get_mode) *get_mode = out;
    return true;
}
bool tt_console_input_mode_io(DWORD *get, const DWORD *set)
{
    if (!set) {
        /* Read-only path: use leaf sess_cnt_lock (never acquire `lock` under `qlock` from console_input.cpp). */
        pthread_mutex_lock(&sess_cnt_lock);
        bool ok = g_sess && g_sess->shm;
        if (ok && get) *get = __atomic_load_n(&g_sess->shm->in_mode, __ATOMIC_ACQUIRE);
        pthread_mutex_unlock(&sess_cnt_lock);
        return ok;
    }
    tt_console_sess *s = tt_console_sess_current();
    if (!s || !s->shm) { if (s) tt_console_sess_release(s); return false; }
    if (get) *get = __atomic_load_n(&s->shm->in_mode, __ATOMIC_ACQUIRE);
    __atomic_store_n(&s->shm->in_mode, *set, __ATOMIC_RELEASE);
    tt_console_sess_release(s);
    return true;
}
bool WINAPI tt_console_cp_io(bool output, UINT *get, const UINT *set)
{
    if (!set) {
        pthread_mutex_lock(&sess_cnt_lock);
        bool ok = g_sess && g_sess->shm;
        if (ok && get) *get = __atomic_load_n(output ? &g_sess->shm->out_cp : &g_sess->shm->in_cp, __ATOMIC_ACQUIRE);
        pthread_mutex_unlock(&sess_cnt_lock);
        return ok;
    }
    tt_console_sess *s = tt_console_sess_current();
    if (!s || !s->shm) { if (s) tt_console_sess_release(s); return false; }
    uint32_t *slot = output ? &s->shm->out_cp : &s->shm->in_cp;
    if (get) *get = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    __atomic_store_n(slot, *set, __ATOMIC_RELEASE);
    tt_console_sess_release(s);
    return true;
}

/* ---- shared console session & ConDrv helpers ---- */
void tt_console_echo(const WCHAR *s, size_t n)
{
    tt::KeepErrno ke;
    if (!s || !n) return;
    const bool pcon = tt_pcon_out_fd() >= 0;
    const int fd = isatty(1) ? 1 : isatty(2) ? 2 : 0;   /* (output redirected: the terminal of stdin) */
    if (!pcon && isatty(fd)) {
        extern __thread bool tt_console_raw;
        tt::U8 u(s, (int)n);
        const size_t len = u ? strlen(u) : 0;
        std::string t(u ? (const char *)u : "", len);
        struct termios m;
        if (!tcgetattr(fd, &m) && (m.c_oflag & OPOST) && (m.c_oflag & ONLCR))   /* the terminal writes the '\r', as for its own echo */
            for (size_t i; (i = t.find("\r\n")) != std::string::npos;) t.erase(i, 1);
        if (!tt_write_all_fd(fd, t.data(), t.size())) return;
        tt_console_raw = true;
        tt_console_written(fd, u, len);
        tt_console_raw = false;
        return;
    }
    tt::SysvScopedLock l(lock);
    Buffer *b = active ? active : primary(-1);
    if (!b) return;
    if (pcon) { pcon_write_console(b, s, n); return; }
    int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
    put_text(b, s, n, &x0, &y0, &x1, &y1);     /* no terminal at all (bug: the echo was in no buffer; sweep158 echo.*) */
    shm_push(b);
}
void tt_console_sess_release(tt_console_sess *s)
{
    if (!s) return;
    if (__atomic_sub_fetch(&s->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        if (s->shm) munmap(s->shm, sizeof(tt_console_shm));
        if (s->fd >= 0) close(s->fd);
        delete s;
    }
}
static void sess_destroy_cb(void *p) { tt_console_sess_release((tt_console_sess *)p); }
tt_console_sess *tt_console_sess_current(void)
{
    if (!tt_console_attached()) return nullptr;
    tt::SysvScopedLock l(lock);
    return sess_ref(ensure_sess_locked());
}
tt_console_sess *tt_console_sess_peek(void)
{
    pthread_mutex_lock(&sess_cnt_lock);
    tt_console_sess *s = sess_ref(g_sess);
    pthread_mutex_unlock(&sess_cnt_lock);
    return s;
}
uint32_t tt_console_sess_peek_input_count(void)
{
    pthread_mutex_lock(&sess_cnt_lock);
    uint32_t n = (g_sess && g_sess->shm) ? __atomic_load_n(&g_sess->shm->input_count, __ATOMIC_ACQUIRE) : 0u;
    pthread_mutex_unlock(&sess_cnt_lock);
    return n;
}
int tt_console_current_shm_fd(void)
{
    if (!tt_console_attached()) return -1;
    tt::SysvScopedLock l(lock);
    tt_console_sess *s = ensure_sess_locked();
    if (!s || s->fd < 0) return -1;
    return fcntl(s->fd, F_DUPFD_CLOEXEC, 3);
}
bool tt_console_sess_attach_fd(int fd)
{
    tt::KeepErrno ke;
    tt_console_sess *s = sess_from_fd(fd);
    if (!s) return false;
    tt::SysvScopedLock l(lock);
    tt_tty_bind(s->fd);
    sess_add_pid(s->shm, (uint32_t)getpid());
    tt_console_sess *old = nullptr;
    pthread_mutex_lock(&sess_cnt_lock);
    old = g_sess;
    g_sess = s;
    pthread_mutex_unlock(&sess_cnt_lock);
    if (old) {
        wake_shm_inq(old);
        sess_remove_pid(old->shm, (uint32_t)getpid());
        tt_console_sess_release(old);
    }
    if (primary_buf) {
        primary_buf->primary = false;
        if (--primary_buf->refs <= 0) delete primary_buf;
        primary_buf = nullptr;
        active = nullptr;
    }
    primary(-1);
    /* Attach to the terminal without querying ESC[6n] at startup (CON-3-R1); if the console already knows the
     * cursor position, sync it once on the next CONOUT$ write (keeps attach row placement without redraw storms). */
    if (s->shm->has_window && isatty(1) && primary_buf) {
        primary_buf->fd = 1;
        primary_buf->sync_cursor = __atomic_load_n(&s->shm->tty.asked, __ATOMIC_RELAXED) != 0;
        tt_console_ensure_winch();
    }
    return true;
}
static bool sess_has_live_pids(tt_console_shm *shm)
{
    tt::KeepErrno ke;
    if (!shm) return false;
    uint32_t me = (uint32_t)getpid();
    for (size_t i = 0; i < TT_CONSOLE_SHM_MAXPIDS; i++) {
        uint32_t p = __atomic_load_n(&shm->pids[i], __ATOMIC_ACQUIRE);
        if (!p) continue;
        if (p != me && kill((pid_t)p, 0) != 0 && errno == ESRCH) {
            __atomic_compare_exchange_n(&shm->pids[i], &p, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
            continue;
        }
        return true;
    }
    return false;
}
void tt_console_sess_alloc_new(int w, int h, bool has_window)
{
    tt::KeepErrno ke;
    tt::SysvScopedLock l(lock);
    if (g_last_freed_sess) {
        if (g_last_freed_sess->shm && !sess_has_live_pids(g_last_freed_sess->shm))
            __atomic_store_n(&g_last_freed_sess->shm->orphaned, 1u, __ATOMIC_RELEASE);
        tt_console_sess_release(g_last_freed_sess);
        g_last_freed_sess = nullptr;
    }
    tt_console_sess *ns = sess_create_new(w, h, has_window);
    tt_console_sess *old = nullptr;
    pthread_mutex_lock(&sess_cnt_lock);
    old = g_sess;
    g_sess = ns;
    pthread_mutex_unlock(&sess_cnt_lock);
    tt_tty_bind(ns ? ns->fd : -1);
    if (old) {
        wake_shm_inq(old);
        sess_remove_pid(old->shm, (uint32_t)getpid());
        tt_console_sess_release(old);
    }
    if (primary_buf) {
        primary_buf->primary = false;
        if (--primary_buf->refs <= 0) delete primary_buf;
        primary_buf = nullptr;
        active = nullptr;
    }
    primary(isatty(1) ? 1 : -1);
}
void tt_console_sess_detach(void)
{
    {
        tt::SysvScopedLock l(lock);
        tt_console_sess *old = nullptr;
        pthread_mutex_lock(&sess_cnt_lock);
        old = g_sess;
        g_sess = nullptr;
        pthread_mutex_unlock(&sess_cnt_lock);
        tt_tty_bind(-1);
        if (old) {
            wake_shm_inq(old);
            bool still_shared = false;
            if (old->shm) {
                sess_remove_pid(old->shm, (uint32_t)getpid());
                still_shared = sess_has_live_pids(old->shm);
                if (!still_shared)
                    __atomic_store_n(&old->shm->input_count, 0u, __ATOMIC_RELEASE);
            }
            if (!still_shared) {
                tt_console_sess_release(g_last_freed_sess);
                g_last_freed_sess = old;
            } else {
                tt_console_sess_release(old);
            }
        }
        if (primary_buf) {
            primary_buf->primary = false;
            if (--primary_buf->refs <= 0) delete primary_buf;
            primary_buf = nullptr;
            active = nullptr;
        }
    }
    tt_console_input_clear();
}
void tt_console_sess_set_input_count(uint32_t n)
{
    pthread_mutex_lock(&sess_cnt_lock);
    if (g_sess && g_sess->shm) __atomic_store_n(&g_sess->shm->input_count, n, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&sess_cnt_lock);
}
DWORD tt_console_sess_get_pids(DWORD *out, DWORD max_n)
{
    tt::KeepErrno ke;
    if (!tt_console_attached()) return 0;
    DWORD live[TT_CONSOLE_SHM_MAXPIDS];
    DWORD count = 0;
    {
        tt::SysvScopedLock l(lock);
        tt_console_sess *s = ensure_sess_locked();
        if (!s || !s->shm) return 0;
        uint32_t me = (uint32_t)getpid();
        sess_add_pid(s->shm, me);
        for (size_t i = 0; i < TT_CONSOLE_SHM_MAXPIDS; i++) {
            uint32_t p = __atomic_load_n(&s->shm->pids[i], __ATOMIC_ACQUIRE);
            if (!p) continue;
            if (p != me && kill((pid_t)p, 0) != 0 && errno == ESRCH) {
                __atomic_compare_exchange_n(&s->shm->pids[i], &p, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
                continue;
            }
            bool dup = false;
            for (DWORD j = 0; j < count; j++) if (live[j] == p) { dup = true; break; }
            if (!dup) live[count++] = p;
        }
        if (!count) live[count++] = me;
    }
    if (count <= max_n && out) {
        if (!tt_poke_copy(out, live, count * sizeof(DWORD))) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
    }
    return count;
}
bool tt_console_sess_has_window(void)
{
    if (!tt_console_attached()) return false;
    tt::SysvScopedLock l(lock);
    tt_console_sess *s = ensure_sess_locked();
    return s && s->shm && s->shm->has_window != 0;
}
HANDLE tt_console_open_condrv(int kind, bool inherit, DWORD access)
{
    tt_console_sess *s = nullptr;
    if (kind != TT_CONDRV_SRV_KIND) {
        if (!tt_console_attached()) return nullptr;
        tt::SysvScopedLock l(lock);
        s = sess_ref(ensure_sess_locked());
        if (!s) return nullptr;
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { tt_console_sess_release(s); return nullptr; }
    o->u.custom.kind = kind;
    o->u.custom.data = s;
    o->u.custom.destroy = s ? sess_destroy_cb : nullptr;
    HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, access);
    if (!h) { tt_object_release(o); return nullptr; }
    return h;
}
uint64_t tt_console_obj_export_meta(const tt_object *o)
{
    if (!o || o->type != TT_OBJ_CUSTOM || o->u.custom.kind != TT_CSB_KIND || !o->u.custom.data) return 0;
    const Buffer *b = (const Buffer *)o->u.custom.data;
    tt::SysvScopedLock l(lock);
    uint64_t m = b->primary ? 1ull : 0ull;
    m |= ((uint64_t)(uint16_t)b->w << 1) | ((uint64_t)(uint16_t)b->h << 17) |
         ((uint64_t)(uint16_t)b->attr << 33) | ((uint64_t)(b->mode & 0x7FFFu) << 49);
    return m;
}
int tt_console_obj_export_fd(const tt_object *o)
{
    if (!o || o->type != TT_OBJ_CUSTOM) return -1;
    int k = o->u.custom.kind;
    if (k == TT_CONDRV_SRV_KIND) return -1;
    tt_console_sess *s = nullptr;
    if (k == TT_CSB_KIND) {
        const Buffer *b = (const Buffer *)o->u.custom.data;
        s = b ? b->sess : nullptr;
    } else if (k == TT_CIB_KIND || k == TT_CONDRV_IN_KIND || k == TT_CONDRV_OUT_KIND) {
        s = (tt_console_sess *)o->u.custom.data;
    }
    if (!s || s->fd < 0) return -1;
    return fcntl(s->fd, F_DUPFD_CLOEXEC, 3);
}
int tt_console_obj_export_alt_fd(tt_object *o)
{
    if (!o || o->type != TT_OBJ_CUSTOM || o->u.custom.kind != TT_CSB_KIND || !o->u.custom.data) return -1;
    Buffer *b = (Buffer *)o->u.custom.data;
    tt::SysvScopedLock l(lock);
    if (b->primary) return -1;
    if (!b->ensure_alt_shm()) return -1;
    shm_push(b);
    return fcntl(b->alt_fd, F_DUPFD_CLOEXEC, 3);
}
tt_object *tt_console_obj_import_alt(int sfd, int afd, uint64_t meta)
{
    tt::KeepErrno ke;
    tt_console_sess *s = sess_from_fd(sfd);
    if (!s) { if (afd >= 0) close(afd); return nullptr; }
    if (afd < 0) { tt_console_sess_release(s); return nullptr; }
    struct stat st;
    if (fstat(afd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(tt_alt_buf_shm) ||
        (uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
        close(afd); tt_console_sess_release(s); return nullptr;
    }
    size_t map_sz = (size_t)st.st_size;
    void *m = con_mmap(nullptr, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, afd, 0);
    if (m == MAP_FAILED) { close(afd); tt_console_sess_release(s); return nullptr; }
    auto *ashm = (tt_alt_buf_shm *)m;
    if (ashm->magic != TT_ALT_BUF_MAGIC) {
        munmap(m, map_sz); close(afd); tt_console_sess_release(s); return nullptr;
    }
    const uint32_t dims = __atomic_load_n(&ashm->dims, __ATOMIC_ACQUIRE);
    const int sw = (int)(dims & 0xFFFFu), sh = (int)(dims >> 16);
    size_t total = 0, cells_bytes = 0, need = 0;
    if (sw <= 0 || sh <= 0 || sw > 32767 || sh > 32767 ||
        !tt::checked_mul((size_t)sw, (size_t)sh, &total) ||
        !tt::checked_mul(total, sizeof(Cell), &cells_bytes) ||
        !tt::checked_add(offsetof(tt_alt_buf_shm, cells), cells_bytes, &need) ||
        need > map_sz) {
        munmap(m, map_sz); close(afd); tt_console_sess_release(s); return nullptr;
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { munmap(m, map_sz); close(afd); tt_console_sess_release(s); return nullptr; }
    Buffer *b = new (std::nothrow) Buffer;
    if (!b) { tt_object_release(o); munmap(m, map_sz); close(afd); tt_console_sess_release(s); return nullptr; }
    (void)meta;
    b->primary = false;
    b->shm_backed = true;
    b->sess = s;
    b->alt_fd = afd;
    b->alt_shm = ashm;
    b->alt_map_bytes = map_sz;
    b->cells = ashm->cells;
    if (isatty(1)) b->fd = 1; else if (isatty(2)) b->fd = 2;
    shm_pull(b);
    o->u.custom.kind = TT_CSB_KIND;
    o->u.custom.data = b;
    o->u.custom.destroy = destroy;
    return o;
}
tt_object *tt_console_obj_import_meta(uint32_t kind, int fd, uint64_t meta)
{
    tt::KeepErrno ke;
    if ((int)kind == TT_CONDRV_SRV_KIND) {
        if (fd >= 0) close(fd);
        tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
        if (!o) return nullptr;
        o->u.custom.kind = TT_CONDRV_SRV_KIND;
        o->u.custom.data = nullptr;
        o->u.custom.destroy = nullptr;
        return o;
    }
    tt_console_sess *s = sess_from_fd(fd);
    if (!s) return nullptr;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { tt_console_sess_release(s); return nullptr; }
    if ((int)kind == TT_CSB_KIND) {
        bool is_primary = (meta == 0) || ((meta & 1ull) != 0);
        if (!is_primary) {
            int bw = (int)((meta >> 1) & 0xFFFFu);
            int bh = (int)((meta >> 17) & 0xFFFFu);
            if (bw <= 0 || bh <= 0 || bw > 32767 || bh > 32767) { bw = 80; bh = 25; }
            Buffer *b = new_buffer(bw, bh);
            if (!b) { tt_object_release(o); tt_console_sess_release(s); return nullptr; }
            b->primary = false;
            b->shm_backed = false;
            b->sess = s;
            b->attr = (WORD)((meta >> 33) & 0xFFFFu);
            if (!b->attr) b->attr = 0x07;
            b->popup = b->attr;
            b->mode = (DWORD)((meta >> 49) & 0x7FFFu);
            if (isatty(1)) b->fd = 1; else if (isatty(2)) b->fd = 2;
            o->u.custom.kind = TT_CSB_KIND;
            o->u.custom.data = b;
            o->u.custom.destroy = destroy;
            return o;
        }
        Buffer *b = new (std::nothrow) Buffer;
        if (!b) { tt_object_release(o); tt_console_sess_release(s); return nullptr; }
        b->primary = true;
        b->shm_backed = true;
        b->sess = s;
        b->cells = s->shm->cells;
        b->w = 80; b->h = 25;
        shm_pull(b);
        o->u.custom.kind = TT_CSB_KIND;
        o->u.custom.data = b;
        o->u.custom.destroy = destroy;
        return o;
    }
    o->u.custom.kind = (int)kind;
    o->u.custom.data = s;
    o->u.custom.destroy = sess_destroy_cb;
    return o;
}
tt_object *tt_console_obj_import(uint32_t kind, int fd) { return tt_console_obj_import_meta(kind, fd, 1ull); }
extern "C" WINAPI bool tt_console_obj_signaled(const tt_object *o)
{
    if (!o || o->type != TT_OBJ_CUSTOM) return true;
    int k = o->u.custom.kind;
    tt_console_sess *s = nullptr;
    if (k == TT_CSB_KIND) {
        const Buffer *b = (const Buffer *)o->u.custom.data;
        s = b ? b->sess : nullptr;
    } else if (k == TT_CIB_KIND || k == TT_CONDRV_IN_KIND || k == TT_CONDRV_OUT_KIND) {
        s = (tt_console_sess *)o->u.custom.data;
    } else {
        return true;
    }
    if (!s || !s->shm) return false;
    return __atomic_load_n(&s->shm->orphaned, __ATOMIC_ACQUIRE) != 0 ||
           __atomic_load_n(&s->shm->input_count, __ATOMIC_ACQUIRE) != 0 || tt_console_input_ready();
}

TT_EXPORTS("kernel32", console_output,
    TT_X(WriteConsoleW), TT_X(WriteConsoleA), TT_X(GetConsoleScreenBufferInfo), TT_X(GetConsoleScreenBufferInfoEx),
    TT_X(SetConsoleScreenBufferInfoEx), TT_X(SetConsoleTextAttribute), TT_X(SetConsoleCursorPosition), TT_X(GetConsoleCursorInfo),
    TT_X(SetConsoleCursorInfo), TT_X(FillConsoleOutputCharacterW), TT_X(FillConsoleOutputCharacterA), TT_X(FillConsoleOutputAttribute),
    TT_X(WriteConsoleOutputCharacterW), TT_X(WriteConsoleOutputCharacterA), TT_X(WriteConsoleOutputAttribute),
    TT_X(ReadConsoleOutputCharacterW), TT_X(ReadConsoleOutputCharacterA), TT_X(ReadConsoleOutputAttribute),
    TT_X(WriteConsoleOutputW), TT_X(WriteConsoleOutputA), TT_X(ReadConsoleOutputW), TT_X(ReadConsoleOutputA),
    TT_X(ScrollConsoleScreenBufferW), TT_X(ScrollConsoleScreenBufferA), TT_X(CreateConsoleScreenBuffer),
    TT_X(SetConsoleActiveScreenBuffer), TT_X(SetConsoleScreenBufferSize), TT_X(SetConsoleWindowInfo),
    TT_X(GetLargestConsoleWindowSize), TT_X(SetConsoleTitleW), TT_X(SetConsoleTitleA), TT_X(GetConsoleTitleW),
    TT_X(GetConsoleTitleA), TT_X(GetConsoleOriginalTitleW), TT_X(GetConsoleOriginalTitleA))
