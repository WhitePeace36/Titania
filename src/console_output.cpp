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
#include "util/str_conv.h"
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <new>
#include <string>
#include <vector>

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
constexpr int CSB_KIND = 0x43534231;   /* "CSB1": TT_OBJ_CUSTOM kind of a screen buffer */
const DWORD default_colors[16] = { 0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0xc0c0c0,
                                   0x808080, 0xff0000, 0x00ff00, 0xffff00, 0x0000ff, 0xff00ff, 0x00ffff, 0xffffff };

constexpr size_t MAX_CONSOLE_CELLS = 4u * 1024u * 1024u;
constexpr size_t MAX_ANSI_CONVERT = 16u * 1024u * 1024u;

struct Cell { WCHAR ch; WORD attr; };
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
    int refs = 1;       /* handle references under console lock */
    ~Buffer() { free(cells); }
    bool resize(int nw, int nh)
    {
        if (nw <= 0 || nh <= 0) return false;
        size_t total = (size_t)nw * (size_t)nh;
        if (total > MAX_CONSOLE_CELLS) return false;
        Cell *n = (Cell *)malloc(total * sizeof(Cell));
        if (!n) return false;
        for (size_t i = 0; i < total; i++) n[i] = Cell{ ' ', attr };
        for (int y = 0; y < h && y < nh; y++) for (int x = 0; x < w && x < nw; x++) n[(size_t)y * nw + x] = at(x, y);
        free(cells); cells = n; w = nw; h = nh; top = 0;
        if (cx >= w) cx = w - 1;
        if (cy >= h) cy = h - 1;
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
WCHAR title[1024], original_title[1024];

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
            run.push_back((char16_t)(c.ch >= 0x20 ? c.ch : ' '));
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
    std::string out;
    build_draw(out, b, x0, y0, x1, y1);
    flush(b, out);
}
void build_draw_all(std::string &out, Buffer *b)
{
    if (b != active || b->fd < 0) return;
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
    if (!isatty(0) || !isatty(fd)) return false;
    struct termios old, raw;
    if (tcgetattr(0, &old)) return false;
    raw = old;
    raw.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
    raw.c_cc[VMIN] = 0; raw.c_cc[VTIME] = 0;
    tcsetattr(0, TCSANOW, &raw);
    bool ok = false;
    ssize_t wr;
    do { wr = write(fd, "\033[6n", 4); } while (wr < 0 && errno == EINTR);
    if (wr == 4) {
        std::string got;
        for (int tries = 0; tries < 20; tries++) {
            struct pollfd pf = { 0, POLLIN, 0 };
            struct timespec ts = {};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            int64_t end_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + 10;
            int pr;
            for (;;) {
                clock_gettime(CLOCK_MONOTONIC, &ts);
                int rem = (int)(end_ms - ((int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000));
                if (rem < 0) rem = 0;
                pr = poll(&pf, 1, rem);
                if (pr < 0 && errno == EINTR) continue;
                break;
            }
            if (pr <= 0) { if (got.find('R') != std::string::npos) break; continue; }
            char buf[64];
            ssize_t n;
            do { n = read(0, buf, sizeof buf); } while (n < 0 && errno == EINTR);
            if (n > 0) got.append(buf, (size_t)n);
            size_t e = got.find("\033["), r = e == std::string::npos ? e : got.find('R', e);
            if (r != std::string::npos) {
                int row = 0, col = 0;
                if (sscanf(got.c_str() + e, "\033[%d;%dR", &row, &col) == 2 && row > 0 && col > 0) { *x = col - 1; *y = row - 1; ok = true; }
                std::string rest = got.substr(0, e) + got.substr(r + 1);
                if (!rest.empty()) tt_console_input_unread(rest.data(), rest.size());   /* keys typed meanwhile */
                got.clear();
                break;
            }
        }
        if (!got.empty()) tt_console_input_unread(got.data(), got.size());
    }
    tcsetattr(0, TCSANOW, &old);
    return ok;
}

Buffer *new_buffer(int w, int h)
{
    if (w <= 0 || h <= 0 || (size_t)w * (size_t)h > MAX_CONSOLE_CELLS) { w = 80; h = 25; }
    size_t total = (size_t)w * (size_t)h;
    Buffer *b = new (std::nothrow) Buffer;
    if (!b) return nullptr;
    b->cells = (Cell *)malloc(total * sizeof(Cell));
    if (!b->cells) { delete b; return nullptr; }
    memcpy(b->colors, default_colors, sizeof b->colors);
    for (size_t i = 0; i < total; i++) b->cells[i] = Cell{ ' ', b->attr };
    b->w = w; b->h = h;
    b->window = { 0, 0, (short)(w - 1), (short)(h - 1) };
    return b;
}
/* the terminal's buffer, made on first use */
Buffer *primary(int fd)
{
    if (!primary_buf) {
        struct winsize ws = {};
        int w = 80, h = 25;
        if (!ioctl(fd, TIOCGWINSZ, &ws) && ws.ws_col && ws.ws_row && (size_t)ws.ws_col * (size_t)ws.ws_row <= MAX_CONSOLE_CELLS) { w = ws.ws_col; h = ws.ws_row; }
        primary_buf = new_buffer(w, h);
        if (!primary_buf) return nullptr;
        primary_buf->primary = true;
        primary_buf->fd = fd;
        int x, y;
        if (query_cursor(fd, &x, &y)) { primary_buf->cx = x < w ? x : w - 1; primary_buf->cy = y < h ? y : h - 1; }
        if (!active) active = primary_buf;
    }
    return primary_buf;
}

/* the buffer of a handle: an off-screen buffer object or the terminal's */
Buffer *buffer_of(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (o && o->u.custom.kind == CSB_KIND) return (Buffer *)o->u.custom.data;
    if (tt_console_tty_kind(h) != 'o') return nullptr;
    HANDLE s = h;
    if (h == (HANDLE)(LONG_PTR)-11) s = tt_std_handle(1); else if (h == (HANDLE)(LONG_PTR)-12) s = tt_std_handle(2);
    tt::Ref f = tt::handle(s, TT_OBJ_FILE);
    return primary(f ? f->u.file.fd : 1);
}
/* the buffer for an API call; sets ERROR_INVALID_HANDLE */
Buffer *get(HANDLE h)
{
    Buffer *b = buffer_of(h);
    if (!b) tt_set_last_error(ERROR_INVALID_HANDLE);
    return b;
}

void scroll_up(Buffer *b)
{
    b->top = (b->top + 1) % b->h;
    for (int x = 0; x < b->w; x++) b->at(x, b->h - 1) = Cell{ ' ', b->attr };
}
void newline(Buffer *b) { b->cx = 0; if (++b->cy >= b->h) { b->cy = b->h - 1; scroll_up(b); } }

/* text into the model as processed output would place it; escape sequences are skipped */
void put_text(Buffer *b, const WCHAR *s, size_t n, int *x0, int *y0, int *x1, int *y1)
{
    bool processed = b->mode & ENABLE_PROCESSED_OUTPUT, wrap = b->mode & ENABLE_WRAP_AT_EOL_OUTPUT;
    int top_scrolls = 0;
    for (size_t i = 0; i < n; i++) {
        WCHAR c = s[i];
        if (c == 0x1B && (b->mode & 4) && i + 1 < n) {   /* VT sequence: CSI ... final, OSC ... BEL/ST, ESC x */
            if (s[i + 1] == '[') { i += 2; while (i < n && !(s[i] >= 0x40 && s[i] <= 0x7E)) i++; continue; }
            if (s[i + 1] == ']') { i += 2; while (i < n && s[i] != 7 && !(s[i] == 0x1B && i + 1 < n && s[i + 1] == '\\')) i++; if (i < n && s[i] == 0x1B) i++; continue; }
            i++;
            continue;
        }
        if (processed) {
            if (c == '\r') { b->cx = 0; continue; }
            if (c == '\n') { int was = b->cy; newline(b); if (b->cy == was) top_scrolls++; continue; }
            if (c == '\b') { if (b->cx > 0) b->cx--; continue; }
            if (c == '\t') { int to = (b->cx / 8 + 1) * 8; if (to >= b->w) to = b->w - 1; while (b->cx < to) { b->at(b->cx, b->cy) = Cell{ ' ', b->attr }; b->cx++; } continue; }
            if (c == 7) continue;
        }
        b->at(b->cx, b->cy) = Cell{ c, b->attr };
        if (*y0 > b->cy || (*y0 == b->cy && *x0 > b->cx)) { *x0 = b->cx; *y0 = b->cy; }
        if (*y1 < b->cy || (*y1 == b->cy && *x1 < b->cx)) { *x1 = b->cx; *y1 = b->cy; }
        /* the last column: with wrapping the cursor moves to the next line at once (conhost; terminals
         * defer it, which lands the next character in the same place); without, it stays there */
        if (++b->cx >= b->w) { if (wrap) { int was = b->cy; newline(b); if (b->cy == was) top_scrolls++; } else b->cx = b->w - 1; }
    }
    if (top_scrolls) { *y0 = 0; *x0 = 0; *y1 = b->h - 1; *x1 = b->w - 1; }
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
void destroy(void *p)
{
    tt::ScopedLock l(lock);
    Buffer *b = (Buffer *)p;
    if (--b->refs > 0) return;
    if (b->primary) return;
    if (active == b) {
        active = primary_buf;
        if (primary_buf) show_primary(primary_buf);
    }
    delete b;
}

bool check_count(void *count)
{
    if (!count) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return false; }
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
/* non-throwing ANSI -> UTF-16 conversion; caps at MAX_ANSI_CONVERT so n == UINT32_MAX can never wrap or OOM */
bool from_ansi_safe(const char *s, size_t n, AnsiBuf *out)
{
    out->data = nullptr; out->len = 0;
    if (!n || !s) return true;
    if (n > MAX_ANSI_CONVERT) n = MAX_ANSI_CONVERT;
    WCHAR *w = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!w) return false;
    int k = tt_mb_to_utf16(tt_console_cp(true), s, (int)n, w, (int)(n + 1));
    out->data = w;
    out->len = k > 0 ? (size_t)k : 0;
    return true;
}

}   /* namespace */

/* kernel32.cpp's console_kind: screen buffers are console output handles, console_input.cpp's input buffer of a
 * console without a terminal ("CIB1") an input handle */
int tt_console_buffer_kind_ref(HANDLE h, tt_object **out_obj)
{
    if (out_obj) *out_obj = nullptr;
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || (o->u.custom.kind != CSB_KIND && o->u.custom.kind != 0x43494231 /* CIB_KIND */)) return 0;
    int k = o->u.custom.kind == CSB_KIND ? 'o' : 'i';
    if (out_obj) *out_obj = o.release();
    return k;
}
int tt_console_buffer_kind(HANDLE h) { return tt_console_buffer_kind_ref(h, nullptr); }
/* file.cpp: bytes written to a terminal std handle: the model follows */
void tt_console_written(int fd, const void *buf, size_t n)
{
    static int tty[3] = { -1, -1, -1 };
    if (fd < 1 || fd > 2 || !buf || !n) return;
    if (tty[fd] < 0) tty[fd] = isatty(fd) ? 1 : 0;
    if (!tty[fd]) return;
    if (n > MAX_ANSI_CONVERT) n = MAX_ANSI_CONVERT;
    extern __thread bool tt_console_raw;
    AnsiBuf w;
    WCHAR *raw_u = nullptr;
    const WCHAR *wdata = nullptr;
    size_t wlen = 0;
    if (tt_console_raw) {
        raw_u = tt_u2w((const char *)buf, (int)n);
        if (!raw_u) return;
        wdata = raw_u;
        wlen = tt_wcslen(raw_u);
    } else {
        if (!from_ansi_safe((const char *)buf, n, &w)) return;
        wdata = w.data;
        wlen = w.len;
    }
    tt::ScopedLock l(lock);
    Buffer *b = primary(fd);
    if (b && wdata && wlen) {
        int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
        put_text(b, wdata, wlen, &x0, &y0, &x1, &y1);
    }
    free(raw_u);
}
/* file.cpp: WriteFile on an off-screen buffer handle; false when h is no screen buffer */
bool tt_console_buffer_write(HANDLE h, const void *buf, DWORD n, DWORD *written, BOOL *ok)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != CSB_KIND) return false;
    if (written && !tt_mem_writable(written, sizeof *written)) { tt_set_last_error(ERROR_NOACCESS); *ok = FALSE; return true; }
    size_t conv_n = n > MAX_ANSI_CONVERT ? MAX_ANSI_CONVERT : (size_t)n;
    if (conv_n && (!buf || !tt_mem_readable(buf, conv_n))) { tt_set_last_error(ERROR_NOACCESS); *ok = FALSE; return true; }
    AnsiBuf w;
    if (!from_ansi_safe((const char *)buf, conv_n, &w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); *ok = FALSE; return true; }
    {
        tt::ScopedLock l(lock);
        Buffer *b = (Buffer *)o->u.custom.data;
        int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
        if (w.data && w.len) put_text(b, w.data, w.len, &x0, &y0, &x1, &y1);
        if (x1 >= 0) draw(b, 0, y0, b->w - 1, y1);
    }
    if (written) *written = (DWORD)conv_n;
    *ok = TRUE;
    return true;
}

/* ================================================================== API */

static BOOL write_console_w_host(HANDLE h, const WCHAR *s, DWORD n, DWORD *written, void *reserved)
{
    (void)reserved;
    tt::ScopedLock l(lock);
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (o && o->u.custom.kind == CSB_KIND) {   /* an off-screen buffer: the model only (drawn if active) */
        Buffer *b = (Buffer *)o->u.custom.data;
        int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
        if (n) put_text(b, s, n, &x0, &y0, &x1, &y1);
        if (x1 >= 0) draw(b, 0, y0, b->w - 1, y1);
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
    typedef BOOL (WINAPI *wf_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    static wf_t wf;
    if (!wf) wf = (wf_t)tt_builtin_lookup("kernel32", "WriteFile");
    char *u = tt_w2u(s, (int)n);
    if (!u) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD x;
    extern __thread bool tt_console_raw;
    tt_console_raw = true;   /* UTF-8 for the terminal as it is, whatever the console code page */
    BOOL ok = wf(h, u, (DWORD)strlen(u), &x, nullptr);   /* WriteFile updates the model of a terminal */
    tt_console_raw = false;
    free(u);
    if (ok && written) *written = n;
    return ok;
}
static WINAPI BOOL tt_WriteConsoleW(HANDLE h, const WCHAR *s, DWORD n, DWORD *written, void *reserved)
{
    if (written) {
        if (!tt_mem_writable(written, sizeof *written)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        *written = 0;
    }
    if (!s && n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WCHAR *copy = nullptr;
    if (n) {
        if ((size_t)n > MAX_ANSI_CONVERT / sizeof(WCHAR)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tt_mem_readable(s, (size_t)n * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        copy = (WCHAR *)malloc((size_t)n * sizeof(WCHAR));
        if (!copy) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        memcpy(copy, s, (size_t)n * sizeof(WCHAR));
    }
    DWORD wn = 0;
    BOOL ok = write_console_w_host(h, copy ? copy : (const WCHAR *)u"", n, &wn, reserved);
    free(copy);
    if (ok && written) *written = wn;
    return ok;
}
static WINAPI BOOL tt_WriteConsoleA(HANDLE h, const char *s, DWORD n, DWORD *written, void *reserved)
{
    if (written) {
        if (!tt_mem_writable(written, sizeof *written)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        *written = 0;
    }
    if (!s && n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if ((size_t)n > MAX_ANSI_CONVERT) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (n && !tt_mem_readable(s, n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    AnsiBuf w;
    if (!from_ansi_safe(s, n, &w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD wn = 0;
    BOOL ok = write_console_w_host(h, w.data ? w.data : (const WCHAR *)u"", (DWORD)w.len, &wn, reserved);
    if (written) *written = ok ? n : 0;
    return ok;
}

static WINAPI BOOL tt_GetConsoleScreenBufferInfo(HANDLE h, CSBI_ *i)
{
    if (!i) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_mem_writable(i, sizeof *i)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    CSBI_ out = {};
    {
        tt::ScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        out.dwSize = { (short)b->w, (short)b->h };
        out.dwCursorPosition = { (short)b->cx, (short)b->cy };
        out.wAttributes = b->attr;
        out.srWindow = b->window;
        out.dwMaximumWindowSize = { (short)b->w, (short)b->h };
    }
    *i = out;
    return TRUE;
}
static WINAPI BOOL tt_GetConsoleScreenBufferInfoEx(HANDLE h, CSBIEX_ *i)
{
    if (!i) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(i, sizeof i->cbSize) || !tt_mem_writable(i, sizeof *i)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (i->cbSize != sizeof *i) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    CSBIEX_ out = {};
    out.cbSize = sizeof out;
    {
        tt::ScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        out.dwSize = { (short)b->w, (short)b->h };
        out.dwCursorPosition = { (short)b->cx, (short)b->cy };
        out.wAttributes = b->attr;
        out.srWindow = b->window;
        out.dwMaximumWindowSize = { (short)b->w, (short)b->h };
        out.wPopupAttributes = b->popup;
        out.bFullscreenSupported = FALSE;
        memcpy(out.ColorTable, b->colors, sizeof b->colors);
    }
    *i = out;
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleScreenBufferInfoEx(HANDLE h, const CSBIEX_ *i)
{
    if (!i) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(i, sizeof *i)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    CSBIEX_ in = *i;
    if (in.cbSize != sizeof in) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (in.dwSize.X <= 0 || in.dwSize.Y <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (in.dwSize.X != b->w || in.dwSize.Y != b->h) {
        if (!b->resize(in.dwSize.X, in.dwSize.Y)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (in.dwCursorPosition.X >= 0 && in.dwCursorPosition.X < b->w && in.dwCursorPosition.Y >= 0 && in.dwCursorPosition.Y < b->h) { b->cx = in.dwCursorPosition.X; b->cy = in.dwCursorPosition.Y; }
    b->attr = in.wAttributes; b->popup = in.wPopupAttributes;
    memcpy(b->colors, in.ColorTable, sizeof b->colors);
    draw_all(b);
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleTextAttribute(HANDLE h, WORD a)
{
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (a & 0x2000) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* the one bit no attribute has (conhost) */
    b->attr = a;
    std::string out; sgr(out, a); flush(b, out);
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleCursorPosition(HANDLE h, COORD_ c)
{
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (c.X < 0 || c.Y < 0 || c.X >= b->w || c.Y >= b->h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    b->cx = c.X; b->cy = c.Y;
    if (b->cy < b->window.Top || b->cy > b->window.Bottom) {   /* the window follows the cursor */
        int hgt = b->window.Bottom - b->window.Top;
        b->window.Top = (short)(b->cy < b->window.Top ? b->cy : b->cy - hgt);
        b->window.Bottom = (short)(b->window.Top + hgt);
        draw_all(b);
    }
    std::string out; move(out, b, b->cx, b->cy); flush(b, out);
    return TRUE;
}
static WINAPI BOOL tt_GetConsoleCursorInfo(HANDLE h, CURSOR_INFO_ *ci)
{
    if (ci && !tt_mem_writable(ci, sizeof *ci)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    CURSOR_INFO_ out = {};
    {
        tt::ScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        if (!ci) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return FALSE; }
        out.dwSize = b->cursor_size; out.bVisible = b->cursor_visible;
    }
    *ci = out;
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleCursorInfo(HANDLE h, const CURSOR_INFO_ *ci)
{
    CURSOR_INFO_ in = {};
    if (ci) {
        if (!tt_mem_readable(ci, sizeof *ci)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        in = *ci;
    }
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (!ci || in.dwSize < 1 || in.dwSize > 100) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    b->cursor_size = in.dwSize; b->cursor_visible = in.bVisible != 0;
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
    if (!check_count(done)) return FALSE;
    if (!tt_mem_writable(done, sizeof *done)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    *done = 0;
    DWORD wrote = 0;
    {
        tt::ScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        wrote = each_cell(b, c, n, [&](Cell &cell, DWORD) { if (chars) cell.ch = ch; else cell.attr = attr; });
        if (wrote) { int last = c.Y * b->w + c.X + (int)wrote - 1; draw(b, 0, c.Y, b->w - 1, last / b->w); }
    }
    *done = wrote;
    return TRUE;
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
        tt::ScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        wrote = each_cell(b, c, n, [&](Cell &cell, DWORD k) { if (chars) cell.ch = chars[k]; else cell.attr = attrs[k]; });
        if (wrote) { int last = c.Y * b->w + c.X + (int)wrote - 1; draw(b, 0, c.Y, b->w - 1, last / b->w); }
    }
    *done = wrote;
    return TRUE;
}
static BOOL write_cells(HANDLE h, const WCHAR *chars, const WORD *attrs, DWORD n, COORD_ c, DWORD *done)
{
    if (!check_count(done)) return FALSE;
    if (!tt_mem_writable(done, sizeof *done)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    *done = 0;
    if (n && !chars && !attrs) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return FALSE; }
    size_t avail = 0;
    {
        tt::ScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        if (c.X >= 0 && c.Y >= 0 && c.X < b->w && c.Y < b->h)
            avail = (size_t)b->w * b->h - ((size_t)c.Y * b->w + c.X);
    }
    size_t count = (size_t)n < avail ? (size_t)n : avail;
    if (!count) return TRUE;
    const void *src = chars ? (const void *)chars : (const void *)attrs;
    if (!tt_mem_readable(src, count * sizeof(WORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    WORD *host = (WORD *)malloc(count * sizeof(WORD));
    if (!host) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(host, src, count * sizeof(WORD));
    BOOL ok = write_cells_host(h, chars ? (const WCHAR *)host : nullptr, attrs ? host : nullptr, (DWORD)count, c, done);
    free(host);
    return ok;
}
static WINAPI BOOL tt_WriteConsoleOutputCharacterW(HANDLE h, const WCHAR *s, DWORD n, COORD_ c, DWORD *done)
{
    if (!check_count(done)) return FALSE;
    if (!tt_mem_writable(done, sizeof *done)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    *done = 0;
    if (n && !s) { tt_set_last_error(12); return FALSE; }
    return write_cells(h, s ? s : (const WCHAR *)u"", nullptr, n, c, done);
}
static WINAPI BOOL tt_WriteConsoleOutputCharacterA(HANDLE h, const char *s, DWORD n, COORD_ c, DWORD *done)
{
    if (!check_count(done)) return FALSE;
    if (!tt_mem_writable(done, sizeof *done)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    *done = 0;
    if (n && !s) { tt_set_last_error(12); return FALSE; }
    size_t avail = 0;
    {
        tt::ScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        if (c.X >= 0 && c.Y >= 0 && c.X < b->w && c.Y < b->h)
            avail = (size_t)b->w * b->h - ((size_t)c.Y * b->w + c.X);
    }
    if (!n || !avail) return TRUE;
    size_t max_in = avail * 4;
    if (max_in > MAX_ANSI_CONVERT) max_in = MAX_ANSI_CONVERT;
    size_t in_n = (size_t)n < max_in ? (size_t)n : max_in;
    if (!tt_mem_readable(s, in_n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    AnsiBuf w;
    if (!from_ansi_safe(s, in_n, &w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return write_cells_host(h, w.data ? w.data : (const WCHAR *)u"", nullptr, (DWORD)w.len, c, done);
}
static WINAPI BOOL tt_WriteConsoleOutputAttribute(HANDLE h, const WORD *a, DWORD n, COORD_ c, DWORD *done)
{
    if (!check_count(done)) return FALSE;
    if (!tt_mem_writable(done, sizeof *done)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    *done = 0;
    if (n && !a) { tt_set_last_error(12); return FALSE; }
    static const WORD none = 0;
    return write_cells(h, nullptr, a ? a : &none, n, c, done);
}

static BOOL read_cells(HANDLE h, void *out, bool chars, bool ansi, DWORD n, COORD_ c, DWORD *done)
{
    if (!check_count(done)) return FALSE;
    if (!tt_mem_writable(done, sizeof *done)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    *done = 0;
    if (n && !out) { tt_set_last_error(12); return FALSE; }
    WORD *host = nullptr;
    DWORD got = 0;
    {
        tt::ScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        size_t avail = (c.X >= 0 && c.Y >= 0 && c.X < b->w && c.Y < b->h) ? (size_t)b->w * b->h - ((size_t)c.Y * b->w + c.X) : 0;
        size_t count = (size_t)n < avail ? (size_t)n : avail;
        if (count) {
            host = (WORD *)malloc(count * sizeof(WORD));
            if (!host) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            got = each_cell(b, c, (DWORD)count, [&](Cell &cell, DWORD k) { host[k] = chars ? (WORD)cell.ch : cell.attr; });
        }
    }
    if (got) {
        size_t bytes = ansi ? (size_t)got : (size_t)got * sizeof(WORD);
        if (!tt_mem_writable(out, bytes)) { free(host); tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        if (ansi) {
            char *dst = (char *)out;
            for (DWORD i = 0; i < got; i++) dst[i] = to_ansi_cell((WCHAR)host[i]);
        } else {
            memcpy(out, host, bytes);
        }
    }
    free(host);
    *done = got;
    return TRUE;
}
static WINAPI BOOL tt_ReadConsoleOutputCharacterW(HANDLE h, WCHAR *s, DWORD n, COORD_ c, DWORD *done) { return read_cells(h, s, true, false, n, c, done); }
static WINAPI BOOL tt_ReadConsoleOutputCharacterA(HANDLE h, char *s, DWORD n, COORD_ c, DWORD *done) { return read_cells(h, s, true, true, n, c, done); }
static WINAPI BOOL tt_ReadConsoleOutputAttribute(HANDLE h, WORD *a, DWORD n, COORD_ c, DWORD *done) { return read_cells(h, a, false, false, n, c, done); }

/* rectangle transfers between a CHAR_INFO array and the buffer; the region is clipped and returned */
static BOOL rect_io(HANDLE h, CHAR_INFO_ *ci, COORD_ size, COORD_ at, SMALL_RECT_ *r, bool write, bool wide)
{
    if (!ci || !r) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return FALSE; }
    if (!tt_mem_readable(r, sizeof *r) || !tt_mem_writable(r, sizeof *r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    SMALL_RECT_ want = *r;
    int bw = 0, bh = 0;
    {
        tt::ScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        bw = b->w; bh = b->h;
    }
    int l0 = want.Left < 0 ? 0 : want.Left, t0 = want.Top < 0 ? 0 : want.Top;
    int r0 = want.Right >= bw ? bw - 1 : want.Right, b0 = want.Bottom >= bh ? bh - 1 : want.Bottom;
    /* the part of the CHAR_INFO array available from (at) */
    r0 = r0 < l0 + (size.X - at.X) - 1 ? r0 : l0 + (size.X - at.X) - 1;
    b0 = b0 < t0 + (size.Y - at.Y) - 1 ? b0 : t0 + (size.Y - at.Y) - 1;
    if (size.X <= 0 || size.Y <= 0 || at.X < 0 || at.Y < 0 || at.X >= size.X || at.Y >= size.Y || r0 < l0 || b0 < t0) {
        r->Right = (short)(want.Left - 1); r->Bottom = (short)(want.Top - 1);
        return TRUE;   /* nothing to transfer */
    }
    size_t rw = (size_t)(r0 - l0 + 1), rh = (size_t)(b0 - t0 + 1);
    if (rw == (size_t)size.X) {
        CHAR_INFO_ *base = ci + (size_t)at.Y * size.X + at.X;
        bool ok = write ? tt_mem_readable(base, rw * rh * sizeof(CHAR_INFO_)) : tt_mem_writable(base, rw * rh * sizeof(CHAR_INFO_));
        if (!ok) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    } else {
        for (size_t dy = 0; dy < rh; dy++) {
            CHAR_INFO_ *row = ci + (size_t)(at.Y + dy) * size.X + at.X;
            bool ok = write ? tt_mem_readable(row, rw * sizeof(CHAR_INFO_)) : tt_mem_writable(row, rw * sizeof(CHAR_INFO_));
            if (!ok) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        }
    }
    CHAR_INFO_ *host = (CHAR_INFO_ *)malloc(rw * rh * sizeof(CHAR_INFO_));
    if (!host) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (write) {
        for (size_t dy = 0; dy < rh; dy++)
            memcpy(host + dy * rw, ci + (size_t)(at.Y + dy) * size.X + at.X, rw * sizeof(CHAR_INFO_));
    }
    bool empty = false;
    {
        tt::ScopedLock l(lock);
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
            if (write) draw(b, l0, t0, r0, b0);
        }
    }
    if (empty) {
        free(host);
        r->Right = (short)(want.Left - 1); r->Bottom = (short)(want.Top - 1);
        return TRUE;
    }
    if (!write) {
        size_t copy_w = (size_t)(r0 - l0 + 1), copy_h = (size_t)(b0 - t0 + 1);
        for (size_t dy = 0; dy < copy_h; dy++)
            memcpy(ci + (size_t)(at.Y + dy) * size.X + at.X, host + dy * rw, copy_w * sizeof(CHAR_INFO_));
    }
    free(host);
    *r = { (short)l0, (short)t0, (short)r0, (short)b0 };
    return TRUE;
}
static WINAPI BOOL tt_WriteConsoleOutputW(HANDLE h, const CHAR_INFO_ *ci, COORD_ size, COORD_ at, SMALL_RECT_ *r) { return rect_io(h, (CHAR_INFO_ *)ci, size, at, r, true, true); }
static WINAPI BOOL tt_WriteConsoleOutputA(HANDLE h, const CHAR_INFO_ *ci, COORD_ size, COORD_ at, SMALL_RECT_ *r) { return rect_io(h, (CHAR_INFO_ *)ci, size, at, r, true, false); }
static WINAPI BOOL tt_ReadConsoleOutputW(HANDLE h, CHAR_INFO_ *ci, COORD_ size, COORD_ at, SMALL_RECT_ *r) { return rect_io(h, ci, size, at, r, false, true); }
static WINAPI BOOL tt_ReadConsoleOutputA(HANDLE h, CHAR_INFO_ *ci, COORD_ size, COORD_ at, SMALL_RECT_ *r) { return rect_io(h, ci, size, at, r, false, false); }

/* moves a rectangle; what it leaves behind (inside the clip) takes the fill */
static BOOL scroll(HANDLE h, const SMALL_RECT_ *src, const SMALL_RECT_ *clip, COORD_ dest, const CHAR_INFO_ *fillc, bool wide)
{
    if (!src || !fillc) { tt_set_last_error(12); return FALSE; }
    if (!tt_mem_readable(src, sizeof *src) || !tt_mem_readable(fillc, sizeof *fillc) ||
        (clip && !tt_mem_readable(clip, sizeof *clip))) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    SMALL_RECT_ s = *src;
    SMALL_RECT_ clip_in = clip ? *clip : SMALL_RECT_{};
    CHAR_INFO_ fill_in = *fillc;
    tt::ScopedLock l(lock);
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
    size_t total = (size_t)b->w * (size_t)b->h;
    if (total > MAX_CONSOLE_CELLS) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    Cell *copy = (Cell *)malloc(total * sizeof(Cell));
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
    draw(b, c.Left, c.Top, c.Right, c.Bottom);
    return TRUE;
}
static WINAPI BOOL tt_ScrollConsoleScreenBufferW(HANDLE h, const SMALL_RECT_ *s, const SMALL_RECT_ *c, COORD_ d, const CHAR_INFO_ *f) { return scroll(h, s, c, d, f, true); }
static WINAPI BOOL tt_ScrollConsoleScreenBufferA(HANDLE h, const SMALL_RECT_ *s, const SMALL_RECT_ *c, COORD_ d, const CHAR_INFO_ *f) { return scroll(h, s, c, d, f, false); }

static WINAPI HANDLE tt_CreateConsoleScreenBuffer(DWORD access, DWORD share, const void *sa, DWORD flags, void *data)
{
    (void)data;
    /* every other flag value makes a text buffer (Windows takes 0 too); conhost has no graphics buffers */
    if ((share & ~3u) || (flags & 2 /* CONSOLE_GRAPHICS_BUFFER */)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    /* the console object does not grant GENERIC_ALL (Win11 26100: ERROR_ACCESS_DENIED) */
    if (access & 0x10000000u /* GENERIC_ALL */) { tt_set_last_error(ERROR_ACCESS_DENIED); return INVALID_HANDLE_VALUE; }
    struct sec_attr_probe { DWORD n; void *sd; BOOL inh; };
    if (sa && !tt_mem_readable(sa, sizeof(sec_attr_probe))) { tt_set_last_error(ERROR_NOACCESS); return INVALID_HANDLE_VALUE; }
    bool inh = sa && tt_sa_inherit(sa);
    int w = 80, hgt = 25;
    {
        tt::ScopedLock l(lock);
        if (primary_buf) { w = primary_buf->w; hgt = primary_buf->h; }
        else { struct winsize ws = {}; if (isatty(1) && !ioctl(1, TIOCGWINSZ, &ws) && ws.ws_col && ws.ws_row) { w = ws.ws_col; hgt = ws.ws_row; } }
    }
    Buffer *b = new_buffer(w, hgt);
    if (!b) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    b->mode = ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT;   /* a new buffer's mode: no VT processing (Windows) */
    if (isatty(1)) b->fd = 1; else if (isatty(2)) b->fd = 2;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { destroy(b); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    o->u.custom.data = b; o->u.custom.destroy = destroy; o->u.custom.kind = CSB_KIND;
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        tt_set_last_error(ERROR_TOO_MANY_OPEN_FILES);
        return INVALID_HANDLE_VALUE;
    }
    if (inh) tt_handle_set_flags(h, 1, 1);
    return h;
}
static WINAPI BOOL tt_SetConsoleActiveScreenBuffer(HANDLE h)
{
    std::string out;
    int wfd = -1;
    {
        tt::ScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        if (b == active) return TRUE;
        Buffer *was = active;
        active = b;
        wfd = b->fd;
        if (b->primary) {
            if (wfd >= 0) build_show_primary(out, b);
        } else {
            if ((!was || was->primary) && wfd >= 0) out += "\033[?1049h";
            build_draw_all(out, b);
        }
    }
    flush_fd(wfd, out);
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleScreenBufferSize(HANDLE h, COORD_ size)
{
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    int ww = b->window.Right - b->window.Left + 1, wh = b->window.Bottom - b->window.Top + 1;
    if (size.X < ww || size.Y < wh) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    SMALL_RECT_ keep = b->window;
    if (!b->resize(size.X, size.Y)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    b->window = keep;
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleWindowInfo(HANDLE h, BOOL absolute, const SMALL_RECT_ *r)
{
    SMALL_RECT_ in = {};
    if (r) {
        if (!tt_mem_readable(r, sizeof *r)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        in = *r;
    }
    std::string out;
    int wfd = -1;
    {
        tt::ScopedLock l(lock);
        Buffer *b = get(h);
        if (!b) return FALSE;
        if (!r) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return FALSE; }
        SMALL_RECT_ n = absolute ? in : SMALL_RECT_{ (short)(b->window.Left + in.Left), (short)(b->window.Top + in.Top), (short)(b->window.Right + in.Right), (short)(b->window.Bottom + in.Bottom) };
        if (n.Left < 0 || n.Top < 0 || n.Right >= b->w || n.Bottom >= b->h || n.Right < n.Left || n.Bottom < n.Top) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        /* a terminal's size is the user's: the window may move, not grow */
        if (b->fd >= 0 && (n.Right - n.Left != b->window.Right - b->window.Left || n.Bottom - n.Top != b->window.Bottom - b->window.Top) && b->primary) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
        }
        b->window = n;
        if (b == active && b->fd >= 0) { wfd = b->fd; build_draw_all(out, b); }
    }
    flush_fd(wfd, out);
    return TRUE;
}
static WINAPI DWORD tt_GetLargestConsoleWindowSize(HANDLE h)
{
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return 0;
    struct winsize ws = {};
    int w = b->w, hh = b->h;
    if (b->fd >= 0 && !ioctl(b->fd, TIOCGWINSZ, &ws) && ws.ws_col) { w = ws.ws_col; hh = ws.ws_row; }
    return (DWORD)(w & 0xFFFF) | (DWORD)hh << 16;
}

/* ---- titles: OSC 0 on the terminal ---- */
static void init_title();
static WINAPI BOOL tt_SetConsoleTitleW(const WCHAR *t)
{
    if (!t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t n = 0;
    if (!tt_safe_wcsnlen(t, 65536, &n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (n >= 1024) n = 1023;
    WCHAR copy[1024];
    memcpy(copy, t, n * sizeof(WCHAR));
    copy[n] = 0;
    {
        tt::ScopedLock l(lock);
        init_title();
        memcpy(title, copy, (n + 1) * sizeof(WCHAR));
    }
    int fd = isatty(1) ? 1 : isatty(2) ? 2 : -1;
    if (fd >= 0) {
        std::string out = "\033]0;";
        WCHAR clean[1024];
        size_t cn = 0;
        for (size_t i = 0; i < n; i++) if (copy[i] >= 0x20) clean[cn++] = copy[i];
        out += tt_u16_to_utf8(clean, cn);
        out += "\007";
        size_t off = 0;
        while (off < out.size()) {
            ssize_t w = write(fd, out.data() + off, out.size() - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) break;
            off += (size_t)w;
        }
    }
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleTitleA(const char *t)
{
    if (!t) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t len = 0;
    if (!tt_safe_strnlen(t, 1, 65536, &len)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    AnsiBuf w;
    if (!from_ansi_safe(t, len, &w)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    WCHAR copy[1024];
    size_t n = w.len < 1023 ? w.len : 1023;
    if (n) memcpy(copy, w.data, n * sizeof(WCHAR));
    copy[n] = 0;
    return tt_SetConsoleTitleW(copy);
}
/* the title starts as the program's path (Windows' default) */
static void init_title()
{
    if (title[0]) return;
    typedef DWORD (WINAPI *gmfn_t)(HANDLE, WCHAR *, DWORD);
    ((gmfn_t)tt_builtin_lookup("kernel32", "GetModuleFileNameW"))(nullptr, title, 1024);
    memcpy(original_title, title, sizeof title);
}
static DWORD get_title_safe(const WCHAR *src_field, void *buf, DWORD n, bool wide)
{
    if (!buf || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    WCHAR copy[1024];
    {
        tt::ScopedLock l(lock);
        init_title();
        memcpy(copy, src_field, sizeof copy);
    }
    copy[1023] = 0;
    if (wide) {
        size_t len = tt_wcslen(copy);
        size_t k = len < n - 1 ? len : n - 1;
        if (!tt_mem_writable(buf, (k + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        memcpy(buf, copy, k * sizeof(WCHAR)); ((WCHAR *)buf)[k] = 0;
        return (DWORD)k;
    }
    char *u = tt_w2a(copy, -1, tt_console_cp(true));
    if (!u) return 0;
    size_t ulen = strlen(u);
    size_t k = ulen < n - 1 ? ulen : n - 1;
    if (!tt_mem_writable(buf, k + 1)) { free(u); tt_set_last_error(ERROR_NOACCESS); return 0; }
    memcpy(buf, u, k); ((char *)buf)[k] = 0;
    free(u);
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
    extern bool tt_console_attached(void);   /* kernel32.cpp */
    bool headless = !isatty(1) && !isatty(2) && tt_console_attached();
    tt::ScopedLock l(lock);
    if (!active && !primary_buf && headless && (primary_buf = new_buffer(80, 25))) {
        primary_buf->primary = true;
        active = primary_buf;
    }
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
        tt::ScopedLock l(lock);
        Buffer *b = buffer_of(h);
        if (!b) return false;
        out = b->mode;
        if (set_mode) b->mode = in;
    }
    if (get_mode) *get_mode = out;
    return true;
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
