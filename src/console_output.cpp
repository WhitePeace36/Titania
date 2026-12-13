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
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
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

struct Cell { WCHAR ch; WORD attr; };
struct Buffer {
    int w = 80, h = 25;
    std::vector<Cell> cells;   /* rows in a ring starting at row `top`: scrolling moves no memory */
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
    void resize(int nw, int nh)
    {
        std::vector<Cell> n((size_t)nw * nh, Cell{ ' ', attr });
        for (int y = 0; y < h && y < nh; y++) for (int x = 0; x < w && x < nw; x++) n[(size_t)y * nw + x] = at(x, y);
        cells.swap(n); w = nw; h = nh; top = 0;
        if (cx >= w) cx = w - 1;
        if (cy >= h) cy = h - 1;
        window = { 0, 0, (short)(w - 1), (short)(h - 1) };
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
void utf8(std::string &out, WCHAR c)
{
    if (c < 0x80) out.push_back((char)c);
    else if (c < 0x800) { out.push_back((char)(0xC0 | c >> 6)); out.push_back((char)(0x80 | (c & 0x3F))); }
    else { out.push_back((char)(0xE0 | c >> 12)); out.push_back((char)(0x80 | ((c >> 6) & 0x3F))); out.push_back((char)(0x80 | (c & 0x3F))); }
}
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
void flush(Buffer *b, const std::string &out)
{
    if (b != active || b->fd < 0 || out.empty()) return;
    size_t off = 0;
    while (off < out.size()) {
        ssize_t r = write(b->fd, out.data() + off, out.size() - off);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        off += (size_t)r;
    }
}
/* redraw cells (x0..x1 on rows y0..y1, inclusive) and put the cursor back */
void draw(Buffer *b, int x0, int y0, int x1, int y1)
{
    if (b != active || b->fd < 0) return;
    std::string out;
    int top = b->window.Top, bottom = b->window.Bottom;
    WORD cur = 0xFFFF;
    for (int y = y0 < top ? top : y0; y <= y1 && y <= bottom && y < b->h; y++) {
        move(out, b, x0, y);
        for (int x = x0; x <= x1 && x < b->w; x++) {
            Cell &c = b->at(x, y);
            if (c.attr != cur) { sgr(out, c.attr); cur = c.attr; }
            utf8(out, c.ch >= 0x20 ? c.ch : ' ');
        }
    }
    sgr(out, b->attr);
    move(out, b, b->cx, b->cy);
    flush(b, out);
}
void draw_all(Buffer *b)
{
    if (b != active || b->fd < 0) return;
    std::string out = "\033[2J";
    flush(b, out);
    draw(b, 0, b->window.Top, b->w - 1, b->window.Bottom);
    flush(b, b->cursor_visible ? std::string("\033[?25h") : std::string("\033[?25l"));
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
    Buffer *b = new Buffer;
    memcpy(b->colors, default_colors, sizeof b->colors);
    b->cells.assign((size_t)w * h, Cell{ ' ', b->attr });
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
        if (!ioctl(fd, TIOCGWINSZ, &ws) && ws.ws_col && ws.ws_row) { w = ws.ws_col; h = ws.ws_row; }
        primary_buf = new_buffer(w, h);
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
void show_primary(Buffer *b)
{
    std::string out = "\033[?1049l";
    sgr(out, b->attr);
    move(out, b, b->cx, b->cy);
    out += b->cursor_visible ? "\033[?25h" : "\033[?25l";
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
std::vector<WCHAR> from_ansi(const char *s, size_t n) { std::vector<WCHAR> w(n + 1); int k = n ? tt_mb_to_utf16(tt_console_cp(true), s, (int)n, w.data(), (int)n + 1) : 0; w.resize(k > 0 ? (size_t)k : 0); return w; }

}   /* namespace */

/* kernel32.cpp's console_kind: off-screen buffers are console output handles */
int tt_console_buffer_kind_ref(HANDLE h, tt_object **out_obj)
{
    if (out_obj) *out_obj = nullptr;
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != CSB_KIND) return 0;
    if (out_obj) *out_obj = o.release();
    return 'o';
}
int tt_console_buffer_kind(HANDLE h) { return tt_console_buffer_kind_ref(h, nullptr); }
/* file.cpp: bytes written to a terminal std handle: the model follows */
void tt_console_written(int fd, const void *buf, size_t n)
{
    static int tty[3] = { -1, -1, -1 };
    if (fd < 1 || fd > 2) return;
    if (tty[fd] < 0) tty[fd] = isatty(fd) ? 1 : 0;
    if (!tty[fd]) return;
    tt::ScopedLock l(lock);
    Buffer *b = primary(fd);
    extern __thread bool tt_console_raw;
    std::vector<WCHAR> w;
    if (tt_console_raw) { WCHAR *u = tt_u2w((const char *)buf, (int)n); for (WCHAR *p = u; p && *p; p++) w.push_back(*p); free(u); }   /* WriteConsoleW's UTF-8 */
    else w = from_ansi((const char *)buf, n);
    int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
    put_text(b, w.data(), w.size(), &x0, &y0, &x1, &y1);
}
/* file.cpp: WriteFile on an off-screen buffer handle; false when h is no screen buffer */
bool tt_console_buffer_write(HANDLE h, const void *buf, DWORD n, DWORD *written, BOOL *ok)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != CSB_KIND) return false;
    tt::ScopedLock l(lock);
    Buffer *b = (Buffer *)o->u.custom.data;
    std::vector<WCHAR> w = from_ansi((const char *)buf, n);
    int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
    put_text(b, w.data(), w.size(), &x0, &y0, &x1, &y1);
    if (x1 >= 0) draw(b, 0, y0, b->w - 1, y1);
    if (written) *written = n;
    *ok = TRUE;
    return true;
}

/* ================================================================== API */

static WINAPI BOOL tt_WriteConsoleW(HANDLE h, const WCHAR *s, DWORD n, DWORD *written, void *reserved)
{
    (void)reserved;
    if (written) *written = 0;
    if (!s && n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::ScopedLock l(lock);
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (o && o->u.custom.kind == CSB_KIND) {   /* an off-screen buffer: the model only (drawn if active) */
        Buffer *b = (Buffer *)o->u.custom.data;
        int x0 = b->w, y0 = b->h, x1 = -1, y1 = -1;
        put_text(b, s, n, &x0, &y0, &x1, &y1);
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
    DWORD x;
    extern __thread bool tt_console_raw;
    tt_console_raw = true;   /* UTF-8 for the terminal as it is, whatever the console code page */
    BOOL ok = wf(h, u, (DWORD)strlen(u), &x, nullptr);   /* WriteFile updates the model of a terminal */
    tt_console_raw = false;
    free(u);
    if (ok && written) *written = n;
    return ok;
}
static WINAPI BOOL tt_WriteConsoleA(HANDLE h, const char *s, DWORD n, DWORD *written, void *reserved)
{
    std::vector<WCHAR> w = from_ansi(s ? s : "", s ? n : 0);
    DWORD wn = 0;
    BOOL ok = tt_WriteConsoleW(h, w.data(), (DWORD)w.size(), &wn, reserved);
    if (written) *written = ok ? n : 0;
    return ok;
}

static WINAPI BOOL tt_GetConsoleScreenBufferInfo(HANDLE h, CSBI_ *i)
{
    if (!i) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    i->dwSize = { (short)b->w, (short)b->h };
    i->dwCursorPosition = { (short)b->cx, (short)b->cy };
    i->wAttributes = b->attr;
    i->srWindow = b->window;
    i->dwMaximumWindowSize = { (short)b->w, (short)b->h };
    return TRUE;
}
static WINAPI BOOL tt_GetConsoleScreenBufferInfoEx(HANDLE h, CSBIEX_ *i)
{
    if (!i || i->cbSize != sizeof *i) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    i->dwSize = { (short)b->w, (short)b->h };
    i->dwCursorPosition = { (short)b->cx, (short)b->cy };
    i->wAttributes = b->attr;
    i->srWindow = b->window;
    i->dwMaximumWindowSize = { (short)b->w, (short)b->h };
    i->wPopupAttributes = b->popup;
    i->bFullscreenSupported = FALSE;
    memcpy(i->ColorTable, b->colors, sizeof b->colors);
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleScreenBufferInfoEx(HANDLE h, const CSBIEX_ *i)
{
    if (!i || i->cbSize != sizeof *i) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (i->dwSize.X <= 0 || i->dwSize.Y <= 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (i->dwSize.X != b->w || i->dwSize.Y != b->h) b->resize(i->dwSize.X, i->dwSize.Y);
    if (i->dwCursorPosition.X >= 0 && i->dwCursorPosition.X < b->w && i->dwCursorPosition.Y >= 0 && i->dwCursorPosition.Y < b->h) { b->cx = i->dwCursorPosition.X; b->cy = i->dwCursorPosition.Y; }
    b->attr = i->wAttributes; b->popup = i->wPopupAttributes;
    memcpy(b->colors, i->ColorTable, sizeof b->colors);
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
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (!ci) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return FALSE; }
    ci->dwSize = b->cursor_size; ci->bVisible = b->cursor_visible;
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleCursorInfo(HANDLE h, const CURSOR_INFO_ *ci)
{
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (!ci || ci->dwSize < 1 || ci->dwSize > 100) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    b->cursor_size = ci->dwSize; b->cursor_visible = ci->bVisible != 0;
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
    *done = 0;
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    *done = each_cell(b, c, n, [&](Cell &cell, DWORD) { if (chars) cell.ch = ch; else cell.attr = attr; });
    if (*done) { int last = c.Y * b->w + c.X + (int)*done - 1; draw(b, 0, c.Y, b->w - 1, last / b->w); }
    return TRUE;
}
static WINAPI BOOL tt_FillConsoleOutputCharacterW(HANDLE h, WCHAR ch, DWORD n, COORD_ c, DWORD *done) { return fill(h, true, ch, 0, n, c, done); }
static WINAPI BOOL tt_FillConsoleOutputCharacterA(HANDLE h, char ch, DWORD n, COORD_ c, DWORD *done)
{
    std::vector<WCHAR> w = from_ansi(&ch, 1);
    return fill(h, true, w.empty() ? (WCHAR)(unsigned char)ch : w[0], 0, n, c, done);
}
static WINAPI BOOL tt_FillConsoleOutputAttribute(HANDLE h, WORD a, DWORD n, COORD_ c, DWORD *done) { return fill(h, false, 0, a, n, c, done); }

static BOOL write_cells(HANDLE h, const WCHAR *chars, const WORD *attrs, DWORD n, COORD_ c, DWORD *done)
{
    if (!check_count(done)) return FALSE;
    *done = 0;
    if (n && !chars && !attrs) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return FALSE; }
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    *done = each_cell(b, c, n, [&](Cell &cell, DWORD k) { if (chars) cell.ch = chars[k]; else cell.attr = attrs[k]; });
    if (*done) { int last = c.Y * b->w + c.X + (int)*done - 1; draw(b, 0, c.Y, b->w - 1, last / b->w); }
    return TRUE;
}
static WINAPI BOOL tt_WriteConsoleOutputCharacterW(HANDLE h, const WCHAR *s, DWORD n, COORD_ c, DWORD *done)
{
    if (n && !s) { if (done) *done = 0; tt_set_last_error(12); return FALSE; }
    return write_cells(h, s ? s : (const WCHAR *)u"", nullptr, n, c, done);
}
static WINAPI BOOL tt_WriteConsoleOutputCharacterA(HANDLE h, const char *s, DWORD n, COORD_ c, DWORD *done)
{
    if (n && !s) { if (done) *done = 0; tt_set_last_error(12); return FALSE; }
    std::vector<WCHAR> w = from_ansi(s ? s : "", s ? n : 0);
    BOOL ok = write_cells(h, w.data(), nullptr, (DWORD)w.size(), c, done);
    return ok;
}
static WINAPI BOOL tt_WriteConsoleOutputAttribute(HANDLE h, const WORD *a, DWORD n, COORD_ c, DWORD *done)
{
    if (n && !a) { if (done) *done = 0; tt_set_last_error(12); return FALSE; }
    static const WORD none = 0;
    return write_cells(h, nullptr, a ? a : &none, n, c, done);
}

static BOOL read_cells(HANDLE h, WCHAR *chars, WORD *attrs, DWORD n, COORD_ c, DWORD *done)
{
    if (!check_count(done)) return FALSE;
    *done = 0;
    if (n && !chars && !attrs) { tt_set_last_error(12); return FALSE; }
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    *done = each_cell(b, c, n, [&](Cell &cell, DWORD k) { if (chars) chars[k] = cell.ch; else attrs[k] = cell.attr; });
    return TRUE;
}
static WINAPI BOOL tt_ReadConsoleOutputCharacterW(HANDLE h, WCHAR *s, DWORD n, COORD_ c, DWORD *done)
{
    if (n && !s) { if (done) *done = 0; tt_set_last_error(12); return FALSE; }
    return read_cells(h, s, nullptr, n, c, done);
}
static WINAPI BOOL tt_ReadConsoleOutputCharacterA(HANDLE h, char *s, DWORD n, COORD_ c, DWORD *done)
{
    if (n && !s) { if (done) *done = 0; tt_set_last_error(12); return FALSE; }
    std::vector<WCHAR> w(n + 1);
    if (!read_cells(h, w.data(), nullptr, n, c, done)) return FALSE;
    for (DWORD i = 0; i < *done; i++) s[i] = to_ansi_cell(w[i]);
    return TRUE;
}
static WINAPI BOOL tt_ReadConsoleOutputAttribute(HANDLE h, WORD *a, DWORD n, COORD_ c, DWORD *done)
{
    if (n && !a) { if (done) *done = 0; tt_set_last_error(12); return FALSE; }
    return read_cells(h, nullptr, a, n, c, done);
}

/* rectangle transfers between a CHAR_INFO array and the buffer; the region is clipped and returned */
static BOOL rect_io(HANDLE h, CHAR_INFO_ *ci, COORD_ size, COORD_ at, SMALL_RECT_ *r, bool write, bool wide)
{
    if (!ci || !r) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return FALSE; }
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    SMALL_RECT_ want = *r;
    int l0 = want.Left < 0 ? 0 : want.Left, t0 = want.Top < 0 ? 0 : want.Top;
    int r0 = want.Right >= b->w ? b->w - 1 : want.Right, b0 = want.Bottom >= b->h ? b->h - 1 : want.Bottom;
    /* the part of the CHAR_INFO array available from (at) */
    r0 = r0 < l0 + (size.X - at.X) - 1 ? r0 : l0 + (size.X - at.X) - 1;
    b0 = b0 < t0 + (size.Y - at.Y) - 1 ? b0 : t0 + (size.Y - at.Y) - 1;
    if (at.X < 0 || at.Y < 0 || at.X >= size.X || at.Y >= size.Y || r0 < l0 || b0 < t0) {
        r->Right = (short)(r->Left - 1); r->Bottom = (short)(r->Top - 1);
        return TRUE;   /* nothing to transfer */
    }
    for (int y = t0; y <= b0; y++)
        for (int x = l0; x <= r0; x++) {
            CHAR_INFO_ &c = ci[(size_t)(at.Y + y - t0) * size.X + (at.X + x - l0)];
            Cell &cell = b->at(x, y);
            if (write) {
                WCHAR ch = c.Char.U;
                if (!wide) { std::vector<WCHAR> w = from_ansi(&c.Char.A, 1); ch = w.empty() ? (WCHAR)(unsigned char)c.Char.A : w[0]; }
                cell = Cell{ ch, c.Attributes };
            } else {
                if (wide) c.Char.U = cell.ch; else { c.Char.U = 0; c.Char.A = to_ansi_cell(cell.ch); }
                c.Attributes = cell.attr;
            }
        }
    *r = { (short)l0, (short)t0, (short)r0, (short)b0 };
    if (write) draw(b, l0, t0, r0, b0);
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
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    SMALL_RECT_ s = *src;
    if (s.Left < 0) s.Left = 0;
    if (s.Top < 0) s.Top = 0;
    if (s.Right >= b->w) s.Right = (short)(b->w - 1);
    if (s.Bottom >= b->h) s.Bottom = (short)(b->h - 1);
    if (s.Right < s.Left || s.Bottom < s.Top) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    SMALL_RECT_ c = clip ? *clip : SMALL_RECT_{ 0, 0, (short)(b->w - 1), (short)(b->h - 1) };
    if (c.Left < 0) c.Left = 0;
    if (c.Top < 0) c.Top = 0;
    if (c.Right >= b->w) c.Right = (short)(b->w - 1);
    if (c.Bottom >= b->h) c.Bottom = (short)(b->h - 1);
    WCHAR fch = fillc->Char.U;
    if (!wide) { std::vector<WCHAR> w = from_ansi(&fillc->Char.A, 1); fch = w.empty() ? (WCHAR)(unsigned char)fillc->Char.A : w[0]; }
    Cell f{ fch, fillc->Attributes };
    std::vector<Cell> copy((size_t)b->w * b->h);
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
    draw(b, c.Left, c.Top, c.Right, c.Bottom);
    return TRUE;
}
static WINAPI BOOL tt_ScrollConsoleScreenBufferW(HANDLE h, const SMALL_RECT_ *s, const SMALL_RECT_ *c, COORD_ d, const CHAR_INFO_ *f) { return scroll(h, s, c, d, f, true); }
static WINAPI BOOL tt_ScrollConsoleScreenBufferA(HANDLE h, const SMALL_RECT_ *s, const SMALL_RECT_ *c, COORD_ d, const CHAR_INFO_ *f) { return scroll(h, s, c, d, f, false); }

static WINAPI HANDLE tt_CreateConsoleScreenBuffer(DWORD access, DWORD share, const void *sa, DWORD flags, void *data)
{
    (void)access; (void)data;
    /* every other flag value makes a text buffer (Windows takes 0 too); conhost has no graphics buffers */
    if ((share & ~3u) || (flags & 2 /* CONSOLE_GRAPHICS_BUFFER */)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_HANDLE_VALUE; }
    struct sec_attr_probe { DWORD n; void *sd; BOOL inh; };
    if (sa && !tt_mem_readable(sa, sizeof(sec_attr_probe))) { tt_set_last_error(ERROR_NOACCESS); return INVALID_HANDLE_VALUE; }
    tt::ScopedLock l(lock);
    int w = 80, hgt = 25;
    if (primary_buf) { w = primary_buf->w; hgt = primary_buf->h; }
    else { struct winsize ws = {}; if (isatty(1) && !ioctl(1, TIOCGWINSZ, &ws) && ws.ws_col && ws.ws_row) { w = ws.ws_col; hgt = ws.ws_row; } }
    Buffer *b = new_buffer(w, hgt);
    b->mode = ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT;   /* a new buffer's mode: no VT processing (Windows) */
    if (isatty(1)) b->fd = 1; else if (isatty(2)) b->fd = 2;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    o->u.custom.data = b; o->u.custom.destroy = destroy; o->u.custom.kind = CSB_KIND;
    return tt_handle_alloc_sa(o, sa);
}
static WINAPI BOOL tt_SetConsoleActiveScreenBuffer(HANDLE h)
{
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (b == active) return TRUE;
    Buffer *was = active;
    active = b;
    if (b->primary) show_primary(b);
    else {
        if ((!was || was->primary) && b->fd >= 0) {
            ssize_t w;
            do { w = write(b->fd, "\033[?1049h", 8); } while (w < 0 && errno == EINTR);
        }
        draw_all(b);
    }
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
    b->resize(size.X, size.Y);
    b->window = keep;
    return TRUE;
}
static WINAPI BOOL tt_SetConsoleWindowInfo(HANDLE h, BOOL absolute, const SMALL_RECT_ *r)
{
    tt::ScopedLock l(lock);
    Buffer *b = get(h);
    if (!b) return FALSE;
    if (!r) { tt_set_last_error(12 /* ERROR_INVALID_ACCESS */); return FALSE; }
    SMALL_RECT_ n = absolute ? *r : SMALL_RECT_{ (short)(b->window.Left + r->Left), (short)(b->window.Top + r->Top), (short)(b->window.Right + r->Right), (short)(b->window.Bottom + r->Bottom) };
    if (n.Left < 0 || n.Top < 0 || n.Right >= b->w || n.Bottom >= b->h || n.Right < n.Left || n.Bottom < n.Top) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* a terminal's size is the user's: the window may move, not grow */
    if (b->fd >= 0 && (n.Right - n.Left != b->window.Right - b->window.Left || n.Bottom - n.Top != b->window.Bottom - b->window.Top) && b->primary) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    b->window = n;
    draw_all(b);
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
    tt::ScopedLock l(lock);
    init_title();
    size_t n = tt_wcslen(t);
    if (n >= 1024) n = 1023;
    memcpy(title, t, n * 2); title[n] = 0;
    int fd = isatty(1) ? 1 : isatty(2) ? 2 : -1;
    if (fd >= 0) {
        std::string out = "\033]0;";
        for (size_t i = 0; i < n; i++) if (t[i] >= 0x20) utf8(out, t[i]);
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
    size_t len = 0;
    if (!t || !tt_safe_cstrnlen(t, 65536, &len)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<WCHAR> w = from_ansi(t, len);
    w.push_back(0);
    return tt_SetConsoleTitleW(w.data());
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

/* CONOUT$: a new handle to the active console screen buffer when one exists (even if stdout is a pipe), else NULL */
HANDLE tt_console_open_conout(void)
{
    tt::ScopedLock l(lock);
    if (active) {
        active->refs++;
        tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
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
    tt::ScopedLock l(lock);
    Buffer *b = buffer_of(h);
    if (!b) return false;
    if (get_mode) *get_mode = b->mode;
    if (set_mode) b->mode = *set_mode;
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
