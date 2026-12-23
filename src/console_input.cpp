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
#include "console_session.h"
#include "kbdlayout.h"
#include "util/poll_eintr.h"
#include "util/sig_entry.h"
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <deque>
#include <vector>
#include <mutex>
#include <string>

extern int tt_console_kind(HANDLE h);         /* kernel32.cpp: 'i' input, 'o' output, 0 not a console */
extern DWORD tt_console_input_mode(void);

/* the error of console I/O (ReadConsole*, WriteConsole) on a handle that is no console: Windows hands the request
 * to the handle's device, a pipe refuses it (ERROR_INVALID_FUNCTION), a file fails with file_err (ReadConsole:
 * ERROR_INVALID_PARAMETER, WriteConsole: ERROR_INVALID_HANDLE); anything else is no console handle */
DWORD tt_console_io_error(HANDLE h, DWORD file_err)
{
    tt::Ref o = tt::handle(h, TT_OBJ_FILE);
    struct stat st;
    if (!o || o->u.file.fd < 0 || fstat(o->u.file.fd, &st)) return o && o->u.file.pipe ? ERROR_INVALID_FUNCTION : ERROR_INVALID_HANDLE;
    if (o->u.file.pipe || S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode)) return ERROR_INVALID_FUNCTION;
    return S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) ? file_err : ERROR_INVALID_HANDLE;
}

namespace {

struct KEY_EVENT_RECORD_ { BOOL bKeyDown; WORD wRepeatCount, wVirtualKeyCode, wVirtualScanCode; union { WCHAR UnicodeChar; char AsciiChar; } uChar; DWORD dwControlKeyState; };
struct INPUT_RECORD_ { WORD EventType; WORD pad; union { KEY_EVENT_RECORD_ Key; struct { short X, Y; } Size; BYTE raw[16]; } Event; };
static_assert(sizeof(INPUT_RECORD_) == 20, "INPUT_RECORD");
enum : WORD { KEY_EVENT = 1, MOUSE_EVENT = 2, WINDOW_BUFFER_SIZE_EVENT = 4 };
constexpr DWORD RIGHT_ALT = 1, LEFT_ALT = 2, RIGHT_CTRL = 4, LEFT_CTRL = 8, SHIFT = 0x10, ENHANCED = 0x100;
constexpr DWORD ENABLE_PROCESSED_INPUT = 1, ENABLE_LINE_INPUT = 2, ENABLE_ECHO_INPUT = 4, ENABLE_WINDOW_INPUT = 8;
struct CONSOLE_READCONSOLE_CONTROL_ { ULONG nLength, nInitialChars, dwCtrlWakeupMask, dwControlKeyState; };

pthread_mutex_t qlock = PTHREAD_MUTEX_INITIALIZER;
std::deque<INPUT_RECORD_> queue;
std::vector<WCHAR> line_rem;                   /* unread tail of a completed line in ENABLE_LINE_INPUT mode */
std::string pending;                           /* terminal bytes not yet complete as a key */
volatile sig_atomic_t resized;
int wake_efd = -1;
pthread_once_t wake_once = PTHREAD_ONCE_INIT;
void init_wake()
{
    int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    __atomic_store_n(&wake_efd, fd, __ATOMIC_RELEASE);
}
int get_wake_fd() { pthread_once(&wake_once, init_wake); return __atomic_load_n(&wake_efd, __ATOMIC_ACQUIRE); }
void signal_wake()
{
    int fd = get_wake_fd();
    if (fd >= 0) { uint64_t one = 1; ssize_t r; do { r = write(fd, &one, sizeof one); } while (r < 0 && errno == EINTR); }
}
void drain_wake()
{
    int fd = get_wake_fd();
    if (fd >= 0) { uint64_t v; ssize_t r; do { r = read(fd, &v, sizeof v); } while (r < 0 && errno == EINTR); }
}
/* readable while line_rem holds text, so that a reader that waits already comes for it (wake_efd says "events": any waiter
 * that finds none drains it); made by the first one that waits. qlock held */
int rem_efd = -1;
void line_rem_changed()
{
    if (rem_efd < 0) return;
    uint64_t v = 1; ssize_t r;
    do { r = line_rem.empty() ? read(rem_efd, &v, sizeof v) : write(rem_efd, &v, sizeof v); } while (r < 0 && errno == EINTR);
}
/* CONIN$ of a console without a terminal on stdin (redirected stdio: a CI runner, a service, a test harness):
 * conhost's input buffer with no keyboard, fed by WriteConsoleInput. One object for all its handles; a wait on it
 * is satisfied while events are queued (sync.cpp obj_signaled reads cib_events, published under the object lock) */
constexpr int CIB_KIND = TT_CIB_KIND;
tt_object *cib_cur;
void cib_destroy(void *p) { tt_console_sess_release((tt_console_sess *)p); }
static bool is_pcon() { return tt_pcon_in_fd() >= 0; }
/* no terminal on stdin: the input is the queue alone; fd 0 holds the program's data and is never read as keys */
bool headless() { if (is_pcon()) return false; static const bool h = !isatty(0); return h; }
/* the queue's length for waits on the input object; qlock held */
void publish_locked()
{
    uint32_t cnt = (uint32_t)queue.size();
    tt_console_sess_set_input_count(cnt);
    if (cnt && cib_cur) {
        tt_obj_lock(cib_cur);
        tt_obj_wake_locked(cib_cur);
        tt_obj_unlock(cib_cur);
    }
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
    queue.push_back(r);
    r.Event.Key.bKeyDown = FALSE;
    queue.push_back(r);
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
/* console_output.cpp: terminal bytes read while asking for the cursor position belong to the input */
void tt_console_input_unread(const char *bytes, size_t n) { tt::ScopedLock l(qlock); pending.append(bytes, n); signal_wake(); }
namespace {
/* ConPTY VT100 input parser: emits Win10/11 KEY_EVENT records (including synthesized modifier key-downs/ups) */
static void push_pcon_key(WCHAR ch, WORD vk, DWORD ctrl)
{
    auto emit = [&](WCHAR c, WORD k, BOOL down, DWORD st) {
        WORD sc = k ? (WORD)tt_kbd_map_vk(nullptr, k, 0) : 0;
        INPUT_RECORD_ r = {};
        r.EventType = KEY_EVENT;
        r.Event.Key = { down, 1, k, sc, { c }, st };
        queue.push_back(r);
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
            if (i + 1 < pending.size() && used < 0 && (unsigned char)pending[i + 1] >= 0x20) {   /* Alt+key */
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
        /* UTF-8 */
        int len = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : c >= 0xC0 ? 2 : 1;
        if (i + (size_t)len > pending.size()) break;
        WCHAR w[2]; int n = tt_utf8_to_utf16(pending.data() + i, len, w, 2);
        for (int k = 0; k < n; k++) push_key(0, 0, w[k], 0);
        i += (size_t)len;
    }
    pending.erase(0, i);
}
void on_winch(int, siginfo_t *, void *)
{
    int saved = errno;
    resized = 1;
    int fd = __atomic_load_n(&wake_efd, __ATOMIC_ACQUIRE);
    if (fd >= 0) {
        uint64_t one = 1;
        ssize_t r;
        do { r = write(fd, &one, sizeof one); } while (r < 0 && errno == EINTR);
        (void)r;
    }
    errno = saved;
}
void ensure_winch()
{
    static bool done;
    if (__atomic_exchange_n(&done, true, __ATOMIC_RELAXED)) return;
    struct sigaction sa = {};
    sa.sa_sigaction = tt_sig_entry<on_winch>;
    sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
    sigaction(SIGWINCH, &sa, nullptr);
}
void window_event_if_resized()
{
    if (!resized) return;
    resized = 0;
    if (!(tt_console_input_mode() & ENABLE_WINDOW_INPUT)) return;
    struct winsize ws = {};
    if (ioctl(1, TIOCGWINSZ, &ws) || !ws.ws_col) return;
    INPUT_RECORD_ r = {};
    r.EventType = WINDOW_BUFFER_SIZE_EVENT;
    r.Event.Size.X = (short)ws.ws_col; r.Event.Size.Y = (short)ws.ws_row;
    queue.push_back(r);
}
/* raw terminal while reading events (canonical input would hold keys until Enter), refcounted under qlock */
int raw_refs = 0;
struct termios raw_saved;
bool raw_saved_ok = false;
bool fd0_busy = false;
int waiters = 0;
void raw_tty_acquire_locked()
{
    if (raw_refs++ != 0) return;
    raw_saved_ok = !tcgetattr(0, &raw_saved);
    if (!raw_saved_ok) return;
    struct termios t = raw_saved;
    t.c_lflag &= ~(tcflag_t)(ICANON | ECHO);
    if (!(tt_console_input_mode() & ENABLE_PROCESSED_INPUT)) t.c_lflag &= ~(tcflag_t)ISIG;   /* Ctrl+C as a key */
    t.c_iflag &= ~(tcflag_t)(ICRNL | IXON);
    t.c_cc[VMIN] = 0; t.c_cc[VTIME] = 0;
    tcsetattr(0, TCSANOW, &t);
}
void raw_tty_release_locked()
{
    if (--raw_refs == 0 && raw_saved_ok) tcsetattr(0, TCSANOW, &raw_saved);
}
/* read what the terminal has (waiting up to timeout_ms for the first byte) and parse it; called and returns with
 * qlock held, unlocking qlock across blocking poll/read so concurrent WriteConsoleInput wakes us via wake_efd;
 * only the single thread claiming fd0_busy polls/reads fd 0; false: CancelSynchronousIo ended the wait */
static bool tty_fg(void) { pid_t fg = tcgetpgrp(0); return fg < 0 || fg == getpgrp(); }
bool pump_locked(int timeout_ms, bool *skip_fd0 = nullptr, bool text = false)   /* text: wait for line_rem too */
{
    ensure_winch();
    int wfd = get_wake_fd();
    if (queue.empty() && timeout_ms != 0) drain_wake();
    window_event_if_resized();
    if (!pending.empty()) parse_pending(true);
    bool had = !queue.empty();
    if (had && timeout_ms != 0) return true;
    bool pcon = is_pcon();
    int rfd = pcon ? tt_pcon_in_fd() : 0;
    bool poll_fd0 = !(skip_fd0 && *skip_fd0) && !fd0_busy && (pcon || (!headless() && tty_fg()));
    bool wait_wfd = !had && timeout_ms != 0 && wfd >= 0;
    if (!poll_fd0 && !wait_wfd) return true;
    if (poll_fd0) fd0_busy = true;
    if (wait_wfd) waiters++;
    if (wait_wfd && text && rem_efd < 0) rem_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    const int tfd = wait_wfd && text ? rem_efd : -1;
    bool is_tty = false;
    if (poll_fd0 && !pcon) {
        raw_tty_acquire_locked();
        is_tty = raw_saved_ok;
    }
    pthread_mutex_unlock(&qlock);

    struct pollfd pf[3];
    nfds_t nfds = 0;
    if (poll_fd0) pf[nfds++] = { rfd, POLLIN, 0 };
    if (wait_wfd) pf[nfds++] = { wfd, POLLIN, 0 };
    if (tfd >= 0) pf[nfds++] = { tfd, POLLIN, 0 };
    tt::SyncIo sio(!had && timeout_ms);
    int pr = sio.poll(pf, nfds, had ? 0 : timeout_ms);
    if (pr < 0 && errno == ECANCELED) {
        pthread_mutex_lock(&qlock);
        if (wait_wfd) waiters--;
        if (poll_fd0) {
            if (!pcon) raw_tty_release_locked();
            fd0_busy = false;
            if (waiters > 0 || !queue.empty()) signal_wake();
        }
        return false;
    }
    std::string chunk;
    if (poll_fd0 && pr > 0) {
        ssize_t n = -1;
        if (pf[0].revents & POLLIN) {
            char buf[256];
            for (;;) {
                n = read(rfd, buf, sizeof buf);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                chunk.append(buf, (size_t)n);
                if (pcon) {
                    short more = 0;
                    if (tt_poll_fd_eintr(rfd, POLLIN, 0, &more) <= 0 || !(more & POLLIN)) break;
                    continue;
                }
                if (!is_tty) break;
            }
        }
        if (chunk.empty() && ((n == 0 && !is_tty) || (pf[0].revents & (POLLHUP | POLLERR | POLLNVAL)))) {
            if (skip_fd0) *skip_fd0 = true;
        }
    }

    pthread_mutex_lock(&qlock);
    if (!chunk.empty()) pending.append(chunk);
    if (pcon) parse_pending(false);
    bool need_esc_wait = pcon ? pcon_has_incomplete_esc(pending) : (pending.size() == 1 && pending[0] == 0x1B);
    if (need_esc_wait && poll_fd0) {                                       /* ESC/CSI: flush unless more bytes follow within 30 ms */
        pthread_mutex_unlock(&qlock);
        short erev = 0;
        int ep = tt_poll_fd_eintr(rfd, POLLIN, 30, &erev);
        char buf[64];
        ssize_t n = 0;
        if (ep > 0 && (erev & POLLIN)) {
            do { n = read(rfd, buf, sizeof buf); } while (n < 0 && errno == EINTR);
        }
        pthread_mutex_lock(&qlock);
        if (n > 0) pending.append(buf, (size_t)n);
    }
    parse_pending(true);
    window_event_if_resized();
    if (wait_wfd) waiters--;
    if (poll_fd0) {
        if (!pcon) raw_tty_release_locked();
        fd0_busy = false;
        if (waiters > 0 || !queue.empty()) signal_wake();
    }
    return true;
}

/* io: a read of console input (ReadConsole, ReadConsoleInput), which fails on other handles as tt_console_io_error says */
bool input_handle(HANDLE h, bool io = false)
{
    if (tt_console_kind(h) == 'i') return true;
    tt_set_last_error(io ? tt_console_io_error(h, ERROR_INVALID_PARAMETER) : ERROR_INVALID_HANDLE);
    return false;
}
void to_ansi(INPUT_RECORD_ *r)
{
    /* the console input code page */
    if (r->EventType == KEY_EVENT) {
        WCHAR c = r->Event.Key.uChar.UnicodeChar; char b[4];
        r->Event.Key.uChar.UnicodeChar = 0;
        r->Event.Key.uChar.AsciiChar = c < 0x80 ? (char)c : tt_utf16_to_mb(tt_console_cp(false), &c, 1, b, 4) == 1 ? b[0] : '?';
    }
}
BOOL read_events(HANDLE h, INPUT_RECORD_ *buf, DWORD n, DWORD *got, bool remove, bool ansi)
{
    if (got) {
        if (!tt_mem_writable(got, sizeof *got)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        *got = 0;
    }
    if (!input_handle(h, remove)) return FALSE;
    if (!got) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!n) return TRUE;   /* (with a null buffer too; one that has to be filled is ERROR_NOACCESS: sweep118 296-302) */
    if ((size_t)n > SIZE_MAX / sizeof *buf || !tt_mem_writable(buf, (size_t)n * sizeof *buf)) {
        tt_set_last_error(ERROR_NOACCESS); return FALSE;
    }
    std::vector<INPUT_RECORD_> out;
    {
        tt::ScopedLock l(qlock);
        if (remove) {   /* ReadConsoleInput waits for an event */
            bool skip_fd0 = false;
            while (queue.empty()) {
                if (headless() && get_wake_fd() < 0) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                if (!pump_locked(-1, &skip_fd0)) { tt_set_last_error(995 /* ERROR_OPERATION_ABORTED */); return FALSE; }
            }
        } else pump_locked(0);
        DWORD k = (DWORD)(n < queue.size() ? n : queue.size());
        out.assign(queue.begin(), queue.begin() + k);
        if (remove) queue.erase(queue.begin(), queue.begin() + k);
        publish_locked();
    }
    for (DWORD k = 0; k < (DWORD)out.size(); k++) {
        buf[k] = out[k];
        if (ansi) to_ansi(&buf[k]);
    }
    *got = (DWORD)out.size();
    return TRUE;
}

} // namespace

static WINAPI BOOL tt_ReadConsoleInputW(HANDLE h, INPUT_RECORD_ *b, DWORD n, DWORD *got) { return read_events(h, b, n, got, true, false); }
static WINAPI BOOL tt_ReadConsoleInputA(HANDLE h, INPUT_RECORD_ *b, DWORD n, DWORD *got) { return read_events(h, b, n, got, true, true); }
static WINAPI BOOL tt_PeekConsoleInputW(HANDLE h, INPUT_RECORD_ *b, DWORD n, DWORD *got) { return read_events(h, b, n, got, false, false); }
static WINAPI BOOL tt_PeekConsoleInputA(HANDLE h, INPUT_RECORD_ *b, DWORD n, DWORD *got) { return read_events(h, b, n, got, false, true); }
static WINAPI BOOL tt_GetNumberOfConsoleInputEvents(HANDLE h, DWORD *n)
{
    if (!input_handle(h)) return FALSE;
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(n, sizeof *n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD cnt = 0;
    {
        tt::ScopedLock l(qlock);
        pump_locked(0);
        publish_locked();
        cnt = (DWORD)queue.size();
    }
    *n = cnt;
    return TRUE;
}
static WINAPI BOOL tt_FlushConsoleInputBuffer(HANDLE h)
{
    if (!input_handle(h)) return FALSE;
    tt::ScopedLock l(qlock);
    queue.clear(); line_rem.clear(); line_rem_changed(); pending.clear();
    if (!is_pcon() && !headless() && tty_fg()) tcflush(0, TCIFLUSH);
    publish_locked();
    signal_wake();
    return TRUE;
}
/* ENABLE_VIRTUAL_TERMINAL_INPUT: conhost turns a key written to the input into the characters of its xterm sequence
 * (TerminalInput::HandleKey), each a key-down without a virtual key; key-ups go (libuv tty_duplicate_vt100_fn_key_winvt).
 * qlock held. */
static void push_char(WCHAR c)
{
    INPUT_RECORD_ r = {};
    r.EventType = KEY_EVENT;
    r.Event.Key = { TRUE, 1, 0, 0, { c }, 0 };
    queue.push_back(r);
}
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
    if (done) {
        if (!tt_mem_writable(done, sizeof *done)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        *done = 0;
    }
    if (!input_handle(h)) return FALSE;
    if (!done) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (n && ((size_t)n > SIZE_MAX / sizeof *b || !tt_mem_readable(b, (size_t)n * sizeof *b))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::vector<INPUT_RECORD_> in;
    if (n) in.assign(b, b + n);
    bool vt = tt_console_input_mode() & 0x200 /* ENABLE_VIRTUAL_TERMINAL_INPUT */;
    {
        tt::ScopedLock l(qlock);
        for (DWORD i = 0; i < n; i++) {
            INPUT_RECORD_ r = in[i];
            if (ansi && r.EventType == KEY_EVENT) { char c = r.Event.Key.uChar.AsciiChar; WCHAR w = (unsigned char)c; if ((unsigned char)c >= 0x80) tt_mb_to_utf16(tt_console_cp(false), &c, 1, &w, 1); r.Event.Key.uChar.UnicodeChar = w; }
            if (vt && r.EventType == KEY_EVENT) push_vt_key(r.Event.Key);
            else if (n == 1 && r.EventType == MOUSE_EVENT && !queue.empty() && queue.back().EventType == MOUSE_EVENT)
                queue.back() = r;   /* conhost coalesces a single written mouse event onto an adjacent queued mouse event */
            else queue.push_back(r);
        }
        if (n) { publish_locked(); signal_wake(); }
    }
    *done = n;
    return TRUE;
}
BOOL tt_console_flush_input(HANDLE h) { return tt_FlushConsoleInputBuffer(h); }
static WINAPI BOOL tt_WriteConsoleInputW(HANDLE h, const INPUT_RECORD_ *b, DWORD n, DWORD *done) { return write_events(h, b, n, done, false); }
static WINAPI BOOL tt_WriteConsoleInputA(HANDLE h, const INPUT_RECORD_ *b, DWORD n, DWORD *done) { return write_events(h, b, n, done, true); }
static WINAPI BOOL tt_GetNumberOfConsoleMouseButtons(DWORD *n) { if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } *n = 3; return TRUE; }

/* the bytes of an incomplete UTF-8 character at the end of s[0..n) (0: none) */
static size_t utf8_cut(const char *s, size_t n)
{
    for (size_t k = 1; k <= 4 && k <= n; k++) {
        unsigned char c = (unsigned char)s[n - k];
        if ((c & 0xC0) == 0x80) continue;
        size_t len = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : c >= 0xC0 ? 2 : 1;
        return len > k ? k : 0;
    }
    return 0;
}
namespace {
/* appends to `out` the characters of queued key-downs (ReadConsole): in line mode collects up to Enter or a
 * CONSOLE_READCONSOLE_CONTROL wakeup character (echoing incrementally when ENABLE_ECHO_INPUT is set
 * in ConPTY and saving any excess past `n` in `line_rem`); in raw mode returns available chars up to `n`.
 * *finished: they are of a finished line, not keys. qlock held (not across waits). false: CancelSynchronousIo. */
bool read_text_locked(std::vector<WCHAR> &out, DWORD n, bool line, bool *finished, DWORD wakeup_mask, DWORD *wakeup_state)
{
    const bool pcon = is_pcon(), echo = pcon && (tt_console_input_mode() & ENABLE_ECHO_INPUT);
    const size_t init = out.size();
    bool done = false, skip_fd0 = !pcon;
    std::vector<WCHAR> echo_buf;
    *finished = line;
    for (;;) {
        /* conhost: pending input comes first, in raw mode too (looked at after each wait: another reader may have left it) */
        if (out.size() == init && !line_rem.empty()) {
            size_t take = (size_t)n < line_rem.size() ? (size_t)n : line_rem.size();
            out.assign(line_rem.begin(), line_rem.begin() + take);
            line_rem.erase(line_rem.begin(), line_rem.begin() + take);
            line_rem_changed();
            *finished = true;
            return true;
        }
        while (!done && !queue.empty() && (line || out.size() < n)) {
            INPUT_RECORD_ r = queue.front();
            queue.pop_front();
            if (r.EventType != KEY_EVENT || !r.Event.Key.bKeyDown || !r.Event.Key.uChar.UnicodeChar) continue;
            WCHAR c = r.Event.Key.uChar.UnicodeChar;
            if (line && c < 32 && (wakeup_mask & (1u << c))) {
                out.push_back(c);
                *wakeup_state = r.Event.Key.dwControlKeyState;
                done = true;
                break;
            }
            if (line && c == '\r') {
                out.push_back('\r');
                out.push_back('\n');
                if (echo) { echo_buf.push_back('\r'); echo_buf.push_back('\n'); }
                done = true;
                break;
            }
            out.push_back(c);
            if (echo) {
                if (c < 32) { echo_buf.push_back('^'); echo_buf.push_back((WCHAR)('@' + c)); }
                else echo_buf.push_back(c);
            }
            if (!line && !pcon) done = true;
        }
        publish_locked();
        if (!echo_buf.empty()) {
            std::vector<WCHAR> to_echo;
            to_echo.swap(echo_buf);
            pthread_mutex_unlock(&qlock);
            tt_console_pcon_echo(to_echo.data(), to_echo.size());
            pthread_mutex_lock(&qlock);
        }
        if (!line && pcon && !out.empty()) break;
        if ((!headless() && !pcon) || done || (!line && out.size() == n) || get_wake_fd() < 0) break;
        if (skip_fd0 && !headless()) break;
        if (!pump_locked(-1, &skip_fd0, out.size() == init)) return false;
    }
    if (line && out.size() > n) {
        line_rem.insert(line_rem.begin(), out.begin() + n, out.end());
        line_rem_changed();
        out.resize(n);
    }
    return true;
}
bool read_queue(WCHAR *buf, DWORD n, bool line, DWORD *got, DWORD wakeup_mask, DWORD init_chars, DWORD *wakeup_state)
{
    std::vector<WCHAR> out;
    if (line && init_chars) out.assign(buf, buf + init_chars);
    bool ok, finished;
    {
        tt::ScopedLock l(qlock);
        ok = read_text_locked(out, n, line, &finished, wakeup_mask, wakeup_state);
    }
    if (!out.empty()) memcpy(buf, out.data(), out.size() * sizeof(WCHAR));
    *got = (DWORD)out.size();
    return ok;
}
}   /* namespace */

/* file.cpp: ReadFile on the headless input object reads as ReadConsoleA does; false when h is not that object */
bool tt_console_input_read(HANDLE h, void *buf, DWORD n, DWORD *nread, BOOL *ok)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || (o->u.custom.kind != CIB_KIND && o->u.custom.kind != TT_CONDRV_IN_KIND)) return false;
    extern bool tt_console_attached(void);
    if (!tt_console_attached()) { tt_set_last_error(ERROR_INVALID_HANDLE); *ok = FALSE; return true; }
    *ok = FALSE;
    if (nread) *nread = 0;
    if (n && (!buf || !tt_mem_writable(buf, n))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return true; }
    const bool line = tt_console_input_mode() & ENABLE_LINE_INPUT, pcon = is_pcon();
    const DWORD cp = tt_console_cp(false);
    std::string conv;   /* (the program's buffer is written after the lock) */
    if (n) {
        std::vector<WCHAR> w;   /* a character takes a byte at least: never more than n of them */
        size_t used = 0;
        bool finished; DWORD wakeup;
        tt::ScopedLock l(qlock);   /* up to the push-back: a second reader never gets what follows it first */
        if (!read_text_locked(w, n < 1024 ? n : 1024, line, &finished, 0, &wakeup)) { l.unlock(); tt_set_last_error(995 /* ERROR_OPERATION_ABORTED */); return true; }
        while (used < w.size()) {
            size_t step = (used + 1 < w.size() && w[used] >= 0xD800 && w[used] <= 0xDBFF && w[used + 1] >= 0xDC00 && w[used + 1] <= 0xDFFF) ? 2 : 1;
            char mb[8];
            int ml = tt_utf16_to_mb(cp, w.data() + used, (int)step, mb, sizeof mb);
            if (ml > 0 && conv.size() + (size_t)ml > n) {
                /* Win10/11 conhost DBCS quirk: copies bytes that fit in n without overflowing, reports full DBCS length */
                if (pcon ? conv.size() < n : conv.empty()) {
                    conv.append(mb, (size_t)ml);
                    if (!pcon) conv.resize(n);
                    used += step;
                }
                break;
            }
            if (ml > 0) conv.append(mb, (size_t)ml);
            used += step;
        }
        if (used < w.size()) {   /* push uncopied characters back so multi-byte output is never lost or turned into EOF */
            if (finished) {   /* (bug: queued as keys its '\n' ended no line, and the next read hung) */
                line_rem.insert(line_rem.begin(), w.begin() + (ptrdiff_t)used, w.end());
                line_rem_changed();
            } else {
                for (size_t i = w.size(); i > used; i--) {
                    INPUT_RECORD_ r = {};
                    r.EventType = KEY_EVENT;
                    r.Event.Key.bKeyDown = TRUE;
                    r.Event.Key.wRepeatCount = 1;
                    r.Event.Key.uChar.UnicodeChar = w[i - 1];
                    queue.push_front(r);
                }
                publish_locked();
                signal_wake();
            }
        }
    }
    if (n) memcpy(buf, conv.data(), conv.size() < n ? conv.size() : n);
    if (nread) *nread = (DWORD)conv.size();
    *ok = TRUE;
    return true;
}
void tt_console_input_clear(void)
{
    tt_object *old = nullptr;
    {
        tt::ScopedLock l(qlock);
        queue.clear();
        line_rem.clear();
        line_rem_changed();
        pending.clear();
        old = cib_cur;
        cib_cur = nullptr;
        publish_locked();
    }
    if (old) tt_object_release(old);
}
/* file.cpp CreateFile("CONIN$"): the input object of a console without a terminal on stdin; NULL: open the terminal */
HANDLE tt_console_open_conin(void)
{
    extern bool tt_console_attached(void);   /* kernel32.cpp */
    if ((!headless() && !is_pcon()) || !tt_console_attached()) return nullptr;
    tt_console_sess *s = tt_console_sess_current();
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    tt_object *o = nullptr, *old = nullptr;
    {
        tt::ScopedLock l(qlock);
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

/* ReadConsoleW: queued key events first (WriteConsoleInput, keys read as events), then the terminal's lines */
static WINAPI BOOL tt_ReadConsoleW(HANDLE h, WCHAR *buf, DWORD n, DWORD *nread, void *ctl)
{
    if (!input_handle(h, true)) return FALSE;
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
    bool has_ctl = false;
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
        has_ctl = true;
    }
    if (!n) return TRUE;
    bool line = (tt_console_input_mode() & ENABLE_LINE_INPUT) != 0;
    DWORD q = 0, wstate = 0;
    if (!read_queue(buf, n, line, &q, has_ctl ? crc.dwCtrlWakeupMask : 0, has_ctl ? crc.nInitialChars : 0, &wstate)) {
        tt_set_last_error(995 /* ERROR_OPERATION_ABORTED */);
        return FALSE;
    }
    if (has_ctl) ((CONSOLE_READCONSOLE_CONTROL_ *)ctl)->dwControlKeyState = wstate;
    if (q || headless() || is_pcon()) { if (nread) *nread = q; return TRUE; }
    /* read UTF-8 bytes up to a newline or until the UTF-16 buffer could overflow; terminal bytes not yet taken as
       keys (a cancelled read's, a character cut off) come first */
    char tmp[4096]; size_t got = 0, cap = n < sizeof tmp / 4 ? n : sizeof tmp / 4;
    {
        tt::ScopedLock l(qlock);
        got = pending.size() < cap ? pending.size() : cap;
        memcpy(tmp, pending.data(), got);
        pending.erase(0, got);
    }
    tt::SyncIo sio;   /* CancelSynchronousIo ends the wait: ERROR_OPERATION_ABORTED */
    static uint8_t hint;   /* fd 0 (a terminal refuses RWF_NOWAIT: tt::SyncIo remembers it here) */
    /* a canonical terminal's read ends at the line's end: one read for the line, else a byte at a time */
    struct termios tio;
    bool canon = line && !tcgetattr(0, &tio) && (tio.c_lflag & ICANON);
    /* (a character's last bytes are read past cap: tmp has room) */
    while ((got < cap || utf8_cut(tmp, got)) && !(got && !utf8_cut(tmp, got) && (tmp[got - 1] == '\n' || !line))) {
        ssize_t r = sio.read(0, tmp + got, canon && got < cap ? cap - got : 1, &hint);
        if (r < 0 && errno == ECANCELED) {   /* the bytes read stay raw for the next read (its line), or a pump's keys */
            if (got) { tt::ScopedLock l(qlock); pending.insert(0, tmp, got); }
            tt_set_last_error(995 /* ERROR_OPERATION_ABORTED */);
            return FALSE;
        }
        if (r <= 0) break;
        got += (size_t)r;
    }
    if (size_t cut = utf8_cut(tmp, got)) {   /* the end of input cut a character off: its bytes wait for the rest */
        tt::ScopedLock l(qlock);
        got -= cut;
        pending.insert(0, tmp + got, cut);
    }
    if (!got) return TRUE;
    WCHAR *w = tt_u2w(tmp, (int)got);
    size_t wl = tt_wcslen(w), o = 0;
    for (size_t i = 0; i < wl && o + 1 < n; i++) {                 /* console input ends lines with \r\n */
        if (w[i] == '\n' && (o == 0 || buf[o - 1] != '\r')) buf[o++] = '\r';
        buf[o++] = w[i];
    }
    free(w);
    if (nread) *nread = (DWORD)o;
    return TRUE;
}

TT_EXPORTS("kernel32", console_input,
    TT_X(ReadConsoleInputW), TT_X(ReadConsoleInputA), TT_X(PeekConsoleInputW), TT_X(PeekConsoleInputA), TT_X(GetNumberOfConsoleInputEvents),
    TT_X(FlushConsoleInputBuffer), TT_X(WriteConsoleInputW), TT_X(WriteConsoleInputA), TT_X(GetNumberOfConsoleMouseButtons), TT_X(ReadConsoleW))
