/*
 * cmd.exe (builtin program, src/builtin_programs.cpp; system32 and SysWOW64): the Windows command processor, as far
 * as installers, winetricks and batch files need it.
 *   cmd [/c | /k] [/s] [/q] [/d] [/a | /u] [/e:on|off] [/v:on|off] [/f:on|off] [/t:fg] [string]
 * /c runs the string and exits with its ERRORLEVEL (the quote rules of cmd /? for /c and /k); /k runs it, then reads
 * commands; without either, commands are read from standard input (a prompt when that is a console).
 * Batch files (.bat, .cmd; also as program names found through PATH/PATHEXT) run line by line: echo on by default
 * (@ and echo off), %0-%9, %*, %~f/d/p/n/x/s/a/z/$VAR: modifiers, %var%, %var:~n,m%, %var:a=b%, !var! with delayed
 * expansion, %ERRORLEVEL%/%CD%/%DATE%/%TIME%/%RANDOM%, labels, goto, call (files and :labels), exit [/b] n, shift,
 * setlocal/endlocal, parenthesised blocks over several lines, ^ escapes and continuation lines.
 * Commands: & && || |, < > >> n> n>&m (also around blocks), if [/i] [not] errorlevel|exist|defined|==|EQU..GEQ with
 * else, for (sets with wildcards, /d, /r, /l, /f with eol/skip/delims/tokens/usebackq over files, strings and command
 * output), echo, set (/a arithmetic, /p), cd/chdir, pushd/popd, md/mkdir, rd/rmdir [/s /q], del/erase [/s /q /f],
 * copy [/y] (with +), move [/y], ren, mklink [/d /h /j], type, start, ver, chcp, title, cls, pause, path, prompt, rem, dir [/b /s /a], verify,
 * vol, date /t, time /t; other programs through PATH and PATHEXT (they run with the redirections, cmd waits).
 * Pipes run each side in its own cmd.exe, as Windows does. Not supported (a message, ERRORLEVEL 1):
 * date/time without /t, assoc, ftype, the other forms of commands listed; the programs Windows ships as
 * separate files (find, findstr, xcopy, more, choice, timeout, where, ...) are not found (9009).
 */
#include "cli_internal.h"
#include "util/close_error.h"
#include "util/find_end.h"
#include "util/host_io.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include <deque>
#include <memory>
#include <new>
#include <algorithm>
#include <atomic>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern int64_t tt_console_getch(bool wide, bool look);   /* console_input.cpp */
extern BOOL tt_console_flush_input(HANDLE h);
extern int tt_console_tty_kind(HANDLE h);     /* kernel32.cpp: 'i': the terminal on stdin */
extern int tt_pcon_in_fd(void);
extern bool tt_tty_fg(void);                  /* console_tty.cpp */
extern void tt_ctrl_count_in(int *counts);    /* kernel32_more.cpp */
extern void tt_ctrl_settle(void);

bool tt_host_protected(const WCHAR *dir);   /* shell_fileop.cpp: a folder no recursive delete empties ($HOME, the host's /, ...) */

namespace cli {
namespace {

const HANDLE BAD = (HANDLE)(LONG_PTR)-1;

struct FindData { DWORD attr; DWORD t[6]; DWORD size_hi, size_lo, r0, r1; WCHAR name[260], alt[14]; WCHAR pad[8]; };
struct StartupInfo { DWORD cb; WCHAR *res, *desk, *title; DWORD x, y, xs, ys, xc, yc, fill, flags; WORD show, cbr2; BYTE *r2; HANDLE in, out, err; };
struct ProcInfo { HANDLE process, thread; DWORD pid, tid; };
struct SecAttr { DWORD len; void *sd; BOOL inherit; };
struct SysTime { WORD y, mon, dow, d, h, min, s, ms; };
struct ShellExecInfo { DWORD cb; ULONG mask; HANDLE hwnd; const WCHAR *verb, *file, *params, *dir; int show; HANDLE inst; void *idlist; const WCHAR *cls; HANDLE hkcls; DWORD hotkey; HANDLE icon, process; };

struct IO { HANDLE in, out, err; };
struct Redir { int fd; char mode; ws target; };   /* mode '<', '>', 'a' (>>), '&' (n>&m: target is m) */

struct Node {
    enum Kind { CMD, SEQ, AND, OR, PIPE, BLOCK, IF, FOR, NOP } kind = NOP;
    ws text;
    bool quiet = false;
    std::vector<Redir> redirs;
    std::unique_ptr<Node> l, r;        /* SEQ/AND/OR/PIPE; BLOCK: l; IF: then l, else r */
    size_t sb = 0, se = 0;             /* source range */
    /* IF */
    bool neg = false, icase = false;
    int cond = 0;                      /* 'e' errorlevel, 'x' exist, 'd' defined, 'c' compare */
    ws a, op, b;
    /* FOR */
    ws sw, opts, root, set, body;
    char16_t var = 0;
};
using NodeP = std::unique_ptr<Node>;

/* ---------------------------------------------------------------- state */

struct Ctx { ws file; std::shared_ptr<const std::vector<ws>> lines; size_t pos = 0; std::vector<ws> args; ws all_args; int locals = 0; };
struct Local { std::vector<ws> env; ws cwd; bool delayed; bool ext_on; };

enum Ctrl { NONE, GOTO, EXIT_CTX, EXIT_PROC };
Ctrl ctrl = NONE;
int errorlevel = 0, exit_code = 0;
bool of_program = false;   /* errorlevel is a program's exit code: after an event cmd /c does not end with it when the line goes on (cmd.c.cmd_c.program_handles_it_and_echo) */
bool echo_on = true, delayed = false, ext_on = true;
std::vector<Ctx> ctxs;
std::vector<Local> locals;
std::vector<ws> dirstack;
std::vector<std::vector<std::pair<char16_t, ws>>> for_vars;
ws self_path, cur_cmdline;
/* a batch file started without call: run_batch replaces the running one with it */
struct ChainReq { ws path, prog, args; bool pending = false; } chain_req;
const size_t MAX_BATCH_DEPTH = 512;   /* nested calls; Windows' 1 MB stack gives out at a few hundred to ~1000 */
int in_call = 0;   /* inside call: a batch file returns to the caller */
bool call_direct = false;   /* true only for the immediate command invoked by b_call */
int inproc_depth = 0;   /* nested in-process cmd.exe recursion guard */
CLI_API(kernel32, GetTempPathW, DWORD, (DWORD, WCHAR *))
CLI_API(kernel32, SetEndOfFile, BOOL, (HANDLE))
CLI_API(kernel32, FormatMessageW, DWORD, (DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *))
CLI_API(kernel32, CompareStringW, int, (DWORD, DWORD, const WCHAR *, int, const WCHAR *, int))
CLI_API(kernel32, SetConsoleMode, BOOL, (HANDLE, DWORD))
constexpr DWORD CMD_CON_OUT_MODE = 0x7u;   /* ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING */
HANDLE con_out_handle = nullptr;
DWORD con_out_orig_mode = 0;
bool con_out_is_console = false;
void set_con_mode(HANDLE h, DWORD mode)
{
    auto fn = SetConsoleMode_();
    if (fn && h && h != BAD) fn(h, mode);
}

bool is_sp(char16_t c) { return c == ' ' || c == '\t'; }
bool is_delim(char16_t c) { return c == ' ' || c == '\t' || c == ',' || c == ';' || c == '='; }
ws ltrim(const ws &s)
{
    size_t b = 0;
    while (b < s.size() && is_sp(s[b])) b++;
    return s.substr(b);
}
ws trim(const ws &s)
{
    size_t b = 0, e = s.size();
    while (b < e && is_sp(s[b])) b++;
    while (e > b && is_sp(s[e - 1])) e--;
    return s.substr(b, e - b);
}
ws unquote(const ws &s) { ws r; for (char16_t c : s) if (c != '"') r += c; return r; }
ws lower(ws s) { for (auto &c : s) c = lc(c); return s; }

ws env(const ws &n, bool *found = nullptr)
{
    WCHAR b[512];
    DWORD l = GetEnvironmentVariableW_()(W(n), b, 512);
    if (found) *found = l != 0;
    if (!l) return ws();
    if (l < 512) return ws((const char16_t *)b, l);
    ws v;
    for (int tries = 0; tries < 4; tries++) {
        if (!tt::try_str_reset_resize(v, l)) return ws();
        DWORD l2 = GetEnvironmentVariableW_()(W(n), (WCHAR *)&v[0], l);
        if (!l2) return ws();
        if (l2 < l) { v.resize(l2); return v; }
        l = l2;
    }
    return ws();
}
void setenv_w(const ws &n, const ws *v) { SetEnvironmentVariableW_()(W(n), v ? W(*v) : nullptr); }
ws cwd()
{
    WCHAR b[1024];
    DWORD l = GetCurrentDirectoryW_()(1024, b);
    if (!l) return ws();
    if (l < 1024) return ws((const char16_t *)b, l);
    ws v;
    for (int tries = 0; tries < 4; tries++) {
        if (!tt::try_str_reset_resize(v, l)) return ws();
        DWORD l2 = GetCurrentDirectoryW_()(l, (WCHAR *)&v[0]);
        if (!l2) return ws();
        if (l2 < l) { v.resize(l2); return v; }
        l = l2;
    }
    return ws();
}
ws full_path(const ws &p)
{
    WCHAR b[1024];
    DWORD l = GetFullPathNameW_()(W(p), 1024, b, nullptr);
    if (!l) return p;
    if (l < 1024) return ws((const char16_t *)b, l);
    ws v;
    for (int tries = 0; tries < 4; tries++) {
        if (!tt::try_str_reset_resize(v, l)) return p;
        DWORD l2 = GetFullPathNameW_()(W(p), l, (WCHAR *)&v[0], nullptr);
        if (!l2) return p;
        if (l2 < l) { v.resize(l2); return v; }
        l = l2;
    }
    return p;
}
DWORD attrs(const ws &p) { return GetFileAttributesW_()(W(p)); }
bool exists(const ws &p) { return attrs(p) != 0xFFFFFFFF; }
bool is_dir(const ws &p) { DWORD a = attrs(p); return a != 0xFFFFFFFF && (a & 0x10); }
bool has_wild(const ws &s) { return s.find_first_of(u"*?") != ws::npos; }
ws dir_of(const ws &p) { size_t s = p.find_last_of(u"\\/:"); return s == ws::npos ? ws() : p.substr(0, s + 1); }

/* Ctrl+C and Ctrl+Break end the command, never cmd.exe; a batch file asks whether it goes on, also after a program that took the
 * event itself, or that ended with its exit code for another reason, whatever input and output are (sweep301 to 303, 452 to 457 cmd.*).
 * The one rule: `events` is counted by the signal handler, before a program can have ended by the same event (tt_ctrl_settle),
 * and only the main thread takes it. on_ctrl, on a thread that starts at any time later, decides nothing: it only wakes the main
 * thread, while the event is still there (bug: the program's end was compared with what that thread had or had not said yet) */
CLI_API(kernel32, SetConsoleCtrlHandler, BOOL, (BOOL (WINAPI *)(DWORD), BOOL))
CLI_API(kernel32, CancelIoEx, BOOL, (HANDLE, void *))
CLI_API(kernel32, Sleep, void, (DWORD))
CLI_API(kernel32, CreateEventW, HANDLE, (void *, BOOL, BOOL, const WCHAR *))
CLI_API(kernel32, SetEvent, BOOL, (HANDLE))
CLI_API(kernel32, WaitForMultipleObjects, DWORD, (DWORD, const HANDLE *, BOOL, DWORD))
CLI_API(kernel32, GetFileType, DWORD, (HANDLE))
CLI_API(kernel32, CopyFileExW, BOOL, (const WCHAR *, const WCHAR *, void *, void *, BOOL *, DWORD))
constexpr DWORD CONTROL_C_EXIT = 0xC000013A;
int events;                                    /* Ctrl+C and Ctrl+Break that nobody has taken yet */
std::atomic<HANDLE> reading, wake;             /* the main thread reads this input; an event that ends its wait for a key */
bool by_code = false;                          /* the program ended with that exit code, by an event or not */
bool caught = false;                           /* it did not end by the event, or ^C is written already: none before the question */
bool came = false;                             /* this cmd took one */
bool aborted = false;                          /* EXIT_PROC only as far as the prompt */
bool pending() { return __atomic_load_n(&events, __ATOMIC_SEQ_CST) != 0; }
void take() { if (__atomic_exchange_n(&events, 0, __ATOMIC_SEQ_CST)) came = true; }
struct Reading { explicit Reading(HANDLE h) { reading = h; } ~Reading() { reading = nullptr; } };
/* events are typed here: a terminal shows them itself */
bool typed_here() { return tt_pcon_in_fd() >= 0 || tt_tty_fg(); }
/* a terminal or pseudo console as input */
bool can_answer()
{
    DWORD m;
    HANDLE in = GetStdHandle_()((DWORD)-10);
    return GetConsoleMode_()(in, &m) && (tt_pcon_in_fd() >= 0 || tt_console_tty_kind(in) == 'i') && typed_here();
}
WINAPI BOOL on_ctrl(DWORD ev)
{
    if (ev > 1) return FALSE;
    if (HANDLE h = wake; h && pending()) SetEvent_()(h);
    for (HANDLE h; pending() && (h = reading); Sleep_()(5)) CancelIoEx_()(h, nullptr);   /* (again: the read may only be about to wait) */
    return TRUE;
}
/* a program that cmd waited for ended */
void program_ended(DWORD code)
{
    by_code = code == CONTROL_C_EXIT;
    caught = pending() && !by_code;
}
/* the names matching a pattern (FindFirstFile), without . and .., and without host names Windows cannot have: as a
 * Win32 path "x." is x, and one with a backslash leads out of the folder (del, rd /s).
 * *broke: 0, or the error the list ended with: there is more than was seen */
std::vector<FindData> find(const ws &pat, DWORD *broke = nullptr)
{
    std::vector<FindData> r;
    FindData fd;
    if (has_wild(pat) && list_denied(dir_of(pat))) { if (broke) *broke = 5; return r; }   /* q1440.prog.*denied* */
    HANDLE h = FindFirstFileW_()(W(pat), &fd);
    auto ended = [&] { const DWORD e = GetLastError_()(); if (broke) *broke = tt_find_broke_off(e) ? e : 0; };
    if (h == BAD) { ended(); return r; }
    do {
        ws n((const char16_t *)fd.name);
        if (!n.empty() && n.back() != '.' && n.back() != ' ' && n.find('\\') == ws::npos) r.push_back(fd);
    } while (FindNextFileW_()(h, &fd));
    ended();
    FindClose_()(h);
    std::sort(r.begin(), r.end(), [](const FindData &a, const FindData &b) {
        return lower(ws((const char16_t *)a.name)) < lower(ws((const char16_t *)b.name));
    });
    return r;
}

DWORD write_lost = 0;   /* the disk took no more of what a command said (told) */
DWORD why() { const DWORD e = GetLastError_()(); return e ? e : 31 /* ERROR_GEN_FAILURE */; }
void note(bool written) { if (!written && (why() == 112 /* ERROR_DISK_FULL */ || why() == 1117 /* ERROR_IO_DEVICE */)) write_lost = why(); }
void say(const IO &io, const ws &s) { note(write_to(io.out, s)); }
void fail(const IO &io, const ws &s) { write_to(io.err, s); }
/* the system's text of an error, with its line end */
ws sys_text(DWORD e)
{
    WCHAR *b = nullptr;
    const DWORD n = FormatMessageW_()(0x1300 /* ALLOCATE_BUFFER | FROM_SYSTEM | IGNORE_INSERTS */, nullptr, e, 0x409, (WCHAR *)&b, 0, nullptr);
    if (!n || !b) {
        if (b) LocalFree_()(b);
        return u"Error " + num(e) + u"\n";
    }
    ws r((const char16_t *)b, n);
    LocalFree_()(b);
    return r;
}
/* rc of a command whose output is its result (echo, type, dir, set), or 1 when that did not get onto the disk (bug: ERRORLEVEL 0) */
int told(const IO &io, int rc)
{
    if (!write_lost) return rc;
    fail(io, sys_text(write_lost));
    write_lost = 0;
    return errorlevel = 1;
}

/* ReadFile inside a Reading: one that on_ctrl cancelled for an event which was taken in the meantime begins again */
BOOL read_on(HANDLE h, void *buf, DWORD size, DWORD *n)
{
    BOOL ok;
    do ok = tt_file_read_host(h, buf, size, n, nullptr); while (!ok && GetLastError_()() == 995 /* ERROR_OPERATION_ABORTED */ && !pending());
    return ok;
}
/* ReadFile for what the user may type; Ctrl+C ends it */
BOOL read_in(HANDLE h, void *buf, DWORD size, DWORD *n)
{
    Reading r(h);
    if (!pending()) return read_on(h, buf, size, n);
    tt_set_last_error(995);
    return FALSE;
}

/* a line from a handle (the console's input code page), false at the end and at Ctrl+C: never a part of a line then. A file gives its
 * line all the same: the read does not wait, and the question comes after the command. on: the caller reads on after Ctrl+C */
bool read_line(HANDLE h, ws &line, bool on = false)
{
    const bool file = GetFileType_()(h) == 1 /* FILE_TYPE_DISK */;
    std::string b;
    char c = 0; DWORD n;
    bool any = false;
    {
        Reading r(file ? nullptr : h);
        while ((any || file || !pending()) && read_on(h, &c, 1, &n) && n) { any = true; if (c == '\n') break; b += c; }
    }
    if (!any) return false;
    if (DWORD m; !file && pending()) {
        if (!on || c != '\n') return false;
        if (GetConsoleMode_()(h, &m) && can_answer()) take();   /* a terminal throws away what was typed before Ctrl+C: this line came after it */
    }
    if (!b.empty() && b.back() == '\r') b.pop_back();
    UINT cp = GetConsoleCP_()();
    int len = MultiByteToWideChar_()(cp, 0, b.data(), (int)b.size(), nullptr, 0);
    line.assign((size_t)len, u'\0');
    if (len) MultiByteToWideChar_()(cp, 0, b.data(), (int)b.size(), (WCHAR *)&line[0], len);
    return true;
}

int64_t mono_ms() { return (int64_t)(tt_monotonic_100ns() / 10000); }
/* one key, without Enter, from the console (console_input.cpp), else one byte; false at the end or at `end` (mono_ms, 0: never).
 * (bug: pause and choice on a terminal waited for Enter, and choice for ever) */
bool read_key(HANDLE h, char16_t *c, int64_t end = 0)
{
    DWORD n = 0;
    if (!h || h == BAD) return false;
    if (GetConsoleMode_()(h, &n)) {
        if (!wake) wake = CreateEventW_()(nullptr, FALSE, FALSE, nullptr);
        while (!tt_console_getch(true, true)) {   /* (waits here: Ctrl+C ends this wait, not _getch) */
            const int64_t left = end ? end - mono_ms() : 0xFFFFFFFF;
            const HANDLE hs[] = { h, wake };
            if (left <= 0 || pending()) return false;
            const DWORD w = WaitForMultipleObjects_()(wake ? 2 : 1, hs, FALSE, (DWORD)left);
            if (w == 1) continue;              /* (perhaps for an event that is taken already) */
            if (w && end) return false;
            if (w) break;
            if (!tt_console_getch(true, true)) {
                tt_console_flush_input(h);     /* (a key-up) */
                if (!WaitForSingleObject_()(h, 0) && !tt_console_getch(true, true)) break;   /* the terminal is closed: _getch says so */
            }
        }
        const int64_t k = tt_console_getch(true, false);
        if (k != -2) { *c = k < 0 || k >> 31 ? u'\0' : (char16_t)k; return k >= 0; }
    }
    char b;
    if (!read_in(h, &b, 1, &n) || !n) return false;
    *c = (unsigned char)b;
    return true;
}

ws version_text()
{
    struct { DWORD size, major, minor, build, platform; WCHAR csd[128]; WORD sp_major, sp_minor, suite; BYTE type, res; } v = {};
    v.size = sizeof v;
    RtlGetVersion_()(&v);
    ws r = u"Microsoft Windows [Version " + num(v.major) + u"." + num(v.minor) + u"." + num(v.build);
    HANDLE k;
    if (!RegOpenKeyExW_()((HANDLE)(uintptr_t)0x80000002, (const WCHAR *)u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, K_READ, &k)) {
        DWORD ubr = 0, t = 0, l = 4;
        if (!RegQueryValueExW_()(k, (const WCHAR *)u"UBR", nullptr, &t, (BYTE *)&ubr, &l) && t == R_DWORD) r += u"." + num(ubr);
        RegCloseKey_()(k);
    }
    return r + u"]";
}

ws prompt_text()
{
    bool f;
    ws p = env(u"PROMPT", &f), r;
    if (!f) p = u"$P$G";
    for (size_t i = 0; i < p.size(); i++) {
        if (p[i] != '$' || i + 1 >= p.size()) { r += p[i]; continue; }
        switch (lc(p[++i])) {
        case 'p': r += cwd(); break;
        case 'g': r += u'>'; break;
        case 'l': r += u'<'; break;
        case 'n': r += cwd().substr(0, 1); break;
        case '_': r += u"\n"; break;
        case '$': r += u'$'; break;
        case 's': r += u' '; break;
        case 'q': r += u'='; break;
        case 'h': r += u"\x08 \x08"; break;
        default: break;
        }
    }
    return r;
}

/* ---------------------------------------------------------------- expansion */

/* %~modifiers applied to a path (an argument or a FOR variable) */
ws modify(const ws &mods, const ws &value)
{
    if (mods.empty()) {
        if (value.size() >= 2 && value.front() == '"' && value.back() == '"') return value.substr(1, value.size() - 2);
        if (!value.empty() && value.front() == '"') return value.substr(1);
        return value;
    }
    ws v = unquote(value);
    ws m = lower(mods);
    size_t dl = m.find(u'$');
    if (dl != ws::npos) {   /* $VAR: the first match in the directories of VAR */
        size_t c = mods.find(u':', dl);
        ws var = mods.substr(dl + 1, c - dl - 1);
        ws dirs = env(var), found;
        for (size_t b = 0; b <= dirs.size() && found.empty(); ) {
            size_t e = dirs.find(u';', b);
            if (e == ws::npos) e = dirs.size();
            ws d = unquote(dirs.substr(b, e - b));
            if (!d.empty()) { ws p = d + (d.back() == '\\' ? u"" : u"\\") + v; if (exists(p)) found = full_path(p); }
            b = e + 1;
        }
        return found;
    }
    ws full = full_path(v), r;
    bool want_parts = m.find_first_of(u"dpnx") != ws::npos;
    if (m.find(u'a') != ws::npos) {
        DWORD a = attrs(full);
        if (a != 0xFFFFFFFF) {
            ws s = u"---------";
            if (a & 0x10) s[0] = 'd';
            if (a & 0x01) s[1] = 'r';
            if (a & 0x20) s[2] = 'a';
            if (a & 0x02) s[3] = 'h';
            if (a & 0x04) s[4] = 's';
            r += s;
        }
    }
    if (m.find(u'z') != ws::npos) {
        std::vector<FindData> f = find(full);
        if (!f.empty() && !(f[0].attr & 0x10)) { if (!r.empty()) r += u' '; r += num(((uint64_t)f[0].size_hi << 32) | f[0].size_lo); }
    }
    if (!want_parts && m.find_first_of(u"fs") == ws::npos) return r;
    if (!r.empty()) r += u' ';
    if (!want_parts) return r + full;
    size_t bs = full.find_last_of(u'\\');
    ws dir = bs == ws::npos ? ws() : full.substr(0, bs + 1), name = bs == ws::npos ? full : full.substr(bs + 1);
    size_t dot = name.find_last_of(u'.');
    ws base = dot == ws::npos ? name : name.substr(0, dot), ext = dot == ws::npos ? ws() : name.substr(dot);
    if (m.find(u'd') != ws::npos) r += dir.substr(0, 2);
    if (m.find(u'p') != ws::npos) r += dir.size() > 2 ? dir.substr(2) : ws();
    if (m.find(u'n') != ws::npos) r += base;
    if (m.find(u'x') != ws::npos) r += ext;
    return r;
}
const char16_t MODS[] = u"fdpnxsatz";
/* the length of the modifier letters at s[i] (after %~) whose next character satisfies ok; $VAR: included */
template <class F> size_t mod_len(const ws &s, size_t i, F ok)
{
    size_t best = (size_t)-1;
    for (size_t j = i; j <= s.size(); j++) {
        if (j < s.size() && ok(s[j])) best = j - i;
        if (j >= s.size()) break;
        if (s[j] == '$') { size_t c = s.find(u':', j); if (c != ws::npos && c + 1 < s.size() && ok(s[c + 1])) return c + 1 - i; break; }
        if (!std::char_traits<char16_t>::find(MODS, 9, lc(s[j]))) break;
    }
    return best;
}

/* %RANDOM%: 0..32767, seeded per cmd.exe from the time and the process (bug: unseeded rand(), the same sequence in
 * every cmd.exe, so installers' %TEMP%\%RANDOM%.tmp names collided) */
unsigned random15()
{
    static uint32_t x;
    if (!x) {
        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        x = ((uint32_t)t.tv_nsec ^ (uint32_t)t.tv_sec ^ ((uint32_t)getpid() << 16)) | 1;
    }
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return x % 32768;
}
ws dynamic_var(const ws &name, bool &found)
{
    found = true;
    SysTime t;
    if (ieq(name, u"CD")) return cwd();
    if (ieq(name, u"ERRORLEVEL")) return ws(u"") + (errorlevel < 0 ? u"-" : u"") + num((unsigned)(errorlevel < 0 ? -errorlevel : errorlevel));
    if (ieq(name, u"RANDOM")) return num(random15());
    if (ieq(name, u"CMDEXTVERSION")) return u"2";
    if (ieq(name, u"CMDCMDLINE")) return !cur_cmdline.empty() ? cur_cmdline : ws((const char16_t *)GetCommandLineW_()());
    if (ieq(name, u"DATE")) {
        GetLocalTime_()(&t);
        static const char16_t *days[] = { u"Sun", u"Mon", u"Tue", u"Wed", u"Thu", u"Fri", u"Sat" };
        char b[32]; snprintf(b, sizeof b, " %02u/%02u/%04u", t.mon, t.d, t.y);
        return ws(days[t.dow % 7]) + ws(b, b + strlen(b));
    }
    if (ieq(name, u"TIME")) {
        GetLocalTime_()(&t);
        char b[32]; snprintf(b, sizeof b, "%2u:%02u:%02u.%02u", t.h, t.min, t.s, t.ms / 10);
        return ws(b, b + strlen(b));
    }
    found = false;
    return ws();
}

/* %var%, with :~start,len and :old=new */
bool var_value(const ws &spec, ws &out)
{
    size_t c = spec.find(u':');
    ws name = spec.substr(0, c);
    if (name.empty()) return false;
    bool f;
    ws v = env(name, &f);
    if (!f && ext_on) v = dynamic_var(name, f);
    if (!f) return false;
    if (c == ws::npos) { out = v; return true; }
    ws op = spec.substr(c + 1);
    if (!op.empty() && op[0] == '~') {
        long n = (long)v.size(), st = 0, len = n;
        ws a = op.substr(1);
        size_t cm = a.find(u',');
        std::string s1 = to_u8(a.substr(0, cm)), s2 = cm == ws::npos ? std::string() : to_u8(a.substr(cm + 1));
        char *e1 = nullptr, *e2 = nullptr;
        if (!s1.empty()) { st = strtol(s1.c_str(), &e1, 10); if (!e1 || *e1) { out = spec; return true; } }
        if (st < -n) st = 0;
        else if (st < 0) st += n;
        if (st > n) st = n;
        if (cm != ws::npos) {
            if (!s2.empty()) { len = strtol(s2.c_str(), &e2, 10); if (!e2 || *e2) { out = spec; return true; } }
            else len = 0;
            long rem = n - st;
            if (len < -rem) len = 0;
            else if (len < 0) len += rem;
        }
        if (len > n - st) len = n - st;
        out = v.substr((size_t)st, (size_t)len);
        return true;
    }
    size_t eq = op.find(u'=');
    if (eq == ws::npos) { out = v; return true; }
    ws from = op.substr(0, eq), to = op.substr(eq + 1);
    bool star = !from.empty() && from[0] == '*';
    if (star) from.erase(0, 1);
    if (from.empty()) { out = v; return true; }
    ws lv = lower(v), lf = lower(from);
    if (star) {
        size_t p = lv.find(lf);
        out = p == ws::npos ? v : to + v.substr(p + from.size());
        return true;
    }
    out.clear();
    for (size_t i = 0; i < v.size(); ) {
        if (!lv.compare(i, lf.size(), lf)) { out += to; i += lf.size(); }
        else out += v[i++];
    }
    return true;
}

/* phase 1: %-expansion of a line; batch: arguments, %% -> %, undefined variables vanish (for_call skips %0-%9/%*) */
ws expand_percent(const ws &s, bool for_call = false)
{
    Ctx *c = ctxs.empty() ? nullptr : &ctxs.back();
    ws r;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] != '%') { r += s[i]; continue; }
        if (c) {
            if (i + 1 < s.size() && s[i + 1] == '%') { r += u'%'; i++; continue; }
            if (!for_call) {
                if (i + 1 < s.size() && s[i + 1] == '*') { r += c->all_args; i++; continue; }
                if (i + 1 < s.size() && s[i + 1] >= '0' && s[i + 1] <= '9') {
                    size_t n = s[i + 1] - '0';
                    r += n < c->args.size() ? c->args[n] : ws();
                    i++;
                    continue;
                }
                if (i + 1 < s.size() && s[i + 1] == '~') {
                    size_t ml = mod_len(s, i + 2, [](char16_t ch) { return ch >= '0' && ch <= '9'; });
                    if (ml != (size_t)-1) {
                        size_t n = s[i + 2 + ml] - '0';
                        ws v = n < c->args.size() ? c->args[n] : ws();
                        if (n == 0 && ml > 0) v = c->file;   /* %~f0 & co.: the batch file itself; %~0 uses args[0] */
                        r += modify(s.substr(i + 2, ml), v);
                        i += 2 + ml;
                        continue;
                    }
                }
            }
        }
        size_t e = s.find(u'%', i + 1);
        size_t nl = s.find(u'\n', i + 1);
        if (e != ws::npos && (nl == ws::npos || e < nl) && e > i + 1) {
            ws v;
            if (var_value(s.substr(i + 1, e - i - 1), v)) { r += v; i = e; continue; }
            if (c) { i = e; continue; }   /* batch: an undefined variable is removed */
        }
        if (!c) r += u'%';   /* the command line keeps a lone % */
    }
    return r;
}

/* !var! when delayed expansion is on */
ws expand_delayed(const ws &s)
{
    if (!delayed || s.find(u'!') == ws::npos) return s;
    ws r;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '^' && i + 1 < s.size()) { r += s[++i]; continue; }
        if (s[i] != '!') { r += s[i]; continue; }
        size_t e = s.find(u'!', i + 1);
        if (e == ws::npos) continue;
        ws v;
        if (var_value(s.substr(i + 1, e - i - 1), v)) r += v;
        i = e;
    }
    return r;
}

/* FOR variables in a body: %x and %~mods x */
ws subst_for(const ws &s, const std::vector<std::pair<char16_t, ws>> &vars)
{
    auto get = [&](char16_t ch, const ws **v) { for (auto &p : vars) if (p.first == ch) { *v = &p.second; return true; } return false; };
    ws r;
    for (size_t i = 0; i < s.size(); i++) {
        const ws *v = nullptr;
        if (s[i] == '%' && i + 1 < s.size()) {
            if (s[i + 1] == '^' && i + 2 < s.size() && get(s[i + 2], &v)) { r += *v; i += 2; continue; }
            if (get(s[i + 1], &v)) { r += *v; i++; continue; }
            if (s[i + 1] == '~') {
                size_t ml = mod_len(s, i + 2, [&](char16_t ch) { const ws *x; return get(ch, &x); });
                if (ml != (size_t)-1) {
                    get(s[i + 2 + ml], &v);
                    r += modify(s.substr(i + 2, ml), *v);
                    i += 2 + ml;
                    continue;
                }
            }
        }
        r += s[i];
    }
    return r;
}

/* ---------------------------------------------------------------- parser */

struct Parser {
    const ws &s;
    size_t i = 0;
    int depth = 0, rec = 0;
    bool incomplete = false, bad = false;
    explicit Parser(const ws &src) : s(src) {}

    bool at_end() const { return i >= s.size(); }
    void blanks() { while (i < s.size() && is_sp(s[i])) i++; }
    bool word_is(const char16_t *w)   /* the word at i (case-insensitive) followed by a separator */
    {
        size_t n = std::char_traits<char16_t>::length(w);
        if (s.size() - i < n) return false;
        for (size_t k = 0; k < n; k++) if (lc(s[i + k]) != w[k]) return false;
        return i + n == s.size() || is_delim(s[i + n]) || s[i + n] == '(' || s[i + n] == '\n';
    }
    /* a token: up to a blank outside quotes (^ escapes kept out); stop_eq ends it at "==" */
    ws token(bool stop_eq = false)
    {
        blanks();
        ws t;
        bool q = false;
        while (i < s.size()) {
            char16_t c = s[i];
            if (!q && (is_sp(c) || c == '\n' || (depth && c == ')'))) break;
            if (!q && stop_eq && c == '=' && i + 1 < s.size() && s[i + 1] == '=') break;
            if (!q && c == '^' && i + 1 < s.size()) { t += s[i + 1]; i += 2; continue; }
            if (c == '"') q = !q;
            t += c; i++;
        }
        return t;
    }
    void redirection(std::vector<Redir> &rs)
    {
        Redir r;
        r.fd = -1;
        if (s[i] >= '0' && s[i] <= '9') r.fd = s[i++] - '0';
        if (s[i] == '<') { r.mode = '<'; if (r.fd < 0) r.fd = 0; i++; }
        else {
            r.mode = '>'; if (r.fd < 0) r.fd = 1; i++;
            if (i < s.size() && s[i] == '>') { r.mode = 'a'; i++; }
        }
        if (i < s.size() && s[i] == '&') {
            i++;
            if (i < s.size() && s[i] >= '0' && s[i] <= '9') { r.target = ws(1, s[i++]); r.mode = '&'; rs.push_back(r); return; }
            bad = true; return;
        }
        blanks();
        ws t;
        bool q = false;
        while (i < s.size()) {
            char16_t c = s[i];
            if (!q && (is_sp(c) || c == '\n' || c == '&' || c == '|' || c == '<' || c == '>' || (depth && c == ')'))) break;
            if (!q && c == '^' && i + 1 < s.size()) { t += s[i + 1]; i += 2; continue; }
            if (c == '"') { q = !q; i++; continue; }
            t += c; i++;
        }
        if (t.empty()) { bad = true; return; }
        r.target = t;
        rs.push_back(r);
    }
    bool redir_start(const ws &text) const
    {
        char16_t c = s[i];
        if (c == '<' || c == '>') return true;
        return c >= '0' && c <= '9' && i + 1 < s.size() && (s[i + 1] == '<' || s[i + 1] == '>') && (text.empty() || is_sp(text.back()));
    }
    void trailing_redirs(Node &n)
    {
        for (;;) {
            size_t save = i;
            blanks();
            if (i < s.size() && redir_start(ws())) { redirection(n.redirs); continue; }
            i = save;
            return;
        }
    }

    NodeP seq(bool one_line = false)
    {
        NodeP n = andor(one_line);
        if (bad) return nullptr;
        for (;;) {
            blanks();
            if (i < s.size() && s[i] == '&' && !(i + 1 < s.size() && s[i + 1] == '&')) {
                i++;
                NodeP r = andor(one_line);
                n = join(Node::SEQ, std::move(n), std::move(r));
            } else if (i < s.size() && s[i] == '\n' && depth && !one_line) {
                while (i < s.size() && (s[i] == '\n' || is_sp(s[i]))) i++;
                if (i < s.size() && s[i] == ')') break;
                NodeP r = andor(one_line);
                n = join(Node::SEQ, std::move(n), std::move(r));
            } else break;
            if (bad) break;
        }
        return n;
    }
    NodeP join(Node::Kind k, NodeP a, NodeP b)
    {
        if (!a) return b;
        if (!b) return a;
        NodeP n(new (std::nothrow) Node);
        if (!n) { bad = true; return nullptr; }
        n->kind = k; n->sb = a->sb; n->se = b->se;
        n->l = std::move(a); n->r = std::move(b);
        return n;
    }
    NodeP andor(bool one_line)
    {
        NodeP n = pipe(one_line);
        if (bad) return nullptr;
        for (;;) {
            blanks();
            if (i + 1 < s.size() && ((s[i] == '&' && s[i + 1] == '&') || (s[i] == '|' && s[i + 1] == '|'))) {
                Node::Kind k = s[i] == '&' ? Node::AND : Node::OR;
                i += 2;
                NodeP r = pipe(one_line);
                if (bad || !n || !r) { bad = true; return n; }
                n = join(k, std::move(n), std::move(r));
                if (bad) return nullptr;
            } else return n;
        }
    }
    NodeP pipe(bool one_line)
    {
        NodeP n = command(one_line);
        if (bad) return nullptr;
        for (;;) {
            blanks();
            if (i < s.size() && s[i] == '|' && !(i + 1 < s.size() && s[i + 1] == '|')) {
                i++;
                NodeP r = command(one_line);
                if (bad || !n || !r) { bad = true; return n; }
                n = join(Node::PIPE, std::move(n), std::move(r));
                if (bad) return nullptr;
            } else return n;
        }
    }
    NodeP command(bool one_line)
    {
        if (rec > 0 && tt_stack_ends(65536)) { bad = true; return nullptr; }
        struct RecGuard { int &r; explicit RecGuard(int &x) : r(x) { ++r; } ~RecGuard() { --r; } } rg(rec);
        blanks();
        bool quiet = false;
        while (i < s.size() && (s[i] == '@' || is_sp(s[i]))) { if (s[i] == '@') quiet = true; i++; }
        if (i >= s.size()) return nullptr;
        std::vector<Redir> lead_redirs;
        while (i < s.size() && redir_start(ws())) {
            redirection(lead_redirs);
            if (bad) return nullptr;
            blanks();
        }
        if (i >= s.size()) {
            if (lead_redirs.empty()) return nullptr;
            NodeP n(new (std::nothrow) Node);
            if (!n) { bad = true; return nullptr; }
            n->kind = Node::CMD; n->quiet = quiet; n->redirs = std::move(lead_redirs); n->sb = n->se = i;
            return n;
        }
        NodeP n(new (std::nothrow) Node);
        if (!n) { bad = true; return nullptr; }
        n->quiet = quiet;
        n->sb = i;
        n->redirs = std::move(lead_redirs);
        if (s[i] == '(') {
            i++; depth++;
            n->kind = Node::BLOCK;
            while (i < s.size() && (s[i] == '\n' || is_sp(s[i]))) i++;
            n->l = seq();
            while (i < s.size() && (s[i] == '\n' || is_sp(s[i]))) i++;
            depth--;
            if (bad) return nullptr;
            if (i >= s.size()) { incomplete = true; return n; }
            if (s[i] != ')') { bad = true; return n; }
            i++;
            trailing_redirs(*n);
            n->se = i;
            return n;
        }
        if (s[i] == ':') {   /* a label or :: comment */
            while (i < s.size() && s[i] != '\n') i++;
            return nullptr;
        }
        if (word_is(u"rem")) {
            while (i < s.size() && s[i] != '\n') i++;
            n->kind = Node::NOP; n->se = i;
            return n;
        }
        if (word_is(u"if")) { i += 2; parse_if(*n); n->se = i; return n; }
        if (word_is(u"for")) { i += 3; parse_for(*n); n->se = i; return n; }
        n->kind = Node::CMD;
        bool q = false;
        while (i < s.size()) {
            char16_t c = s[i];
            if (q) { n->text += c; if (c == '"') q = false; i++; continue; }
            if (c == '\n') break;
            if (c == '"') { q = true; n->text += c; i++; continue; }
            if (c == '^') { if (i + 1 < s.size()) n->text += s[i + 1]; i += 2; continue; }
            if (c == '&' || c == '|' || (depth && c == ')')) break;
            if (redir_start(n->text)) { redirection(n->redirs); if (bad) return n; continue; }
            n->text += c; i++;
        }
        n->se = i;
        (void)one_line;
        return n;
    }
    static bool ends_with_block(const Node *x)
    {
        if (!x) return false;
        if (x->kind == Node::BLOCK) return true;
        if (x->kind == Node::SEQ || x->kind == Node::AND || x->kind == Node::OR || x->kind == Node::PIPE)
            return ends_with_block(x->r.get());
        if (x->kind == Node::IF)
            return x->r ? ends_with_block(x->r.get()) : ends_with_block(x->l.get());
        return false;
    }
    NodeP body()
    {
        blanks();
        if (i < s.size() && s[i] == '(') return command(true);
        return seq(true);
    }
    void parse_if(Node &n)
    {
        n.kind = Node::IF;
        blanks();
        if (word_is(u"/i")) { n.icase = true; i += 2; blanks(); }
        if (word_is(u"not")) { n.neg = true; i += 3; blanks(); }
        if (word_is(u"errorlevel")) { i += 10; n.cond = 'e'; n.a = token(); }
        else if (word_is(u"exist")) { i += 5; n.cond = 'x'; n.a = token(); }
        else if (word_is(u"defined")) { i += 7; n.cond = 'd'; n.a = token(); }
        else {
            n.cond = 'c';
            n.a = token(true);
            blanks();
            if (i + 1 < s.size() && s[i] == '=' && s[i + 1] == '=') { n.op = u"=="; while (i < s.size() && s[i] == '=') i++; }
            else n.op = upper(token());
            n.b = token();
            if (n.op != u"==" && n.op != u"EQU" && n.op != u"NEQ" && n.op != u"LSS" && n.op != u"LEQ" && n.op != u"GTR" && n.op != u"GEQ") { bad = true; return; }
        }
        if (n.a.empty()) { bad = true; return; }
        blanks();
        n.l = seq(true);
        if (!n.l) { bad = true; return; }
        if (incomplete || !ends_with_block(n.l.get())) return;
        size_t save = i;
        blanks();
        if (word_is(u"else")) { i += 4; n.r = seq(true); if (!n.r) bad = true; }
        else i = save;
    }
    void parse_for(Node &n)
    {
        n.kind = Node::FOR;
        blanks();
        while (i < s.size() && s[i] == '/') {
            ws sw = lower(token());
            if (sw == u"/d" || sw == u"/l") n.sw = sw;
            else if (sw == u"/r") {
                n.sw = sw; blanks();
                if (i < s.size() && s[i] != '%') n.root = unquote(token());
            } else if (sw == u"/f") {
                n.sw = sw; blanks();
                if (i < s.size() && s[i] == '"') { size_t e = s.find(u'"', i + 1); if (e == ws::npos) { bad = true; return; } n.opts = s.substr(i + 1, e - i - 1); i = e + 1; }
            } else { bad = true; return; }
            blanks();
        }
        if (i + 1 >= s.size() || s[i] != '%') { bad = true; return; }
        n.var = s[i + 1];
        i += 2;
        blanks();
        if (!word_is(u"in")) { bad = true; return; }
        i += 2;
        blanks();
        if (i >= s.size() || s[i] != '(') { bad = true; return; }
        int d = 0;
        char16_t q = 0;
        size_t b = ++i;
        for (; i < s.size(); i++) {
            char16_t c = s[i];
            if (q) { if (c == q) q = 0; continue; }
            if (c == '"' || c == '\'' || c == '`') { q = c; continue; }
            if (c == '(') d++;
            else if (c == ')') { if (!d) break; d--; }
        }
        if (i >= s.size()) { incomplete = true; return; }
        n.set = s.substr(b, i - b);
        i++;
        blanks();
        if (!word_is(u"do")) { bad = true; return; }
        i += 2;
        blanks();
        size_t bb = i;
        NodeP x = body();
        if (!x) { bad = true; return; }
        n.body = s.substr(bb, i - bb);
    }
};

/* ---------------------------------------------------------------- execution */

int run_text(const ws &text, IO io, bool batch_line);
int exec(Node *n, const ws &src, IO io);
int run_batch(const ws &file, const ws &invoked, const ws &args, IO io, const ws *label);
int cmd_run_inproc(const ws &cmdline, IO io);

bool label_pos(Ctx &c, const ws &label, size_t from, size_t &at)
{
    if (label.empty() || label[0] == ':') return false;
    ws want = lower(label);
    const std::vector<ws> &lines = *c.lines;
    for (size_t k = 0; k < lines.size(); k++) {
        size_t li = (from + k) % lines.size();
        const ws &l = lines[li];
        size_t s = 0;
        while (s < l.size() && (is_sp(l[s]) || l[s] == '@')) s++;
        if (s >= l.size() || l[s] != ':') continue;
        s++;
        while (s < l.size() && is_sp(l[s])) s++;
        if (s >= l.size() || l[s] == ':') continue;   /* :: comment, never a label */
        size_t e = s;
        while (e < l.size() && !is_delim(l[e]) && l[e] != '+' && l[e] != ':' &&
               l[e] != '&' && l[e] != '|' && l[e] != '<' && l[e] != '>') e++;
        if (lower(l.substr(s, e - s)) == want) { at = li + 1; return true; }
    }
    return false;
}

std::vector<ws> env_snapshot()
{
    std::vector<ws> r;
    WCHAR *b = GetEnvironmentStringsW_()();
    for (const char16_t *p = (const char16_t *)b; p && *p; p += std::char_traits<char16_t>::length(p) + 1) r.emplace_back(p);
    if (b) FreeEnvironmentStringsW_()(b);
    return r;
}
void env_restore(const std::vector<ws> &saved)
{
    for (const ws &e : env_snapshot()) {
        size_t eq = e.find(u'=', 1);
        if (eq != ws::npos && e[0] != '=') setenv_w(e.substr(0, eq), nullptr);
    }
    for (const ws &e : saved) {
        size_t eq = e.find(u'=', 1);
        if (eq != ws::npos && e[0] != '=') { ws v = e.substr(eq + 1); setenv_w(e.substr(0, eq), &v); }
    }
}
void endlocal()
{
    if (locals.empty()) return;
    env_restore(locals.back().env);
    SetCurrentDirectoryW_()(W(locals.back().cwd));
    delayed = locals.back().delayed;
    ext_on = locals.back().ext_on;
    locals.pop_back();
}

void make_inheritable(HANDLE h) { if (h && h != BAD) SetHandleInformation_()(h, 1, 1); }

/* starts cmdline (app: the program, or null) with io; the process handle, or null */
HANDLE spawn(const WCHAR *app, const ws &cmdline, const IO &io, DWORD *err_out = nullptr, const WCHAR *cwd = nullptr)
{
    StartupInfo si = {};
    si.cb = sizeof si;
    si.flags = 0x100;   /* STARTF_USESTDHANDLES */
    si.in = io.in; si.out = io.out; si.err = io.err;
    make_inheritable(io.in); make_inheritable(io.out); make_inheritable(io.err);
    ProcInfo pi = {};
    ws cl = cmdline;
    if (!CreateProcessW_()(app, (WCHAR *)&cl[0], nullptr, nullptr, TRUE, 0x400 /* CREATE_UNICODE_ENVIRONMENT */, nullptr, cwd, &si, &pi)) {
        if (err_out) *err_out = GetLastError_()();
        return nullptr;
    }
    CloseHandle_()(pi.thread);
    return pi.process;
}
int wait_exit(HANDLE p)
{
    WaitForSingleObject_()(p, 0xFFFFFFFF);
    DWORD c = 1;
    GetExitCodeProcess_()(p, &c);
    if (!pending()) tt_ctrl_settle();
    program_ended(c);
    CloseHandle_()(p);
    return (int)c;
}
/* a child cmd.exe running text (each side of a pipe; for /f 'command') */
HANDLE spawn_cmd(const ws &text, const IO &io)
{
    return spawn(W(self_path), u"\"" + self_path + u"\" /S /D /c \"" + text + u"\"", io);
}

/* PATHEXT */
std::vector<ws> pathext()
{
    bool f;
    ws pe = env(u"PATHEXT", &f);
    if (!f) pe = u".COM;.EXE;.BAT;.CMD";
    std::vector<ws> r;
    for (size_t b = 0; b <= pe.size(); ) {
        size_t e = pe.find(u';', b);
        if (e == ws::npos) e = pe.size();
        if (e > b) r.push_back(lower(pe.substr(b, e - b)));
        b = e + 1;
    }
    return r;
}
/* a program by name: a path, else the current directory and PATH, with PATHEXT's extensions */
ws find_program(const ws &name)
{
    std::vector<ws> exts = pathext();
    size_t dot = name.find_last_of(u'.'), sep = name.find_last_of(u"\\/:");
    bool has_ext = dot != ws::npos && (sep == ws::npos || dot > sep);
    auto try_in = [&](const ws &base) -> ws {
        if (has_ext && exists(base) && !is_dir(base)) return full_path(base);
        for (const ws &e : exts) if (exists(base + e) && !is_dir(base + e)) return full_path(base + e);
        return ws();
    };
    if (sep != ws::npos) return try_in(name);
    ws r = try_in(name);
    if (!r.empty()) return r;
    ws path = env(u"PATH");
    /* a ';' inside quotes is part of the directory, and every quote goes (`"a;b"`, `a";"b`: Go's SplitList tests) */
    for (size_t b = 0; b <= path.size(); ) {
        ws d;
        bool q = false;
        for (; b < path.size() && (q || path[b] != u';'); b++)
            if (path[b] == u'"') q = !q; else d += path[b];
        b++;
        if (d.empty()) continue;
        if (d.back() != '\\') d += u'\\';
        r = try_in(d + name);
        if (!r.empty()) return r;
    }
    return ws();
}
bool is_batch(const ws &p) { ws l = lower(p); return l.size() > 4 && (!l.compare(l.size() - 4, 4, u".bat") || !l.compare(l.size() - 4, 4, u".cmd")); }

/* words of a builtin's arguments (quotes kept) */
std::vector<ws> words(const ws &s)
{
    std::vector<ws> r;
    ws cur;
    bool q = false, any = false;
    for (char16_t c : s) {
        if (c == '"') q = !q;
        if (!q && is_sp(c)) { if (any) r.push_back(cur); cur.clear(); any = false; continue; }
        cur += c; any = true;
    }
    if (any) r.push_back(cur);
    return r;
}
bool sw(const ws &w, const char16_t *name) { return w.size() > 1 && (w[0] == '/' || w[0] == '-') && ieq(w.substr(1), name); }

int syntax_error(const IO &io) { fail(io, u"The syntax of the command is incorrect.\n"); return 1; }
/* del's and rd's question; an answer that no console showed is printed (q1440.plain.del *.*|n) */
bool confirm(const IO &io, const ws &q)
{
    say(io, q);
    ws line;
    if (!read_line(io.in, line)) { say(io, u"\n"); return false; }
    DWORD m;
    if (!GetConsoleMode_()(io.in, &m)) say(io, line + u"\n");
    line = trim(line);
    return !line.empty() && (line[0] == 'y' || line[0] == 'Y');
}

/* ---- builtins ---- */

int b_echo(const ws &rest, const IO &io)
{
    if (rest.empty() || trim(rest).empty()) {
        if (!rest.empty() && !is_sp(rest[0])) { say(io, u"\n"); return 0; }
        say(io, echo_on ? u"ECHO is on.\n" : u"ECHO is off.\n");
        return 0;
    }
    ws t = rest.substr(1);
    if (is_sp(rest[0])) {
        ws w = lower(trim(t));
        if (w == u"on") { echo_on = true; return 0; }
        if (w == u"off") { echo_on = false; return 0; }
    }
    say(io, t + u"\n");
    return 0;
}

/* set /a: 32-bit integer arithmetic as cmd's */
/* set /a's / and %: INT_MIN / -1 wraps to INT_MIN and INT_MIN % -1 is 0 (in C both trap: #DE on x86) */
int32_t sdiv(int32_t l, int32_t r) { return r == -1 ? (int32_t)(0u - (uint32_t)l) : l / r; }
int32_t smod(int32_t l, int32_t r) { return r == -1 ? 0 : l % r; }
struct Arith {
    ws s; size_t i = 0; bool err = false, div0 = false;
    void sp() { while (i < s.size() && (is_sp(s[i]) || s[i] == '"')) i++; }
    static bool idc(char16_t c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$' || c == '#' || c == '@' || c == '.' || c > 127; }
    static int32_t val_of(const ws &v)
    {
        std::string u = to_u8(trim(v));
        if (u.empty()) return 0;
        char *e; long long x = strtoll(u.c_str(), &e, 0);
        return *e ? 0 : (int32_t)x;
    }
    int32_t comma()
    {
        int32_t v = assign();
        for (sp(); !err && i < s.size() && s[i] == ','; sp()) { i++; v = assign(); }
        return v;
    }
    int32_t assign()
    {
        sp();
        size_t save = i;
        if (i < s.size() && idc(s[i]) && !(s[i] >= '0' && s[i] <= '9')) {
            size_t b = i;
            while (i < s.size() && idc(s[i])) i++;
            ws name = s.substr(b, i - b);
            sp();
            static const char16_t *ops[] = { u"<<=", u">>=", u"*=", u"/=", u"%=", u"+=", u"-=", u"&=", u"^=", u"|=", u"=" };
            for (const char16_t *o : ops) {
                size_t p = i, k = 0;
                while (o[k]) {
                    while (p < s.size() && (is_sp(s[p]) || s[p] == '"')) p++;
                    if (p >= s.size() || s[p] != o[k]) break;
                    p++; k++;
                }
                if (o[k]) continue;
                if (k == 1) {
                    size_t q = p;
                    while (q < s.size() && (is_sp(s[q]) || s[q] == '"')) q++;
                    if (q < s.size() && s[q] == '=') continue;
                }
                i = p;
                int32_t r = assign(), cur = val_of(env(name));
                switch (o[0]) {
                case '<': r = (r < 0 || r >= 32) ? 0 : (int32_t)((uint32_t)cur << r); break;
                case '>': r = (r < 0 || r >= 32) ? (cur < 0 ? -1 : 0) : (cur >> r); break;
                case '*': r = (int32_t)((int64_t)cur * r); break;
                case '/': if (!r) { div0 = err = true; return 0; } r = sdiv(cur, r); break;
                case '%': if (!r) { div0 = err = true; return 0; } r = smod(cur, r); break;
                case '+': r = (int32_t)((int64_t)cur + r); break;
                case '-': r = (int32_t)((int64_t)cur - r); break;
                case '&': r = cur & r; break;
                case '^': r = cur ^ r; break;
                case '|': r = cur | r; break;
                default: break;
                }
                ws v = (r < 0 ? ws(u"-") : ws()) + num((unsigned)(r < 0 ? -(int64_t)r : r));
                setenv_w(name, &v);
                return r;
            }
        }
        i = save;
        return bin(0);
    }
    int prec(size_t at, size_t &len)
    {
        if (at >= s.size()) return -1;
        char16_t c = s[at];
        size_t p = at + 1;
        while (p < s.size() && (is_sp(s[p]) || s[p] == '"')) p++;
        char16_t d = p < s.size() ? s[p] : 0;
        len = 1;
        if ((c == '<' && d == '<') || (c == '>' && d == '>')) {
            size_t q = p + 1;
            while (q < s.size() && (is_sp(s[q]) || s[q] == '"')) q++;
            if (q < s.size() && s[q] == '=') return -1;
            len = p + 1 - at;
            return 3;
        }
        if (d == '=') return -1;
        switch (c) { case '|': return 0; case '^': return 1; case '&': return 2; case '+': case '-': return 4; case '*': case '/': case '%': return 5; }
        return -1;
    }
    int32_t bin(int min)
    {
        int32_t l = unary();
        for (;;) {
            sp();
            size_t len;
            int p = prec(i, len);
            if (p < min || p < 0 || err) return l;
            char16_t c = s[i];
            i += len;
            int32_t r = bin(p + 1);
            switch (c) {
            case '|': l |= r; break;
            case '^': l ^= r; break;
            case '&': l &= r; break;
            case '<': l = (r < 0 || r >= 32) ? 0 : (int32_t)((uint32_t)l << r); break;
            case '>': l = (r < 0 || r >= 32) ? (l < 0 ? -1 : 0) : (l >> r); break;
            case '+': l = (int32_t)((int64_t)l + r); break;
            case '-': l = (int32_t)((int64_t)l - r); break;
            case '*': l = (int32_t)((int64_t)l * r); break;
            case '/': if (!r) { div0 = err = true; return 0; } l = sdiv(l, r); break;
            case '%': if (!r) { div0 = err = true; return 0; } l = smod(l, r); break;
            }
        }
    }
    int32_t unary()
    {
        sp();
        if (i >= s.size()) { err = true; return 0; }
        char16_t c = s[i];
        if (c == '-') { i++; return (int32_t)(0 - (int64_t)unary()); }
        if (c == '+') { i++; return unary(); }
        if (c == '~') { i++; return ~unary(); }
        if (c == '!') { i++; return !unary(); }
        if (c == '(') {
            i++;
            int32_t v = comma();
            sp();
            if (i >= s.size() || s[i] != ')') { err = true; return 0; }
            i++;
            return v;
        }
        size_t b = i;
        while (i < s.size() && idc(s[i])) i++;
        if (b == i) { err = true; return 0; }
        ws t = s.substr(b, i - b);
        if (t[0] >= '0' && t[0] <= '9') {
            std::string u = to_u8(t);
            char *e; long long x = strtoll(u.c_str(), &e, 0);
            if (*e) { err = true; return 0; }
            return (int32_t)x;
        }
        return val_of(env(t));
    }
};

int b_set(const ws &rest, const IO &io, bool batch)
{
    ws a = trim(rest);
    if (istarts(a, u"/a") && (a.size() == 2 || is_sp(a[2]))) {
        Arith ar;
        ar.s = trim(a.substr(2));
        if (ar.s.empty()) return syntax_error(io);
        int32_t v = ar.comma();
        ar.sp();
        if (ar.div0) { fail(io, u"Divide by zero error.\n"); return 1073750993; }
        if (ar.err || ar.i < ar.s.size()) { fail(io, u"Missing operand.\n"); return 1073750988; }
        if (!batch) say(io, (v < 0 ? ws(u"-") : ws()) + num((unsigned)(v < 0 ? -(int64_t)v : v)));
        return 0;
    }
    if (istarts(a, u"/p") && (a.size() == 2 || is_sp(a[2]))) {
        ws x = ltrim(rest);
        x = ltrim(x.substr(2));
        if (!x.empty() && x[0] == '"') { size_t e = x.find_last_of(u'"'); x = e > 0 ? x.substr(1, e - 1) : x.substr(1); }
        size_t eq = x.find(u'=');
        if (eq == ws::npos) return syntax_error(io);
        say(io, x.substr(eq + 1));
        ws line;
        DWORD m;
        const bool console = GetConsoleMode_()(io.in, &m);
        bool ok;
        while (!(ok = read_line(io.in, line, true)) && pending() && console && can_answer()) take();   /* (Ctrl+C: it reads on, cmd.batch.set_p) */
        if (!ok || line.empty()) return 1;
        if (eq) setenv_w(x.substr(0, eq), &line);
        return 0;
    }
    if (a.size() >= 2 && a[0] == '/') return syntax_error(io);
    if (a.empty()) {
        std::vector<ws> e = env_snapshot();
        std::sort(e.begin(), e.end(), [](const ws &x, const ws &y) { return lower(x) < lower(y); });
        for (const ws &v : e) if (v[0] != '=') say(io, v + u"\n");
        return 0;
    }
    ws x = rest;
    size_t b = 0;
    while (b < x.size() && is_sp(x[b])) b++;
    x = x.substr(b);
    if (!x.empty() && x[0] == '"') { size_t e = x.find_last_of(u'"'); x = e > 0 ? x.substr(1, e - 1) : x.substr(1); }
    size_t eq = x.find(u'=');
    if (eq == ws::npos) {
        ws pre = lower(x);
        bool any = false;
        std::vector<ws> e = env_snapshot();
        std::sort(e.begin(), e.end(), [](const ws &p, const ws &q) { return lower(p) < lower(q); });
        for (const ws &v : e) if (v[0] != '=' && !lower(v).compare(0, pre.size(), pre)) { say(io, v + u"\n"); any = true; }
        if (!any) { fail(io, u"Environment variable " + x + u" not defined\n"); return 1; }
        return 0;
    }
    if (!eq) return syntax_error(io);
    ws name = x.substr(0, eq), v = x.substr(eq + 1);
    setenv_w(name, v.empty() ? nullptr : &v);
    return 0;
}

int b_cd(const ws &rest, const IO &io)
{
    ws a = trim(rest);
    if (istarts(a, u"/d") && (a.size() == 2 || is_sp(a[2]))) a = trim(a.substr(2));
    a = unquote(a);
    while (!a.empty() && is_sp(a.back())) a.pop_back();
    if (a.size() >= 2 && a[0] == '/') return syntax_error(io);
    if (a.empty()) { say(io, cwd() + u"\n"); return 0; }
    if (a.size() == 2 && a[1] == ':') { say(io, cwd() + u"\n"); return 0; }
    if (!SetCurrentDirectoryW_()(W(a))) { fail(io, u"The system cannot find the path specified.\n"); return 1; }
    return 0;
}

bool mkdirs(const ws &p)
{
    ws f = full_path(p);
    if (CreateDirectoryW_()(W(f), nullptr)) return true;
    if (is_dir(f)) return false;
    size_t bs = f.find_last_of(u'\\');
    if (bs == ws::npos || bs < 3) return false;
    if (!is_dir(f.substr(0, bs)) && !mkdirs(f.substr(0, bs))) return false;
    return CreateDirectoryW_()(W(f), nullptr);
}
int b_md(const ws &rest, const IO &io)
{
    std::vector<ws> a = words(rest);
    if (a.empty()) return syntax_error(io);
    int rc = 0;
    for (const ws &w : a) {
        ws p = unquote(w);
        if (ieq(p, u"nul")) continue;
        if (exists(p)) { fail(io, u"A subdirectory or file " + p + u" already exists.\n"); rc = 1; continue; }
        if (!mkdirs(p)) { fail(io, u"The system cannot find the path specified.\n"); rc = 1; }
    }
    return rc;
}

bool is_regular_unix_file(const ws &p)
{
    std::string u8 = to_u8(p);
    char *u = !u8.empty() ? tt_win_to_unix(u8.c_str()) : nullptr;
    if (!u) return false;
    struct stat st;
    bool reg = !lstat(u, &st) && S_ISREG(st.st_mode);
    free(u);
    return reg;
}

const DWORD TOLD = ~0u;
/* 0, 5, 145 (d is not empty: more in it than could be listed) or TOLD (that, about a folder in d; Windows then says nothing about d and
 * ends with 0: q1440.prog.rmdir_s_q.subfolder_denied_with_a_file). shown: d as it was typed.
 * rd /s: a directory symlink or junction (FILE_ATTRIBUTE_REPARSE_POINT) inside is removed as a link, never entered,
 * so the tree's links cannot lead the delete outside it */
DWORD remove_tree(const ws &d, const ws &shown, const IO &io)
{
    if (tt_host_protected(W(d))) return 5;
    bool ok = true, told_one = false;
    for (const FindData &f : find(d + u"\\*")) {
        if (pending()) return TOLD;
        ws p = d + u"\\" + ws((const char16_t *)f.name);
        if ((f.attr & 0x10) && !(f.attr & 0x400)) {
            const ws ps = shown + p.substr(d.size());
            const DWORD e = remove_tree(p, ps, io);
            if (e == 145) fail(io, ps + u" - " + sys_text(e));
            if (e == 145 || e == TOLD) told_one = true;
            else if (e) ok = false;
        } else if (f.attr & 0x10) {
            ok &= RemoveDirectoryW_()(W(p)) != 0;
        } else if (!DeleteFileW_()(W(p))) {   /* links unlink as-is without clearing the target's read-only bit (review 590 L2, rev-601 L2-R) */
            if ((f.attr & 0x01) && !(f.attr & 0x400) && is_regular_unix_file(p)) {
                SetFileAttributesW_()(W(p), f.attr & ~0x01u);
                if (!DeleteFileW_()(W(p))) { SetFileAttributesW_()(W(p), f.attr); ok = false; }
            } else if (GetLastError_()() == 32) {   /* q1440.used.opened_exclusively.rd /s /q dir */
                fail(io, shown + p.substr(d.size()) + u" - " + sys_text(32));
                told_one = true;
            } else ok = false;
        }
    }
    if (!ok || told_one) return ok ? TOLD : 5;
    DWORD a = attrs(d);
    if (a != ~0u && (a & 0x01)) SetFileAttributesW_()(W(d), a & ~0x01u);
    return RemoveDirectoryW_()(W(d)) ? 0 : GetLastError_()() == 145 ? 145 : 5;
}
int b_rd(const ws &rest, const IO &io)
{
    bool s = false, q = false;
    std::vector<ws> dirs;
    for (const ws &w : words(rest)) {
        if (!w.empty() && w[0] == '/') {
            bool all_sw = true;
            bool ns = s, nq = q;
            for (size_t p = 0; p < w.size(); ) {
                size_t nx = w.find(u'/', p + 1);
                if (nx == ws::npos) nx = w.size();
                ws tok = w.substr(p, nx - p);
                if (sw(tok, u"s")) ns = true;
                else if (sw(tok, u"q")) nq = true;
                else { all_sw = false; break; }
                p = nx;
            }
            if (all_sw) { s = ns; q = nq; continue; }
        }
        if (sw(w, u"s")) s = true;
        else if (sw(w, u"q")) q = true;
        else dirs.push_back(unquote(w));
    }
    if (dirs.empty()) return syntax_error(io);
    int rc = 0;
    for (const ws &a : dirs) {
        /* one full path for every step; nothing but blanks and dots ("%UNSET%", " ", "...") would be the current directory */
        ws d = a == u"." || a == u".." || a.find_first_not_of(u" .") != ws::npos ? full_path(a) : ws();
        DWORD da = d.empty() ? ~0u : attrs(d);
        if (da == ~0u || !(da & 0x10)) {
            if (da != ~0u) { fail(io, u"The directory name is invalid.\n"); rc = 267; }
            else {
                DWORD e = d.empty() ? 2u : GetLastError_()();
                bool path_err = e == 3 || e == 123 || e == 161 || (a.size() >= 2 && a[1] == ':' && !((a[0] | 0x20) >= 'a' && (a[0] | 0x20) <= 'z'));
                fail(io, path_err ? u"The system cannot find the path specified.\n" : u"The system cannot find the file specified.\n");
                rc = path_err ? 3 : 2;
            }
            continue;
        }
        if (s) {
            if (!q && !confirm(io, a + u", Are you sure (Y/N)? ")) { rc = 1; continue; }
            bool link = attrs(d) & 0x400;   /* rd /s on a directory symlink: the link only, as Windows */
            const ws shown = a.size() > 1 && (a.back() == '\\' || a.back() == '/') ? a.substr(0, a.size() - 1) : a;
            const DWORD e = !link ? remove_tree(d, shown, io) : RemoveDirectoryW_()(W(d)) ? 0 : 5;
            if (e && e != TOLD) { fail(io, sys_text(e)); rc = (int)e; }
        } else if (!RemoveDirectoryW_()(W(d))) {
            DWORD e = GetLastError_()();
            fail(io, e == 145 ? u"The directory is not empty.\n" : u"Access is denied.\n");
            rc = (int)e;
        }
    }
    return rc;
}

/* del: files matching each name (a directory: its files), /s in subdirectories too */
int del_in(const ws &dir, const ws &pat, bool sub, bool force, bool ask, const IO &io, int &deleted)
{
    if ((sub || pat.find_first_not_of(u"*?.") == ws::npos) && tt_host_protected(W(dir))) { fail(io, u"Access is denied - " + dir + u"\n"); return 0; }
    DWORD broke;
    for (const FindData &f : find(dir + pat, &broke)) {
        if (pending()) return 0;
        if (f.attr & 0x10) continue;
        ws p = dir + ws((const char16_t *)f.name);
        if (ask && !confirm(io, p + u", Delete (Y/N)? ")) continue;
        if ((f.attr & 0x01) && !force) { fail(io, p + u"\n" + sys_text(5)); continue; }   /* q1440.ro.del * */
        BOOL gone = DeleteFileW_()(W(p));
        const DWORD e = gone ? 0 : GetLastError_()();
        if (!gone && (f.attr & 0x01) && !(f.attr & 0x400) && is_regular_unix_file(p)) {
            SetFileAttributesW_()(W(p), f.attr & ~0x01u);
            gone = DeleteFileW_()(W(p));
            if (!gone) SetFileAttributesW_()(W(p), f.attr);
        }
        if (gone) { deleted++; if (sub) say(io, u"Deleted file - " + p + u"\n"); }   /* (with /q too: q1440.prog.del_s_q.*) */
        else if (e == 32) fail(io, p + u"\n" + sys_text(e));
        else fail(io, u"Access is denied - " + p + u"\n");
    }
    if (broke && broke != 5) fail(io, dir + pat + u"\n" + sys_text(broke));   /* 5: nothing is said (q1440.prog.del_s_q.subfolder_denied_with_a_file) */
    if (sub)
        for (const FindData &f : find(dir + u"*"))
            if (!pending() && (f.attr & 0x10) && !(f.attr & 0x400)) del_in(dir + ws((const char16_t *)f.name) + u"\\", pat, true, force, ask, io, deleted);   /* links: not entered */
    return 0;
}
int b_del(const ws &rest, const IO &io)
{
    bool s = false, q = false, f = false, ask = false;
    std::vector<ws> names;
    for (const ws &w : words(rest)) {
        if (sw(w, u"s")) s = true;
        else if (sw(w, u"q")) q = true;
        else if (sw(w, u"f")) f = true;
        else if (sw(w, u"p")) ask = true;
        else if (w.size() > 1 && w[0] == '/' && lc(w[1]) == 'a') {}
        else names.push_back(unquote(w));
    }
    if (names.empty()) return syntax_error(io);
    int rc = 0, deleted = 0;
    for (ws n : names) {
        if (n != u"." && n != u".." && n.find_first_not_of(u" .") == ws::npos) { fail(io, u"Could Not Find " + n + u"\n"); continue; }   /* not the current directory */
        ws full = full_path(n), dir, pat;
        if (is_dir(full)) { dir = full.back() == '\\' ? full : full + u"\\"; pat = u"*"; }
        else { dir = dir_of(full); pat = full.substr(dir.size()); }
        if (!dir.empty() && !is_dir(dir)) { fail(io, pat.empty() ? u"The system cannot find the file specified.\n" : u"The system cannot find the path specified.\n"); rc = 1; continue; }
        if ((pat == u"*" || pat == u"*.*") && !q && !confirm(io, dir + pat + u", Are you sure (Y/N)? ")) { rc = 1; continue; }
        del_in(dir, pat, s, f, ask, io, deleted);
        if (!deleted && find(dir + pat).empty()) fail(io, u"Could Not Find " + dir + pat + u"\n");
    }
    return rc;
}

bool write_all(HANDLE h, const std::string &data)
{
    size_t off = 0;
    while (off < data.size()) {
        DWORD chunk = (DWORD)std::min<size_t>(data.size() - off, 0x40000000u), wrote = 0;
        if (!tt_file_write_host(h, data.data() + off, chunk, &wrote, nullptr) || !wrote) return false;
        off += wrote;
    }
    return true;
}

/* what was written is kept (asked before the close, which tells nobody). False: the last error */
bool kept(HANDLE h)
{
    const DWORD e = tt_handle_close_error(h);
    if (e) tt_set_last_error(e);
    return !e;
}

/* the whole file into data; 0, or why it is not whole (bug: a read error was taken for the end of the file) */
DWORD read_all(const ws &path, std::string &data)
{
    HANDLE h = CreateFileW_()(W(path), 0x80000000, 3, nullptr, 3, 0, nullptr);
    if (h == BAD) return GetLastError_()();
    char buf[2048]; DWORD n = 0, e = 0;
    for (;;) {
        if (!read_in(h, buf, sizeof buf, &n)) { e = GetLastError_()(); break; }
        if (!n) break;
        data.append(buf, n);
    }
    CloseHandle_()(h);
    return e == 109 /* ERROR_BROKEN_PIPE: the end of a pipe */ || e == 38 /* ERROR_HANDLE_EOF */ ? 0 : e;
}

int b_copy(const ws &rest, const IO &io, bool batch, bool move)
{
    DWORD cm;
    /* NCI-1: non-console stdin (pipe/NUL) overwrites without prompting unless /-y is given (Win11 run24 sweep370) */
    bool yes = batch || !GetConsoleMode_()(io.in, &cm);
    if (env(u"COPYCMD").size() && ieq(trim(env(u"COPYCMD")), u"/y")) yes = true;
    /* Per-source /a or /b flag tracking (Windows copy: default ASCII for +, binary for single file) */
    struct CopyTok { ws text; int mode; }; /* mode: 0=default, 1=ascii(/a), 2=binary(/b) */
    std::vector<CopyTok> toks;
    int cur_mode = 0, pre_mode = 0;
    for (const ws &w : words(rest)) {
        if (sw(w, u"y")) yes = true;
        else if (sw(w, u"-y")) yes = false;
        else if (!move && sw(w, u"a")) { cur_mode = 1; if (toks.empty()) pre_mode = 1; else toks.back().mode = 1; }
        else if (!move && sw(w, u"b")) { cur_mode = 2; if (toks.empty()) pre_mode = 2; else toks.back().mode = 2; }
        else if (!move && (sw(w, u"v") || sw(w, u"z") || sw(w, u"l") || sw(w, u"d") || sw(w, u"n"))) {}
        else toks.push_back({ w, cur_mode });
    }
    if (toks.empty()) return syntax_error(io);
    /* sources joined with + (copy a+b c), the last group is the destination */
    std::vector<std::vector<CopyTok>> groups;
    bool join_next = false;
    for (const CopyTok &t : toks) {
        ws w = t.text;
        bool starts_plus = !w.empty() && w[0] == '+';
        bool ends_plus = !w.empty() && w.back() == '+';
        if (join_next || starts_plus) {
            if (groups.empty()) groups.emplace_back();
            groups.back().push_back(t);
        } else {
            groups.emplace_back();
            groups.back().push_back(t);
        }
        join_next = ends_plus;
    }
    ws dest;
    int dest_mode = cur_mode;
    if (groups.size() > 1) {
        if (groups.back().size() != 1) return syntax_error(io);
        dest = unquote(groups.back()[0].text);
        if (groups.back()[0].mode) dest_mode = groups.back()[0].mode;
        groups.pop_back();
    }
    if (groups.size() != 1) return syntax_error(io);
    struct CopySrc { ws path; int mode; ws shown = {}; };   /* shown: a name out of a list, with the folder as it was typed */
    std::vector<CopySrc> srcs;
    for (const CopyTok &t : groups[0]) {
        for (size_t b = 0; b <= t.text.size(); ) {
            size_t e = t.text.find(u'+', b);
            if (e == ws::npos) e = t.text.size();
            ws part = unquote(t.text.substr(b, e - b));
            if (!part.empty()) srcs.push_back({ part, t.mode ? t.mode : pre_mode });
            b = e + 1;
        }
    }
    if (srcs.empty()) return syntax_error(io);
    if (move && srcs.size() > 1) return syntax_error(io);
    if (dest.empty()) dest = u".";
    ws dfull = full_path(dest);
    bool ddir = is_dir(dfull);
    DWORD broke = 0;   /* the error a list ended with */
    std::vector<CopySrc> files;
    bool missing_src = false;
    for (const CopySrc &s : srcs) {
        if (!move && ieq(s.path, u"nul")) { files.push_back({ u"NUL", s.mode }); continue; }
        ws full = full_path(s.path);
        if (move && !has_wild(full) && is_dir(full)) { files.push_back({ full, s.mode }); continue; }
        if (has_wild(full) || is_dir(full)) {
            ws dir = is_dir(full) ? full + u"\\" : dir_of(full), pat = is_dir(full) ? ws(u"*") : full.substr(dir_of(full).size());
            if (move && pat.find_first_not_of(u"*?.") == ws::npos && tt_host_protected(W(dir))) { fail(io, u"Access is denied.\n"); return 1; }
            const ws typed = !is_dir(full) ? dir_of(s.path) : s.path.back() == '\\' ? s.path : s.path + u"\\";
            DWORD e;
            for (const FindData &f : find(dir + pat, &e)) if (!(f.attr & 0x10) || move) files.push_back({ dir + ws((const char16_t *)f.name), s.mode, typed + ws((const char16_t *)f.name) });
            if (e) broke = e;
            if (files.empty() && !move && srcs.size() == 1) say(io, typed + pat + u" \n");   /* q1440.prog.copy.top_folder_denied_* */
        } else if (exists(full)) files.push_back({ full, s.mode });
        else missing_src = true;
    }
    /* several files to one name are joined there (q1440.prog.copy.nothing_denied; bug: each replaced the one before) */
    const bool one_name = files.size() > 1 && !ddir;
    const bool concat = !move && (srcs.size() > 1 || one_name);
    if (files.empty() || missing_src || (broke && concat)) {
        fail(io, sys_text(broke ? broke : 2));
        say(io, move ? u"        0 file(s) moved.\n" : u"        0 file(s) copied.\n");
        return 1;
    }
    if (!move && ieq(dest, u"nul")) {
        say(io, u"        " + num(srcs.size() > 1 ? 1 : files.size()) + u" file(s) copied.\n");
        return 0;
    }
    if (move && one_name) { fail(io, u"Cannot move multiple files to a single file.\n"); return 1; }   /* (bug: only the last one was left) */
    unsigned done = 0;
    if (concat) {   /* concatenation */
        if (ddir) {
            size_t bs = files[0].path.find_last_of(u'\\');
            ws base = bs == ws::npos ? files[0].path : files[0].path.substr(bs + 1);
            dfull = dfull + (dfull.back() == '\\' ? u"" : u"\\") + base;
        }
        if (exists(dfull) && !yes && !ieq(files[0].path, dfull)) {
            say(io, u"Overwrite " + dfull + u"? (Yes/No/All): ");
            ws line;
            if (!read_line(io.in, line)) { say(io, u"\n"); say(io, u"        0 file(s) copied.\n"); return 1; }
            line = trim(line);
            if (line.empty() || (lc(line[0]) != 'y' && lc(line[0]) != 'a')) { say(io, u"        0 file(s) copied.\n"); return 1; }
        }
        std::string data;
        for (size_t k = 0; k < files.size(); k++) {
            /* Windows truncates dest when copying a+b into b, so dest as a non-first source contributes nothing */
            if (k > 0 && ieq(files[k].path, dfull)) continue;
            if (ieq(files[k].path, u"nul")) continue;
            bool ascii = files[k].mode != 2; /* default for + is ASCII (/a) */
            if (!files[k].shown.empty()) say(io, files[k].shown + u"\n");
            std::string chunk;
            if (const DWORD e = read_all(files[k].path, chunk)) { if (pending()) return 1; fail(io, sys_text(e)); say(io, u"        0 file(s) copied.\n"); return 1; }
            if (ascii) { size_t z = chunk.find('\x1a'); if (z != std::string::npos) chunk.resize(z); }
            data.append(chunk);
        }
        if (dest_mode != 2) data.push_back('\x1a'); /* ASCII destination appends Ctrl-Z */
        /* a+b to a: a is not emptied first, a full disk would leave nothing of it */
        const bool onto_first = ieq(files[0].path, dfull);
        HANDLE h = CreateFileW_()(W(dfull), 0x40000000, 1, nullptr, onto_first ? 4 /* OPEN_ALWAYS */ : 2, 0x80, nullptr);
        const DWORD e = h != BAD && write_all(h, data) && (!onto_first || SetEndOfFile_()(h)) && kept(h) ? 0 : why();   /* (a device has no end to set) */
        if (h != BAD) CloseHandle_()(h);
        if (e) { fail(io, sys_text(e)); say(io, u"        0 file(s) copied.\n"); return 1; }
        say(io, u"        1 file(s) copied.\n");
        return 0;
    }
    int rc = 0;
    bool all = yes;
    for (const CopySrc &fs : files) {
        if (pending()) return 1;
        const ws &f = fs.path;
        ws target = ddir ? dfull + (dfull.back() == '\\' ? u"" : u"\\") + f.substr(f.find_last_of(u'\\') + 1) : dfull;
        if (!ieq(f, u"nul") && ieq(full_path(target), f)) {
            if (move && !is_dir(f)) { done++; continue; }
            fail(io, u"The file cannot be copied onto itself.\n");
            rc = 1;
            continue;
        }
        if (move && is_dir(f) && ieq(dfull, f)) { fail(io, u"Access is denied.\n"); rc = 1; continue; }
        if (exists(target) && !all) {
            say(io, u"Overwrite " + target + u"? (Yes/No/All): ");
            ws line;
            if (!read_line(io.in, line)) { say(io, u"\n"); rc = 1; continue; }
            line = trim(line);
            if (line.empty() || (lc(line[0]) != 'y' && lc(line[0]) != 'a')) { rc = 1; continue; }
            if (lc(line[0]) == 'a') all = true;
        }
        BOOL ok;
        DWORD e = 0;
        if (!move && ieq(f, u"nul")) {
            HANDLE h = CreateFileW_()(W(target), 0x40000000, 1, nullptr, 2, 0x80, nullptr);
            ok = h != BAD;
            if (ok) CloseHandle_()(h);
        } else if (!move && (fs.mode == 1 || dest_mode == 1)) {
            std::string data;
            e = read_all(f, data);
            ok = FALSE;
            if (!e) {
                if (fs.mode == 1) { size_t z = data.find('\x1a'); if (z != std::string::npos) data.resize(z); }
                if (dest_mode == 1) data.push_back('\x1a');
                HANDLE hd = CreateFileW_()(W(target), 0x40000000, 1, nullptr, 2, 0x80, nullptr);
                ok = hd != BAD && write_all(hd, data) && kept(hd);
                if (!ok) e = why();
                if (hd != BAD) CloseHandle_()(hd);
            }
        } else {
            ok = move ? MoveFileExW_()(W(f), W(target), 3 /* REPLACE_EXISTING | COPY_ALLOWED */) : CopyFileExW_()(W(f), W(target), nullptr, nullptr, &events, 0);
        }
        if (!ok && !e) e = why();
        if (ok) { done++; if (!move && !fs.shown.empty()) say(io, fs.shown + u"\n"); }
        else if (pending()) return 1;
        else { fail(io, sys_text(e)); rc = 1; }
    }
    if (broke) { fail(io, sys_text(broke)); rc = 1; }   /* what was seen went; there is more */
    say(io, u"        " + num(done) + (move ? u" file(s) moved.\n" : u" file(s) copied.\n"));
    return rc;
}

int b_ren(const ws &rest, const IO &io)
{
    std::vector<ws> a = words(rest);
    if (a.size() != 2) return syntax_error(io);
    ws from = full_path(unquote(a[0])), to = unquote(a[1]);
    if (to.find_first_of(u"\\:") != ws::npos) return syntax_error(io);
    DWORD broke;
    std::vector<FindData> m = find(from, &broke);
    if (m.empty()) { fail(io, sys_text(broke ? broke : 2)); return 1; }
    int rc = 0;
    for (const FindData &f : m) {
        ws src = dir_of(from) + ws((const char16_t *)f.name), dst = dir_of(from) + to;
        if (has_wild(to)) {   /* *.ext: the source name with the new extension */
            ws n((const char16_t *)f.name);
            size_t dot = n.find_last_of(u'.');
            ws base = dot == ws::npos ? n : n.substr(0, dot);
            if (to.size() > 1 && to[0] == '*' && to[1] == '.') dst = dir_of(from) + base + to.substr(1);
            else { rc = 1; continue; }
        }
        if (exists(dst)) { fail(io, u"A duplicate file name exists, or the file cannot be found.\n"); rc = 1; continue; }
        if (!MoveFileExW_()(W(src), W(dst), 0)) { fail(io, sys_text(GetLastError_()())); rc = 1; }
    }
    if (broke) { fail(io, sys_text(broke)); rc = 1; }
    return rc;
}

/* a junction as Windows' mklink makes one: a new directory that FSCTL_SET_REPARSE_POINT turns into an
 * IO_REPARSE_TAG_MOUNT_POINT (bug: it was a directory symlink, so the tag Go's os tests check was IO_REPARSE_TAG_SYMLINK) */
DWORD make_junction(const ws &link, const ws &full)   /* 0, or the error */
{
    if (!CreateDirectoryW_()(W(link), nullptr)) return GetLastError_()();
    ws target = full.compare(0, 4, u"\\\\?\\") == 0 ? full.substr(4) : full;   /* \\?\C:\x: \??\C:\x, never \??\\\?\C:\x */
    ws sub = u"\\??\\" + target;
    size_t sl = sub.size() * 2, pl = target.size() * 2, data = 8 + sl + 2 + pl + 2;
    HANDLE h = data <= 0xFFFF ? CreateFileW_()(W(link), 0x40000000 /* GENERIC_WRITE */, 0, nullptr, 3 /* OPEN_EXISTING */,
                                               0x02200000 /* FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS */, nullptr)
                                : INVALID_HANDLE_VALUE;
    DWORD e = h == INVALID_HANDLE_VALUE ? (data > 0xFFFF ? 4392u /* ERROR_INVALID_REPARSE_DATA */ : GetLastError_()()) : 0;
    if (!e) {
        size_t rdb_sz = 8 + data;
        uint8_t *b = static_cast<uint8_t *>(tt_heap_alloc(rdb_sz, true));
        tt::GuestScratch<DWORD> got;
        if (!b || !got.ptr) {
            if (b) tt_heap_free(b);
            e = 8u /* ERROR_NOT_ENOUGH_MEMORY */;
        } else {
            /* REPARSE_DATA_BUFFER: SubstituteName, then PrintName, each NUL-terminated; staged < 2 GiB for non-LAA i386 */
            uint32_t tag = 0xA0000003u; uint16_t v[6] = { (uint16_t)data, 0, 0, (uint16_t)sl, (uint16_t)(sl + 2), (uint16_t)pl };
            memcpy(b, &tag, 4); memcpy(b + 4, v, sizeof v);
            memcpy(b + 16, sub.data(), sl); memcpy(b + 16 + sl + 2, target.data(), pl);
            if (!DeviceIoControl_()(h, 0x900A4 /* FSCTL_SET_REPARSE_POINT */, b, (DWORD)rdb_sz, nullptr, 0, got.ptr, nullptr)) e = GetLastError_()();
            tt_heap_free(b);
        }
        CloseHandle_()(h);
    }
    if (e) RemoveDirectoryW_()(W(link));
    return e;
}
/* mklink [/D | /H | /J] link target: a symbolic link (/D: to a directory), a hard link, or a junction, whose target
 * is always a full path (bug: "not supported", Go's os tests make their junctions this way) */
int b_mklink(const ws &rest, const IO &io)
{
    std::vector<ws> ops;
    char16_t kind = 0;
    for (const ws &w : words(rest)) {
        ws a = unquote(w);
        if (a == u"/?") {
            say(io, u"Creates a symbolic link.\n\nMKLINK [[/D] | [/H] | [/J]] Link Target\n\n"
                    u"        /D      Creates a directory symbolic link.  Default is a file\n"
                    u"                symbolic link.\n"
                    u"        /H      Creates a hard link instead of a symbolic link.\n"
                    u"        /J      Creates a Directory Junction.\n"
                    u"        Link    Specifies the new symbolic link name.\n"
                    u"        Target  Specifies the path (relative or absolute) that the new link\n"
                    u"                refers to.\n");
            return 0;
        }
        if (a.size() == 2 && a[0] == '/') {
            char16_t k = a[1] >= 'a' && a[1] <= 'z' ? (char16_t)(a[1] - 32) : a[1];
            if ((k != 'D' && k != 'H' && k != 'J') || kind) return syntax_error(io);
            kind = k;
        } else ops.push_back(a);
    }
    if (ops.size() != 2) return syntax_error(io);
    const ws &link = ops[0];
    ws target = kind == 'J' ? full_path(ops[1]) : ops[1];
    DWORD je = 0;
    bool ok = kind == 'H' ? CreateHardLinkW_()(W(link), W(target), nullptr) != 0
            : kind == 'J' ? !(je = make_junction(link, target))
                          : CreateSymbolicLinkW_()(W(link), W(target), (kind == 'D' ? 1u : 0u) | 2u /* ALLOW_UNPRIVILEGED_CREATE */) != 0;
    if (!ok) {
        DWORD e = je ? je : GetLastError_()();
        fail(io, e == 183 || e == 80 ? u"Cannot create a file when that file already exists.\n" : e == 3 ? u"The system cannot find the path specified.\n"
                 : e == 2 ? u"The system cannot find the file specified.\n" : u"Access is denied.\n");
        return 1;
    }
    say(io, (kind == 'H' ? ws(u"Hardlink") : kind == 'J' ? ws(u"Junction") : ws(u"symbolic link")) + u" created for " + link + u" <<===>> " + target + u"\n");
    return 0;
}

int b_type(const ws &rest, const IO &io)
{
    std::vector<ws> a = words(rest);
    if (a.empty()) return syntax_error(io);
    int rc = 0;
    for (const ws &w : a) {
        ws p = unquote(w);
        std::vector<ws> files;
        DWORD broke = 0;
        if (has_wild(p)) { for (const FindData &f : find(p, &broke)) if (!(f.attr & 0x10)) files.push_back(dir_of(p) + ws((const char16_t *)f.name)); }
        else files.push_back(p);
        if (files.empty()) { fail(io, sys_text(broke ? broke : 2)); rc = 1; continue; }
        for (const ws &f : files) {
            std::string data;
            const DWORD e = read_all(f, data);
            if (pending()) return 1;
            if (e && data.empty()) {
                fail(io, sys_text(e == 3 ? 2 : e));
                rc = 1;
                if (e == 3) return 1;   /* ERROR_PATH_NOT_FOUND stops remaining type args on Windows */
                continue;
            }
            if (a.size() > 1 || files.size() > 1) fail(io, u"\n" + f + u"\n\n\n");
            if (data.size() >= 2 && (uint8_t)data[0] == 0xFF && (uint8_t)data[1] == 0xFE)
                note(write_to(io.out, ws((const char16_t *)(data.data() + 2), (data.size() - 2) / 2), true));
            else if (io.out && io.out != BAD) {
                bool ok = true;
                for (size_t at = 0; ok && at < data.size() && !pending(); at += 1 << 20) note(ok = write_all(io.out, data.substr(at, 1 << 20)));
            }
            if (e) { fail(io, sys_text(e)); rc = 1; }
        }
        if (broke) { fail(io, sys_text(broke)); rc = 1; }
    }
    return rc;
}

CLI_API(kernel32, GetVolumeInformationW, BOOL, (const WCHAR *, WCHAR *, DWORD, DWORD *, DWORD *, DWORD *, WCHAR *, DWORD))
CLI_API(kernel32, GetDiskFreeSpaceExW, BOOL, (const WCHAR *, ULONGLONG *, ULONGLONG *, ULONGLONG *))
CLI_API(kernel32, FileTimeToLocalFileTime, BOOL, (const DWORD *, DWORD *))
CLI_API(kernel32, FileTimeToSystemTime, BOOL, (const DWORD *, SysTime *))

/* 1234567 -> "1,234,567" right-aligned in width */
ws commas(unsigned long long v, size_t width)
{
    ws d = num(v), r;
    for (size_t k = 0; k < d.size(); k++) { if (k && (d.size() - k) % 3 == 0) r += u','; r += d[k]; }
    return r.size() < width ? ws(width - r.size(), u' ') + r : r;
}
/* a listing line, as Windows' dir (en-US): "12/17/2026  07:31 PM    <DIR>          name" */
ws dir_line(const FindData &f)
{
    DWORD lt[2] = {};
    SysTime t = {};
    FileTimeToLocalFileTime_()(&f.t[4], lt);   /* ftLastWriteTime */
    FileTimeToSystemTime_()(lt, &t);
    char b[48];
    snprintf(b, sizeof b, "%02u/%02u/%04u  %02u:%02u %s", t.mon, t.d, t.y, t.h % 12 ? t.h % 12 : 12, t.min, t.h < 12 ? "AM" : "PM");
    ws size = f.attr & 0x10 ? ws(u"    <DIR>         ") : commas((unsigned long long)f.size_hi << 32 | f.size_lo, 18);
    return ws(b, b + strlen(b)) + size + u" " + ws((const char16_t *)f.name) + u"\n";
}

int b_dir(const ws &rest, const IO &io)
{
    bool bare = false, sub = false;
    DWORD req_attr = 0, forbid_attr = 0x06u;   /* default: hide H (0x02) and S (0x04) */
    ws order_spec;
    bool has_order = false;
    std::vector<ws> pats;
    std::vector<ws> all_words = words(env(u"DIRCMD"));
    for (ws &w : words(rest)) all_words.push_back(std::move(w));
    for (const ws &w : all_words) {
        if (w == u"/?") {
            say(io, u"Displays a list of files and subdirectories in a directory.\n\nDIR [drive:][path][filename] [/A[[:]attributes]] [/B] [/O[[:]sortorder]] [/S]\n");
            return 1;
        }
        if (sw(w, u"b")) bare = true;
        else if (sw(w, u"s")) sub = true;
        else if (w.size() > 1 && w[0] == '/' && lc(w[1]) == 'a') {
            ws v = lower(w.substr(2));
            if (!v.empty() && v[0] == ':') v.erase(0, 1);
            req_attr = 0; forbid_attr = 0;
            bool neg = false;
            for (char16_t ch : v) {
                if (ch == '-') { neg = true; continue; }
                DWORD bit = ch == 'd' ? 0x10u : ch == 'r' ? 0x01u : ch == 'h' ? 0x02u : ch == 's' ? 0x04u : ch == 'a' ? 0x20u : 0u;
                if (bit) { if (neg) forbid_attr |= bit; else req_attr |= bit; }
                neg = false;
            }
        } else if (w.size() > 1 && w[0] == '/' && lc(w[1]) == 'o') {
            ws v = lower(w.substr(2));
            if (!v.empty() && v[0] == ':') v.erase(0, 1);
            order_spec = v.empty() ? ws(u"gn") : v;
            has_order = true;
        } else if (w.size() > 1 && w[0] == '/') {
            size_t idx = (w.size() > 2 && w[1] == '-') ? 2 : 1;
            char16_t opt = lc(w[idx]);
            if (opt == 'o') { has_order = false; order_spec.clear(); }
            else if (opt == 'w' || opt == 'l' || opt == 'p' || opt == 'q' ||
                     opt == 'r' || opt == 't' || opt == 'n' || opt == 'x' || opt == 'c' ||
                     opt == 'd' || opt == '4' || (idx == 2 && (opt == 'b' || opt == 's' || opt == 'a'))) {
                /* accepted no-op / display option */
            } else {
                fail(io, u"Invalid switch - \"" + w.substr(1) + u"\".\n");
                return 1;
            }
        } else pats.push_back(unquote(w));
    }
    if (pats.empty()) pats.push_back(u"*");
    bool any = false, header = bare;
    unsigned long long files = 0, bytes = 0, dirs = 0;
    DWORD broke = 0;
    ws last_dir;
    for (ws p : pats) {
        ws full = full_path(p);
        if (is_dir(full)) full += full.back() == '\\' ? u"*" : u"\\*";
        ws dir = dir_of(full), pat = full.substr(dir.size());
        if (!header) {
            header = true;
            ws root = dir.substr(0, 3), label(261, u'\0');
            DWORD serial = 0;
            bool vol = GetVolumeInformationW_()(W(root), (WCHAR *)&label[0], 261, &serial, nullptr, nullptr, nullptr, 0);
            label.resize(std::char_traits<char16_t>::length(label.c_str()));
            say(io, u" Volume in drive " + root.substr(0, 1) + (label.empty() ? ws(u" has no label.\n") : u" is " + label + u"\n"));
            char b[48];
            snprintf(b, sizeof b, " Volume Serial Number is %04X-%04X\n", (unsigned)(serial >> 16), (unsigned)(serial & 0xFFFF));
            if (vol) say(io, ws(b, b + strlen(b)));
        }
        std::vector<ws> todo{ dir };
        while (!todo.empty()) {
            if (pending()) return 1;
            ws d = todo.back(); todo.pop_back();
            unsigned long long df = 0, db = 0;
            bool shown = false;
            std::vector<FindData> entries;
            FindData f;
            HANDLE h = has_wild(pat) && list_denied(d) ? BAD : FindFirstFileW_()(W(d + pat), &f);
            for (bool more = h != BAD; more; more = FindNextFileW_()(h, &f)) {
                ws n((const char16_t *)f.name);
                bool dots = n == u"." || n == u"..";
                if (((f.attr & req_attr) != req_attr) || (f.attr & forbid_attr) || n.find('\\') != ws::npos) continue;
                if (!dots && (n.back() == '.' || n.back() == ' ')) continue;   /* a host name no Win32 path reaches (find) */
                if (bare && dots) continue;
                entries.push_back(f);
            }
            if (const DWORD e = GetLastError_()(); tt_find_broke_off(e) && e != 5 /* left out without a word: q1440.prog.dir_s_b.* */) broke = e;
            if (h != BAD) FindClose_()(h);
            ws sort_by = has_order ? order_spec : ws(u"n");
            auto ext_of = [](const ws &nm) -> ws { size_t dot = nm.find_last_of(u'.'); return dot == ws::npos ? ws() : lower(nm.substr(dot + 1)); };
            std::stable_sort(entries.begin(), entries.end(), [&](const FindData &a, const FindData &b) {
                ws na = lower(ws((const char16_t *)a.name)), nb = lower(ws((const char16_t *)b.name));
                bool rev = false;
                for (char16_t ch : sort_by) {
                    if (ch == '-') { rev = true; continue; }
                    int cmp = 0;
                    if (ch == 'g') { bool da = (a.attr & 0x10) != 0, db2 = (b.attr & 0x10) != 0; cmp = (da == db2) ? 0 : (da ? -1 : 1); }
                    else if (ch == 'n') cmp = na < nb ? -1 : na > nb ? 1 : 0;
                    else if (ch == 'e') { ws ea = ext_of(na), eb = ext_of(nb); cmp = ea < eb ? -1 : ea > eb ? 1 : 0; }
                    else if (ch == 's') { uint64_t sa = ((uint64_t)a.size_hi << 32) | a.size_lo, sb = ((uint64_t)b.size_hi << 32) | b.size_lo; cmp = sa < sb ? -1 : sa > sb ? 1 : 0; }
                    else if (ch == 'd') { uint64_t ta = ((uint64_t)a.t[5] << 32) | a.t[4], tb = ((uint64_t)b.t[5] << 32) | b.t[4]; cmp = ta < tb ? -1 : ta > tb ? 1 : 0; }
                    if (cmp) return rev ? (cmp > 0) : (cmp < 0);
                    rev = false;
                }
                return na < nb;
            });
            for (const FindData &e : entries) {
                if (pending()) return 1;
                ws n((const char16_t *)e.name);
                bool isd = e.attr & 0x10;
                any = true;
                if (bare) { say(io, (sub ? d : ws()) + n + u"\n"); continue; }
                if (!shown) { say(io, u"\n Directory of " + (d.size() > 3 ? d.substr(0, d.size() - 1) : d) + u"\n\n"); shown = true; }
                say(io, dir_line(e));
                if (isd) dirs++;
                else { df++; db += (unsigned long long)e.size_hi << 32 | e.size_lo; }
            }
            if (shown) {
                say(io, commas(df, 16) + u" File(s)" + commas(db, 15) + u" bytes\n");
                files += df; bytes += db; last_dir = d;
            }
            if (!sub) continue;
            std::vector<FindData> kids = find(d + u"*");   /* depth first, in the folder's order */
            for (auto g = kids.rbegin(); g != kids.rend(); ++g) if ((g->attr & 0x10) && !(g->attr & 0x400)) todo.push_back(d + ws((const char16_t *)g->name) + u"\\");
        }
    }
    if (broke) { fail(io, sys_text(broke)); return 1; }
    if (!any) { fail(io, u"File Not Found\n"); return 1; }
    if (!bare) {
        ULONGLONG avail = 0;
        GetDiskFreeSpaceExW_()(W(last_dir), &avail, nullptr, nullptr);
        if (sub) say(io, u"\n     Total Files Listed:\n" + commas(files, 16) + u" File(s)" + commas(bytes, 15) + u" bytes\n");
        say(io, commas(dirs, 16) + u" Dir(s)" + commas(avail, 16) + u" bytes free\n");
    }
    return 0;
}

int b_start(const ws &rest, const IO &io)
{
    std::vector<ws> a = words(rest);
    size_t k = 0;
    if (k < a.size() && !a[k].empty() && a[k][0] == '"') k++;   /* the title */
    bool wait = false, same_con = false;
    ws dir;
    for (; k < a.size() && a[k].size() > 1 && a[k][0] == '/'; k++) {
        ws s = lower(a[k]);
        if (s == u"/wait" || s == u"/w") wait = true;
        else if (s == u"/b") same_con = true;
        else if (s == u"/d") { if (++k < a.size()) dir = unquote(a[k]); }
        else if (s.size() > 2 && s[1] == 'd') dir = unquote(a[k].substr(2));
        else if (s == u"/affinity" || s == u"/node" || s == u"/machine") k++;
        else if (s == u"/i" || s == u"/min" || s == u"/max" || s == u"/separate" || s == u"/shared" ||
                 s == u"/low" || s == u"/normal" || s == u"/high" || s == u"/realtime" ||
                 s == u"/abovenormal" || s == u"/belownormal") {}
        else { fail(io, u"Invalid switch - \"" + a[k].substr(1) + u"\".\n"); return 1; }
    }
    if (k >= a.size()) { fail(io, u"start: an interactive command window is not available.\n"); return 1; }
    ws prog = unquote(a[k]), params;
    for (size_t m = k + 1; m < a.size(); m++) params += (m > k + 1 ? u" " : u"") + a[m];
    ws found = find_program(prog);
    if (same_con) {
        ws cl = a[k] + (params.empty() ? ws() : u" " + params);
        HANDLE p = spawn(found.empty() ? nullptr : W(found), cl, io, nullptr, dir.empty() ? nullptr : W(dir));
        if (!p) {
            fail(io, u"The system cannot find the file " + prog + u".\n");
            return 9059;
        }
        if (wait) errorlevel = wait_exit(p);
        else CloseHandle_()(p);
        if (con_out_is_console) set_con_mode(con_out_handle, con_out_orig_mode | CMD_CON_OUT_MODE);
        return 0;
    }
    ShellExecInfo se = {};
    se.cb = sizeof se;
    se.mask = 0x40 | 0x400;   /* SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI */
    ws file = found.empty() ? prog : found;
    se.file = W(file);
    se.params = params.empty() ? nullptr : W(params);
    se.dir = dir.empty() ? nullptr : W(dir);
    se.show = 1;
    if (!ShellExecuteExW_()(&se)) {
        fail(io, u"The system cannot find the file " + prog + u".\n");
        return 9059;
    }
    if (se.process) { if (wait) errorlevel = wait_exit(se.process); else CloseHandle_()(se.process); }
    return 0;
}

int b_chcp(const ws &rest, const IO &io)
{
    ws a = trim(rest);
    if (a.size() >= 2 && a[0] == '/') return syntax_error(io);
    if (a.empty()) { say(io, u"Active code page: " + num(GetConsoleOutputCP_()()) + u"\n"); return 0; }
    std::string u = to_u8(a);
    char *e; unsigned long cp = strtoul(u.c_str(), &e, 10);
    if (*e || !IsValidCodePage_()((UINT)cp)) { fail(io, u"Invalid code page\n"); return 1; }
    SetConsoleOutputCP_()((UINT)cp);
    SetConsoleCP_()((UINT)cp);
    say(io, u"Active code page: " + num(cp) + u"\n");
    return 0;
}

int b_call(const ws &rest, IO io)
{
    size_t b0 = 0;
    while (b0 < rest.size() && is_delim(rest[b0])) b0++;
    ws a = expand_percent(rest.substr(b0), true);
    if (trim(a).empty()) { errorlevel = 0; return 0; }
    if (a[0] == ':') {
        if (ctxs.empty()) { fail(io, u"Invalid attempt to call batch label outside of batch script.\n"); errorlevel = 1; return 1; }
        size_t e = 1;
        while (e < a.size() && !is_delim(a[e])) e++;
        ws label = a.substr(1, e - 1), args = e < a.size() ? a.substr(e) : ws();
        int rc = run_batch(ctxs.back().file, u":" + label, args, io, &label);
        return rc;
    }
    /* Windows cmd: call cannot invoke control-flow keywords (if, for) or open a block '(' */
    size_t k = 0;
    while (k < a.size() && (is_sp(a[k]) || a[k] == '@')) k++;
    if (k < a.size() && a[k] == '(') return 0;
    {
        size_t ke = k;
        while (ke < a.size() && !is_delim(a[ke]) && a[ke] != '(') ke++;
        ws kw = lower(a.substr(k, ke - k));
        if (kw == u"if" || kw == u"for") {
            fail(io, u"'" + a.substr(k, ke - k) + u"' is not recognized as an internal or external command,\noperable program or batch file.\n");
            errorlevel = 1;
            return 1;
        }
    }
    /* call runs the command with a second %-expansion; a batch file returns here */
    in_call++;
    bool prev_dc = call_direct;
    call_direct = true;
    int rc = run_text(a, io, false);
    call_direct = prev_dc;
    in_call--;
    return rc;
}

/* the arguments of a batch file: separated by blanks , ; = outside quotes */
std::vector<ws> batch_args(const ws &s)
{
    std::vector<ws> r;
    ws cur;
    bool q = false, any = false;
    for (char16_t c : s) {
        if (c == '"') q = !q;
        if (!q && is_delim(c)) { if (any) r.push_back(cur); cur.clear(); any = false; continue; }
        cur += c; any = true;
    }
    if (any) r.push_back(cur);
    return r;
}

bool is_cmd_file()
{
    if (ctxs.empty()) return false;
    ws l = lower(ctxs.back().file);
    return l.size() > 4 && !l.compare(l.size() - 4, 4, u".cmd");
}

/* runs a simple command (after its redirections); el_policy: 0=always set errorlevel, 1=set on err or .cmd, 2=never set directly */
int run_simple(ws text, IO io, int &el_policy)
{
    el_policy = 0;
    text = expand_delayed(text);
    size_t b = 0;
    while (b < text.size() && (is_delim(text[b]) || text[b] == '@')) b++;
    text = text.substr(b);
    while (!text.empty() && is_sp(text.back()) && !istarts(text, u"echo") && !istarts(text, u"set") && !istarts(text, u"path") && !istarts(text, u"call")) text.pop_back();
    if (text.empty()) { el_policy = 2; return 0; }
    bool from_call = call_direct;
    call_direct = false;
    if (text.size() >= 2 && text[1] == ':' && (text.size() == 2 || is_delim(text[2]))) {
        if (!((text[0] | 0x20) >= 'a' && (text[0] | 0x20) <= 'z') || !SetCurrentDirectoryW_()(W(text.substr(0, 2) + u"\\"))) {
            fail(io, u"The system cannot find the drive specified.\n");
            return 1;
        }
        if (!from_call) el_policy = 2;
        return 0;
    }
    bool prefer_ext = false;
    if (text[0] != '"') {
        size_t te = 0;
        while (te < text.size() && !is_delim(text[te]) && text[te] != '(') te++;
        ws tok = text.substr(0, te);
        if ((from_call || tok.find(u'.') != ws::npos) && !find_program(tok).empty())
            prefer_ext = true;
    }
    if (text[0] != '"' && !prefer_ext) {
        size_t e = 0;
        while (e < text.size() && !is_sp(text[e]) && text[e] != '/' && text[e] != '.' && text[e] != '\\' && text[e] != '(' &&
               text[e] != '=' && text[e] != ',' && text[e] != ';' && text[e] != '+' && text[e] != ':' && text[e] != '[' && text[e] != ']') e++;
        ws name = lower(text.substr(0, e)), rest = text.substr(e);
        bool batch = !ctxs.empty();
        write_lost = 0;
        if (name == u"echo") { el_policy = 2; return told(io, b_echo(rest, io)); }
        if (name == u"set") { el_policy = 1; return told(io, b_set(rest, io, batch)); }
        if (name == u"cd" || name == u"chdir") return b_cd(rest, io);
        if (name == u"md" || name == u"mkdir") return b_md(rest, io);
        if (name == u"rd" || name == u"rmdir") { el_policy = 2; return b_rd(rest, io); }
        if (name == u"del" || name == u"erase") return b_del(rest, io);
        if (name == u"copy") return b_copy(rest, io, batch, false);
        if (name == u"move") return b_copy(rest, io, batch, true);
        if (name == u"ren" || name == u"rename") return b_ren(rest, io);
        if (name == u"mklink") return b_mklink(rest, io);
        if (name == u"type") return told(io, b_type(rest, io));
        if (name == u"dir") return told(io, b_dir(rest, io));
        if (name == u"start") { el_policy = 2; return b_start(rest, io); }
        if (name == u"chcp") return b_chcp(rest, io);
        if (name == u"call") { el_policy = 2; return b_call(rest, io); }
        if (name == u"ver") {
            ws a = trim(rest);
            if (!a.empty() && a[0] == '/') return syntax_error(io);
            say(io, u"\n" + version_text() + u"\n");
            return 0;
        }
        if (name == u"cls") {
            ws a = trim(rest);
            if (!a.empty() && a[0] == '/') return syntax_error(io);
            el_policy = 2;
            DWORD cm = 0;
            if (!GetConsoleMode_()(io.out, &cm)) say(io, u"\f");
            return 0;
        }
        if (name == u"color") {
            DWORD cm = 0;
            if (!GetConsoleMode_()(io.out, &cm)) return 1;
            return 0;
        }
        if (name == u"verify") {
            ws a = lower(trim(rest));
            if (a.empty()) { say(io, u"VERIFY is off.\n"); return 0; }
            if (a == u"on" || a == u"off") return 0;
            return syntax_error(io);
        }
        if (name == u"break") { el_policy = 2; return 0; }
        if (name == u"title") { el_policy = 2; ws t = trim(rest); SetConsoleTitleW_()(W(t)); return 0; }
        if (name == u"vol") {
            ws a = trim(rest);
            if (!a.empty()) {
                if (a.size() != 2 || a[1] != ':' || !((a[0] | 0x20) >= 'a' && (a[0] | 0x20) <= 'z')) return 1;
                if (!is_dir(a + u"\\")) return 1;
            }
            say(io, u" Volume in drive " + (a.empty() ? cwd().substr(0, 1) : upper(a.substr(0, 1))) + u" has no label.\n");
            return 0;
        }
        if (name == u"pause") {
            tt_console_flush_input(io.in);
            say(io, u"Press any key to continue . . . ");
            char16_t c;
            const bool ok = read_key(io.in, &c);
            caught = pending() && !ctxs.empty();
            say(io, caught ? u"^C\n" : u"\n");   /* (cmd.c.cmd_c.pause: none) */
            return ok || pending() ? 0 : 1;    /* (cmd.batch.pause.n.key) */
        }
        if (name == u"path") {
            el_policy = 1;
            ws a = ltrim(rest);
            if (trim(a).empty()) { bool f; ws p = env(u"PATH", &f); say(io, f ? u"PATH=" + p + u"\n" : ws(u"PATH=(null)\n")); return 0; }
            if (trim(a) == u";") { setenv_w(u"PATH", nullptr); return 0; }
            if (a[0] == '=') a.erase(0, 1);
            setenv_w(u"PATH", &a);
            return 0;
        }
        if (name == u"more" && find_program(u"more").empty()) {
            /* Windows more.com: copies stdin to stdout (+ trailing blank line when redirected);
             * with file args writes to console (CONOUT$), not redirected stdout. */
            std::vector<ws> files;
            for (const ws &w : words(rest)) {
                if (!w.empty() && (w[0] == '/' || w[0] == '+')) continue;
                files.push_back(unquote(w));
            }
            if (files.empty()) {
                char buf[2048];
                DWORD got = 0;
                bool any = false;
                while (io.in && io.in != BAD && read_in(io.in, buf, sizeof buf, &got) && got) {
                    DWORD wr = 0;
                    tt_file_write_host(io.out, buf, got, &wr, nullptr);
                    any = true;
                }
                if (any) {
                    const char nl[] = "\r\n";
                    DWORD wr = 0;
                    tt_file_write_host(io.out, nl, 2, &wr, nullptr);
                }
            }
            return 0;
        }
        if (name == u"choice" && find_program(u"choice").empty()) {
            ws choices = u"YN", msg;
            bool cs = false, hide = false, has_t = false;
            int timeout_s = -1;
            char16_t def_ch = 0;
            std::vector<ws> a = words(rest);
            for (size_t k = 0; k < a.size(); k++) {
                ws uw = unquote(a[k]), lw = lower(uw);
                if (lw == u"/c" || lw == u"/c:") {
                    if (k + 1 >= a.size() || a[k + 1][0] == '/') return 1;
                    choices = unquote(a[++k]);
                } else if (istarts(lw, u"/c:")) choices = uw.substr(3);
                else if (lw == u"/cs") cs = true;
                else if (lw == u"/n") hide = true;
                else if (lw == u"/m") { if (++k >= a.size()) return 1; msg = unquote(a[k]); }
                else if (istarts(lw, u"/m:")) msg = uw.substr(3);
                else if (lw == u"/t") { if (++k >= a.size()) return 1; std::string u = to_u8(unquote(a[k])); timeout_s = (int)strtol(u.c_str(), nullptr, 10); has_t = true; }
                else if (istarts(lw, u"/t:")) { std::string u = to_u8(uw.substr(3)); timeout_s = (int)strtol(u.c_str(), nullptr, 10); has_t = true; }
                else if (lw == u"/d") { if (++k >= a.size()) return 1; ws d = unquote(a[k]); if (!d.empty()) def_ch = d[0]; }
                else if (istarts(lw, u"/d:")) { ws d = uw.substr(3); if (!d.empty()) def_ch = d[0]; }
                else return 1;
            }
            if (choices.empty()) return 1;
            auto match_idx = [&](char16_t ch) -> int {
                for (size_t idx = 0; idx < choices.size(); idx++)
                    if (cs ? (choices[idx] == ch) : (lc(choices[idx]) == lc(ch))) return (int)(idx + 1);
                return 0;
            };
            DWORD cm;
            const bool console = io.in && io.in != BAD && GetConsoleMode_()(io.in, &cm);
            auto prompt = [&] {
                ws pr;
                if (!msg.empty()) pr += msg + u" ";
                if (!hide) {
                    pr += u"[";
                    for (size_t j = 0; j < choices.size(); j++) { if (j) pr += u','; pr += cs ? choices[j] : uc(choices[j]); }
                    pr += u"]?";
                }
                say(io, pr);
            };
            auto emit = [&](char16_t chosen) {
                if (!console) prompt();
                say(io, ws(1, cs ? chosen : uc(chosen)) + u"\n");
            };
            if (console) prompt();   /* (redirected input: only before the answer) */
            if (has_t && timeout_s == 0 && def_ch) {
                int idx = match_idx(def_ch);
                if (!idx) return 1;
                emit(def_ch);
                return idx;
            }
            char16_t ch;
            const int64_t end = has_t && timeout_s >= 0 ? mono_ms() + (int64_t)timeout_s * 1000 : 0;
            while (read_key(io.in, &ch, end)) {
                int idx = match_idx(ch);
                if (idx) { emit(ch); return idx; }
            }
            if (pending()) return 0;           /* (as choice /? says) */
            if (has_t && def_ch) {
                int idx = match_idx(def_ch);
                if (idx) { emit(def_ch); return idx; }
            }
            return 1;
        }
        if (name == u"help" && find_program(u"help").empty()) {
            ws a = lower(trim(rest));
            if (a.empty()) return 1;
            static const char16_t *known[] = { u"assoc", u"break", u"call", u"cd", u"chcp", u"chdir", u"cls", u"cmd", u"color",
                u"copy", u"date", u"del", u"dir", u"echo", u"endlocal", u"erase", u"exit", u"for", u"ftype", u"goto", u"help",
                u"if", u"label", u"md", u"mkdir", u"mklink", u"more", u"move", u"path", u"pause", u"popd", u"prompt", u"pushd",
                u"rd", u"rem", u"ren", u"rename", u"rmdir", u"set", u"setlocal", u"shift", u"start", u"time", u"title", u"type",
                u"ver", u"verify", u"vol" };
            for (const char16_t *k : known) if (a == k) return 1;
            return 0;
        }
        if (name == u"label" && find_program(u"label").empty()) return 1;
        if (name == u"prompt") { el_policy = 1; ws a = trim(rest); setenv_w(u"PROMPT", a.empty() ? nullptr : &a); return 0; }
        if (name == u"date" || name == u"time") {
            if (!ieq(trim(rest), u"/t")) { fail(io, name + u": only " + name + u" /t is supported.\n"); return 1; }
            bool f;
            ws v = dynamic_var(name == u"date" ? ws(u"DATE") : ws(u"TIME"), f);
            say(io, (name == u"time" ? v.substr(0, 5) : v) + u"\n");
            return 0;
        }
        if (name == u"goto") {
            el_policy = 2;
            ws l = trim(rest);
            if (!l.empty() && l[0] == ':') {
                l.erase(0, 1);
                size_t sp = 0;
                while (sp < l.size() && is_sp(l[sp])) sp++;
                if (sp) l.erase(0, sp);
            }
            size_t e2 = 0;
            while (e2 < l.size() && !is_delim(l[e2]) && l[e2] != '+' && l[e2] != ':' &&
                   l[e2] != '&' && l[e2] != '|' && l[e2] != '<' && l[e2] != '>') e2++;
            l = l.substr(0, e2);
            if (ctxs.empty()) { fail(io, u"Invalid attempt to call batch label outside of batch script.\n"); return 1; }
            if (ieq(l, u"eof")) { ctrl = EXIT_CTX; return 0; }
            size_t at;
            if (!label_pos(ctxs.back(), l, ctxs.back().pos, at)) {
                fail(io, u"The system cannot find the batch label specified - " + l + u"\n");
                ctrl = EXIT_CTX;
                return 1;
            }
            ctxs.back().pos = at;
            ctrl = GOTO;
            return 0;
        }
        if (name == u"exit") {
            el_policy = 2;
            std::vector<ws> a = words(rest);
            bool bflag = !a.empty() && sw(a[0], u"b");
            if (bflag) a.erase(a.begin());
            int code = errorlevel;
            if (!a.empty()) { std::string u = to_u8(a[0]); code = (int)strtol(u.c_str(), nullptr, 10); }
            if (bflag && !ctxs.empty()) { ctrl = EXIT_CTX; errorlevel = code; return code; }
            ctrl = EXIT_PROC; exit_code = code; errorlevel = code;
            return code;
        }
        if (name == u"shift") {
            el_policy = 2;
            ws a = trim(rest);
            size_t from = 0;
            if (!a.empty()) {
                if (a.size() == 2 && a[0] == '/' && a[1] >= '0' && a[1] <= '8') from = a[1] - '0';
                else { fail(io, u"Invalid parameter to SHIFT command\n"); return 1; }
            }
            if (ctxs.empty()) return 0;
            std::vector<ws> &args = ctxs.back().args;
            if (from < args.size()) args.erase(args.begin() + (long)from);
            return 0;
        }
        if (name == u"setlocal") {
            if (ctxs.empty()) return 0;
            bool ndel = delayed, next = ext_on;
            for (const ws &w : words(rest)) {
                if (ieq(w, u"enabledelayedexpansion")) ndel = true;
                else if (ieq(w, u"disabledelayedexpansion")) ndel = false;
                else if (ieq(w, u"enableextensions")) next = true;
                else if (ieq(w, u"disableextensions")) next = false;
                else { fail(io, u"Invalid parameter to SETLOCAL command\n"); return 1; }
            }
            if (ctxs.back().locals >= 32) { fail(io, u"Maximum setlocal recursion level reached.\n"); return 1; }   /* Windows' limit per batch */
            locals.push_back({ env_snapshot(), cwd(), delayed, ext_on });
            ctxs.back().locals++;
            delayed = ndel;
            ext_on = next;
            return 0;
        }
        if (name == u"endlocal") {
            el_policy = 2;
            if (!ctxs.empty() && ctxs.back().locals) { ctxs.back().locals--; endlocal(); }
            return 0;
        }
        if (name == u"pushd") {
            ws a = unquote(trim(rest));
            ws here = cwd();
            if (a.empty()) return 0;
            if (!SetCurrentDirectoryW_()(W(a))) { fail(io, u"The system cannot find the path specified.\n"); return 1; }
            dirstack.push_back(here);
            return 0;
        }
        if (name == u"popd") {
            el_policy = 2;
            if (dirstack.empty()) return 1;
            SetCurrentDirectoryW_()(W(dirstack.back()));
            dirstack.pop_back();
            return 0;
        }
        if (name == u"assoc") {
            el_policy = 1;
            if (trim(rest).empty()) return 0;
            fail(io, u"File association not found for extension " + trim(rest) + u"\n");
            return 1;
        }
        if (name == u"ftype") {
            el_policy = 1;
            if (trim(rest).empty()) return 0;
            fail(io, u"File type '" + trim(rest) + u"' not found or no open command associated with it.\n");
            return 2;
        }
    }
    /* another program: quotes toggle and are stripped inside the command token; unquoted delims or '(' end it */
    ws prog;
    size_t e = 0;
    bool pq = false;
    for (; e < text.size(); e++) {
        char16_t c = text[e];
        if (c == '"') { pq = !pq; continue; }
        if (!pq && (is_delim(c) || c == '(')) break;
        prog += c;
    }
    ws args = e < text.size() ? text.substr(e) : ws();
    ws path = prog.empty() ? ws() : find_program(prog);
    if (path.empty()) {
        if (prog.find_first_of(u"\\/") != ws::npos) {
            fail(io, u"The system cannot find the path specified.\n");
            return 3;
        }
        fail(io, u"'" + prog + u"' is not recognized as an internal or external command,\noperable program or batch file.\n");
        return 9009;
    }
    if (is_batch(path)) {
        /* without call, the batch file running this one does not go on after it */
        if (!ctxs.empty() && !in_call) {   /* it replaces the running one (run_batch), so restarting itself runs forever */
            chain_req = { path, prog, args, true };
            ctrl = EXIT_CTX;
            return 0;
        }
        int saved = in_call;
        in_call = 0;
        int rc = run_batch(path, prog, args, io, nullptr);
        in_call = saved;
        return rc;
    }
    if (ieq(path, self_path) && inproc_depth < 32) { const int rc = cmd_run_inproc(text, io); of_program = true; return rc; }
    DWORD err_code = 0;
    if (con_out_is_console) set_con_mode(con_out_handle, con_out_orig_mode);
    HANDLE p = spawn(W(path), text, io, &err_code);
    if (!p) {
        if (con_out_is_console) set_con_mode(con_out_handle, con_out_orig_mode | CMD_CON_OUT_MODE);
        if (err_code == 193 || err_code == 216 /* ERROR_EXE_MACHINE_TYPE_MISMATCH */) { fail(io, u"This version of " + prog + u" is not compatible with the version of Windows you're running.\n"); return 216; }
        fail(io, u"The system cannot execute the specified program.\n");
        return 1;
    }
    int rc = wait_exit(p);
    of_program = true;
    if (con_out_is_console) set_con_mode(con_out_handle, con_out_orig_mode | CMD_CON_OUT_MODE);
    return rc;
}

bool open_redirs(const std::vector<Redir> &rs, IO &io, std::vector<HANDLE> &opened)
{
    for (size_t k = 0; k < rs.size(); k++) {
        const Redir &r = rs[k];
        if (r.mode != '&') {
            /* Skip a file redir shadowed by a later redir to the same fd before any dup references it (Win11 right-to-left). */
            bool shadowed = false;
            for (size_t m = k + 1; m < rs.size(); m++) {
                if (rs[m].mode == '&' && !rs[m].target.empty() && rs[m].target[0] - '0' == r.fd) break;
                if (rs[m].fd == r.fd) { shadowed = true; break; }
            }
            if (shadowed) continue;
        }
        HANDLE h;
        if (r.mode == '&') {
            int src = r.target[0] - '0';
            h = src == 0 ? io.in : src == 1 ? io.out : src == 2 ? io.err : nullptr;
            if (!h) continue;
        } else {
            ws t = expand_delayed(r.target);
            SecAttr sa = { sizeof sa, nullptr, TRUE };
            if (r.mode == '<') h = CreateFileW_()(W(t), 0x80000000, 3, &sa, 3, 0, nullptr);
            else h = CreateFileW_()(W(t), 0x40000000 | (r.mode == 'a' ? 0x80000000u : 0), 3, &sa, r.mode == 'a' ? 4 /* OPEN_ALWAYS */ : 2, 0x80, nullptr);
            if (h == BAD) {
                DWORD e = GetLastError_()();
                fail(io, e == 2 ? u"The system cannot find the file specified.\n" : e == 3 ? u"The system cannot find the path specified.\n" : u"Access is denied.\n");
                return false;
            }
            if (r.mode == 'a') SetFilePointer_()(h, 0, nullptr, 2);
            opened.push_back(h);
        }
        if (r.fd == 0) io.in = h; else if (r.fd == 1) io.out = h; else if (r.fd == 2) io.err = h;
    }
    return true;
}

bool num_of(const ws &s, long long &v, int base = 0)
{
    if (s.empty()) return false;
    if (base == 10 && s[0] == '+') return false;
    std::string u = to_u8(s);
    char *e;
    v = strtoll(u.c_str(), &e, base);
    return e != u.c_str() && !*e;
}

bool eval_if(Node *n)
{
    bool r = false;
    ws a = expand_delayed(n->a);
    switch (n->cond) {
    case 'e': { long long v; if (!num_of(a, v, 10)) return false; r = errorlevel >= v; break; }
    case 'x': {
        ws p = unquote(a);
        r = has_wild(p) ? !find(p).empty() : exists(p);
        break;
    }
    case 'd': { bool f; env(a, &f); r = f; break; }
    default: {
        ws b = expand_delayed(n->b);
        if (n->op == u"==") { r = n->icase ? ieq(a, b) : a == b; break; }
        long long x, y;
        int c;
        if (num_of(a, x, 0) && num_of(b, y, 0)) c = x < y ? -1 : x > y;
        else {
            int cr = CompareStringW_()(0x0400 /* LOCALE_USER_DEFAULT */, n->icase ? 1u /* NORM_IGNORECASE */ : 0u,
                                       W(a), (int)a.size(), W(b), (int)b.size());
            c = cr ? (cr - 2) : (a < b ? -1 : a > b ? 1 : 0);
        }
        if (n->op == u"EQU") r = c == 0;
        else if (n->op == u"NEQ") r = c != 0;
        else if (n->op == u"LSS") r = c < 0;
        else if (n->op == u"LEQ") r = c <= 0;
        else if (n->op == u"GTR") r = c > 0;
        else r = c >= 0;
    }
    }
    return r != n->neg;
}

int run_body(const ws &body, IO io);

/* FOR /F: the lines of the source, split into tokens */
HANDLE open_temp_file(ws &path_out)
{
    ws tdir;
    {
        WCHAR b[1024];
        DWORD l = GetTempPathW_()(1024, b);
        if (!l) return BAD;
        if (l < 1024) {
            tdir.assign((const char16_t *)b, l);
        } else {
            for (int tries = 0; tries < 4; tries++) {
                DWORD cap = l + 1;
                if (cap < l || !tt::try_str_reset_resize(tdir, cap)) return BAD;
                DWORD l2 = GetTempPathW_()(cap, (WCHAR *)&tdir[0]);
                if (!l2) return BAD;
                if (l2 < cap) { tdir.resize(l2); break; }
                l = l2;
                if (tries == 3) return BAD;
            }
        }
    }
    while (!tdir.empty() && !tdir.back()) tdir.pop_back();
    if (tdir.empty()) return BAD;
    if (tdir.back() != u'\\' && tdir.back() != u'/') tdir += u'\\';
    static std::atomic<unsigned> tmp_seq{ 0 };
    SecAttr sa = { sizeof sa, nullptr, TRUE };
    const unsigned pid = (unsigned)getpid();
    for (unsigned tries = 0; tries < 0x10000u; tries++) {
        unsigned seq = tmp_seq.fetch_add(1u, std::memory_order_relaxed);
        ws cand = tdir + u"cmd" + num(((unsigned long long)pid << 16) ^ (unsigned long long)seq, true) + u".tmp";
        HANDLE th = CreateFileW_()(W(cand), 0xC0000000u, 7, &sa, 1 /* CREATE_NEW */, 0x04000100u /* TEMP | DELETE_ON_CLOSE */, nullptr);
        if (th != BAD) {
            path_out = std::move(cand);
            return th;
        }
        DWORD e = GetLastError_()();
        if (e != 80 /* ERROR_FILE_EXISTS */ && e != 183 /* ERROR_ALREADY_EXISTS */ && e != 32 /* ERROR_SHARING_VIOLATION */)
            return BAD;
    }
    return BAD;
}

ws builtin_name_of(const ws &t)
{
    size_t e = 0;
    while (e < t.size() && !is_sp(t[e]) && t[e] != '/' && t[e] != '.' && t[e] != '\\' && t[e] != '(' &&
           t[e] != '=' && t[e] != ',' && t[e] != ';' && t[e] != '+' && t[e] != ':' && t[e] != '[' && t[e] != ']') e++;
    return lower(t.substr(0, e));
}

bool is_builtin_cmd(const ws &lp, bool include_start_pause)
{
    static const char16_t *bins[] = { u"echo", u"set", u"cd", u"chdir", u"md", u"mkdir", u"rd", u"rmdir", u"del", u"erase",
        u"copy", u"move", u"ren", u"rename", u"mklink", u"type", u"dir", u"chcp", u"call", u"ver", u"cls", u"color",
        u"verify", u"break", u"title", u"vol", u"path", u"prompt", u"date", u"time", u"goto", u"exit", u"shift",
        u"setlocal", u"endlocal", u"pushd", u"popd", u"assoc", u"ftype", u"rem" };
    for (const char16_t *bi : bins) if (lp == bi) return true;
    if (include_start_pause && (lp == u"start" || lp == u"pause")) return true;
    if (lp == u"more" || lp == u"choice" || lp == u"help" || lp == u"label") return find_program(lp).empty();
    return false;
}

bool pipe_stage_inproc_ok(Node *n)
{
    if (!n || tt_stack_ends(65536)) return false;
    switch (n->kind) {
    case Node::NOP: return true;
    case Node::BLOCK: return pipe_stage_inproc_ok(n->l.get());
    case Node::SEQ: case Node::AND: case Node::OR: case Node::PIPE:
        return pipe_stage_inproc_ok(n->l.get()) && pipe_stage_inproc_ok(n->r.get());
    case Node::IF:
        return pipe_stage_inproc_ok(n->l.get()) && (!n->r || pipe_stage_inproc_ok(n->r.get()));
    case Node::FOR: {
        Parser bp(n->body);
        NodeP bn = bp.seq();
        return !bp.bad && !bp.incomplete && bn && pipe_stage_inproc_ok(bn.get());
    }
    case Node::CMD: {
        ws t = ltrim(n->text);
        size_t b = 0;
        while (b < t.size() && (is_delim(t[b]) || t[b] == '@')) b++;
        t = t.substr(b);
        if (t.empty()) return true;
        if (t.find(u'%') != ws::npos || t.find(u'!') != ws::npos) return false;
        if (t[0] != '"') {
            size_t te = 0;
            while (te < t.size() && !is_delim(t[te]) && t[te] != '(') te++;
            ws tok = t.substr(0, te);
            if (tok.find(u'.') != ws::npos) {
                ws p = find_program(tok);
                if (!p.empty()) return is_batch(p) || ieq(p, self_path);
            }
            ws bn = builtin_name_of(t);
            if (bn == u"start" || bn == u"pause") return false;
            if (is_builtin_cmd(bn, false)) return true;
        }
        ws prog;
        bool pq = false;
        for (size_t e = 0; e < t.size(); e++) {
            char16_t ch = t[e];
            if (ch == '"') { pq = !pq; continue; }
            if (!pq && (is_delim(ch) || ch == '(')) break;
            prog += ch;
        }
        ws p = prog.empty() ? ws() : find_program(prog);
        return p.empty() || is_batch(p) || ieq(p, self_path);
    }
    }
    return false;
}

int for_f(Node *n, IO io)
{
    ws eol = u";", delims = u" \t";
    int skip = 0;
    bool backq = false, rest_star = false, tok_dup = false;
    size_t tok_slots = 1;
    std::vector<int> toks{ 1 };
    ws o = n->opts;
    for (size_t i = 0; i < o.size(); ) {
        while (i < o.size() && is_sp(o[i])) i++;
        if (i >= o.size()) break;
        ws r = o.substr(i);
        if (istarts(r, u"delims=")) {
            size_t b = i + 7, e = b;
            static const char16_t *kw[] = { u" tokens=", u" skip=", u" eol=", u" usebackq" };
            size_t end = o.size();
            for (const char16_t *k : kw) { size_t p = lower(o).find(k, b); if (p != ws::npos && p < end) end = p; }
            e = end;
            delims = o.substr(b, e - b);
            i = e;
        } else if (istarts(r, u"eol=")) { eol = i + 4 < o.size() ? o.substr(i + 4, 1) : ws(); i += 5; }
        else if (istarts(r, u"skip=")) {
            size_t e = i + 5;
            while (e < o.size() && !is_sp(o[e])) e++;
            std::string u = to_u8(o.substr(i + 5, e - i - 5));
            skip = (int)strtol(u.c_str(), nullptr, 0);
            i = e;
        } else if (istarts(r, u"usebackq")) { backq = true; i += 8; }
        else if (istarts(r, u"tokens=")) {
            size_t e = i + 7;
            while (e < o.size() && !is_sp(o[e])) e++;
            ws spec = o.substr(i + 7, e - i - 7);
            toks.clear();
            rest_star = false; tok_dup = false; tok_slots = 0;
            size_t star_pos = spec.find(u'*');
            if (star_pos != ws::npos) {
                if (star_pos + 1 != spec.size()) { fail(io, n->opts + u" was unexpected at this time.\n"); return 1; }
                rest_star = true;
                spec.pop_back();
            }
            for (size_t b = 0; b < spec.size(); ) {
                size_t c = spec.find(u',', b);
                if (c == ws::npos) c = spec.size();
                ws part = spec.substr(b, c - b);
                if (!part.empty()) {
                    size_t dash = part.find(u'-');
                    std::string u1 = to_u8(part.substr(0, dash)), u2 = dash == ws::npos ? u1 : to_u8(part.substr(dash + 1));
                    char *e1 = nullptr, *e2 = nullptr;
                    long x = strtol(u1.c_str(), &e1, 10), y = strtol(u2.c_str(), &e2, 10);
                    if (u1.empty() || u2.empty() || !e1 || *e1 || !e2 || *e2 || x <= 0 || x >= 32 || y <= 0 || y >= 32) {
                        fail(io, n->opts + u" was unexpected at this time.\n");
                        return 1;
                    }
                    for (int t = (int)x; t <= (int)y; t++) {
                        tok_slots++;
                        if (std::find(toks.begin(), toks.end(), t) != toks.end()) tok_dup = true;
                        else toks.push_back(t);
                    }
                }
                b = c + 1;
            }
            if (toks.empty() && !rest_star) { fail(io, n->opts + u" was unexpected at this time.\n"); return 1; }
            if (rest_star) tok_slots++;
            std::sort(toks.begin(), toks.end());
            i = e;
        } else { fail(io, n->opts + u" was unexpected at this time.\n"); return 1; }
    }
    /* the source */
    ws set = trim(n->set);
    std::vector<ws> lines;
    auto add_text = [&](const ws &t) {
        for (size_t b = 0; b < t.size(); ) {
            size_t e = t.find_first_of(u"\r\n", b);
            if (e == ws::npos) e = t.size();
            lines.push_back(t.substr(b, e - b));
            b = e + 1;
            if (e < t.size() && t[e] == '\r' && b < t.size() && t[b] == '\n') b++;
        }
    };
    char16_t cq = backq ? '`' : '\'', sq = backq ? '\'' : '"';
    if (!set.empty() && set[0] == cq && set.back() == cq && set.size() >= 2) {
        ws subcmd = u"\"" + self_path + u"\" /c " + set.substr(1, set.size() - 2);
        std::string data;
        char buf[2048]; DWORD got;
        bool ran_inproc = false;
        if (inproc_depth < 32) {
            ws tpath;
            HANDLE th = open_temp_file(tpath);
            if (th != BAD) {
                IO cio = { io.in, th, io.err };
                cmd_run_inproc(subcmd, cio);
                SetFilePointer_()(th, 0, nullptr, 0);
                while (tt_file_read_host(th, buf, sizeof buf, &got, nullptr) && got) data.append(buf, got);
                CloseHandle_()(th);
                DeleteFileW_()(W(tpath));
                ran_inproc = true;
            }
        }
        if (!ran_inproc) {
            HANDLE rd, wr;
            SecAttr sa = { sizeof sa, nullptr, TRUE };
            if (!CreatePipe_()(&rd, &wr, &sa, 0)) return 1;
            SetHandleInformation_()(rd, 1, 0);
            IO cio = { io.in, wr, io.err };
            HANDLE p = spawn(W(self_path), subcmd, cio);
            CloseHandle_()(wr);
            while (tt_file_read_host(rd, buf, sizeof buf, &got, nullptr) && got) data.append(buf, got);
            CloseHandle_()(rd);
            if (p) wait_exit(p);
        }
        UINT cp = GetConsoleOutputCP_()();
        int len = MultiByteToWideChar_()(cp, 0, data.data(), (int)data.size(), nullptr, 0);
        ws t((size_t)len, u'\0');
        if (len) MultiByteToWideChar_()(cp, 0, data.data(), (int)data.size(), (WCHAR *)&t[0], len);
        add_text(t);
    } else if (!set.empty() && set[0] == sq && set.back() == sq && set.size() >= 2) {
        lines.push_back(set.substr(1, set.size() - 2));
        skip = 0;
    } else {
        for (const ws &f : words(set)) {
            ws t;
            if (!read_text_file(unquote(f), t, nullptr, GetConsoleCP_()())) { fail(io, u"The system cannot find the file " + unquote(f) + u".\n"); return 1; }
            add_text(t);
        }
    }
    int rc = 0;
    for (const ws &line : lines) {
        if (skip > 0) { skip--; continue; }
        if (line.empty()) continue;
        std::vector<std::pair<size_t, size_t>> parts;   /* token start, end */
        for (size_t i = 0; i < line.size(); ) {
            while (i < line.size() && delims.find(line[i]) != ws::npos) i++;
            if (i >= line.size()) break;
            size_t b = i;
            while (i < line.size() && delims.find(line[i]) == ws::npos) i++;
            parts.push_back({ b, i });
        }
        if (parts.empty()) continue;
        if (!eol.empty() && line[parts[0].first] == eol[0]) continue;
        std::vector<std::pair<char16_t, ws>> vars;
        char16_t v = n->var;
        bool any = false;
        int last = 0;
        for (int t : toks) {
            ws val;
            if (t <= (int)parts.size()) { val = line.substr(parts[t - 1].first, parts[t - 1].second - parts[t - 1].first); any = true; }
            vars.push_back({ v++, val });
            last = t;
        }
        if (rest_star && !tok_dup) {
            ws val;
            if (last < (int)parts.size()) { val = line.substr(parts[last].first); any = true; }
            if (toks.empty()) val = line.substr(parts[0].first);
            vars.push_back({ v++, val });
        }
        while (vars.size() < tok_slots && v < 127) vars.push_back({ v++, ws() });
        if (!any && !(rest_star && toks.empty())) continue;
        for_vars.push_back(vars);
        rc = run_body(subst_for(n->body, vars), io);
        for_vars.pop_back();
        if (ctrl != NONE) break;
    }
    return rc;
}

bool interrupted();
int exec_for(Node *n, IO io)
{
    if (n->sw == u"/f") return for_f(n, io);
    std::vector<ws> items;
    DWORD broke = 0, e = 0;   /* a list that broke off, not one that is denied (as del and dir) */
    ws set = expand_delayed(n->set);
    if (n->sw == u"/l") {
        std::vector<ws> p;
        ws cur;
        for (char16_t c : set) { if (is_delim(c)) { if (!cur.empty()) p.push_back(cur); cur.clear(); } else cur += c; }
        if (!cur.empty()) p.push_back(cur);
        long long v[3] = { 0, 0, 0 };
        for (size_t k = 0; k < 3 && k < p.size(); k++) num_of(p[k], v[k]);
        /* 32-bit as on Windows (larger numbers clamp), one value at a time: (0,1,2147483647) needs no list. Step 0 from a start that is
         * not over the end, also of (0) and (), and an end of 2147483647, which the counter wraps around, never end (sweep310) */
        for (long long &x : v) x = x > INT32_MAX ? INT32_MAX : x < INT32_MIN ? INT32_MIN : x;
        int rc = 0;
        for (long long x = v[0]; v[1] < 0 ? x >= v[2] : x <= v[2]; x = (int32_t)(uint32_t)(x + v[1])) {
            std::vector<std::pair<char16_t, ws>> vars{ { n->var, (x < 0 ? ws(u"-") : ws()) + num((unsigned long long)(x < 0 ? -x : x)) } };
            for_vars.push_back(vars);
            rc = run_body(subst_for(n->body, vars), io);
            for_vars.pop_back();
            if (ctrl != NONE) break;
        }
        return rc;
    } else {
        std::vector<ws> elems;
        ws cur;
        bool q = false;
        for (char16_t c : set) {
            if (c == '"') q = !q;
            if (!q && (is_delim(c) || c == '\n')) { if (!cur.empty()) elems.push_back(cur); cur.clear(); continue; }
            cur += c;
        }
        if (!cur.empty()) elems.push_back(cur);
        std::vector<ws> dirs;
        if (n->sw == u"/r") {
            ws root = full_path(n->root.empty() ? cwd() : expand_delayed(n->root));
            if (root.back() != '\\') root += u'\\';
            std::vector<ws> todo;
            if (tt::try_vec_grow(todo, 1u)) todo.push_back(std::move(root));
            while (!todo.empty()) {
                if (interrupted()) return 0;
                ws d = std::move(todo.back()); todo.pop_back();
                if (!tt::try_vec_grow(dirs, dirs.size() + 1u)) break;
                dirs.push_back(d);
                std::vector<ws> subs;
                for (const FindData &f : find(d + u"*", &e)) if ((f.attr & 0x10) && !(f.attr & 0x400)) subs.push_back(d + ws((const char16_t *)f.name) + u"\\");
                if (e && e != 5) broke = e;
                for (auto it = subs.rbegin(); it != subs.rend(); ++it) {
                    if (!tt::try_vec_grow(todo, todo.size() + 1u)) break;
                    todo.push_back(std::move(*it));
                }
            }
        }
        for (const ws &el : elems) {
            if (n->sw == u"/r") {
                for (const ws &d : dirs) {
                    if (!has_wild(el)) { items.push_back(d + el); continue; }
                    for (const FindData &f : find(d + unquote(el))) if (!(f.attr & 0x10)) items.push_back(d + ws((const char16_t *)f.name));
                }
                continue;
            }
            if (!has_wild(el)) { items.push_back(el); continue; }
            ws p = unquote(el);
            for (const FindData &f : find(p, &e)) {
                bool isd = f.attr & 0x10;
                if (isd != (n->sw == u"/d") || (f.attr & 0x06)) continue;
                items.push_back(dir_of(p) + ws((const char16_t *)f.name));
            }
            if (e && e != 5) broke = e;
        }
    }
    int rc = 0;
    for (const ws &it : items) {
        std::vector<std::pair<char16_t, ws>> vars{ { n->var, it } };
        for_vars.push_back(vars);
        rc = run_body(subst_for(n->body, vars), io);
        for_vars.pop_back();
        if (ctrl != NONE) break;
    }
    if (broke && ctrl == NONE) { fail(io, sys_text(broke)); errorlevel = rc = 1; }
    return rc;
}

ws src_of(Node *n, const ws &src) { return src.substr(n->sb, n->se - n->sb); }

ws pipe_redirs_text(const std::vector<Redir> &rs)
{
    ws s;
    for (const Redir &r : rs) {
        s += u" ";
        if (r.fd >= 0 && r.fd <= 9) s += (char16_t)('0' + r.fd);
        if (r.mode == '&') { s += (r.fd == 0 ? u"<&" : u">&") + r.target; continue; }
        s += (r.mode == '<') ? u"<" : (r.mode == 'a') ? u">>" : u">";
        bool need_q = r.target.find_first_of(u" \t&|<>()^") != ws::npos;
        s += need_q ? (u"\"" + r.target + u"\"") : r.target;
    }
    return s;
}

/* Deparse AST for a spawned pipe side (matches Windows cmd.exe pipe reconstruction). */
ws pipe_cmd_text(Node *n, const ws &src, bool in_block)
{
    if (!n) return ws();
    ws q = n->quiet ? ws(u"@") : ws();
    if (tt_stack_ends(65536)) return q + src_of(n, src);
    switch (n->kind) {
    case Node::CMD: {
        ws s = n->text;
        if (!n->redirs.empty() && !s.empty() && is_sp(s.back())) s.pop_back();
        s += pipe_redirs_text(n->redirs);
        if (!in_block) s = expand_delayed(s);
        if (in_block && !s.empty() && !is_sp(s.back())) s += u" ";
        return q + s;
    }
    case Node::BLOCK:
        return q + u"(" + pipe_cmd_text(n->l.get(), src, true) + u")" + pipe_redirs_text(n->redirs);
    case Node::PIPE: {
        ws l = pipe_cmd_text(n->l.get(), src, in_block);
        return l + (!l.empty() && is_sp(l.back()) ? u"| " : u" | ") + pipe_cmd_text(n->r.get(), src, in_block);
    }
    case Node::SEQ:
        return pipe_cmd_text(n->l.get(), src, in_block) + u" & " + pipe_cmd_text(n->r.get(), src, in_block);
    case Node::AND:
        return pipe_cmd_text(n->l.get(), src, in_block) + u" && " + pipe_cmd_text(n->r.get(), src, in_block);
    case Node::OR:
        return pipe_cmd_text(n->l.get(), src, in_block) + u" || " + pipe_cmd_text(n->r.get(), src, in_block);
    case Node::IF: {
        ws s = q + u"if ";
        if (n->icase) s += u"/I ";
        if (n->neg) s += u"not ";
        if (n->cond == 'e') s += u"errorlevel " + n->a + u" ";
        else if (n->cond == 'x') s += u"exist " + n->a + u" ";
        else if (n->cond == 'd') s += u"defined " + n->a + u" ";
        else s += n->a + u" " + n->op + u" " + n->b + u" ";
        s += pipe_cmd_text(n->l.get(), src, true);
        if (n->r) s += u" else " + pipe_cmd_text(n->r.get(), src, true);
        return s;
    }
    case Node::FOR: {
        ws s = q + u"for ";
        if (!n->sw.empty()) s += n->sw + u" ";
        if (!n->opts.empty()) s += u"\"" + n->opts + u"\" ";
        if (!n->root.empty()) s += n->root + u" ";
        s += u"%" + ws(1, n->var) + u" in (" + n->set + u") do ";
        Parser bp(n->body);
        NodeP bn = bp.seq();
        if (bn && !bp.bad) {
            ws bs = pipe_cmd_text(bn.get(), n->body, true);
            if (bn->kind == Node::CMD) bs += u" ";
            return s + bs;
        }
        return s + n->body;
    }
    default:
        return q + src_of(n, src);
    }
}

/* between two commands: did an event come, or did a program end as by one? A batch file asks whether it goes on. The end of the
 * input is a no (cmd.c.input_pipe_closed, input_is_NUL). true: nothing of this command line or batch file runs any more */
bool interrupted()
{
    const bool event = pending(), program = by_code || caught;
    if (!event && !by_code) return false;
    if (!event && ctxs.empty()) { by_code = false; return false; }   /* recorded without an event only in a batch file */
    const IO con = { GetStdHandle_()((DWORD)-10), GetStdHandle_()((DWORD)-11), GetStdHandle_()((DWORD)-12) };
    DWORD code = CONTROL_C_EXIT, m;
    if (!caught && (by_code || !ctxs.empty()) && !(event && typed_here() && GetConsoleMode_()(con.err, &m))) fail(con, u"^C");
    by_code = caught = false;
    take();
    if (ctxs.empty() && program && for_vars.empty()) return false;   /* the rest of the line runs (cmd.c.prompt.program_and_echo) */
    if (!ctxs.empty()) {
        const bool console = GetConsoleMode_()(con.in, &m), user = can_answer();
        for (;;) {
            say(con, u"Terminate batch job (Y/N)? ");
            ws line;
            bool ok = false;
            if (user || !console) while (!(ok = read_line(con.in, line, true)) && pending()) take();   /* (Ctrl+C: the question stays) */
            if (!user) say(con, line + u"\n");     /* (only a console shows what it reads) */
            line = ltrim(line);
            const char16_t c = line.empty() ? u'\0' : lc(line[0]);
            if (ok ? c == 'n' : !user) return false;
            if (!ok) break;                    /* the terminal is gone */
            if (c == 'y') { code = 0xFF; break; }
        }
    }
    aborted = true;
    ctrl = EXIT_PROC; exit_code = (int)code;
    return true;
}
int exec(Node *n, const ws &src, IO io)
{
    if (!n || ctrl != NONE || interrupted()) return 0;
    switch (n->kind) {
    case Node::NOP: return 0;
    case Node::SEQ: { int rc = exec(n->l.get(), src, io); if (ctrl != NONE) return rc; return exec(n->r.get(), src, io); }
    case Node::AND: { int rc = exec(n->l.get(), src, io); if (rc || ctrl != NONE) { if (rc && ctrl == NONE) errorlevel = rc; return rc; } return exec(n->r.get(), src, io); }
    case Node::OR: { int rc = exec(n->l.get(), src, io); if (!rc || ctrl != NONE) return rc; errorlevel = rc; return exec(n->r.get(), src, io); }
    case Node::PIPE: {
        std::vector<Node *> stages;
        auto collect = [&](auto &self, Node *x) -> void {
            if (x->kind == Node::PIPE) { self(self, x->l.get()); self(self, x->r.get()); }
            else stages.push_back(x);
        };
        collect(collect, n);
        /* On Windows, if a pipe stage names a missing path-qualified program, the whole command/batch aborts with 255. */
        for (Node *st : stages) {
            if (st->kind != Node::CMD) continue;
            ws t = expand_delayed(st->text);
            size_t sb = 0;
            while (sb < t.size() && (is_delim(t[sb]) || t[sb] == '@')) sb++;
            if (sb >= t.size()) continue;
            if (t[sb] != '"' && is_builtin_cmd(builtin_name_of(t.substr(sb)), true)) continue;
            ws prog;
            bool pq = false;
            for (size_t e = sb; e < t.size(); e++) {
                char16_t ch = t[e];
                if (ch == '"') { pq = !pq; continue; }
                if (!pq && (is_delim(ch) || ch == '(')) break;
                prog += ch;
            }
            if (prog.find_first_of(u"\\/") != ws::npos && find_program(prog).empty()) {
                fail(io, u"The system cannot find the path specified.\n");
                ctrl = EXIT_PROC; exit_code = 255; errorlevel = 255;
                return 255;
            }
        }
        bool all_inproc = inproc_depth < 32;
        for (Node *st : stages) if (!pipe_stage_inproc_ok(st)) { all_inproc = false; break; }
        if (all_inproc) {
            /* Pre-open all stage temp files before running stage 0 so mid-pipeline failure never re-executes earlier stages. */
            std::vector<std::pair<HANDLE, ws>> tmps;
            for (size_t k = 0; k + 1 < stages.size(); k++) {
                ws tp;
                HANDLE th = open_temp_file(tp);
                if (th == BAD) {
                    for (auto &p : tmps) { CloseHandle_()(p.first); DeleteFileW_()(W(p.second)); }
                    tmps.clear();
                    all_inproc = false;
                    break;
                }
                tmps.push_back({ th, std::move(tp) });
            }
            if (all_inproc) {
                int rc = 0;
                for (size_t k = 0; k < stages.size(); k++) {
                    HANDLE cur_in = k == 0 ? io.in : tmps[k - 1].first;
                    HANDLE cur_out = k + 1 < stages.size() ? tmps[k].first : io.out;
                    IO sio = { cur_in, cur_out, io.err };
                    ws st = pipe_cmd_text(stages[k], src, false);
                    rc = cmd_run_inproc(u"\"" + self_path + u"\" /S /D /c \"" + st + u"\"", sio);
                    if (k > 0) { CloseHandle_()(tmps[k - 1].first); DeleteFileW_()(W(tmps[k - 1].second)); }
                    if (k + 1 < stages.size()) SetFilePointer_()(tmps[k].first, 0, nullptr, 0);
                }
                errorlevel = rc;
                return rc;
            }
        }
        std::vector<HANDLE> procs;
        HANDLE prev_rd = io.in;
        for (size_t k = 0; k < stages.size(); k++) {
            HANDLE next_rd = nullptr, cur_wr = io.out;
            if (k + 1 < stages.size()) {
                SecAttr sa = { sizeof sa, nullptr, FALSE };
                if (!CreatePipe_()(&next_rd, &cur_wr, &sa, 0)) {
                    if (prev_rd != io.in) CloseHandle_()(prev_rd);
                    for (HANDLE h : procs) if (h) wait_exit(h);
                    return 1;
                }
            }
            IO sio = { prev_rd, cur_wr, io.err };
            ws st = pipe_cmd_text(stages[k], src, false);
            procs.push_back(spawn_cmd(st, sio));
            if (prev_rd != io.in) CloseHandle_()(prev_rd);
            if (cur_wr != io.out) CloseHandle_()(cur_wr);
            prev_rd = next_rd;
        }
        int rc = 1;
        for (size_t k = 0; k < procs.size(); k++) {
            int c = procs[k] ? wait_exit(procs[k]) : 1;
            if (k + 1 == procs.size()) rc = c;
        }
        errorlevel = rc;
        return rc;
    }
    default: break;
    }
    std::vector<HANDLE> opened;
    IO rio = io;
    int rc;
    if (!open_redirs(n->redirs, rio, opened)) rc = 1;
    else if (n->kind == Node::BLOCK) rc = exec(n->l.get(), src, rio);
    else if (n->kind == Node::IF) {
        bool c = eval_if(n);
        rc = c ? exec(n->l.get(), src, rio) : n->r ? exec(n->r.get(), src, rio) : 0;
    } else if (n->kind == Node::FOR) rc = exec_for(n, rio);
    else {
        int el_policy = 0;
        const int el = errorlevel;
        const bool was = of_program;
        of_program = false;
        rc = run_simple(n->text, rio, el_policy);
        if (!rc && errorlevel == el) of_program = was;
        if (ctrl != EXIT_PROC) {
            if (el_policy == 0) errorlevel = rc;
            else if (el_policy == 1 && (rc || is_cmd_file())) errorlevel = rc;
        }
    }
    for (HANDLE h : opened) {
        if (!kept(h)) { fail(io, sys_text(why())); if (!rc) errorlevel = rc = 1; }
        CloseHandle_()(h);
    }
    return rc;
}

int run_body(const ws &body, IO io)
{
    Parser p(body);
    NodeP n = p.seq();
    if (p.bad || p.incomplete) { fail(io, u"The syntax of the command is incorrect.\n"); errorlevel = 1; return 1; }
    if (echo_on && n && !n->quiet) {
        ws lt = ltrim(body);
        say(io, u"\n" + prompt_text() + lt + (lt.find_first_of(u" \t") != ws::npos ? u" \n" : u"\n"));
    }
    return exec(n.get(), body, io);
}

/* a command line (already %-expanded) */
int run_text(const ws &text, IO io, bool batch_line)
{
    Parser p(text);
    NodeP n = p.seq();
    if (p.bad || p.incomplete || (n && p.i < text.size() && trim(text.substr(p.i)).size())) {
        ws rest = p.i < text.size() ? trim(text.substr(p.i)) : ws();
        fail(io, rest.empty() ? ws(u"The syntax of the command is incorrect.\n") : rest.substr(0, rest.find(u' ')) + u" was unexpected at this time.\n");
        errorlevel = 255;
        return 255;
    }
    if (batch_line && echo_on && n && !n->quiet) {
        ws lt = ltrim(text);
        say(io, u"\n" + prompt_text() + lt + (lt.find_first_of(u" \t") != ws::npos ? u" \n" : u"\n"));
    }
    const int rc = exec(n.get(), text, io);
    if (!batch_line && ctrl == NONE && (by_code || caught)) interrupted();   /* the ^C of the last program */
    return rc;
}

void batch_args_of(Ctx &c, const ws &invoked, const ws &args)
{
    c.args.assign(1, invoked);
    for (const ws &a : batch_args(args)) c.args.push_back(a);
    c.all_args = trim(args);
}
/* the lines and arguments of a batch file */
bool load_batch(Ctx &c, const ws &file, const ws &invoked, const ws &args, IO io)
{
    c.file = full_path(file);
    ws t;
    if (!read_text_file(c.file, t, nullptr, GetConsoleCP_()())) { fail(io, u"The batch file cannot be found.\n"); return false; }
    auto lines = tt::try_make_shared<std::vector<ws>>();
    if (!lines) return false;
    for (size_t b = 0; b < t.size(); ) {
        size_t e = t.find_first_of(u"\r\n", b);
        if (e == ws::npos) e = t.size();
        lines->push_back(t.substr(b, e - b));
        b = e + 1;
        if (e < t.size() && t[e] == '\r' && b < t.size() && t[b] == '\n') b++;
    }
    c.lines = std::move(lines);
    batch_args_of(c, invoked, args);
    return true;
}
/* a batch file, or (label) a call of a label in the running one. A batch file another one starts without call
 * replaces that one's context here (a loop, not native recursion); calls nest up to Windows' limit. */
int run_batch(const ws &file, const ws &invoked, const ws &args, IO io, const ws *label)
{
    if (ctxs.size() >= MAX_BATCH_DEPTH) {
        fail(io, u"****** B A T C H   R E C U R S I O N  exceeds STACK limits ******\nRecursion Count=" + num(ctxs.size()) +
                 u", Stack Usage=90 percent\n******       B A T C H   PROCESSING IS   A B O R T E D      ******\n");
        ctrl = EXIT_PROC; exit_code = errorlevel;
        return errorlevel;
    }
    Ctx c;
    if (label && !ctxs.empty()) {
        c.file = ctxs.back().file;
        c.lines = ctxs.back().lines;   /* shared, not copied */
        batch_args_of(c, invoked, args);
        size_t at;
        if (!label_pos(c, *label, ctxs.back().pos, at)) {
            fail(io, u"The system cannot find the batch label specified - " + *label + u"\n");
            errorlevel = 1;
            return 1;
        }
        c.pos = at;
    } else if (!load_batch(c, file, invoked, args, io)) return 1;
    ctxs.push_back(std::move(c));
    const bool s_echo = echo_on;
    int last_rc = 0;
    for (;;) {
        while (ctrl == NONE || ctrl == GOTO) {
            ctrl = NONE;
            Ctx &x = ctxs.back();
            const std::vector<ws> &lines = *x.lines;
            if (x.pos >= lines.size()) break;
            if (x.pos > 0 && !exists(x.file)) { fail(io, u"The batch file cannot be found.\n"); break; }
            /* a logical line: odd trailing ^ joins the next line (escaping its first char, or embedding \n if blank) */
            ws raw = lines[x.pos++];
            while (x.pos < lines.size()) {
                size_t carets = 0;
                while (carets < raw.size() && raw[raw.size() - 1 - carets] == '^') carets++;
                if ((carets & 1u) == 0) break;
                raw.pop_back();
                ws next = lines[x.pos++];
                if (next.empty()) {
                    raw += u"^\n";
                    if (x.pos < lines.size()) raw += lines[x.pos++];
                } else {
                    raw += next;
                }
            }
            ws lt = trim(raw);
            size_t ls = 0;
            while (ls < lt.size() && (is_sp(lt[ls]) || lt[ls] == '@')) ls++;
            if (ls >= lt.size() || lt[ls] == ':') continue;
            ws text = expand_percent(raw);
            for (;;) {
                Parser p(text);
                p.seq();
                if (!p.incomplete || x.pos >= lines.size()) break;
                raw += u"\n" + lines[x.pos++];
                text = expand_percent(raw);
            }
            last_rc = run_text(text, io, true);
            if (ctrl != EXIT_PROC) interrupted();
            if (ctrl == EXIT_PROC) break;
        }
        if (ctrl == EXIT_CTX) ctrl = NONE;
        while (ctxs.back().locals) { ctxs.back().locals--; endlocal(); }
        if (!chain_req.pending || ctrl != NONE) break;
        chain_req.pending = false;
        Ctx n;
        if (!load_batch(n, chain_req.path, chain_req.prog, chain_req.args, io)) break;
        ctxs.back() = std::move(n);
    }
    chain_req.pending = false;
    ctxs.pop_back();
    if (ctxs.empty()) echo_on = s_echo;        /* (bug: no prompt any more after a batch file with echo off) */
    return last_rc ? last_rc : errorlevel;
}

/* cmd's own switches; the rest of the command line after /c or /k in *cmd */
int cmd_exec_cmdline(const ws &s, IO io)
{
    cur_cmdline = s;
    /* skip the program name */
    size_t i = 0;
    if (i < s.size() && s[i] == '"') { i = s.find(u'"', 1); i = i == ws::npos ? s.size() : i + 1; }
    else while (i < s.size() && !is_sp(s[i]) && s[i] != '/') i++;
    int mode = 0;   /* 'c', 'k' */
    bool strip_s = false;
    while (i < s.size()) {
        if (s[i] != '/') { i++; continue; }
        if (i + 1 >= s.size()) break;
        char16_t o = lc(s[i + 1]);
        if (o == 'c' || o == 'k' || o == 'r') { mode = o == 'k' ? 'k' : 'c'; i += 2; break; }
        if (o == 's') { strip_s = true; i += 2; continue; }
        if (o == 'q') { echo_on = false; i += 2; continue; }
        if (o == 'v' || o == 'e') {
            size_t e = i + 2;
            while (e < s.size() && !is_sp(s[e]) && s[e] != '/' && s[e] != '"') e++;
            ws arg = lower(s.substr(i + 2, e - i - 2));
            if (o == 'v') delayed = arg == u":on";
            else ext_on = arg != u":off";
            i = e;
            continue;
        }
        i += 2;
    }
    con_out_handle = io.out;
    con_out_is_console = con_out_handle && con_out_handle != BAD && GetConsoleMode_()(con_out_handle, &con_out_orig_mode);
    if (con_out_is_console) set_con_mode(con_out_handle, con_out_orig_mode | CMD_CON_OUT_MODE);
    if (mode) {
        ws c = s.substr(i);
        size_t eol = c.find_first_of(u"\r\n");
        if (eol != ws::npos) c.resize(eol);
        size_t b = 0;
        while (b < c.size() && is_sp(c[b])) b++;
        c = c.substr(b);
        /* cmd /? : quotes kept only for exactly two quotes around an existing program name with blanks and no &<>@^| */
        size_t nq = std::count(c.begin(), c.end(), u'"');
        bool keep = false;
        if (!strip_s && nq == 2 && !c.empty() && c[0] == '"') {
            size_t e = c.find(u'"', 1);
            ws inner = c.substr(1, e - 1);
            keep = inner.find_first_of(u"&<>@^|") == ws::npos && inner.find_first_of(u" \t") != ws::npos && !find_program(inner).empty();
        }
        if (!keep && !c.empty() && c[0] == '"') {
            size_t last = c.find_last_of(u'"');
            c = last > 0 ? c.substr(1, last - 1) + c.substr(last + 1) : c.substr(1);
        }
        int rc = run_text(expand_percent(c), io, false);
        const bool ends = ctrl == EXIT_PROC && (mode == 'c' || !aborted);
        aborted = false;
        if (mode == 'c' || ends) return ends ? exit_code : (rc || (of_program && came) ? rc : errorlevel);
        ctrl = NONE;
    }
    /* commands from standard input */
    DWORD cm;
    bool console = GetConsoleMode_()(io.in, &cm);
    if (console && !mode) say(io, version_text() + u"\n(c) Microsoft Corporation. All rights reserved.\n");
    for (;;) {
        take(); by_code = caught = false;      /* a new prompt, or the next line, is what Ctrl+C gives here */
        if (console && echo_on) say(io, u"\n" + prompt_text());
        ws line;
        if (!read_line(io.in, line, true)) { if (pending()) continue; return 0; }
        take();                                /* (it came before this line) */
        run_text(expand_percent(line), io, false);
        const bool back = aborted;
        aborted = false;
        if (ctrl == EXIT_PROC && !back) return exit_code;
        ctrl = NONE;
    }
}

int cmd_run_inproc(const ws &cmdline, IO io)
{
    Ctrl s_ctrl = ctrl; int s_err = errorlevel, s_ec = exit_code;
    bool s_echo = echo_on, s_del = delayed, s_ext = ext_on, s_cd = call_direct, s_con = con_out_is_console;
    int s_ic = in_call;
    HANDLE s_ch = con_out_handle; DWORD s_cm = con_out_orig_mode;
    ws s_cl = cur_cmdline;
    std::vector<Ctx> s_ctxs; s_ctxs.swap(ctxs);
    std::vector<Local> s_locals; s_locals.swap(locals);
    std::vector<ws> s_dirs; s_dirs.swap(dirstack);
    std::vector<std::vector<std::pair<char16_t, ws>>> s_fv; s_fv.swap(for_vars);
    ChainReq s_cr = chain_req;
    std::vector<ws> s_env = env_snapshot();
    ws s_cwd = cwd();
    if (s_con) set_con_mode(s_ch, s_cm);
    ctrl = NONE; errorlevel = 0; exit_code = 0;
    echo_on = true; delayed = false; ext_on = true;
    chain_req = {}; in_call = 0; call_direct = false;
    inproc_depth++;
    const bool s_came = came;
    came = false;
    int rc = cmd_exec_cmdline(cmdline, io);
    if (came) __atomic_fetch_add(&events, 1, __ATOMIC_SEQ_CST);   /* it came to both, as to two processes */
    came = s_came;
    program_ended((DWORD)rc);                  /* as wait_exit */
    inproc_depth--;
    env_restore(s_env);
    SetCurrentDirectoryW_()(W(s_cwd));
    ctrl = s_ctrl; errorlevel = s_err; exit_code = s_ec;
    echo_on = s_echo; delayed = s_del; ext_on = s_ext; call_direct = s_cd; con_out_is_console = s_con;
    in_call = s_ic; con_out_handle = s_ch; con_out_orig_mode = s_cm;
    cur_cmdline = std::move(s_cl);
    ctxs.swap(s_ctxs); locals.swap(s_locals); dirstack.swap(s_dirs); for_vars.swap(s_fv);
    chain_req = s_cr;
    if (con_out_is_console) set_con_mode(con_out_handle, con_out_orig_mode | CMD_CON_OUT_MODE);
    return rc;
}

int cmd_main()
{
    const char16_t *cl = (const char16_t *)GetCommandLineW_()();
    ws mod_path;
    {
        std::vector<WCHAR> mod;
        DWORD cap = 1024;
        for (;;) {
            if (!tt::try_vec_grow(mod, cap)) break;
            mod.resize(cap);
            DWORD ml = GetModuleFileNameW_()(nullptr, mod.data(), cap);
            if (!ml) break;
            if (ml < cap) { mod_path.assign((const char16_t *)mod.data(), ml); break; }
            if (cap > UINT32_MAX / 2u) break;
            cap *= 2u;
        }
    }
    self_path = full_path(mod_path);
    IO io = { GetStdHandle_()((DWORD)-10), GetStdHandle_()((DWORD)-11), GetStdHandle_()((DWORD)-12) };
    if (tt_console_attached()) { tt_ctrl_count_in(&events); SetConsoleCtrlHandler_()(on_ctrl, TRUE); }
    int rc = cmd_exec_cmdline(ws(cl), io);
    if ((DWORD)rc == CONTROL_C_EXIT && came) tt_exit_signal = SIGINT;   /* so that the script of a host shell ends too */
    return rc;
}

} // namespace
} // namespace cli

int tt_cmd_main(void) { return cli::cmd_main(); }
