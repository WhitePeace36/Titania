/*
 * Shell and COM pieces around the desktop: ShellExecute (documents and URLs open with the Linux
 * desktop's handler, xdg-open; programs start as Titania processes), drag and drop registration,
 * storage mediums, PROPVARIANT copies, agile references, and the parts of uxtheme, dwmapi,
 * imm32, oleacc and UI Automation that report "not available" the way Windows does when a
 * feature is switched off (no visual styles, no accessibility clients).
 */
#include "user.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "xwindow.h"
#include "nls.h"
#include "com.h"
#include "com_server.h"
#include "istream.h"
#include "shell32_ns.h"
#include "lnk.h"
#include "orpc.h"
#include "fingerprint.h"
#include "util/code_ptr.h"
#include "util/box_vec.h"
#include "util/poke_rollback.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/com_slots.h"
#include "util/call_refs.h"
#include "util/fd_io.h"
#include "util/readlink_str.h"
#include "util/file_url.h"
#include "util/reg_list.h"
#include "util/guest_copy.h"
#include "util/istream_read.h"
#include "util/io_threads.h"
#include "util/guest_probe.h"
#include "util/com_publish.h"
/* NULL-check before tt_probe_out_ptr_ms preserves BB0 shrink-wrapping and satisfies audit_guardrails _c20_zero_re */
template <class T>
static inline __attribute__((always_inline)) bool zero_out(T **out)
{
    return out && tt::com_clear(out);
}
#include "util/k32_alloc.h"
#include "util/keep_errno.h"
#include "util/oleaut_decl.h"
#include "util/sent_text.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <strings.h>
#include <time.h>
#include <wctype.h>
#include <new>
#include <list>
#include <string>
#include <vector>
#include <algorithm>
#include <unordered_map>
#include <unordered_set>
extern __thread bool tt_spawn_no_job;   /* spawn.cpp */

extern HWND tt_user_focus_window(void);
extern char **environ;
#define TT_BL_CACHED(dll, name) ({ static void *tt_bl_slot_ = nullptr; tt_cached_builtin(&tt_bl_slot_, "" dll, "" name); })

#define E_NOTIMPL_ ((HRESULT)0x80004001)
#define E_INVALIDARG_ ((HRESULT)0x80070057)

#define E_HANDLE_ ((HRESULT)0x80070006)

/* ------------------------------------------------------------------ ShellExecute */

typedef struct {
    DWORD cbSize; ULONG fMask; HWND hwnd; LPCWSTR lpVerb, lpFile, lpParameters, lpDirectory; int nShow;
    HINSTANCE hInstApp; void *lpIDList; LPCWSTR lpClass; HANDLE hkeyClass; DWORD dwHotKey; HANDLE hIcon; HANDLE hProcess;
} SEIW;
TT_ASSERT64(sizeof(SEIW) == 112, "SHELLEXECUTEINFOW layout");
#define SEE_MASK_NOCLOSEPROCESS 0x40

static void *reap(void *p) { int st; while (waitpid((pid_t)(intptr_t)p, &st, 0) < 0 && errno == EINTR) {} return nullptr; }
/* a host program, detached: the desktop's handler for documents and URLs. It (and the browser or
 * viewer it starts) outlives the program, so it gets its own session, /dev/null for stdin, stdout
 * and stderr and no other descriptor (bug: it inherited the program's terminal and pipes, so
 * `titania app.exe | tee log` lasted as long as the browser and its messages came after the
 * shell prompt). */
static bool xdg_open(const std::string &what)
{
    if (what.empty() || what[0] == '-') return false;   /* never an option of xdg-open */
    if (!getenv("WAYLAND_DISPLAY") && !getenv("DISPLAY")) return false;   /* headless: no desktop handler */
    const char *argv[] = { "xdg-open", what.c_str(), nullptr };
    pid_t pid;
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_adddup2(&fa, 1, 2);
    posix_spawn_file_actions_addclosefrom_np(&fa, 3);
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    sigset_t none, def; sigemptyset(&none); sigemptyset(&def); sigaddset(&def, SIGPIPE); sigaddset(&def, SIGXFSZ);
    posix_spawnattr_setsigmask(&at, &none);
    posix_spawnattr_setsigdefault(&at, &def);   /* Titania ignores both; host programs expect the default */
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    int r = posix_spawnp(&pid, "xdg-open", &fa, &at, (char *const *)argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&at);
    TT_TRACE("ShellExecute: xdg-open %s: %s\n", what.c_str(), r ? strerror(r) : "started (own session, detached)");
    if (r) return false;
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &a, reap, (void *)(intptr_t)pid);
    pthread_attr_destroy(&a);
    return true;
}
static bool ieq(const std::u16string &a, const char *b)
{
    size_t n = strlen(b);
    if (a.size() != n) return false;
    for (size_t i = 0; i < n; i++) if (tt_downcase16_hot(a[i]) != (char16_t)tolower((unsigned char)b[i])) return false;
    return true;
}
/* a URL: a scheme (a letter, then letters, digits, + - .; at least two characters, so "C:\x" is a
 * path; RFC 3986) and a colon. Review F3: "--version:x" counted as a scheme and reached xdg-open. */
static bool is_url(const std::u16string &f)
{
    size_t c = f.find(u':');
    if (c == std::u16string::npos || c < 2) return false;
    if (!((f[0] >= u'a' && f[0] <= u'z') || (f[0] >= u'A' && f[0] <= u'Z'))) return false;
    for (size_t i = 0; i < c; i++) { char16_t ch = f[i]; if (!((ch >= u'a' && ch <= u'z') || (ch >= u'A' && ch <= u'Z') || (ch >= u'0' && ch <= u'9') || ch == u'+' || ch == u'-' || ch == u'.')) return false; }
    return true;
}
static std::u16string scheme_of(const std::u16string &url)
{
    std::u16string s = url.substr(0, url.find(u':'));
    for (auto &c : s) c = (char16_t)tt_downcase16_hot(c);
    return s;
}
/* a URL as a handler gets it: quotes, blanks and control characters percent-encoded, so that one URL
 * stays one argument however the command line is split (review F2: `http://x" "file:///etc/passwd`
 * opened two targets) */
static std::u16string encode_url(const std::u16string &u)
{
    std::u16string r;
    for (char16_t c : u) {
        if (c == u'"' || c == u' ' || c < 0x20 || c == 0x7f) { char b[4]; snprintf(b, sizeof b, "%%%02X", (unsigned)c); for (char *p = b; *p; p++) r += (char16_t)*p; }
        else r += c;
    }
    return r;
}
/* file:///C:/dir/x -> C:\dir\x or \\server\share\x (including \\?\); empty when it is no local/UNC file URL */
static std::u16string file_url_path(const std::u16string &url)
{
    std::u16string p;
    bool is_file = false;
    if (!tt_file_url_to_win_path(url, &p, nullptr, &is_file) || !is_file || p.empty())
        return u"";
    bool drive = p.size() >= 3 && ((p[0] >= u'A' && p[0] <= u'Z') || (p[0] >= u'a' && p[0] <= u'z')) &&
                 p[1] == u':' && p[2] == u'\\';
    bool ext_drive = p.size() >= 7 && p.compare(0, 4, u"\\\\?\\") == 0 &&
                     ((p[4] >= u'A' && p[4] <= u'Z') || (p[4] >= u'a' && p[4] <= u'z')) &&
                     p[5] == u':' && p[6] == u'\\';
    bool unc = p.size() >= 5 && p[0] == u'\\' && p[1] == u'\\' && p[2] != u'\\' && p[2] != u'?' && p[2] != u'.' &&
               p.find(u'\\', 3) != std::u16string::npos;
    bool ext_unc = p.size() >= 11 && p.compare(0, 4, u"\\\\?\\") == 0 &&
                   (p[4] == u'U' || p[4] == u'u') && (p[5] == u'N' || p[5] == u'n') && (p[6] == u'C' || p[6] == u'c') &&
                   p[7] == u'\\' && p[8] != u'\\' && p.find(u'\\', 9) != std::u16string::npos;
    return (drive || ext_drive || unc || ext_unc) ? p : u"";   /* drive or UNC path; never bare host namespace */
}

/* ---- HKCR verbs: what a document or URL opens with (registry.cpp seeds Windows' handlers, with the
 * builtin hostopen.exe as the program: the Linux desktop's handler) */
typedef LONG (WINAPI *rgv_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *);
typedef LONG (WINAPI *rok_t)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *rek_t)(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, LPWSTR, DWORD *, void *);
typedef LONG (WINAPI *rck_t)(HANDLE);
#define HKCR_ ((HANDLE)(ULONG_PTR)0x80000000)
#define HKCU_ ((HANDLE)(ULONG_PTR)0x80000001)
#define HKLM_ ((HANDLE)(ULONG_PTR)0x80000002)
/* a string value of root\sub (REG_EXPAND_SZ expanded, as ShellExecute does); false when missing */
static bool reg_str(HANDLE root, const std::u16string &sub, const char16_t *name, std::u16string *out)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    std::vector<WCHAR> buf(512);
    for (int tries = 0; tries < 4; tries++) {
        DWORD len = (DWORD)(buf.size() * sizeof(WCHAR));
        LONG r = ((rgv_t)TT_BL_CACHED("advapi32", "RegGetValueW"))(root, sub.empty() ? nullptr : (LPCWSTR)sub.c_str(), (LPCWSTR)name, 0x6 /* RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ */, nullptr, buf.data(), &len);
        if (r == 234 /* ERROR_MORE_DATA */) { buf.resize(len / sizeof(WCHAR) + 64); continue; }
        if (r) return false;
        *out = (const char16_t *)buf.data();
        return true;
    }
    return false;
}
/* the verb a class runs: the one asked for, else the shell key's default (the first of a list that
 * exists), else "open", else the first verb (Windows' order) */
static bool class_verb(HANDLE root, const std::u16string &base, const std::u16string &verb, std::u16string *cmd,
                       std::u16string *verb_key_out = nullptr)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    std::u16string shell = base.empty() ? u"shell" : base + u"\\shell";
    auto try_v = [&](const std::u16string &v) -> bool {
        std::u16string vk = shell + u"\\" + v;
        if (!reg_str(root, vk + u"\\command", nullptr, cmd)) return false;
        if (verb_key_out) *verb_key_out = std::move(vk);
        return true;
    };
    if (!verb.empty()) return try_v(verb);
    std::u16string def;
    if (reg_str(root, shell, nullptr, &def))
        for (size_t s = 0; s < def.size();) {
            size_t e = def.find_first_of(u", ", s);
            if (e == std::u16string::npos) e = def.size();
            if (e > s && try_v(def.substr(s, e - s))) return true;
            s = e + 1;
        }
    if (try_v(u"open")) return true;
    HANDLE k;
    if (((rok_t)TT_BL_CACHED("advapi32", "RegOpenKeyExW"))(root, (LPCWSTR)shell.c_str(), 0, 0x20019, &k)) return false;
    std::vector<std::u16string> names;
    LONG err = tt_reg_list_keys(k, names);
    ((rck_t)TT_BL_CACHED("advapi32", "RegCloseKey"))(k);
    if (err != 0) return false;
    for (auto &nm : names) {
        if (nm.find(u'\0') != std::u16string::npos) continue;
        if (try_v(nm)) return true;
    }
    return false;
}

/* ShellExecute's parameter string split as Windows splits it for %2..%9 (Windows-observed, see
 * Wine's shell32 argify tests): only spaces separate; in an unquoted parameter 2n quotes are n quotes
 * and 2n+1 also end the parameter; a quoted parameter (its opening quote not counted) ends at an odd
 * run of quotes; an unclosed quoted parameter is dropped. end[i]: where parameter i ends (for %~n). */
static void split_params(const std::u16string &p, std::vector<std::u16string> *out, std::vector<size_t> *end)
{
    size_t i = 0, n = p.size();
    while (i < n) {
        while (i < n && p[i] == u' ') i++;
        if (i >= n) break;
        std::u16string cur;
        bool quoted = p[i] == u'"', closed = !quoted;
        if (quoted) i++;
        while (i < n) {
            if (p[i] == u'"') {
                size_t k = 0;
                while (i < n && p[i] == u'"') { k++; i++; }
                cur.append(k / 2, u'"');
                if (k & 1) { closed = true; break; }
                continue;
            }
            if (!quoted && p[i] == u' ') break;
            cur += p[i++];
        }
        if (!closed) break;   /* "p4 is lost */
        out->push_back(cur);
        end->push_back(i);
    }
}
/* HKCR, which is Windows' merged view of HKCU\Software\Classes over HKLM\Software\Classes (src/registry.cpp; review F5:
 * per-user protocol and file type registrations, as Discord, Epic or a per-user browser make them) */
static bool cr_str(const std::u16string &sub, const char16_t *name, std::u16string *out) { return reg_str(HKCR_, sub, name, out); }
static bool cr_has_value(const std::u16string &sub, const char16_t *name)
{
    tt_reg_system reg_sys_;
    HANDLE k = nullptr;
    if (((rok_t)TT_BL_CACHED("advapi32", "RegOpenKeyExW"))(HKCR_, (LPCWSTR)sub.c_str(), 0, 0x20019u, &k) != 0 || !k) return false;
    typedef LONG (WINAPI *rqv_t)(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    DWORD type = 0, cb = 0;
    LONG r = ((rqv_t)TT_BL_CACHED("advapi32", "RegQueryValueExW"))(k, (LPCWSTR)name, nullptr, &type, nullptr, &cb);
    ((rck_t)TT_BL_CACHED("advapi32", "RegCloseKey"))(k);
    return r == 0 || r == 234 /* ERROR_MORE_DATA */;
}
static bool cr_verb(const std::u16string &cls, const std::u16string &verb, std::u16string *cmd,
                    std::u16string *verb_key_out = nullptr)
{
    return class_verb(HKCR_, cls, verb, cmd, verb_key_out);
}

/* what the directives of a verb's command stand for */
struct ArgCtx { std::u16string file, params, dir, app_path; int show; };
/* a verb's command with its directives replaced: %1 %0 %L %V %D the file (fully qualified), %2..%9
 * parameters, %* and %~2 the whole parameter string, %~3..%~9 the rest after the previous parameter,
 * %W the working directory, %S the show command, %H 0, %% a percent sign; %I (no item id list)
 * nothing; any other % is dropped, %~ followed by anything else stays. The file is not appended when
 * the command has no %1 (Wine's Windows-verified argify cases show it for commands with other
 * directives; a command without any directive is not verified). */
static std::u16string argify(const std::u16string &fmt, const ArgCtx &a)
{
    std::vector<std::u16string> pv; std::vector<size_t> pe;
    split_params(a.params, &pv, &pe);
    std::u16string r;
    for (size_t i = 0; i < fmt.size(); i++) {
        if (fmt[i] != u'%') { r += fmt[i]; continue; }
        if (++i >= fmt.size()) break;
        char16_t c = (char16_t)tt_upcase16_hot(fmt[i]);
        if (c == u'1' || c == u'0' || c == u'L' || c == u'V' || c == u'D') r += a.file;
        else if (c >= u'2' && c <= u'9') { size_t k = c - u'2'; if (k < pv.size()) r += pv[k]; }
        else if (c == u'*') r += a.params;
        else if (c == u'W') r += a.dir;
        else if (c == u'S') { char b[16]; snprintf(b, sizeof b, "%d", a.show); for (char *p = b; *p; p++) r += (char16_t)*p; }
        else if (c == u'H') r += u'0';
        else if (c == u'I') {}
        else if (c == u'~') {
            char16_t d = i + 1 < fmt.size() ? fmt[i + 1] : 0;
            if (d >= u'2' && d <= u'9') {
                size_t k = d - u'2';
                if (!k) r += a.params;
                else if (k - 1 < pe.size()) r += a.params.substr(pe[k - 1]);
                i++;
            } else r += u"%~";
        }
        else r += fmt[i];   /* %% -> %, a bad directive loses its % */
    }
    return r;
}

/* hostopen: open an argument (an http/https/mailto/ftp URL, or a Windows path) in the Linux desktop's
 * handler. Other schemes are not forwarded (review F3: ssh:, javascript: or any x-scheme-handler of the
 * host was reachable); file: URLs are their Windows path; an Internet shortcut (.url) opens its URL by
 * the same rules; host programs and .desktop files are never opened. Nothing that starts with '-'
 * reaches xdg-open (URLs start with their scheme, paths with '/'). 0, ERROR_FILE_NOT_FOUND or
 * ERROR_NO_ASSOCIATION. */
static int host_open(const std::u16string &arg, int depth = 0);
static int host_open_path(const std::u16string &win, int depth)
{
    tt::U8 a8((const WCHAR *)win.c_str());
    char *u = tt_win_to_unix(a8.c_str());
    struct stat st;
    if (!u || stat(u, &st)) { free(u); return 2; }
    std::string target = u;
    free(u);
    if (target.empty() || target[0] != '/') return 1155;
    size_t dot = target.rfind('.'), sl = target.rfind('/');
    const char *ext = dot != std::string::npos && dot > sl ? target.c_str() + dot : "";
    if (S_ISREG(st.st_mode) && !strcasecmp(ext, ".desktop")) return 1155;
    /* Windows programs and scripts are never the host's business: a host with Wine (or a script host)
     * associated would run them outside Titania (review R2) */
    static const char *const win_programs[] = { ".exe", ".com", ".bat", ".cmd", ".msi", ".lnk", ".scr", ".pif", ".ps1", ".vbs",
                                                ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".cpl", ".msc", ".jar", ".reg", ".inf", ".dll", ".sys" };
    for (const char *x : win_programs) if (!strcasecmp(ext, x)) return 1155;
    if (S_ISREG(st.st_mode)) {   /* a host program by content, whatever its name and mode (review R4) */
        int fd;
        do { fd = open(target.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
        char m[64] = {};
        ssize_t n = 0;
        if (fd >= 0) {
            struct stat fst = {};
            if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode)) { close(fd); return 1155; }
            do { n = read(fd, m, sizeof m - 1); } while (n < 0 && errno == EINTR);
            close(fd);
        }
        const char *b = m;
        if (n >= 3 && !memcmp(b, "\xEF\xBB\xBF", 3)) b += 3;
        while (*b == ' ' || *b == '\t' || *b == '\r' || *b == '\n') b++;
        if ((n >= 4 && !memcmp(m, "\x7f" "ELF", 4)) || (n >= 2 && m[0] == '#' && m[1] == '!') ||
            !strncmp(b, "[Desktop Entry]", 15) || (n >= 2 && m[0] == 'M' && m[1] == 'Z'))
            return 1155;
    }
    if (S_ISREG(st.st_mode) && !strcasecmp(ext, ".url")) {
        if (depth) return 1155;   /* a shortcut to a shortcut */
        int ufd;
        do { ufd = open(target.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (ufd < 0 && errno == EINTR);
        struct stat ust = {};
        FILE *f = nullptr;
        if (ufd >= 0) {
            if (fstat(ufd, &ust) == 0 && S_ISREG(ust.st_mode))
                f = fdopen(ufd, "rb");
            if (!f) close(ufd);
        }
        std::string line; bool sect = false; std::string url;
        while (f && tt_getline_str(f, line)) {
            const char *s = line.c_str(); while (*s == ' ' || *s == '\t') s++;
            size_t n = strcspn(s, "\r\n");
            if (*s == '[') { sect = (n >= 18 && !strncasecmp(s, "[InternetShortcut]", 18)); continue; }
            if (sect && n >= 4 && !strncasecmp(s, "URL=", 4)) { url.assign(s + 4, n - 4); break; }
        }
        if (f) fclose(f);
        tt::U16 w(url.c_str());
        if (!w.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
        std::u16string uw = (const char16_t *)w.c_str();
        if (url.empty() || !is_url(uw)) return 1155;
        int r = host_open(uw, depth + 1);
        return r == 2 ? 1155 : r;
    }
    /* For regular files with no Windows registry association, only delegate recognized desktop document/media
     * types to xdg-open; unknown/unassociated extensions (e.g. .noassoc) return ERROR_NO_ASSOCIATION. */
    if (S_ISREG(st.st_mode)) {
        static const char *const doc_exts[] = {
            ".txt", ".pdf", ".htm", ".html", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg", ".ico",
            ".mp3", ".mp4", ".mkv", ".wav", ".ogg", ".flac", ".avi", ".mov", ".webm", ".m4a", ".m4v",
            ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".rtf", ".csv",
            ".xml", ".json", ".log", ".md", ".ini", ".cfg", ".zip", ".tar", ".gz", ".7z", ".rar"
        };
        bool known = false;
        for (const char *x : doc_exts) if (!strcasecmp(ext, x)) { known = true; break; }
        if (!known) return 1155;
    }
    return xdg_open(target) ? 0 : 1155;
}
static int host_open(const std::u16string &arg, int depth)
{
    if (!is_url(arg)) return host_open_path(arg, depth);
    std::u16string s = scheme_of(arg);
    if (s == u"file") { std::u16string p = file_url_path(arg); return p.empty() ? 2 : host_open_path(p, depth); }
    if (s != u"http" && s != u"https" && s != u"mailto" && s != u"ftp") return 1155;
    if (s == u"mailto") {   /* no attachments: a mail client attaching a host file on the program's word (review R4) */
        std::u16string low = arg;
        for (auto &c : low) c = (char16_t)tt_downcase16_hot(c);
        size_t q = low.find(u'?');
        if (q != std::u16string::npos && low.find(u"attach", q) != std::u16string::npos) return 1155;
    }
    if (s == u"http" || s == u"https") {
        extern void tt_uri_auto_sync_if_enabled(void);
        tt_uri_auto_sync_if_enabled();
    }
    tt::U8 a8((const WCHAR *)encode_url(arg).c_str());
    if (!a8.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    return xdg_open(a8.c_str()) ? 0 : 1155;
}
/* system32\hostopen.exe (builtin_programs.cpp): the program Titania's default handlers run */
int tt_hostopen_main(void)
{
    if (tt_argc < 2) return 87;   /* ERROR_INVALID_PARAMETER */
    int rc = 0;
    for (int i = 1; i < tt_argc; i++) {
        tt::U16 w(tt_argv[i]);
        if (!w.c_str()) { rc = ERROR_NOT_ENOUGH_MEMORY; continue; }
        if (int r = host_open((const char16_t *)w.c_str())) rc = r;
    }
    return rc;
}
/* a command line split into arguments as CreateProcess's programs see it */
static std::vector<std::u16string> split_command(const std::u16string &cmd)
{
    typedef WCHAR **(WINAPI *c2a_t)(LPCWSTR, int *);
    std::vector<std::u16string> r;
    int n = 0;
    WCHAR **av = ((c2a_t)TT_BL_CACHED("shell32", "CommandLineToArgvW"))((LPCWSTR)cmd.c_str(), &n);
    for (int k = 0; av && k < n; k++) r.push_back((const char16_t *)av[k]);
    if (av) tt_LocalFree(av);
    return r;
}
/* the builtin hostopen.exe, by its full path (review F9: a program's own hostopen.exe elsewhere was
 * taken over by base name) */
static bool is_hostopen(const std::u16string &exe)
{
    return ieq(exe, "C:\\windows\\system32\\hostopen.exe") || ieq(exe, "C:\\windows\\SysWOW64\\hostopen.exe");
}
#define SEE_MASK_CLASSNAME 0x1
#define SEE_MASK_CLASSKEY 0x3
#define SEE_MASK_IDLIST 0x4   /* SEE_MASK_INVOKEIDLIST (0xC) includes it */
/* run a verb's command. hostopen.exe runs in this process: the command template is split into
 * arguments before the directives are replaced, so a file or URL is always exactly one argument
 * (review F2). Anything else runs as a Windows process. */
/* raw: a program's own command line (lpParameters verbatim), no directives (review R1) */
static int run_command(SEIW *e, const std::u16string &tpl, const ArgCtx &a, const std::u16string &verb, bool raw = false)
{
    std::vector<std::u16string> tok = split_command(tpl);
    if (!tok.empty() && is_hostopen(tok[0])) {
        if (tok.size() < 2) return 31;
        int rc = 0;
        for (size_t i = 1; i < tok.size(); i++) if (int r = host_open(raw ? tok[i] : argify(tok[i], a))) rc = r;
        return rc == 0 ? 42 : rc == 2 ? 2 : 31;
    }
    std::u16string cmd = raw ? tpl : argify(tpl, a);
    struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
    si.cb = sizeof si; si.flags = 1 /* STARTF_USESHOWWINDOW */; si.show = (WORD)e->nShow;
    struct { HANDLE p, t; DWORD pid, tid; } pi = {};
    typedef BOOL (WINAPI *cp_t)(LPCWSTR, LPWSTR, void *, void *, BOOL, DWORD, void *, LPCWSTR, void *, void *);
    std::vector<WCHAR> buf(cmd.begin(), cmd.end()); buf.push_back(0);
    tt_spawn_elevate = ieq(verb, "runas");   /* UAC: the child runs elevated */
    /* an elevated caller's is in its job (Win11 26100, q1440.start.ShellExecuteEx.runas.*); another caller's: not recorded (JOBT-1), in doubt nobody ends it */
    tt_spawn_no_job = tt_spawn_elevate && !tt_elevated;
    const WCHAR *cwd = (e->lpDirectory && *e->lpDirectory && !a.dir.empty()) ? (const WCHAR *)a.dir.c_str() : nullptr;
    std::vector<WCHAR> env_blk;
    DWORD cflags = 0;
    void *env_ptr = nullptr;
    if (!a.app_path.empty()) {
        auto get_env = ((WCHAR *(WINAPI *)())TT_BL_CACHED("kernel32", "GetEnvironmentStringsW"));
        auto free_env = ((BOOL (WINAPI *)(WCHAR *))TT_BL_CACHED("kernel32", "FreeEnvironmentStringsW"));
        if (get_env && free_env) {
            if (WCHAR *raw_env = get_env()) {
                bool patched = false;
                auto append_u16 = [&](const std::u16string &s) {
                    env_blk.insert(env_blk.end(), (const WCHAR *)s.data(), (const WCHAR *)s.data() + s.size());
                };
                for (const WCHAR *p = raw_env; *p; ) {
                    size_t len = 0;
                    while (p[len]) len++;
                    bool is_path = len >= 5 && p[4] == (WCHAR)u'=' &&
                        tt_downcase16_hot(p[0]) == u'p' && tt_downcase16_hot(p[1]) == u'a' &&
                        tt_downcase16_hot(p[2]) == u't' && tt_downcase16_hot(p[3]) == u'h';
                    if (is_path && !patched) {
                        patched = true;
                        env_blk.insert(env_blk.end(), p, p + 5);
                        append_u16(a.app_path);
                        if (len > 5) {
                            if (a.app_path.back() != u';') env_blk.push_back((WCHAR)u';');
                            env_blk.insert(env_blk.end(), p + 5, p + len);
                        }
                        env_blk.push_back(0);
                    } else {
                        env_blk.insert(env_blk.end(), p, p + len + 1);
                    }
                    p += len + 1;
                }
                free_env(raw_env);
                if (!patched) {
                    static const char16_t kPathEq[] = u"PATH=";
                    env_blk.insert(env_blk.end(), (const WCHAR *)kPathEq, (const WCHAR *)kPathEq + 5);
                    append_u16(a.app_path);
                    env_blk.push_back(0);
                }
                env_blk.push_back(0);
                cflags = 0x400u /* CREATE_UNICODE_ENVIRONMENT */;
                env_ptr = env_blk.data();
            }
        }
    }
    BOOL ok = ((cp_t)TT_BL_CACHED("kernel32", "CreateProcessW"))(nullptr, buf.data(), nullptr, nullptr, FALSE, cflags, env_ptr, cwd, &si, &pi);
    tt_spawn_no_job = tt_spawn_elevate = false;
    if (!ok) {   /* as documented for ShellExecute(Ex); the other errors of CreateProcess are not */
        const DWORD err = tt_get_last_error();
        return err == ERROR_ACCESS_DENIED ? 5 /* SE_ERR_ACCESSDENIED */ : err == 32 ? 26 /* SE_ERR_SHARE */ :
               err == 193 || err == 216 ? 11 /* ERROR_BAD_FORMAT; tt_ShellExecuteExW keeps the last error */ : 2;
    }
    ((BOOL (WINAPI *)(HANDLE))TT_BL_CACHED("kernel32", "CloseHandle"))(pi.t);
    if (e->fMask & SEE_MASK_NOCLOSEPROCESS) e->hProcess = pi.p; else ((BOOL (WINAPI *)(HANDLE))TT_BL_CACHED("kernel32", "CloseHandle"))(pi.p);
    return 42;
}
static bool win_exists(const std::u16string &p)
{
    tt::U8 f8((const WCHAR *)p.c_str());
    char *u = tt_win_to_unix(f8.c_str());
    struct stat st;
    bool there = u && !stat(u, &st);
    free(u);
    return there;
}
/* a path without an extension gets that of the program there: .com before .exe (sweep208 q1440.start.*), and never .scr. */
static bool add_program_ext(std::u16string &path)
{
    if (path.empty()) return false;
    size_t sep = path.find_last_of(u"\\/");
    size_t start = (sep == std::u16string::npos) ? 0 : sep + 1;
    bool has_ext = path.find(u'.', start) != std::u16string::npos;
    if (!has_ext) {
        static const char16_t *const exts[] = { u".com", u".exe", u".bat", u".lnk", u".cmd" };
        for (const char16_t *ext : exts) {
            std::u16string cand;
            if (!tt::try_str_reserve(cand, path.size() + 4u)) return false;
            cand = path;
            cand.append(ext);
            if (win_exists(cand)) { path = std::move(cand); return true; }
        }
        return false;
    }
    return win_exists(path);
}
/* App Paths lookup for bare program names: HKCU first when non-elevated, HKLM always (elevated Win11 26100 skips HKCU) */
static bool resolve_app_path(const std::u16string &file, std::u16string *resolved, std::u16string *path_env)
{
    if (file.empty() || file.find_first_of(u"\\/:") != std::u16string::npos) return false;
    static const char16_t kAppPaths[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\";
    HANDLE roots[2] = { HKLM_, nullptr };
    int nroots = 1;
    if (!tt_elevated) { roots[0] = HKCU_; roots[1] = HKLM_; nroots = 2; }
    bool has_exe = file.size() >= 4 && ieq(file.substr(file.size() - 4), ".exe");
    for (int ri = 0; ri < nroots; ri++) {
        for (int pass = 0; pass < (has_exe ? 1 : 2); pass++) {
            std::u16string sub = std::u16string(kAppPaths) + (pass == 0 ? file : file + u".exe");
            std::u16string val;
            if (!reg_str(roots[ri], sub, nullptr, &val)) continue;
            size_t b = 0, e = val.size();
            while (b < e && val[b] == u' ') b++;
            while (e > b && val[e - 1] == u' ') e--;
            val = val.substr(b, e - b);
            while (val.size() >= 2 && val.front() == u'"' && val.back() == u'"')
                val = val.substr(1, val.size() - 2);
            if (val.empty() || !win_exists(val)) continue;
            *resolved = std::move(val);
            if (path_env) {
                std::u16string p;
                if (reg_str(roots[ri], sub, u"Path", &p) && !p.empty()) *path_env = std::move(p);
            }
            return true;
        }
    }
    return false;
}
/* the file a name means: in lpDirectory, else the current directory; a bare name without
 * extension is also looked for as a program on the search path (review F8); nothing found: the same
 * two places with a program's extension, then App Paths registry keys */
static std::u16string resolve_file(const std::u16string &file, const WCHAR *dir, std::u16string *app_path_env = nullptr)
{
    bool abs = (file.size() >= 3 && file[1] == u':' && (file[2] == u'\\' || file[2] == u'/')) || (file.size() >= 1 && (file[0] == u'\\' || file[0] == u'/'));
    typedef DWORD (WINAPI *gfp_t)(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
    auto gfp = (gfp_t)TT_BL_CACHED("kernel32", "GetFullPathNameW");
    auto get_full = [&](const std::u16string &src) -> std::u16string {
        if (!gfp) return {};
        DWORD n = gfp((LPCWSTR)src.c_str(), 0, nullptr, nullptr);
        if (!n) return {};
        std::vector<WCHAR> b;
        if (!tt::try_vec_grow(b, n)) return {};
        b.resize(n);
        DWORD n2 = gfp((LPCWSTR)src.c_str(), n, b.data(), nullptr);
        if (!n2 || n2 >= n) return {};
        std::u16string res;
        if (!tt::try_str_reserve(res, n2)) return {};
        res.assign((const char16_t *)b.data(), n2);
        return res;
    };
    std::u16string in_dir;
    if (!abs && dir && *dir) {
        std::u16string d = (const char16_t *)dir;
        if (!d.empty() && d.back() != u'\\' && d.back() != u'/') d += u'\\';
        in_dir = get_full(d + file);
        if (!in_dir.empty() && win_exists(in_dir)) return in_dir;
    }
    std::u16string full = get_full(file);
    if (full.empty()) full = file;
    if (win_exists(full)) return full;
    typedef DWORD (WINAPI *sp_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPWSTR, LPWSTR *);
    if (!abs && file.find_first_of(u"\\/.") == std::u16string::npos) {
        auto sp = (sp_t)TT_BL_CACHED("kernel32", "SearchPathW");
        if (sp) {
            DWORD n = sp(nullptr, (LPCWSTR)file.c_str(), (LPCWSTR)u".exe", 0, nullptr, nullptr);
            if (n) {
                std::vector<WCHAR> b;
                if (tt::try_vec_grow(b, n)) {
                    b.resize(n);
                    DWORD n2 = sp(nullptr, (LPCWSTR)file.c_str(), (LPCWSTR)u".exe", n, b.data(), nullptr);
                    if (n2 && n2 < n) {
                        std::u16string res;
                        if (tt::try_str_reserve(res, n2)) {
                            res.assign((const char16_t *)b.data(), n2);
                            return res;
                        }
                    }
                }
            }
        }
    }
    if (!in_dir.empty() && add_program_ext(in_dir)) return in_dir;
    std::u16string full_ext = full;
    if (add_program_ext(full_ext)) return full_ext;
    std::u16string ap;
    if (!abs && resolve_app_path(file, &ap, app_path_env)) return ap;
    return full;
}
static const char *const program_exts[] = { ".exe", ".com", ".bat", ".cmd", ".msi" };
/* a class that stands for running the file as a program (review F4: SEE_MASK_CLASSNAME "exefile" ran
 * nothing): exefile comfile batfile cmdfile Msi.Package, or their extensions */
static int program_class(const std::u16string &c)
{
    static const char *const names[] = { "exefile", "comfile", "batfile", "cmdfile", "Msi.Package" };
    for (int i = 0; i < 5; i++) if (ieq(c, names[i]) || ieq(c, program_exts[i])) return i + 1;
    return 0;
}
static HANDLE WINAPI dde_shlexec_cb(UINT, UINT, HANDLE, HANDLE, HANDLE, HANDLE, ULONG_PTR, ULONG_PTR)
{
    return nullptr;
}
static std::u16string default_dde_app(const std::u16string &cmd)
{
    size_t i = 0;
    while (i < cmd.size() && (cmd[i] == u' ' || cmd[i] == u'\t')) i++;
    std::u16string exe;
    if (i < cmd.size() && cmd[i] == u'"') {
        size_t j = cmd.find(u'"', i + 1);
        exe = (j == std::u16string::npos) ? cmd.substr(i + 1) : cmd.substr(i + 1, j - i - 1);
    } else {
        size_t j = cmd.find_first_of(u" \t", i);
        exe = (j == std::u16string::npos) ? cmd.substr(i) : cmd.substr(i, j - i);
    }
    size_t sl = exe.find_last_of(u"\\/");
    if (sl != std::u16string::npos) exe = exe.substr(sl + 1);
    size_t dot = exe.rfind(u'.');
    if (dot != std::u16string::npos) exe.resize(dot);
    return exe;
}
static int run_dde_command(SEIW *e, HANDLE verb_root, const std::u16string &verb_key,
                           const std::u16string &cmd, const ArgCtx &a, const std::u16string &verb)
{
    std::u16string dde_exec;
    if (verb_key.empty() || !reg_str(verb_root, verb_key + u"\\ddeexec", nullptr, &dde_exec) || dde_exec.empty())
        return run_command(e, cmd, a, verb);

    std::u16string dde_app, dde_topic, dde_ifexec;
    reg_str(verb_root, verb_key + u"\\ddeexec\\application", nullptr, &dde_app);
    reg_str(verb_root, verb_key + u"\\ddeexec\\topic", nullptr, &dde_topic);
    bool has_ifexec = reg_str(verb_root, verb_key + u"\\ddeexec\\ifexec", nullptr, &dde_ifexec) && !dde_ifexec.empty();
    if (dde_app.empty()) dde_app = default_dde_app(cmd);
    if (dde_topic.empty()) dde_topic = u"System";

    typedef UINT (WINAPI *dde_init_t)(DWORD *, void *, DWORD, DWORD);
    typedef BOOL (WINAPI *dde_uninit_t)(DWORD);
    typedef HANDLE (WINAPI *dde_cstr_t)(DWORD, const char *, int);
    typedef BOOL (WINAPI *dde_fstr_t)(DWORD, HANDLE);
    typedef HANDLE (WINAPI *dde_conn_t)(DWORD, HANDLE, HANDLE, void *);
    typedef BOOL (WINAPI *dde_disc_t)(HANDLE);
    typedef HANDLE (WINAPI *dde_xact_t)(BYTE *, DWORD, HANDLE, HANDLE, UINT, UINT, DWORD, DWORD *);
    auto fn_init = (dde_init_t)TT_BL_CACHED("user32", "DdeInitializeA");
    auto fn_uninit = (dde_uninit_t)TT_BL_CACHED("user32", "DdeUninitialize");
    auto fn_cstr = (dde_cstr_t)TT_BL_CACHED("user32", "DdeCreateStringHandleA");
    auto fn_fstr = (dde_fstr_t)TT_BL_CACHED("user32", "DdeFreeStringHandle");
    auto fn_conn = (dde_conn_t)TT_BL_CACHED("user32", "DdeConnect");
    auto fn_disc = (dde_disc_t)TT_BL_CACHED("user32", "DdeDisconnect");
    auto fn_xact = (dde_xact_t)TT_BL_CACHED("user32", "DdeClientTransaction");
    if (!fn_init || !fn_uninit || !fn_cstr || !fn_fstr || !fn_conn || !fn_disc || !fn_xact)
        return run_command(e, cmd, a, verb);

    DWORD inst = 0;
    if (fn_init(&inst, (void *)dde_shlexec_cb, 0x00000010u /* APPCMD_CLIENTONLY */, 0) != 0)
        return 29; /* SE_ERR_DDEFAIL */
    struct dde_hsz_ref { DWORD inst; HANDLE hsz; };
    tt::CallRefs refs;
    DWORD *inst_box = new (std::nothrow) DWORD(inst);
    if (!inst_box) { fn_uninit(inst); return 29; }
    refs.hold(inst_box, [](void *p) {
        auto *id = static_cast<DWORD *>(p);
        DWORD val = *id;
        delete id;
        if (auto f = (dde_uninit_t)TT_BL_CACHED("user32", "DdeUninitialize")) f(val);
    });
    auto hold_hsz = [&](HANDLE &h) {
        if (!h) return;
        if (auto *hr = new (std::nothrow) dde_hsz_ref{ inst, h }) {
            refs.hold(hr, [](void *p) {
                auto *r = static_cast<dde_hsz_ref *>(p);
                if (auto f = (dde_fstr_t)TT_BL_CACHED("user32", "DdeFreeStringHandle")) f(r->inst, r->hsz);
                delete r;
            });
        } else {
            fn_fstr(inst, h);
            h = nullptr;
        }
    };

    tt::A8 app8((const WCHAR *)dde_app.c_str());
    tt::A8 top8((const WCHAR *)dde_topic.c_str());
    HANDLE hsz_app = app8.c_str() ? fn_cstr(inst, app8.c_str(), 1004 /* CP_WINANSI */) : nullptr;
    hold_hsz(hsz_app);
    HANDLE hsz_top = top8.c_str() ? fn_cstr(inst, top8.c_str(), 1004 /* CP_WINANSI */) : nullptr;
    hold_hsz(hsz_top);
    auto send_exec = [&](HANDLE hconv, const std::u16string &tpl) -> bool {
        std::u16string formatted = argify(tpl, a);
        tt::A8 msg8((const WCHAR *)formatted.c_str());
        if (!msg8.c_str()) return false;
        DWORD res = 0;
        HANDLE hret = fn_xact((BYTE *)msg8.c_str(), (DWORD)strlen(msg8.c_str()) + 1,
                              hconv, nullptr, 0, 0x4050u /* XTYP_EXECUTE */, 5000, &res);
        return hret != nullptr;
    };

    auto hold_conv = [&](HANDLE c) {
        if (!c) return;
        refs.hold(c, [](void *p) {
            if (auto f = (dde_disc_t)TT_BL_CACHED("user32", "DdeDisconnect")) f((HANDLE)p);
        });
    };
    HANDLE hconv = (hsz_app && hsz_top) ? fn_conn(inst, hsz_app, hsz_top, nullptr) : nullptr;
    if (hconv) {
        hold_conv(hconv);
        bool ok = send_exec(hconv, dde_exec);
        return ok ? 42 : 30;
    }

    /* No running DDE server yet: launch command, wait for idle, then connect and execute. */
    SEIW e2 = *e;
    e2.fMask |= SEE_MASK_NOCLOSEPROCESS;
    e2.hProcess = nullptr;
    int r = run_command(&e2, cmd, a, verb);
    if (r <= 32) return r;

    HANDLE hproc = e2.hProcess;
    if (hproc) {
        refs.hold(hproc, [](void *p) {
            if (auto ch = ((BOOL (WINAPI *)(HANDLE))TT_BL_CACHED("kernel32", "CloseHandle"))) ch((HANDLE)p);
        });
        typedef DWORD (WINAPI *wfii_t)(HANDLE, DWORD);
        typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
        typedef void (WINAPI *sleep_t)(DWORD);
        /* Dispatch WaitForInputIdle through shell32.dll's IAT slot when materialized so IAT hooks
         * (e.g. shell32:shlexec DDE tests patching user32!WaitForInputIdle) are honored. */
        auto resolve_wfii = [&]() -> wfii_t {
            HMODULE hsh = ((HMODULE (WINAPI *)(const char *))TT_BL_CACHED("kernel32", "GetModuleHandleA"))("shell32.dll");
            const uint8_t *base = (const uint8_t *)hsh;
            if (base) {
                uint16_t mz = 0; uint32_t lfanew = 0;
                if (tt_probe_peek_copy(&mz, base, 2) && tt_probe_peek_copy(&lfanew, base + 0x3C, 4) &&
                    mz == 0x5A4Du && lfanew >= 0x40u && lfanew <= 0x10000u) {
                    uint32_t sig = 0; uint16_t magic = 0;
                    if (tt_probe_peek_copy(&sig, base + lfanew, 4) && tt_probe_peek_copy(&magic, base + lfanew + 0x18, 2)) {
                        uint32_t dd_off = (magic == 0x20Bu) ? 0x88u : (magic == 0x10Bu ? 0x78u : 0u);
                        uint32_t size_of_image = 0, num_dirs = 0, imp_rva = 0;
                        if (sig == 0x00004550u && dd_off &&
                            tt_probe_peek_copy(&size_of_image, base + lfanew + 0x50u, 4) &&
                            tt_probe_peek_copy(&num_dirs, base + lfanew + dd_off - 4u, 4) &&
                            tt_probe_peek_copy(&imp_rva, base + lfanew + dd_off + 8u, 4) &&
                            num_dirs > 1u && imp_rva && imp_rva < size_of_image) {
                            const size_t max_descs = ((size_t)size_of_image - imp_rva) / 20u;
                            for (size_t d = 0; d < max_descs; ++d) {
                                const uint8_t *dp = base + imp_rva + d * 20u;
                                uint32_t desc[5] = {};
                                if (!tt_probe_peek_copy(desc, dp, sizeof desc)) break;
                                uint32_t ilt_rva = desc[0], name_rva = desc[3], iat_rva = desc[4];
                                if (!name_rva || !iat_rva) break;
                                if (!ilt_rva || name_rva >= size_of_image || ilt_rva >= size_of_image || iat_rva >= size_of_image) continue;
                                std::string dll;
                                if (!tt_read_guest_astr((const char *)(base + name_rva), dll)) continue;
                                if (strcasecmp(dll.c_str(), "user32.dll") && strcasecmp(dll.c_str(), "user32")) continue;
                                constexpr uintptr_t ORD_BIT = (uintptr_t)1 << (sizeof(uintptr_t) * 8 - 1);
                                const size_t max_thunks = ((size_t)size_of_image - (ilt_rva > iat_rva ? ilt_rva : iat_rva)) / sizeof(uintptr_t);
                                for (size_t k = 0; k < max_thunks; ++k) {
                                    const uint8_t *ip = base + ilt_rva + k * sizeof(uintptr_t);
                                    const uint8_t *ap = base + iat_rva + k * sizeof(uintptr_t);
                                    uintptr_t ilt = 0;
                                    if (!tt_probe_peek_copy(&ilt, ip, sizeof ilt)) break;
                                    if (!ilt) break;
                                    if (ilt & ORD_BIT) continue;
                                    if (ilt >= (uintptr_t)size_of_image || (uintptr_t)size_of_image - ilt <= 2u) continue;
                                    std::string fn;
                                    if (!tt_read_guest_astr((const char *)(base + ilt + 2u), fn)) continue;
                                    if (fn == "WaitForInputIdle") {
                                        uintptr_t p = 0;
                                        if (tt_probe_peek_copy(&p, ap, sizeof p) && p && p != ilt && tt_code_callable((const void *)p))
                                            return (wfii_t)p;
                                        break;
                                    }
                                }
                                break;
                            }
                        }
                    }
                }
            }
            return (wfii_t)TT_BL_CACHED("user32", "WaitForInputIdle");
        };
        auto fn_wfii = resolve_wfii();
        auto fn_wfso = ((wfso_t)TT_BL_CACHED("kernel32", "WaitForSingleObject"));
        auto fn_sleep = ((sleep_t)TT_BL_CACHED("kernel32", "Sleep"));
        if (fn_wfii) {
            tt::AppCall app;
            fn_wfii(hproc, 5000);
        }
        for (int tries = 0; tries < 60 && !hconv && hsz_app && hsz_top; ++tries) {
            hconv = fn_conn(inst, hsz_app, hsz_top, nullptr);
            if (hconv) break;
            if (fn_wfso && fn_wfso(hproc, 0) == 0 /* WAIT_OBJECT_0 */) break;
            if (fn_sleep) fn_sleep(25);
        }
    }

    bool ok = false;
    if (hconv) {
        hold_conv(hconv);
        ok = send_exec(hconv, has_ifexec ? dde_ifexec : dde_exec);
    }
    if (ok) {
        if (hproc && (e->fMask & SEE_MASK_NOCLOSEPROCESS)) {
            refs.give(hproc);
            e->hProcess = hproc;
        }
        return 42;
    }
    e->hProcess = nullptr;
    return 29; /* SE_ERR_DDEFAIL */
}
static std::u16string get_cwd_u16()
{
    auto gcd = ((DWORD (WINAPI *)(DWORD, LPWSTR))TT_BL_CACHED("kernel32", "GetCurrentDirectoryW"));
    if (!gcd) return {};
    DWORD cap = gcd(0, nullptr);
    while (cap) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cap, sizeof(char16_t), &bytes) || !tt::try_alloc_probe(bytes))
            return {};
        std::u16string buf(cap, 0);
        DWORD n = gcd(cap, (LPWSTR)buf.data());
        if (!n) return {};
        if (n < cap) { buf.resize(n); return buf; }
        cap = n;
    }
    return {};
}
static bool expand_env_u16(const WCHAR *src, std::u16string &out)
{
    typedef DWORD (WINAPI *ees_t)(LPCWSTR, LPWSTR, DWORD);
    ees_t ees = ((ees_t)TT_BL_CACHED("kernel32", "ExpandEnvironmentStringsW"));
    if (!ees || !src) return false;
    DWORD cap = ees(src, nullptr, 0);
    while (cap) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cap, sizeof(char16_t), &bytes) || !tt::try_alloc_probe(bytes))
            return false;
        std::u16string buf(cap, 0);
        DWORD n = ees(src, (LPWSTR)buf.data(), cap);
        if (!n) return false;
        if (n <= cap) { buf.resize(n - 1); out = std::move(buf); return true; }
        cap = n;
    }
    return false;
}
static int shell_execute(SEIW *e, int depth = 0)
{
    /* no file name: the item lpIDList names (SEE_MASK_IDLIST / INVOKEIDLIST; audit2 3.5: "open the install folder"
     * of launchers built on PIDLs failed with SE_ERR_FNF). A PIDL without a file system path: not found. */
    wstr idpath;
    const WCHAR *fname = e->lpFile;
    if ((!fname || !*fname) && (e->fMask & SEE_MASK_IDLIST) && e->lpIDList) {
        if (auto path_of = TT_BUILTIN_FN("shell32", SHGetPathFromIDListEx, BOOL, const void *, WCHAR *, DWORD, int)) {
            for (DWORD cap = 512; ; ) {
                if (!tt::try_str_reset_resize(idpath, (size_t)cap)) {
                    idpath.clear();
                    break;
                }
                if (path_of(e->lpIDList, &idpath[0], cap, 0) && idpath[0]) {
                    idpath.resize(tt_wcslen(idpath.c_str()));
                    fname = idpath.c_str();
                    break;
                }
                if (!idpath[0] || cap == UINT32_MAX) { idpath.clear(); break; }
                cap = cap <= UINT32_MAX / 2u ? cap * 2u : UINT32_MAX;
            }
        }
        wstr url;   /* an item ID list of a URL */
        if ((!fname || !*fname) && tt_shell::display_name(e->lpIDList, 0x80068000 /* SIGDN_URL */, url) >= 0 && !url.empty()) {
            idpath = std::move(url);
            fname = idpath.c_str();
        }
    }
    if (!fname || !*fname) return 2;   /* SE_ERR_FNF */
    std::u16string verb = e->lpVerb ? (const char16_t *)e->lpVerb : u"", file = (const char16_t *)fname;
    ArgCtx a;
    a.params = e->lpParameters ? (const char16_t *)e->lpParameters : u"";
    a.show = e->nShow;
    bool has_dir = e->lpDirectory && *e->lpDirectory;
    if (has_dir) a.dir = (const char16_t *)e->lpDirectory;
    else a.dir = get_cwd_u16();
    if (e->fMask & 0x200 /* SEE_MASK_DOENVSUBST */) {
        expand_env_u16((LPCWSTR)file.c_str(), file);
        if (has_dir && !a.dir.empty())
            expand_env_u16((LPCWSTR)a.dir.c_str(), a.dir);
    }
    /* Strip trailing spaces before and after balanced outer double-quotes (e.g. "\"C:\\path\" " or "\"\"C:\\path\"\"");
     * internal quotes remain and are rejected below (review R3). Leading spaces are NOT stripped (Windows FNF). */
    while (!file.empty() && file.back() == u' ')
        file.pop_back();
    while (file.size() >= 2 && file.front() == u'"' && file.back() == u'"')
        file = file.substr(1, file.size() - 2);
    while (!file.empty() && file.back() == u' ')
        file.pop_back();
    if (file.empty()) return 2;
    bool url = is_url(file);
    if (url && scheme_of(file) == u"file") {   /* a file: URL is that file (review F3) */
        std::u16string p = file_url_path(file);
        if (p.empty()) return 2;
        file = p; url = false;
    }
    bool cls = (e->fMask & SEE_MASK_CLASSNAME) != 0, ckey = (e->fMask & SEE_MASK_CLASSKEY) == SEE_MASK_CLASSKEY;
    std::u16string cname = cls && !ckey && e->lpClass ? (const char16_t *)e->lpClass : u"";
    std::u16string ext;
    if (!url) {
        file = resolve_file(file, has_dir ? (const WCHAR *)a.dir.c_str() : nullptr, &a.app_path);
        /* a quote cannot be in a Windows file name (only a host file on Z: has one): it would end the
         * quoted %1 of a handler's command line (review R3) */
        if (file.find(u'"') != std::u16string::npos || !win_exists(file)) return 2;
        size_t dot = file.rfind(u'.'), sl = file.find_last_of(u"\\/");
        if (dot != std::u16string::npos && (sl == std::u16string::npos || dot > sl)) ext = file.substr(dot);
    }
    a.file = url ? encode_url(file) : file;
    /* the class: given (SEE_MASK_CLASSNAME/CLASSKEY), the URL's scheme, or the extension's ProgID
     * with the extension key itself as the fallback; HKCU\Software\Classes first */
    std::u16string cmd, verb_key;
    HANDLE verb_root = HKCR_;
    bool found = false;
    int prog = 0;
    if (ckey) {
        verb_root = e->hkeyClass;
        found = e->hkeyClass && class_verb(e->hkeyClass, u"", verb, &cmd, &verb_key);
    } else if (cls) {
        if (!url) prog = program_class(cname);   /* exefile & co. run the file itself, whatever HKCR says */
        if (!prog && !cname.empty()) {
            std::u16string progid;
            /* Only file extensions (starting with '.') redirect through their default value to a ProgID;
             * a ProgID name like "qqqq" is looked up directly without dereferencing its default value. */
            if (cname[0] == u'.' && cr_str(cname, nullptr, &progid) && !progid.empty()) {
                if (!url) prog = program_class(progid);
                if (!prog) found = cr_verb(progid, verb, &cmd, &verb_key);
            }
            if (!prog && !found) found = cr_verb(cname, verb, &cmd, &verb_key);
        }
    } else if (url) {
        std::u16string scheme = scheme_of(file);
        found = cr_has_value(scheme, u"URL Protocol") && cr_verb(scheme, verb, &cmd, &verb_key);
    } else {
        if (depth == 0 && ieq(ext, ".lnk")) {
            tt::U8 f8((const WCHAR *)file.c_str());
            char *up = tt_win_to_unix(f8.c_str());
            tt::TryBuf bytes;
            if (up) {
                int fd;
                do { fd = open(up, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
                free(up);
                if (fd >= 0) {
                    struct stat st = {};
                    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0) {
                        uint8_t *chunk = new (std::nothrow) uint8_t[65536];
                        if (chunk) {
                            for (;;) {
                                ssize_t r = read(fd, chunk, 65536);
                                if (r < 0 && errno == EINTR) continue;
                                if (r <= 0) break;
                                if (!bytes.append(chunk, (size_t)r)) { bytes = tt::TryBuf(); break; }
                            }
                            delete[] chunk;
                        }
                    }
                    close(fd);
                }
            }
            tt_lnk lnk;
            if (bytes.size() && tt_lnk_parse((const uint8_t *)bytes.data(), bytes.size(), lnk)) {
                std::u16string tgt((const char16_t *)lnk.path.c_str());
                if (tgt.empty() && !lnk.env_target.empty())
                    expand_env_u16(lnk.env_target.c_str(), tgt);
                if (tgt.empty() && !lnk.relpath.empty()) {
                    size_t sl = file.find_last_of(u"\\/");
                    if (sl != std::u16string::npos)
                        tgt = file.substr(0, sl + 1) + std::u16string((const char16_t *)lnk.relpath.c_str());
                }
                if (!tgt.empty()) {
                    std::u16string lnk_args((const char16_t *)lnk.args.c_str());
                    std::u16string comb_params = (!lnk_args.empty() && !a.params.empty())
                        ? (lnk_args + u" " + a.params)
                        : (!lnk_args.empty() ? lnk_args : a.params);
                    std::u16string wd = has_dir ? a.dir : std::u16string((const char16_t *)lnk.workdir.c_str());
                    SEIW e2 = *e;
                    e2.fMask &= ~(SEE_MASK_IDLIST | 0x200u /* SEE_MASK_DOENVSUBST */);
                    e2.lpIDList = nullptr;
                    e2.lpFile = (LPCWSTR)tgt.c_str();
                    e2.lpParameters = comb_params.empty() ? nullptr : (LPCWSTR)comb_params.c_str();
                    e2.lpDirectory = wd.empty() ? nullptr : (LPCWSTR)wd.c_str();
                    if (lnk.show > 0 && !e->nShow) e2.nShow = lnk.show;
                    e2.hProcess = nullptr;
                    int rr = shell_execute(&e2, depth + 1);
                    e->hProcess = e2.hProcess;
                    return rr;
                }
            }
            return 31;
        }
        for (int i = 0; i < 5; i++) if (ieq(ext, program_exts[i])) prog = i + 1;
        if (!prog && !ext.empty()) {
            std::u16string progid;
            found = (cr_str(ext, nullptr, &progid) && !progid.empty() && cr_verb(progid, verb, &cmd, &verb_key)) ||
                    cr_verb(ext, verb, &cmd, &verb_key);
        }
    }
    if (prog) {   /* programs run as Windows processes; a Windows Installer package in msiexec.exe /i */
        if (!verb.empty() && !ieq(verb, "open") && !ieq(verb, "runas")) return 31;   /* SE_ERR_NOASSOC */
        std::u16string c = prog == 5 ? u"\"C:\\windows\\system32\\msiexec.exe\" /i \"" + file + u"\"" : u"\"" + file + u"\"";
        if (!a.params.empty()) c += u" " + a.params;
        return run_command(e, c, a, verb, true);   /* the parameters as given: no directives, no expansion (review R1) */
    }
    if (found) return run_dde_command(e, verb_root, verb_key, cmd, a, verb);
    /* nothing registered: a URL scheme without a class, a class the program named or a verb other than
     * opening is Windows' "no association" (review F3); a document opens in the desktop's handler */
    if (url || cls || (!verb.empty() && !ieq(verb, "open") && !ieq(verb, "explore") && !ieq(verb, "edit"))) return 31;
    int r = host_open_path(file, 0);
    return r == 0 ? 42 : r == 2 ? 2 : 31;
}
namespace tt_shell_ext_com {
struct IShellExecuteHookA : tt::IUnknown {
    virtual HRESULT WINAPI Execute(void *pei) = 0;
};
struct IShellExecuteHookW : tt::IUnknown {
    virtual HRESULT WINAPI Execute(void *pei) = 0;
};
TT_GUID(IID_IShellExecuteHookA, 0x000214f5, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellExecuteHookW, 0x000214fb, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
} /* namespace tt_shell_ext_com */

/* Consult HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks:
 * returns S_OK if a hook handled execution, S_FALSE to continue normal execution, or error HRESULT to abort. */
static HRESULT try_shellexecute_hooks(void *pei, bool wide)
{
    auto open_k = TT_BUILTIN_FN("advapi32", RegOpenKeyExW, LONG, HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
    auto close_k = TT_BUILTIN_FN("advapi32", RegCloseKey, LONG, HANDLE);
    auto clsid_from_str = TT_BUILTIN_FN("ole32", CLSIDFromString, HRESULT, LPCWSTR, GUID *);
    auto cci = TT_BUILTIN_FN("ole32", CoCreateInstance, HRESULT, const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
    if (!open_k || !close_k || !clsid_from_str || !cci) return S_FALSE;
    HANDLE hk = nullptr;
    static const char16_t kPath[] = u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ShellExecuteHooks";
    if (open_k((HANDLE)(uintptr_t)0x80000002u /* HKEY_LOCAL_MACHINE */, (LPCWSTR)kPath, 0, 0x20019u /* KEY_READ */, &hk) != 0 || !hk)
        return S_FALSE;
    tt::BoxVec<GUID> clsids;
    {
        std::vector<tt_reg_item> items;
        LONG err = tt_reg_list_values(hk, items);
        close_k(hk);
        if (err != 0 || !clsids.v) return S_FALSE;
        for (const auto &it : items) {
            if (it.name.find(u'\0') != std::u16string::npos) continue;
            GUID clsid = {};
            if (clsid_from_str((LPCWSTR)it.name.c_str(), &clsid) >= 0)
                clsids.v->push_back(clsid);
        }
    }
    HRESULT final_hr = S_FALSE;
    for (const GUID &clsid : *clsids.v) {
        if (wide) {
            tt_shell_ext_com::IShellExecuteHookW *hw = nullptr;
            if (cci(&clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &tt_shell_ext_com::IID_IShellExecuteHookW, (void **)&hw) == S_OK && hw) {
                if (!tt_probe_com_slots(hw, { 3 }, false)) { tt::com_release_safe(hw); continue; }
                tt::UnwindUndo hw_undo(static_cast<void *>(hw), [](void *p) { tt::com_release_safe(static_cast<tt_shell_ext_com::IShellExecuteHookW *>(p)); });
                HRESULT hr = S_FALSE;
                { tt::AppCall app; hr = hw->Execute(pei); }
                hw_undo.end();
                tt::com_release_safe(hw);
                if (hr != S_FALSE) { final_hr = hr; break; }
            }
        } else {
            tt_shell_ext_com::IShellExecuteHookA *ha = nullptr;
            if (cci(&clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &tt_shell_ext_com::IID_IShellExecuteHookA, (void **)&ha) == S_OK && ha) {
                if (!tt_probe_com_slots(ha, { 3 }, false)) { tt::com_release_safe(ha); continue; }
                tt::UnwindUndo ha_undo(static_cast<void *>(ha), [](void *p) { tt::com_release_safe(static_cast<tt_shell_ext_com::IShellExecuteHookA *>(p)); });
                HRESULT hr = S_FALSE;
                { tt::AppCall app; hr = ha->Execute(pei); }
                ha_undo.end();
                tt::com_release_safe(ha);
                if (hr != S_FALSE) { final_hr = hr; break; }
            }
        }
    }
    return final_hr;
}

/* Win11 26100 (S120-OPEN-15): successful ShellExecuteEx leaves a sticky implicit process MTA alive */
static bool shell_exec_mta_held;
static void ensure_shell_exec_mta(void)
{
    if (!__atomic_load_n(&shell_exec_mta_held, __ATOMIC_ACQUIRE)) {
        tt_com_mta_usage(1);
        if (__atomic_exchange_n(&shell_exec_mta_held, true, __ATOMIC_ACQ_REL))
            tt_com_mta_usage(-1);
    }
}

static WINAPI BOOL tt_ShellExecuteExW(SEIW *e)
{
    /* a wrong cbSize: ERROR_ACCESS_DENIED, as Windows (audit2 3.5: was ERROR_INVALID_PARAMETER) */
    if (!e) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(e, sizeof(DWORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD cb = 0;
    memcpy(&cb, e, sizeof cb);
    if (cb != sizeof(SEIW)) {
        if (tt_mem_writable(&e->hInstApp, sizeof(e->hInstApp))) e->hInstApp = (HINSTANCE)5 /* SE_ERR_ACCESSDENIED */;
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (!tt_mem_writable(e, sizeof(SEIW))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    e->hProcess = nullptr;
    HRESULT hook_hr = try_shellexecute_hooks(e, true);
    if (hook_hr == S_OK) {
        if ((intptr_t)e->hInstApp <= 32) e->hInstApp = (HINSTANCE)42;
        ensure_shell_exec_mta();
        tt_set_last_error(0);
        return TRUE;
    }
    if (hook_hr < 0) {
        e->hInstApp = (HINSTANCE)5;
        tt_set_last_error((DWORD)(hook_hr & 0xFFFFu));
        return FALSE;
    }
    int r = shell_execute(e);
    e->hInstApp = (HINSTANCE)(intptr_t)r;
    if (r <= 32) {
        /* SE_ERR_* below 26 are the Win32 codes themselves (FNF, PNF, ACCESSDENIED, OOM); 0 is out of resources */
        if (r != 11 /* a bad program: CreateProcess's 193 or 216 (run_command) */) tt_set_last_error(r == 0 ? 8 : r < 26 ? (DWORD)r : r == 26 ? 32 /* ERROR_SHARING_VIOLATION */ :
                          r >= 28 && r <= 30 ? 1156 /* ERROR_DDE_FAIL */ : r == 32 ? 1157 /* ERROR_DLL_NOT_FOUND */ :
                          1155 /* ERROR_NO_ASSOCIATION: SE_ERR_ASSOCINCOMPLETE, SE_ERR_NOASSOC */);
        return FALSE;
    }
    ensure_shell_exec_mta();
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI HINSTANCE tt_ShellExecuteW(HWND h, LPCWSTR op, LPCWSTR file, LPCWSTR par, LPCWSTR dir, int show)
{
    SEIW e = {}; e.cbSize = sizeof e; e.hwnd = h; e.lpVerb = op; e.lpFile = file; e.lpParameters = par; e.lpDirectory = dir; e.nShow = show;
    tt_ShellExecuteExW(&e);   /* Windows' ShellExecute is ShellExecuteEx: a failure also sets the last error */
    return e.hInstApp;
}
/* SHELLEXECUTEINFOA: the same layout with narrow strings */
typedef struct {
    DWORD cbSize; ULONG fMask; HWND hwnd; LPCSTR lpVerb, lpFile, lpParameters, lpDirectory; int nShow;
    HINSTANCE hInstApp; void *lpIDList; LPCSTR lpClass; HANDLE hkeyClass; DWORD dwHotKey; HANDLE hIcon; HANDLE hProcess;
} SEIA;
static WINAPI BOOL tt_ShellExecuteExA(SEIA *a)
{
    if (!a) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_readable(a, sizeof(DWORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    DWORD cb = 0;
    memcpy(&cb, a, sizeof cb);
    if (cb != sizeof(SEIA)) {
        if (tt_mem_writable(&a->hInstApp, sizeof(a->hInstApp))) a->hInstApp = (HINSTANCE)5 /* SE_ERR_ACCESSDENIED */;
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    if (!tt_mem_writable(a, sizeof(SEIA))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    a->hProcess = nullptr;
    HRESULT hook_hr = try_shellexecute_hooks(a, false);
    if (hook_hr == S_OK) {
        if ((intptr_t)a->hInstApp <= 32) a->hInstApp = (HINSTANCE)42;
        ensure_shell_exec_mta();
        tt_set_last_error(0);
        return TRUE;
    }
    if (hook_hr < 0) {
        a->hInstApp = (HINSTANCE)5;
        tt_set_last_error((DWORD)(hook_hr & 0xFFFFu));
        return FALSE;
    }
    tt::A16 verb(a->lpVerb), file(a->lpFile), par(a->lpParameters), dir(a->lpDirectory), cls(a->lpClass);
    if ((a->lpVerb && !verb.c_str()) || (a->lpFile && !file.c_str()) || (a->lpParameters && !par.c_str()) ||
        (a->lpDirectory && !dir.c_str()) || (a->lpClass && !cls.c_str())) {
        a->hInstApp = (HINSTANCE)8;   /* SE_ERR_OOM */
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    SEIW w = {};
    w.cbSize = sizeof w; w.fMask = a->fMask; w.hwnd = a->hwnd; w.nShow = a->nShow; w.lpIDList = a->lpIDList;
    w.lpVerb = a->lpVerb ? verb.c_str() : nullptr; w.lpFile = a->lpFile ? file.c_str() : nullptr;
    w.lpParameters = a->lpParameters ? par.c_str() : nullptr; w.lpDirectory = a->lpDirectory ? dir.c_str() : nullptr;
    w.lpClass = a->lpClass ? cls.c_str() : nullptr; w.hkeyClass = a->hkeyClass; w.dwHotKey = a->dwHotKey; w.hIcon = a->hIcon;
    BOOL ok = tt_ShellExecuteExW(&w);
    a->hInstApp = w.hInstApp; a->hProcess = w.hProcess;
    return ok;
}
static WINAPI HINSTANCE tt_ShellExecuteA(HWND h, LPCSTR op, LPCSTR file, LPCSTR par, LPCSTR dir, int show)
{
    tt::A16 o(op), f(file), p(par), d(dir);
    if ((op && !o.c_str()) || (file && !f.c_str()) || (par && !p.c_str()) || (dir && !d.c_str())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return (HINSTANCE)8;   /* SE_ERR_OOM */
    }
    return tt_ShellExecuteW(h, op ? o.c_str() : nullptr, file ? f.c_str() : nullptr, par ? p.c_str() : nullptr, dir ? d.c_str() : nullptr, show);
}

/* Dispatch a custom URI scheme inside the current prefix (used by `titania --open-uri URI`).
 * Refuses to invoke hostopen.exe so an XDG handler can never recurse back into xdg-open. */
int tt_shell_open_uri_in_prefix(const char *uri)
{
    if (!uri || !*uri) return 2;
    tt::U16 w(uri);
    if (!w.c_str()) return 1;
    std::u16string u = (const char16_t *)w.c_str();
    if (!is_url(u)) return 2;
    std::u16string scheme = scheme_of(u);
    std::u16string cmd, verb_key;
    if (!cr_has_value(scheme, u"URL Protocol") || !cr_verb(scheme, u"open", &cmd, &verb_key)) {
        tt::U8 su((const WCHAR *)scheme.c_str());
        fprintf(stderr, "titania: no Windows URL handler registered for scheme '%s'\n",
                su.c_str() ? su.c_str() : "");
        return 1;
    }
    std::vector<std::u16string> tok = split_command(cmd);
    if (tok.empty() || is_hostopen(tok[0])) {
        tt::U8 su((const WCHAR *)scheme.c_str());
        fprintf(stderr, "titania: refusing to dispatch hostopen.exe for --open-uri scheme '%s'\n",
                su.c_str() ? su.c_str() : "");
        return 1;
    }
    SEIW e = {};
    e.cbSize = sizeof e;
    e.fMask = SEE_MASK_NOCLOSEPROCESS;
    e.lpVerb = (LPCWSTR)u"open";
    e.lpFile = (LPCWSTR)u.c_str();
    e.nShow = 1; /* SW_SHOWNORMAL */
    if (!tt_ShellExecuteExW(&e)) {
        fprintf(stderr, "titania: failed to launch URI handler (error %lu)\n", (unsigned long)tt_get_last_error());
        return 1;
    }
    DWORD exit_code = 0;
    if (e.hProcess) {
        typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
        typedef BOOL (WINAPI *gecp_t)(HANDLE, DWORD *);
        typedef BOOL (WINAPI *ch_t)(HANDLE);
        if (auto wfso = ((wfso_t)TT_BL_CACHED("kernel32", "WaitForSingleObject"))) wfso(e.hProcess, 0xFFFFFFFFu /* INFINITE */);
        if (auto gecp = ((gecp_t)TT_BL_CACHED("kernel32", "GetExitCodeProcess"))) gecp(e.hProcess, &exit_code);
        if (auto ch = ((ch_t)TT_BL_CACHED("kernel32", "CloseHandle"))) ch(e.hProcess);
    }
    return (int)exit_code;
}

/* ------------------------------------------------------------------ shell32: the rest */

/* HDROP: an HGLOBAL with DROPFILES { pFiles, pt, fNC, fWide } and the double-NUL path list */
/* an HDROP (DROPFILES and its list): walks to entry 'want' only, decoding just that one into *file (bug: every call
 * decoded the whole list, so the usual count-then-each-file loop was quadratic); returns want + 1 when it is there,
 * else the number of entries (want ~0u: the count) */
static UINT drop_files(HANDLE drop, UINT want, std::u16string *file, POINT *pt, BOOL *nc)
{
    UINT k = 0;
    const BYTE *p = drop ? (const BYTE *)tt_GlobalLock(drop) : nullptr;
    if (!p) return 0;
    SIZE_T size = tt_GlobalSize(drop);
    if (size < 20) { tt_GlobalUnlock(drop); return 0; }
    DWORD off; LONG x, y; BOOL fnc, wide;
    memcpy(&off, p, 4); memcpy(&x, p + 4, 4); memcpy(&y, p + 8, 4); memcpy(&fnc, p + 12, 4); memcpy(&wide, p + 16, 4);
    if (pt) { pt->x = x; pt->y = y; }
    if (nc) *nc = fnc;
    if (off >= 20 && off < size) {
        for (SIZE_T o = off; o < size; k++) {
            bool hit = k == want, empty;
            if (wide) {
                empty = !(o + 1 < size && (p[o] || p[o + 1]));
                std::u16string f;
                while (o + 1 < size && (p[o] || p[o + 1])) { if (hit) f += (char16_t)(p[o] | p[o + 1] << 8); o += 2; }
                o += 2;
                if (hit && file) *file = std::move(f);
            } else {
                empty = !p[o];
                std::string a;
                while (o < size && p[o]) { if (hit) a += (char)p[o]; o++; }
                o++;
                if (hit && file) { tt::A16 w(a.c_str()); *file = w.c_str() ? (const char16_t *)w.c_str() : u""; empty = file->empty(); }
            }
            if (empty) break;
            if (hit) { k++; break; }
        }
    }
    tt_GlobalUnlock(drop);
    return k;
}
/* DragQueryFile: 0xFFFFFFFF counts the files; no buffer gives the length of file i, else it is copied */
static WINAPI __attribute__((noinline)) UINT tt_DragQueryFileW(HANDLE drop, UINT i, LPWSTR buf, UINT n)
{
    std::u16string f;
    UINT c = drop_files(drop, i, &f, nullptr, nullptr);
    if (i == 0xFFFFFFFF) return c;
    if (i >= c) return 0;
    if (!buf || !n) return (UINT)f.size();
    UINT k = (UINT)f.size() < n - 1 ? (UINT)f.size() : n - 1;
    size_t wbytes = 0;
    if (!tt::checked_mul((size_t)k + 1u, sizeof(WCHAR), &wbytes) || !tt_mem_writable(buf, wbytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    WCHAR nul = 0;
    if ((k && !tt_poke_copy(buf, f.data(), (size_t)k * sizeof(WCHAR))) || !tt_poke_copy(buf + k, &nul, sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return k;
}
static WINAPI __attribute__((noinline)) UINT tt_DragQueryFileA(HANDLE drop, UINT i, LPSTR buf, UINT n)
{
    std::u16string f;
    UINT c = drop_files(drop, i, &f, nullptr, nullptr);
    if (i == 0xFFFFFFFF) return c;
    if (i >= c) return 0;
    tt::A8 a((const WCHAR *)f.c_str());
    if (!a.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    UINT len = (UINT)strlen(a.c_str());
    if (!buf || !n) return len;
    UINT k = len < n - 1 ? len : n - 1;
    if (!tt_mem_writable(buf, (size_t)k + 1u)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    char nul = 0;
    if ((k && !tt_poke_copy(buf, a.c_str(), k)) || !tt_poke_copy(buf + k, &nul, 1)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return k;
}
/* the drop point in the window's client coordinates; FALSE when it was in the non-client area */
static WINAPI BOOL tt_DragQueryPoint(HANDLE drop, POINT *pt)
{
    BOOL nc = TRUE;
    POINT p = { 0, 0 };
    if (!drop) return FALSE;
    if (pt && !tt_mem_writable(pt, sizeof(*pt))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    drop_files(drop, 0, nullptr, &p, &nc);
    if (pt && !tt_poke_copy(pt, &p, sizeof(p))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return !nc;
}
/* DragAcceptFiles: WS_EX_ACCEPTFILES, which makes the window a target for files dropped from other programs */
static WINAPI void tt_DragAcceptFiles(HWND h, BOOL accept)
{
    typedef LONG_PTR (WINAPI *gwl_t)(HWND, int); typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    gwl_t gwl = (gwl_t)TT_BL_CACHED("user32", "GetWindowLongPtrW"); swl_t swl = (swl_t)TT_BL_CACHED("user32", "SetWindowLongPtrW");
    if (!tt_window_get(h)) return;
    LONG_PTR ex = gwl(h, -20 /* GWL_EXSTYLE */);
    swl(h, -20, accept ? (ex | 0x10) : (ex & ~(LONG_PTR)0x10));
}
static WINAPI void tt_DragFinish(HANDLE drop) { if (drop) tt_GlobalFree(drop); }
/* SHAppBarMessage: primary monitor taskbar geometry and appbar registration */
struct APPBARDATA_ {
    DWORD cbSize;
    HWND hWnd;
    UINT uCallbackMessage;
    UINT uEdge;
    RECT rc;
    LPARAM lParam;
};
static_assert(sizeof(APPBARDATA_) == (TT_64 ? 48 : 36), "APPBARDATA layout");
struct AppBarEntry_ {
    HWND hWnd;
    UINT cb_msg;
    UINT edge;
    RECT rc;
    bool positioned;
};
static pthread_mutex_t appbar_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<AppBarEntry_> appbar_list;
static uint32_t appbar_count = 0;
static RECT appbar_work_rc = { 0, 0, 0, 0 };
static int appbar_work_w = 0, appbar_work_h = 0;
static bool appbar_work_init = false;
static bool appbar_update_work_locked(int w, int h)
{
    if (w <= 0 || h <= 0) {
        if (!appbar_work_init) return false;
        w = appbar_work_w;
        h = appbar_work_h;
    }
    RECT work = { 0, 0, w, h };
    bool any_pos = false;
    for (const auto &e : appbar_list) {
        if (!e.positioned || !tt_window_get(e.hWnd)) continue;
        any_pos = true;
        if (e.edge == 0 /* ABE_LEFT */ && e.rc.right > work.left) work.left = e.rc.right;
        else if (e.edge == 1 /* ABE_TOP */ && e.rc.bottom > work.top) work.top = e.rc.bottom;
        else if (e.edge == 2 /* ABE_RIGHT */ && e.rc.left < work.right) work.right = e.rc.left;
        else if (e.edge == 3 /* ABE_BOTTOM */ && e.rc.top < work.bottom) work.bottom = e.rc.top;
    }
    work.left = std::clamp<LONG>(work.left, 0, w);
    work.right = std::clamp<LONG>(work.right, work.left, w);
    work.top = std::clamp<LONG>(work.top, 0, h);
    work.bottom = std::clamp<LONG>(work.bottom, work.top, h);
    if (!appbar_work_init || appbar_work_w != w || appbar_work_h != h) {
        appbar_work_rc = { 0, 0, w, h };
        appbar_work_w = w;
        appbar_work_h = h;
        appbar_work_init = any_pos;
    }
    bool changed = work.left != appbar_work_rc.left || work.top != appbar_work_rc.top ||
                   work.right != appbar_work_rc.right || work.bottom != appbar_work_rc.bottom;
    appbar_work_rc = work;
    if (!any_pos) appbar_work_init = false;
    return changed;
}
static void appbar_notify_list(const std::vector<std::pair<HWND, UINT>> &notify)
{
    if (notify.empty()) return;
    typedef BOOL (WINAPI *pm_t)(HWND, UINT, WPARAM, LPARAM);
    static void *pm_slot_;
    auto pPostMessageW = (pm_t)tt_cached_builtin(&pm_slot_, "user32", "PostMessageW");
    if (!pPostMessageW) return;
    for (const auto &p : notify) {
        if (p.first && p.second && tt_window_get(p.first))
            pPostMessageW(p.first, p.second, 1 /* ABN_POSCHANGED */, 0);
    }
}
static void appbar_screen_size(int *w_out, int *h_out)
{
    typedef int (WINAPI *gsm_t)(int);
    static void *gsm_slot_;
    auto pGetSystemMetrics = (gsm_t)tt_cached_builtin(&gsm_slot_, "user32", "GetSystemMetrics");
    int w = pGetSystemMetrics ? pGetSystemMetrics(0 /* SM_CXSCREEN */) : 0;
    int h = pGetSystemMetrics ? pGetSystemMetrics(1 /* SM_CYSCREEN */) : 0;
    if (w <= 0) w = 1920;
    if (h <= 0) h = 1080;
    *w_out = w;
    *h_out = h;
}
static void appbar_adjust_rect_locked(HWND self, UINT edge, RECT &rc, int w, int h, bool set_pos)
{
    LONG bw = rc.right - rc.left;
    LONG bh = rc.bottom - rc.top;
    if (bw < 0) bw = 0;
    if (bh < 0) bh = 0;
    /* Adjust against earlier-registered positioned appbars so bars never intersect */
    for (const auto &e : appbar_list) {
        if (e.hWnd == self) break;
        if (!e.positioned || !tt_window_get(e.hWnd)) continue;
        if (edge == 0 /* ABE_LEFT */) {
            if (e.edge == 0 && e.rc.right > rc.left) { rc.left = e.rc.right; if (set_pos) rc.right = rc.left + bw; }
            else if (e.edge == 1 && e.rc.bottom > rc.top) rc.top = e.rc.bottom;
            else if (e.edge == 3 && e.rc.top < rc.bottom) rc.bottom = e.rc.top;
        } else if (edge == 2 /* ABE_RIGHT */) {
            if (e.edge == 2 && e.rc.left < rc.right) { rc.right = e.rc.left; if (set_pos) rc.left = rc.right - bw; }
            else if (e.edge == 1 && e.rc.bottom > rc.top) rc.top = e.rc.bottom;
            else if (e.edge == 3 && e.rc.top < rc.bottom) rc.bottom = e.rc.top;
        } else if (edge == 1 /* ABE_TOP */) {
            if (e.edge == 1 && e.rc.bottom > rc.top) { rc.top = e.rc.bottom; if (set_pos) rc.bottom = rc.top + bh; }
            else if (e.edge == 0 && e.rc.right > rc.left) rc.left = e.rc.right;
            else if (e.edge == 2 && e.rc.left < rc.right) rc.right = e.rc.left;
        } else if (edge == 3 /* ABE_BOTTOM */) {
            if (e.edge == 3 && e.rc.top < rc.bottom) { rc.bottom = e.rc.top; if (set_pos) rc.top = rc.bottom - bh; }
            else if (e.edge == 0 && e.rc.right > rc.left) rc.left = e.rc.right;
            else if (e.edge == 2 && e.rc.left < rc.right) rc.right = e.rc.left;
        }
    }
    rc.left = std::clamp<LONG>(rc.left, 0, w);
    rc.right = std::clamp<LONG>(rc.right, set_pos ? rc.left : 0, w);
    rc.top = std::clamp<LONG>(rc.top, 0, h);
    rc.bottom = std::clamp<LONG>(rc.bottom, set_pos ? rc.top : 0, h);
}
static WINAPI UINT_PTR tt_SHAppBarMessage(DWORD msg, void *data)
{
    APPBARDATA_ *d = (APPBARDATA_ *)data;
    switch (msg) {
    case 4 /* ABM_GETSTATE */:
        return 0;   /* neither ABS_AUTOHIDE nor ABS_ALWAYSONTOP */
    case 7 /* ABM_GETAUTOHIDEBAR */:
    case 11 /* ABM_GETAUTOHIDEBAREX */:
        return 0;   /* NULL: no autohide bar on any edge */
    case 5 /* ABM_GETTASKBARPOS */: {
        APPBARDATA_ in{};
        if (!d || !tt_mem_writable(d, sizeof(APPBARDATA_))) return 0;
        memcpy(&in, d, sizeof in);
        if (in.cbSize < sizeof(APPBARDATA_)) return 0;
        int w, h;
        appbar_screen_size(&w, &h);
        int tb_h = std::min(40, std::max(1, h / 4));
        in.hWnd = (HWND)(uintptr_t)(uint32_t)(uintptr_t)in.hWnd;
        in.uEdge = 3 /* ABE_BOTTOM */;
        in.rc.left = 0;
        in.rc.top = h - tb_h;
        in.rc.right = w;
        in.rc.bottom = h;
        memcpy(d, &in, sizeof in);
        return 1;
    }
    case 0 /* ABM_NEW */: {
        APPBARDATA_ in{};
        if (!d || !tt_mem_readable(d, sizeof(APPBARDATA_))) return 0;
        memcpy(&in, d, sizeof in);
        if (in.cbSize < sizeof(APPBARDATA_) || !in.hWnd || !tt_window_get(in.hWnd)) return 0;
        tt::SysvScopedLock l(appbar_lock);
        for (const auto &e : appbar_list) if (e.hWnd == in.hWnd) return 0;
        if (!tt::try_vec_grow(appbar_list, appbar_list.size() + 1)) return 0;
        appbar_list.push_back({ in.hWnd, in.uCallbackMessage, 0, { 0, 0, 0, 0 }, false });
        __atomic_store_n(&appbar_count, (uint32_t)appbar_list.size(), __ATOMIC_RELEASE);
        return 1;
    }
    case 1 /* ABM_REMOVE */: {
        APPBARDATA_ in{};
        if (!d || !tt_mem_readable(d, sizeof(APPBARDATA_))) return 0;
        memcpy(&in, d, sizeof in);
        if (in.cbSize < sizeof(APPBARDATA_)) return 0;
        std::vector<std::pair<HWND, UINT>> notify;
        {
            tt::SysvScopedLock l(appbar_lock);
            for (auto it = appbar_list.begin(); it != appbar_list.end(); ++it) {
                if (it->hWnd == in.hWnd) {
                    bool was_pos = it->positioned;
                    appbar_list.erase(it);
                    __atomic_store_n(&appbar_count, (uint32_t)appbar_list.size(), __ATOMIC_RELEASE);
                    if (was_pos) {
                        appbar_update_work_locked(0, 0);
                        if (tt::try_vec_grow(notify, appbar_list.size())) {
                            for (const auto &e : appbar_list)
                                if (e.positioned) notify.push_back({ e.hWnd, e.cb_msg });
                        }
                    }
                    break;
                }
            }
        }
        appbar_notify_list(notify);
        return 1;
    }
    case 2 /* ABM_QUERYPOS */:
    case 3 /* ABM_SETPOS */: {
        APPBARDATA_ in{};
        if (!d || !tt_mem_writable(d, sizeof(APPBARDATA_))) return 0;
        memcpy(&in, d, sizeof in);
        if (in.cbSize < sizeof(APPBARDATA_)) return 0;
        int w, h;
        appbar_screen_size(&w, &h);
        bool set_pos = (msg == 3 /* ABM_SETPOS */);
        const HWND hwnd = in.hWnd;
        const UINT edge = in.uEdge;
        RECT rc = in.rc;
        rc.left = std::clamp<LONG>(rc.left, 0, w);
        rc.right = std::clamp<LONG>(rc.right, set_pos ? rc.left : 0, w);
        rc.top = std::clamp<LONG>(rc.top, 0, h);
        rc.bottom = std::clamp<LONG>(rc.bottom, set_pos ? rc.top : 0, h);
        std::vector<std::pair<HWND, UINT>> notify;
        {
            tt::SysvScopedLock l(appbar_lock);
            appbar_adjust_rect_locked(hwnd, edge, rc, w, h, set_pos);
            if (set_pos) {
                bool changed = false;
                for (auto &e : appbar_list) {
                    if (e.hWnd == hwnd) {
                        changed = !e.positioned || e.edge != edge ||
                                  e.rc.left != rc.left || e.rc.top != rc.top ||
                                  e.rc.right != rc.right || e.rc.bottom != rc.bottom;
                        e.edge = edge;
                        e.rc = rc;
                        e.positioned = true;
                        break;
                    }
                }
                bool work_changed = changed && appbar_update_work_locked(w, h);
                if (work_changed) {
                    /* Work-area change broadcasts ABN_POSCHANGED to all positioned appbars (as Explorer does on SPI_SETWORKAREA). */
                    if (tt::try_vec_grow(notify, appbar_list.size())) {
                        for (const auto &e : appbar_list)
                            if (e.positioned) notify.push_back({ e.hWnd, e.cb_msg });
                    }
                } else if (changed) {
                    if (tt::try_vec_grow(notify, appbar_list.size())) {
                        for (const auto &e : appbar_list)
                            if (e.hWnd != hwnd && e.positioned) notify.push_back({ e.hWnd, e.cb_msg });
                    }
                }
            }
        }
        in.rc = rc;
        memcpy(&d->rc, &in.rc, sizeof in.rc);
        appbar_notify_list(notify);
        return 1;
    }
    case 6 /* ABM_ACTIVATE */:
    case 9 /* ABM_WINDOWPOSCHANGED */:
    case 10 /* ABM_SETSTATE */: {
        APPBARDATA_ in{};
        if (!d || !tt_mem_readable(d, sizeof(APPBARDATA_))) return 0;
        memcpy(&in, d, sizeof in);
        return in.cbSize >= sizeof(APPBARDATA_) ? 1 : 0;
    }
    default:
        return 0;
    }
}

/* SHChangeNotifyRegister / SHChangeNotifyDeregister / SHChangeNotify */
extern void *tt_pidl_from_path(const WCHAR *path);   /* shell32_pidl.cpp */
struct [[gnu::packed]] SHChangeNotifyEntry_ {   /* ShlObj_core.h packs to 1 byte: the second entry starts at 12 on x64 */
    const void *pidl;
    BOOL fRecursive;
};
static_assert(sizeof(SHChangeNotifyEntry_) == (TT_64 ? 12 : 8), "SHChangeNotifyEntry layout");
struct shcn_watch {
    std::vector<uint8_t> pidl;
    std::u16string path;   /* the file system path pidl names ("" = none); the desktop's for the empty list */
    bool recursive;
    bool wildcard;    /* true only when caller passed pidl == NULL */
    bool malformed;   /* true when caller passed non-NULL malformed pidl */
};
struct shcn_reg {
    ULONG id;
    HWND hwnd;
    int sources;
    LONG events;
    UINT msg;
    std::vector<shcn_watch> entries;
};
struct shcn_async_pkt {
    const void *items[2];
    /* inline PIDL bytes follow immediately after items[2] */
};
static pthread_mutex_t shcn_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, std::vector<shcn_reg>> shcn_by_hwnd;
static std::unordered_map<ULONG, HWND> shcn_id_hwnd;
static uint32_t shcn_count = 0;
static ULONG shcn_next_id = 1;
static constexpr size_t SHCN_RING_SIZE = 20480;   /* > 2 * the messages a queue takes (user32_internal.h, QPOST_MAX): live queued messages cannot be evicted */
static shcn_async_pkt *shcn_ring[SHCN_RING_SIZE];
static size_t shcn_ring_head = 0;

static std::u16string shcn_norm_path(const WCHAR *s, size_t n)
{
    std::u16string out;
    out.reserve(n);
    for (size_t i = 0; i < n && s[i]; i++) {
        WCHAR c = s[i];
        if (c == '/') c = '\\';
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
        else if (c > 0x7F) c = (WCHAR)tt_downcase16_hot(c);
        out.push_back((char16_t)c);
    }
    /* strip trailing backslashes except for drive root "x:\" */
    while (out.size() > 1 && out.back() == u'\\' && !(out.size() == 3 && out[1] == u':'))
        out.pop_back();
    return out;
}
extern std::basic_string<WCHAR> tt_pidl_to_path(const void *pidl);   /* shell32_pidl.cpp */
/* the file system path a list names, normalized; "" = it names none */
static std::u16string shcn_list_path(const std::vector<uint8_t> &p)
{
    if (p.size() <= 2) return {};   /* the desktop is no file */
    auto path = tt_pidl_to_path(p.data());
    return shcn_norm_path(path.data(), path.size());
}
static std::vector<uint8_t> shcn_pathw_to_pidl(const WCHAR *path)
{
    WCHAR c0 = 0;
    if (!path || !tt_peek_u16(path, &c0) || !c0) return {};
    typedef DWORD (WINAPI *gfpn_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    static void *gfpn_slot_;
    auto pGfpn = (gfpn_t)tt_cached_builtin(&gfpn_slot_, "kernel32", "GetFullPathNameW");
    const WCHAR *use = path;
    std::vector<WCHAR> dyn;
    WCHAR stack_buf[1024];
    if (pGfpn) {
        DWORD n = pGfpn(path, 1024, stack_buf, nullptr);
        if (n > 0 && n < 1024) {
            use = stack_buf;
        } else if (n >= 1024 && n < UINT32_MAX) {
            DWORD cap = n;
            for (int tries = 0; tries < 4 && cap < UINT32_MAX; tries++) {
                if (!tt::try_vec_grow(dyn, (size_t)cap + 1u)) return {};
                dyn.resize((size_t)cap + 1u, 0);
                DWORD n2 = pGfpn(path, cap + 1u, dyn.data(), nullptr);
                if (!n2) break;
                if (n2 <= cap) { use = dyn.data(); break; }
                cap = n2;
            }
        }
    }
    void *pidl = tt_pidl_from_path(use);
    if (!pidl) return {};
    std::vector<uint8_t> out = tt_shell::pidl_copy(pidl);
    tt_CoTaskMemFree(pidl);
    return out;
}
static std::vector<uint8_t> shcn_item_to_pidl(UINT type, const void *item, bool *valid_out)
{
    if (!item) { *valid_out = true; return {}; }
    if (type == 0 /* SHCNF_IDLIST */) {
        std::vector<uint8_t> out = tt_shell::pidl_copy(item);
        *valid_out = !out.empty();
        return out;
    }
    if (type == 5 /* SHCNF_PATHW */ || type == 6 /* SHCNF_PRINTERW */) {
        size_t wlen = 0;
        if (!tt_safe_cwcsnlen((const WCHAR *)item, SIZE_MAX / sizeof(WCHAR), &wlen) || wlen == 0) {
            *valid_out = false;
            return {};
        }
        std::vector<uint8_t> out = shcn_pathw_to_pidl((const WCHAR *)item);
        *valid_out = !out.empty();
        return out;
    }
    if (type == 1 /* SHCNF_PATHA */ || type == 2 /* SHCNF_PRINTERA */) {
        const char *s = (const char *)item;
        size_t slen = 0;
        if (!tt_safe_cstrnlen(s, SIZE_MAX, &slen) || slen == 0) { *valid_out = false; return {}; }
        typedef int (WINAPI *mb2wc_t)(UINT, DWORD, const char *, int, WCHAR *, int);
        static void *mb_slot_;
        auto pMb = (mb2wc_t)tt_cached_builtin(&mb_slot_, "kernel32", "MultiByteToWideChar");
        if (!pMb) { *valid_out = false; return {}; }
        int need = pMb(0 /* CP_ACP */, 0, s, -1, nullptr, 0);
        if (need <= 1 || need > 32760) { *valid_out = false; return {}; }
        std::vector<WCHAR> wbuf;
        if (!tt::try_vec_grow(wbuf, (size_t)need)) { *valid_out = false; return {}; }
        wbuf.resize((size_t)need, 0);
        if (pMb(0, 0, s, -1, wbuf.data(), need) <= 0) { *valid_out = false; return {}; }
        std::vector<uint8_t> out = shcn_pathw_to_pidl(wbuf.data());
        *valid_out = !out.empty();
        return out;
    }
    *valid_out = false;
    return {};
}
static bool shcn_path_matches(const std::u16string &wpath, bool recursive, const std::u16string &ipath)
{
    if (wpath.empty() || ipath.empty()) return false;
    if (wpath == ipath) return true;
    size_t tail_off = 0;
    if (wpath.back() == u'\\') {
        if (ipath.size() <= wpath.size() || ipath.compare(0, wpath.size(), wpath) != 0) return false;
        tail_off = wpath.size();
    } else {
        if (ipath.size() <= wpath.size() + 1 || ipath.compare(0, wpath.size(), wpath) != 0 || ipath[wpath.size()] != u'\\')
            return false;
        tail_off = wpath.size() + 1;
    }
    if (recursive) return true;
    return ipath.find(u'\\', tail_off) == std::u16string::npos;
}
static bool shcn_watch_matches(const shcn_watch &w, const std::vector<uint8_t> &item, const std::u16string &ipath, bool item_is_null)
{
    if (w.malformed) return false;
    if (w.wildcard) return true;
    if (item_is_null) return true;
    if (item.empty()) return false;
    bool w_desktop = (w.pidl.size() == 2 && w.pidl[0] == 0 && w.pidl[1] == 0);
    bool i_file = !ipath.empty();
    if (w_desktop) {
        if (w.recursive) return true;
        if (i_file) return shcn_path_matches(w.path, false, ipath);
        /* non-recursive Desktop watch on synthetic multi-segment PIDL: exactly 1 SHITEMID */
        if (item.size() <= 2) return true;
        uint16_t cb = 0;
        memcpy(&cb, item.data(), 2);
        return cb >= 2 && (size_t)cb + 2 == item.size() && item[cb] == 0 && item[cb + 1] == 0;
    }
    if (!w.path.empty()) return i_file && shcn_path_matches(w.path, w.recursive, ipath);
    /* fallback for external/synthetic multi-segment SHITEMID lists */
    if (w.pidl.size() == item.size() && memcmp(w.pidl.data(), item.data(), w.pidl.size()) == 0) return true;
    if (w.pidl.size() > 2 && item.size() > w.pidl.size() &&
        memcmp(w.pidl.data(), item.data(), w.pidl.size() - 2) == 0) {
        if (w.recursive) return true;
        size_t off = w.pidl.size() - 2;
        if (off + 2 <= item.size()) {
            uint16_t cb = 0;
            memcpy(&cb, item.data() + off, 2);
            if (cb >= 2 && off + cb + 2 == item.size() && item[off + cb] == 0 && item[off + cb + 1] == 0)
                return true;
        }
    }
    return false;
}
static WINAPI ULONG tt_SHChangeNotifyRegister(HWND h, int src, LONG ev, UINT msg, int n, const void *entries)
{
    if (!h || !tt_window_get(h) || !msg || n < 0) return 0;
    size_t in_bytes = 0, vec_bytes = 0;
    if (n > 0) {
        if (!entries || !tt::checked_mul((size_t)n, sizeof(SHChangeNotifyEntry_), &in_bytes) ||
            !tt_mem_readable(entries, in_bytes)) return 0;
        if (!tt::checked_mul((size_t)n, sizeof(shcn_watch), &vec_bytes) || !tt::try_alloc_probe(vec_bytes)) return 0;
    }
    shcn_reg reg;
    reg.hwnd = h;
    reg.sources = src;
    reg.events = ev;
    reg.msg = msg;
    if (n > 0) reg.entries.reserve((size_t)n);
    const SHChangeNotifyEntry_ *arr = (const SHChangeNotifyEntry_ *)entries;
    for (int i = 0; i < n; i++) {
        SHChangeNotifyEntry_ ent{};
        if (!tt_peek_copy(&ent, &arr[i], sizeof(ent))) return 0;
        shcn_watch w;
        w.recursive = ent.fRecursive != 0;
        if (!ent.pidl) {
            w.wildcard = true;
            w.malformed = false;
        } else {
            w.wildcard = false;
            w.pidl = tt_shell::pidl_copy(ent.pidl);
            w.malformed = w.pidl.empty();
            auto path = tt_pidl_to_path(w.pidl.data());
            w.path = shcn_norm_path(path.data(), path.size());
        }
        reg.entries.push_back(std::move(w));
    }
    std::vector<shcn_reg> fresh;
    if (!tt::try_vec_grow(fresh, fresh.size() + 1)) return 0;
    tt::SysvScopedLock l(shcn_lock);
    HWND rh = reg.hwnd;
    auto hit = shcn_by_hwnd.find(rh);
    if (hit == shcn_by_hwnd.end()) {
        size_t need = 0;
        if (!tt::hash_insert_probe_bytes(shcn_by_hwnd, &need) || !tt::try_hash_insert_probe(shcn_id_hwnd, need)) return 0;
    } else {
        if (!tt::try_vec_grow(hit->second, hit->second.size() + 1) || !tt::try_hash_insert_probe(shcn_id_hwnd)) return 0;
    }
    if (!shcn_next_id) shcn_next_id = 1;
    reg.id = shcn_next_id++;
    ULONG id = reg.id;
    if (hit == shcn_by_hwnd.end()) {
        fresh.push_back(std::move(reg));
        shcn_by_hwnd.emplace(rh, std::move(fresh));
    } else {
        hit->second.push_back(std::move(reg));
    }
    shcn_id_hwnd[id] = rh;
    __atomic_store_n(&shcn_count, (uint32_t)shcn_id_hwnd.size(), __ATOMIC_RELEASE);
    return id;
}
static WINAPI BOOL tt_SHChangeNotifyDeregister(ULONG id)
{
    if (!id) return FALSE;
    tt::SysvScopedLock l(shcn_lock);
    auto iit = shcn_id_hwnd.find(id);
    if (iit == shcn_id_hwnd.end()) return FALSE;
    HWND rh = iit->second;
    shcn_id_hwnd.erase(iit);
    auto hit = shcn_by_hwnd.find(rh);
    if (hit != shcn_by_hwnd.end()) {
        auto &vec = hit->second;
        for (size_t i = 0; i < vec.size(); i++) {
            if (vec[i].id == id) { vec.erase(vec.begin() + (long)i); break; }
        }
        if (vec.empty()) shcn_by_hwnd.erase(hit);
    }
    __atomic_store_n(&shcn_count, (uint32_t)shcn_id_hwnd.size(), __ATOMIC_RELEASE);
    return TRUE;
}
static WINAPI void tt_SHChangeNotify(LONG ev, UINT flags, const void *a, const void *b)
{
    if (!ev) return;
    if (__atomic_load_n(&shcn_count, __ATOMIC_ACQUIRE) == 0) return;
    UINT type = flags & 0x00FFu;
    bool sync = (flags & 0x1000u /* SHCNF_FLUSH */) && !(flags & 0x2000u /* SHCNF_FLUSHNOWAIT */);
    bool is_dword = (type == 3 /* SHCNF_DWORD */);
    bool valid1 = true, valid2 = true;
    std::vector<uint8_t> pidl1 = is_dword ? std::vector<uint8_t>{} : shcn_item_to_pidl(type, a, &valid1);
    std::vector<uint8_t> pidl2 = is_dword ? std::vector<uint8_t>{} : shcn_item_to_pidl(type, b, &valid2);
    bool item1_null = is_dword || (a == nullptr);
    bool item2_has = !is_dword && (b != nullptr) && valid2 && !pidl2.empty();

    const std::u16string path1 = shcn_list_path(pidl1), path2 = shcn_list_path(pidl2);   /* not under the lock */

    struct target_t { HWND hwnd; UINT msg; bool new_delivery; };
    std::vector<target_t> targets;
    {
        tt::SysvScopedLock l(shcn_lock);
        for (auto it = shcn_by_hwnd.begin(); it != shcn_by_hwnd.end();) {
            if (!tt_window_get(it->first)) {
                for (const shcn_reg &r : it->second) shcn_id_hwnd.erase(r.id);
                it = shcn_by_hwnd.erase(it);
                continue;
            }
            for (const shcn_reg &r : it->second) {
                if ((r.events & ev) != 0) {
                    bool match = r.entries.empty();
                    for (const shcn_watch &w : r.entries) {
                        if (shcn_watch_matches(w, pidl1, path1, item1_null) ||
                            (item2_has && shcn_watch_matches(w, pidl2, path2, false))) {
                            match = true;
                            break;
                        }
                    }
                    if (match && tt::try_vec_grow(targets, targets.size() + 1))
                        targets.push_back({ r.hwnd, r.msg, (r.sources & 0x8000 /* SHCNRF_NewDelivery */) != 0 });
                }
            }
            ++it;
        }
        __atomic_store_n(&shcn_count, (uint32_t)shcn_id_hwnd.size(), __ATOMIC_RELEASE);
    }
    if (targets.empty()) return;

    typedef LRESULT (WINAPI *send_t)(HWND, UINT, WPARAM, LPARAM);
    typedef BOOL (WINAPI *post_t)(HWND, UINT, WPARAM, LPARAM);
    typedef HANDLE (WINAPI *shalloc_shared_t)(const void *, DWORD, DWORD);
    typedef BOOL (WINAPI *shfree_shared_t)(HANDLE, DWORD);
    typedef DWORD (WINAPI *getpid_t)(void);
    static void *send_slot_, *post_slot_, *shalloc_slot_, *shfree_slot_, *getpid_slot_;
    auto pSend = (send_t)tt_cached_builtin(&send_slot_, "user32", "SendMessageW");
    auto pPost = (post_t)tt_cached_builtin(&post_slot_, "user32", "PostMessageW");
    auto pShAlloc = (shalloc_shared_t)tt_cached_builtin(&shalloc_slot_, "shlwapi", "SHAllocShared");
    auto pShFree = (shfree_shared_t)tt_cached_builtin(&shfree_slot_, "shlwapi", "SHFreeShared");
    auto pGetPid = (getpid_t)tt_cached_builtin(&getpid_slot_, "kernel32", "GetCurrentProcessId");

    /* Shared header for SHCNRF_NewDelivery (matched by SHChangeNotification_Lock in shell32_ui.cpp) */
    struct shcn_new_delivery_hdr {
        DWORD magic;       /* 'SHCN' = 0x4E434853 */
        LONG event;
        DWORD pidl1_size;
        DWORD pidl2_size;
        DWORD flags;       /* bit 0 = async (Unlock frees handle), bit 1 = SHCNF_DWORD (pidls hold a/b) */
        const void *pidls[2];
    };
    auto make_new_delivery = [&](DWORD *pid_out, bool async_delivery) -> HANDLE {
        if (!pShAlloc || !pGetPid) return nullptr;
        DWORD pid = pGetPid();
        if (pid_out) *pid_out = pid;
        size_t sz1 = is_dword ? 0 : pidl1.size();
        size_t sz2 = is_dword ? 0 : pidl2.size();
        size_t off1 = 0, payload = 0, total = 0;
        if (!tt::checked_add(sz1, (size_t)7u, &off1)) return nullptr;
        off1 &= ~(size_t)7u;
        if (!tt::checked_add(off1, sz2, &payload) ||
            !tt::checked_add(sizeof(shcn_new_delivery_hdr), payload, &total) ||
            total > (size_t)UINT32_MAX ||
            !tt::try_alloc_probe(total)) return nullptr;
        std::vector<uint8_t> buf(total, 0);
        auto *hdr = (shcn_new_delivery_hdr *)buf.data();
        hdr->magic = 0x4E434853u;
        hdr->event = ev;
        hdr->pidl1_size = (DWORD)sz1;
        hdr->pidl2_size = (DWORD)sz2;
        hdr->flags = (async_delivery ? 1u : 0u) | (is_dword ? 2u : 0u);
        if (is_dword) {
            hdr->pidls[0] = a;
            hdr->pidls[1] = b;
        }
        if (sz1) memcpy(buf.data() + sizeof(shcn_new_delivery_hdr), pidl1.data(), sz1);
        if (sz2) memcpy(buf.data() + sizeof(shcn_new_delivery_hdr) + off1, pidl2.data(), sz2);
        return pShAlloc(buf.data(), (DWORD)total, pid);
    };

    if (sync) {
        const void *items[2] = {
            is_dword ? a : (pidl1.empty() ? nullptr : pidl1.data()),
            is_dword ? b : (pidl2.empty() ? nullptr : pidl2.data())
        };
        for (const target_t &t : targets) {
            if (!pSend || !tt_window_get(t.hwnd)) continue;
            if (t.new_delivery) {
                DWORD pid = 0;
                HANDLE hnd = make_new_delivery(&pid, false);
                if (hnd) {
                    tt::UnwindUndo hnd_undo(hnd, [](void *p) {
                        auto f = TT_BUILTIN_FN("shlwapi", SHFreeShared, BOOL, HANDLE, DWORD);
                        auto gp = TT_BUILTIN_FN("kernel32", GetCurrentProcessId, DWORD);
                        if (f && gp) f((HANDLE)p, gp());
                    });
                    pSend(t.hwnd, t.msg, (WPARAM)hnd, (LPARAM)pid);
                    hnd_undo.end();
                    if (pShFree) pShFree(hnd, pid);
                }
            } else {
                pSend(t.hwnd, t.msg, (WPARAM)items, (LPARAM)ev);
            }
        }
    } else {
        /* allocate an immutable single-block packet so queued/in-flight readers never race with ring eviction */
        size_t sz1 = is_dword ? 0 : pidl1.size();
        size_t sz2 = is_dword ? 0 : pidl2.size();
        shcn_async_pkt *pkt = (shcn_async_pkt *)malloc(sizeof(shcn_async_pkt) + sz1 + sz2);
        if (!pkt) return;
        uint8_t *tail = (uint8_t *)(pkt + 1);
        if (sz1) { memcpy(tail, pidl1.data(), sz1); pkt->items[0] = tail; tail += sz1; }
        else pkt->items[0] = is_dword ? a : nullptr;
        if (sz2) { memcpy(tail, pidl2.data(), sz2); pkt->items[1] = tail; }
        else pkt->items[1] = is_dword ? b : nullptr;

        size_t posted_legacy = 0;
        for (const target_t &t : targets) {
            if (!pPost || !tt_window_get(t.hwnd)) continue;
            if (t.new_delivery) {
                DWORD pid = 0;
                HANDLE hnd = make_new_delivery(&pid, true);
                if (hnd && !pPost(t.hwnd, t.msg, (WPARAM)hnd, (LPARAM)pid)) {
                    if (pShFree) pShFree(hnd, pid);
                }
            } else if (pPost(t.hwnd, t.msg, (WPARAM)pkt->items, (LPARAM)ev)) {
                posted_legacy++;
            }
        }
        if (!posted_legacy) {
            free(pkt);
            return;
        }
        shcn_async_pkt *evicted = nullptr;
        {
            tt::SysvScopedLock l(shcn_lock);
            size_t idx = shcn_ring_head++ % SHCN_RING_SIZE;
            evicted = shcn_ring[idx];
            shcn_ring[idx] = pkt;
        }
        free(evicted);
    }
}

/* SHGetPropertyStoreForWindow: real per-HWND IPropertyStore backed by propsys!PSCreateMemoryPropertyStore */
TT_GUID(IID_IPropertyStore_sh, 0x886d8eeb, 0x8cf2, 0x4446, 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99);
struct PropStoreBox {
    LONG refs = 1;
    tt::IUnknown *p;
    explicit PropStoreBox(tt::IUnknown *u) : p(u) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            tt::IUnknown *u = p;
            delete this;
            tt::com_release_safe(u);
        }
    }
};
class PropStoreRef {
    PropStoreBox *b_ = nullptr;
public:
    PropStoreRef() = default;
    explicit PropStoreRef(PropStoreBox *b) : b_(b) {}
    PropStoreRef(const PropStoreRef &) = delete;
    PropStoreRef &operator=(const PropStoreRef &) = delete;
    ~PropStoreRef() { if (b_) b_->unpin(); }
};
struct win_prop_entry {
    HWND hwnd;
    tt_window *win;   /* nullptr: another process' window */
    DWORD thread;     /* that window's thread */
    PropStoreBox *store;
};
static DWORD win_prop_thread(HWND h)   /* 0 = there is no such window */
{
    auto fn = TT_BUILTIN_FN("user32", GetWindowThreadProcessId, DWORD, HWND, DWORD *);
    return fn ? fn(h, nullptr) : 0;
}
static pthread_mutex_t win_prop_lock = PTHREAD_MUTEX_INITIALIZER;
/* Raw PropStoreBox* entries so process exit never runs COM Release() from a global destructor. */
static std::unordered_map<HWND, win_prop_entry> win_prop_stores;
static uint32_t win_prop_count = 0;
/* drops the stores of other processes' windows that are gone: nobody tells us when they go */
static void win_prop_drop_gone()
{
    if (__atomic_load_n(&win_prop_count, __ATOMIC_ACQUIRE) == 0) return;
    std::vector<win_prop_entry> foreign, gone;
    {
        tt::SysvScopedLock l(win_prop_lock);
        for (const auto &kv : win_prop_stores) {
            if (!kv.second.win && tt::try_vec_grow(foreign, foreign.size() + 1))
                foreign.push_back(kv.second);
        }
    }
    if (foreign.empty()) return;
    for (const win_prop_entry &e : foreign) {
        if (win_prop_thread(e.hwnd) != e.thread && tt::try_vec_grow(gone, gone.size() + 1))
            gone.push_back(e);
    }
    if (gone.empty()) return;
    std::vector<PropStoreBox *> dead;
    {
        tt::SysvScopedLock l(win_prop_lock);
        for (const win_prop_entry &g : gone) {
            auto it = win_prop_stores.find(g.hwnd);
            if (it != win_prop_stores.end() && !it->second.win && it->second.thread == g.thread) {
                if (!tt::try_vec_grow(dead, dead.size() + 1)) break;
                dead.push_back(it->second.store);
                win_prop_stores.erase(it);
            }
        }
        __atomic_store_n(&win_prop_count, (uint32_t)win_prop_stores.size(), __ATOMIC_RELEASE);
    }
    for (PropStoreBox *d : dead) d->unpin();
}
static WINAPI HRESULT tt_SHGetPropertyStoreForWindow(HWND h, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return (HRESULT)0x80004003; /* E_POINTER */
    GUID req_iid{};
    if (!iid || !h || !tt_mem_readable(iid, sizeof req_iid) || !tt_peek_copy(&req_iid, iid, sizeof req_iid)) return E_INVALIDARG_;
    tt_window *w = tt_window_get(h);
    if (!w) {   /* no object of this process: the desktop has one all the same */
        auto is_window = TT_BUILTIN_FN("user32", IsWindow, BOOL, HWND);
        auto desktop = TT_BUILTIN_FN("user32", GetDesktopWindow, HWND);
        if ((!desktop || h != desktop()) && (!is_window || !is_window(h))) return (HRESULT)0x80070578; /* HRESULT_FROM_WIN32(ERROR_INVALID_WINDOW_HANDLE) */
    }
    const DWORD thread = w ? 0 : win_prop_thread(h);
    win_prop_drop_gone();

    PropStoreBox *store = nullptr;
    PropStoreBox *stale = nullptr;
    {
        tt::SysvScopedLock l(win_prop_lock);
        auto it = win_prop_stores.find(h);
        if (it != win_prop_stores.end()) {
            if (it->second.win != w) {
                stale = it->second.store;
                win_prop_stores.erase(it);
                __atomic_store_n(&win_prop_count, (uint32_t)win_prop_stores.size(), __ATOMIC_RELEASE);
            } else {
                store = it->second.store;
                store->pin();
            }
        }
    }
    if (stale) stale->unpin();

    if (store) {
        PropStoreRef ref(store);
        return store->p->QueryInterface(req_iid, out);
    }

    typedef HRESULT (WINAPI *pscreate_t)(const GUID *, void **);
    static void *ps_slot_;
    auto pCreate = (pscreate_t)tt_cached_builtin(&ps_slot_, "propsys", "PSCreateMemoryPropertyStore");
    if (!pCreate) return E_NOTIMPL_;
    tt::IUnknown *created = nullptr;
    HRESULT hr = pCreate(&IID_IPropertyStore_sh, (void **)&created);
    if (hr != 0 || !created) return hr ? hr : (HRESULT)0x80004005;

    /* validate the requested IID BEFORE caching so unsupported IIDs never attach an unused store */
    void *iface = nullptr;
    hr = created->QueryInterface(req_iid, &iface);
    if (hr != 0) {
        created->Release();
        return hr;
    }

    PropStoreBox *new_box = new (std::nothrow) PropStoreBox(created);
    if (!new_box) {
        ((tt::IUnknown *)iface)->Release();
        created->Release();
        return E_OUTOFMEMORY;
    }

    bool alive = false, oom = false;
    PropStoreBox *stale2 = nullptr;
    {
        tt::SysvScopedLock l(win_prop_lock);
        alive = (tt_window_get(h) == w);
        if (alive) {
            auto it = win_prop_stores.find(h);
            if (it != win_prop_stores.end()) {
                if (it->second.win == w) {
                    store = it->second.store;
                    store->pin();
                } else {
                    stale2 = it->second.store;
                    it->second = { h, w, thread, new_box };
                    new_box = nullptr;
                }
            } else if (!tt::try_hash_insert_probe(win_prop_stores)) {
                oom = true;
            } else {
                win_prop_stores.emplace(h, win_prop_entry{ h, w, thread, new_box });
                new_box = nullptr;   /* ownership transferred to table */
                __atomic_store_n(&win_prop_count, (uint32_t)win_prop_stores.size(), __ATOMIC_RELEASE);
            }
        }
    }
    if (stale2) stale2->unpin();
    if (oom) {
        ((tt::IUnknown *)iface)->Release();
        if (new_box) new_box->unpin();
        return E_OUTOFMEMORY;
    }
    if (!alive) {
        ((tt::IUnknown *)iface)->Release();
        if (new_box) new_box->unpin();
        return (HRESULT)0x80070578;
    }
    if (store) {
        /* another thread raced and cached first: discard ours and QI the winning store */
        ((tt::IUnknown *)iface)->Release();
        if (new_box) new_box->unpin();
        PropStoreRef ref(store);
        return store->p->QueryInterface(req_iid, out);
    }
    return tt::com_publish_owned(out, static_cast<tt::IUnknown *>(iface));
}

static WINAPI HRESULT tt_SHQueryUserNotificationState(int *state)
{
    if (!state || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(state), 5u /* QUNS_ACCEPTS_NOTIFICATIONS */))
        return E_INVALIDARG_;
    return 0;
}
/* item ID lists for file system paths: comdlg.cpp */
static WINAPI void tt_ILFree(void *pidl) { if (pidl) tt_CoTaskMemFree(pidl); }
extern HRESULT tt_shell32_get_desktop_folder(void **out);   /* shell32_pidl.cpp */
static WINAPI HRESULT tt_SHGetDesktopFolder(void **out) { return tt_shell32_get_desktop_folder(out); }
struct OpenFolderCtx {
    std::u16string title;
    HANDLE ready_ev;
    LONG refs;
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            if (ready_ev) {
                if (auto ch = (BOOL (WINAPI *)(HANDLE))TT_BL_CACHED("kernel32", "CloseHandle"))
                    ch(ready_ev);
            }
            delete this;
        }
    }
};
static LRESULT WINAPI cabinet_folder_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    auto def = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))TT_BL_CACHED("user32", "DefWindowProcW");
    auto pqm = (void (WINAPI *)(int))TT_BL_CACHED("user32", "PostQuitMessage");
    if (msg == 0x0002 /* WM_DESTROY */) { if (pqm) pqm(0); return 0; }
    return def ? def(hwnd, msg, wp, lp) : 0;
}
TT_IMAGE_PROCS("shell32", wndproc_cabinet_folder, (void *)cabinet_folder_wndproc)

static DWORD WINAPI open_folder_thread(void *arg)
{
    OpenFolderCtx *ctx = (OpenFolderCtx *)arg;
    std::u16string title = std::move(ctx->title);

    static const WCHAR cls[] = { 'C','a','b','i','n','e','t','W','C','l','a','s','s',0 };
    static pthread_once_t reg_once = PTHREAD_ONCE_INIT;
    pthread_once(&reg_once, [] {
        tt_load_library("shell32.dll", nullptr);
        struct { UINT style; void *proc; int c, w; HANDLE inst, ico, cur, br; const WCHAR *menu, *name; } wc = {};
        wc.proc = (void *)cabinet_folder_wndproc;
        wc.name = cls;
        if (auto rfn = (WORD (WINAPI *)(const void *))TT_BL_CACHED("user32", "RegisterClassW")) rfn(&wc);
    });
    typedef HWND (WINAPI *cw_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, void *);
    auto cw = (cw_t)TT_BL_CACHED("user32", "CreateWindowExW");
    auto se = (BOOL (WINAPI *)(HANDLE))TT_BL_CACHED("kernel32", "SetEvent");
    HWND hw = cw ? cw(0, cls, (const WCHAR *)title.c_str(), 0x00CF0000u /* WS_OVERLAPPEDWINDOW */, 0, 0, 400, 300, nullptr, nullptr, nullptr, nullptr) : nullptr;
    if (se && ctx->ready_ev) se(ctx->ready_ev);
    ctx->release();
    if (!hw) return 0;

    struct msg_t { HWND h; UINT m; WPARAM w; LPARAM l; DWORD t; int x, y; };
    tt::GuestScratch<msg_t> msg;
    if (!msg) return 0;
    auto gm = (BOOL (WINAPI *)(void *, HWND, UINT, UINT))TT_BL_CACHED("user32", "GetMessageW");
    auto tm = (BOOL (WINAPI *)(const void *))TT_BL_CACHED("user32", "TranslateMessage");
    auto dm = (LRESULT (WINAPI *)(const void *))TT_BL_CACHED("user32", "DispatchMessageW");
    while (gm && gm(msg.get(), nullptr, 0, 0) > 0) {
        if (tm) tm(msg.get());
        if (dm) dm(msg.get());
    }
    return 0;
}

static WINAPI HRESULT tt_SHOpenFolderAndSelectItems(const void *folder, UINT n, const void **items, DWORD flags)
{
    if (!folder || !tt_shell::pidl_size(folder)) return E_INVALIDARG_;
    if (n > 0) {
        size_t bytes = 0;
        if (!items || !tt::checked_mul((size_t)n, sizeof(void *), &bytes) || !tt_mem_readable(items, bytes))
            return E_INVALIDARG_;
    }
    auto gp = TT_BUILTIN_FN("shell32", SHGetPathFromIDListW, BOOL, const void *, WCHAR *);
    auto il_combine = TT_BUILTIN_FN("shell32", ILCombine, void *, const void *, const void *);
    auto il_free = TT_BUILTIN_FN("shell32", ILFree, void, void *);
    std::vector<std::u16string> selected_paths;
    if (n > 0) {
        if (!tt::try_vec_grow(selected_paths, std::min<size_t>((size_t)n, 64u))) return E_OUTOFMEMORY;
        for (UINT i = 0; i < n; i++) {
            void *child_raw = nullptr;
            if (!tt_peek_ptr(items + i, &child_raw) || !child_raw || !tt_shell::pidl_size(child_raw))
                return E_INVALIDARG_;
            const void *child = child_raw;
            if (il_combine && gp) {
                void *full_pidl = il_combine(folder, child);
                if (full_pidl) {
                    std::unique_ptr<WCHAR[]> pbuf(new (std::nothrow) WCHAR[1024]());
                    if (pbuf && gp(full_pidl, pbuf.get()) && pbuf[0]) {
                        size_t next_sz = selected_paths.size() + 1;
                        if (tt::try_vec_grow(selected_paths, next_sz))
                            selected_paths.emplace_back((const char16_t *)pbuf.get());
                    }
                    if (il_free) il_free(full_pidl);
                }
            }
        }
    }
    std::unique_ptr<WCHAR[]> path(new (std::nothrow) WCHAR[1024]());
    std::u16string title = (flags & 2u /* OFASI_OPENDESKTOP */) ? u"Desktop" : u"Explorer";
    if (path && gp && gp(folder, path.get()) && path[0]) {
        std::u16string p((const char16_t *)path.get());
        while (p.size() > 3 && (p.back() == u'\\' || p.back() == u'/')) p.pop_back();
        if (n == 0) {
            selected_paths.push_back(p);
            size_t sep = p.find_last_of(u"\\/");
            if (sep != std::u16string::npos && sep > 0) p.resize(sep);
            while (p.size() > 3 && (p.back() == u'\\' || p.back() == u'/')) p.pop_back();
        }
        size_t sep = p.find_last_of(u"\\/");
        title = (sep != std::u16string::npos && sep + 1 < p.size()) ? p.substr(sep + 1) : p;
    }
    /* When running on a live desktop session with a D-Bus session bus, ask org.freedesktop.FileManager1.ShowItems
     * (never invoked in headless/sandbox tests where DBUS_SESSION_BUS_ADDRESS or WAYLAND_DISPLAY is unset). */
    const char *dbus_addr = getenv("DBUS_SESSION_BUS_ADDRESS");
    const char *wl_disp = getenv("WAYLAND_DISPLAY");
    if (dbus_addr && *dbus_addr && wl_disp && *wl_disp && strncmp(wl_disp, "titania-none", 12) != 0 &&
        !selected_paths.empty()) {
        std::vector<std::string> uris;
        for (const auto &wp : selected_paths) {
            std::string u8 = tt_u16_to_utf8(wp);
            char *up = !u8.empty() ? tt_win_to_unix(u8.c_str()) : nullptr;
            if (up) {
                std::string uri = "file://";
                for (const char *c = up; *c; c++) {
                    unsigned char ch = (unsigned char)*c;
                    if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                        ch == '/' || ch == '-' || ch == '_' || ch == '.' || ch == '~')
                        uri.push_back((char)ch);
                    else { char hex[4]; snprintf(hex, sizeof(hex), "%%%02X", ch); uri += hex; }
                }
                free(up);
                uris.push_back(std::move(uri));
            }
        }
        if (!uris.empty()) {
            /* Best-effort detached gdbus/FileManager1 ShowItems call; fall through to CabinetWClass window. */
            std::string arr = "[";
            for (size_t i = 0; i < uris.size(); i++) {
                if (i) arr += ",";
                arr += "'"; arr += uris[i]; arr += "'";
            }
            arr += "]";
            const char *argv[] = {
                "gdbus", "call", "--session", "--dest", "org.freedesktop.FileManager1",
                "--object-path", "/org/freedesktop/FileManager1",
                "--method", "org.freedesktop.FileManager1.ShowItems", arr.c_str(), "", nullptr
            };
            posix_spawn_file_actions_t fa;
            posix_spawnattr_t at;
            if (posix_spawn_file_actions_init(&fa) == 0) {
                posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
                posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
                posix_spawn_file_actions_adddup2(&fa, 1, 2);
                posix_spawn_file_actions_addclosefrom_np(&fa, 3);
                if (posix_spawnattr_init(&at) == 0) {
                    sigset_t none, def;
                    sigemptyset(&none);
                    sigemptyset(&def);
                    sigaddset(&def, SIGPIPE);
                    sigaddset(&def, SIGXFSZ);
                    posix_spawnattr_setsigmask(&at, &none);
                    posix_spawnattr_setsigdefault(&at, &def);
                    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
                    pid_t pid = 0;
                    int sr = posix_spawnp(&pid, "gdbus", &fa, &at, (char *const *)argv, environ);
                    posix_spawnattr_destroy(&at);
                    if (sr == 0 && pid > 0) {
                        pthread_t t;
                        pthread_attr_t pa;
                        if (pthread_attr_init(&pa) == 0) {
                            pthread_attr_setdetachstate(&pa, PTHREAD_CREATE_DETACHED);
                            if (pthread_create(&t, &pa, reap, (void *)(intptr_t)pid) != 0)
                                waitpid(pid, nullptr, WNOHANG);
                            pthread_attr_destroy(&pa);
                        }
                    }
                }
                posix_spawn_file_actions_destroy(&fa);
            }
        }
    }
    auto ce = (HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))TT_BL_CACHED("kernel32", "CreateEventW");
    auto ct = (HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *))TT_BL_CACHED("kernel32", "CreateThread");
    auto wf = (DWORD (WINAPI *)(HANDLE, DWORD))TT_BL_CACHED("kernel32", "WaitForSingleObject");
    auto ch = (BOOL (WINAPI *)(HANDLE))TT_BL_CACHED("kernel32", "CloseHandle");
    if (ce && ct) {
        HANDLE ev = ce(nullptr, TRUE, FALSE, nullptr);
        auto *ctx = new (std::nothrow) OpenFolderCtx{ title, ev, 2 };
        if (ctx) {
            HANDLE th = ct(nullptr, 0, open_folder_thread, ctx, 0, nullptr);
            if (th) {
                if (wf && ev) wf(ev, 2000);
                if (ch) ch(th);
                ctx->release();
            } else {
                ctx->release();
                ctx->release();
            }
        } else if (ch && ev) {
            ch(ev);
        }
    }
    return 0;
}
namespace shell_ext_assoc_com {
struct OPENASINFO_sh {
    const WCHAR *pcszFile;
    const WCHAR *pcszClass;
    DWORD oaifInFlags;
};

struct IApplicationAssociationRegistration_sh : tt::IUnknown {
    virtual HRESULT WINAPI QueryCurrentDefault(const WCHAR *pszQuery, int atQueryType, int alQueryLevel, WCHAR **ppszAssociation) = 0;
    virtual HRESULT WINAPI QueryAppIsDefault(const WCHAR *pszQuery, int atQueryType, int alQueryLevel, const WCHAR *pszAppRegistryName, BOOL *pfDefault) = 0;
    virtual HRESULT WINAPI QueryAppIsDefaultAll(int alQueryLevel, const WCHAR *pszAppRegistryName, BOOL *pfDefault) = 0;
    virtual HRESULT WINAPI SetAppAsDefault(const WCHAR *pszAppRegistryName, const WCHAR *pszSet, int atSetType) = 0;
    virtual HRESULT WINAPI SetAppAsDefaultAll(const WCHAR *pszAppRegistryName) = 0;
    virtual HRESULT WINAPI ClearUserAssociations() = 0;
};

static bool sh_read_w(const WCHAR *s, std::basic_string<WCHAR> &out, size_t cap = 4096)
{
    out.clear();
    if (!s) return false;
    for (size_t i = 0; i < cap; i++) {
        if (!tt_mem_readable(s + i, sizeof(WCHAR))) return false;
        if (!s[i]) return true;
        out.push_back(s[i]);
    }
    return false;
}

static bool sh_ieq_w(const std::basic_string<WCHAR> &a, const std::basic_string<WCHAR> &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        WCHAR x = (a[i] >= 'A' && a[i] <= 'Z') ? (WCHAR)(a[i] + ('a' - 'A')) : a[i];
        WCHAR y = (b[i] >= 'A' && b[i] <= 'Z') ? (WCHAR)(b[i] + ('a' - 'A')) : b[i];
        if (x != y) return false;
    }
    return true;
}

class AppAssocRegImpl final : public IApplicationAssociationRegistration_sh {
    LONG refs_ = 1;
    static std::basic_string<WCHAR> user_choice_key(const std::basic_string<WCHAR> &q, int at)
    {
        if (at == 0 /* AT_FILEEXTENSION */)
            return std::basic_string<WCHAR>((const WCHAR *)u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\") + q + (const WCHAR *)u"\\UserChoice";
        if (at == 1 /* AT_URLPROTOCOL */)
            return std::basic_string<WCHAR>((const WCHAR *)u"Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\") + q + (const WCHAR *)u"\\UserChoice";
        return {};
    }
    static bool reg_read_str(void *root, const WCHAR *sub, const WCHAR *val, std::basic_string<WCHAR> &out)
    {
        typedef LONG (WINAPI *ro_t)(void *, const WCHAR *, DWORD, DWORD, void **);
        typedef LONG (WINAPI *rq_t)(void *, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
        typedef LONG (WINAPI *rc_t)(void *);
        auto ro = (ro_t)TT_BL_CACHED("advapi32", "RegOpenKeyExW");
        auto rq = (rq_t)TT_BL_CACHED("advapi32", "RegQueryValueExW");
        auto rc = (rc_t)TT_BL_CACHED("advapi32", "RegCloseKey");
        if (!ro || !rq || !rc) return false;
        void *hk = nullptr;
        if (ro(root, sub, 0, 0x20019 /* KEY_READ */, &hk) != 0 || !hk) return false;
        WCHAR buf[512] = {};
        DWORD ty = 0, cb = sizeof(buf) - sizeof(WCHAR);
        LONG err = rq(hk, val, nullptr, &ty, (BYTE *)buf, &cb);
        rc(hk);
        if (err != 0 || (ty != 1 /* REG_SZ */ && ty != 2 /* REG_EXPAND_SZ */)) return false;
        size_t len = cb / sizeof(WCHAR);
        while (len > 0 && buf[len - 1] == 0) len--;
        if (!len) return false;
        out.assign(buf, len);
        return true;
    }
public:
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG_;
        static constexpr GUID kIUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static constexpr GUID kIAAR = { 0x4e530b0a, 0xe611, 0x4c77, { 0xa3, 0xac, 0x90, 0x31, 0xd0, 0x22, 0x28, 0x1b } };
        if (*g == kIUnk || *g == kIAAR)
            return tt::com_publish(ppv, static_cast<IApplicationAssociationRegistration_sh *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }

    HRESULT WINAPI QueryCurrentDefault(const WCHAR *pszQuery, int atQueryType, int alQueryLevel, WCHAR **ppszAssociation) override
    {
        if (!tt::com_clear(ppszAssociation)) return E_POINTER;
        if (atQueryType < 0 || atQueryType > 3 || alQueryLevel < 0 || alQueryLevel > 2) return E_INVALIDARG_;
        std::basic_string<WCHAR> q;
        if (!sh_read_w(pszQuery, q, 260) || q.empty()) return E_INVALIDARG_;
        if (atQueryType == 0 && q[0] != '.') return E_INVALIDARG_;
        std::basic_string<WCHAR> assoc;
        std::basic_string<WCHAR> uck = user_choice_key(q, atQueryType);
        bool found = false;
        if (!uck.empty() && alQueryLevel != 0 /* AL_MACHINE */)
            found = reg_read_str((void *)(uintptr_t)0x80000001u /* HKCU */, uck.c_str(), (const WCHAR *)u"ProgId", assoc);
        if (!found)
            found = reg_read_str((void *)(uintptr_t)0x80000000u /* HKCR */, q.c_str(), nullptr, assoc);
        if (!found) return (HRESULT)0x80070483u; /* HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) */
        size_t bytes = (assoc.size() + 1) * sizeof(WCHAR);
        WCHAR *out = (WCHAR *)tt_CoTaskMemAlloc(bytes);
        if (!out) return E_OUTOFMEMORY;
        memcpy(out, assoc.c_str(), bytes);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszAssociation), out)) {
            tt_CoTaskMemFree(out);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI QueryAppIsDefault(const WCHAR *pszQuery, int atQueryType, int alQueryLevel, const WCHAR *pszAppRegistryName, BOOL *pfDefault) override
    {
        if (!pfDefault || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfDefault), FALSE)) return E_POINTER;
        std::basic_string<WCHAR> app;
        if (!sh_read_w(pszAppRegistryName, app, 260) || app.empty()) return E_INVALIDARG_;
        WCHAR *cur = nullptr;
        HRESULT hr = QueryCurrentDefault(pszQuery, atQueryType, alQueryLevel, &cur);
        if (hr < 0 || !cur) return (hr == (HRESULT)0x80070483u) ? S_OK : hr;
        std::basic_string<WCHAR> cur_s;
        sh_read_w(cur, cur_s, 512);
        tt_CoTaskMemFree(cur);
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfDefault), sh_ieq_w(cur_s, app) ? TRUE : FALSE) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI QueryAppIsDefaultAll(int alQueryLevel, const WCHAR *pszAppRegistryName, BOOL *pfDefault) override
    {
        if (!pfDefault || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfDefault), FALSE)) return E_POINTER;
        if (alQueryLevel < 0 || alQueryLevel > 2) return E_INVALIDARG_;
        std::basic_string<WCHAR> app;
        if (!sh_read_w(pszAppRegistryName, app, 260) || app.empty()) return E_INVALIDARG_;
        return S_OK;
    }
    HRESULT WINAPI SetAppAsDefault(const WCHAR *pszAppRegistryName, const WCHAR *pszSet, int atSetType) override
    {
        if (atSetType < 0 || atSetType > 3) return E_INVALIDARG_;
        std::basic_string<WCHAR> app, q;
        if (!sh_read_w(pszAppRegistryName, app, 260) || app.empty() || !sh_read_w(pszSet, q, 260) || q.empty())
            return E_INVALIDARG_;
        if (atSetType == 0 && q[0] != '.') return E_INVALIDARG_;
        std::basic_string<WCHAR> uck = user_choice_key(q, atSetType);
        if (uck.empty()) return S_OK;
        typedef LONG (WINAPI *rcr_t)(void *, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, void **, DWORD *);
        typedef LONG (WINAPI *rsv_t)(void *, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
        typedef LONG (WINAPI *rc_t)(void *);
        auto rcr = (rcr_t)TT_BL_CACHED("advapi32", "RegCreateKeyExW");
        auto rsv = (rsv_t)TT_BL_CACHED("advapi32", "RegSetValueExW");
        auto rc = (rc_t)TT_BL_CACHED("advapi32", "RegCloseKey");
        if (!rcr || !rsv || !rc) return E_FAIL;
        void *hk = nullptr;
        LONG err = rcr((void *)(uintptr_t)0x80000001u, uck.c_str(), 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &hk, nullptr);
        if (err != 0 || !hk) return (HRESULT)(0x80070000u | (err & 0xFFFFu));
        err = rsv(hk, (const WCHAR *)u"ProgId", 0, 1 /* REG_SZ */, (const BYTE *)app.c_str(), (DWORD)((app.size() + 1) * sizeof(WCHAR)));
        rc(hk);
        return err == 0 ? S_OK : (HRESULT)(0x80070000u | (err & 0xFFFFu));
    }
    HRESULT WINAPI SetAppAsDefaultAll(const WCHAR *pszAppRegistryName) override
    {
        std::basic_string<WCHAR> app;
        if (!sh_read_w(pszAppRegistryName, app, 260) || app.empty()) return E_INVALIDARG_;
        return S_OK;
    }
    HRESULT WINAPI ClearUserAssociations() override { return S_OK; }
};
} // namespace shell_ext_assoc_com

static WINAPI HRESULT tt_SHOpenWithDialog(HWND h, const void *info)
{
    if (!info || !tt_mem_readable(info, sizeof(shell_ext_assoc_com::OPENASINFO_sh))) return E_INVALIDARG_;
    shell_ext_assoc_com::OPENASINFO_sh oai{};
    memcpy(&oai, info, sizeof(oai));
    std::basic_string<WCHAR> file;
    if (!shell_ext_assoc_com::sh_read_w(oai.pcszFile, file, 4096) || file.empty()) return E_INVALIDARG_;
    if (oai.oaifInFlags & 0x4u /* OAIF_EXEC */) {
        HINSTANCE r = tt_ShellExecuteW(h, nullptr, file.c_str(), nullptr, nullptr, 1);
        if ((uintptr_t)r > 32) return S_OK;
    }
    return (HRESULT)0x800704C7u; /* HRESULT_FROM_WIN32(ERROR_CANCELLED): headless runtime */
}
static WINAPI HRESULT tt_SHCreateAssociationRegistration(const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!iid || !tt_mem_readable(iid, sizeof(GUID))) return E_INVALIDARG_;
    GUID gi{};
    memcpy(&gi, iid, sizeof(gi));
    auto *reg = new (std::nothrow) shell_ext_assoc_com::AppAssocRegImpl();
    if (!reg) return E_OUTOFMEMORY;
    HRESULT hr = reg->QueryInterface(gi, out);
    reg->Release();
    return hr;
}
extern int tt_shfileinfo_stock_index(UINT res);   /* shfileinfo.cpp */
/* SHGetStockIconInfo: the icons come from the system's own (message box) icons and the file type icons */
struct stock_icon_info { DWORD size; HANDLE icon; int sys_index, index; WCHAR path[260]; };
static WINAPI HRESULT tt_SHGetStockIconInfo(int id, UINT flags, void *info)
{
    auto *o = (stock_icon_info *)info;
    if (!o || !tt_mem_writable(o, sizeof *o) || o->size != sizeof *o) return E_INVALIDARG_;
    o->icon = nullptr;
    o->sys_index = o->index = -1;
    o->path[0] = 0;
    if (id < 0 || id >= 181 /* SIID_MAX_ICONS */ || (flags & ~0x0001C105u)) return E_INVALIDARG_;
    auto dir = TT_BUILTIN_FN("kernel32", GetSystemDirectoryW, UINT, WCHAR *, UINT);
    size_t n = dir ? dir(o->path, 240) : 0;
    /* the message box icons: those are in imageres.dll, and here the system's own */
    const struct { int id, index; UINT res; } own[] = { { 23, -99, 32514 }, { 77, -78, 32518 }, { 78, -84, 32515 }, { 79, -81, 32516 }, { 80, -98, 32513 } };
    UINT res = 0;
    o->index = id == 1 || id == 0 ? 0 : id == 2 ? -3 : id == 3 ? -4 : id == 4 ? -5 : 0;
    for (const auto &x : own) if (x.id == id) { res = x.res; o->index = x.index; }
    const char16_t tail[] = u"\\shell32.dll", tail_res[] = u"\\imageres.dll";
    if (n && n < 240) memcpy(o->path + n, res ? tail_res : tail, res ? sizeof tail_res : sizeof tail);
    const bool file = id <= 4 || id == 55;
    if (file || (flags & 0x4000 /* SHGSI_SYSICONINDEX */)) {
        struct { HANDLE icon; int idx; DWORD attrs; WCHAR name[260], type[80]; } fi = {};
        auto get = TT_BUILTIN_FN("shell32", SHGetFileInfoW, UINT_PTR, const WCHAR *, DWORD, void *, UINT, UINT);
        bool folder = id == 3 || id == 4;
        /* SHGSI_* share their values with SHGFI_* (icon, small, shell size, link overlay, selected, index) */
        UINT want = (flags & 0x1C105) | 0x10 /* SHGFI_USEFILEATTRIBUTES */;
        if (get && (flags & 0x4100)) get((const WCHAR *)(id == 2 ? u"x.exe" : u"x"), folder ? 0x10 : 0x80, &fi, sizeof fi, want);
        if (flags & 0x4000) o->sys_index = res ? tt_shfileinfo_stock_index(res) : fi.idx;
        if (flags & 0x100) o->icon = fi.icon;
    }
    if ((flags & 0x100 /* SHGSI_ICON */) && !o->icon) {
        auto load = TT_BUILTIN_FN("user32", LoadIconW, HANDLE, HMODULE, const WCHAR *);
        auto copy = TT_BUILTIN_FN("user32", CopyImage, HANDLE, HANDLE, UINT, int, int, UINT);   /* the caller destroys it */
        auto metric = TT_BUILTIN_FN("user32", GetSystemMetrics, int, int);
        HANDLE h = load ? load(nullptr, (const WCHAR *)(uintptr_t)(res ? res : 32512 /* IDI_APPLICATION */)) : nullptr;
        int size = metric ? metric(flags & 1 /* SHGSI_SMALLICON */ ? 49 /* SM_CXSMICON */ : 11 /* SM_CXICON */) : 0;
        o->icon = h && copy ? copy(h, 1 /* IMAGE_ICON */, size, size, 0) : nullptr;
        if (!o->icon) return (HRESULT)0x80004005; /* E_FAIL */
    }
    return S_OK;
}
static_assert(sizeof(stock_icon_info) == (sizeof(void *) == 8 ? 544 : 536));

/* SHGetMalloc / CoGetMalloc: an IMalloc on the CoTaskMem heap */
namespace tt_shell_ext_com {
struct IMalloc_ : tt::IUnknown {
    virtual void *WINAPI Alloc(SIZE_T) = 0;
    virtual void *WINAPI Realloc(void *, SIZE_T) = 0;
    virtual void WINAPI Free(void *) = 0;
    virtual SIZE_T WINAPI GetSize(void *) = 0;
    virtual int WINAPI DidAlloc(void *) = 0;
    virtual void WINAPI HeapMinimize() = 0;
};
} // namespace tt_shell_ext_com
namespace {
using tt_shell_ext_com::IMalloc_;
TT_GUID(IID_IMalloc_, 0x00000002, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_IUnknown_s, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
struct TaskMalloc final : IMalloc_ {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return (HRESULT)0x80004003;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return (HRESULT)0x80004003;
        if (*piid == IID_IUnknown_s || *piid == IID_IMalloc_)
            return tt::com_poke_ptr_ms(out, this) ? 0 : (HRESULT)0x80004003;
        return (HRESULT)0x80004002;
    }
    ULONG WINAPI AddRef() override { return 2; }   /* a static object */
    ULONG WINAPI Release() override { return 1; }
    void *WINAPI Alloc(SIZE_T n) override { return tt_CoTaskMemAlloc(n); }
    void *WINAPI Realloc(void *p, SIZE_T n) override { return tt_CoTaskMemRealloc(p, n); }
    void WINAPI Free(void *p) override { tt_CoTaskMemFree(p); }
    SIZE_T WINAPI GetSize(void *p) override { return tt_CoTaskMemGetSize(p); }
    int WINAPI DidAlloc(void *p) override { return tt_CoTaskMemDidAlloc(p); }
    void WINAPI HeapMinimize() override { tt_CoTaskMemHeapMinimize(); }
};
TaskMalloc task_malloc;
}
static WINAPI HRESULT tt_SHGetMalloc(void **out)
{
    if (!out) return E_INVALIDARG_;
    return tt::com_poke_ptr_ms(out, &task_malloc) ? 0 : (HRESULT)0x80004003;
}
static WINAPI HRESULT tt_CoGetMalloc(DWORD ctx, void **out)
{
    if (ctx != 1 /* MEMCTX_TASK */) {
        if (out) (void)tt::com_clear(out);
        return E_INVALIDARG_;
    }
    return tt_SHGetMalloc(out);
}

/* ------------------------------------------------------------------ ole32 */

typedef struct { DWORD tymed; void *ptr; tt::IUnknown *pUnkForRelease; } STGMEDIUM_;
static WINAPI void tt_ReleaseStgMedium(STGMEDIUM_ *m)
{
    if (!m || !tt_mem_writable(m, sizeof(*m))) return;
    STGMEDIUM_ snap = {}, z = {};
    memcpy(&snap, m, sizeof(snap));
    memcpy(m, &z, sizeof(z));   /* clear before guest Release/IMallocSpy so unwind or re-entry cannot double-Release */
    if (snap.pUnkForRelease) tt::com_release_safe(snap.pUnkForRelease);
    else switch (snap.tymed) {
    case 1: if (snap.ptr) tt_GlobalFree(snap.ptr); break;                 /* TYMED_HGLOBAL */
    case 2: if (snap.ptr) { ((BOOL (WINAPI *)(LPCWSTR))TT_BL_CACHED("kernel32", "DeleteFileW"))((LPCWSTR)snap.ptr); tt_CoTaskMemFree(snap.ptr); } break;   /* TYMED_FILE: CoTaskMem name (IMallocSpy) */
    case 4: case 8: if (snap.ptr) tt::com_release_safe(static_cast<tt::IUnknown *>(snap.ptr)); break; /* ISTREAM, ISTORAGE */
    case 16: if (snap.ptr) ((BOOL (WINAPI *)(HANDLE))TT_BL_CACHED("gdi32", "DeleteObject"))(snap.ptr); break;   /* TYMED_GDI */
    case 32: if (snap.ptr) {                                                                          /* TYMED_MFPICT: DeleteMetaFile(hMF), GlobalFree */
        struct MFP { LONG mm, xExt, yExt; HANDLE hMF; };
        if (tt_GlobalSize(snap.ptr) >= sizeof(MFP))
            if (auto *mp = (MFP *)tt_GlobalLock(snap.ptr)) {
                HANDLE hm = mp->hMF;
                tt_GlobalUnlock(snap.ptr);
                if (hm) ((BOOL (WINAPI *)(HANDLE))TT_BL_CACHED("gdi32", "DeleteMetaFile"))(hm);
            }
        tt_GlobalFree(snap.ptr);
    } break;
    case 64: if (snap.ptr) ((BOOL (WINAPI *)(HANDLE))TT_BL_CACHED("gdi32", "DeleteEnhMetaFile"))(snap.ptr); break;   /* TYMED_ENHMF */
    }
}
/* OleDuplicateData: a copy of clipboard data in the given format: GDI objects (CF_BITMAP,
 * CF_PALETTE, CF_ENHMETAFILE) are copied as such, a CF_METAFILEPICT with its metafile, anything
 * else is global memory, copied into a new block allocated with 'flags' (0: GMEM_MOVEABLE).
 * bug: the handle was read as a pointer and the format ignored: NULL (or the handle table's
 * bytes) for a GMEM_MOVEABLE source, a bitmap handle's "memory" for CF_BITMAP. */
static WINAPI HANDLE tt_OleDuplicateData(HANDLE src, WORD fmt, UINT flags)
{
    if (!src) return nullptr;
    if (!flags) flags = 0x0002 /* GMEM_MOVEABLE */;
    switch (fmt) {
    case 2 /* CF_BITMAP */:
        return ((HANDLE (WINAPI *)(HANDLE, UINT, int, int, UINT))TT_BL_CACHED("user32", "CopyImage"))(src, 0 /* IMAGE_BITMAP */, 0, 0, 0);
    case 14 /* CF_ENHMETAFILE */:
        return ((HANDLE (WINAPI *)(HANDLE, LPCWSTR))TT_BL_CACHED("gdi32", "CopyEnhMetaFileW"))(src, nullptr);
    case 9 /* CF_PALETTE */: {
        struct logpal { WORD version, count; DWORD entries[256]; } lp = { 0x300, 0, {} };
        WORD n = 0;
        if (!((int (WINAPI *)(HANDLE, int, void *))TT_BL_CACHED("gdi32", "GetObjectW"))(src, sizeof n, &n) || !n || n > 256) return nullptr;
        lp.count = (WORD)((UINT (WINAPI *)(HANDLE, UINT, UINT, void *))TT_BL_CACHED("gdi32", "GetPaletteEntries"))(src, 0, n, lp.entries);
        return lp.count ? ((HANDLE (WINAPI *)(const void *))TT_BL_CACHED("gdi32", "CreatePalette"))(&lp) : nullptr;
    }
    }
    SIZE_T n = tt_GlobalSize(src);
    if (!n) return nullptr;   /* not global memory, or discarded */
    HANDLE dst = tt_GlobalAlloc(flags, n);
    if (!dst) return nullptr;
    void *s = tt_GlobalLock(src), *d = tt_GlobalLock(dst);
    bool ok = s && d;
    if (ok) memcpy(d, s, n);
    if (ok && fmt == 3 /* CF_METAFILEPICT */) {
        /* METAFILEPICT { LONG mm, xExt, yExt; HMETAFILE hMF; }: the copy gets its own metafile */
        struct mfpict { LONG mm, x, y; HANDLE mf; };
        if (n < sizeof(mfpict)) ok = false;
        else {
            mfpict *m = (mfpict *)d;
            m->mf = ((HANDLE (WINAPI *)(HANDLE, LPCWSTR))TT_BL_CACHED("gdi32", "CopyMetaFileW"))(((mfpict *)s)->mf, nullptr);
            ok = m->mf != nullptr;
        }
    }
    if (s) tt_GlobalUnlock(src);
    if (d) tt_GlobalUnlock(dst);
    if (!ok) { tt_GlobalFree(dst); return nullptr; }
    return dst;
}
/* PROPVARIANT: 8 bytes of header, two pointers of value (24 bytes on x64, 16 on x86: copying 24
 * there overwrote the next 8 bytes of the caller's memory) */
typedef struct { WORD vt, r1, r2, r3; union { struct { void *p; ULONG_PTR n; }; uint8_t raw[2 * sizeof(void *)]; }; } PROPVARIANT_;
static_assert(sizeof(PROPVARIANT_) == (TT_64 ? 24 : 16), "PROPVARIANT layout");
static void *co_alloc(size_t n) { return tt_CoTaskMemAlloc(n); }
static WINAPI HRESULT tt_StringFromCLSID(const GUID *g, WCHAR **out)
{
    if (!g || !out) return E_INVALIDARG_;
    GUID gv;
    if (!tt_probe_peek_copy(&gv, g, sizeof gv)) return E_POINTER;
    if (!tt::com_clear(out)) return E_POINTER;
    WCHAR *s = (WCHAR *)co_alloc(39 * 2);
    if (!s) return (HRESULT)0x8007000E;
    ((int (WINAPI *)(const GUID *, WCHAR *, int))TT_BL_CACHED("ole32", "StringFromGUID2"))(&gv, s, 39);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), s)) { tt_CoTaskMemFree(s); return E_POINTER; }
    return 0;
}
struct IForegroundTransfer_ : tt::IUnknown {
    virtual HRESULT WINAPI AllowForegroundTransfer(void *reserved) = 0;
};
static const GUID IID_IForegroundTransfer_ = { 0x00000145, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
tt::IUnknown *tt_ndr_proxy_outer(void *itf);   /* src/rpcproxy.cpp */
bool tt_com_was_elevated(tt::IUnknown *unk);   /* src/misc.cpp */
static WINAPI HRESULT tt_CoAllowSetForegroundWindow(tt::IUnknown *unk, void *r)
{
    if (!unk || r != nullptr || !tt_probe_com_slots(unk, { 0 }, false)) return E_INVALIDARG_;
    IForegroundTransfer_ *ft = nullptr;
    HRESULT hr = E_NOINTERFACE;
    GUID iid_ft = IID_IForegroundTransfer_;
    { tt::AppCall app; hr = unk->QueryInterface(iid_ft, (void **)&ft); }
    if (hr >= 0 && ft) {
        if (!tt_probe_com_slots(ft, { 3 }, false)) { tt::com_release_safe(ft); return E_INVALIDARG_; }
        tt::UnwindUndo ft_undo(static_cast<void *>(ft), [](void *p) { tt::com_release_safe(static_cast<IForegroundTransfer_ *>(p)); });
        { tt::AppCall app; hr = ft->AllowForegroundTransfer(r); }
        ft_undo.end();
        tt::com_release_safe(ft);
        return hr;
    }
    /* only a proxy has IForegroundTransfer on Windows (sweep166 CoAllowSetForegroundWindow.*: ShellWindows S_OK, objects of
     * the system in this process E_NOINTERFACE); Titania's proxies have not, and need no permission. Not told apart: an
     * object of another apartment that Titania hands out as it is, where Windows has a proxy (E_NOINTERFACE). */
    DWORD pid;
    uint64_t oid;
    if (orpc::is_proxy(unk, &pid, &oid) || tt_ndr_proxy_outer(unk) || tt_com_was_elevated(unk)) return 0;
    void *vtbl = nullptr, *qi = nullptr;
    tt::IUnknown *proxy = nullptr;
    if (tt_peek_ptr(unk, &vtbl) && tt_peek_ptr(vtbl, &qi) && tt_code_is_titania(qi)) {   /* of a program only the owner of an aggregate is asked */
        HRESULT ph = unk->QueryInterface(orpc::IID_TitaniaInprocProxy, (void **)&proxy);
        if (ph >= 0 && proxy) { proxy->Release(); return 0; }
        if (ph == E_INVALIDARG_) return ph;   /* the standard marshaler, BITS, WIA */
    }
    return hr < 0 ? hr : E_INVALIDARG_;
}
/* RoGetAgileReference: wraps an interface pointer for cross-apartment resolution via real COM marshaling. */
WINAPI long tt_com_apartment(void);   /* misc.cpp */
namespace tt_shell_ext_com {
struct IAgileReference_ : tt::IUnknown { virtual HRESULT WINAPI Resolve(const GUID &, void **) = 0; };
struct IContextCallback_s : tt::IUnknown {
    virtual HRESULT WINAPI ContextCallback(HRESULT (WINAPI *)(void *), void *, const GUID *, int, tt::IUnknown *) = 0;
};
} // namespace tt_shell_ext_com
namespace {
using tt_shell_ext_com::IAgileReference_;
using tt_shell_ext_com::IContextCallback_s;
TT_GUID(IID_IAgileReference_, 0xC03F6A43, 0x65A4, 0x9818, 0x98, 0x7E, 0xE0, 0xB8, 0x10, 0xD2, 0xA6, 0xF2);
TT_GUID(IID_IAgileObject_s, 0x94EA2B94, 0xE9CC, 0x49E0, 0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90);
TT_GUID(IID_INoMarshal_s, 0xECC8691B, 0xC1DB, 0x4DC0, 0x85, 0x5E, 0x65, 0xF6, 0xC5, 0x51, 0xAF, 0x49);
TT_GUID(IID_IContextCallback_s, 0x000001DA, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);


static HRESULT agile_marshal_to_stream(const GUID &iid, tt::IUnknown *obj, IStream_ **out_st)
{
    *out_st = nullptr;
    auto cs = ((HRESULT (WINAPI *)(HANDLE, BOOL, IStream_ **))TT_BL_CACHED("ole32", "CreateStreamOnHGlobal"));
    auto cm = ((HRESULT (WINAPI *)(IStream_ *, const GUID &, tt::IUnknown *, DWORD, void *, DWORD))TT_BL_CACHED("ole32", "CoMarshalInterface"));
    if (!cs || !cm) return (HRESULT)0x8000FFFF;
    IStream_ *s = nullptr;
    HRESULT hr = cs(nullptr, TRUE, &s);
    if (hr < 0 || !s) return hr < 0 ? hr : E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(s);
    hr = cm(s, iid, obj, 3 /* MSHCTX_INPROC */, nullptr, 1 /* MSHLFLAGS_TABLESTRONG */);
    if (hr < 0) return hr;
    refs.give(s);
    *out_st = s;
    return S_OK;
}

static void agile_release_stream(void *p)
{
    auto *st = static_cast<IStream_ *>(p);
    if (!st) return;
    tt::CallRefs refs;
    refs.hold(st);
    st->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr);
    auto crmd = ((HRESULT (WINAPI *)(IStream_ *))TT_BL_CACHED("ole32", "CoReleaseMarshalData"));
    if (crmd) crmd(st);
}

struct AgileMarshalCtxArg {
    GUID iid;
    tt::IUnknown *obj;
    IStream_ *stream;
};
static HRESULT WINAPI agile_marshal_ctx_cb(void *p)
{
    auto *a = static_cast<AgileMarshalCtxArg *>(p);
    return agile_marshal_to_stream(a->iid, a->obj, &a->stream);
}

struct AgileReleaseCtxArg {
    IStream_ *stream;
    tt::IUnknown *obj;
};
static HRESULT WINAPI agile_release_ctx_cb(void *p)
{
    auto *a = static_cast<AgileReleaseCtxArg *>(p);
    IStream_ *st = a->stream;
    tt::IUnknown *o = a->obj;
    a->stream = nullptr;
    a->obj = nullptr;
    tt::CallRefs refs;
    if (o) refs.hold(o, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
    if (st) agile_release_stream(st);
    return S_OK;
}

struct AgileRef final : IAgileReference_ {
    LONG refs = 1;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    bool marshaling = false;
    tt::IUnknown *obj;       /* owned: always set for is_agile or DELAYEDMARSHAL; null for DEFAULT */
    IStream_ *stream;        /* owned TABLESTRONG stream once marshaled */
    IContextCallback_s *origin_ctx;
    GUID origin_iid;
    long origin_apt;
    DWORD origin_tid;
    bool is_agile;
    int options;

    AgileRef(tt::IUnknown *o, IStream_ *s, IContextCallback_s *ctx, const GUID &iid, long apt, DWORD tid, bool agile, int opts)
        : obj(o), stream(s), origin_ctx(ctx), origin_iid(iid), origin_apt(apt), origin_tid(tid), is_agile(agile), options(opts) {}
    ~AgileRef()
    {
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&mu);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return (HRESULT)0x80004003;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return (HRESULT)0x80004003;
        if (*piid == IID_IUnknown_s || *piid == IID_IAgileReference_ || *piid == IID_IAgileObject_s)
            return tt::com_publish(out, this);
        return (HRESULT)0x80004002;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    static void unwind_marshaling(void *p)
    {
        auto *self = static_cast<AgileRef *>(p);
        if (!self) return;
        tt_mutex_lock_plain(&self->mu);
        self->marshaling = false;
        pthread_cond_broadcast(&self->cv);
        tt_mutex_unlock_plain(&self->mu);
    }

    [[gnu::noinline, gnu::cold]] static WINAPI void destroy_ms(AgileRef *self)
    {
        AgileReleaseCtxArg arg = { self->stream, self->obj };
        IContextCallback_s *ctx = self->origin_ctx;
        bool agile = self->is_agile;
        self->stream = nullptr;
        self->obj = nullptr;
        self->origin_ctx = nullptr;
        delete self;
        tt::CallRefs refs;
        if (ctx) refs.hold(ctx, [](void *p) { tt::com_release_safe(static_cast<IContextCallback_s *>(p)); });
        if ((arg.stream || arg.obj) && ctx && !agile) {
            HRESULT chr = ctx->ContextCallback(agile_release_ctx_cb, &arg, &IID_IContextCallback_s, 5, nullptr);
            if (chr < 0 && (arg.stream || arg.obj)) agile_release_ctx_cb(&arg);
        } else if (arg.stream || arg.obj) {
            agile_release_ctx_cb(&arg);
        }
    }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI Resolve(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return (HRESULT)0x80004003;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return (HRESULT)0x80004003;
        GUID local_iid = *piid;
        long cur_apt = tt_com_apartment();
        if (cur_apt < 0) return (HRESULT)0x800401F0; /* CO_E_NOTINITIALIZED */
        tt_undo_left();
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        if (is_agile) {
            if (!obj || !tt_probe_com_slots(obj, { 0 }, false)) return E_FAIL;
            tt::AppCall app;
            return obj->QueryInterface(local_iid, out);
        }

        DWORD cur_tid = tt_current() ? tt_current()->tid : 0;
        if (options == 1 /* AGILEREFERENCE_DELAYEDMARSHAL */ && cur_tid == origin_tid && cur_apt == origin_apt && obj) {
            /* Origin thread/apartment: return directly without waiting on cross-thread marshaling (avoids STA deadlock). */
            if (!tt_probe_com_slots(obj, { 0 }, false)) return E_FAIL;
            tt::AppCall app;
            return obj->QueryInterface(local_iid, out);
        }

        IStream_ *clone = nullptr;
        bool need_marshal = false;
        tt::UnwindUndo marshal_undo(nullptr, unwind_marshaling, /*at_end=*/true);
        {
            tt::SysvScopedLock l(mu);
            while (marshaling && !tt_process_only_exiter()) tt_cond_wait_look(&cv, &mu);
            if (marshaling) return (HRESULT)0x80004004; /* E_ABORT */
            if (!stream) {
                if (!obj) return (HRESULT)0x8000FFFF;
                marshaling = true;
                marshal_undo.held(this);
                need_marshal = true;
            } else {
                HRESULT chr = stream->Clone(&clone);
                if (chr < 0) return chr;
            }
        }
        if (clone) refs.hold(clone);
        if (need_marshal) {
            AgileMarshalCtxArg marg = { origin_iid, obj, nullptr };
            HRESULT mhr = origin_ctx
                ? origin_ctx->ContextCallback(agile_marshal_ctx_cb, &marg, &IID_IContextCallback_s, 5, nullptr)
                : agile_marshal_to_stream(origin_iid, obj, &marg.stream);
            IStream_ *drop_extra = nullptr;
            {
                tt::SysvScopedLock l(mu);
                if (mhr >= 0 && marg.stream) {
                    if (!stream) stream = marg.stream;
                    else drop_extra = marg.stream;
                    mhr = stream->Clone(&clone);
                }
                marshaling = false;
                marshal_undo.end();
                pthread_cond_broadcast(&cv);
            }
            if (clone) refs.hold(clone);
            if (drop_extra) agile_release_stream(drop_extra);
            if (mhr < 0 || !clone) return mhr < 0 ? mhr : E_OUTOFMEMORY;
        }
        clone->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr);
        auto cu = ((HRESULT (WINAPI *)(IStream_ *, const GUID &, void **))TT_BL_CACHED("ole32", "CoUnmarshalInterface"));
        return cu ? cu(clone, local_iid, out) : (HRESULT)0x8000FFFF;
    }
};
}
static WINAPI HRESULT tt_RoGetAgileReference(int options, const GUID *iid, tt::IUnknown *unk, void **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG_;
    if (!unk || !iid || !tt_mem_readable(iid, sizeof(GUID)) || !tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG_;
    GUID local_iid = *iid;
    long apt = tt_com_apartment();
    if (apt < 0) return (HRESULT)0x800401F0;   /* CO_E_NOTINITIALIZED */
    if (options != 0 /* AGILEREFERENCE_DEFAULT */ && options != 1 /* AGILEREFERENCE_DELAYEDMARSHAL */) return E_INVALIDARG_;
    tt::CallRefs refs;
    void *probe = nullptr;
    HRESULT qhr;
    {
        tt::AppCall app;
        qhr = unk->QueryInterface(local_iid, &probe);
    }
    if (qhr < 0 || !probe || !tt_probe_com_iface(probe, 3, true)) return (HRESULT)0x80004002;   /* E_NOINTERFACE */
    tt::IUnknown *obj = (tt::IUnknown *)probe;
    refs.hold(obj, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    void *no_marshal = nullptr;
    HRESULT nm_hr;
    {
        GUID iid_nm = IID_INoMarshal_s;
        tt::AppCall app;
        nm_hr = unk->QueryInterface(iid_nm, &no_marshal);
    }
    if (nm_hr >= 0 && no_marshal) {
        tt::com_release_safe(static_cast<tt::IUnknown *>(no_marshal));
        return (HRESULT)0x80004021;   /* CO_E_NOT_SUPPORTED */
    }
    bool is_agile = false;
    void *agile_p = nullptr;
    HRESULT ag_hr;
    {
        GUID iid_ag = IID_IAgileObject_s;
        tt::AppCall app;
        ag_hr = unk->QueryInterface(iid_ag, &agile_p);
    }
    if (ag_hr >= 0 && agile_p) {
        is_agile = true;
        tt::com_release_safe(static_cast<tt::IUnknown *>(agile_p));
    }
    IContextCallback_s *ctx = nullptr;
    IStream_ *stream = nullptr;
    tt::IUnknown *held_obj = obj;
    if (!is_agile) {
        auto cgoc = ((HRESULT (WINAPI *)(const GUID *, void **))TT_BL_CACHED("ole32", "CoGetObjectContext"));
        if (cgoc) cgoc(&IID_IContextCallback_s, (void **)&ctx);
        if (ctx) refs.hold(ctx, [](void *p) { tt::com_release_safe(static_cast<IContextCallback_s *>(p)); });
        if (options == 0 /* AGILEREFERENCE_DEFAULT */) {
            HRESULT mhr = agile_marshal_to_stream(local_iid, obj, &stream);
            if (stream) refs.hold(stream, agile_release_stream);
            refs.undo(obj);
            if (mhr < 0 || !stream) return mhr < 0 ? mhr : E_OUTOFMEMORY;
            held_obj = nullptr;
        }
    }
    DWORD tid = tt_current() ? tt_current()->tid : 0;
    AgileRef *ref = new (std::nothrow) AgileRef(held_obj, stream, ctx, local_iid, apt, tid, is_agile, options);
    if (!ref) return (HRESULT)0x8007000E;
    if (held_obj) refs.give(held_obj);
    if (stream) refs.give(stream);
    if (ctx) refs.give(ctx);
    if (!tt::com_poke_ptr_ms(out, static_cast<IAgileReference_ *>(ref))) {
        ref->Release();
        return E_INVALIDARG_;
    }
    return 0;
}

/* ------------------------------------------------------------------ uxtheme, dwmapi, imm32 */

/* visual styles (Windows 10 flat Aero look) */
#define UXAPI(dll, name, ...) static void *name##_slot_; auto p##name = (__VA_ARGS__)tt_cached_builtin(&name##_slot_, dll, #name)
static bool ux_is_window(HWND w) { UXAPI("user32", IsWindow, BOOL (WINAPI *)(HWND)); return w && pIsWindow(w); }
static constexpr DWORD ux_rgb(BYTE r, BYTE g, BYTE b) { return (DWORD)r | ((DWORD)g << 8) | ((DWORD)b << 16); }

namespace {
enum UxClass : int {
    UX_NONE = 0,
    UX_BUTTON,
    UX_EDIT,
    UX_SCROLLBAR,
    UX_PROGRESS,
    UX_TAB,
    UX_HEADER,
    UX_LISTVIEW,
    UX_TREEVIEW,
    UX_TRACKBAR,
    UX_TOOLBAR,
    UX_STATUS,
    UX_TOOLTIP,
    UX_WINDOW,
    UX_MENU,
    UX_REBAR,
    UX_COMBOBOX,
    UX_SPIN,
    UX_TASKDIALOG,
    UX_GENERIC,
};

struct ux_theme {
    LONG refs;
    UxClass cls;
    HWND hwnd;
    UINT dpi;
    DWORD flags;
};

struct ux_win_theme {
    HWND hwnd;
    tt_window *win;
    ux_theme *theme;
};

struct ux_win_subapp {
    HWND hwnd;
    tt_window *win;
    bool disabled;
    bool has_subapp;
};

struct ux_dlg_tex {
    HWND hwnd;
    tt_window *win;
    DWORD flags;
    bool active;
    DWORD brush_mode;
    HANDLE brush;
    HANDLE bmp;
};

pthread_mutex_t ux_theme_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<ux_theme *> ux_live_themes;
std::unordered_map<HWND, ux_win_theme> ux_win_themes;
std::unordered_map<HWND, ux_win_subapp> ux_subapp_wins;
std::unordered_map<HWND, ux_dlg_tex> ux_dlg_textures;
uint32_t ux_hwnd_count = 0;
static inline void ux_sync_hwnd_count_locked()
{
    __atomic_store_n(&ux_hwnd_count, (uint32_t)(ux_win_themes.size() + ux_subapp_wins.size() + ux_dlg_textures.size()), __ATOMIC_RELEASE);
}

void ux_theme_unref(ux_theme *t)
{
    if (t && __atomic_sub_fetch(&t->refs, 1, __ATOMIC_ACQ_REL) == 0) delete t;
}

ux_theme *ux_theme_ref(HANDLE h)
{
    if (!h) return nullptr;
    tt::SysvScopedLock l(ux_theme_lock);
    auto it = ux_live_themes.find((ux_theme *)h);
    if (it == ux_live_themes.end()) return nullptr;
    __atomic_add_fetch(&(*it)->refs, 1, __ATOMIC_ACQ_REL);
    return *it;
}

bool ux_ieq_w(const WCHAR *a, size_t n, const char *b)
{
    size_t bl = strlen(b);
    if (n != bl) return false;
    for (size_t i = 0; i < n; i++) {
        WCHAR c = a[i];
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
        char bc = b[i];
        if (bc >= 'A' && bc <= 'Z') bc = (char)(bc + 32);
        if (c != (WCHAR)(unsigned char)bc) return false;
    }
    return true;
}

UxClass ux_match_token(const WCHAR *s, size_t n, bool strip_app_prefix)
{
    while (n && (*s == ' ' || *s == '\t')) { s++; n--; }
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t')) n--;
    if (!n) return UX_NONE;
    /* strip at most one leading "AppName::" prefix on token 0 when window has no SetWindowTheme subapp */
    if (strip_app_prefix) {
        for (size_t i = 0; i + 1 < n; i++) {
            if (s[i] == ':' && s[i + 1] == ':') {
                s += i + 2;
                n -= i + 2;
                break;
            }
        }
    }
    if (!n) return UX_NONE;
    static const struct { const char *name; UxClass cls; } map[] = {
        { "BUTTON", UX_BUTTON },
        { "EDIT", UX_EDIT },
        { "SCROLLBAR", UX_SCROLLBAR },
        { "PROGRESS", UX_PROGRESS },
        { "TAB", UX_TAB },
        { "HEADER", UX_HEADER },
        { "LISTVIEW", UX_LISTVIEW },
        { "TREEVIEW", UX_TREEVIEW },
        { "TRACKBAR", UX_TRACKBAR },
        { "TOOLBAR", UX_TOOLBAR },
        { "STATUS", UX_STATUS },
        { "TOOLTIP", UX_TOOLTIP },
        { "WINDOW", UX_WINDOW },
        { "MENU", UX_MENU },
        { "REBAR", UX_REBAR },
        { "COMBOBOX", UX_COMBOBOX },
        /* standard Windows visual-style classes mapped cleanly */
        { "SPIN", UX_SPIN },
        { "LISTBOX", UX_EDIT },
        { "STATIC", UX_GENERIC },
        { "LINK", UX_GENERIC },
        { "TEXTSTYLE", UX_GENERIC },
        { "TASKDIALOG", UX_TASKDIALOG },
        { "EXPLORERBAR", UX_REBAR },
        { "COMMANDMODULE", UX_TOOLBAR },
        { "CONTROLPANEL", UX_WINDOW },
        { "ITEMSVIEW", UX_LISTVIEW },
        { "SEARCHBOX", UX_EDIT },
        { "DATEPICKER", UX_COMBOBOX },
        { "MONTHCAL", UX_GENERIC },
        { "AEROWIZARD", UX_WINDOW },
        { "FLYOUT", UX_TOOLTIP },
        { "NAVIGATION", UX_BUTTON },
        { "TASKBAND", UX_TOOLBAR },
        { "TRAYNOTIFY", UX_STATUS },
        { "GLOBALS", UX_GENERIC },
        { "PAGE", UX_GENERIC },
        { "DRAGDROP", UX_GENERIC },
        { "CLOCK", UX_STATUS },
        { "STARTPANEL", UX_WINDOW },
    };
    for (const auto &m : map)
        if (ux_ieq_w(s, n, m.name)) return m.cls;
    return UX_NONE;
}

UxClass ux_parse_classes(LPCWSTR classes, bool has_subapp)
{
    if (!classes || !*classes) return UX_NONE;
    const WCHAR *p = classes;
    bool first = true;
    while (*p) {
        const WCHAR *semi = p;
        while (*semi && *semi != ';') semi++;
        UxClass c = ux_match_token(p, (size_t)(semi - p), first && !has_subapp);
        if (c != UX_NONE) return c;
        if (!*semi) break;
        p = semi + 1;
        first = false;
    }
    return UX_NONE;
}

void ux_window_subapp_state(HWND h, tt_window *w, bool *disabled, bool *has_subapp)
{
    *disabled = false;
    *has_subapp = false;
    if (!h || !w) return;
    auto it = ux_subapp_wins.find(h);
    if (it == ux_subapp_wins.end()) return;
    if (it->second.win != w) {
        ux_subapp_wins.erase(it);
        ux_sync_hwnd_count_locked();
        return;
    }
    *disabled = it->second.disabled;
    *has_subapp = it->second.has_subapp;
}

HANDLE ux_open_theme(HWND h, LPCWSTR classes, DWORD flags, UINT dpi)
{
    if (!classes) {
        tt_set_last_error(0x80004003u /* E_POINTER */);
        return nullptr;
    }
    tt_window *w = h ? tt_window_get(h) : nullptr;
    if (h && !w) {
        tt_set_last_error(0x80070006u /* E_HANDLE */);
        return nullptr;
    }
    bool disabled = false, has_subapp = false;
    {
        tt::SysvScopedLock l(ux_theme_lock);
        if (w) ux_window_subapp_state(h, w, &disabled, &has_subapp);
        if (disabled) {
            tt_set_last_error(0x80070490u /* E_PROP_ID_UNSUPPORTED */);
            return nullptr;
        }
    }
    UxClass cls = ux_parse_classes(classes, has_subapp);
    if (cls == UX_NONE) {
        tt_set_last_error(0x80070490u /* E_PROP_ID_UNSUPPORTED */);
        return nullptr;
    }
    UINT eff_dpi = dpi ? std::clamp(dpi, 1u, 9600u) : 96u;
    ux_theme *t = new (std::nothrow) ux_theme{ 1, cls, w ? h : nullptr, eff_dpi, flags };
    if (!t) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    {
        tt::SysvScopedLock l(ux_theme_lock);
        bool need_win_slot = (w != nullptr && ux_win_themes.find(h) == ux_win_themes.end());
        size_t n1 = 0, n2 = 0, total = 0;
        if (!tt::hash_insert_probe_bytes(ux_live_themes, &n1) ||
            (need_win_slot && !tt::hash_insert_probe_bytes(ux_win_themes, &n2)) ||
            __builtin_add_overflow(n1, n2, &total) ||
            !tt::try_alloc_probe(total)) {
            l.unlock();
            delete t;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        ux_live_themes.insert(t);
        if (w) {
            ux_win_themes[h] = { h, w, t };
            ux_sync_hwnd_count_locked();
        }
    }
    return (HANDLE)t;
}

/* GDI drawing helpers for uxtheme controls */
typedef void *UXGDI;

void ux_fill_rect(HDC dc, const RECT &r, DWORD color)
{
    if (r.right <= r.left || r.bottom <= r.top) return;
    UXAPI("gdi32", CreateSolidBrush, UXGDI (WINAPI *)(DWORD));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXGDI));
    UXAPI("user32", FillRect, int (WINAPI *)(HDC, const RECT *, UXGDI));
    UXGDI br = pCreateSolidBrush(color);
    if (!br) return;
    pFillRect(dc, &r, br);
    pDeleteObject(br);
}

void ux_frame_rect(HDC dc, const RECT &r, DWORD color)
{
    if (r.right <= r.left || r.bottom <= r.top) return;
    UXAPI("gdi32", CreateSolidBrush, UXGDI (WINAPI *)(DWORD));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXGDI));
    UXAPI("user32", FrameRect, int (WINAPI *)(HDC, const RECT *, UXGDI));
    UXGDI br = pCreateSolidBrush(color);
    if (!br) return;
    pFrameRect(dc, &r, br);
    pDeleteObject(br);
}

void ux_line(HDC dc, int x1, int y1, int x2, int y2, DWORD color, int width = 1)
{
    UXAPI("gdi32", CreatePen, UXGDI (WINAPI *)(int, int, DWORD));
    UXAPI("gdi32", SelectObject, UXGDI (WINAPI *)(HDC, UXGDI));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXGDI));
    UXAPI("gdi32", MoveToEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    UXAPI("gdi32", LineTo, BOOL (WINAPI *)(HDC, int, int));
    UXGDI pen = pCreatePen(0 /* PS_SOLID */, width, color);
    if (!pen) return;
    UXGDI old = pSelectObject(dc, pen);
    POINT old_pt = { 0, 0 };
    bool saved = pMoveToEx(dc, x1, y1, &old_pt) != 0;
    pLineTo(dc, x2, y2);
    if (saved) pMoveToEx(dc, old_pt.x, old_pt.y, nullptr);
    pSelectObject(dc, old);
    pDeleteObject(pen);
}

void ux_ellipse(HDC dc, const RECT &r, DWORD fill, DWORD border, bool omit_border, bool omit_content)
{
    if (r.right <= r.left || r.bottom <= r.top) return;
    UXAPI("gdi32", CreatePen, UXGDI (WINAPI *)(int, int, DWORD));
    UXAPI("gdi32", CreateSolidBrush, UXGDI (WINAPI *)(DWORD));
    UXAPI("gdi32", GetStockObject, UXGDI (WINAPI *)(int));
    UXAPI("gdi32", SelectObject, UXGDI (WINAPI *)(HDC, UXGDI));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXGDI));
    UXAPI("gdi32", Ellipse, BOOL (WINAPI *)(HDC, int, int, int, int));
    UXGDI pen = omit_border ? pGetStockObject(8 /* NULL_PEN */) : pCreatePen(0, 1, border);
    UXGDI br = omit_content ? pGetStockObject(5 /* NULL_BRUSH */) : pCreateSolidBrush(fill);
    UXGDI oldp = pSelectObject(dc, pen);
    UXGDI oldb = pSelectObject(dc, br);
    pEllipse(dc, r.left, r.top, r.right, r.bottom);
    pSelectObject(dc, oldp);
    pSelectObject(dc, oldb);
    if (!omit_border && pen) pDeleteObject(pen);
    if (!omit_content && br) pDeleteObject(br);
}

void ux_polygon(HDC dc, const POINT *pts, int n, DWORD fill, DWORD border)
{
    UXAPI("gdi32", CreatePen, UXGDI (WINAPI *)(int, int, DWORD));
    UXAPI("gdi32", CreateSolidBrush, UXGDI (WINAPI *)(DWORD));
    UXAPI("gdi32", SelectObject, UXGDI (WINAPI *)(HDC, UXGDI));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXGDI));
    UXAPI("gdi32", Polygon, BOOL (WINAPI *)(HDC, const POINT *, int));
    UXGDI pen = pCreatePen(0, 1, border);
    UXGDI br = pCreateSolidBrush(fill);
    UXGDI oldp = pSelectObject(dc, pen);
    UXGDI oldb = pSelectObject(dc, br);
    pPolygon(dc, pts, n);
    pSelectObject(dc, oldp);
    pSelectObject(dc, oldb);
    if (pen) pDeleteObject(pen);
    if (br) pDeleteObject(br);
}

void ux_draw_arrow(HDC dc, const RECT &r, int dir /* 0:up 1:down 2:left 3:right */, DWORD col)
{
    int cx = r.left + (r.right - r.left) / 2, cy = r.top + (r.bottom - r.top) / 2;
    int sz = std::max(2, std::min(r.right - r.left, r.bottom - r.top) / 4);
    POINT pts[3];
    switch (dir) {
    case 0: pts[0] = { cx, cy - sz }; pts[1] = { cx - sz, cy + sz / 2 + 1 }; pts[2] = { cx + sz, cy + sz / 2 + 1 }; break;
    case 1: pts[0] = { cx, cy + sz }; pts[1] = { cx - sz, cy - sz / 2 }; pts[2] = { cx + sz, cy - sz / 2 }; break;
    case 2: pts[0] = { cx - sz, cy }; pts[1] = { cx + sz / 2 + 1, cy - sz }; pts[2] = { cx + sz / 2 + 1, cy + sz }; break;
    default: pts[0] = { cx + sz, cy }; pts[1] = { cx - sz / 2, cy - sz }; pts[2] = { cx - sz / 2, cy + sz }; break;
    }
    ux_polygon(dc, pts, 3, col, col);
}

void ux_draw_box(HDC dc, const RECT &r, DWORD fill, DWORD border, bool omit_border, bool omit_content, int bw = 1)
{
    if (!omit_content) {
        RECT inner = r;
        if (!omit_border && r.right - r.left > 2 * bw && r.bottom - r.top > 2 * bw) {
            inner.left += bw; inner.top += bw; inner.right -= bw; inner.bottom -= bw;
        }
        ux_fill_rect(dc, inner, fill);
    }
    if (!omit_border) {
        for (int i = 0; i < bw; i++) {
            RECT f = { r.left + i, r.top + i, r.right - i, r.bottom - i };
            if (f.right <= f.left || f.bottom <= f.top) break;
            ux_frame_rect(dc, f, border);
        }
    }
}

void ux_draw_control(UxClass cls, HDC dc, int part, int state, const RECT &r, bool omit_border, bool omit_content)
{
    const DWORD c_win_bg = ux_rgb(240, 240, 240);
    const DWORD c_white = ux_rgb(255, 255, 255);
    const DWORD c_accent = ux_rgb(0, 120, 215);
    const DWORD c_accent_dark = ux_rgb(0, 84, 153);
    const DWORD c_hot_bg = ux_rgb(229, 241, 251);
    const DWORD c_press_bg = ux_rgb(204, 228, 247);
    const DWORD c_glyph = ux_rgb(60, 60, 60);
    const DWORD c_dis_glyph = ux_rgb(160, 160, 160);

    switch (cls) {
    case UX_BUTTON:
        if (part == 2 /* BP_RADIOBUTTON */) {
            int d = std::min(r.right - r.left, r.bottom - r.top);
            if (d < 4) d = 4;
            RECT cr = { r.left + ((r.right - r.left) - d) / 2, r.top + ((r.bottom - r.top) - d) / 2, 0, 0 };
            cr.right = cr.left + d; cr.bottom = cr.top + d;
            int sub = state > 0 ? (state - 1) % 4 : 0; /* 0 normal, 1 hot, 2 pressed, 3 disabled */
            bool checked = state >= 5 && state <= 8;
            DWORD fill = sub == 2 ? c_press_bg : (sub == 3 ? ux_rgb(230, 230, 230) : c_white);
            DWORD bdr = sub == 1 ? c_accent : (sub == 2 ? c_accent_dark : (sub == 3 ? ux_rgb(188, 188, 188) : ux_rgb(51, 51, 51)));
            ux_ellipse(dc, cr, fill, bdr, omit_border, omit_content);
            if (checked && !omit_content && d >= 7) {
                int pad = std::max(3, d / 4);
                RECT dot = { cr.left + pad, cr.top + pad, cr.right - pad, cr.bottom - pad };
                DWORD dc_col = sub == 3 ? ux_rgb(140, 140, 140) : (sub == 1 || sub == 2 ? c_accent : ux_rgb(51, 51, 51));
                ux_ellipse(dc, dot, dc_col, dc_col, false, false);
            }
        } else if (part == 3 /* BP_CHECKBOX */) {
            int d = std::min(r.right - r.left, r.bottom - r.top);
            if (d < 4) d = 4;
            RECT br = { r.left + ((r.right - r.left) - d) / 2, r.top + ((r.bottom - r.top) - d) / 2, 0, 0 };
            br.right = br.left + d; br.bottom = br.top + d;
            int sub = state > 0 ? (state - 1) % 4 : 0;
            bool checked = state >= 5 && state <= 8;
            bool mixed = state >= 9 && state <= 12;
            DWORD fill = sub == 2 ? c_press_bg : (sub == 3 ? ux_rgb(230, 230, 230) : c_white);
            DWORD bdr = sub == 1 ? c_accent : (sub == 2 ? c_accent_dark : (sub == 3 ? ux_rgb(188, 188, 188) : ux_rgb(51, 51, 51)));
            ux_draw_box(dc, br, fill, bdr, omit_border, omit_content);
            if (!omit_content && d >= 7) {
                DWORD gc = sub == 3 ? ux_rgb(140, 140, 140) : (sub == 1 || sub == 2 ? c_accent : ux_rgb(51, 51, 51));
                if (checked) {
                    int x1 = br.left + d / 4, y1 = br.top + d / 2;
                    int x2 = br.left + (d * 2) / 5, y2 = br.bottom - d / 4 - 1;
                    int x3 = br.right - d / 4, y3 = br.top + d / 4;
                    ux_line(dc, x1, y1, x2, y2, gc, 1);
                    ux_line(dc, x2, y2, x3, y3, gc, 1);
                } else if (mixed) {
                    int pad = std::max(3, d / 4);
                    RECT sq = { br.left + pad, br.top + pad, br.right - pad, br.bottom - pad };
                    ux_fill_rect(dc, sq, gc);
                }
            }
        } else if (part == 4 /* BP_GROUPBOX */) {
            if (!omit_border) ux_frame_rect(dc, r, ux_rgb(220, 220, 220));
        } else { /* BP_PUSHBUTTON (1) & others */
            DWORD fill = ux_rgb(225, 225, 225), bdr = ux_rgb(173, 173, 173);
            int bw = 1;
            if (state == 2 /* PBS_HOT */) { fill = c_hot_bg; bdr = c_accent; }
            else if (state == 3 /* PBS_PRESSED */) { fill = c_press_bg; bdr = c_accent_dark; }
            else if (state == 4 /* PBS_DISABLED */) { fill = ux_rgb(204, 204, 204); bdr = ux_rgb(191, 191, 191); }
            else if (state == 5 /* PBS_DEFAULTED */ || state == 6) { fill = ux_rgb(225, 225, 225); bdr = c_accent; bw = 2; }
            ux_draw_box(dc, r, fill, bdr, omit_border, omit_content, bw);
        }
        break;

    case UX_EDIT: {
        DWORD fill = (state == 4 /* ETS_DISABLED */ || state == 6 /* ETS_READONLY */) ? c_win_bg : c_white;
        DWORD bdr = ux_rgb(122, 122, 122);
        if (state == 2 /* HOT */) bdr = ux_rgb(23, 23, 23);
        else if (state == 3 /* SELECTED */ || state == 5 /* FOCUSED */) bdr = c_accent;
        else if (state == 4 /* DISABLED */) bdr = ux_rgb(204, 204, 204);
        ux_draw_box(dc, r, fill, bdr, omit_border, omit_content);
        break;
    }

    case UX_SCROLLBAR:
        if (part == 1 /* SBP_ARROWBTN */) {
            int dir = (state >= 1 && state <= 16) ? (state - 1) / 4 : 0;
            int sub = (state >= 1 && state <= 16) ? (state - 1) % 4 : 0;
            DWORD bg = sub == 1 ? ux_rgb(218, 218, 218) : (sub == 2 ? ux_rgb(96, 96, 96) : c_win_bg);
            DWORD fg = sub == 2 ? c_white : (sub == 3 ? c_dis_glyph : c_glyph);
            if (!omit_content) {
                ux_fill_rect(dc, r, bg);
                ux_draw_arrow(dc, r, dir, fg);
            }
        } else if (part == 2 || part == 3 /* THUMBBTN */) {
            DWORD fill = ux_rgb(205, 205, 205);
            if (state == 2 /* HOT */) fill = ux_rgb(166, 166, 166);
            else if (state == 3 /* PRESSED */) fill = ux_rgb(96, 96, 96);
            else if (state == 4 /* DISABLED */) fill = ux_rgb(225, 225, 225);
            if (!omit_content) ux_fill_rect(dc, r, fill);
        } else if (part == 10 /* SBP_SIZEBOX */) {
            /* SBP_SIZEBOX has a transparent background: draw only the grip lines so untouched pixels keep their alpha */
            if (!omit_content) {
                int max_i = std::min(11, std::min(r.right - r.left, r.bottom - r.top) - 1);
                for (int i = 3; i <= max_i; i += 4)
                    ux_line(dc, r.right - i, r.bottom - 1, r.right - 1, r.bottom - i, ux_rgb(160, 160, 160));
            }
        } else { /* tracks & grippers */
            if (!omit_content) ux_fill_rect(dc, r, c_win_bg);
        }
        break;

    case UX_SPIN: {
        DWORD bg = c_win_bg, fg = c_glyph;
        if (state == 2 /* HOT */) bg = c_hot_bg;
        else if (state == 3 /* PRESSED */) bg = c_press_bg;
        else if (state == 4 /* DISABLED */) fg = c_dis_glyph;
        ux_draw_box(dc, r, bg, ux_rgb(173, 173, 173), omit_border, omit_content);
        if (!omit_content) ux_draw_arrow(dc, r, (part >= 1 && part <= 4) ? (part - 1) : 0, fg);
        break;
    }

    case UX_PROGRESS:
        if (part == 3 || part == 4 || part == 5 || part == 6 || part == 7 || part == 8) {
            DWORD fill = ux_rgb(6, 176, 37);
            if (state == 2 /* ERROR */) fill = ux_rgb(218, 38, 38);
            else if (state == 3 /* PAUSED */) fill = ux_rgb(218, 203, 38);
            if (!omit_content) ux_fill_rect(dc, r, fill);
        } else {
            ux_draw_box(dc, r, ux_rgb(230, 230, 230), ux_rgb(188, 188, 188), omit_border, omit_content);
        }
        break;

    case UX_TAB:
        if (part == 9 /* TABP_PANE */ || part == 10 /* TABP_BODY */) {
            ux_draw_box(dc, r, c_white, ux_rgb(217, 217, 217), omit_border, omit_content);
        } else {
            DWORD fill = c_win_bg, bdr = ux_rgb(217, 217, 217);
            if (state == 2 /* HOT */) { fill = ux_rgb(216, 234, 249); bdr = c_accent; }
            else if (state == 3 /* SELECTED */) { fill = c_white; bdr = ux_rgb(217, 217, 217); }
            ux_draw_box(dc, r, fill, bdr, omit_border, omit_content);
        }
        break;

    case UX_HEADER:
        if (part == 4 /* HP_HEADERSORTARROW */) {
            if (!omit_content) ux_draw_arrow(dc, r, state == 2 ? 1 : 0, c_glyph);
        } else if (part == 5 /* HP_HEADERDROPDOWN */) {
            /* HP_HEADERDROPDOWN has a transparent background with a transparent glyph */
            if (!omit_content) ux_draw_arrow(dc, r, 1, c_glyph);
        } else {
            DWORD fill = c_white;
            if (state == 2 /* HOT */) fill = ux_rgb(217, 235, 249);
            else if (state == 3 /* PRESSED */) fill = ux_rgb(188, 220, 244);
            if (!omit_content) ux_fill_rect(dc, r, fill);
            if (!omit_border) {
                ux_line(dc, r.left, r.bottom - 1, r.right, r.bottom - 1, ux_rgb(229, 229, 229));
                ux_line(dc, r.right - 1, r.top, r.right - 1, r.bottom, ux_rgb(229, 229, 229));
            }
        }
        break;

    case UX_LISTVIEW:
        if (part == 6 /* LVP_GROUPHEADER */) {
            if (!omit_border) ux_line(dc, r.left, r.bottom - 1, r.right, r.bottom - 1, ux_rgb(217, 217, 217));
        } else {
            DWORD fill = c_white, bdr = c_white;
            if (state == 2 /* HOT */) { fill = ux_rgb(229, 243, 255); bdr = ux_rgb(229, 243, 255); }
            else if (state == 3 /* SELECTED */ || state == 6 /* HOTSELECTED */) { fill = ux_rgb(205, 232, 255); bdr = ux_rgb(153, 209, 255); }
            else if (state == 5 /* SELECTEDNOTFOCUS */) { fill = ux_rgb(217, 217, 217); bdr = ux_rgb(217, 217, 217); }
            ux_draw_box(dc, r, fill, bdr, omit_border, omit_content);
        }
        break;

    case UX_TREEVIEW:
        if (part == 2 /* TVP_GLYPH */ || part == 4 /* TVP_HOTGLYPH */) {
            if (!omit_content) {
                DWORD gc = part == 4 ? c_accent : c_glyph;
                ux_draw_arrow(dc, r, state == 2 /* OPENED */ ? 1 : 3, gc);
            }
        } else {
            DWORD fill = c_white, bdr = c_white;
            if (state == 2 /* HOT */) { fill = ux_rgb(229, 243, 255); bdr = fill; }
            else if (state == 3 /* SELECTED */ || state == 6) { fill = ux_rgb(205, 232, 255); bdr = ux_rgb(153, 209, 255); }
            else if (state == 5) { fill = ux_rgb(217, 217, 217); bdr = fill; }
            ux_draw_box(dc, r, fill, bdr, omit_border, omit_content);
        }
        break;

    case UX_TRACKBAR:
        if (part == 1 /* TKP_TRACK */ || part == 2 /* TKP_TRACKVERT */) {
            ux_draw_box(dc, r, ux_rgb(231, 234, 234), ux_rgb(214, 214, 214), omit_border, omit_content);
        } else if (part == 9 /* TKP_TICS */ || part == 10 /* TKP_TICSVERT */) {
            if (!omit_content) ux_fill_rect(dc, r, ux_rgb(196, 196, 196));
        } else { /* thumbs */
            DWORD fill = c_accent;
            if (state == 2 /* HOT */) fill = ux_rgb(23, 23, 23);
            else if (state == 3 /* PRESSED */ || state == 5 /* DISABLED */) fill = ux_rgb(204, 204, 204);
            ux_draw_box(dc, r, fill, fill, omit_border, omit_content);
        }
        break;

    case UX_TOOLBAR:
        if (part == 5 /* TP_SEPARATOR */) {
            int cx = r.left + (r.right - r.left) / 2;
            if (!omit_content) ux_line(dc, cx, r.top + 2, cx, r.bottom - 2, ux_rgb(215, 215, 215));
        } else if (part == 6 /* TP_SEPARATORVERT */) {
            int cy = r.top + (r.bottom - r.top) / 2;
            if (!omit_content) ux_line(dc, r.left + 2, cy, r.right - 2, cy, ux_rgb(215, 215, 215));
        } else {
            if (state == 2 /* HOT */ || state == 5 /* CHECKED */ || state == 6 /* HOTCHECKED */)
                ux_draw_box(dc, r, c_hot_bg, c_accent, omit_border, omit_content);
            else if (state == 3 /* PRESSED */)
                ux_draw_box(dc, r, c_press_bg, c_accent_dark, omit_border, omit_content);
            if (!omit_content && (part == 2 || part == 4)) ux_draw_arrow(dc, r, 1, state == 4 ? c_dis_glyph : c_glyph);
        }
        break;

    case UX_STATUS:
        if (part == 3 /* SP_GRIPPER */) {
            if (!omit_content) {
                ux_fill_rect(dc, r, c_win_bg);
                int max_i = std::min(11, std::min(r.right - r.left, r.bottom - r.top) - 1);
                for (int i = 3; i <= max_i; i += 4)
                    ux_line(dc, r.right - i, r.bottom - 1, r.right - 1, r.bottom - i, ux_rgb(160, 160, 160));
            }
        } else {
            if (!omit_content) ux_fill_rect(dc, r, c_win_bg);
            if (!omit_border) ux_line(dc, r.right - 1, r.top + 2, r.right - 1, r.bottom - 2, ux_rgb(215, 215, 215));
        }
        break;

    case UX_TOOLTIP:
        if (part == 5 /* TTP_CLOSE */) {
            if (!omit_content) {
                if (state == 2) ux_fill_rect(dc, r, c_hot_bg);
                else if (state == 3) ux_fill_rect(dc, r, c_press_bg);
                int pad = std::max(3, std::min(r.right - r.left, r.bottom - r.top) / 4);
                ux_line(dc, r.left + pad, r.top + pad, r.right - pad - 1, r.bottom - pad - 1, c_glyph);
                ux_line(dc, r.right - pad - 1, r.top + pad, r.left + pad, r.bottom - pad - 1, c_glyph);
            }
        } else {
            ux_draw_box(dc, r, c_white, ux_rgb(118, 118, 118), omit_border, omit_content);
        }
        break;

    case UX_WINDOW:
    case UX_TASKDIALOG:
        if (part == 15 || part == 17 || part == 18 || part == 21 || part == 23) { /* caption buttons */
            bool close_btn = (part == 18);
            DWORD bg = c_white, fg = ux_rgb(0, 0, 0);
            if (state == 2 /* HOT */) { bg = close_btn ? ux_rgb(232, 17, 35) : ux_rgb(229, 229, 229); fg = close_btn ? c_white : fg; }
            else if (state == 3 /* PUSHED */) { bg = close_btn ? ux_rgb(241, 112, 122) : ux_rgb(204, 204, 204); fg = close_btn ? c_white : fg; }
            else if (state == 4 /* DISABLED */) { fg = c_dis_glyph; }
            if (!omit_content) {
                ux_fill_rect(dc, r, bg);
                int cx = r.left + (r.right - r.left) / 2, cy = r.top + (r.bottom - r.top) / 2;
                int s = std::max(3, std::min(r.right - r.left, r.bottom - r.top) / 4);
                if (close_btn) {
                    ux_line(dc, cx - s, cy - s, cx + s, cy + s, fg);
                    ux_line(dc, cx + s, cy - s, cx - s, cy + s, fg);
                } else if (part == 15 /* MIN */) {
                    ux_line(dc, cx - s, cy + s / 2, cx + s, cy + s / 2, fg);
                } else {
                    RECT sq = { cx - s, cy - s, cx + s + 1, cy + s + 1 };
                    ux_frame_rect(dc, sq, fg);
                }
            }
        } else if (part == 1 || part == 2 || part == 5 /* CAPTIONS */) {
            DWORD bg = (state == 2 /* INACTIVE */) ? c_win_bg : c_white;
            if (!omit_content) ux_fill_rect(dc, r, bg);
        } else {
            ux_draw_box(dc, r, c_win_bg, ux_rgb(170, 170, 170), omit_border, omit_content);
        }
        break;

    case UX_MENU:
        if (part == 10 /* MENU_POPUPBORDERS */) {
            if (!omit_border) ux_frame_rect(dc, r, ux_rgb(204, 204, 204));
        } else if (part == 15 /* MENU_POPUPSEPARATOR */) {
            int cy = r.top + (r.bottom - r.top) / 2;
            if (!omit_content) ux_line(dc, r.left + 2, cy, r.right - 2, cy, ux_rgb(215, 215, 215));
        } else if (part == 16 /* MENU_POPUPSUBMENU */) {
            if (!omit_content) ux_draw_arrow(dc, r, 3, state == 2 ? c_dis_glyph : c_glyph);
        } else if (part == 11 /* MENU_POPUPCHECK */) {
            if (!omit_content) {
                int cx = r.left + (r.right - r.left) / 2, cy = r.top + (r.bottom - r.top) / 2;
                DWORD gc = (state == 2 || state == 4) ? c_dis_glyph : c_glyph;
                ux_line(dc, cx - 3, cy, cx - 1, cy + 2, gc);
                ux_line(dc, cx - 1, cy + 2, cx + 4, cy - 3, gc);
            }
        } else if (part == 8 /* BARITEM */ || part == 14 /* POPUPITEM */) {
            DWORD fill = ux_rgb(242, 242, 242);
            if (state == 2 /* HOT */ || state == 3 /* PUSHED */) fill = ux_rgb(145, 201, 247);
            if (!omit_content) ux_fill_rect(dc, r, fill);
        } else {
            if (!omit_content) ux_fill_rect(dc, r, ux_rgb(242, 242, 242));
        }
        break;

    case UX_REBAR:
        if (part == 1 /* RP_GRIPPER */ || part == 2 /* RP_GRIPPERVERT */) {
            if (!omit_content) {
                if (part == 1) {
                    int cx = r.left + (r.right - r.left) / 2;
                    ux_line(dc, cx - 1, r.top + 3, cx - 1, r.bottom - 3, ux_rgb(190, 190, 190));
                    ux_line(dc, cx + 1, r.top + 3, cx + 1, r.bottom - 3, ux_rgb(190, 190, 190));
                } else {
                    int cy = r.top + (r.bottom - r.top) / 2;
                    ux_line(dc, r.left + 3, cy - 1, r.right - 3, cy - 1, ux_rgb(190, 190, 190));
                    ux_line(dc, r.left + 3, cy + 1, r.right - 3, cy + 1, ux_rgb(190, 190, 190));
                }
            }
        } else if (part == 4 || part == 5 /* CHEVRON */) {
            if (!omit_content) ux_draw_arrow(dc, r, part == 4 ? 3 : 1, c_glyph);
        } else {
            if (!omit_content) ux_fill_rect(dc, r, c_win_bg);
        }
        break;

    case UX_COMBOBOX:
        if (part == 1 || part == 6 || part == 7 /* DROPDOWNBUTTON */) {
            DWORD fill = c_win_bg, bdr = ux_rgb(173, 173, 173);
            if (state == 2 /* HOT */) { fill = c_hot_bg; bdr = c_accent; }
            else if (state == 3 /* PRESSED */) { fill = c_press_bg; bdr = c_accent_dark; }
            ux_draw_box(dc, r, fill, bdr, omit_border, omit_content);
            if (!omit_content) ux_draw_arrow(dc, r, 1, state == 4 ? c_dis_glyph : c_glyph);
        } else {
            DWORD fill = (part == 5 /* READONLY */) ? ux_rgb(225, 225, 225) : c_white;
            DWORD bdr = state == 2 ? c_accent : (state == 3 ? c_accent_dark : ux_rgb(173, 173, 173));
            if (state == 4 /* DISABLED */) { fill = c_win_bg; bdr = ux_rgb(204, 204, 204); }
            ux_draw_box(dc, r, fill, bdr, omit_border, omit_content);
        }
        break;

    default:
        ux_draw_box(dc, r, c_win_bg, ux_rgb(173, 173, 173), omit_border, omit_content);
        break;
    }
}

void ux_part_base_size(UxClass cls, int part, int kind, int *cx, int *cy)
{
    int w = 16, h = 16;
    switch (cls) {
    case UX_BUTTON:
        if (part == 2 || part == 3) { w = 13; h = 13; }
        else if (part == 1) { w = (kind == 0 /* TS_MIN */) ? 10 : 75; h = (kind == 0) ? 10 : 23; }
        else { w = 16; h = 16; }
        break;
    case UX_SCROLLBAR:
    case UX_SPIN:
        if (part == 1 || part == 10) { w = 17; h = 17; }
        else if (part == 2) { w = (kind == 0) ? 8 : 17; h = 17; }
        else if (part == 3) { w = 17; h = (kind == 0) ? 8 : 17; }
        else { w = 17; h = 17; }
        break;
    case UX_COMBOBOX:
        if (part == 1 || part == 6 || part == 7) { w = 17; h = 20; }
        else { w = 20; h = 22; }
        break;
    case UX_TREEVIEW:
        if (part == 2 || part == 4) { w = (kind == 0) ? 9 : 16; h = (kind == 0) ? 9 : 16; }
        else { w = 16; h = 18; }
        break;
    case UX_HEADER:
        if (part == 4) { w = 9; h = 5; }
        else { w = 20; h = 24; }
        break;
    case UX_TRACKBAR:
        if (part >= 3 && part <= 5) { w = 11; h = 21; }
        else if (part >= 6 && part <= 8) { w = 21; h = 11; }
        else { w = 4; h = 4; }
        break;
    case UX_MENU:
        if (part == 11) { w = 16; h = 16; }
        else if (part == 16) { w = 9; h = 9; }
        else if (part == 15) { w = 1; h = 6; }
        else { w = 16; h = 22; }
        break;
    case UX_STATUS:
        w = (part == 3) ? 15 : 16;
        h = (part == 3) ? 15 : 22;
        break;
    case UX_PROGRESS:
        w = (part == 3 || part == 5) ? 8 : 10;
        h = 15;
        break;
    case UX_TOOLBAR:
        if (part == 5) { w = 6; h = 22; }
        else if (part == 6) { w = 22; h = 6; }
        else if (part == 2 || part == 4) { w = 14; h = 22; }
        else { w = 22; h = 22; }
        break;
    case UX_TAB:
        w = 24; h = 20;
        break;
    case UX_WINDOW:
    case UX_TASKDIALOG:
        if (part == 1 || part == 5) { w = 30; h = 30; }
        else if (part == 15 || part == 17 || part == 18 || part == 21 || part == 23) { w = 21; h = 21; }
        else { w = 16; h = 16; }
        break;
    case UX_TOOLTIP:
        w = 16; h = 16;
        break;
    case UX_REBAR:
        w = (part == 1) ? 6 : 16;
        h = (part == 2) ? 6 : 20;
        break;
    case UX_EDIT:
        w = (kind == 0) ? 4 : 20;
        h = (kind == 0) ? 4 : 22;
        break;
    default:
        w = (kind == 0) ? 1 : 16;
        h = (kind == 0) ? 1 : 16;
        break;
    }
    *cx = w;
    *cy = h;
}

void ux_content_margins(UxClass cls, int part, int *ml, int *mt, int *mr, int *mb)
{
    int l = 1, t = 1, r = 1, b = 1;
    switch (cls) {
    case UX_BUTTON:
        if (part == 1) { l = 3; t = 3; r = 3; b = 3; }
        else if (part == 4) { l = 4; t = 4; r = 4; b = 4; }
        else { l = 1; t = 1; r = 1; b = 1; }
        break;
    case UX_EDIT:
    case UX_PROGRESS:
    case UX_COMBOBOX:
        l = 1; t = 1; r = 1; b = 1;
        break;
    case UX_TAB:
        if (part == 9 || part == 10) { l = 2; t = 2; r = 2; b = 2; }
        else { l = 3; t = 2; r = 3; b = 2; }
        break;
    case UX_TOOLTIP:
        l = 6; t = 4; r = 6; b = 4;
        break;
    case UX_HEADER:
        l = 3; t = 2; r = 3; b = 2;
        break;
    case UX_STATUS:
    case UX_TOOLBAR:
    case UX_LISTVIEW:
    case UX_TREEVIEW:
        l = 2; t = 2; r = 2; b = 2;
        break;
    case UX_MENU:
        if (part == 10) { l = 3; t = 3; r = 3; b = 3; }
        else { l = 2; t = 2; r = 2; b = 2; }
        break;
    case UX_WINDOW:
    case UX_TASKDIALOG:
        l = 4; t = 4; r = 4; b = 4;
        break;
    default:
        l = 1; t = 1; r = 1; b = 1;
        break;
    }
    *ml = l; *mt = t; *mr = r; *mb = b;
}

bool ux_get_color(UxClass cls, int part, int state, int prop, DWORD *out)
{
    const DWORD c_win_bg = ux_rgb(240, 240, 240);
    const DWORD c_white = ux_rgb(255, 255, 255);
    const DWORD c_black = ux_rgb(0, 0, 0);
    const DWORD c_disabled = ux_rgb(131, 131, 131);
    const DWORD c_accent = ux_rgb(0, 120, 215);
    const DWORD c_border = ux_rgb(173, 173, 173);

    switch (prop) {
    case 3801 /* TMT_BORDERCOLOR */:
    case 3822 /* TMT_BORDERCOLORHINT */:
        if (cls == UX_BUTTON) {
            if (state == 2 || state == 5) { *out = c_accent; return true; }
            if (state == 3) { *out = ux_rgb(0, 84, 153); return true; }
            if (state == 4) { *out = ux_rgb(191, 191, 191); return true; }
        } else if (cls == UX_EDIT) {
            if (state == 3 || state == 5) { *out = c_accent; return true; }
            if (state == 2) { *out = ux_rgb(23, 23, 23); return true; }
            *out = ux_rgb(122, 122, 122); return true;
        } else if (cls == UX_TOOLTIP) {
            *out = ux_rgb(118, 118, 118); return true;
        } else if (cls == UX_TAB) {
            *out = ux_rgb(217, 217, 217); return true;
        }
        *out = c_border;
        return true;

    case 3802 /* TMT_FILLCOLOR */:
    case 3821 /* TMT_FILLCOLORHINT */:
        if (cls == UX_BUTTON) {
            if (state == 2) { *out = ux_rgb(229, 241, 251); return true; }
            if (state == 3) { *out = ux_rgb(204, 228, 247); return true; }
            if (state == 4) { *out = ux_rgb(204, 204, 204); return true; }
            *out = ux_rgb(225, 225, 225); return true;
        } else if (cls == UX_EDIT || cls == UX_TOOLTIP || cls == UX_LISTVIEW || cls == UX_TREEVIEW) {
            *out = (state == 4) ? c_win_bg : c_white; return true;
        } else if (cls == UX_PROGRESS) {
            if (part == 3 || part == 4 || part == 5 || part == 6) {
                *out = (state == 2) ? ux_rgb(218, 38, 38) : (state == 3 ? ux_rgb(218, 203, 38) : ux_rgb(6, 176, 37));
                return true;
            }
            *out = ux_rgb(230, 230, 230); return true;
        } else if (cls == UX_TAB && (part == 9 || part == 10 || state == 3)) {
            *out = c_white; return true;
        } else if (cls == UX_MENU) {
            *out = (state == 2 || state == 3) ? ux_rgb(145, 201, 247) : ux_rgb(242, 242, 242); return true;
        } else if (cls == UX_WINDOW && (part == 1 || part == 2 || part == 5)) {
            *out = (state == 2) ? c_win_bg : c_white; return true;
        }
        *out = c_win_bg;
        return true;

    case 3803 /* TMT_TEXTCOLOR */:
    case 3824 /* TMT_TEXTCOLORHINT */:
    case 3827 /* TMT_BODYTEXTCOLOR */:
        if ((cls == UX_BUTTON && ((part == 1 && state == 4) || ((part == 2 || part == 3) && (state % 4 == 0) && state > 0) || (part == 4 && state == 2))) ||
            (cls == UX_EDIT && state == 4) ||
            (cls == UX_COMBOBOX && state == 4) ||
            (cls == UX_TOOLBAR && state == 4) ||
            (cls == UX_MENU && (state == 3 || state == 4)) ||
            (cls == UX_TAB && state == 4)) {
            *out = c_disabled;
            return true;
        }
        if (cls == UX_TOOLTIP) { *out = ux_rgb(87, 87, 87); return true; }
        if (cls == UX_WINDOW && (part == 1 || part == 2) && state == 2) { *out = ux_rgb(153, 153, 153); return true; }
        *out = c_black;
        return true;

    case 3804 /* TMT_EDGELIGHTCOLOR */:      *out = ux_rgb(227, 227, 227); return true;
    case 3805 /* TMT_EDGEHIGHLIGHTCOLOR */:  *out = c_white; return true;
    case 3806 /* TMT_EDGESHADOWCOLOR */:     *out = ux_rgb(160, 160, 160); return true;
    case 3807 /* TMT_EDGEDKSHADOWCOLOR */:   *out = ux_rgb(105, 105, 105); return true;
    case 3808 /* TMT_EDGEFILLCOLOR */:       *out = c_win_bg; return true;
    case 3809 /* TMT_TRANSPARENTCOLOR */:    *out = ux_rgb(255, 0, 255); return true;
    case 3810 /* TMT_GRADIENTCOLOR1 */:
    case 3811 /* TMT_GRADIENTCOLOR2 */:
    case 3812 /* TMT_GRADIENTCOLOR3 */:
    case 3813 /* TMT_GRADIENTCOLOR4 */:
    case 3814 /* TMT_GRADIENTCOLOR5 */:      *out = c_win_bg; return true;
    case 3815 /* TMT_SHADOWCOLOR */:         *out = ux_rgb(160, 160, 160); return true;
    case 3816 /* TMT_GLOWCOLOR */:           *out = c_white; return true;
    case 3817 /* TMT_TEXTBORDERCOLOR */:     *out = c_black; return true;
    case 3818 /* TMT_TEXTSHADOWCOLOR */:     *out = ux_rgb(160, 160, 160); return true;
    case 3819 /* TMT_GLYPHTEXTCOLOR */:      *out = ux_rgb(60, 60, 60); return true;
    case 3820 /* TMT_GLYPHTRANSPARENTCOLOR */: *out = ux_rgb(255, 0, 255); return true;
    case 3823 /* TMT_ACCENTCOLORHINT */:     *out = c_accent; return true;
    case 3825 /* TMT_HEADING1TEXTCOLOR */:   *out = ux_rgb(0, 51, 153); return true;
    case 3826 /* TMT_HEADING2TEXTCOLOR */:   *out = ux_rgb(0, 51, 153); return true;
    default:
        return false;
    }
}

uint64_t ux_now_ms()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}
} // namespace

static WINAPI HANDLE tt_OpenThemeData(HWND h, LPCWSTR classes) { HANDLE r = ux_open_theme(h, classes, 0, 96); if (r) tt_set_last_error(0); return r; }
static WINAPI HANDLE tt_OpenThemeDataEx(HWND h, LPCWSTR classes, DWORD flags) { HANDLE r = ux_open_theme(h, classes, flags, 96); if (r) tt_set_last_error(0); return r; }
static WINAPI HANDLE tt_OpenThemeDataForDpi(HWND h, LPCWSTR classes, UINT dpi)
{
    if (dpi > 9600u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    HANDLE r = ux_open_theme(h, classes, 0, dpi ? dpi : 96u);
    if (r) tt_set_last_error(0);
    return r;
}
static WINAPI HRESULT tt_CloseThemeData(HANDLE h)
{
    if (!h) return E_HANDLE_;
    ux_theme *t = nullptr;
    {
        tt::SysvScopedLock l(ux_theme_lock);
        auto it = ux_live_themes.find((ux_theme *)h);
        if (it == ux_live_themes.end()) return E_HANDLE_;
        t = *it;
        ux_live_themes.erase(it);
        /* Windows keeps GetWindowTheme(hwnd) returning the last opened handle even after CloseThemeData */
    }
    ux_theme_unref(t);
    return 0;
}
int tt_ux_theme_class(HANDLE h)
{
    ux_theme *t = ux_theme_ref(h);
    if (!t) return 0;
    int cls = (int)t->cls;
    ux_theme_unref(t);
    return cls;
}
static WINAPI BOOL tt_IsThemeActive(void) { tt_set_last_error(0); return TRUE; }
static WINAPI BOOL tt_IsAppThemed(void) { tt_set_last_error(0); return TRUE; }
/* SetWindowTheme: empty app+id disables visual styles on this window (Windows behavior); notifies window and descendants */
static WINAPI BOOL ux_theme_changed(HWND w, LPARAM l)
{
    (void)l;
    UXAPI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    pSendMessageW(w, 0x031A /* WM_THEMECHANGED */, 0, 0);
    return TRUE;
}
static WINAPI HRESULT tt_SetWindowTheme(HWND h, LPCWSTR app, LPCWSTR id)
{
    if (!ux_is_window(h)) return E_HANDLE_;
    WCHAR app0 = 0, id0 = 0;
    if (app && !tt_peek_u16(app, &app0)) return (HRESULT)0x80004003; /* E_POINTER */
    if (id && !tt_peek_u16(id, &id0)) return (HRESULT)0x80004003; /* E_POINTER */
    if (tt_window *w = tt_window_get(h)) {
        bool disable = app && !app0 && id && !id0;
        bool has_subapp = app && app0 != 0;
        tt::SysvScopedLock l(ux_theme_lock);
        if (!disable && !has_subapp) ux_subapp_wins.erase(h);
        else {
            auto it = ux_subapp_wins.find(h);
            if (it != ux_subapp_wins.end()) it->second = { h, w, disable, has_subapp };
            else if (!tt::try_hash_insert_probe(ux_subapp_wins)) return E_OUTOFMEMORY;
            else ux_subapp_wins.emplace(h, ux_win_subapp{ h, w, disable, has_subapp });
        }
        ux_sync_hwnd_count_locked();
    }
    /* Windows sends WM_THEMECHANGED only to the target window, not its children */
    ux_theme_changed(h, 0);
    return 0;
}
struct DTBGOPTS_ {
    DWORD dwSize;
    DWORD dwFlags;
    RECT rcClip;
};
static_assert(sizeof(DTBGOPTS_) == 24, "DTBGOPTS layout");
static HRESULT draw_theme_background_ref(ux_theme *t, HDC dc, int part, int state, const RECT *r, const DTBGOPTS_ *opts, bool check_opts)
{
    UXAPI("gdi32", GetObjectType, DWORD (WINAPI *)(UXGDI));
    UXAPI("gdi32", CreateRectRgn, UXGDI (WINAPI *)(int, int, int, int));
    UXAPI("gdi32", GetClipRgn, int (WINAPI *)(HDC, UXGDI));
    UXAPI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, UXGDI));
    UXAPI("gdi32", IntersectClipRect, int (WINAPI *)(HDC, int, int, int, int));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXGDI));
    if (!r || !tt_mem_readable(r, sizeof(RECT))) { ux_theme_unref(t); return (HRESULT)0x80004003; /* E_POINTER */ }
    if (!dc || !pGetObjectType(dc)) { ux_theme_unref(t); return E_INVALIDARG_; }
    if (check_opts && opts && (!tt_mem_readable(opts, sizeof(DTBGOPTS_)) || opts->dwSize != sizeof(DTBGOPTS_))) { ux_theme_unref(t); return E_INVALIDARG_; }
    int64_t rw = (int64_t)r->right - (int64_t)r->left;
    int64_t rh = (int64_t)r->bottom - (int64_t)r->top;
    if (rw > 0 && rh > 0 && rw <= 65536 && rh <= 65536) {
        DWORD fl = opts ? opts->dwFlags : 0;
        bool use_clip = (fl & 0x01u /* DTBG_CLIPRECT */) != 0;
        bool omit_border = (fl & 0x04u /* DTBG_OMITBORDER */) != 0;
        bool omit_content = (fl & 0x08u /* DTBG_OMITCONTENT */) != 0;
        UXGDI saved_clip = nullptr;
        if (use_clip) {
            saved_clip = pCreateRectRgn(0, 0, 1, 1);
            if (saved_clip && pGetClipRgn(dc, saved_clip) != 1) { pDeleteObject(saved_clip); saved_clip = nullptr; }
            pIntersectClipRect(dc, opts->rcClip.left, opts->rcClip.top, opts->rcClip.right, opts->rcClip.bottom);
        }
        ux_draw_control(t->cls, dc, part, state, *r, omit_border, omit_content);
        /* Opaque theme parts (such as Spin buttons) write opaque alpha 0xFF onto 32-bit DIB targets,
         * discarding glyph alpha rather than leaving GDI's zeroed alpha byte */
        if (t->cls == UX_SPIN && !omit_content) {
            UXAPI("gdi32", GetCurrentObject, UXGDI (WINAPI *)(HDC, UINT));
            UXAPI("gdi32", GetObjectW, int (WINAPI *)(UXGDI, int, void *));
            UXAPI("gdi32", LPtoDP, BOOL (WINAPI *)(HDC, POINT *, int));
            UXGDI bmp = pGetCurrentObject(dc, 7 /* OBJ_BITMAP */);
            struct UX_DIBSECTION_ {
                LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits;
                DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biComp, biImg;
                LONG biXP, biYP; DWORD biClrUsed, biClrImp; DWORD dsBitfields[3]; HANDLE dshSection; DWORD dsOffset;
            } ds = {};
            RECT ar = *r;
            if (use_clip) {
                ar.left = std::max(ar.left, opts->rcClip.left);
                ar.top = std::max(ar.top, opts->rcClip.top);
                ar.right = std::min(ar.right, opts->rcClip.right);
                ar.bottom = std::min(ar.bottom, opts->rcClip.bottom);
            }
            if (ar.left < ar.right && ar.top < ar.bottom &&
                bmp && pGetObjectW(bmp, (int)sizeof ds, &ds) >= (int)offsetof(UX_DIBSECTION_, dsBitfields) &&
                ds.bmBits && ds.bmBitsPixel == 32 && ds.bmWidth > 0 && ds.bmHeight > 0) {
                POINT pts[2] = { { ar.left, ar.top }, { ar.right, ar.bottom } };
                if (pLPtoDP) pLPtoDP(dc, pts, 2);
                int x0 = std::max(0, (int)std::min(pts[0].x, pts[1].x));
                int y0 = std::max(0, (int)std::min(pts[0].y, pts[1].y));
                int x1 = std::min((int)ds.bmWidth, (int)std::max(pts[0].x, pts[1].x));
                int y1 = std::min((int)ds.bmHeight, (int)std::max(pts[0].y, pts[1].y));
                bool bottom_up = ds.biHeight > 0;
                uint8_t *base = (uint8_t *)ds.bmBits;
                for (int y = y0; y < y1; y++) {
                    int row = bottom_up ? (ds.bmHeight - 1 - y) : y;
                    uint32_t *px = (uint32_t *)(base + (size_t)row * (size_t)ds.bmWidthBytes);
                    for (int x = x0; x < x1; x++) px[x] |= 0xFF000000u;
                }
            }
        }
        if (use_clip) {
            pSelectClipRgn(dc, saved_clip);
            if (saved_clip) pDeleteObject(saved_clip);
        }
    }
    ux_theme_unref(t);
    return 0;
}
static WINAPI HRESULT tt_DrawThemeBackgroundEx(HANDLE h, HDC dc, int part, int state, const RECT *r, const void *opts_ptr)
{
    ux_theme *t = ux_theme_ref(h);
    if (!t) return E_HANDLE_;
    return draw_theme_background_ref(t, dc, part, state, r, (const DTBGOPTS_ *)opts_ptr, true);
}
static WINAPI HRESULT tt_DrawThemeBackground(HANDLE h, HDC dc, int part, int state, const RECT *r, const RECT *clip)
{
    ux_theme *t = ux_theme_ref(h);
    if (!t) return E_HANDLE_;
    if (clip) {
        if (!tt_mem_readable(clip, sizeof(RECT))) { ux_theme_unref(t); return (HRESULT)0x80004003; /* E_POINTER */ }
        DTBGOPTS_ o = { sizeof(DTBGOPTS_), 0x01u /* DTBG_CLIPRECT */, *clip };
        return draw_theme_background_ref(t, dc, part, state, r, &o, false);
    }
    return draw_theme_background_ref(t, dc, part, state, r, nullptr, false);
}
static WINAPI HRESULT tt_GetThemePartSize(HANDLE h, HDC dc, int part, int state, const RECT *r, int kind, SIZE *sz)
{
    (void)dc; (void)state;
    ux_theme *t = ux_theme_ref(h);
    if (!t) return E_HANDLE_;
    if (!sz || !tt_mem_writable(sz, sizeof *sz)) { ux_theme_unref(t); return (HRESULT)0x80004003; /* E_POINTER */ }
    RECT rcs{};
    if (r && (!tt_mem_readable(r, sizeof rcs) || !tt_peek_copy(&rcs, r, sizeof rcs))) { ux_theme_unref(t); return (HRESULT)0x80004003; /* E_POINTER */ }
    if (kind < 0 || kind > 2) { ux_theme_unref(t); return E_INVALIDARG_; }
    int cx = 0, cy = 0;
    ux_part_base_size(t->cls, part, kind, &cx, &cy);
    UINT dpi = t->dpi ? t->dpi : 96u;
    if (dpi != 96u) {
        cx = std::max(1, (int)((int64_t)cx * dpi / 96));
        cy = std::max(1, (int)((int64_t)cy * dpi / 96));
    }
    if (kind == 2 /* TS_DRAW */ && r && rcs.right > rcs.left && rcs.bottom > rcs.top) {
        bool fixed = (t->cls == UX_BUTTON && (part == 2 || part == 3)) ||
                     (t->cls == UX_SCROLLBAR && (part == 1 || part == 10)) ||
                     (t->cls == UX_TREEVIEW && (part == 2 || part == 4)) ||
                     (t->cls == UX_HEADER && part == 4) ||
                     (t->cls == UX_MENU && (part == 11 || part == 16));
        if (!fixed) {
            cx = rcs.right - rcs.left;
            cy = rcs.bottom - rcs.top;
        }
    }
    SIZE out_sz = { cx, cy };
    HRESULT hr = tt_probe_poke_copy(sz, &out_sz, sizeof out_sz) ? 0 : (HRESULT)0x80004003;
    ux_theme_unref(t);
    return hr;
}
static WINAPI HRESULT tt_GetThemeBackgroundContentRect(HANDLE h, HDC dc, int part, int state, const RECT *b, RECT *c)
{
    (void)dc; (void)state;
    ux_theme *t = ux_theme_ref(h);
    if (!t) return E_HANDLE_;
    RECT bs{};
    if (!b || !c || !tt_mem_readable(b, sizeof bs) || !tt_peek_copy(&bs, b, sizeof bs) || !tt_mem_writable(c, sizeof *c)) {
        ux_theme_unref(t);
        return (HRESULT)0x80004003; /* E_POINTER */
    }
    int ml, mt, mr, mb;
    ux_content_margins(t->cls, part, &ml, &mt, &mr, &mb);
    int64_t ol = (int64_t)bs.left + ml, ot = (int64_t)bs.top + mt;
    int64_t or_ = (int64_t)bs.right - mr, ob = (int64_t)bs.bottom - mb;
    if (ol > or_) { int64_t mid = ((int64_t)bs.left + (int64_t)bs.right) / 2; ol = or_ = mid; }
    if (ot > ob) { int64_t mid = ((int64_t)bs.top + (int64_t)bs.bottom) / 2; ot = ob = mid; }
    RECT out_rc = { (LONG)ol, (LONG)ot, (LONG)or_, (LONG)ob };
    HRESULT hr = tt_probe_poke_copy(c, &out_rc, sizeof out_rc) ? 0 : (HRESULT)0x80004003;
    ux_theme_unref(t);
    return hr;
}
/* buffered paint (Vista+): a 32-bit DIB section of the target rectangle (bottom-up for BPBF_DIB, top-down for the
 * other formats; BPBF_TOPDOWNMONODIB is 32-bit too) in a memory DC whose window origin is the rectangle's corner,
 * so the caller draws in target coordinates, with the target's font selected (as Windows and Wine do);
 * EndBufferedPaint(TRUE) copies it to the target (alpha-blended with the BP_PAINTPARAMS blend function when one is
 * given), leaving out BP_PAINTPARAMS.prcExclude. BPPF_ERASE clears it to transparent black; GetBufferedPaintBits,
 * BufferedPaintClear and BufferedPaintSetAlpha work on its pixels. Delphi's VCL delay-loads these and raises
 * 0xC06D007F if any is missing. */
struct UXBLEND { BYTE op, flags, alpha, format; };
typedef void *UXOBJ;
struct UXBMI { DWORD size; LONG w, h; WORD planes, bpp; DWORD compression, image_size; LONG xppm, yppm; DWORD used, important; DWORD colors[1]; };
struct paint_buffer { LONG refs; HDC target, mem; UXOBJ bmp, old, old_font; uint32_t *bits; RECT rc, exclude; int w, h, format; bool blend, has_exclude; UXBLEND bf; };
static std::unordered_set<paint_buffer *> paint_live;             /* handles are checked against it, never dereferenced blind */
static pthread_mutex_t paint_lock = PTHREAD_MUTEX_INITIALIZER;
static paint_buffer *paint_buf_ref(HANDLE h, bool take = false)
{
    paint_buffer *b = nullptr;
    tt::SysvScopedLock l(paint_lock);
    auto it = paint_live.find((paint_buffer *)h);
    if (h && it != paint_live.end()) {
        b = *it;
        __atomic_add_fetch(&b->refs, 1, __ATOMIC_RELAXED);
        if (take) paint_live.erase(it);
    }
    return b;
}
static void paint_buf_unref(paint_buffer *b)
{
    if (!b) return;
    if (__atomic_sub_fetch(&b->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        UXAPI("gdi32", SelectObject, UXOBJ (WINAPI *)(HDC, UXOBJ));
        UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXOBJ));
        UXAPI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC));
        if (b->old_font) pSelectObject(b->mem, b->old_font);
        pSelectObject(b->mem, b->old);
        pDeleteObject(b->bmp);
        pDeleteDC(b->mem);
        delete b;
    }
}
static WINAPI HRESULT tt_BufferedPaintInit(void) { tt_set_last_error(0); return 0; }
static WINAPI HRESULT tt_BufferedPaintUnInit(void) { tt_set_last_error(0); return 0; }
struct BP_PAINTPARAMS_ { DWORD cbSize, dwFlags; const RECT *prcExclude; const UXBLEND *pBlendFunction; };
static WINAPI HANDLE tt_BeginBufferedPaint(HDC target, const RECT *rc, int format, const void *params, HDC *out)
{
    UXAPI("gdi32", CreateCompatibleDC, HDC (WINAPI *)(HDC));
    UXAPI("gdi32", CreateDIBSection, UXOBJ (WINAPI *)(HDC, const UXBMI *, UINT, void **, HANDLE, DWORD));
    UXAPI("gdi32", SelectObject, UXOBJ (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC));
    UXAPI("gdi32", SetWindowOrgEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    UXAPI("gdi32", GetObjectType, DWORD (WINAPI *)(UXOBJ));
    UXAPI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", GetCurrentObject, UXOBJ (WINAPI *)(HDC, UINT));
    if (out && !tt::com_clear(out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    const BP_PAINTPARAMS_ *pp = (const BP_PAINTPARAMS_ *)params;
    if (!target && !rc && !out && !format && !params) return nullptr;
    RECT rcs{};
    if (!target || !rc || !out || format < 0 || format > 3 ||
        !tt_mem_readable(rc, sizeof rcs) || !tt_peek_copy(&rcs, rc, sizeof rcs) || !pGetObjectType(target)) { tt_set_last_error(0); return nullptr; }
    BP_PAINTPARAMS_ pps{};
    UXBLEND bf{};
    RECT exc{};
    bool has_blend = false, has_exc = false;
    if (pp) {
        if (!tt_mem_readable(pp, sizeof pps) || !tt_peek_copy(&pps, pp, sizeof pps)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
        }
        if (pps.pBlendFunction) {
            if (!tt_mem_readable(pps.pBlendFunction, sizeof bf) || !tt_peek_copy(&bf, pps.pBlendFunction, sizeof bf)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
            }
            has_blend = true;
        }
        if (pps.prcExclude) {
            if (!tt_mem_readable(pps.prcExclude, sizeof exc) || !tt_peek_copy(&exc, pps.prcExclude, sizeof exc)) {
                tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
            }
            has_exc = true;
        }
    }
    int64_t w64 = (int64_t)rcs.right - (int64_t)rcs.left, h64 = (int64_t)rcs.bottom - (int64_t)rcs.top;
    if (w64 <= 0 || h64 <= 0 || w64 > 32767 || h64 > 32767) { tt_set_last_error(0); return nullptr; }
    int w = (int)w64, h = (int)h64;
    paint_buffer *b = new (std::nothrow) paint_buffer{};
    if (!b) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    b->refs = 1;
    b->target = target; b->rc = rcs; b->w = w; b->h = h; b->format = format;
    if (has_blend) { b->blend = true; b->bf = bf; }
    if (has_exc) { b->has_exclude = true; b->exclude = exc; }
    UXBMI bi = {};
    bi.size = 40; bi.w = w; bi.h = format == 1 /* BPBF_DIB */ ? h : -h; bi.planes = 1; bi.bpp = 32;
    void *bits = nullptr;
    b->mem = pCreateCompatibleDC(target);
    b->bmp = b->mem ? pCreateDIBSection(b->mem, &bi, 0 /* DIB_RGB_COLORS */, &bits, nullptr, 0) : nullptr;
    if (!b->bmp) { if (b->mem) pDeleteDC(b->mem); delete b; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    b->bits = (uint32_t *)bits;
    b->old = pSelectObject(b->mem, b->bmp);
    if (UXOBJ font = pGetCurrentObject(target, 6 /* OBJ_FONT */)) b->old_font = pSelectObject(b->mem, font);
    pSetWindowOrgEx(b->mem, rcs.left, rcs.top, nullptr);
    pSelectClipRgn(b->mem, nullptr);
    if (pp && (pps.dwFlags & 1 /* BPPF_ERASE */)) memset(b->bits, 0, (size_t)w * h * 4);
    bool pushed = false;
    {
        tt::SysvScopedLock l(paint_lock);
        if (tt::try_hash_insert_probe(paint_live)) {
            b->refs = 2; /* 1 table ref + 1 pin ref across poke to prevent pointer-reuse ABA */
            paint_live.insert(b);
            pushed = true;
        }
    }
    if (!pushed) {
        paint_buf_unref(b);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), b->mem)) {
        bool owned = false;
        {
            tt::SysvScopedLock l(paint_lock);
            auto it = paint_live.find(b);
            if (it != paint_live.end()) { paint_live.erase(it); owned = true; }
        }
        if (owned) paint_buf_unref(b);
        paint_buf_unref(b);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    paint_buf_unref(b);
    return (HANDLE)b;
}
static WINAPI HRESULT tt_EndBufferedPaint(HANDLE h, BOOL update)
{
    UXAPI("gdi32", BitBlt, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD));
    UXAPI("gdi32", GdiAlphaBlend, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, int, int, UXBLEND));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXOBJ));
    UXAPI("gdi32", CreateRectRgn, UXOBJ (WINAPI *)(int, int, int, int));
    UXAPI("gdi32", GetClipRgn, int (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", ExcludeClipRect, int (WINAPI *)(HDC, int, int, int, int));
    if (!h) return E_INVALIDARG_;
    paint_buffer *b = paint_buf_ref(h, true);
    if (!b) { tt_set_last_error(0); return (HRESULT)0x80004005u /* E_FAIL */; }
    const RECT &r = b->rc;
    if (update) {
        /* the excluded rectangle (target coordinates) keeps what the target has: clipped out around the copy, and the
         * target's own clip restored after */
        UXOBJ clip = nullptr;
        if (b->has_exclude) {
            clip = pCreateRectRgn(0, 0, 1, 1);
            if (clip && pGetClipRgn(b->target, clip) != 1) { pDeleteObject(clip); clip = nullptr; }
            pExcludeClipRect(b->target, b->exclude.left, b->exclude.top, b->exclude.right, b->exclude.bottom);
        }
        if (b->blend) pGdiAlphaBlend(b->target, r.left, r.top, b->w, b->h, b->mem, r.left, r.top, b->w, b->h, b->bf);
        else pBitBlt(b->target, r.left, r.top, b->w, b->h, b->mem, r.left, r.top, 0x00CC0020 /* SRCCOPY */);
        if (b->has_exclude) { pSelectClipRgn(b->target, clip); if (clip) pDeleteObject(clip); }
    }
    paint_buf_unref(b);   /* table ref */
    paint_buf_unref(b);   /* caller ref */
    return 0;
}
static WINAPI HDC tt_GetBufferedPaintDC(HANDLE h) { tt_set_last_error(0); paint_buffer *b = paint_buf_ref(h); HDC r = b ? b->mem : nullptr; paint_buf_unref(b); return r; }
static WINAPI HDC tt_GetBufferedPaintTargetDC(HANDLE h) { tt_set_last_error(0); paint_buffer *b = paint_buf_ref(h); HDC r = b ? b->target : nullptr; paint_buf_unref(b); return r; }
static WINAPI TT_NOSP HRESULT tt_GetBufferedPaintTargetRect(HANDLE h, RECT *r)
{
    if (!r || !tt_mem_writable(r, sizeof *r)) return (HRESULT)0x80004003u;   /* E_POINTER */
    tt_set_last_error(0);
    paint_buffer *b = paint_buf_ref(h);
    if (!b) return (HRESULT)0x80004005u;   /* E_FAIL */
    RECT rc = b->rc;
    paint_buf_unref(b);
    return tt_poke_copy(r, &rc, sizeof rc) ? 0 : (HRESULT)0x80004003u;
}
/* the pixels (the DIB's own row order: bottom-up for BPBF_DIB), row width in pixels; a compatible-bitmap buffer has none to give (E_FAIL), as on Windows */
static WINAPI HRESULT tt_GetBufferedPaintBits(HANDLE h, void **bits, int *row)
{
    paint_buffer *b = paint_buf_ref(h);
    if (!b) {
        if (bits && row) tt_set_last_error(0);
        return (!bits || !row) ? (HRESULT)0x80004003u : (HRESULT)0x80004005u; /* E_POINTER / E_FAIL; leaves *bits untouched */
    }
    if (!bits || !row || !tt_mem_writable(bits, sizeof *bits) || !tt_mem_writable(row, sizeof *row)) { paint_buf_unref(b); return (HRESULT)0x80004003u; } /* E_POINTER */
    if (b->format == 0 /* BPBF_COMPATIBLEBITMAP */) {
        (void)zero_out(bits);
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(row), 0u);
        paint_buf_unref(b);
        return (HRESULT)0x80004005u;
    }
    void *bp = b->bits;
    uint32_t bw = (uint32_t)b->w;
    paint_buf_unref(b);
    if (!tt::com_poke_ptr_ms(bits, bp) || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(row), bw))
        return (HRESULT)0x80004003u;
    return 0;
}
/* a target-coordinate rectangle (NULL: all of it) clipped to the buffer, in buffer pixels; false when empty */
static bool paint_span(const paint_buffer *b, const RECT *r, RECT *o)
{
    RECT q = b->rc;
    if (r && (!tt_mem_readable(r, sizeof q) || !tt_peek_copy(&q, r, sizeof q))) return false;
    int64_t l = std::clamp<int64_t>(std::max<int64_t>(q.left, b->rc.left) - (int64_t)b->rc.left, 0, b->w);
    int64_t t = std::clamp<int64_t>(std::max<int64_t>(q.top, b->rc.top) - (int64_t)b->rc.top, 0, b->h);
    int64_t rr = std::clamp<int64_t>(std::min<int64_t>(q.right, b->rc.right) - (int64_t)b->rc.left, 0, b->w);
    int64_t bt = std::clamp<int64_t>(std::min<int64_t>(q.bottom, b->rc.bottom) - (int64_t)b->rc.top, 0, b->h);
    if (l >= rr || t >= bt) return false;
    o->left = (LONG)l; o->top = (LONG)t; o->right = (LONG)rr; o->bottom = (LONG)bt;
    return true;
}
/* buffer row y (0 = the top of the rectangle) */
static uint32_t *paint_row(const paint_buffer *b, int y) { return b->bits + (size_t)(b->format == 1 ? b->h - 1 - y : y) * b->w; }
static WINAPI HRESULT tt_BufferedPaintClear(HANDLE h, const RECT *r)
{
    tt_set_last_error(0);
    paint_buffer *b = paint_buf_ref(h); RECT o;
    if (!b) return (HRESULT)0x80004005u;   /* E_FAIL */
    if (paint_span(b, r, &o))
        for (int y = o.top; y < o.bottom; y++) memset(paint_row(b, y) + o.left, 0, (size_t)(o.right - o.left) * 4);
    paint_buf_unref(b);
    return 0;
}
static WINAPI HRESULT tt_BufferedPaintSetAlpha(HANDLE h, const RECT *r, BYTE a)
{
    tt_set_last_error(0);
    paint_buffer *b = paint_buf_ref(h); RECT o;
    if (!b) return (HRESULT)0x80004005u;   /* E_FAIL */
    if (paint_span(b, r, &o))
        for (int y = o.top; y < o.bottom; y++)
            for (int x = o.left; x < o.right; x++) { uint32_t &p = paint_row(b, y)[x]; p = (p & 0x00FFFFFFu) | (uint32_t)a << 24; }
    paint_buf_unref(b);
    return 0;
}
/* buffered animations (Vista+): track active from/to DIB buffers per HWND and blend on RenderAnimation */
struct BP_ANIMATIONPARAMS_ {
    DWORD cbSize;
    DWORD dwFlags;
    int style;
    DWORD dwDuration;
};
static_assert(sizeof(BP_ANIMATIONPARAMS_) == 16, "BP_ANIMATIONPARAMS layout");
struct paint_anim {
    LONG refs;
    HWND hwnd;
    tt_window *win;
    HDC target;
    RECT rc, exclude;
    int w, h;
    HANDLE from_buf, to_buf;
    HDC from_dc, to_dc;
    DWORD duration_ms;
    uint64_t start_ms;
    bool ended, has_exclude, has_blend;
    UXBLEND bf;
};
static pthread_mutex_t anim_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, std::vector<paint_anim *>> anim_by_hwnd;
static std::unordered_map<paint_anim *, HWND> anim_to_hwnd;
static uint32_t anim_live_count = 0;
static void paint_anim_unref(paint_anim *a)
{
    if (!a) return;
    if (__atomic_sub_fetch(&a->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        if (a->from_buf) tt_EndBufferedPaint(a->from_buf, FALSE);
        if (a->to_buf) tt_EndBufferedPaint(a->to_buf, FALSE);
        delete a;
    }
}
static bool anim_erase_locked(paint_anim *a)
{
    auto it = anim_to_hwnd.find(a);
    if (it == anim_to_hwnd.end()) return false;
    HWND hw = it->second;
    anim_to_hwnd.erase(it);
    auto hit = anim_by_hwnd.find(hw);
    if (hit != anim_by_hwnd.end()) {
        auto &v = hit->second;
        for (size_t i = 0; i < v.size(); i++) {
            if (v[i] == a) { v.erase(v.begin() + (long)i); break; }
        }
        if (v.empty()) anim_by_hwnd.erase(hit);
    }
    __atomic_store_n(&anim_live_count, (uint32_t)anim_to_hwnd.size(), __ATOMIC_RELEASE);
    return true;
}
static void paint_anim_sweep_dead(void)
{
    if (__atomic_load_n(&anim_live_count, __ATOMIC_ACQUIRE) == 0) return;
    std::vector<paint_anim *> dead;
    {
        tt::SysvScopedLock l(anim_lock);
        for (auto it = anim_by_hwnd.begin(); it != anim_by_hwnd.end();) {
            auto &v = it->second;
            size_t keep = 0;
            for (size_t i = 0; i < v.size(); i++) {
                paint_anim *a = v[i];
                if (tt_window_get(a->hwnd) != a->win && tt::try_vec_grow(dead, dead.size() + 1)) {
                    dead.push_back(a);
                    anim_to_hwnd.erase(a);
                } else {
                    v[keep++] = a;
                }
            }
            v.resize(keep);
            if (v.empty()) it = anim_by_hwnd.erase(it);
            else ++it;
        }
        __atomic_store_n(&anim_live_count, (uint32_t)anim_to_hwnd.size(), __ATOMIC_RELEASE);
    }
    for (paint_anim *d : dead) paint_anim_unref(d);
}
static WINAPI HRESULT tt_EndBufferedAnimation(HANDLE h, BOOL update);
static WINAPI HANDLE tt_BeginBufferedAnimation(HWND w, HDC target, const RECT *rc, int fmt, const void *pp, const void *ap_ptr, HDC *from, HDC *to)
{
    UXAPI("gdi32", GetObjectType, DWORD (WINAPI *)(UXOBJ));
    UXAPI("gdi32", BitBlt, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD));
    if ((from && !tt_mem_writable(from, sizeof *from)) || (to && !tt_mem_writable(to, sizeof *to))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if ((from && !tt::com_clear(from)) || (to && !tt::com_clear(to))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    const BP_ANIMATIONPARAMS_ *ap = (const BP_ANIMATIONPARAMS_ *)ap_ptr;
    const BP_PAINTPARAMS_ *bpp = (const BP_PAINTPARAMS_ *)pp;
    RECT rcs{};
    BP_ANIMATIONPARAMS_ aps{};
    if (!ux_is_window(w) || !target || !rc || !ap || fmt < 0 || fmt > 3 || (!from && !to) ||
        !tt_mem_readable(rc, sizeof rcs) || !tt_peek_copy(&rcs, rc, sizeof rcs) ||
        !tt_mem_readable(ap, sizeof aps) || !tt_peek_copy(&aps, ap, sizeof aps) ||
        aps.cbSize != sizeof(BP_ANIMATIONPARAMS_) || !pGetObjectType(target)) {
        return nullptr;
    }
    BP_PAINTPARAMS_ pps{};
    RECT exc{};
    UXBLEND bf{};
    bool has_exc = false, has_blend = false;
    if (bpp) {
        if (!tt_mem_readable(bpp, sizeof pps) || !tt_peek_copy(&pps, bpp, sizeof pps) || pps.cbSize != sizeof(BP_PAINTPARAMS_))
            return nullptr;
        if (pps.prcExclude) {
            if (!tt_mem_readable(pps.prcExclude, sizeof exc) || !tt_peek_copy(&exc, pps.prcExclude, sizeof exc))
                return nullptr;
            has_exc = true;
        }
        if (pps.pBlendFunction) {
            if (!tt_mem_readable(pps.pBlendFunction, sizeof bf) || !tt_peek_copy(&bf, pps.pBlendFunction, sizeof bf))
                return nullptr;
            has_blend = true;
        }
    }
    int64_t bw64 = (int64_t)rcs.right - (int64_t)rcs.left;
    int64_t bh64 = (int64_t)rcs.bottom - (int64_t)rcs.top;
    if (bw64 <= 0 || bh64 <= 0 || bw64 > 32767 || bh64 > 32767) {
        return nullptr;
    }
    int bw = (int)bw64, bh = (int)bh64;
    BP_PAINTPARAMS_ local_pp = pps;
    local_pp.prcExclude = has_exc ? &exc : nullptr;
    local_pp.pBlendFunction = has_blend ? &bf : nullptr;
    const void *pp_use = bpp ? (const void *)&local_pp : nullptr;
    paint_anim_sweep_dead();
    HDC fdc = nullptr, tdc = nullptr;
    HANDLE fbuf = tt_BeginBufferedPaint(target, &rcs, fmt, pp_use, &fdc);
    if (!fbuf) return nullptr;
    HANDLE tbuf = tt_BeginBufferedPaint(target, &rcs, fmt, pp_use, &tdc);
    if (!tbuf) {
        tt_EndBufferedPaint(fbuf, FALSE);
        return nullptr;
    }
    /* when caller omits `from`, seed from_dc from target unless BPPF_ERASE already cleared it */
    if (!from && !(bpp && (pps.dwFlags & 1 /* BPPF_ERASE */)))
        pBitBlt(fdc, rcs.left, rcs.top, bw, bh, target, rcs.left, rcs.top, 0x00CC0020 /* SRCCOPY */);
    paint_anim *a = new (std::nothrow) paint_anim{};
    if (!a) {
        tt_EndBufferedPaint(fbuf, FALSE);
        tt_EndBufferedPaint(tbuf, FALSE);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    a->refs = 1;
    a->hwnd = w;
    a->win = tt_window_get(w);
    a->target = target;
    a->rc = rcs;
    a->w = bw;
    a->h = bh;
    a->from_buf = fbuf;
    a->to_buf = tbuf;
    a->from_dc = fdc;
    a->to_dc = tdc;
    a->duration_ms = (aps.style == 0 /* BPAS_NONE */) ? 0u : aps.dwDuration;
    a->ended = false;
    if (has_exc) { a->has_exclude = true; a->exclude = exc; }
    if (has_blend) { a->has_blend = true; a->bf = bf; }
    std::vector<paint_anim *> fresh;
    bool oom = !tt::try_vec_grow(fresh, 1);
    if (!oom) {
        fresh.push_back(a);
        tt::SysvScopedLock l(anim_lock);
        auto hit = anim_by_hwnd.find(w);
        if (hit == anim_by_hwnd.end()) {
            if (!tt::try_hash_insert_probe(anim_by_hwnd)) {
                oom = true;
            } else {
                auto ins = anim_by_hwnd.emplace(w, std::move(fresh));
                if (!tt::try_hash_insert_probe(anim_to_hwnd)) {
                    anim_by_hwnd.erase(ins.first);
                    oom = true;
                } else {
                    anim_to_hwnd.emplace(a, w);
                    __atomic_store_n(&anim_live_count, (uint32_t)anim_to_hwnd.size(), __ATOMIC_RELEASE);
                }
            }
        } else if (!tt::try_vec_grow(hit->second, hit->second.size() + 1) || !tt::try_hash_insert_probe(anim_to_hwnd)) {
            oom = true;
        } else {
            anim_to_hwnd.emplace(a, w);
            hit->second.push_back(a);
            __atomic_store_n(&anim_live_count, (uint32_t)anim_to_hwnd.size(), __ATOMIC_RELEASE);
        }
    }
    if (oom) {
        paint_anim_unref(a);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if ((from && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(from), fdc)) ||
        (to && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(to), tdc))) {
        if (from) (void)tt::com_clear(from);
        if (to) (void)tt::com_clear(to);
        tt_EndBufferedAnimation((HANDLE)a, FALSE);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    return (HANDLE)a;
}
static WINAPI HRESULT tt_EndBufferedAnimation(HANDLE h, BOOL update)
{
    UXAPI("gdi32", BitBlt, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD));
    UXAPI("gdi32", GdiAlphaBlend, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, int, int, UXBLEND));
    UXAPI("gdi32", CreateRectRgn, UXOBJ (WINAPI *)(int, int, int, int));
    UXAPI("gdi32", GetClipRgn, int (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", ExcludeClipRect, int (WINAPI *)(HDC, int, int, int, int));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXOBJ));
    if (!h) return E_INVALIDARG_;
    paint_anim *a = nullptr;
    std::vector<paint_anim *> dead;
    bool keep_running = false;
    {
        tt::SysvScopedLock l(anim_lock);
        auto it = anim_to_hwnd.find((paint_anim *)h);
        if (it == anim_to_hwnd.end() || it->first->ended) { tt_set_last_error(0); return (HRESULT)0x80004005u /* E_FAIL */; }
        a = it->first;
        HWND aw = a->hwnd;
        if (!update || a->duration_ms == 0) {
            anim_erase_locked(a);
        } else {
            keep_running = true;
            a->start_ms = ux_now_ms();
            a->ended = true;
            __atomic_add_fetch(&a->refs, 1, __ATOMIC_ACQ_REL);   /* local ref for initial blit */
            auto hit = anim_by_hwnd.find(aw);
            if (hit != anim_by_hwnd.end()) {
                auto &v = hit->second;
                size_t keep = 0;
                for (size_t i = 0; i < v.size(); i++) {
                    paint_anim *o = v[i];
                    if (o != a && (tt_window_get(o->hwnd) != o->win || o->ended) && tt::try_vec_grow(dead, dead.size() + 1)) {
                        dead.push_back(o);
                        anim_to_hwnd.erase(o);
                    } else {
                        v[keep++] = o;
                    }
                }
                v.resize(keep);
                if (v.empty()) anim_by_hwnd.erase(hit);
                __atomic_store_n(&anim_live_count, (uint32_t)anim_to_hwnd.size(), __ATOMIC_RELEASE);
            }
        }
    }
    for (paint_anim *d : dead) paint_anim_unref(d);
    if (!keep_running) {
        if (update) {
            tt_EndBufferedPaint(a->from_buf, FALSE);
            a->from_buf = nullptr;
            tt_EndBufferedPaint(a->to_buf, TRUE);
            a->to_buf = nullptr;
        }
        paint_anim_unref(a);
        return 0;
    }
    /* paint initial frame onto target DC, honoring BP_PAINTPARAMS exclude/blend */
    UXOBJ clip = nullptr;
    if (a->has_exclude) {
        clip = pCreateRectRgn(0, 0, 1, 1);
        if (clip && pGetClipRgn(a->target, clip) != 1) { pDeleteObject(clip); clip = nullptr; }
        pExcludeClipRect(a->target, a->exclude.left, a->exclude.top, a->exclude.right, a->exclude.bottom);
    }
    if (a->has_blend)
        pGdiAlphaBlend(a->target, a->rc.left, a->rc.top, a->w, a->h, a->from_dc, a->rc.left, a->rc.top, a->w, a->h, a->bf);
    else
        pBitBlt(a->target, a->rc.left, a->rc.top, a->w, a->h, a->from_dc, a->rc.left, a->rc.top, 0x00CC0020 /* SRCCOPY */);
    if (a->has_exclude) { pSelectClipRgn(a->target, clip); if (clip) pDeleteObject(clip); }
    paint_anim_unref(a);
    return 0;
}
static WINAPI BOOL tt_BufferedPaintRenderAnimation(HWND w, HDC dc)
{
    UXAPI("gdi32", BitBlt, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD));
    UXAPI("gdi32", GdiAlphaBlend, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, int, int, UXBLEND));
    UXAPI("gdi32", GetObjectType, DWORD (WINAPI *)(UXOBJ));
    tt_set_last_error(0);
    if (!ux_is_window(w) || !dc || !pGetObjectType(dc)) return FALSE;
    tt_window *win = tt_window_get(w);
    paint_anim *a = nullptr;
    {
        tt::SysvScopedLock l(anim_lock);
        auto hit = anim_by_hwnd.find(w);
        if (hit != anim_by_hwnd.end()) {
            for (paint_anim *cand : hit->second) {
                if (cand->ended && cand->win == win) {
                    a = cand;
                    __atomic_add_fetch(&a->refs, 1, __ATOMIC_ACQ_REL);
                    break;
                }
            }
        }
    }
    if (!a) return FALSE;
    uint64_t elapsed = ux_now_ms() - a->start_ms;
    bool finished = (a->duration_ms == 0 || elapsed >= a->duration_ms);
    BYTE alpha = finished ? 255 : (BYTE)((elapsed * 255u) / a->duration_ms);
    if (alpha == 255) {
        pBitBlt(dc, a->rc.left, a->rc.top, a->w, a->h, a->to_dc, a->rc.left, a->rc.top, 0x00CC0020 /* SRCCOPY */);
    } else {
        pBitBlt(dc, a->rc.left, a->rc.top, a->w, a->h, a->from_dc, a->rc.left, a->rc.top, 0x00CC0020 /* SRCCOPY */);
        if (alpha > 0) {
            UXBLEND bf = { 0 /* AC_SRC_OVER */, 0, alpha, 0 };
            pGdiAlphaBlend(dc, a->rc.left, a->rc.top, a->w, a->h, a->to_dc, a->rc.left, a->rc.top, a->w, a->h, bf);
        }
    }
    if (finished) {
        bool removed = false;
        {
            tt::SysvScopedLock l(anim_lock);
            removed = anim_erase_locked(a);
        }
        if (removed) paint_anim_unref(a);
    }
    paint_anim_unref(a);
    return TRUE;
}
static WINAPI HRESULT tt_BufferedPaintStopAllAnimations(HWND w)
{
    tt_set_last_error(0);
    if (!ux_is_window(w)) return 0;
    if (__atomic_load_n(&anim_live_count, __ATOMIC_ACQUIRE) == 0) return 0;
    std::vector<paint_anim *> dead;
    {
        tt::SysvScopedLock l(anim_lock);
        auto hit = anim_by_hwnd.find(w);
        if (hit != anim_by_hwnd.end()) {
            auto &v = hit->second;
            size_t keep = 0;
            for (size_t i = 0; i < v.size(); i++) {
                paint_anim *a = v[i];
                if ((a->ended || tt_window_get(a->hwnd) != a->win) && tt::try_vec_grow(dead, dead.size() + 1)) {
                    dead.push_back(a);
                    anim_to_hwnd.erase(a);
                } else {
                    v[keep++] = a;
                }
            }
            v.resize(keep);
            if (v.empty()) anim_by_hwnd.erase(hit);
            __atomic_store_n(&anim_live_count, (uint32_t)anim_to_hwnd.size(), __ATOMIC_RELEASE);
        }
    }
    for (paint_anim *d : dead) paint_anim_unref(d);
    return 0;
}

struct DTTOPTS_ {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD crText;
    DWORD crBorder;
    DWORD crShadow;
    int iTextShadowType;
    POINT ptShadowOffset;
    int iBorderSize;
    int iFontPropId;
    int iColorPropId;
    int iStateId;
    BOOL fApplyOverlay;
    int iGlowSize;
    void *pfnDrawTextCallback;
    LPARAM lParam;
};
static_assert(sizeof(DTTOPTS_) == (TT_64 ? 72 : 64), "DTTOPTS layout");
static WINAPI HRESULT tt_DrawThemeTextEx(HANDLE h, HDC dc, int part, int state, LPCWSTR s, int n, DWORD f, RECT *r, const void *opts_ptr)
{
    UXAPI("gdi32", GetObjectType, DWORD (WINAPI *)(UXOBJ));
    UXAPI("gdi32", SetTextColor, DWORD (WINAPI *)(HDC, DWORD));
    UXAPI("gdi32", SetBkMode, int (WINAPI *)(HDC, int));
    UXAPI("user32", DrawTextW, int (WINAPI *)(HDC, LPCWSTR, int, RECT *, UINT));
    ux_theme *t = ux_theme_ref(h);
    if (!t) return E_HANDLE_;
    if (!r || !tt_mem_readable(r, sizeof(RECT))) { ux_theme_unref(t); return (HRESULT)0x80004003; }
    if (!dc || !pGetObjectType(dc)) { ux_theme_unref(t); return E_HANDLE_; }
    const DTTOPTS_ *opts = (const DTTOPTS_ *)opts_ptr;
    if (opts && (!tt_mem_readable(opts, sizeof(DTTOPTS_)) || opts->dwSize != sizeof(DTTOPTS_))) { ux_theme_unref(t); return (HRESULT)0x80004005u; }
    DWORD col = ux_rgb(0, 0, 0);
    if (opts && (opts->dwFlags & 0x0001u /* DTT_TEXTCOLOR */)) col = opts->crText;
    else ux_get_color(t->cls, part, state, 3803 /* TMT_TEXTCOLOR */, &col);
    UINT dtf = f;
    if (opts && (opts->dwFlags & 0x0200u /* DTT_CALCRECT */)) dtf |= 0x0400u /* DT_CALCRECT */;
    if ((dtf & 0x0400u) && !tt_mem_writable(r, sizeof(RECT))) { ux_theme_unref(t); return (HRESULT)0x80004003; }
    DWORD old_col = pSetTextColor(dc, col);
    int old_bk = pSetBkMode(dc, 1 /* TRANSPARENT */);
    if (s) pDrawTextW(dc, s, n, r, dtf);
    pSetBkMode(dc, old_bk);
    pSetTextColor(dc, old_col);
    ux_theme_unref(t);
    return 0;
}
static WINAPI HRESULT tt_DrawThemeText(HANDLE h, HDC dc, int part, int state, LPCWSTR s, int n, DWORD f, DWORD f2, const RECT *r)
{
    (void)f2;
    ux_theme *t = ux_theme_ref(h);
    if (!t) return E_HANDLE_;
    ux_theme_unref(t);
    if (!r || !tt_mem_readable(r, sizeof(RECT))) return (HRESULT)0x80004003;
    RECT copy = *r;
    return tt_DrawThemeTextEx(h, dc, part, state, s, n, f, &copy, nullptr);
}
static WINAPI HRESULT tt_GetThemeTextExtent(HANDLE h, HDC dc, int part, int state, LPCWSTR s, int n, DWORD f, const RECT *b, RECT *e)
{
    UXAPI("gdi32", GetObjectType, DWORD (WINAPI *)(UXOBJ));
    UXAPI("user32", DrawTextW, int (WINAPI *)(HDC, LPCWSTR, int, RECT *, UINT));
    (void)part; (void)state;
    ux_theme *t = ux_theme_ref(h);
    if (!t) return E_HANDLE_;
    if (!e || !tt_mem_writable(e, sizeof *e)) { ux_theme_unref(t); return (HRESULT)0x80004003; }
    RECT rc{ 0, 0, 0, 0 };
    if (b && (!tt_mem_readable(b, sizeof rc) || !tt_peek_copy(&rc, b, sizeof rc))) { ux_theme_unref(t); return (HRESULT)0x80004003; }
    if (!dc || !pGetObjectType(dc)) { ux_theme_unref(t); return E_INVALIDARG_; }
    if (s) pDrawTextW(dc, s, n, &rc, f | 0x0400u /* DT_CALCRECT */);
    HRESULT hr = tt_probe_poke_copy(e, &rc, sizeof rc) ? 0 : (HRESULT)0x80004003;
    ux_theme_unref(t);
    return hr;
}
static WINAPI HRESULT tt_GetThemeColor(HANDLE h, int part, int state, int prop, DWORD *c)
{
    if (!c || !tt_mem_writable(c, sizeof *c)) return (HRESULT)0x80004003; /* E_POINTER */
    ux_theme *t = ux_theme_ref(h);
    if (!t) return E_HANDLE_;
    DWORD val = 0;
    bool ok = ux_get_color(t->cls, part, state, prop, &val);
    ux_theme_unref(t);
    if (!ok) return (HRESULT)0x80070490; /* E_PROP_ID_UNSUPPORTED */
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), val) ? 0 : (HRESULT)0x80004003;
}
static WINAPI BOOL tt_IsThemeBackgroundPartiallyTransparent(HANDLE h, int part, int state)
{
    (void)state;
    ux_theme *t = ux_theme_ref(h);
    if (!t) { tt_set_last_error(0x80070006u /* E_HANDLE */); return FALSE; }
    bool transp = false;
    switch (t->cls) {
    case UX_BUTTON:
        transp = (part == 1 || part == 2 || part == 3 || part == 4);
        break;
    case UX_TAB:
        transp = (part >= 1 && part <= 8);
        break;
    case UX_TOOLTIP:
        transp = (part == 1 || part == 3 || part == 5);
        break;
    case UX_TRACKBAR:
        transp = (part >= 3 && part <= 8);
        break;
    case UX_TREEVIEW:
        transp = (part == 2 || part == 4);
        break;
    case UX_TOOLBAR:
        transp = (part >= 1 && part <= 4);
        break;
    case UX_MENU:
        transp = (part == 11 || part == 16);
        break;
    case UX_HEADER:
        transp = (part == 4 || part == 5 /* HP_HEADERDROPDOWN */);
        break;
    case UX_SCROLLBAR:
        transp = (part == 1 /* SBP_ARROWBTN */ || part == 10 /* SBP_SIZEBOX */);
        break;
    case UX_SPIN:
        transp = false;
        break;
    default:
        transp = false;
        break;
    }
    ux_theme_unref(t);
    return transp ? TRUE : FALSE;
}
/* DrawThemeParentBackground needs no theme: the parent (GetAncestor(GA_PARENT), never an owner) paints its
 * background into the DC through WM_ERASEBKGND and WM_PRINTCLIENT, offset to the child's position and clipped to
 * the rectangle. A top-level window has no parent to ask: nothing is drawn (S_OK). Controls call this from their own
 * WM_ERASEBKGND/WM_PRINTCLIENT: a call for a window already being drawn on this thread draws nothing, so a parent
 * that answers by asking the child again cannot recurse without end. */
struct dtpb_slot { HWND w; HDC dc; POINT org; UXOBJ clip; bool has_r, org_set; };
struct dtpb_state { dtpb_slot active[8]; int depth; };
static tt::FiberObj<dtpb_state> dtpb_tls;
static void dtpb_restore(void *)
{
    dtpb_state *st = dtpb_tls.peek();
    if (!st || st->depth <= 0) return;
    dtpb_slot s = st->active[--st->depth];
    UXAPI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", SetViewportOrgEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXOBJ));
    if (s.org_set) pSetViewportOrgEx(s.dc, s.org.x, s.org.y, nullptr);
    if (s.has_r) { pSelectClipRgn(s.dc, s.clip); if (s.clip) pDeleteObject(s.clip); }
}
static WINAPI HRESULT tt_DrawThemeParentBackground(HWND w, HDC dc, const RECT *r)
{
    UXAPI("user32", GetAncestor, HWND (WINAPI *)(HWND, UINT));
    UXAPI("user32", GetDesktopWindow, HWND (WINAPI *)(void));
    UXAPI("user32", GetClientRect, BOOL (WINAPI *)(HWND, RECT *));
    UXAPI("user32", MapWindowPoints, int (WINAPI *)(HWND, HWND, POINT *, UINT));
    UXAPI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    UXAPI("gdi32", CreateRectRgn, UXOBJ (WINAPI *)(int, int, int, int));
    UXAPI("gdi32", GetClipRgn, int (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", IntersectClipRect, int (WINAPI *)(HDC, int, int, int, int));
    UXAPI("gdi32", OffsetViewportOrgEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXOBJ));
    UXAPI("gdi32", GetObjectType, DWORD (WINAPI *)(UXOBJ));
    if (!ux_is_window(w)) return E_HANDLE_;
    if (!dc || !pGetObjectType(dc)) return E_INVALIDARG_;
    RECT r_copy{};
    if (r && (!tt_mem_readable(r, sizeof r_copy) || !tt_peek_copy(&r_copy, r, sizeof r_copy))) return (HRESULT)0x80004003; /* E_POINTER */
    HWND parent = pGetAncestor(w, 1 /* GA_PARENT */);
    if (!parent || parent == pGetDesktopWindow()) return 0;
    tt_undo_left();
    dtpb_state *st = dtpb_tls.get();
    if (!st) return (HRESULT)0x8007000E; /* E_OUTOFMEMORY */
    for (int i = 0; i < st->depth; i++) if (st->active[i].w == w) return 0;
    if (st->depth >= (int)(sizeof st->active / sizeof st->active[0])) return 0;
    dtpb_slot &slot = st->active[st->depth];
    slot = { w, dc, {}, nullptr, r != nullptr, false };
    tt::UnwindUndo on_unwind(nullptr, dtpb_restore);   /* an exception out of the parent's procedure */
    st->depth++;
    RECT rt;
    if (r) {
        rt = r_copy;
        slot.clip = pCreateRectRgn(0, 0, 1, 1);
        if (slot.clip && pGetClipRgn(dc, slot.clip) != 1) { pDeleteObject(slot.clip); slot.clip = nullptr; }
        pIntersectClipRect(dc, r_copy.left, r_copy.top, r_copy.right, r_copy.bottom);
    } else pGetClientRect(w, &rt);
    pMapWindowPoints(w, parent, (POINT *)&rt, 2);
    pOffsetViewportOrgEx(dc, -rt.left + (r ? r_copy.left : 0), -rt.top + (r ? r_copy.top : 0), &slot.org);
    slot.org_set = true;
    pSendMessageW(parent, 0x0014 /* WM_ERASEBKGND */, (WPARAM)dc, 0);
    pSendMessageW(parent, 0x0318 /* WM_PRINTCLIENT */, (WPARAM)dc, 4 /* PRF_CLIENT */);
    on_unwind.back();
    on_unwind.end();
    dtpb_restore(nullptr);
    return 0;
}
/* EnableThemeDialogTexture: per-window ETDT_* bitmask + TABP_BODY pattern brush cached for dialog WM_CTLCOLOR* */
static void ux_make_dlg_brush(DWORD mode, HANDLE *out_brush, HANDLE *out_bmp)
{
    *out_brush = nullptr;
    *out_bmp = nullptr;
    UXAPI("gdi32", CreateCompatibleDC, HDC (WINAPI *)(HDC));
    UXAPI("gdi32", CreateDIBSection, UXOBJ (WINAPI *)(HDC, const UXBMI *, UINT, void **, HANDLE, DWORD));
    UXAPI("gdi32", CreatePatternBrush, UXOBJ (WINAPI *)(UXOBJ));
    UXAPI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXOBJ));
    int w = 24, h = 20;   /* TABP_BODY TS_TRUE size (ux_part_base_size(UX_TAB, 10, TS_TRUE)) */
    HDC dc = pCreateCompatibleDC(nullptr);
    if (!dc) return;
    UXBMI bi = {};
    bi.size = 40; bi.w = w; bi.h = -h; bi.planes = 1; bi.bpp = 32;
    void *bits = nullptr;
    UXOBJ bmp = pCreateDIBSection(dc, &bi, 0, &bits, nullptr, 0);
    pDeleteDC(dc);
    if (!bmp || !bits) { if (bmp) pDeleteObject(bmp); return; }
    uint32_t col = (mode == 10u /* ETDT_ENABLEAEROWIZARDTAB */) ? 0xFFFFFFFFu : 0xFFFCFCFCu;
    uint32_t *px = (uint32_t *)bits;
    for (int i = 0; i < w * h; i++) px[i] = col;
    UXOBJ br = pCreatePatternBrush(bmp);
    if (!br) { pDeleteObject(bmp); return; }
    *out_brush = br;
    *out_bmp = bmp;
}
static void ux_free_dlg_brush(HANDLE br, HANDLE bmp)
{
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXOBJ));
    if (br) pDeleteObject(br);
    if (bmp) pDeleteObject(bmp);
}
static DWORD ux_dlg_brush_mode(DWORD flags)
{
    if (flags == 6u /* ETDT_ENABLETAB */) return 6u;
    if (flags == 10u /* ETDT_ENABLEAEROWIZARDTAB */) return 10u;
    return 0u;
}
static WINAPI HRESULT tt_EnableThemeDialogTexture(HWND w, DWORD f)
{
    if (!ux_is_window(w)) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return (f & 1u /* ETDT_DISABLE */) ? 0 : (HRESULT)0x80070578;
    }
    tt_window *win = tt_window_get(w);
    if (!win) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return (f & 1u /* ETDT_DISABLE */) ? 0 : (HRESULT)0x80070578;
    }
    if (!f || (f & ~0xFu /* ~ETDT_VALIDBITS */)) return 0;
    HANDLE stale_br = nullptr, stale_bmp = nullptr;
    HANDLE old_br = nullptr, old_bmp = nullptr, new_br = nullptr, new_bmp = nullptr;
    DWORD need_mode = 0;
    bool oom = false;
    {
        tt::SysvScopedLock l(ux_theme_lock);
        auto it = ux_dlg_textures.find(w);
        if (it != ux_dlg_textures.end() && it->second.win != win) {
            if (it->second.brush || it->second.bmp) {
                stale_br = it->second.brush;
                stale_bmp = it->second.bmp;
            }
            ux_dlg_textures.erase(it);
            it = ux_dlg_textures.end();
        }
        if (it == ux_dlg_textures.end()) {
            if (!tt::try_hash_insert_probe(ux_dlg_textures)) {
                oom = true;
            } else {
                it = ux_dlg_textures.emplace(w, ux_dlg_tex{ w, win, 0, false, 0, nullptr, nullptr }).first;
                ux_sync_hwnd_count_locked();
            }
        }
        if (!oom) {
            ux_dlg_tex *e = &it->second;
            if (f & 1u /* ETDT_DISABLE */) e->flags = 1u;
            else e->flags = (e->flags & ~1u) | f;
            if (e->active) {
                DWORD m = ux_dlg_brush_mode(e->flags);
                if (m != e->brush_mode) {
                    old_br = e->brush; old_bmp = e->bmp;
                    e->brush = nullptr; e->bmp = nullptr; e->brush_mode = 0;
                    need_mode = m;
                }
            }
        }
    }
    if (stale_br || stale_bmp) ux_free_dlg_brush(stale_br, stale_bmp);
    if (oom) return E_OUTOFMEMORY;
    if (old_br || old_bmp) ux_free_dlg_brush(old_br, old_bmp);
    if (need_mode) {
        ux_make_dlg_brush(need_mode, &new_br, &new_bmp);
        bool stored = false;
        {
            tt::SysvScopedLock l(ux_theme_lock);
            auto it = ux_dlg_textures.find(w);
            if (it != ux_dlg_textures.end() && it->second.win == win && it->second.active &&
                ux_dlg_brush_mode(it->second.flags) == need_mode && !it->second.brush) {
                it->second.brush = new_br; it->second.bmp = new_bmp; it->second.brush_mode = need_mode;
                stored = true;
            }
        }
        if (!stored) ux_free_dlg_brush(new_br, new_bmp);
    }
    return 0;
}
BOOL tt_ux_is_dialog_texture_enabled(HWND w)
{
    tt_window *win = w ? tt_window_get(w) : nullptr;
    if (!win) return FALSE;
    if (__atomic_load_n(&ux_hwnd_count, __ATOMIC_ACQUIRE) == 0) return FALSE;
    tt::SysvScopedLock l(ux_theme_lock);
    auto it = ux_dlg_textures.find(w);
    if (it != ux_dlg_textures.end() && it->second.win == win)
        return (it->second.flags && !(it->second.flags & 1u)) ? TRUE : FALSE;
    return FALSE;
}
static void ux_refresh_dlg_brush(HWND w, bool activate)
{
    tt_window *win = w ? tt_window_get(w) : nullptr;
    if (!win || !win->is_dialog) return;
    if (__atomic_load_n(&ux_hwnd_count, __ATOMIC_ACQUIRE) == 0) return;
    DWORD need_mode = 0;
    {
        tt::SysvScopedLock l(ux_theme_lock);
        auto it = ux_dlg_textures.find(w);
        if (it != ux_dlg_textures.end() && it->second.win == win) {
            ux_dlg_tex &e = it->second;
            if (activate) {
                DWORD m = ux_dlg_brush_mode(e.flags);
                if (m) {
                    e.active = true;
                    if (!e.brush || e.brush_mode != m) need_mode = m;
                }
            } else if (e.active) {
                need_mode = ux_dlg_brush_mode(e.flags);
            }
        }
    }
    if (!need_mode) return;
    HANDLE new_br = nullptr, new_bmp = nullptr, old_br = nullptr, old_bmp = nullptr;
    ux_make_dlg_brush(need_mode, &new_br, &new_bmp);
    {
        tt::SysvScopedLock l(ux_theme_lock);
        bool stored = false;
        auto it = ux_dlg_textures.find(w);
        if (it != ux_dlg_textures.end() && it->second.win == win && it->second.active &&
            ux_dlg_brush_mode(it->second.flags) == need_mode) {
            old_br = it->second.brush; old_bmp = it->second.bmp;
            it->second.brush = new_br; it->second.bmp = new_bmp; it->second.brush_mode = need_mode;
            stored = true;
        }
        if (!stored) { old_br = new_br; old_bmp = new_bmp; }
    }
    if (old_br || old_bmp) ux_free_dlg_brush(old_br, old_bmp);
}
void tt_ux_dialog_erase(HWND w) { ux_refresh_dlg_brush(w, true); }
void tt_ux_dialog_theme_changed(HWND w) { ux_refresh_dlg_brush(w, false); }
HANDLE tt_ux_dialog_ctlcolor(HWND dlg, UINT msg, HDC hdc, HWND child)
{
    (void)msg;
    tt_window *win = dlg ? tt_window_get(dlg) : nullptr;
    if (!win || !win->is_dialog) return nullptr;
    if (__atomic_load_n(&ux_hwnd_count, __ATOMIC_ACQUIRE) == 0) return nullptr;
    HANDLE br = nullptr;
    {
        tt::SysvScopedLock l(ux_theme_lock);
        auto it = ux_dlg_textures.find(dlg);
        if (it != ux_dlg_textures.end() && it->second.win == win) {
            if (it->second.active && ux_dlg_brush_mode(it->second.flags)) br = it->second.brush;
        }
    }
    if (!br) return nullptr;
    UXAPI("user32", MapWindowPoints, int (WINAPI *)(HWND, HWND, POINT *, UINT));
    UXAPI("user32", GetSysColor, DWORD (WINAPI *)(int));
    UXAPI("gdi32", SetBrushOrgEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    UXAPI("gdi32", SetBkMode, int (WINAPI *)(HDC, int));
    UXAPI("gdi32", SetBkColor, DWORD (WINAPI *)(HDC, DWORD));
    POINT pt = { 0, 0 };
    if (child && child != dlg) pMapWindowPoints(child, dlg, &pt, 1);
    pSetBrushOrgEx(hdc, -pt.x, -pt.y, nullptr);
    pSetBkMode(hdc, 1 /* TRANSPARENT */);
    pSetBkColor(hdc, pGetSysColor(15 /* COLOR_BTNFACE */));
    return br;
}

extern "C" {
void tt_user32_ui_ext_window_destroyed(HWND);
void tt_uxtheme_ext_window_destroyed(HWND);
void tt_dwmapi_ext_window_destroyed(HWND);
void tt_user32_more_window_destroyed(HWND);
void tt_dde_window_destroyed(HWND);
void tt_ui_satellites_window_destroyed(HWND);
void tt_msctf_window_destroyed(HWND);
void tt_comctl32_window_destroyed(HWND);
void tt_ddraw_window_destroyed(HWND);
void tt_p4_satellites_window_destroyed(HWND);
void tt_p2_launcher_ui_window_destroyed(HWND);
void tt_avicap32_window_destroyed(HWND);
void tt_atl_window_destroyed(HWND);
void tt_win32u_window_destroyed(HWND);
void tt_imm_hwnd_destroyed(HWND);
}

/* Called from user32_window.cpp::destroy_window() to release per-HWND resources cleanly off-lock */
extern "C" void tt_shell_window_destroyed(HWND h)
{
    if (!h) return;
    if (__builtin_expect(__atomic_load_n(&appbar_count, __ATOMIC_ACQUIRE) != 0, 0)) {
        std::vector<std::pair<HWND, UINT>> appbar_notify;
        {
            tt::SysvScopedLock l(appbar_lock);
            for (auto it = appbar_list.begin(); it != appbar_list.end(); ++it) {
                if (it->hWnd == h) {
                    bool was_pos = it->positioned;
                    appbar_list.erase(it);
                    __atomic_store_n(&appbar_count, (uint32_t)appbar_list.size(), __ATOMIC_RELEASE);
                    if (was_pos) {
                        appbar_update_work_locked(0, 0);
                        if (tt::try_vec_grow(appbar_notify, appbar_list.size())) {
                            for (const auto &e : appbar_list)
                                if (e.positioned) appbar_notify.push_back({ e.hWnd, e.cb_msg });
                        }
                    }
                    break;
                }
            }
        }
        appbar_notify_list(appbar_notify);
    }
    if (__builtin_expect(__atomic_load_n(&shcn_count, __ATOMIC_ACQUIRE) != 0, 0)) {
        tt::SysvScopedLock l(shcn_lock);
        auto it = shcn_by_hwnd.find(h);
        if (it != shcn_by_hwnd.end()) {
            for (const shcn_reg &r : it->second) shcn_id_hwnd.erase(r.id);
            shcn_by_hwnd.erase(it);
            __atomic_store_n(&shcn_count, (uint32_t)shcn_id_hwnd.size(), __ATOMIC_RELEASE);
        }
    }
    if (__builtin_expect(__atomic_load_n(&ux_hwnd_count, __ATOMIC_ACQUIRE) != 0, 0)) {
        HANDLE dead_br = nullptr, dead_bmp = nullptr;
        {
            tt::SysvScopedLock l(ux_theme_lock);
            ux_win_themes.erase(h);
            ux_subapp_wins.erase(h);
            auto it = ux_dlg_textures.find(h);
            if (it != ux_dlg_textures.end()) {
                dead_br = it->second.brush;
                dead_bmp = it->second.bmp;
                ux_dlg_textures.erase(it);
            }
            ux_sync_hwnd_count_locked();
        }
        if (dead_br || dead_bmp) ux_free_dlg_brush(dead_br, dead_bmp);
    }
    if (__builtin_expect(__atomic_load_n(&win_prop_count, __ATOMIC_ACQUIRE) != 0, 0)) {
        PropStoreBox *dead_store = nullptr;
        {
            tt::SysvScopedLock l(win_prop_lock);
            auto it = win_prop_stores.find(h);
            if (it != win_prop_stores.end()) {
                dead_store = it->second.store;
                win_prop_stores.erase(it);
                __atomic_store_n(&win_prop_count, (uint32_t)win_prop_stores.size(), __ATOMIC_RELEASE);
            }
        }
        if (dead_store) dead_store->unpin();
    }
    if (__builtin_expect(__atomic_load_n(&anim_live_count, __ATOMIC_ACQUIRE) != 0, 0)) {
        std::vector<paint_anim *> dead_anims;
        {
            tt::SysvScopedLock l(anim_lock);
            auto it = anim_by_hwnd.find(h);
            if (it != anim_by_hwnd.end()) {
                dead_anims.swap(it->second);
                for (paint_anim *a : dead_anims) anim_to_hwnd.erase(a);
                anim_by_hwnd.erase(it);
                __atomic_store_n(&anim_live_count, (uint32_t)anim_to_hwnd.size(), __ATOMIC_RELEASE);
            }
        }
        for (paint_anim *a : dead_anims) paint_anim_unref(a);
    }

    /* Wave 1344: purge recycled-HWND side maps across all UI/COM modules. */
    tt_user32_ui_ext_window_destroyed(h);
    tt_uxtheme_ext_window_destroyed(h);
    tt_dwmapi_ext_window_destroyed(h);
    tt_user32_more_window_destroyed(h);
    tt_dde_window_destroyed(h);
    tt_ui_satellites_window_destroyed(h);
    tt_msctf_window_destroyed(h);
    tt_comctl32_window_destroyed(h);
    tt_ddraw_window_destroyed(h);
    tt_win32u_window_destroyed(h);
    tt_imm_hwnd_destroyed(h);
    tt_p4_satellites_window_destroyed(h);
    tt_p2_launcher_ui_window_destroyed(h);
    tt_avicap32_window_destroyed(h);
    tt_atl_window_destroyed(h);
}
static WINAPI HANDLE tt_GetWindowTheme(HWND w)
{
    tt_window *win = w ? tt_window_get(w) : nullptr;
    if (!win) {
        if (w && tt_xwin_owner(w, nullptr)) return nullptr;
        tt_set_last_error(0x80070006u /* E_HANDLE */);
        return nullptr;
    }
    if (__atomic_load_n(&ux_hwnd_count, __ATOMIC_ACQUIRE) == 0) return nullptr;
    tt::SysvScopedLock l(ux_theme_lock);
    auto it = ux_win_themes.find(w);
    if (it == ux_win_themes.end()) return nullptr;
    if (it->second.win != win) {
        ux_win_themes.erase(it);
        ux_sync_hwnd_count_locked();
        return nullptr;
    }
    return (HANDLE)it->second.theme;
}
static WINAPI BOOL tt_IsCompositionActive(void) { return TRUE; }
static WINAPI HRESULT tt_GetCurrentThemeName(LPWSTR name, int nn, LPWSTR color, int nc, LPWSTR size, int ns)
{
    auto copy_w = [](LPWSTR dst, int cap, const WCHAR *src) -> bool {
        if (!dst || cap == 0) return true;
        if (cap < 0) return false;
        size_t len = tt_wcslen(src);
        if (len + 1 > (size_t)cap) { dst[0] = 0; return false; }
        memcpy(dst, src, (len + 1) * sizeof(WCHAR));
        return true;
    };
    static const WCHAR *const k_name = (const WCHAR *)u"C:\\Windows\\resources\\Themes\\Aero\\Aero.msstyles";
    static const WCHAR *const k_color = (const WCHAR *)u"NormalColor";
    static const WCHAR *const k_size = (const WCHAR *)u"NormalSize";
    if (!copy_w(name, nn, k_name) || !copy_w(color, nc, k_color) || !copy_w(size, ns, k_size))
        return (HRESULT)0x8007007A;   /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
    return 0;
}
/* hit-testing of caption buttons DWM draws in an extended frame: validates out pointer and window/message */
static WINAPI BOOL tt_DwmDefWindowProc(HWND h, UINT m, WPARAM w, LPARAM l, LRESULT *r)
{
    (void)w; (void)l;
    if (!r || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(r), nullptr)) return FALSE;
    if (!h) return FALSE;
    if (m == 0x0084u /* WM_NCHITTEST */ || m == 0x00A0u /* WM_NCMOUSEMOVE */ ||
        m == 0x00A1u /* WM_NCLBUTTONDOWN */ || m == 0x00A2u /* WM_NCLBUTTONUP */ ||
        m == 0x02A2u /* WM_NCMOUSELEAVE */) {
        return FALSE; /* no server-side DWM caption buttons on Wayland; caller falls back to DefWindowProc */
    }
    return FALSE;
}

/* ------------------------------------------------------------------ accessibility (oleacc & uiautomationcore) */

/* COM interfaces invoked on caller-supplied objects must have external linkage (CLAUDE.md) */
struct AccVar_ {
    USHORT vt, r1, r2, r3;
    union {
        LONG lVal;
        alignas(8) uint64_t u64;
        void *pdispVal;
        WCHAR *bstrVal;
        struct { void *pvRecord; void *pRecInfo; } brecord;
    };
};
static_assert(sizeof(AccVar_) == (TT_64 ? 24 : 16), "AccVar_ size");
static_assert(offsetof(AccVar_, u64) == 8, "AccVar_ union offset");

struct IDispatch_acc : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT iTInfo, DWORD lcid, void **ppTInfo) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(const GUID *riid, WCHAR **rgszNames, UINT cNames, DWORD lcid, LONG *rgDispId) = 0;
    virtual HRESULT WINAPI Invoke(LONG dispIdMember, const GUID *riid, DWORD lcid, WORD wFlags, void *pDispParams, AccVar_ *pVarResult, void *pExcepInfo, UINT *puArgErr) = 0;
};

struct IAccessible_acc : IDispatch_acc {
    virtual HRESULT WINAPI get_accParent(IDispatch_acc **ppdispParent) = 0;
    virtual HRESULT WINAPI get_accChildCount(LONG *pcountChildren) = 0;
    virtual HRESULT WINAPI get_accChild(AccVar_ varChildID, IDispatch_acc **ppdispChild) = 0;
    virtual HRESULT WINAPI get_accName(AccVar_ varID, WCHAR **pszName) = 0;
    virtual HRESULT WINAPI get_accValue(AccVar_ varID, WCHAR **pszValue) = 0;
    virtual HRESULT WINAPI get_accDescription(AccVar_ varID, WCHAR **pszDescription) = 0;
    virtual HRESULT WINAPI get_accRole(AccVar_ varID, AccVar_ *pvarRole) = 0;
    virtual HRESULT WINAPI get_accState(AccVar_ varID, AccVar_ *pvarState) = 0;
    virtual HRESULT WINAPI get_accHelp(AccVar_ varID, WCHAR **pszHelp) = 0;
    virtual HRESULT WINAPI get_accHelpTopic(WCHAR **pszHelpFile, AccVar_ varID, LONG *pidTopic) = 0;
    virtual HRESULT WINAPI get_accKeyboardShortcut(AccVar_ varID, WCHAR **pszKeyboardShortcut) = 0;
    virtual HRESULT WINAPI get_accFocus(AccVar_ *pvarID) = 0;
    virtual HRESULT WINAPI get_accSelection(AccVar_ *pvarID) = 0;
    virtual HRESULT WINAPI get_accDefaultAction(AccVar_ varID, WCHAR **pszDefaultAction) = 0;
    virtual HRESULT WINAPI accSelect(LONG flagsSelect, AccVar_ varID) = 0;
    virtual HRESULT WINAPI accLocation(LONG *pxLeft, LONG *pyTop, LONG *pcxWidth, LONG *pcyHeight, AccVar_ varID) = 0;
    virtual HRESULT WINAPI accNavigate(LONG navDir, AccVar_ varStart, AccVar_ *pvarEnd) = 0;
    virtual HRESULT WINAPI accHitTest(LONG xLeft, LONG yTop, AccVar_ *pvarID) = 0;
    virtual HRESULT WINAPI accDoDefaultAction(AccVar_ varID) = 0;
    virtual HRESULT WINAPI put_accName(AccVar_ varID, WCHAR *pszName) = 0;
    virtual HRESULT WINAPI put_accValue(AccVar_ varID, WCHAR *pszValue) = 0;
};

struct IOleWindow_acc : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
};

struct IServiceProvider_acc : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) = 0;
};

struct IStream_acc : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) = 0;
    virtual HRESULT WINAPI SetSize(uint64_t libNewSize) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_acc *pstm, uint64_t cb, uint64_t *pcbRead, uint64_t *pcbWritten) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(uint64_t libOffset, uint64_t cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI UnlockRegion(uint64_t libOffset, uint64_t cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI Stat(void *pstatstg, DWORD grfStatFlag) = 0;
    virtual HRESULT WINAPI Clone(IStream_acc **ppstm) = 0;
};

struct IEnumVARIANT_acc : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, AccVar_ *rgVar, ULONG *pCeltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_acc **ppEnum) = 0;
};

static WINAPI HRESULT tt_AccessibleObjectFromWindow(HWND hwnd, DWORD dwId, const GUID *riid, void **ppvObject);

namespace {

TT_GUID(IID_IDispatch_acc, 0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumVARIANT_acc, 0x00020404, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAccessible_acc, 0x618736E0, 0x3C3D, 0x11CF, 0x81, 0x0C, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
TT_GUID(IID_IOleWindow_acc, 0x00000114, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IServiceProvider_acc, 0x6D5140C1, 0x7436, 0x11CE, 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA);
TT_GUID(IIS_IsOleaccProxy_acc, 0x902697FA, 0x80E4, 0x4560, 0x80, 0x2A, 0xA1, 0x3F, 0x22, 0xA6, 0x47, 0x09);
TT_GUID(SID_AccFromDAWrapper_acc, 0x33F139EE, 0xE509, 0x47F7, 0xBF, 0x39, 0x83, 0x76, 0x44, 0xF7, 0x45, 0x76);

constexpr HRESULT DISP_E_MEMBERNOTFOUND_ = (HRESULT)0x80020003;
constexpr LONG OBJID_WINDOW_ = 0;
constexpr LONG OBJID_TITLEBAR_ = (LONG)0xFFFFFFFE;
constexpr LONG OBJID_MENU_ = (LONG)0xFFFFFFFD;
constexpr LONG OBJID_CLIENT_ = (LONG)0xFFFFFFFC;
constexpr LONG OBJID_VSCROLL_ = (LONG)0xFFFFFFFB;
constexpr LONG OBJID_HSCROLL_ = (LONG)0xFFFFFFFA;
constexpr LONG OBJID_CURSOR_ = (LONG)0xFFFFFFF7;
constexpr LONG OBJID_QUERYCLASSNAMEIDX_ = (LONG)0xFFFFFFF4;
constexpr LONG CHILDID_SELF_ = 0;

struct AccTextEntry { const char *a; const char16_t *w; };
#define ACC_T(s) { s, u##s }

static const AccTextEntry k_role_unknown = ACC_T("unknown object");

static const AccTextEntry k_role_texts[64] = {
    ACC_T("title bar"),               /* 1  ROLE_SYSTEM_TITLEBAR */
    ACC_T("menu bar"),                /* 2  ROLE_SYSTEM_MENUBAR */
    ACC_T("scroll bar"),              /* 3  ROLE_SYSTEM_SCROLLBAR */
    ACC_T("grip"),                    /* 4  ROLE_SYSTEM_GRIP */
    ACC_T("sound"),                   /* 5  ROLE_SYSTEM_SOUND */
    ACC_T("cursor"),                  /* 6  ROLE_SYSTEM_CURSOR */
    ACC_T("caret"),                   /* 7  ROLE_SYSTEM_CARET */
    ACC_T("alert"),                   /* 8  ROLE_SYSTEM_ALERT */
    ACC_T("window"),                  /* 9  ROLE_SYSTEM_WINDOW */
    ACC_T("client"),                  /* 10 ROLE_SYSTEM_CLIENT */
    ACC_T("popup menu"),              /* 11 ROLE_SYSTEM_MENUPOPUP */
    ACC_T("menu item"),               /* 12 ROLE_SYSTEM_MENUITEM */
    ACC_T("tool tip"),                /* 13 ROLE_SYSTEM_TOOLTIP */
    ACC_T("application"),             /* 14 ROLE_SYSTEM_APPLICATION */
    ACC_T("document"),                /* 15 ROLE_SYSTEM_DOCUMENT */
    ACC_T("pane"),                    /* 16 ROLE_SYSTEM_PANE */
    ACC_T("chart"),                   /* 17 ROLE_SYSTEM_CHART */
    ACC_T("dialog"),                  /* 18 ROLE_SYSTEM_DIALOG */
    ACC_T("border"),                  /* 19 ROLE_SYSTEM_BORDER */
    ACC_T("grouping"),                /* 20 ROLE_SYSTEM_GROUPING */
    ACC_T("separator"),               /* 21 ROLE_SYSTEM_SEPARATOR */
    ACC_T("tool bar"),                /* 22 ROLE_SYSTEM_TOOLBAR */
    ACC_T("status bar"),              /* 23 ROLE_SYSTEM_STATUSBAR */
    ACC_T("table"),                   /* 24 ROLE_SYSTEM_TABLE */
    ACC_T("column header"),           /* 25 ROLE_SYSTEM_COLUMNHEADER */
    ACC_T("row header"),              /* 26 ROLE_SYSTEM_ROWHEADER */
    ACC_T("column"),                  /* 27 ROLE_SYSTEM_COLUMN */
    ACC_T("row"),                     /* 28 ROLE_SYSTEM_ROW */
    ACC_T("cell"),                    /* 29 ROLE_SYSTEM_CELL */
    ACC_T("link"),                    /* 30 ROLE_SYSTEM_LINK */
    ACC_T("help balloon"),            /* 31 ROLE_SYSTEM_HELPBALLOON */
    ACC_T("character"),               /* 32 ROLE_SYSTEM_CHARACTER */
    ACC_T("list"),                    /* 33 ROLE_SYSTEM_LIST */
    ACC_T("list item"),               /* 34 ROLE_SYSTEM_LISTITEM */
    ACC_T("outline"),                 /* 35 ROLE_SYSTEM_OUTLINE */
    ACC_T("outline item"),            /* 36 ROLE_SYSTEM_OUTLINEITEM */
    ACC_T("page tab"),                /* 37 ROLE_SYSTEM_PAGETAB */
    ACC_T("property page"),           /* 38 ROLE_SYSTEM_PROPERTYPAGE */
    ACC_T("indicator"),               /* 39 ROLE_SYSTEM_INDICATOR */
    ACC_T("graphic"),                 /* 40 ROLE_SYSTEM_GRAPHIC */
    ACC_T("text"),                    /* 41 ROLE_SYSTEM_STATICTEXT */
    ACC_T("editable text"),           /* 42 ROLE_SYSTEM_TEXT */
    ACC_T("push button"),             /* 43 ROLE_SYSTEM_PUSHBUTTON */
    ACC_T("check box"),               /* 44 ROLE_SYSTEM_CHECKBUTTON */
    ACC_T("radio button"),            /* 45 ROLE_SYSTEM_RADIOBUTTON */
    ACC_T("combo box"),               /* 46 ROLE_SYSTEM_COMBOBOX */
    ACC_T("drop down"),               /* 47 ROLE_SYSTEM_DROPLIST */
    ACC_T("progress bar"),            /* 48 ROLE_SYSTEM_PROGRESSBAR */
    ACC_T("dial"),                    /* 49 ROLE_SYSTEM_DIAL */
    ACC_T("hot key field"),           /* 50 ROLE_SYSTEM_HOTKEYFIELD */
    ACC_T("slider"),                  /* 51 ROLE_SYSTEM_SLIDER */
    ACC_T("spin box"),                /* 52 ROLE_SYSTEM_SPINBUTTON */
    ACC_T("diagram"),                 /* 53 ROLE_SYSTEM_DIAGRAM */
    ACC_T("animation"),               /* 54 ROLE_SYSTEM_ANIMATION */
    ACC_T("equation"),                /* 55 ROLE_SYSTEM_EQUATION */
    ACC_T("drop down button"),        /* 56 ROLE_SYSTEM_BUTTONDROPDOWN */
    ACC_T("menu button"),             /* 57 ROLE_SYSTEM_BUTTONMENU */
    ACC_T("grid drop down button"),   /* 58 ROLE_SYSTEM_BUTTONDROPDOWNGRID */
    ACC_T("white space"),             /* 59 ROLE_SYSTEM_WHITESPACE */
    ACC_T("page tab list"),           /* 60 ROLE_SYSTEM_PAGETABLIST */
    ACC_T("clock"),                   /* 61 ROLE_SYSTEM_CLOCK */
    ACC_T("split button"),            /* 62 ROLE_SYSTEM_SPLITBUTTON */
    ACC_T("IP address"),              /* 63 ROLE_SYSTEM_IPADDRESS */
    ACC_T("outline button"),          /* 64 ROLE_SYSTEM_OUTLINEBUTTON */
};

static const AccTextEntry k_state_normal = ACC_T("normal");

static const AccTextEntry k_state_texts[31] = {
    ACC_T("unavailable"),             /* 0x00000001 */
    ACC_T("selected"),                /* 0x00000002 */
    ACC_T("focused"),                 /* 0x00000004 */
    ACC_T("pressed"),                 /* 0x00000008 */
    ACC_T("checked"),                 /* 0x00000010 */
    ACC_T("mixed"),                   /* 0x00000020 */
    ACC_T("read only"),               /* 0x00000040 */
    ACC_T("hot tracked"),             /* 0x00000080 */
    ACC_T("default"),                 /* 0x00000100 */
    ACC_T("expanded"),                /* 0x00000200 */
    ACC_T("collapsed"),               /* 0x00000400 */
    ACC_T("busy"),                    /* 0x00000800 */
    ACC_T("floating"),                /* 0x00001000 */
    ACC_T("marqueed"),                /* 0x00002000 */
    ACC_T("animated"),                /* 0x00004000 */
    ACC_T("invisible"),               /* 0x00008000 */
    ACC_T("offscreen"),               /* 0x00010000 */
    ACC_T("sizable"),                 /* 0x00020000 */
    ACC_T("movable"),                 /* 0x00040000 */
    ACC_T("self voicing"),            /* 0x00080000 */
    ACC_T("focusable"),               /* 0x00100000 */
    ACC_T("selectable"),              /* 0x00200000 */
    ACC_T("linked"),                  /* 0x00400000 */
    ACC_T("traversed"),               /* 0x00800000 */
    ACC_T("multiple selectable"),     /* 0x01000000 */
    ACC_T("extended selectable"),     /* 0x02000000 */
    ACC_T("alert low"),               /* 0x04000000 */
    ACC_T("alert medium"),            /* 0x08000000 */
    ACC_T("alert high"),              /* 0x10000000 */
    ACC_T("protected"),               /* 0x20000000 */
    ACC_T("has popup"),               /* 0x40000000 */
};
#undef ACC_T

UINT copy_ascii_to_a(const char *src, LPSTR buf, UINT cch)
{
    UINT len = (UINT)strlen(src);
    if (!buf) return len;
    if (cch == 0) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    /* Windows GetRoleTextA/GetStateTextA converts via a half-size wide buffer, failing on short buffers <= 3 */
    if (cch <= 3 && len >= cch) {
        if (tt_mem_writable(buf, 1)) buf[0] = 0;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    UINT n = len < (cch - 1) ? len : (cch - 1);
    if (!tt_mem_writable(buf, (size_t)n + 1)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (n > 0) memcpy(buf, src, n);
    buf[n] = 0;
    return n;
}

UINT copy_entry_to_w(const AccTextEntry &e, LPWSTR buf, UINT cch)
{
    UINT len = (UINT)strlen(e.a);
    if (!buf) return len;
    if (cch == 0) {
        /* Windows LoadStringW(..., 0) convention: store a const WCHAR* pointer into *buf and return length. */
        if (!tt_mem_writable(buf, sizeof(const WCHAR *))) return 0;
        const WCHAR *p = reinterpret_cast<const WCHAR *>(e.w);
        memcpy(buf, &p, sizeof p);
        return len;
    }
    UINT n = len < (cch - 1) ? len : (cch - 1);
    if (!tt_mem_writable(buf, ((size_t)n + 1) * sizeof(WCHAR))) return 0;
    if (n > 0) memcpy(buf, e.w, n * sizeof(WCHAR));
    buf[n] = 0;
    return n;
}

const AccTextEntry *state_entry_for_bit(DWORD bit)
{
    if (bit == 0) return &k_state_normal;
    if (bit & 0x80000000u) return nullptr;
    return &k_state_texts[31 - __builtin_clz(bit)];
}

/* LresultFromObject / ObjectFromLresult: marshalled OBJREF bytes (cross-process via per-user dir,
 * with in-process fallback when runtime dir is unavailable). */
pthread_mutex_t acc_lres_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<LRESULT, tt::TryBuf> acc_lres_table;
uint32_t acc_lres_next = 0;

std::string acc_lres_dir()
{
    const char *rt = getenv("XDG_RUNTIME_DIR");
    if (rt && rt[0] == '/' && tt_safe_parent_dir(rt)) {
        std::string d = std::string(rt) + "/titania-oleacc-" + std::to_string((unsigned long)getuid());
        if (tt_private_dir(d.c_str())) return d;
    }
    std::string b(4096, '\0');
    return tt_tmp_private_dir("titania-oleacc", b.data(), b.size()) ? std::string(b.c_str()) : std::string();
}

std::string acc_lres_file_path(const std::string &dir, uint32_t tok)
{
    char buf[64];
    snprintf(buf, sizeof buf, "/lres-%08x.bin", (unsigned)tok);
    return dir + buf;
}

std::vector<HWND> acc_direct_children(HWND parent)
{
    std::vector<HWND> out;
    typedef HWND (WINAPI *gw_t)(HWND, UINT);
    static void *slot_;
    auto pGw = (gw_t)tt_cached_builtin(&slot_, "user32", "GetWindow");
    if (!pGw || !parent) return out;
    for (HWND c = pGw(parent, 5 /* GW_CHILD */); c; c = pGw(c, 2 /* GW_HWNDNEXT */)) {
        if (!tt::try_vec_grow(out, out.size() + 1)) break;
        out.push_back(c);
    }
    return out;
}

bool acc_class_name_ieq(const WCHAR *cls, int n, const char *lit)
{
    size_t i = 0;
    for (; lit[i] && i < (size_t)n; i++) {
        WCHAR c = cls[i];
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + ('a' - 'A'));
        if (c != (WCHAR)(unsigned char)lit[i]) return false;
    }
    return lit[i] == 0 && i == (size_t)n;
}

int acc_get_class_name(HWND hwnd, WCHAR *cls, int cap)
{
    typedef int (WINAPI *gcn_t)(HWND, WCHAR *, int);
    static void *slot_;
    auto pGcn = (gcn_t)tt_cached_builtin(&slot_, "user32", "GetClassNameW");
    return (pGcn && hwnd) ? pGcn(hwnd, cls, cap) : 0;
}

bool acc_is_class(HWND hwnd, const char *lit)
{
    WCHAR cls[64] = {};
    int n = acc_get_class_name(hwnd, cls, 64);
    return n > 0 && acc_class_name_ieq(cls, n, lit);
}

bool acc_is_accel_control(HWND hwnd)
{
    WCHAR cls[64] = {};
    int n = acc_get_class_name(hwnd, cls, 64);
    return n > 0 && (acc_class_name_ieq(cls, n, "static") || acc_class_name_ieq(cls, n, "button"));
}

/* Walk GW_HWNDPREV siblings for a preceding STATIC label (Win11 MSAA Edit label association). */
HWND acc_find_preceding_label(HWND hwnd, bool require_visible)
{
    typedef HWND (WINAPI *gw_t)(HWND, UINT);
    typedef LONG (WINAPI *gwl_t)(HWND, int);
    static void *s1_, *s2_;
    auto pGw = (gw_t)tt_cached_builtin(&s1_, "user32", "GetWindow");
    auto pGwl = (gwl_t)tt_cached_builtin(&s2_, "user32", "GetWindowLongW");
    if (!pGw || !hwnd) return nullptr;
    for (HWND cur = pGw(hwnd, 3 /* GW_HWNDPREV */); cur; cur = pGw(cur, 3 /* GW_HWNDPREV */)) {
        if (!acc_is_class(cur, "static")) continue;
        if (require_visible && pGwl && !(pGwl(cur, -16 /* GWL_STYLE */) & 0x10000000 /* WS_VISIBLE */))
            continue;
        return cur;
    }
    return nullptr;
}

void acc_parse_accel(const WCHAR *src, int len, std::vector<WCHAR> *stripped, WCHAR *accel_out)
{
    if (accel_out) *accel_out = 0;
    if (stripped) stripped->clear();
    bool found = false;
    for (int i = 0; i < len; i++) {
        if (!found && src[i] == '&' && i + 1 < len) {
            if (src[i + 1] == '&') {
                if (stripped) stripped->push_back('&');
                i++;
                continue;
            }
            found = true;
            if (accel_out) *accel_out = src[i + 1];
            continue;
        }
        if (stripped) stripped->push_back(src[i]);
    }
}

void acc_var_clear(AccVar_ *v) { if (v) tt_VariantClear((VARIANT *)v); }

class StdAccessible;
struct AccOleWindowTearOff final : IOleWindow_acc {
    StdAccessible *owner;
    explicit AccOleWindowTearOff(StdAccessible *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetWindow(HWND *phwnd) override;
    HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL_; }
};

struct AccEnumVariantTearOff final : IEnumVARIANT_acc {
    StdAccessible *owner;
    explicit AccEnumVariantTearOff(StdAccessible *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Next(ULONG celt, AccVar_ *rgVar, ULONG *pCeltFetched) override;
    HRESULT WINAPI Skip(ULONG celt) override;
    HRESULT WINAPI Reset() override;
    HRESULT WINAPI Clone(IEnumVARIANT_acc **ppEnum) override;
};

struct AccServiceProviderTearOff final : IServiceProvider_acc {
    StdAccessible *owner;
    explicit AccServiceProviderTearOff(StdAccessible *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) override;
};

class StdAccessible final : public IAccessible_acc {
    LONG refs_ = 1;
    HWND hwnd_;
    LONG objid_;
    ULONG enum_idx_ = 0;
    AccOleWindowTearOff ole_win_{ this };
    AccEnumVariantTearOff enum_var_{ this };
    AccServiceProviderTearOff svc_prov_{ this };

    static __attribute__((noinline)) bool is_self(const AccVar_ &v)
    {
        AccVar_ cur = v;
        if (cur.vt == (VT_VARIANT | 0x4000 /* VT_BYREF */)) {
            if (!cur.pdispVal || !tt_peek_copy(&cur, cur.pdispVal, sizeof(cur))) return false;
            if (cur.vt == (VT_VARIANT | 0x4000)) return false;
        }
        if (cur.vt == (VT_I4 | 0x4000 /* VT_BYREF */)) {
            LONG lv = -1;
            return cur.pdispVal && tt_peek_copy(&lv, cur.pdispVal, sizeof(lv)) && lv == CHILDID_SELF_;
        }
        return cur.vt == VT_I4 && cur.lVal == CHILDID_SELF_;
    }

public:
    StdAccessible(HWND h, LONG id) : hwnd_(h), objid_(id) {}
    HWND hwnd() const { return hwnd_; }
    LONG objid() const { return objid_; }
    ULONG &enum_idx() { return enum_idx_; }

    HRESULT WINAPI __attribute__((noinline)) TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG_;
        void *res = nullptr;
        if (g == IID_IUnknown || g == IID_IDispatch_acc || g == IID_IAccessible_acc)
            res = static_cast<IAccessible_acc *>(this);
        else if (g == IID_IOleWindow_acc)
            res = static_cast<IOleWindow_acc *>(&ole_win_);
        else if (g == IID_IEnumVARIANT_acc)
            res = static_cast<IEnumVARIANT_acc *>(&enum_var_);
        else if (g == IID_IServiceProvider_acc)
            res = static_cast<IServiceProvider_acc *>(&svc_prov_);
        else
            return E_NOINTERFACE;
        return tt::com_publish(out, res, this);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    /* IDispatch */
    static bool acc_disp_ieq(const WCHAR *a, const char *b)
    {
        size_t i = 0;
        for (; b[i]; i++) {
            if (!tt_mem_readable(a + i, sizeof(WCHAR))) return false;
            WCHAR c = a[i];
            if (!c) return false;
            if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + ('a' - 'A'));
            char d = (b[i] >= 'A' && b[i] <= 'Z') ? (char)(b[i] + ('a' - 'A')) : b[i];
            if (c != (WCHAR)(unsigned char)d) return false;
        }
        return tt_mem_readable(a + i, sizeof(WCHAR)) && a[i] == 0;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) override
    {
        if (!pctinfo || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pctinfo), 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT iTInfo, DWORD, void **ppTInfo) override
    {
        if (!tt::com_clear(ppTInfo)) return E_POINTER;
        return iTInfo == 0 ? (HRESULT)0x8002000B /* DISP_E_BADINDEX */ : (HRESULT)0x8002000B;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID *riid, WCHAR **rgszNames, UINT cNames, DWORD, LONG *rgDispId) override
    {
        static const GUID kNull = {};
        if (riid && (!tt_mem_readable(riid, sizeof(GUID)) || memcmp(riid, &kNull, sizeof(GUID)) != 0))
            return (HRESULT)0x80020001; /* DISP_E_UNKNOWNINTERFACE */
        if (cNames == 0) return S_OK;
        size_t nb = 0, ib = 0;
        if (!tt::checked_mul((size_t)cNames, sizeof(WCHAR *), &nb) ||
            !tt::checked_mul((size_t)cNames, sizeof(LONG), &ib) ||
            !rgszNames || !tt_mem_readable(rgszNames, nb) || !rgDispId || !tt_mem_writable(rgDispId, ib))
            return E_POINTER;
        for (UINT i = 0; i < cNames; i++) {
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rgDispId + i), (uint32_t)-1)) return E_POINTER;
        }
        static const struct { const char *name; LONG id; } kMap[] = {
            { "accParent", -5000 }, { "accChildCount", -5001 }, { "accChild", -5002 },
            { "accName", -5003 }, { "accValue", -5004 }, { "accDescription", -5005 },
            { "accRole", -5006 }, { "accState", -5007 }, { "accHelp", -5008 },
            { "accKeyboardShortcut", -5010 }, { "accFocus", -5011 }, { "accSelection", -5012 },
            { "accDefaultAction", -5013 }, { "accSelect", -5014 }, { "accLocation", -5015 },
            { "accNavigate", -5016 }, { "accHitTest", -5017 }, { "accDoDefaultAction", -5018 },
        };
        void *n0_raw = nullptr;
        if (!tt_peek_ptr(rgszNames, &n0_raw) || !n0_raw) return (HRESULT)0x80020006 /* DISP_E_UNKNOWNNAME */;
        const WCHAR *n0 = static_cast<const WCHAR *>(n0_raw);
        for (const auto &e : kMap) {
            if (acc_disp_ieq(n0, e.name)) {
                if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(rgDispId), (uint32_t)e.id)) return E_POINTER;
                return cNames == 1 ? S_OK : (HRESULT)0x80020006;
            }
        }
        return (HRESULT)0x80020006 /* DISP_E_UNKNOWNNAME */;
    }
    HRESULT WINAPI Invoke(LONG dispIdMember, const GUID *riid, DWORD, WORD wFlags, void *pDispParams, AccVar_ *pVarResult, void *, UINT *) override
    {
        static const GUID kNull = {};
        if (riid && (!tt_mem_readable(riid, sizeof(GUID)) || memcmp(riid, &kNull, sizeof(GUID)) != 0))
            return (HRESULT)0x80020001;
        if (pVarResult) {
            AccVar_ z{};
            if (!tt_probe_poke_copy(pVarResult, &z, sizeof(z))) return E_POINTER;
        }
        AccVar_ self{};
        self.vt = VT_I4;
        self.lVal = CHILDID_SELF_;
        struct AccDispParams_ { AccVar_ *rgvarg; LONG *rgdispidNamedArgs; UINT cArgs; UINT cNamedArgs; };
        AccDispParams_ dp{};
        bool have_dp = false;
        if (pDispParams && tt_peek_copy(&dp, pDispParams, sizeof(dp))) {
            have_dp = true;
            if (!(wFlags & 4 /* DISPATCH_PROPERTYPUT */) &&
                dp.cArgs >= 1 && dp.cArgs <= 16 && dp.rgvarg) {
                tt_peek_copy(&self, dp.rgvarg + (dp.cArgs - 1), sizeof(AccVar_));
            }
        }
        auto set_bstr = [&](HRESULT hr, WCHAR *&b) -> HRESULT {
            if (hr >= 0 && pVarResult) {
                AccVar_ rv{}; rv.vt = VT_BSTR; rv.pdispVal = b;
                if (!tt_probe_poke_copy(pVarResult, &rv, sizeof(rv))) {
                    if (b) tt_SysFreeString(b);
                    return E_POINTER;
                }
            } else if (b) {
                tt_SysFreeString(b);
            }
            return hr;
        };
        if (dispIdMember == -5000 /* accParent */) {
            IDispatch_acc *par = nullptr;
            HRESULT hr = get_accParent(&par);
            if (hr >= 0 && pVarResult) {
                AccVar_ rv{}; rv.vt = VT_DISPATCH; rv.pdispVal = par;
                if (!tt_probe_poke_copy(pVarResult, &rv, sizeof(rv))) {
                    if (par) par->Release();
                    return E_POINTER;
                }
            } else if (par) {
                par->Release();
            }
            return hr;
        }
        if (dispIdMember == -5001 /* accChildCount */) {
            LONG cnt = 0;
            HRESULT hr = get_accChildCount(&cnt);
            if (hr >= 0 && pVarResult) {
                AccVar_ rv{}; rv.vt = VT_I4; rv.lVal = cnt;
                if (!tt_probe_poke_copy(pVarResult, &rv, sizeof(rv))) return E_POINTER;
            }
            return hr;
        }
        if (dispIdMember == -5003 /* accName */) {
            WCHAR *b = nullptr; return set_bstr(get_accName(self, &b), b);
        }
        if (dispIdMember == -5004 /* accValue */) {
            if (wFlags & 4 /* DISPATCH_PROPERTYPUT */) {
                if (!have_dp || dp.cArgs < 1 || dp.cArgs > 16 || !tt_probe_read_array(dp.rgvarg, dp.cArgs, sizeof(AccVar_)))
                    return (HRESULT)0x8002000E /* DISP_E_BADPARAMCOUNT */;
                AccVar_ val{};
                if (!tt_peek_copy(&val, &dp.rgvarg[0], sizeof(AccVar_))) return E_INVALIDARG_;
                AccVar_ child = self;
                if (dp.cArgs >= 2 && !tt_peek_copy(&child, &dp.rgvarg[1], sizeof(AccVar_))) return E_INVALIDARG_;
                if (val.vt == (VT_VARIANT | 0x4000 /* VT_BYREF */)) {
                    if (!val.pdispVal || !tt_peek_copy(&val, val.pdispVal, sizeof(AccVar_))) return E_INVALIDARG_;
                    if (val.vt == (VT_VARIANT | 0x4000)) return E_INVALIDARG_;
                }
                WCHAR *bstr = nullptr;
                if (val.vt == VT_BSTR) {
                    bstr = (WCHAR *)val.pdispVal;
                } else if (val.vt == (VT_BSTR | 0x4000 /* VT_BYREF */)) {
                    if (!val.pdispVal || !tt_peek_copy(&bstr, val.pdispVal, sizeof(WCHAR *))) return E_INVALIDARG_;
                } else if (val.vt != VT_EMPTY && val.vt != VT_NULL) {
                    return (HRESULT)0x80020005 /* DISP_E_TYPEMISMATCH */;
                }
                if (bstr) {
                    size_t blen = 0;
                    if (!tt_safe_cwcsnlen(bstr, SIZE_MAX / sizeof(WCHAR), &blen)) return E_INVALIDARG_;
                }
                return put_accValue(child, bstr);
            }
            WCHAR *b = nullptr; return set_bstr(get_accValue(self, &b), b);
        }
        if (dispIdMember == -5005 /* accDescription */) {
            WCHAR *b = nullptr; return set_bstr(get_accDescription(self, &b), b);
        }
        if (dispIdMember == -5006 /* accRole */) {
            AccVar_ r{};
            HRESULT hr = get_accRole(self, &r);
            if (hr >= 0 && pVarResult) {
                if (!tt_probe_poke_copy(pVarResult, &r, sizeof(r))) { acc_var_clear(&r); return E_POINTER; }
            } else acc_var_clear(&r);
            return hr;
        }
        if (dispIdMember == -5007 /* accState */) {
            AccVar_ r{};
            HRESULT hr = get_accState(self, &r);
            if (hr >= 0 && pVarResult) {
                if (!tt_probe_poke_copy(pVarResult, &r, sizeof(r))) { acc_var_clear(&r); return E_POINTER; }
            } else acc_var_clear(&r);
            return hr;
        }
        if (dispIdMember == -5011 /* accFocus */) {
            AccVar_ r{};
            HRESULT hr = get_accFocus(&r);
            if (hr >= 0 && pVarResult) {
                if (!tt_probe_poke_copy(pVarResult, &r, sizeof(r))) { acc_var_clear(&r); return E_POINTER; }
            } else acc_var_clear(&r);
            return hr;
        }
        if (dispIdMember == -5013 /* accDefaultAction */) {
            WCHAR *b = nullptr; return set_bstr(get_accDefaultAction(self, &b), b);
        }
        if (dispIdMember == -5018 /* accDoDefaultAction */) {
            return accDoDefaultAction(self);
        }
        return (HRESULT)0x80020003; /* DISP_E_MEMBERNOTFOUND */
    }

    /* IAccessible */
    static bool acc_valid_hwnd(HWND h) { return h && (tt_window_get(h) || tt_xwin_owner(h, nullptr)); }
    HRESULT WINAPI get_accParent(IDispatch_acc **ppdispParent) override
    {
        if (!zero_out(ppdispParent)) return E_POINTER;
        if (!acc_valid_hwnd(hwnd_)) return E_FAIL;
        if (objid_ != OBJID_WINDOW_) {
            StdAccessible *p = new (std::nothrow) StdAccessible(hwnd_, OBJID_WINDOW_);
            return tt::com_publish_owned(ppdispParent, static_cast<IDispatch_acc *>(p), p);
        }
        typedef HWND (WINAPI *gp_t)(HWND);
        static void *slot_;
        auto pGetParent = (gp_t)tt_cached_builtin(&slot_, "user32", "GetParent");
        HWND parent = pGetParent ? pGetParent(hwnd_) : nullptr;
        if (!acc_valid_hwnd(parent)) return S_FALSE;
        StdAccessible *p = new (std::nothrow) StdAccessible(parent, OBJID_WINDOW_);
        return tt::com_publish_owned(ppdispParent, static_cast<IDispatch_acc *>(p), p);
    }
    bool is_edit_client() const { return objid_ == OBJID_CLIENT_ && acc_is_class(hwnd_, "edit"); }

    HRESULT WINAPI get_accChildCount(LONG *pcountChildren) override
    {
        if (!pcountChildren || !tt_mem_writable(pcountChildren, sizeof(LONG))) return E_POINTER;
        LONG cnt = 0;
        if (acc_valid_hwnd(hwnd_)) {
            /* the frame object: system menu, title bar, menu bar, client, both scroll bars, size grip (Win11) */
            cnt = (objid_ == OBJID_WINDOW_) ? 7 : (LONG)acc_direct_children(hwnd_).size();
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcountChildren), (uint32_t)cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_accChild(AccVar_ varChildID, IDispatch_acc **ppdispChild) override
    {
        (void)varChildID;
        if (!tt::com_clear(ppdispChild)) return E_POINTER;
        return E_INVALIDARG_;
    }
    HRESULT WINAPI get_accName(AccVar_ varID, WCHAR **pszName) override
    {
        if (!tt::com_clear(pszName)) return E_POINTER;
        if (!is_self(varID)) return E_INVALIDARG_;
        if (!acc_valid_hwnd(hwnd_)) return E_INVALIDARG_;
        HWND src = hwnd_;
        bool strip_accel = acc_is_accel_control(hwnd_);
        if (is_edit_client()) {
            src = acc_find_preceding_label(hwnd_, false);
            if (!src) return S_FALSE;
            strip_accel = true;
        }
        std::u16string text = tt::window_text(src);
        if (text.empty()) return S_FALSE;
        WCHAR *b = nullptr;
        if (strip_accel) {
            std::vector<WCHAR> stripped;
            acc_parse_accel((const WCHAR *)text.data(), (int)text.size(), &stripped, nullptr);
            b = tt_alloc_bstr(stripped.data(), stripped.size());
        } else {
            b = tt_alloc_bstr((const WCHAR *)text.data(), text.size());
        }
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pszName), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_accValue(AccVar_ varID, WCHAR **pszValue) override
    {
        if (!tt::com_clear(pszValue)) return E_POINTER;
        if (!is_self(varID)) return E_INVALIDARG_;
        if (!is_edit_client() || !acc_valid_hwnd(hwnd_)) return S_FALSE;
        typedef LONG (WINAPI *gwl_t)(HWND, int);
        static void *s0_;
        auto pGwl = (gwl_t)tt_cached_builtin(&s0_, "user32", "GetWindowLongW");
        if (pGwl && (pGwl(hwnd_, -16 /* GWL_STYLE */) & 0x0020 /* ES_PASSWORD */))
            return (HRESULT)0x80070005u /* E_ACCESSDENIED */;
        std::u16string text = tt::window_text(hwnd_);
        WCHAR *b = tt_alloc_bstr((const WCHAR *)text.c_str(), text.size());
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pszValue), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_accDescription(AccVar_ varID, WCHAR **pszDescription) override
    {
        if (!tt::com_clear(pszDescription)) return E_POINTER;
        return is_self(varID) ? S_FALSE : E_INVALIDARG_;
    }
    HRESULT WINAPI get_accRole(AccVar_ varID, AccVar_ *pvarRole) override
    {
        if (!pvarRole || !tt_mem_writable(pvarRole, sizeof(*pvarRole))) return E_POINTER;
        AccVar_ v = {};
        if (!is_self(varID)) return tt_probe_poke_copy(pvarRole, &v, sizeof v) ? E_INVALIDARG_ : E_POINTER;
        v.vt = VT_I4;
        switch (objid_) {
        case OBJID_CLIENT_:
            v.lVal = is_edit_client() ? 42 /* ROLE_SYSTEM_TEXT */ : 10 /* ROLE_SYSTEM_CLIENT */;
            break;
        case OBJID_TITLEBAR_: v.lVal = 1 /* ROLE_SYSTEM_TITLEBAR */; break;
        case OBJID_MENU_: v.lVal = 2 /* ROLE_SYSTEM_MENUBAR */; break;
        case OBJID_VSCROLL_: case OBJID_HSCROLL_: v.lVal = 3 /* ROLE_SYSTEM_SCROLLBAR */; break;
        case OBJID_CURSOR_: v.lVal = 6 /* ROLE_SYSTEM_CURSOR */; break;
        default: v.lVal = 9 /* ROLE_SYSTEM_WINDOW */; break;
        }
        return tt_probe_poke_copy(pvarRole, &v, sizeof v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_accState(AccVar_ varID, AccVar_ *pvarState) override
    {
        if (!pvarState || !tt_mem_writable(pvarState, sizeof(*pvarState))) return E_POINTER;
        AccVar_ v = {};
        if (!is_self(varID)) return tt_probe_poke_copy(pvarState, &v, sizeof v) ? E_INVALIDARG_ : E_POINTER;
        if (!acc_valid_hwnd(hwnd_)) {
            v.vt = VT_I4;
            v.lVal = 0x00008000 /* STATE_SYSTEM_INVISIBLE */;
            return tt_probe_poke_copy(pvarState, &v, sizeof v) ? S_OK : E_POINTER;
        }
        typedef BOOL (WINAPI *b_h_t)(HWND);
        typedef LONG (WINAPI *gwl_t)(HWND, int);
        static void *s2_, *s3_;
        auto pEn = (b_h_t)tt_cached_builtin(&s2_, "user32", "IsWindowEnabled");
        auto pStyle = (gwl_t)tt_cached_builtin(&s3_, "user32", "GetWindowLongW");
        DWORD ws = pStyle ? (DWORD)pStyle(hwnd_, -16 /* GWL_STYLE */) : 0;
        LONG st = 0x00100000 /* STATE_SYSTEM_FOCUSABLE */;
        /* Win11 oleacc checks the window's own WS_VISIBLE style bit for STATE_SYSTEM_INVISIBLE. */
        if (!(ws & 0x10000000u /* WS_VISIBLE */)) st |= 0x00008000 /* STATE_SYSTEM_INVISIBLE */;
        if (pEn && !pEn(hwnd_)) st |= 0x00000001 /* STATE_SYSTEM_UNAVAILABLE */;
        if (tt_user_focus_window() == hwnd_) st |= 0x00000004 /* STATE_SYSTEM_FOCUSED */;
        if (is_edit_client()) {
            if (ws & 0x0800u /* ES_READONLY */) st |= 0x00000040 /* STATE_SYSTEM_READONLY */;
            if (ws & 0x0020u /* ES_PASSWORD */) st |= 0x20000000 /* STATE_SYSTEM_PROTECTED */;
        } else if (objid_ == OBJID_WINDOW_) {   /* the frame of a window that is not maximized: its border and caption */
            if (!(ws & 0x01000000 /* WS_MAXIMIZE */)) {
                if (ws & 0x00040000 /* WS_THICKFRAME */) st |= 0x00020000 /* STATE_SYSTEM_SIZEABLE */;
                if ((ws & 0x00C00000) == 0x00C00000 /* WS_CAPTION */) st |= 0x00040000 /* STATE_SYSTEM_MOVEABLE */;
            }
        }
        v.vt = VT_I4;
        v.lVal = st;
        return tt_probe_poke_copy(pvarState, &v, sizeof v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_accHelp(AccVar_ varID, WCHAR **pszHelp) override
    {
        if (!zero_out(pszHelp)) return E_POINTER;
        return is_self(varID) ? S_FALSE : E_INVALIDARG_;
    }
    HRESULT WINAPI get_accHelpTopic(WCHAR **pszHelpFile, AccVar_ varID, LONG *pidTopic) override
    {
        if (pszHelpFile && !tt_mem_writable(pszHelpFile, sizeof(*pszHelpFile))) return E_POINTER;
        if (pidTopic && !tt_mem_writable(pidTopic, sizeof(*pidTopic))) return E_POINTER;
        if (pszHelpFile && !tt::com_clear(pszHelpFile)) return E_POINTER;
        if (pidTopic && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pidTopic), 0u)) return E_POINTER;
        return is_self(varID) ? S_FALSE : E_INVALIDARG_;
    }
    HRESULT WINAPI get_accKeyboardShortcut(AccVar_ varID, WCHAR **pszKeyboardShortcut) override
    {
        if (!tt::com_clear(pszKeyboardShortcut)) return E_POINTER;
        if (!is_self(varID)) return E_INVALIDARG_;
        if (!acc_valid_hwnd(hwnd_)) return E_FAIL;
        HWND src = hwnd_;
        if (is_edit_client()) {
            src = acc_find_preceding_label(hwnd_, true);
            if (!src) return S_FALSE;
        } else if (!acc_is_accel_control(hwnd_)) {
            return S_FALSE;
        }
        std::u16string text = tt::window_text(src);
        if (text.empty()) return S_FALSE;
        WCHAR accel = 0;
        acc_parse_accel((const WCHAR *)text.data(), (int)text.size(), nullptr, &accel);
        if (!accel) return S_FALSE;
        WCHAR out[6] = { 'A', 'l', 't', '+', accel, 0 };
        WCHAR *b = tt_alloc_bstr(out, 5);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pszKeyboardShortcut), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_accFocus(AccVar_ *pvarID) override
    {
        if (!pvarID || !tt_mem_writable(pvarID, sizeof *pvarID)) return E_POINTER;
        AccVar_ v = {};
        typedef BOOL (WINAPI *ic_t)(HWND, HWND);
        static void *s2_;
        auto pIsChild = (ic_t)tt_cached_builtin(&s2_, "user32", "IsChild");
        HWND foc = tt_user_focus_window();
        if (foc == hwnd_) {
            v.vt = VT_I4;
            v.lVal = CHILDID_SELF_;
            return tt_probe_poke_copy(pvarID, &v, sizeof v) ? S_OK : E_POINTER;
        }
        if (foc && pIsChild && pIsChild(hwnd_, foc)) {
            void *disp = nullptr;
            HRESULT hr = tt_AccessibleObjectFromWindow(foc, (DWORD)OBJID_WINDOW_, &IID_IDispatch_acc, &disp);
            if (hr >= 0 && disp) {
                v.vt = VT_DISPATCH;
                v.pdispVal = disp;
                if (!tt_probe_poke_copy(pvarID, &v, sizeof v)) {
                    tt::com_release_safe(static_cast<tt::IUnknown *>(disp));
                    return E_POINTER;
                }
                return S_OK;
            }
            if (!tt_probe_poke_copy(pvarID, &v, sizeof v)) return E_POINTER;
            return hr < 0 ? hr : S_OK;
        }
        return tt_probe_poke_copy(pvarID, &v, sizeof v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP get_accSelection(AccVar_ *pvarID) override
    {
        if (!pvarID || !tt_mem_writable(pvarID, sizeof(*pvarID))) return E_POINTER;
        return tt_poke_zero(pvarID, sizeof(*pvarID)) ? S_FALSE : E_POINTER;
    }
    HRESULT WINAPI get_accDefaultAction(AccVar_ varID, WCHAR **pszDefaultAction) override
    {
        if (!tt::com_clear(pszDefaultAction)) return E_POINTER;
        return is_self(varID) ? S_FALSE : E_INVALIDARG_;
    }
    HRESULT WINAPI accSelect(LONG, AccVar_) override { return DISP_E_MEMBERNOTFOUND_; }
    HRESULT WINAPI accLocation(LONG *pxLeft, LONG *pyTop, LONG *pcxWidth, LONG *pcyHeight, AccVar_ varID) override
    {
        if (!pxLeft || !pyTop || !pcxWidth || !pcyHeight ||
            !tt_mem_writable(pxLeft, sizeof(LONG)) || !tt_mem_writable(pyTop, sizeof(LONG)) ||
            !tt_mem_writable(pcxWidth, sizeof(LONG)) || !tt_mem_writable(pcyHeight, sizeof(LONG)))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pxLeft), 0u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pyTop), 0u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcxWidth), 0u) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcyHeight), 0u))
            return E_POINTER;
        if (!is_self(varID)) return E_INVALIDARG_;
        if (!acc_valid_hwnd(hwnd_)) return S_OK;
        LONG lx = 0, ly = 0, lw = 0, lh = 0;
        if (objid_ == OBJID_CLIENT_) {
            typedef BOOL (WINAPI *gcr_t)(HWND, RECT *);
            typedef BOOL (WINAPI *cts_t)(HWND, POINT *);
            static void *s1_, *s2_;
            auto pGcr = (gcr_t)tt_cached_builtin(&s1_, "user32", "GetClientRect");
            auto pCts = (cts_t)tt_cached_builtin(&s2_, "user32", "ClientToScreen");
            RECT rc = {};
            if (!pGcr || !pCts || !pGcr(hwnd_, &rc)) return E_FAIL;
            POINT tl = { rc.left, rc.top };
            if (!pCts(hwnd_, &tl)) return E_FAIL;
            lx = tl.x; ly = tl.y; lw = rc.right - rc.left; lh = rc.bottom - rc.top;
        } else {
            typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
            static void *slot_;
            auto pGwr = (gwr_t)tt_cached_builtin(&slot_, "user32", "GetWindowRect");
            RECT rc = {};
            if (!pGwr || !pGwr(hwnd_, &rc)) return E_FAIL;
            lx = rc.left; ly = rc.top; lw = rc.right - rc.left; lh = rc.bottom - rc.top;
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pxLeft), (uint32_t)lx) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pyTop), (uint32_t)ly) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcxWidth), (uint32_t)lw) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcyHeight), (uint32_t)lh))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP accNavigate(LONG, AccVar_, AccVar_ *pvarEnd) override
    {
        if (!pvarEnd || !tt_mem_writable(pvarEnd, sizeof(*pvarEnd))) return E_POINTER;
        return tt_poke_zero(pvarEnd, sizeof(*pvarEnd)) ? S_FALSE : E_POINTER;
    }
    HRESULT WINAPI accHitTest(LONG xLeft, LONG yTop, AccVar_ *pvarID) override
    {
        if (!pvarID || !tt_mem_writable(pvarID, sizeof(*pvarID))) return E_POINTER;
        AccVar_ v = {};
        if (!acc_valid_hwnd(hwnd_)) {
            v.vt = VT_I4;
            v.lVal = CHILDID_SELF_;
            return tt_probe_poke_copy(pvarID, &v, sizeof v) ? S_OK : E_POINTER;
        }
        typedef BOOL (WINAPI *gwr_t)(HWND, RECT *);
        typedef BOOL (WINAPI *vis_t)(HWND);
        static void *slot_, *s_vis_;
        auto pGwr = (gwr_t)tt_cached_builtin(&slot_, "user32", "GetWindowRect");
        auto pVis = (vis_t)tt_cached_builtin(&s_vis_, "user32", "IsWindowVisible");
        RECT rc = {};
        if (!pGwr || !pGwr(hwnd_, &rc) || xLeft < rc.left || xLeft >= rc.right || yTop < rc.top || yTop >= rc.bottom) {
            return tt_probe_poke_copy(pvarID, &v, sizeof v) ? S_FALSE : E_POINTER;
        }
        if (objid_ == OBJID_CLIENT_ && pVis && pVis(hwnd_)) {
            tt::BoxVec<HWND> kids;
            if (!kids.v) return E_OUTOFMEMORY;
            *kids.v = acc_direct_children(hwnd_);
            for (HWND c : *kids.v) {
                RECT crc = {};
                if (pVis(c) && pGwr(c, &crc) && xLeft >= crc.left && xLeft < crc.right && yTop >= crc.top && yTop < crc.bottom) {
                    void *disp = nullptr;
                    if (tt_AccessibleObjectFromWindow(c, (DWORD)OBJID_WINDOW_, &IID_IDispatch_acc, &disp) == S_OK && disp) {
                        v.vt = VT_DISPATCH;
                        v.pdispVal = disp;
                        if (!tt_probe_poke_copy(pvarID, &v, sizeof v)) {
                            tt::com_release_safe(static_cast<tt::IUnknown *>(disp));
                            return E_POINTER;
                        }
                        return S_OK;
                    }
                }
            }
        }
        v.vt = VT_I4;
        v.lVal = CHILDID_SELF_;
        return tt_probe_poke_copy(pvarID, &v, sizeof v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI accDoDefaultAction(AccVar_ varID) override { return is_self(varID) ? S_FALSE : E_INVALIDARG_; }   /* none to do */
    HRESULT WINAPI put_accName(AccVar_, WCHAR *) override { return E_NOTIMPL_; }
    HRESULT WINAPI put_accValue(AccVar_ varID, WCHAR *szValue) override
    {
        if (!is_edit_client()) return E_NOTIMPL_;
        if (!is_self(varID)) return E_INVALIDARG_;
        if (!acc_valid_hwnd(hwnd_)) return E_FAIL;
        typedef BOOL (WINAPI *swt_t)(HWND, const WCHAR *);
        static void *slot_;
        auto pSwt = (swt_t)tt_cached_builtin(&slot_, "user32", "SetWindowTextW");
        if (!pSwt) return E_FAIL;
        static const WCHAR empty_w[1] = { 0 };
        return pSwt(hwnd_, szValue ? szValue : empty_w) ? S_OK : E_FAIL;
    }
};

/* Dynamic Annotation IAccessible wrapper (Win11 AccessibleObjectFromEvent wraps returned IAccessible
 * and exposes SID_AccFromDAWrapper on IServiceProvider to unwrap the inner IAccessible). */
class AccDAWrapper;
struct AccDAServiceProviderTearOff final : IServiceProvider_acc {
    AccDAWrapper *owner;
    explicit AccDAServiceProviderTearOff(AccDAWrapper *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) override;
};

class AccDAWrapper final : public IAccessible_acc {
    LONG refs_ = 1;
    IAccessible_acc *inner_;
    AccDAServiceProviderTearOff svc_prov_{ this };
    template <size_t Slot, class Fn>
    HRESULT call_inner(Fn &&fn)
    {
        if (!inner_ || !tt_probe_com_slots(inner_, { Slot }, false)) return E_FAIL;
        tt::AppCall app;
        return fn(inner_);
    }
public:
    /* Adopts caller's already-owned reference to inner (no guest AddRef inside new). */
    explicit AccDAWrapper(IAccessible_acc *inner) : inner_(inner) {}
    ~AccDAWrapper() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AccDAWrapper *>(p);
        if (!self || tt_unwind_ending) return;
        if (auto *in = self->inner_) {
            self->inner_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy, false, true);
            tt::com_release_safe(in);
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(AccDAWrapper *self) { destroy(self); }
    IAccessible_acc *inner() const { return inner_; }

    [[gnu::noinline, gnu::cold]] static WINAPI HRESULT qi_inner_ms(AccDAWrapper *self, const GUID *pg, void **out)
    {
        if (!self->inner_ || !tt_probe_com_slots(self->inner_, { 0 }, false)) return E_NOINTERFACE;
        tt::AppCall app;
        return self->inner_->QueryInterface(*pg, out);
    }
    HRESULT WINAPI __attribute__((noinline)) TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG_;
        void *res = nullptr;
        if (g == IID_IUnknown || g == IID_IDispatch_acc || g == IID_IAccessible_acc)
            res = static_cast<IAccessible_acc *>(this);
        else if (g == IID_IServiceProvider_acc)
            res = static_cast<IServiceProvider_acc *>(&svc_prov_);
        if (res)
            return tt::com_publish(out, res, this);
        return qi_inner_ms(this, &g, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) override { return call_inner<3>([&](IAccessible_acc *i) { return i->GetTypeInfoCount(pctinfo); }); }
    HRESULT WINAPI GetTypeInfo(UINT ix, DWORD l, void **p) override { return call_inner<4>([&](IAccessible_acc *i) { return i->GetTypeInfo(ix, l, p); }); }
    HRESULT WINAPI GetIDsOfNames(const GUID *r, WCHAR **n, UINT c, DWORD l, LONG *d) override { return call_inner<5>([&](IAccessible_acc *i) { return i->GetIDsOfNames(r, n, c, l, d); }); }
    HRESULT WINAPI Invoke(LONG d, const GUID *r, DWORD l, WORD f, void *dp, AccVar_ *vr, void *ei, UINT *ae) override { return call_inner<6>([&](IAccessible_acc *i) { return i->Invoke(d, r, l, f, dp, vr, ei, ae); }); }
    HRESULT WINAPI get_accParent(IDispatch_acc **p) override { return call_inner<7>([&](IAccessible_acc *i) { return i->get_accParent(p); }); }
    HRESULT WINAPI get_accChildCount(LONG *p) override { return call_inner<8>([&](IAccessible_acc *i) { return i->get_accChildCount(p); }); }
    HRESULT WINAPI get_accChild(AccVar_ v, IDispatch_acc **p) override { return call_inner<9>([&](IAccessible_acc *i) { return i->get_accChild(v, p); }); }
    HRESULT WINAPI get_accName(AccVar_ v, WCHAR **p) override
    {
        /* Win11 DA wrapper queries parent to compute the annotation key before delegating. */
        tt::SelfPin<AccDAWrapper> self_pin(this);
        if (inner_ && tt_probe_com_slots(inner_, { 7 }, false)) {
            IDispatch_acc *par = nullptr;
            HRESULT phr = E_FAIL;
            { tt::AppCall app; phr = inner_->get_accParent(&par); }
            if (phr == S_OK && par) tt::com_release_safe(par);
        }
        return call_inner<10>([&](IAccessible_acc *i) { return i->get_accName(v, p); });
    }
    HRESULT WINAPI get_accValue(AccVar_ v, WCHAR **p) override { return call_inner<11>([&](IAccessible_acc *i) { return i->get_accValue(v, p); }); }
    HRESULT WINAPI get_accDescription(AccVar_ v, WCHAR **p) override { return call_inner<12>([&](IAccessible_acc *i) { return i->get_accDescription(v, p); }); }
    HRESULT WINAPI get_accRole(AccVar_ v, AccVar_ *p) override { return call_inner<13>([&](IAccessible_acc *i) { return i->get_accRole(v, p); }); }
    HRESULT WINAPI get_accState(AccVar_ v, AccVar_ *p) override { return call_inner<14>([&](IAccessible_acc *i) { return i->get_accState(v, p); }); }
    HRESULT WINAPI get_accHelp(AccVar_ v, WCHAR **p) override { return call_inner<15>([&](IAccessible_acc *i) { return i->get_accHelp(v, p); }); }
    HRESULT WINAPI get_accHelpTopic(WCHAR **f, AccVar_ v, LONG *t) override { return call_inner<16>([&](IAccessible_acc *i) { return i->get_accHelpTopic(f, v, t); }); }
    HRESULT WINAPI get_accKeyboardShortcut(AccVar_ v, WCHAR **p) override { return call_inner<17>([&](IAccessible_acc *i) { return i->get_accKeyboardShortcut(v, p); }); }
    HRESULT WINAPI get_accFocus(AccVar_ *p) override { return call_inner<18>([&](IAccessible_acc *i) { return i->get_accFocus(p); }); }
    HRESULT WINAPI get_accSelection(AccVar_ *p) override { return call_inner<19>([&](IAccessible_acc *i) { return i->get_accSelection(p); }); }
    HRESULT WINAPI get_accDefaultAction(AccVar_ v, WCHAR **p) override { return call_inner<20>([&](IAccessible_acc *i) { return i->get_accDefaultAction(v, p); }); }
    HRESULT WINAPI accSelect(LONG f, AccVar_ v) override { return call_inner<21>([&](IAccessible_acc *i) { return i->accSelect(f, v); }); }
    HRESULT WINAPI accLocation(LONG *x, LONG *y, LONG *w, LONG *h, AccVar_ v) override { return call_inner<22>([&](IAccessible_acc *i) { return i->accLocation(x, y, w, h, v); }); }
    HRESULT WINAPI accNavigate(LONG d, AccVar_ v, AccVar_ *e) override { return call_inner<23>([&](IAccessible_acc *i) { return i->accNavigate(d, v, e); }); }
    HRESULT WINAPI accHitTest(LONG x, LONG y, AccVar_ *p) override { return call_inner<24>([&](IAccessible_acc *i) { return i->accHitTest(x, y, p); }); }
    HRESULT WINAPI accDoDefaultAction(AccVar_ v) override { return call_inner<25>([&](IAccessible_acc *i) { return i->accDoDefaultAction(v); }); }
    HRESULT WINAPI put_accName(AccVar_ v, WCHAR *s) override { return call_inner<26>([&](IAccessible_acc *i) { return i->put_accName(v, s); }); }
    HRESULT WINAPI put_accValue(AccVar_ v, WCHAR *s) override { return call_inner<27>([&](IAccessible_acc *i) { return i->put_accValue(v, s); }); }
};

HRESULT WINAPI AccDAServiceProviderTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI AccDAServiceProviderTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI AccDAServiceProviderTearOff::Release() { return owner->Release(); }
HRESULT WINAPI AccDAServiceProviderTearOff::QueryService(const GUID &guidService, const GUID &riid, void **ppvObject)
{
    if (!tt::com_clear(ppvObject)) return E_POINTER;
    const GUID *psvc = tt_refiid_ptr(guidService), *piid = tt_refiid_ptr(riid);
    if (!psvc || !piid || !tt_mem_readable(psvc, sizeof(GUID)) || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG_;
    GUID svc = {}, iid = {};
    memcpy(&svc, psvc, sizeof(GUID));
    memcpy(&iid, piid, sizeof(GUID));
    IAccessible_acc *in = owner->inner();
    if (!in || !tt_probe_com_slots(in, { 0 }, false)) return E_INVALIDARG_;
    if (svc == SID_AccFromDAWrapper_acc) {
        tt::AppCall app;
        return in->QueryInterface(iid, ppvObject);
    }
    IServiceProvider_acc *isp = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    { GUID iid_sp = IID_IServiceProvider_acc; tt::AppCall app; qhr = in->QueryInterface(iid_sp, (void **)&isp); }
    if (qhr == S_OK && isp) {
        if (!tt_probe_com_slots(isp, { 3 }, false)) { tt::com_release_safe(isp); return E_INVALIDARG_; }
        tt::UnwindUndo isp_undo(static_cast<void *>(isp), [](void *p) { tt::com_release_safe(static_cast<IServiceProvider_acc *>(p)); });
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = isp->QueryService(svc, iid, ppvObject); }
        isp_undo.end();
        tt::com_release_safe(isp);
        return hr;
    }
    return E_INVALIDARG_;
}

HRESULT WINAPI AccOleWindowTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI AccOleWindowTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI AccOleWindowTearOff::Release() { return owner->Release(); }
HRESULT WINAPI AccOleWindowTearOff::GetWindow(HWND *phwnd)
{
    if (!phwnd || !tt::com_poke_ptr_ms(reinterpret_cast<void **>(phwnd), owner->hwnd())) return E_POINTER;
    return S_OK;
}

HRESULT WINAPI AccEnumVariantTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI AccEnumVariantTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI AccEnumVariantTearOff::Release() { return owner->Release(); }
HRESULT WINAPI AccEnumVariantTearOff::Next(ULONG celt, AccVar_ *rgVar, ULONG *pCeltFetched)
{
    if (!rgVar) return E_POINTER;
    if (pCeltFetched && !tt_mem_writable(pCeltFetched, sizeof(ULONG))) return E_POINTER;
    if (celt != 0 && !tt_mem_writable(rgVar, sizeof(AccVar_))) return E_POINTER;
    if (pCeltFetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pCeltFetched), 0u)) return E_POINTER;
    if (celt == 0) return S_OK;
    tt::CallRefs refs;
    owner->AddRef();
    refs.hold(owner);
    tt::BoxVec<HWND> kids;
    tt::BoxVec<void *> staged;
    if (!kids.v || !staged.v) return E_OUTOFMEMORY;
    *kids.v = acc_direct_children(owner->hwnd());
    ULONG saved_idx = owner->enum_idx();
    HRESULT out_hr = S_OK;
    while ((ULONG)staged.v->size() < celt && owner->enum_idx() < (ULONG)kids.v->size()) {
        if (!tt_mem_writable(&rgVar[staged.v->size()], sizeof(AccVar_))) {
            out_hr = E_POINTER;
            break;
        }
        HWND kid = (*kids.v)[owner->enum_idx()];
        owner->enum_idx()++;
        void *disp = nullptr;
        HRESULT hr = tt_AccessibleObjectFromWindow(kid, (DWORD)OBJID_WINDOW_, &IID_IDispatch_acc, &disp);
        if (hr < 0 || !disp) continue;
        refs.hold(disp, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        if (!tt::try_vec_grow(*staged.v, staged.v->size() + 1u)) {
            out_hr = E_OUTOFMEMORY;
            break;
        }
        staged.v->push_back(disp);
    }
    if (out_hr < 0) {
        owner->enum_idx() = saved_idx;
        return out_hr;
    }
    ULONG fetched = (ULONG)staged.v->size();
    for (size_t i = 0; i < staged.v->size(); i++) {
        AccVar_ v = {};
        v.vt = VT_DISPATCH;
        v.pdispVal = (*staged.v)[i];
        if (!tt_poke_copy(&rgVar[i], &v, sizeof v)) {
            tt_poke_zero_rollback(rgVar, (i + 1u) * sizeof(AccVar_));
            owner->enum_idx() = saved_idx;
            return E_POINTER;
        }
    }
    if (pCeltFetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pCeltFetched), fetched)) {
        if (fetched) tt_poke_zero_rollback(rgVar, (size_t)fetched * sizeof(AccVar_));
        owner->enum_idx() = saved_idx;
        return E_POINTER;
    }
    for (void *d : *staged.v) refs.give(d);
    return fetched == celt ? S_OK : S_FALSE;
}
HRESULT WINAPI AccEnumVariantTearOff::Skip(ULONG celt)
{
    ULONG n = (ULONG)acc_direct_children(owner->hwnd()).size();
    ULONG &idx = owner->enum_idx();
    if (celt > n || idx > n - celt) {
        idx = n;
        return S_FALSE;
    }
    idx += celt;
    return S_OK;
}
HRESULT WINAPI AccEnumVariantTearOff::Reset()
{
    owner->enum_idx() = 0;
    return S_OK;
}
HRESULT WINAPI AccEnumVariantTearOff::Clone(IEnumVARIANT_acc **ppEnum)
{
    if (!zero_out(ppEnum)) return E_POINTER;
    StdAccessible *c = new (std::nothrow) StdAccessible(owner->hwnd(), owner->objid());
    if (!c) return E_OUTOFMEMORY;
    c->enum_idx() = owner->enum_idx();
    HRESULT hr = c->QueryInterface(IID_IEnumVARIANT_acc, (void **)ppEnum);
    c->Release();
    return hr;
}
HRESULT WINAPI AccServiceProviderTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI AccServiceProviderTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI AccServiceProviderTearOff::Release() { return owner->Release(); }
HRESULT WINAPI AccServiceProviderTearOff::QueryService(const GUID &guidService, const GUID &riid, void **ppvObject)
{
    if (!tt::com_clear(ppvObject)) return E_POINTER;
    const GUID *psvc = tt_refiid_ptr(guidService), *piid = tt_refiid_ptr(riid);
    if (!psvc || !piid || !tt_mem_readable(psvc, sizeof(GUID)) || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG_;
    if (*psvc == IIS_IsOleaccProxy_acc) return owner->QueryInterface(*piid, ppvObject);
    return E_INVALIDARG_;
}

}   /* namespace */

static WINAPI void tt_GetOleaccVersionInfo(DWORD *pVer, DWORD *pBuild)
{
    if (pVer) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pVer), 0x00070002u /* Windows 10 oleacc 7.2 */);
    if (pBuild) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pBuild), 0u);
}

static WINAPI UINT tt_GetRoleTextA(DWORD lRole, LPSTR lpszRole, UINT cchRoleMax)
{
    if (lRole > 64) {
        if (lpszRole && cchRoleMax > 0 && tt_mem_writable(lpszRole, 1)) {
            lpszRole[0] = 0;
            tt_set_last_error(1814u /* ERROR_RESOURCE_NAME_NOT_FOUND */);
        }
        return 0;
    }
    const AccTextEntry &e = lRole == 0 ? k_role_unknown : k_role_texts[lRole - 1];
    return copy_ascii_to_a(e.a, lpszRole, cchRoleMax);
}

static WINAPI UINT tt_GetRoleTextW(DWORD lRole, LPWSTR lpszRole, UINT cchRoleMax)
{
    if (lRole > 64) {
        if (lpszRole && cchRoleMax > 0 && tt_mem_writable(lpszRole, sizeof(WCHAR))) {
            lpszRole[0] = 0;
            tt_set_last_error(1814u /* ERROR_RESOURCE_NAME_NOT_FOUND */);
        }
        return 0;
    }
    const AccTextEntry &e = lRole == 0 ? k_role_unknown : k_role_texts[lRole - 1];
    return copy_entry_to_w(e, lpszRole, cchRoleMax);
}

static WINAPI UINT tt_GetStateTextA(DWORD lStateBit, LPSTR lpszStateBit, UINT cchStateBitMax)
{
    const AccTextEntry *e = state_entry_for_bit(lStateBit);
    if (!e) {
        if (lpszStateBit && cchStateBitMax > 0 && tt_mem_writable(lpszStateBit, 1)) lpszStateBit[0] = 0;
        return 0;
    }
    return copy_ascii_to_a(e->a, lpszStateBit, cchStateBitMax);
}

static WINAPI UINT tt_GetStateTextW(DWORD lStateBit, LPWSTR lpszStateBit, UINT cchStateBitMax)
{
    const AccTextEntry *e = state_entry_for_bit(lStateBit);
    if (!e) {
        if (lpszStateBit && cchStateBitMax > 0 && tt_mem_writable(lpszStateBit, sizeof(WCHAR))) lpszStateBit[0] = 0;
        return 0;
    }
    return copy_entry_to_w(*e, lpszStateBit, cchStateBitMax);
}

static bool acc_com_inited()
{
    typedef HRESULT (WINAPI *cgat_t)(int *, int *);
    static void *s_cgat;
    auto pCgat = (cgat_t)tt_cached_builtin(&s_cgat, "ole32", "CoGetApartmentType");
    if (!pCgat) return true;
    int t = 0, q = 0;
    return pCgat(&t, &q) == S_OK;
}

static void acc_com_rel(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }

static WINAPI LRESULT tt_LresultFromObject(const GUID *riid, WPARAM wParam, tt::IUnknown *punk)
{
    (void)wParam;
    if (!riid || !punk) {
        tt_set_last_error(ERROR_SUCCESS);
        return (LRESULT)E_INVALIDARG_;
    }
    if (!acc_com_inited()) {
        tt_set_last_error(ERROR_SUCCESS);
        return (LRESULT)(HRESULT)0x800401F0u /* CO_E_NOTINITIALIZED */;
    }
    if (!tt_mem_readable(riid, sizeof(GUID)) || !tt_probe_com_slots(punk, {}, true)) {
        tt_set_last_error(ERROR_SUCCESS);
        return (LRESULT)E_INVALIDARG_;
    }
    GUID iid = {};
    memcpy(&iid, riid, sizeof iid);
    tt::IUnknown *probe = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    { tt::AppCall app; qhr = punk->QueryInterface(iid, (void **)&probe); }
    if (qhr < 0 || !probe) return (LRESULT)(qhr < 0 ? qhr : E_NOINTERFACE);
    tt::com_release_safe(probe);

    typedef HRESULT (WINAPI *csh_t)(HANDLE, BOOL, IStream_acc **);
    typedef HRESULT (WINAPI *cmi_t)(IStream_acc *, const GUID *, tt::IUnknown *, DWORD, void *, DWORD);
    static void *s_csh, *s_cmi;
    auto pCsh = (csh_t)tt_cached_builtin(&s_csh, "ole32", "CreateStreamOnHGlobal");
    auto pCmi = (cmi_t)tt_cached_builtin(&s_cmi, "ole32", "CoMarshalInterface");
    if (!pCsh || !pCmi) return (LRESULT)E_FAIL;

    IStream_acc *stm = nullptr;
    HRESULT hr = pCsh(nullptr, TRUE, &stm);
    if (hr < 0 || !stm) return (LRESULT)(hr < 0 ? hr : E_OUTOFMEMORY);
    tt::CallRefs refs;
    refs.hold(stm, acc_com_rel);

    hr = pCmi(stm, &iid, punk, 0 /* MSHCTX_LOCAL */, nullptr, 0 /* MSHLFLAGS_NORMAL */);
    if (hr == (HRESULT)E_OUTOFMEMORY || hr == (HRESULT)E_NOINTERFACE || hr == (HRESULT)0x80040155 /* REGDB_E_IIDNOTREG */) {
        /* When out-of-process COM runtime dir or an ORPC proxy/stub for this IID is unavailable
         * (e.g. IID_IAccessible in-process WM_GETOBJECT or sandboxed prefix), fall back to
         * in-process marshalling just like the in-process token table below. */
        refs.undo(stm);
        stm = nullptr;
        hr = pCsh(nullptr, TRUE, &stm);
        if (hr >= 0 && stm) {
            refs.hold(stm, acc_com_rel);
            hr = pCmi(stm, &iid, punk, 3 /* MSHCTX_INPROC */, nullptr, 0 /* MSHLFLAGS_NORMAL */);
        }
    }
    if (hr < 0 || !stm) return (LRESULT)(hr < 0 ? hr : E_OUTOFMEMORY);

    uint64_t end_pos = 0;
    hr = tt_istream_seek(stm, 0, 1 /* STREAM_SEEK_CUR */, &end_pos);
    if (hr < 0 || end_pos == 0) return (LRESULT)(hr < 0 ? hr : E_FAIL);
    tt::TryBuf bytes;
    hr = tt_istream_seek(stm, 0, 0 /* STREAM_SEEK_SET */, nullptr);
    if (hr >= 0) hr = tt_istream_read_all(stm, bytes, end_pos);
    refs.undo(stm);
    if (hr < 0 || bytes.size() != end_pos) return (LRESULT)(hr < 0 ? hr : E_FAIL);

    uint32_t tok = 0;
    auto next_cand = []() -> uint32_t {
        uint32_t cur = __atomic_load_n(&acc_lres_next, __ATOMIC_RELAXED);
        for (;;) {
            uint32_t base = cur ? cur : (0x00010001u | (((uint32_t)getpid() & 0x3FFFu) << 16));
            uint32_t cand = base & 0x7FFFFFFFu;
            if (cand < 0x00010001u) cand += 0x00010001u;
            uint32_t next = base + 1u;
            if (next >= 0x7FFFFFFEu || next < 0x00010001u) next = 0x00010001u;
            if (__atomic_compare_exchange_n(&acc_lres_next, &cur, next, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
                return cand;
        }
    };
    std::string dir;
    {
        tt::KeepErrno ke;
        dir = acc_lres_dir();
        if (!dir.empty()) {
            static uint64_t tmp_seq;
            std::string tmp;
            int fd = -1;
            for (int t = 0; t < 64; t++) {
                uint64_t s = __atomic_add_fetch(&tmp_seq, 1, __ATOMIC_RELAXED);
                char tbuf[64];
                snprintf(tbuf, sizeof tbuf, "/.lres-%u-%llx.tmp", (unsigned)getpid(), (unsigned long long)s);
                tmp = dir + tbuf;
                do { fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600); } while (fd < 0 && errno == EINTR);
                if (fd >= 0 || errno != EEXIST) break;
            }
            if (fd < 0) {
                if (errno != EEXIST) dir.clear();
            } else {
                bool ok = tt_write_all_fd(fd, bytes.data(), bytes.size());
                if (close(fd) != 0) ok = false;
                if (ok) {
                    for (int tries = 0; tries < 256; tries++) {
                        uint32_t cand = next_cand();
                        std::string p = acc_lres_file_path(dir, cand);
                        if (link(tmp.c_str(), p.c_str()) == 0) {
                            tok = cand;
                            break;
                        }
                        if (errno != EEXIST) {
                            dir.clear();
                            break;
                        }
                    }
                }
                unlink(tmp.c_str());
            }
        }
    }
    if (!tok && dir.empty()) {
        tt::SysvScopedLock l(acc_lres_lock);
        if (tt::try_hash_insert_probe(acc_lres_table)) {
            for (int tries = 0; tries < 256; tries++) {
                uint32_t cand = next_cand();
                if (!acc_lres_table.count((LRESULT)cand)) {
                    acc_lres_table.emplace((LRESULT)cand, std::move(bytes));
                    tok = cand;
                    break;
                }
            }
        }
    }
    return tok ? (LRESULT)tok : (LRESULT)E_FAIL;
}

static WINAPI HRESULT tt_ObjectFromLresult(LRESULT lResult, const GUID *riid, WPARAM wParam, void **ppvObject)
{
    (void)wParam;
    if (!tt::com_clear(ppvObject)) return E_POINTER;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    if (lResult < 0) return (HRESULT)lResult;
    if (lResult == 0 || lResult > 0x7FFFFFFFL) return E_FAIL;

    tt::TryBuf bytes;
    bool found = false;
    {
        tt::SysvScopedLock l(acc_lres_lock);
        auto it = acc_lres_table.find(lResult);
        if (it != acc_lres_table.end()) {
            bytes = std::move(it->second);
            acc_lres_table.erase(it);
            found = true;
        }
    }

    if (!found) {
        tt::KeepErrno ke;
        std::string dir = acc_lres_dir();
        if (!dir.empty()) {
            std::string p = acc_lres_file_path(dir, (uint32_t)lResult);
            struct stat st = {};
            int fd = tt_open_regular_ro(p.c_str(), &st, /*nofollow=*/true);
            if (fd >= 0) {
                unlink(p.c_str());
                if (st.st_size > 0) {
                    uint8_t *chunk = new (std::nothrow) uint8_t[65536];
                    if (chunk) {
                        bool ok = true;
                        for (;;) {
                            ssize_t r = tt_read_some_fd(fd, chunk, 65536);
                            if (r < 0) { ok = false; break; }
                            if (r == 0) break;
                            if (!bytes.append(chunk, (size_t)r)) { ok = false; break; }
                        }
                        delete[] chunk;
                        if (ok && bytes.size() > 0) found = true;
                    }
                }
                close(fd);
            }
        }
    }
    if (!found || !bytes.size()) return E_FAIL;

    typedef HRESULT (WINAPI *csh_t)(HANDLE, BOOL, IStream_acc **);
    typedef HRESULT (WINAPI *cui_t)(IStream_acc *, const GUID *, void **);
    static void *s_csh, *s_cui;
    auto pCsh = (csh_t)tt_cached_builtin(&s_csh, "ole32", "CreateStreamOnHGlobal");
    auto pCui = (cui_t)tt_cached_builtin(&s_cui, "ole32", "CoUnmarshalInterface");
    if (!pCsh || !pCui) return E_FAIL;

    IStream_acc *stm = nullptr;
    HRESULT hr = pCsh(nullptr, TRUE, &stm);
    if (hr < 0 || !stm) return hr < 0 ? hr : E_OUTOFMEMORY;

    tt::UnwindUndo stm_undo(stm, acc_com_rel);
    size_t want_bytes = bytes.size(), written_bytes = 0;
    {
        tt::Box<tt::TryBuf> staged;
        if (!staged) { hr = E_OUTOFMEMORY; }
        else {
            staged->swap(bytes);
            hr = tt_istream_write_exact(stm, staged->data(), want_bytes, &written_bytes);
        }
    }
    if (hr >= 0 && written_bytes == want_bytes) {
        hr = tt_istream_seek(stm, 0, 0 /* STREAM_SEEK_SET */, nullptr);
        if (hr >= 0) {
            GUID iid = {};
            if (!tt_probe_peek_copy(&iid, riid, sizeof iid)) hr = E_INVALIDARG_;
            else hr = pCui(stm, &iid, ppvObject);
        }
    } else if (hr >= 0) {
        hr = E_FAIL;
    }
    stm_undo.end();
    tt::com_release_safe(stm);
    return hr;
}

static bool acc_class_needs_query_idx(HWND hwnd, LONG idObject)
{
    WCHAR cls[64] = {};
    int n = acc_get_class_name(hwnd, cls, 64);
    if (n <= 0) return true;
    /* ListBox and #32768 have dedicated window + client handlers. */
    if (acc_class_name_ieq(cls, n, "listbox") || acc_class_name_ieq(cls, n, "#32768")) return false;
    if (idObject == OBJID_WINDOW_) return true;
    if (idObject != OBJID_CLIENT_) return false;
    static const char *const kStdClient[] = {
        "button", "static", "edit", "combobox", "#32770", "#32769", "scrollbar",
        "msctls_statusbar32", "toolbarwindow32", "msctls_progress32", "sysanimate32",
        "systabcontrol32", "msctls_hotkey32", "sysheader32", "msctls_trackbar32",
        "syslistview32", "msctls_updown32", "tooltips_class32", "systreeview32",
        "sysdatetimepick32", "sysipaddress32"
    };
    for (const char *c : kStdClient) {
        if (acc_class_name_ieq(cls, n, c)) return false;
    }
    return true;
}

static WINAPI HRESULT tt_CreateStdAccessibleObject(HWND hwnd, LONG idObject, const GUID *riid, void **ppvObject)
{
    if (!tt::com_clear(ppvObject)) return E_INVALIDARG_;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    bool is_null_cursor = (!hwnd && idObject == OBJID_CURSOR_);
    if (!is_null_cursor && (!hwnd || (!tt_window_get(hwnd) && !tt_xwin_owner(hwnd, nullptr)))) {
        if (idObject != 0) tt_set_last_error(1400u /* ERROR_INVALID_WINDOW_HANDLE */);
        return E_FAIL;
    }
    /* the standard objects: OBJID_WINDOW (0) down to OBJID_CURSOR (-9); any other id has none */
    if (idObject > OBJID_WINDOW_ || idObject < OBJID_CURSOR_) return E_FAIL;
    if (hwnd && acc_class_needs_query_idx(hwnd, idObject)) {
        typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
        static void *slot_;
        auto pSm = (sm_t)tt_cached_builtin(&slot_, "user32", "SendMessageW");
        if (pSm) pSm(hwnd, 0x003Du /* WM_GETOBJECT */, 0, (LPARAM)OBJID_QUERYCLASSNAMEIDX_);
    }
    GUID iid = {};
    memcpy(&iid, riid, sizeof iid);
    StdAccessible *acc = new (std::nothrow) StdAccessible(hwnd, idObject);
    if (!acc) return E_OUTOFMEMORY;
    HRESULT hr = acc->QueryInterface(iid, ppvObject);
    acc->Release();
    return hr;
}

static WINAPI HRESULT tt_AccessibleObjectFromWindow(HWND hwnd, DWORD dwId, const GUID *riid, void **ppvObject)
{
    if (!tt::com_clear(ppvObject)) return E_INVALIDARG_;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG_;
    if (!hwnd && dwId == (DWORD)OBJID_CURSOR_)
        return tt_CreateStdAccessibleObject(nullptr, OBJID_CURSOR_, riid, ppvObject);
    if (!hwnd || (!tt_window_get(hwnd) && !tt_xwin_owner(hwnd, nullptr))) {
        if (dwId != 0) tt_set_last_error(1400u /* ERROR_INVALID_WINDOW_HANDLE */);
        return E_FAIL;
    }

    typedef LRESULT (WINAPI *smto_t)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, DWORD_PTR *);
    static void *slot_;
    auto pSmto = (smto_t)tt_cached_builtin(&slot_, "user32", "SendMessageTimeoutW");
    if (pSmto) {
        bool got = false;
        LRESULT lr = 0;
        {
            tt::GuestScratch<DWORD_PTR> lres;
            if (lres) {
                *lres.get() = 0;
                tt::UnwindUndo lr_undo(lres.heap ? (void *)lres.get() : nullptr, [](void *p) { tt_heap_free(p); });
                LRESULT ok = pSmto(hwnd, 0x003Du /* WM_GETOBJECT */, (WPARAM)0xFFFFFFFFu, (LPARAM)(DWORD)dwId, 0x2u /* SMTO_ABORTIFHUNG */, 1000, lres.get());
                lr_undo.end();
                if (ok) {
                    got = true;
                    lr = (LRESULT)*lres.get();
                }
            }
        }
        if (got) {
            if (lr > 0) return tt_ObjectFromLresult(lr, riid, 0, ppvObject);
            if (lr < 0) return (HRESULT)lr;
        }
    }
    return tt_CreateStdAccessibleObject(hwnd, (LONG)dwId, riid, ppvObject);
}

static bool acc_poke_out(IAccessible_acc **ppacc, AccVar_ *pvarChild, IAccessible_acc *obj, const AccVar_ &v)
{
    if (!tt_probe_poke_copy(pvarChild, &v, sizeof v)) return false;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppacc), obj)) {
        AccVar_ empty = {};
        (void)tt_probe_poke_copy(pvarChild, &empty, sizeof empty);
        return false;
    }
    return true;
}

static WINAPI HRESULT tt_AccessibleObjectFromEvent(HWND hwnd, DWORD dwId, DWORD dwChildId, IAccessible_acc **ppacc, AccVar_ *pvarChild)
{
    if (!ppacc || !pvarChild || !tt_mem_writable(ppacc, sizeof(*ppacc)) || !tt_mem_writable(pvarChild, sizeof(*pvarChild)))
        return E_INVALIDARG_;
    AccVar_ empty = {};
    if (!tt::com_clear(ppacc) || !tt_probe_poke_copy(pvarChild, &empty, sizeof empty))
        return E_INVALIDARG_;

    IAccessible_acc *acc = nullptr;
    HRESULT hr = tt_AccessibleObjectFromWindow(hwnd, dwId, &IID_IAccessible_acc, (void **)&acc);
    if (hr < 0 || !acc) return hr < 0 ? hr : E_FAIL;

    if (dwChildId == (DWORD)CHILDID_SELF_) {
        AccVar_ v = {}; v.vt = VT_I4; v.lVal = CHILDID_SELF_;
        if (!acc_poke_out(ppacc, pvarChild, acc, v)) {
            tt::com_release_safe(acc);
            return E_POINTER;
        }
        return S_OK;
    }

    tt::CallRefs refs;
    refs.hold(acc, acc_com_rel);
    AccVar_ cv = {};
    cv.vt = VT_I4;
    cv.lVal = (LONG)dwChildId;
    IDispatch_acc *child = nullptr;
    if (tt_probe_com_slots(acc, { 9 }, false)) {
        { tt::AppCall app; hr = acc->get_accChild(cv, &child); }
    } else {
        hr = E_FAIL;
    }
    if (hr >= 0 && child) {
        refs.hold(child, acc_com_rel);
        IAccessible_acc *child_acc = nullptr;
        HRESULT qhr = E_NOINTERFACE;
        if (tt_probe_com_slots(child, { 0 }, false)) {
            GUID iid_acc = IID_IAccessible_acc;
            tt::AppCall app;
            qhr = child->QueryInterface(iid_acc, (void **)&child_acc);
        }
        if (qhr >= 0 && child_acc) refs.hold(child_acc, acc_com_rel);
        refs.undo(child);
        refs.undo(acc);
        if (qhr < 0 || !child_acc) return qhr < 0 ? qhr : E_NOINTERFACE;
        AccVar_ v = {}; v.vt = VT_I4; v.lVal = CHILDID_SELF_;
        if (hr == S_OK) {
            AccDAWrapper *wrap = new (std::nothrow) AccDAWrapper(child_acc);
            if (!wrap) return E_OUTOFMEMORY;
            if (!acc_poke_out(ppacc, pvarChild, wrap, v)) {
                refs.give(child_acc);
                wrap->Release();
                return E_POINTER;
            }
            refs.give(child_acc);
        } else {
            /* Win11 returns the child directly without DA wrapper when get_accChild returned S_FALSE. */
            if (!acc_poke_out(ppacc, pvarChild, child_acc, v)) return E_POINTER;
            refs.give(child_acc);
        }
        return S_OK;
    }
    AccDAWrapper *wrap = new (std::nothrow) AccDAWrapper(acc);
    if (!wrap) return E_OUTOFMEMORY;
    AccVar_ v = {}; v.vt = VT_I4; v.lVal = (LONG)dwChildId;
    if (!acc_poke_out(ppacc, pvarChild, wrap, v)) {
        refs.give(acc);
        wrap->Release();
        return E_POINTER;
    }
    refs.give(acc);
    return S_OK;
}

static WINAPI HRESULT tt_AccessibleObjectFromPoint(POINT ptScreen, IAccessible_acc **ppacc, AccVar_ *pvarChild)
{
    if (!ppacc || !pvarChild || !tt_mem_writable(ppacc, sizeof(*ppacc)) || !tt_mem_writable(pvarChild, sizeof(*pvarChild)))
        return E_INVALIDARG_;
    AccVar_ empty = {};
    if (!tt::com_clear(ppacc) || !tt_probe_poke_copy(pvarChild, &empty, sizeof empty))
        return E_INVALIDARG_;

    typedef HWND (WINAPI *wfp_t)(POINT);
    static void *slot_;
    auto pWfp = (wfp_t)tt_cached_builtin(&slot_, "user32", "WindowFromPoint");
    HWND hwnd = pWfp ? pWfp(ptScreen) : nullptr;
    if (!hwnd) return E_FAIL;

    IAccessible_acc *cur = nullptr;
    HRESULT hr = tt_AccessibleObjectFromWindow(hwnd, (DWORD)OBJID_CLIENT_, &IID_IAccessible_acc, (void **)&cur);
    if (hr < 0 || !cur) {
        hr = tt_AccessibleObjectFromWindow(hwnd, (DWORD)OBJID_WINDOW_, &IID_IAccessible_acc, (void **)&cur);
        if (hr < 0 || !cur) return hr < 0 ? hr : E_FAIL;
    }

    tt::CallRefs refs;
    refs.hold(cur, acc_com_rel);
    IAccessible_acc *seen_sbo[64];
    size_t seen_n = 0;
    std::vector<IAccessible_acc *> *seen_ov = nullptr;
    tt::UnwindUndo seen_undo(nullptr, [](void *p) { delete static_cast<std::vector<IAccessible_acc *> *>(p); });
    auto finish = [&](HRESULT res) {
        seen_undo.end();
        delete seen_ov;
        return res;
    };
    auto visit = [&](IAccessible_acc *x) -> bool {
        for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == x) return false;
        if (seen_ov) for (IAccessible_acc *s : *seen_ov) if (s == x) return false;
        if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
        if (!seen_ov) {
            seen_ov = new (std::nothrow) std::vector<IAccessible_acc *>();
            if (!seen_ov) return false;
            seen_undo.held(seen_ov);
        }
        if (!tt::try_vec_grow(*seen_ov, seen_ov->size() + 1u)) return false;
        seen_ov->push_back(x);
        return true;
    };
    while (visit(cur)) {
        if (!tt_probe_com_slots(cur, { 24 }, false)) return finish(E_FAIL);
        AccVar_ hit = {};
        { tt::AppCall app; hr = cur->accHitTest(ptScreen.x, ptScreen.y, &hit); }
        if (hr < 0) return finish(hr);
        if (hit.vt == VT_I4) {
            if (!acc_poke_out(ppacc, pvarChild, cur, hit)) return finish(E_POINTER);
            refs.give(cur);
            return finish(S_OK);
        }
        if (hit.vt == VT_DISPATCH && hit.pdispVal) {
            IAccessible_acc *next = nullptr;
            if (!tt_probe_com_slots(hit.pdispVal, { 0 }, false)) {
                tt::com_release_safe(static_cast<tt::IUnknown *>(hit.pdispVal));
                return finish(E_FAIL);
            }
            refs.hold(hit.pdispVal, acc_com_rel);
            { GUID iid_acc = IID_IAccessible_acc; tt::AppCall app; hr = static_cast<tt::IUnknown *>(hit.pdispVal)->QueryInterface(iid_acc, (void **)&next); }
            if (hr >= 0 && next) refs.hold(next, acc_com_rel);
            refs.undo(hit.pdispVal);
            if (hr < 0 || !next) return finish(hr < 0 ? hr : E_FAIL);
            if (next == cur) {
                refs.undo(next);
                AccVar_ self = {}; self.vt = VT_I4; self.lVal = CHILDID_SELF_;
                if (!acc_poke_out(ppacc, pvarChild, cur, self)) return finish(E_POINTER);
                refs.give(cur);
                return finish(S_OK);
            }
            refs.undo(cur);
            cur = next;
            continue;
        }
        acc_var_clear(&hit);
        AccVar_ self = {}; self.vt = VT_I4; self.lVal = CHILDID_SELF_;
        if (!acc_poke_out(ppacc, pvarChild, cur, self)) return finish(E_POINTER);
        refs.give(cur);
        return finish(S_OK);
    }
    return finish(E_FAIL);
}

static WINAPI HRESULT tt_AccessibleChildren(IAccessible_acc *paccContainer, LONG iChildStart, LONG cChildren, AccVar_ *rgvarChildren, LONG *pcObtained)
{
    if (!paccContainer || !pcObtained || !rgvarChildren || iChildStart < 0 || cChildren < 0 ||
        !tt_mem_writable(pcObtained, sizeof(*pcObtained)) ||
        !tt_probe_write_array(rgvarChildren, (size_t)cChildren, sizeof(AccVar_)) ||
        !tt_probe_com_slots(paccContainer, { 0 }, false)) {
        tt_set_last_error(ERROR_SUCCESS);
        return E_INVALIDARG_;
    }
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcObtained), 0u)) {
        tt_set_last_error(ERROR_SUCCESS);
        return E_INVALIDARG_;
    }
    if (cChildren > 0 && !tt_poke_zero(rgvarChildren, (size_t)cChildren * sizeof(AccVar_))) {
        tt_set_last_error(ERROR_SUCCESS);
        return E_INVALIDARG_;
    }

    /* Prefer IEnumVARIANT when the IAccessible container exposes it (Chromium/WinForms/MSAA). */
    IEnumVARIANT_acc *ev = nullptr;
    HRESULT qhr = E_NOINTERFACE;
    { GUID iid_ev = IID_IEnumVARIANT_acc; tt::AppCall app; qhr = paccContainer->QueryInterface(iid_ev, (void **)&ev); }
    if (qhr == S_OK && ev) {
        if (cChildren == 0) {
            tt::com_release_safe(ev);
            return S_OK;
        }
        bool ev_ok = iChildStart > 0 ? tt_probe_com_slots(ev, { 3, 4, 5 }, false) : tt_probe_com_slots(ev, { 3, 5 }, false);
        if (!ev_ok) { tt::com_release_safe(ev); return E_INVALIDARG_; }
        tt::UnwindUndo ev_undo(static_cast<void *>(ev), acc_com_rel);
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = ev->Reset(); }
        if (hr >= 0 && iChildStart > 0) { tt::AppCall app; hr = ev->Skip((ULONG)iChildStart); }
        if (hr == S_OK) {
            ULONG fetched = 0;
            { tt::AppCall app; hr = ev->Next((ULONG)cChildren, rgvarChildren, &fetched); }
            ev_undo.end();
            tt::com_release_safe(ev);
            if (hr < 0) return hr;
            LONG got_n = (LONG)fetched;
            if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcObtained), (uint32_t)got_n)) return E_POINTER;
            return (got_n == cChildren) ? S_OK : S_FALSE;
        }
        ev_undo.end();
        tt::com_release_safe(ev);
        return hr < 0 ? hr : S_FALSE;
    }

    if (!tt_probe_com_slots(paccContainer, { 8 }, false)) return E_INVALIDARG_;
    LONG total = 0;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = paccContainer->get_accChildCount(&total); }
    if (hr < 0) return hr;
    if (cChildren == 0) return S_OK;
    if (total <= iChildStart) return S_FALSE;
    LONG n = (total - iChildStart < cChildren) ? (total - iChildStart) : cChildren;
    bool has_get_child = tt_probe_com_slots(paccContainer, { 9 }, false);
    tt::CallRefs refs;
    auto *out = new (std::nothrow) std::vector<AccVar_>();
    if (!out) return E_OUTOFMEMORY;
    tt::UnwindUndo out_undo(out, [](void *p) { delete static_cast<std::vector<AccVar_> *>(p); });
    out->reserve((size_t)n);
    for (LONG i = 0; i < n; i++) {
        AccVar_ id = {}; id.vt = VT_I4; id.lVal = iChildStart + i + 1;
        IDispatch_acc *disp = nullptr;
        HRESULT chr = E_FAIL;
        if (has_get_child) { tt::AppCall app; chr = paccContainer->get_accChild(id, &disp); }
        if (chr == S_OK && disp) {
            refs.hold(disp, acc_com_rel);
            AccVar_ dv = {}; dv.vt = VT_DISPATCH; dv.pdispVal = disp;
            out->push_back(dv);
        } else {
            out->push_back(id);
        }
    }
    bool ok = tt_poke_copy(rgvarChildren, out->data(), (size_t)n * sizeof(AccVar_)) &&
              tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcObtained), (uint32_t)n);
    if (!ok) {
        tt_poke_zero(rgvarChildren, (size_t)n * sizeof(AccVar_));
        out_undo.end();
        delete out;
        return E_POINTER;
    }
    for (const AccVar_ &v : *out) {
        if (v.vt == VT_DISPATCH && v.pdispVal) refs.give(v.pdispVal);
    }
    out_undo.end();
    delete out;
    return (n == cChildren) ? S_OK : S_FALSE;
}

static WINAPI HRESULT tt_WindowFromAccessibleObject(IAccessible_acc *pacc, HWND *phwnd)
{
    if (!tt::com_clear(phwnd)) return E_INVALIDARG_;
    if (!pacc || !tt_probe_com_slots(pacc, {}, true)) return E_INVALIDARG_;
    IAccessible_acc *cur = pacc;
    { tt::AppCall app; cur->AddRef(); }
    tt::CallRefs refs;
    refs.hold(cur, acc_com_rel);
    IAccessible_acc *seen_sbo[64];
    size_t seen_n = 0;
    std::vector<IAccessible_acc *> *seen_ov = nullptr;
    tt::UnwindUndo seen_undo(nullptr, [](void *p) { delete static_cast<std::vector<IAccessible_acc *> *>(p); });
    auto finish = [&](HRESULT res) {
        seen_undo.end();
        delete seen_ov;
        return res;
    };
    auto visit = [&](IAccessible_acc *x) -> bool {
        for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == x) return false;
        if (seen_ov) for (IAccessible_acc *s : *seen_ov) if (s == x) return false;
        if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
        if (!seen_ov) {
            seen_ov = new (std::nothrow) std::vector<IAccessible_acc *>();
            if (!seen_ov) return false;
            seen_undo.held(seen_ov);
        }
        if (!tt::try_vec_grow(*seen_ov, seen_ov->size() + 1u)) return false;
        seen_ov->push_back(x);
        return true;
    };
    while (visit(cur)) {
        IOleWindow_acc *ow = nullptr;
        HRESULT qhr = E_NOINTERFACE;
        { GUID iid_ow = IID_IOleWindow_acc; tt::AppCall app; qhr = cur->QueryInterface(iid_ow, (void **)&ow); }
        if (qhr == S_OK && ow) {
            if (tt_probe_com_slots(ow, { 3 }, false)) {
                refs.hold(ow, acc_com_rel);
                HWND h = nullptr;
                HRESULT hr = E_FAIL;
                { tt::AppCall app; hr = ow->GetWindow(&h); }
                refs.undo(ow);
                if (hr == S_OK && h) {
                    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phwnd), h)) return finish(E_POINTER);
                    return finish(S_OK);
                }
            } else {
                tt::com_release_safe(ow);
            }
        }
        AccVar_ start = {};
        start.vt = VT_I4;
        start.lVal = CHILDID_SELF_;
        AccVar_ end = {};
        HRESULT nav_hr = E_FAIL;
        if (tt_probe_com_slots(cur, { 23 }, false)) {
            tt::AppCall app;
            nav_hr = cur->accNavigate(10 /* NAVDIR_INTERNAL_HWND */, start, &end);
        }
        if (nav_hr == S_OK) {
            if (end.vt == VT_I4 && end.lVal != 0) {
                HWND h = (HWND)(intptr_t)(int32_t)end.lVal;
                acc_var_clear(&end);
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phwnd), h)) return finish(E_POINTER);
                return finish(S_OK);
            }
            acc_var_clear(&end);
        }
        if (!tt_probe_com_slots(cur, { 7 }, false)) {
            (void)tt::com_clear(phwnd);
            return finish(E_FAIL);
        }
        IDispatch_acc *parent_disp = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = cur->get_accParent(&parent_disp); }
        if (hr >= 0 && parent_disp) refs.hold(parent_disp, acc_com_rel);
        refs.undo(cur);
        cur = nullptr;
        if (hr != S_OK || !parent_disp) {
            (void)tt::com_clear(phwnd);
            return finish((hr == S_OK) ? S_FALSE : hr);
        }
        if (!tt_probe_com_slots(parent_disp, { 0 }, false)) return finish(E_FAIL);
        { GUID iid_acc = IID_IAccessible_acc; tt::AppCall app; hr = parent_disp->QueryInterface(iid_acc, (void **)&cur); }
        if (hr >= 0 && cur) refs.hold(cur, acc_com_rel);
        refs.undo(parent_disp);
        if (hr < 0 || !cur) return finish(hr < 0 ? hr : E_FAIL);
        if (!tt_probe_com_slots(cur, {}, true)) return finish(E_FAIL);
    }
    return finish(E_FAIL);
}

static WINAPI HANDLE tt_GetProcessHandleFromHwnd(HWND hwnd)
{
    if (!hwnd) return nullptr;
    typedef DWORD (WINAPI *gwtp_t)(HWND, DWORD *);
    typedef HANDLE (WINAPI *op_t)(DWORD, BOOL, DWORD);
    static void *s1_, *s2_;
    auto pGwtp = (gwtp_t)tt_cached_builtin(&s1_, "user32", "GetWindowThreadProcessId");
    auto pOp = (op_t)tt_cached_builtin(&s2_, "kernel32", "OpenProcess");
    DWORD pid = 0;
    if (!pGwtp || !pOp || !pGwtp(hwnd, &pid) || !pid) return nullptr;
    return pOp(0x00100078u /* PROCESS_DUP_HANDLE | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | SYNCHRONIZE */, TRUE, pid);
}

static const GUID exp_IID_IAccessible = { 0x618736e0u, 0x3c3du, 0x11cfu, { 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID exp_IID_IAccessibleHandler = { 0x03022430u, 0xabc4u, 0x11d0u, { 0xbd, 0xe2, 0x00, 0xaa, 0x00, 0x1a, 0x19, 0x53 } };
static const GUID exp_LIBID_Accessibility = { 0x1ea4dbf0u, 0x3c3bu, 0x11cfu, { 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

static WINAPI HRESULT tt_CreateStdAccessibleProxyA(HWND hwnd, const char *pClassName, LONG idObject, const GUID *riid, void **ppvObject)
{
    if (!tt_probe_out_ptr(ppvObject)) return E_INVALIDARG_;
    if (!riid || !tt_mem_readable(riid, sizeof *riid)) return E_INVALIDARG_;
    size_t len = 0;
    if (pClassName && !tt_safe_strnlen(pClassName, 1, SIZE_MAX, &len)) return E_INVALIDARG_;
    return tt_CreateStdAccessibleObject(hwnd, idObject, riid, ppvObject);
}

static WINAPI HRESULT tt_CreateStdAccessibleProxyW(HWND hwnd, const WCHAR *pClassName, LONG idObject, const GUID *riid, void **ppvObject)
{
    if (!tt_probe_out_ptr(ppvObject)) return E_INVALIDARG_;
    if (!riid || !tt_mem_readable(riid, sizeof *riid)) return E_INVALIDARG_;
    size_t len = 0;
    if (pClassName && !tt_safe_strnlen(pClassName, 2, SIZE_MAX, &len)) return E_INVALIDARG_;
    return tt_CreateStdAccessibleObject(hwnd, idObject, riid, ppvObject);
}

struct acc_util_entry {
    HWND hwnd;
    tt_window *win;
    DWORD state;
};
static pthread_mutex_t acc_util_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<acc_util_entry> acc_util_state;

static WINAPI HRESULT tt_AccSetRunningUtilityState(HWND hwndApp, DWORD dwUtilityStateMask, DWORD dwUtilityState)
{
    tt_window *w = hwndApp ? tt_window_get(hwndApp) : nullptr;
    if (!w) return E_INVALIDARG_;
    if (dwUtilityStateMask & ~0x3u) return E_INVALIDARG_; /* ANRUS_ON_SCREEN_KEYBOARD_ACTIVE | ANRUS_TOUCH_MODIFICATION_ACTIVE */
    tt::SysvScopedLock l(acc_util_lock);
    bool found = false;
    size_t keep = 0;
    for (size_t i = 0; i < acc_util_state.size(); i++) {
        if (tt_window_get(acc_util_state[i].hwnd) != acc_util_state[i].win) continue;
        if (acc_util_state[i].hwnd == hwndApp && acc_util_state[i].win == w) {
            acc_util_state[i].state = (acc_util_state[i].state & ~dwUtilityStateMask) | (dwUtilityState & dwUtilityStateMask);
            found = true;
        }
        if (keep != i) acc_util_state[keep] = acc_util_state[i];
        keep++;
    }
    acc_util_state.resize(keep);
    if (!found) {
        if (!tt::try_vec_grow(acc_util_state, acc_util_state.size() + 1)) return E_OUTOFMEMORY;
        acc_util_state.push_back(acc_util_entry{ hwndApp, w, dwUtilityState & dwUtilityStateMask });
    }
    return S_OK;
}

static WINAPI HRESULT tt_AccGetRunningUtilityState(HWND hwndApp, DWORD dwUtilityStateMask, DWORD *pdwUtilityState)
{
    if (!pdwUtilityState || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwUtilityState), 0u)) return E_INVALIDARG_;
    tt_window *w = hwndApp ? tt_window_get(hwndApp) : nullptr;
    if (!w) {
        if (hwndApp && tt_xwin_owner(hwndApp, nullptr)) return S_OK;
        return E_INVALIDARG_;
    }
    DWORD st = 0;
    {
        tt::SysvScopedLock l(acc_util_lock);
        size_t keep = 0;
        for (size_t i = 0; i < acc_util_state.size(); i++) {
            if (tt_window_get(acc_util_state[i].hwnd) != acc_util_state[i].win) continue;
            if (acc_util_state[i].hwnd == hwndApp && acc_util_state[i].win == w) st = acc_util_state[i].state;
            if (keep != i) acc_util_state[keep] = acc_util_state[i];
            keep++;
        }
        acc_util_state.resize(keep);
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwUtilityState), st & dwUtilityStateMask) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_AccNotifyTouchInteraction(HWND hwndApp, HWND hwndTarget, POINT ptTarget)
{
    (void)ptTarget;
    if (!hwndApp || !tt_window_get(hwndApp)) return E_INVALIDARG_;
    if (hwndTarget && !tt_window_get(hwndTarget)) return E_INVALIDARG_;
    return S_OK;
}

/* ------------------------------------------------------------------ virtual desktops: there is one */

namespace tt_shell_ext_com {
struct IVirtualDesktopManager_ : tt::IUnknown {
    virtual HRESULT WINAPI IsWindowOnCurrentVirtualDesktop(HWND, BOOL *) = 0;
    virtual HRESULT WINAPI GetWindowDesktopId(HWND, GUID *) = 0;
    virtual HRESULT WINAPI MoveWindowToDesktop(HWND, const GUID &) = 0;
};
} // namespace tt_shell_ext_com
namespace {
using tt_shell_ext_com::IVirtualDesktopManager_;
TT_GUID(CLSID_VirtualDesktopManager_, 0xaa509086, 0x5ca9, 0x4c25, 0x8f, 0x95, 0x58, 0x9d, 0x3c, 0x07, 0xb4, 0x8a);
TT_GUID(IID_IVirtualDesktopManager_, 0xa5cd92ff, 0x29be, 0x454c, 0x8d, 0x04, 0xd8, 0x28, 0x79, 0xfb, 0x3f, 0x1b);
TT_GUID(desktop_id, 0x7469746e, 0x6961, 0x4400, 0x80, 0x00, 0x64, 0x65, 0x73, 0x6b, 0x00, 0x01);   /* the one desktop */
struct VirtualDesktops final : tt::Com<VirtualDesktops, IVirtualDesktopManager_> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = qi(iid, out, { &IID_IVirtualDesktopManager_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out, true) : hr;
    }
    HRESULT WINAPI IsWindowOnCurrentVirtualDesktop(HWND h, BOOL *on) override
    {
        if (!on || !tt_mem_writable(on, sizeof(*on))) return (HRESULT)0x80004003;
        if (!tt_window_get(h)) return E_INVALIDARG_;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(on), TRUE) ? 0 : (HRESULT)0x80004003;
    }
    HRESULT WINAPI GetWindowDesktopId(HWND h, GUID *id) override
    {
        if (!id || !tt_mem_writable(id, sizeof(*id))) return (HRESULT)0x80004003;
        if (!tt_window_get(h)) return E_INVALIDARG_;
        return tt_probe_poke_copy(id, &desktop_id, sizeof(GUID)) ? 0 : (HRESULT)0x80004003;
    }
    HRESULT WINAPI MoveWindowToDesktop(HWND h, const GUID &id) override
    {
        const GUID *pid = tt_refiid_ptr(id);
        if (!pid || !tt_mem_readable(pid, sizeof(GUID))) return E_INVALIDARG_;
        if (!tt_window_get(h)) return E_INVALIDARG_;
        GUID g = {};
        memcpy(&g, pid, sizeof(GUID));
        return g == desktop_id ? 0 : E_INVALIDARG_;
    }
};
HRESULT create_virtual_desktops(const GUID &iid, void **out)
{
    VirtualDesktops *v = new (std::nothrow) VirtualDesktops();
    if (!v) return E_OUTOFMEMORY;
    HRESULT hr = v->QueryInterface(iid, out);
    v->Release();
    return hr;
}
}
TT_COM_CLASS(VirtualDesktopManager, CLSID_VirtualDesktopManager_, create_virtual_desktops)

/* the process's explicit AppUserModelID: stored in PEB->ProcessParameters->WindowTitle with
 * STARTF_TITLEISAPPID (0x1000) | 0x4000 in WindowFlags, matching Windows' shell32/shcore. */
static pthread_mutex_t appid_lock = PTHREAD_MUTEX_INITIALIZER;
static WCHAR *explicit_appid_owned;
static RTL_USER_PROCESS_PARAMETERS *process_params(bool need_write = false)
{
    uint8_t *peb = tt_thread_has_teb() ? *(uint8_t *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
    if (!peb || !tt_mem_readable(peb + PEB_ProcessParameters, sizeof(void *))) return nullptr;
    RTL_USER_PROCESS_PARAMETERS *p = nullptr;
    memcpy(&p, peb + PEB_ProcessParameters, sizeof p);
    if (!p || !(need_write ? tt_mem_writable(p, sizeof *p) : tt_mem_readable(p, sizeof *p))) return nullptr;
    return p;
}
static WINAPI HRESULT tt_SetCurrentProcessExplicitAppUserModelID(const WCHAR *id)
{
    std::u16string tmp;
    if (!id || !tt_read_guest_wstr(id, tmp, 128)) return E_INVALIDARG_;
    size_t n = tmp.size();
    WCHAR *copy = (WCHAR *)tt_heap_alloc((n + 1) * sizeof(WCHAR), false);
    if (!copy) return (HRESULT)0x8007000E;   /* E_OUTOFMEMORY */
    memcpy(copy, tmp.c_str(), (n + 1) * sizeof(WCHAR));
    WCHAR *old = nullptr;
    {
        tt::SysvScopedLock lk(appid_lock);
        old = explicit_appid_owned;
        explicit_appid_owned = copy;
        if (RTL_USER_PROCESS_PARAMETERS *p = process_params(true)) {
            DWORD cur_flags = 0;
            if (tt_peek_u32(&p->WindowFlags, &cur_flags)) {
                USHORT len_b = (USHORT)(n * sizeof(WCHAR));
                USHORT max_b = (USHORT)((n + 1) * sizeof(WCHAR));
                (void)tt_poke(&p->WindowTitle.Buffer, copy);
                (void)tt_poke_copy(&p->WindowTitle.Length, &len_b, sizeof len_b);
                (void)tt_poke_copy(&p->WindowTitle.MaximumLength, &max_b, sizeof max_b);
                (void)tt_poke(&p->WindowFlags, (cur_flags & ~0x800u /* STARTF_TITLEISLINKNAME */) | 0x1000u /* STARTF_TITLEISAPPID */ | 0x4000u);
            }
        }
    }
    if (old) tt_heap_free(old);
    return 0;
}
static WINAPI HRESULT tt_GetCurrentProcessExplicitAppUserModelID(WCHAR **out)
{
    if (!tt::com_clear(out)) return E_INVALIDARG_;
    std::u16string snap;
    bool have = false;
    {
        tt::SysvScopedLock lk(appid_lock);
        RTL_USER_PROCESS_PARAMETERS *p = process_params();
        DWORD flags = 0;
        void *buf = nullptr;
        USHORT len_bytes = 0;
        if (p && tt_peek_u32(&p->WindowFlags, &flags) && (flags & 0x1000u /* STARTF_TITLEISAPPID */) &&
            tt_peek_ptr(&p->WindowTitle.Buffer, &buf) && buf && tt_peek_u16(&p->WindowTitle.Length, &len_bytes)) {
            size_t chars = len_bytes / sizeof(WCHAR);
            if (chars <= 32768) {
                if (!tt::try_str_reserve(snap, chars)) return (HRESULT)0x8007000E;
                snap.resize(chars);
                if (!chars || tt_peek_copy(snap.data(), buf, chars * sizeof(WCHAR))) have = true;
                else snap.clear();
            }
        }
    }
    if (!have) return (HRESULT)0x80004005;   /* E_FAIL: none was set */
    size_t bytes = (snap.size() + 1) * sizeof(WCHAR);
    WCHAR *res = (WCHAR *)co_alloc(bytes);
    if (!res) return (HRESULT)0x8007000E;
    if (!snap.empty()) memcpy(res, snap.data(), snap.size() * sizeof(WCHAR));
    res[snap.size()] = 0;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), res)) {
        tt_CoTaskMemFree(res);
        return E_INVALIDARG_;
    }
    return 0;
}

/* ================================================================== Win26100 SHELL32 Extensions (100) */

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);

static WINAPI HRESULT tt_shell32_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_shell32_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_shell32_DllUnregisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_shell32_DllInstall(BOOL bInstall, const WCHAR *pszCmdLine)
{
    (void)bInstall; (void)pszCmdLine;
    return S_OK;
}
static WINAPI HRESULT tt_shell32_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    GUID c = {}, i = {};
    memcpy(&c, rclsid, sizeof(GUID));
    memcpy(&i, riid, sizeof(GUID));
    HRESULT hr = tt_com_builtin_class_object(c, i, ppv);
    return hr == REGDB_E_CLASSNOTREG ? (HRESULT)0x80040111u : hr;
}
static WINAPI HRESULT tt_shell32_DllGetActivationFactory(void *activatableClassId, void **factory)
{
    if (!tt::com_clear(factory)) return E_POINTER;
    if (!activatableClassId) return E_INVALIDARG;
    auto fn = (HRESULT (WINAPI *)(void *, void **))TT_BL_CACHED("windows.storage", "DllGetActivationFactory");
    return fn ? fn(activatableClassId, factory) : (HRESULT)0x80040111u;
}
struct DLLVERSIONINFO_s32 {
    DWORD cbSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformID;
};
static WINAPI TT_NOSP HRESULT tt_shell32_DllGetVersion(DLLVERSIONINFO_s32 *pdvi)
{
    if (!pdvi) return E_INVALIDARG;
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, pdvi, sizeof(cb))) return E_INVALIDARG;
    if (cb < sizeof(DLLVERSIONINFO_s32) || !tt_mem_writable(pdvi, sizeof(DLLVERSIONINFO_s32)))
        return E_INVALIDARG;
    DLLVERSIONINFO_s32 out = { cb, TT_WIN_MAJOR, TT_WIN_MINOR, TT_WIN_BUILD, 2 /* DLLVER_PLATFORM_NT */ };
    return tt_poke_copy(pdvi, &out, sizeof(out)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_SHCreateSessionKey(DWORD samDesired, HANDLE *phkey)
{
    if (!tt::com_clear(phkey)) return E_INVALIDARG;
    if (!samDesired) return (HRESULT)0x80070005; /* E_ACCESSDENIED */
    DWORD session = 0;
    auto pPid = ((BOOL (WINAPI *)(DWORD, DWORD *))TT_BL_CACHED("kernel32", "ProcessIdToSessionId"));
    auto pCur = ((DWORD (WINAPI *)(void))TT_BL_CACHED("kernel32", "GetCurrentProcessId"));
    if (pPid && pCur) pPid(pCur(), &session);
    char kbuf[128];
    snprintf(kbuf, sizeof(kbuf), "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SessionInfo\\%u", session);
    WCHAR wk[128];
    size_t i = 0;
    for (; kbuf[i] && i + 1 < 128; i++) wk[i] = (WCHAR)(unsigned char)kbuf[i];
    wk[i] = 0;
    typedef LONG (WINAPI *rck_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    auto pRck = (rck_t)TT_BL_CACHED("advapi32", "RegCreateKeyExW");
    if (!pRck) return E_NOTIMPL;
    HANDLE hk = nullptr;
    LONG err = pRck((HANDLE)(uintptr_t)0x80000001u, wk, 0, nullptr, 1 /* REG_OPTION_VOLATILE */, samDesired, nullptr, &hk, nullptr);
    if (err != 0) return (HRESULT)(0x80070000u | (err & 0xFFFFu));
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(phkey), hk)) {
        if (auto pClose = (LONG (WINAPI *)(HANDLE))TT_BL_CACHED("advapi32", "RegCloseKey")) pClose(hk);
        return E_POINTER;
    }
    return S_OK;
}

/* ---- RealShellExecute* / DragQueryFileAorW / SHCreateProcessAsUserW ---- */
static WINAPI HINSTANCE tt_RealShellExecuteW(HWND hwnd, const WCHAR *lpOp, const WCHAR *lpFile,
    const WCHAR *lpParams, const WCHAR *lpDir, WCHAR *lpResult, const WCHAR *lpTitle,
    void *lpReserved, WORD wShow, HANDLE *lphProcess)
{
    (void)lpResult; (void)lpTitle; (void)lpReserved;
    if (lphProcess) (void)tt::com_clear(lphProcess);
    return tt_ShellExecuteW(hwnd, lpOp, lpFile, lpParams, lpDir, (int)wShow);
}
static WINAPI HINSTANCE tt_RealShellExecuteA(HWND hwnd, const char *lpOp, const char *lpFile,
    const char *lpParams, const char *lpDir, char *lpResult, const char *lpTitle,
    void *lpReserved, WORD wShow, HANDLE *lphProcess)
{
    (void)lpResult; (void)lpTitle; (void)lpReserved;
    if (lphProcess) (void)tt::com_clear(lphProcess);
    return tt_ShellExecuteA(hwnd, lpOp, lpFile, lpParams, lpDir, (int)wShow);
}
static WINAPI HINSTANCE tt_RealShellExecuteExW(HWND hwnd, const WCHAR *lpOp, const WCHAR *lpFile,
    const WCHAR *lpParams, const WCHAR *lpDir, WCHAR *lpResult, const WCHAR *lpTitle,
    void *lpReserved, WORD wShow, HANDLE *lphProcess, DWORD dwHotKey)
{
    (void)dwHotKey;
    return tt_RealShellExecuteW(hwnd, lpOp, lpFile, lpParams, lpDir, lpResult, lpTitle, lpReserved, wShow, lphProcess);
}
static WINAPI HINSTANCE tt_RealShellExecuteExA(HWND hwnd, const char *lpOp, const char *lpFile,
    const char *lpParams, const char *lpDir, char *lpResult, const char *lpTitle,
    void *lpReserved, WORD wShow, HANDLE *lphProcess, DWORD dwHotKey)
{
    (void)dwHotKey;
    return tt_RealShellExecuteA(hwnd, lpOp, lpFile, lpParams, lpDir, lpResult, lpTitle, lpReserved, wShow, lphProcess);
}
static WINAPI UINT tt_DragQueryFileAorW(HANDLE hDrop, UINT iFile, void *lpszFile, UINT cch, BOOL fNeedAnsi, BOOL fShorten)
{
    (void)fShorten;
    return fNeedAnsi ? tt_DragQueryFileA(hDrop, iFile, (char *)lpszFile, cch)
                     : tt_DragQueryFileW(hDrop, iFile, (WCHAR *)lpszFile, cch);
}
struct SHCREATEPROCESSINFOW_s32 {
    DWORD cbSize;
    ULONG fMask;
    HWND hwnd;
    const WCHAR *pszFile;
    const WCHAR *pszParameters;
    const WCHAR *pszCurrentDirectory;
    HANDLE hUserToken;
    void *lpProcessAttributes;
    void *lpThreadAttributes;
    BOOL bInheritHandles;
    DWORD dwCreationFlags;
    void *lpStartupInfo;
    void *lpProcessInformation;
};
static WINAPI BOOL tt_SHCreateProcessAsUserW(SHCREATEPROCESSINFOW_s32 *pscpi)
{
    SHCREATEPROCESSINFOW_s32 info;
    if (!pscpi || !tt_peek_copy(&info, pscpi, sizeof(info)) || info.cbSize < sizeof(info)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const bool has_file = info.pszFile != nullptr;
    const bool has_params = info.pszParameters != nullptr;
    const bool has_dir = info.pszCurrentDirectory != nullptr;
    std::u16string file_s, params_s, dir_s;
    bool oom = false;
    if ((has_file && !tt_peek_guest_wstr(info.pszFile, file_s, false, &oom)) ||
        (has_params && !tt_peek_guest_wstr(info.pszParameters, params_s, false, &oom)) ||
        (has_dir && !tt_peek_guest_wstr(info.pszCurrentDirectory, dir_s, false, &oom))) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!has_file && !has_params) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<WCHAR> cmd_buf;
    size_t cmd_need = 0;
    if (has_file) {
        size_t extra = (!params_s.empty() ? params_s.size() + 1u : 0u);
        if (!tt::checked_add(file_s.size(), extra, &cmd_need) || !tt::checked_add(cmd_need, (size_t)3u, &cmd_need) ||
            !tt::try_vec_grow(cmd_buf, cmd_need)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        cmd_buf.push_back('"');
        cmd_buf.insert(cmd_buf.end(), file_s.begin(), file_s.end());
        cmd_buf.push_back('"');
        if (!params_s.empty()) {
            cmd_buf.push_back(' ');
            cmd_buf.insert(cmd_buf.end(), params_s.begin(), params_s.end());
        }
        cmd_buf.push_back(0);
    } else {
        if (!tt::checked_add(params_s.size(), (size_t)1u, &cmd_need) || !tt::try_vec_grow(cmd_buf, cmd_need)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        cmd_buf.insert(cmd_buf.end(), params_s.begin(), params_s.end());
        cmd_buf.push_back(0);
    }
    const WCHAR *app = has_file ? (const WCHAR *)file_s.c_str() : nullptr;
    WCHAR *cmd = cmd_buf.empty() ? nullptr : cmd_buf.data();
    const WCHAR *dir = has_dir ? (const WCHAR *)dir_s.c_str() : nullptr;
    if (info.hUserToken) {
        auto cpau = (BOOL (WINAPI *)(HANDLE, const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *))
            TT_BL_CACHED("advapi32", "CreateProcessAsUserW");
        if (!cpau) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
        return cpau(info.hUserToken, app, cmd,
                    info.lpProcessAttributes, info.lpThreadAttributes,
                    info.bInheritHandles, info.dwCreationFlags, nullptr, dir,
                    info.lpStartupInfo, info.lpProcessInformation);
    }
    auto cp = (BOOL (WINAPI *)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *))
        TT_BL_CACHED("kernel32", "CreateProcessW");
    if (!cp) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return cp(app, cmd,
              info.lpProcessAttributes, info.lpThreadAttributes,
              info.bInheritHandles, info.dwCreationFlags, nullptr, dir,
              info.lpStartupInfo, info.lpProcessInformation);
}

/* ---- Assoc* / ChangeNotify / Token / Explorer ---- */
namespace tt_shell_ext_com {
static constexpr GUID IID_IQueryAssociations_se_ = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe, 0xe6, 0x00, 0x00, 0xf8, 0x05, 0xca, 0x57 } };
struct IQueryAssociations_se_ : tt::IUnknown {
    virtual HRESULT WINAPI Init(DWORD flags, const WCHAR *assoc, HANDLE progid, HWND hwnd) = 0;
    virtual HRESULT WINAPI GetString(DWORD flags, int str, const WCHAR *extra, WCHAR *out, DWORD *len) = 0;
    virtual HRESULT WINAPI GetKey(DWORD flags, int key, const WCHAR *extra, HANDLE *out) = 0;
    virtual HRESULT WINAPI GetData(DWORD flags, int data, const WCHAR *extra, void *out, DWORD *len) = 0;
    virtual HRESULT WINAPI GetEnum(DWORD flags, int what, const WCHAR *extra, const GUID &iid, void **out) = 0;
};
} // namespace tt_shell_ext_com

namespace {
struct AssocElem_se_ { int ac; HANDLE key; const WCHAR *cls; };

HRESULT assoc_create_one_elem(const AssocElem_se_ &e, const GUID &iid, void **ppv)
{
    size_t n = 0;
    bool str = e.cls && tt_safe_cwcsnlen(e.cls, 32768, &n) && n < 32768;
    DWORD flags = 0;
    const WCHAR *assoc = nullptr;
    HANDLE key = nullptr;
    wstr sys;
    switch (e.ac) {
    case 0: case 1: case 3: case 5: key = e.key; break;   /* SHELL_KEY, PROGID_KEY, CLSID_KEY, APP_KEY */
    case 8: assoc = (const WCHAR *)u"Folder"; break;
    case 9: assoc = (const WCHAR *)u"*"; break;
    case 7:   /* SYSTEMEXT_STR: HKCR\SystemFileAssociations\<ext> */
        if (str) { sys = (const WCHAR *)u"SystemFileAssociations\\"; sys += e.cls; assoc = sys.c_str(); }
        break;
    case 6: flags = 0x2 /* ASSOCF_INIT_BYEXENAME */; [[fallthrough]];
    default: if (str) assoc = e.cls; break;   /* PROGID_STR, CLSID_STR, APP_STR, FIXED_PROGID_STR, PROTOCOL_STR */
    }
    return tt_assoc_create_inited(flags, assoc, key, iid, ppv);
}

struct MultiQueryAssociations final : tt::Com<MultiQueryAssociations, tt_shell_ext_com::IQueryAssociations_se_> {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<tt::ComPtr<tt_shell_ext_com::IQueryAssociations_se_>> items;
    ~MultiQueryAssociations() { pthread_mutex_destroy(&lock); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &tt_shell_ext_com::IID_IQueryAssociations_se_ });
    }
    bool snapshot(std::vector<tt::ComPtr<tt_shell_ext_com::IQueryAssociations_se_>> &out)
    {
        tt::SysvScopedLock lk(lock);
        size_t bytes = 0;
        if (items.empty()) return true;
        if (items.size() > out.max_size() || !tt::checked_mul(items.size(), sizeof(items[0]), &bytes) || !tt::try_alloc_probe(bytes))
            return false;
        out = items;
        return true;
    }
    HRESULT WINAPI Init(DWORD flags, const WCHAR *assoc, HANDLE progid, HWND) override
    {
        void *p = nullptr;
        HRESULT hr = tt_assoc_create_inited(flags, assoc, progid, tt_shell_ext_com::IID_IQueryAssociations_se_, &p);
        if (hr < 0 || !p) return hr;
        tt::ComPtr<tt_shell_ext_com::IQueryAssociations_se_> one(static_cast<tt_shell_ext_com::IQueryAssociations_se_ *>(p));
        std::vector<tt::ComPtr<tt_shell_ext_com::IQueryAssociations_se_>> next, old;
        if (!tt::try_alloc_probe(sizeof(next[0]))) return E_OUTOFMEMORY;
        next.reserve(1);
        next.push_back(std::move(one));
        {
            tt::SysvScopedLock lk(lock);
            old.swap(items);
            items.swap(next);
        }
        return S_OK;
    }
    HRESULT WINAPI GetString(DWORD flags, int str, const WCHAR *extra, WCHAR *out, DWORD *len) override
    {
        if (!len || !tt_mem_writable(len, sizeof(*len))) return E_INVALIDARG;
        DWORD orig_len = 0;
        if (!tt_peek_copy(&orig_len, len, sizeof(orig_len))) return E_INVALIDARG;
        std::vector<tt::ComPtr<tt_shell_ext_com::IQueryAssociations_se_>> list;
        if (!snapshot(list)) return E_OUTOFMEMORY;
        HRESULT last_hr = (HRESULT)0x80070483u; /* HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) */
        for (const auto &it : list) {
            if (!it) continue;
            (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), orig_len);
            HRESULT hr = it->GetString(flags, str, extra, out, len);
            if (hr == S_OK || hr == S_FALSE || hr == E_POINTER || hr == (HRESULT)0x8007007Au) return hr;
            if (hr == E_INVALIDARG && out != nullptr && orig_len == 0) {
                DWORD after = 0;
                if (tt_peek_copy(&after, len, sizeof(after)) && after != 0) return hr;
            }
            last_hr = hr;
        }
        (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), orig_len);
        return last_hr;
    }
    HRESULT WINAPI GetKey(DWORD flags, int key, const WCHAR *extra, HANDLE *out) override
    {
        if (!tt::com_clear(out)) return E_INVALIDARG;
        std::vector<tt::ComPtr<tt_shell_ext_com::IQueryAssociations_se_>> list;
        if (!snapshot(list)) return E_OUTOFMEMORY;
        HRESULT last_hr = (HRESULT)0x80070483u;
        for (const auto &it : list) {
            if (!it) continue;
            HRESULT hr = it->GetKey(flags, key, extra, out);
            if (hr >= 0) return hr;
            last_hr = hr;
        }
        return last_hr;
    }
    HRESULT WINAPI GetData(DWORD flags, int data, const WCHAR *extra, void *out, DWORD *len) override
    {
        DWORD orig_len = 0;
        if (len) {
            if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_copy(&orig_len, len, sizeof(orig_len)))
                return E_INVALIDARG;
        }
        std::vector<tt::ComPtr<tt_shell_ext_com::IQueryAssociations_se_>> list;
        if (!snapshot(list)) return E_OUTOFMEMORY;
        HRESULT last_hr = (HRESULT)0x80070483u;
        bool seen_false = false;
        for (const auto &it : list) {
            if (!it) continue;
            if (len) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), orig_len);
            HRESULT hr = it->GetData(flags, data, extra, out, len);
            if (data == 4 /* ASSOCDATA_HASPERUSERASSOC */ && hr == S_FALSE) {
                seen_false = true;
                continue;
            }
            if (hr == S_OK || hr == S_FALSE || hr == E_POINTER || hr == (HRESULT)0x8007007Au) return hr;
            last_hr = hr;
        }
        if (len) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(len), orig_len);
        return seen_false ? S_FALSE : last_hr;
    }
    HRESULT WINAPI GetEnum(DWORD flags, int what, const WCHAR *extra, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        GUID giid = *piid;
        std::vector<tt::ComPtr<tt_shell_ext_com::IQueryAssociations_se_>> list;
        if (!snapshot(list)) return E_OUTOFMEMORY;
        HRESULT last_hr = E_NOTIMPL_;
        for (const auto &it : list) {
            if (!it) continue;
            HRESULT hr = it->GetEnum(flags, what, extra, giid, out);
            if (hr >= 0) return hr;
            last_hr = hr;
        }
        return last_hr;
    }
};
} // namespace

static WINAPI HRESULT tt_AssocCreateForClasses(const void *rgClasses, ULONG cClasses, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID giid = {};
    if ((cClasses && !rgClasses) || !riid || !tt_peek_copy(&giid, riid, sizeof(giid))) return E_INVALIDARG;
    if (cClasses <= 1) {
        AssocElem_se_ e{};
        if (cClasses) {
            if (!tt_peek_copy(&e, rgClasses, sizeof(e))) return E_INVALIDARG;
        }
        return assoc_create_one_elem(e, giid, ppv);
    }
    size_t elem_bytes = 0;
    if (!tt::checked_mul((size_t)cClasses, sizeof(AssocElem_se_), &elem_bytes) || !tt_mem_readable(rgClasses, elem_bytes))
        return E_INVALIDARG;
    if (giid != IID_IUnknown && giid != tt_shell_ext_com::IID_IQueryAssociations_se_)
        return E_NOINTERFACE;
    std::vector<AssocElem_se_> elems;
    if (cClasses > elems.max_size() || !tt::try_alloc_probe(elem_bytes)) return E_OUTOFMEMORY;
    elems.resize(cClasses);
    if (!tt_peek_copy(elems.data(), rgClasses, elem_bytes)) return E_INVALIDARG;

    auto *mqa = new (std::nothrow) MultiQueryAssociations();
    if (!mqa) return E_OUTOFMEMORY;
    size_t ptr_bytes = 0;
    if (cClasses > mqa->items.max_size() || !tt::checked_mul((size_t)cClasses, sizeof(mqa->items[0]), &ptr_bytes) ||
        !tt::try_alloc_probe(ptr_bytes)) {
        mqa->Release();
        return E_OUTOFMEMORY;
    }
    mqa->items.reserve(cClasses);
    for (ULONG i = 0; i < cClasses; i++) {
        void *sub = nullptr;
        HRESULT hr = assoc_create_one_elem(elems[i], tt_shell_ext_com::IID_IQueryAssociations_se_, &sub);
        if (hr >= 0 && sub) {
            mqa->items.emplace_back(static_cast<tt_shell_ext_com::IQueryAssociations_se_ *>(sub));
        }
    }
    HRESULT hr = mqa->QueryInterface(giid, ppv);
    mqa->Release();
    return hr;
}
static WINAPI HRESULT tt_AssocElemCreateForKey(const GUID *clsid, const WCHAR *pszKey, const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID gclsid = {}, giid = {};
    if (!clsid || !pszKey || !riid || !tt_peek_copy(&gclsid, clsid, sizeof(GUID)) || !tt_peek_copy(&giid, riid, sizeof(GUID))) return E_INVALIDARG;
    std::u16string key_s;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszKey, key_s, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    return tt_assoc_create_inited(0, reinterpret_cast<const WCHAR *>(key_s.c_str()), nullptr, giid, ppv);
}
namespace shell_ext_com {
struct ISF2_se : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(HWND, void *, WCHAR *, ULONG *, void **, ULONG *) = 0;
    virtual HRESULT WINAPI EnumObjects(HWND, DWORD, void **) = 0;
    virtual HRESULT WINAPI BindToObject(const void *, void *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI BindToStorage(const void *, void *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI CompareIDs(LPARAM, const void *, const void *) = 0;
    virtual HRESULT WINAPI CreateViewObject(HWND, const GUID &, void **) = 0;
    virtual HRESULT WINAPI GetAttributesOf(UINT, const void **, ULONG *) = 0;
    virtual HRESULT WINAPI GetUIObjectOf(HWND, UINT, const void **, const GUID &, UINT *, void **) = 0;
    virtual HRESULT WINAPI GetDisplayNameOf(const void *, DWORD, void *) = 0;
    virtual HRESULT WINAPI SetNameOf(HWND, const void *, const WCHAR *, DWORD, void **) = 0;
    virtual HRESULT WINAPI GetDefaultSearchGUID(GUID *) = 0;
    virtual HRESULT WINAPI EnumSearches(void **) = 0;
    virtual HRESULT WINAPI GetDefaultColumn(DWORD, ULONG *, ULONG *) = 0;
    virtual HRESULT WINAPI GetDefaultColumnState(UINT, DWORD *) = 0;
    virtual HRESULT WINAPI GetDetailsEx(const void *, const void *, void *) = 0;
};
}
static WINAPI HRESULT tt_AssocGetDetailsOfPropKey(void *psf, const void *pidl, const void *pkey, void *pv, BOOL *pfFoundPropKey)
{
    if (pfFoundPropKey && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfFoundPropKey), FALSE))
        return E_POINTER;
    if (!psf || !pidl || !pkey || !pv || !tt_probe_com_iface(psf, 3, true)) return E_INVALIDARG;
    if (!tt_mem_readable(pkey, 20) || !tt_mem_writable(pv, TT_64 ? 24 : 16)) return E_INVALIDARG;
    static constexpr GUID kIID_IShellFolder2 = { 0x93f2f68c, 0x1d1b, 0x11d3, { 0xa3, 0x0e, 0x00, 0xc0, 0x4f, 0x79, 0xab, 0xd1 } };
    shell_ext_com::ISF2_se *sf2 = nullptr;
    HRESULT hr = E_NOINTERFACE;
    { GUID iid_sf2 = kIID_IShellFolder2; tt::AppCall app; hr = ((tt::IUnknown *)psf)->QueryInterface(iid_sf2, (void **)&sf2); }
    if (hr < 0 || !sf2) return hr < 0 ? hr : E_NOINTERFACE;
    if (!tt_probe_com_iface(sf2, 18, true)) {
        if (tt_probe_com_iface(sf2, 3, true)) { tt::AppCall app; sf2->Release(); }
        return E_INVALIDARG;
    }
    tt::UnwindUndo sf2_undo(sf2, acc_com_rel);
    { tt::AppCall app; hr = sf2->GetDetailsEx(pidl, pkey, pv); }
    sf2_undo.end();
    tt::com_release_safe(sf2);
    if (hr >= 0 && pfFoundPropKey) {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfFoundPropKey), TRUE))
            return E_POINTER;
    }
    return hr;
}
static WINAPI void tt_SHChangeNotifyRegisterThread(DWORD status) { (void)status; }
static WINAPI BOOL tt_SHChangeNotifySuspendResume(BOOL bSuspend, const void *pidl, BOOL bRecursive, DWORD dwReserved)
{
    auto fn = (HRESULT (WINAPI *)(BOOL, const void *, BOOL, DWORD))TT_BL_CACHED("windows.storage", "SHChangeNotifySuspendResume");
    return fn ? (fn(bSuspend, pidl, bRecursive, dwReserved) >= 0 ? TRUE : FALSE) : TRUE;
}
static WINAPI BOOL tt_SHTestTokenMembership(HANDLE hToken, ULONG ulRID)
{
    auto fn = (BOOL (WINAPI *)(HANDLE, ULONG))TT_BL_CACHED("windows.storage", "SHTestTokenMembership");
    return fn ? fn(hToken, ulRID) : (ulRID == 544u /* DOMAIN_ALIAS_RID_ADMINS */ ? TRUE : FALSE);
}
static WINAPI BOOL tt_IsDesktopExplorerProcess(void) { return FALSE; }
static WINAPI BOOL tt_IsProcessAnExplorer(void) { return FALSE; }
static WINAPI void tt_WaitForExplorerRestartW(HWND hwnd, HINSTANCE hinst, WCHAR *cmdline, int show)
{
    (void)hwnd; (void)hinst; (void)cmdline; (void)show;
}
static WINAPI HRESULT tt_SHEnableServiceObject(const GUID *clsid, BOOL fEnable)
{
    (void)fEnable;
    return (clsid && tt_mem_readable(clsid, sizeof(GUID))) ? S_OK : E_INVALIDARG;
}
namespace shell_ext_com {
struct EmptyShellEnum final : tt::IUnknown {
    LONG refs = 1;
    GUID iid_;
    explicit EmptyShellEnum(const GUID &g) : iid_(g) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        static constexpr GUID kIUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        if (*g == kIUnk || *g == iid_) return tt::com_publish(ppv, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    virtual HRESULT WINAPI Next(ULONG celt, void **rgelt, ULONG *fetched)
    {
        if (celt > 1 && !fetched) return E_INVALIDARG;
        if (fetched && !tt_mem_writable(fetched, sizeof *fetched)) return E_POINTER;
        size_t bytes = 0;
        if (celt && (!rgelt || !tt::checked_mul((size_t)celt, sizeof(void *), &bytes) || !tt_mem_writable(rgelt, bytes))) return E_POINTER;
        if (fetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0u)) return E_POINTER;
        return celt == 0 ? S_OK : S_FALSE;
    }
    virtual HRESULT WINAPI Skip(ULONG celt) { return celt == 0 ? S_OK : S_FALSE; }
    virtual HRESULT WINAPI Reset() { return S_OK; }
    virtual HRESULT WINAPI Clone(void **pp)
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        auto *obj = new (std::nothrow) EmptyShellEnum(iid_);
        return tt::com_publish_owned(pp, obj);
    }
};
struct IOleUndoManager_se_;
struct IOleUndoUnit_se_ : tt::IUnknown {
    virtual HRESULT WINAPI Do(IOleUndoManager_se_ *pUndoManager) = 0;
    virtual HRESULT WINAPI GetDescription(WCHAR **pBstr) = 0;
    virtual HRESULT WINAPI GetUnitType(GUID *pClsid, LONG *plID) = 0;
    virtual HRESULT WINAPI OnNextAdd(void) = 0;
};
struct IOleParentUndoUnit_se_ : IOleUndoUnit_se_ {
    virtual HRESULT WINAPI Open(IOleParentUndoUnit_se_ *pPUU) = 0;
    virtual HRESULT WINAPI Close(IOleParentUndoUnit_se_ *pPUU, BOOL fCommit) = 0;
    virtual HRESULT WINAPI Add(IOleUndoUnit_se_ *pUU) = 0;
    virtual HRESULT WINAPI FindUnit(IOleUndoUnit_se_ *pUU) = 0;
    virtual HRESULT WINAPI GetParentState(DWORD *pdwState) = 0;
};
struct IEnumOleUndoUnits_se_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG cElt, IOleUndoUnit_se_ **rgElt, ULONG *pcEltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG cElt) = 0;
    virtual HRESULT WINAPI Reset(void) = 0;
    virtual HRESULT WINAPI Clone(IEnumOleUndoUnits_se_ **ppEnum) = 0;
};
struct IOleUndoManager_se_ : tt::IUnknown {
    virtual HRESULT WINAPI Open(IOleParentUndoUnit_se_ *pPUU) = 0;
    virtual HRESULT WINAPI Close(IOleParentUndoUnit_se_ *pPUU, BOOL fCommit) = 0;
    virtual HRESULT WINAPI Add(IOleUndoUnit_se_ *pUU) = 0;
    virtual HRESULT WINAPI GetOpenParentState(DWORD *pdwState) = 0;
    virtual HRESULT WINAPI DiscardFrom(IOleUndoUnit_se_ *pUU) = 0;
    virtual HRESULT WINAPI UndoTo(IOleUndoUnit_se_ *pUU) = 0;
    virtual HRESULT WINAPI RedoTo(IOleUndoUnit_se_ *pUU) = 0;
    virtual HRESULT WINAPI EnumUndoable(IEnumOleUndoUnits_se_ **ppEnum) = 0;
    virtual HRESULT WINAPI EnumRedoable(IEnumOleUndoUnits_se_ **ppEnum) = 0;
    virtual HRESULT WINAPI GetLastUndoDescription(WCHAR **pBstr) = 0;
    virtual HRESULT WINAPI GetLastRedoDescription(WCHAR **pBstr) = 0;
    virtual HRESULT WINAPI Enable(BOOL fEnable) = 0;
};

using UndoUnitNode = tt::ComBoxNode<IOleUndoUnit_se_>;

static void drain_unit_vec(void *p)
{
    auto *v = static_cast<std::vector<UndoUnitNode *> *>(p);
    if (!v || tt_unwind_ending) return;
    if (!v->empty()) {
        tt::UnwindUndo retry(v, drain_unit_vec, false, true);
        while (!v->empty()) {
            UndoUnitNode *n = v->back();
            v->pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        retry.end();
    }
    delete v;
}

static void drain_raw_units(void *p)
{
    auto *v = static_cast<std::vector<IOleUndoUnit_se_ *> *>(p);
    if (!v || tt_unwind_ending) return;
    if (!v->empty()) {
        tt::UnwindUndo retry(v, drain_raw_units, false, true);
        while (!v->empty()) {
            IOleUndoUnit_se_ *u = v->back();
            v->pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (u) tt::com_release_safe(u);
        }
        retry.end();
    }
    delete v;
}

struct UndoUnitsEnum final : IEnumOleUndoUnits_se_ {
    using UnitNode = UndoUnitNode;
    LONG refs = 1;
    std::vector<UnitNode *> items_;
    size_t idx_ = 0;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    explicit UndoUnitsEnum(std::vector<UnitNode *> items) : items_(std::move(items)) {}
    ~UndoUnitsEnum()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<UndoUnitsEnum *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->items_.empty()) {
                UnitNode *n = self->items_.back();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(UndoUnitsEnum *self) { destroy(self); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        static constexpr GUID kIUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static constexpr GUID kIID_Enum = { 0xb3e7c340, 0xef97, 0x11ce, { 0x9b, 0xc9, 0x00, 0xaa, 0x00, 0x60, 0x8e, 0x01 } };
        if (*g == kIUnk || *g == kIID_Enum) return tt::com_publish(ppv, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) destroy_ms(this); return (ULONG)r; }
    HRESULT WINAPI Next(ULONG cElt, IOleUndoUnit_se_ **rgElt, ULONG *pcEltFetched) override
    {
        if (cElt > 1 && !pcEltFetched) return E_INVALIDARG;
        if (pcEltFetched && !tt_mem_writable(pcEltFetched, sizeof(*pcEltFetched))) return E_POINTER;
        size_t bytes = 0;
        if (cElt && (!rgElt || !tt::checked_mul((size_t)cElt, sizeof(*rgElt), &bytes) || !tt_mem_writable(rgElt, bytes)))
            return E_POINTER;
        if (pcEltFetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcEltFetched), 0u)) return E_POINTER;
        if (cElt == 0) return S_OK;
        auto *batch = new (std::nothrow) std::vector<UnitNode *>();
        if (!batch) return E_OUTOFMEMORY;
        tt::UnwindUndo b_undo(batch, drain_unit_vec);
        bool oom = false;
        {
            tt::SysvScopedLock lk(mu_);
            size_t take = std::min<size_t>((size_t)cElt, items_.size() - idx_);
            if (take && !tt::try_vec_grow(*batch, take)) {
                oom = true;
            } else {
                for (size_t i = 0; i < take; i++) {
                    UnitNode *n = items_[idx_ + i];
                    if (n) n->pin();
                    batch->push_back(n);
                }
                idx_ += take;
            }
        }
        if (oom) { b_undo.end(); delete batch; return E_OUTOFMEMORY; }
        auto *staged = new (std::nothrow) std::vector<IOleUndoUnit_se_ *>();
        if (!staged || (!batch->empty() && !tt::try_vec_grow(*staged, batch->size()))) {
            delete staged;
            b_undo.end();
            drain_unit_vec(batch);
            return E_OUTOFMEMORY;
        }
        tt::UnwindUndo s_undo(staged, drain_raw_units);
        HRESULT fail_hr = S_OK;
        for (size_t i = 0; i < batch->size(); i++) {
            IOleUndoUnit_se_ *u = (*batch)[i] ? (*batch)[i]->ptr : nullptr;
            if (!u || !tt::com_addref_safe(u)) { fail_hr = E_FAIL; goto rollback; }
            staged->push_back(u);
        }
        for (size_t i = 0; i < staged->size(); i++) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(rgElt + i), (*staged)[i])) {
                for (size_t j = 0; j < i; j++) (void)tt::com_clear(rgElt + j);
                fail_hr = E_POINTER;
                goto rollback;
            }
        }
        {
            ULONG got = (ULONG)staged->size();
            if (pcEltFetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcEltFetched), got)) {
                for (size_t j = 0; j < staged->size(); j++) (void)tt::com_clear(rgElt + j);
                fail_hr = E_POINTER;
                goto rollback;
            }
            staged->clear();
            s_undo.end();
            delete staged;
            b_undo.end();
            drain_unit_vec(batch);
            return got == cElt ? S_OK : S_FALSE;
        }
    rollback:
        s_undo.end();
        drain_raw_units(staged);
        b_undo.end();
        drain_unit_vec(batch);
        return fail_hr;
    }
    HRESULT WINAPI Skip(ULONG cElt) override
    {
        tt::ScopedLock lk(mu_);
        size_t rem = items_.size() - idx_;
        if (cElt <= rem) { idx_ += cElt; return S_OK; }
        idx_ = items_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset(void) override
    {
        tt::ScopedLock lk(mu_);
        idx_ = 0;
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumOleUndoUnits_se_ **ppEnum) override
    {
        if (!tt::com_clear(ppEnum)) return E_POINTER;
        std::vector<UnitNode *> copy;
        size_t cur_idx = 0;
        {
            tt::SysvScopedLock lk(mu_);
            if (!items_.empty() && !tt::try_vec_grow(copy, items_.size())) return E_OUTOFMEMORY;
            for (UnitNode *n : items_) {
                if (n) n->pin();
                copy.push_back(n);
            }
            cur_idx = idx_;
        }
        auto *cl = new (std::nothrow) UndoUnitsEnum(std::move(copy));
        if (!cl) {
            for (auto *n : copy) if (n) n->release();
            return E_OUTOFMEMORY;
        }
        cl->idx_ = cur_idx;
        return tt::com_publish_owned(ppEnum, cl);
    }
};

struct ThreadUndoManager final : IOleUndoManager_se_ {
    using UnitNode = tt::ComBoxNode<IOleUndoUnit_se_>;
    using ParentNode = tt::ComBoxNode<IOleParentUndoUnit_se_>;
    LONG refs = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    BOOL enabled_ = TRUE;
    enum State { Base = 0, Undoing = 1, Redoing = 2 };
    State state_ = Base;
    std::vector<UnitNode *> undo_;
    std::vector<UnitNode *> redo_;
    std::vector<ParentNode *> open_;
    ThreadUndoManager *next_retired = nullptr;

    ~ThreadUndoManager()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ThreadUndoManager *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->open_.empty() || !self->undo_.empty() || !self->redo_.empty()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->open_.empty()) {
                auto *n = self->open_.back();
                self->open_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            while (!self->undo_.empty()) {
                auto *n = self->undo_.back();
                self->undo_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            while (!self->redo_.empty()) {
                auto *n = self->redo_.back();
                self->redo_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(ThreadUndoManager *self) { destroy(self); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        static constexpr GUID kIUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static constexpr GUID kIOleUndoMgr = { 0xd001f200, 0xef97, 0x11ce, { 0x9b, 0xc9, 0x00, 0xaa, 0x00, 0x60, 0x8e, 0x01 } };
        if (*g == kIUnk || *g == kIOleUndoMgr) return tt::com_publish(ppv, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) destroy_ms(this); return (ULONG)r; }
    HRESULT WINAPI Open(IOleParentUndoUnit_se_ *pPUU) override
    {
        if (!pPUU || !tt_probe_com_slots(pPUU, { 1, 2, 7, 8, 9, 11 }, false)) return E_INVALIDARG;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        ParentNode *outer = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (!enabled_) return S_OK;
            if (!open_.empty()) {
                outer = open_.back();
                outer->pin();
            }
        }
        if (outer) {
            self_refs.hold(outer, [](void *x) { static_cast<ParentNode *>(x)->release(); });
            tt::AppCall app;
            return outer->ptr->Open(pPUU);
        }
        if (!tt::com_addref_safe(pPUU)) return E_INVALIDARG;
        ParentNode *node = ParentNode::adopt(pPUU);
        if (!node) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (!enabled_) {
                /* released off-lock below */
            } else if (!open_.empty()) {
                outer = open_.back();
                outer->pin();
            } else if (!tt::try_vec_grow(open_, open_.size() + 1)) {
                oom = true;
            } else {
                open_.push_back(node);
                return S_OK;
            }
        }
        node->release();
        if (oom) return E_OUTOFMEMORY;
        if (outer) {
            self_refs.hold(outer, [](void *x) { static_cast<ParentNode *>(x)->release(); });
            tt::AppCall app;
            return outer->ptr->Open(pPUU);
        }
        return S_OK;
    }
    HRESULT WINAPI Close(IOleParentUndoUnit_se_ *pPUU, BOOL fCommit) override
    {
        if (!pPUU || !tt_probe_com_slots(pPUU, { 1, 2, 8 }, false)) return E_INVALIDARG;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        ParentNode *top = nullptr;
        bool is_top = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (!enabled_) return S_OK;
            if (open_.empty()) return E_INVALIDARG;
            top = open_.back();
            is_top = (top->ptr == pPUU);
            if (is_top) open_.pop_back();
            else top->pin();
        }
        self_refs.hold(top, [](void *x) { static_cast<ParentNode *>(x)->release(); });
        if (!is_top) {
            tt::AppCall app;
            return top->ptr->Close(pPUU, fCommit);
        }
        if (!fCommit) return S_OK;
        return Add(top->ptr);
    }
    HRESULT WINAPI Add(IOleUndoUnit_se_ *pUU) override
    {
        if (!pUU || !tt_probe_com_slots(pUU, { 1, 2, 3, 4 }, false)) return E_INVALIDARG;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        ParentNode *par = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            if (!enabled_) return S_OK;
            if (!open_.empty()) {
                par = open_.back();
                par->pin();
            }
        }
        if (par) {
            self_refs.hold(par, [](void *x) { static_cast<ParentNode *>(x)->release(); });
            if (!tt_probe_com_slots(par->ptr, { 9 }, false)) return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
            tt::AppCall app;
            return par->ptr->Add(pUU);
        }
        if (!tt::com_addref_safe(pUU)) return E_INVALIDARG;
        UnitNode *node = UnitNode::adopt(pUU);
        if (!node) return E_OUTOFMEMORY;
        UnitNode *prev_top = nullptr;
        auto *to_drop = new (std::nothrow) std::vector<UnitNode *>();
        if (!to_drop) { node->release(); return E_OUTOFMEMORY; }
        self_refs.hold(to_drop, drain_unit_vec);
        bool oom = false, disabled = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (!enabled_) {
                disabled = true;
            } else if (!open_.empty()) {
                par = open_.back();
                par->pin();
            } else {
                auto &dst = (state_ == Undoing) ? redo_ : undo_;
                if (!tt::try_vec_grow(dst, dst.size() + 1)) {
                    oom = true;
                } else {
                    if (!dst.empty()) {
                        prev_top = dst.back();
                        prev_top->pin();
                    }
                    if (state_ == Base) to_drop->swap(redo_);
                    dst.push_back(node);
                    node = nullptr;
                }
            }
        }
        if (node) node->release();
        if (oom) return E_OUTOFMEMORY;
        if (disabled) return S_OK;
        if (par) {
            self_refs.undo(to_drop);
            self_refs.hold(par, [](void *x) { static_cast<ParentNode *>(x)->release(); });
            if (!tt_probe_com_slots(par->ptr, { 9 }, false)) return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
            tt::AppCall app;
            return par->ptr->Add(pUU);
        }
        if (prev_top)
            self_refs.hold(prev_top, [](void *x) { static_cast<UnitNode *>(x)->release(); });
        self_refs.undo(to_drop);
        if (prev_top && tt_probe_com_slots(prev_top->ptr, { 6 }, false)) {
            tt::AppCall app;
            prev_top->ptr->OnNextAdd();
        }
        return S_OK;
    }
    HRESULT WINAPI GetOpenParentState(DWORD *pdwState) override
    {
        if (!pdwState || !tt_mem_writable(pdwState, sizeof(*pdwState))) return E_POINTER;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        ParentNode *par = nullptr;
        int mode = 0; /* 1=disabled, 2=none open, 3=parent open */
        {
            tt::SysvScopedLock lk(mu_);
            if (!enabled_) mode = 1;
            else if (open_.empty()) mode = 2;
            else { mode = 3; par = open_.back(); par->pin(); }
        }
        if (mode == 1) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwState), 1u /* UAS_NOPARENTENABLE */) ? S_OK : E_POINTER;
        if (mode == 2) return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwState), 0u) ? S_FALSE : E_POINTER;
        self_refs.hold(par, [](void *x) { static_cast<ParentNode *>(x)->release(); });
        if (!tt_probe_com_slots(par->ptr, { 11 }, false))
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwState), 0u) ? S_OK : E_POINTER;
        tt::AppCall app;
        return par->ptr->GetParentState(pdwState);
    }
    HRESULT WINAPI DiscardFrom(IOleUndoUnit_se_ *pUU) override
    {
        auto *d1 = new (std::nothrow) std::vector<UnitNode *>();
        auto *d2 = new (std::nothrow) std::vector<UnitNode *>();
        if (!d1 || !d2) { delete d1; delete d2; return E_OUTOFMEMORY; }
        tt::UnwindUndo d1_u(d1, drain_unit_vec);
        tt::UnwindUndo d2_u(d2, drain_unit_vec);
        HRESULT err = S_OK;
        {
            tt::SysvScopedLock lk(mu_);
            if (!open_.empty()) {
                err = (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
            } else if (!pUU) {
                d1->swap(undo_);
                d2->swap(redo_);
            } else {
                bool oom = false;
                auto find_and_trim = [&](std::vector<UnitNode *> &stk, std::vector<UnitNode *> &out) -> bool {
                    for (size_t i = 0; i < stk.size(); i++) {
                        if (stk[i] && stk[i]->ptr == pUU) {
                            if (!tt::try_vec_grow(out, i + 1)) { oom = true; return false; }
                            out.assign(stk.begin(), stk.begin() + (ptrdiff_t)(i + 1));
                            stk.erase(stk.begin(), stk.begin() + (ptrdiff_t)(i + 1));
                            return true;
                        }
                    }
                    return false;
                };
                if (!find_and_trim(undo_, *d1) && !oom && !find_and_trim(redo_, *d2) && !oom)
                    err = E_INVALIDARG;
                else if (oom)
                    err = E_OUTOFMEMORY;
            }
        }
        if (err < 0) { d2_u.end(); delete d2; d1_u.end(); delete d1; return err; }
        d2_u.end();
        drain_unit_vec(d2);
        d1_u.end();
        drain_unit_vec(d1);
        return S_OK;
    }
    HRESULT do_stack(IOleUndoUnit_se_ *target, bool is_redo)
    {
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        tt::UnwindUndo state_u((void *)nullptr, [](void *x) {
            auto *self = static_cast<ThreadUndoManager *>(x);
            if (!self) return;
            tt::PlainLock lk(self->mu_);
            self->state_ = Base;
        }, true);
        auto *run = new (std::nothrow) std::vector<UnitNode *>();
        if (!run) return E_OUTOFMEMORY;
        tt::UnwindUndo run_u(run, drain_unit_vec);
        HRESULT err = S_OK;
        {
            tt::SysvScopedLock lk(mu_);
            auto &stk = is_redo ? redo_ : undo_;
            if (!open_.empty() || state_ != Base) {
                err = (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
            } else if (stk.empty()) {
                err = target ? E_INVALIDARG : (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
            } else {
                size_t stop = stk.size() - 1;
                if (target) {
                    bool found = false;
                    for (size_t i = stk.size(); i-- > 0;) {
                        if (stk[i] && stk[i]->ptr == target) { stop = i; found = true; break; }
                    }
                    if (!found) err = E_INVALIDARG;
                }
                if (err >= 0) {
                    size_t cnt = stk.size() - stop;
                    if (!tt::try_vec_grow(*run, cnt)) {
                        err = E_OUTOFMEMORY;
                    } else {
                        while (stk.size() > stop) {
                            run->push_back(stk.back());
                            stk.pop_back();
                        }
                        state_ = is_redo ? Redoing : Undoing;
                        state_u.held(this);
                    }
                }
            }
        }
        if (err < 0) { run_u.end(); delete run; return err; }
        HRESULT hr = S_OK;
        for (size_t i = 0; i < run->size(); i++) {
            UnitNode *n = (*run)[i];
            if (hr >= 0 && n && tt_probe_com_slots(n->ptr, { 3 }, false)) {
                tt::AppCall app;
                hr = n->ptr->Do(this);
            }
            (*run)[i] = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (n) n->release();
        }
        run_u.end();
        delete run;
        {
            tt::SysvScopedLock lk(mu_);
            state_ = Base;
            state_u.end();
        }
        return hr;
    }
    HRESULT WINAPI UndoTo(IOleUndoUnit_se_ *pUU) override { return do_stack(pUU, false); }
    HRESULT WINAPI RedoTo(IOleUndoUnit_se_ *pUU) override { return do_stack(pUU, true); }
    HRESULT make_enum(bool is_redo, IEnumOleUndoUnits_se_ **pp)
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        auto *snap = new (std::nothrow) std::vector<UnitNode *>();
        if (!snap) return E_OUTOFMEMORY;
        tt::UnwindUndo snap_u(snap, drain_unit_vec);
        bool oom = false;
        {
            tt::SysvScopedLock lk(mu_);
            const auto &stk = is_redo ? redo_ : undo_;
            if (!stk.empty() && !tt::try_vec_grow(*snap, stk.size())) {
                oom = true;
            } else {
                /* OLE Undo enumerators yield most-recent (top of stack) first */
                for (size_t i = stk.size(); i-- > 0;) {
                    UnitNode *n = stk[i];
                    if (n) n->pin();
                    snap->push_back(n);
                }
            }
        }
        if (oom) { snap_u.end(); delete snap; return E_OUTOFMEMORY; }
        auto *en = new (std::nothrow) UndoUnitsEnum(std::move(*snap));
        if (!en) {
            snap_u.end();
            drain_unit_vec(snap);
            return E_OUTOFMEMORY;
        }
        snap_u.end();
        delete snap;
        return tt::com_publish_owned(pp, en);
    }
    HRESULT WINAPI EnumUndoable(IEnumOleUndoUnits_se_ **pp) override { return make_enum(false, pp); }
    HRESULT WINAPI EnumRedoable(IEnumOleUndoUnits_se_ **pp) override { return make_enum(true, pp); }
    HRESULT last_desc(bool is_redo, WCHAR **p)
    {
        if (!tt::com_clear(p)) return E_POINTER;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        UnitNode *top = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            const auto &stk = is_redo ? redo_ : undo_;
            if (stk.empty()) return E_FAIL;
            top = stk.back();
            if (top) top->pin();
        }
        if (!top) return E_FAIL;
        self_refs.hold(top, [](void *x) { static_cast<UnitNode *>(x)->release(); });
        if (!tt_probe_com_slots(top->ptr, { 4 }, false)) return E_FAIL;
        tt::AppCall app;
        return top->ptr->GetDescription(p);
    }
    HRESULT WINAPI GetLastUndoDescription(WCHAR **p) override { return last_desc(false, p); }
    HRESULT WINAPI GetLastRedoDescription(WCHAR **p) override { return last_desc(true, p); }
    HRESULT WINAPI Enable(BOOL e) override
    {
        tt::ScopedLock lk(mu_);
        if (!open_.empty()) return (HRESULT)0x8000FFFFu /* E_UNEXPECTED */;
        enabled_ = e ? TRUE : FALSE;
        return S_OK;
    }
};
}
static WINAPI HRESULT tt_SHCreateCategoryEnum(const void *a1, DWORD a2, const GUID *riid, void **ppv,
    void *a5, void *a6, void *a7, void *a8, void *a9, void *a10, void *a11)
{
    (void)a1; (void)a2; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10; (void)a11;
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    GUID g{}; memcpy(&g, riid, sizeof g);
    auto *obj = new (std::nothrow) shell_ext_com::EmptyShellEnum(g);
    return tt::com_publish_owned(ppv, obj);
}

/* ---- PifMgr_* (opaque monotonic handle table, zero raw-pointer UAF) ---- */
namespace {
struct PifEntry_ {
    std::string path;
    std::unordered_map<std::string, std::vector<uint8_t>> props;
};
pthread_mutex_t g_pif_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, PifEntry_> g_pif_map;
uintptr_t g_pif_seq = 1;
}
static WINAPI HANDLE tt_PifMgr_OpenProperties(const WCHAR *pszApp, const WCHAR *pszPIF, UINT hInf, UINT flOpt)
{
    (void)pszPIF; (void)hInf; (void)flOpt;
    if (!pszApp || !tt_mem_readable(pszApp, sizeof(WCHAR))) return nullptr;
    uintptr_t h = (__atomic_fetch_add(&g_pif_seq, 1, __ATOMIC_RELAXED) << 2) | 1u;
    {
        tt::SysvScopedLock lk(g_pif_lock);
        if (tt::try_hash_insert_probe(g_pif_map)) g_pif_map.emplace(h, PifEntry_{});
        else h = 0;
    }
    return (HANDLE)h;
}
static WINAPI int tt_PifMgr_GetProperties(HANDLE hProps, const char *pszGroup, void *lpProps, int cbProps, UINT flOpt)
{
    (void)flOpt;
    if (!hProps || cbProps < 0) return 0;
    if (cbProps > 0 && (!lpProps || !tt_mem_writable(lpProps, (size_t)cbProps))) return 0;
    std::string key;
    if (pszGroup && (uintptr_t)pszGroup >= 0x10000u) {
        size_t n = 0;
        while (n < 256 && tt_mem_readable(pszGroup + n, 1) && pszGroup[n]) n++;
        key.assign(pszGroup, n);
    } else {
        key = "#" + std::to_string((uintptr_t)pszGroup);
    }
    int ret = 0;
    std::vector<uint8_t> snap;
    {
        tt::SysvScopedLock lk(g_pif_lock);
        auto it = g_pif_map.find((uintptr_t)hProps);
        if (it != g_pif_map.end()) {
            auto pit = it->second.props.find(key);
            if (pit != it->second.props.end()) {
                int avail = (int)pit->second.size();
                if (cbProps == 0) ret = avail;
                else {
                    ret = avail < cbProps ? avail : cbProps;
                    if (ret > 0) {
                        if (!tt::try_vec_grow(snap, (size_t)ret)) ret = 0;
                        else snap.assign(pit->second.data(), pit->second.data() + ret);
                    }
                }
            }
        }
    }
    if (!snap.empty()) {
        if (!tt_poke_copy(lpProps, snap.data(), snap.size())) return 0;
    }
    return ret;
}
static WINAPI int tt_PifMgr_SetProperties(HANDLE hProps, const char *pszGroup, const void *lpProps, int cbProps, UINT flOpt)
{
    (void)flOpt;
    if (!hProps || cbProps <= 0 || !lpProps || !tt_mem_readable(lpProps, (size_t)cbProps)) return 0;
    std::string key;
    if (pszGroup && (uintptr_t)pszGroup >= 0x10000u) {
        size_t n = 0;
        while (n < 256 && tt_mem_readable(pszGroup + n, 1) && pszGroup[n]) n++;
        key.assign(pszGroup, n);
    } else {
        key = "#" + std::to_string((uintptr_t)pszGroup);
    }
    std::vector<uint8_t> v;
    if (!tt::try_vec_grow(v, (size_t)cbProps)) return 0;
    v.resize((size_t)cbProps);
    if (!tt_peek_copy(v.data(), lpProps, (size_t)cbProps)) return 0;
    int ret = 0;
    {
        tt::SysvScopedLock lk(g_pif_lock);
        auto it = g_pif_map.find((uintptr_t)hProps);
        if (it != g_pif_map.end()) {
            auto pit = it->second.props.find(key);
            if (pit != it->second.props.end()) {
                pit->second = std::move(v);
                ret = cbProps;
            } else if (tt::try_hash_insert_probe(it->second.props)) {
                it->second.props.emplace(std::move(key), std::move(v));
                ret = cbProps;
            }
        }
    }
    return ret;
}
static WINAPI HANDLE tt_PifMgr_CloseProperties(HANDLE hProps, UINT flOpt)
{
    (void)flOpt;
    if (!hProps) return nullptr;
    tt::SysvScopedLock lk(g_pif_lock);
    g_pif_map.erase((uintptr_t)hProps);
    return nullptr;
}

/* ---- SHELL32_LinkInfo* (5) ---- */
struct LinkInfoHdr_s32 {
    DWORD cbSize;
    DWORD cbHdrSize;
    DWORD dwFlags;
    DWORD offPath;
    DWORD cchPath;
    WCHAR path[1];
};
struct LinkInfoHdrFixed_s32 {
    DWORD cbSize;
    DWORD cbHdrSize;
    DWORD dwFlags;
    DWORD offPath;
    DWORD cchPath;
};
static bool link_info_read_hdr(const void *pLinkInfo, LinkInfoHdrFixed_s32 *hdr_out, size_t *path_bytes_out)
{
    constexpr size_t kHdr = offsetof(LinkInfoHdr_s32, path);
    if (!pLinkInfo || !tt_probe_peek_copy(hdr_out, pLinkInfo, sizeof(*hdr_out))) return false;
    if (hdr_out->cbHdrSize != kHdr || hdr_out->cbSize < kHdr + sizeof(WCHAR)) return false;
    size_t max_chars = (hdr_out->cbSize - kHdr) / sizeof(WCHAR) - 1u;
    if ((size_t)hdr_out->cchPath > max_chars) return false;
    size_t path_bytes = ((size_t)hdr_out->cchPath + 1u) * sizeof(WCHAR);
    if (path_bytes_out) *path_bytes_out = path_bytes;
    return true;
}
static WINAPI BOOL tt_SHELL32_CreateLinkInfoW(const WCHAR *pszPath, void **ppLinkInfo)
{
    if (!tt::com_clear(ppLinkInfo)) return FALSE;
    if (!pszPath) return FALSE;
    tt::TryBuf snap;
    size_t len = 0;
    for (;;) {
        WCHAR ch = 0;
        if (!tt_probe_peek_copy(&ch, pszPath + len, sizeof(ch))) return FALSE;
        if (!ch) break;
        if (!snap.append(&ch, sizeof(ch))) return FALSE;
        len++;
        if (len > (UINT32_MAX - offsetof(LinkInfoHdr_s32, path)) / sizeof(WCHAR) - 1u) return FALSE;
    }
    size_t total = offsetof(LinkInfoHdr_s32, path) + (len + 1u) * sizeof(WCHAR);
    auto *li = (LinkInfoHdr_s32 *)tt_heap_alloc(total, true);
    if (!li) return FALSE;
    li->cbSize = (DWORD)total;
    li->cbHdrSize = (DWORD)offsetof(LinkInfoHdr_s32, path);
    li->dwFlags = 1;
    li->offPath = (DWORD)offsetof(LinkInfoHdr_s32, path);
    li->cchPath = (DWORD)len;
    if (len) memcpy(li->path, snap.data(), len * sizeof(WCHAR));
    li->path[len] = 0;
    if (!tt::com_poke_ptr_ms(ppLinkInfo, li)) {
        tt_heap_free(li);
        return FALSE;
    }
    return TRUE;
}
static WINAPI void tt_SHELL32_DestroyLinkInfo(void *pLinkInfo)
{
    if (pLinkInfo) tt_heap_free(pLinkInfo);
}
static WINAPI BOOL tt_SHELL32_IsValidLinkInfo(const void *pLinkInfo)
{
    LinkInfoHdrFixed_s32 hdr{};
    size_t path_bytes = 0;
    if (!link_info_read_hdr(pLinkInfo, &hdr, &path_bytes)) return FALSE;
    size_t need = offsetof(LinkInfoHdr_s32, path) + path_bytes;
    return tt_mem_readable(pLinkInfo, need) ? TRUE : FALSE;
}
static WINAPI BOOL tt_SHELL32_GetLinkInfoData(const void *pLinkInfo, DWORD type, const void **ppv)
{
    (void)type;
    if (!tt::com_clear(const_cast<void **>(ppv))) return FALSE;
    if (!tt_SHELL32_IsValidLinkInfo(pLinkInfo)) return FALSE;
    const void *p = static_cast<const uint8_t *>(pLinkInfo) + offsetof(LinkInfoHdr_s32, path);
    return tt::com_poke_ptr_ms(const_cast<void **>(ppv), const_cast<void *>(p)) ? TRUE : FALSE;
}
static WINAPI BOOL tt_SHELL32_ResolveLinkInfoW(const void *pLinkInfo, WCHAR *pszResolved, DWORD dwFlags, HWND hwnd,
    DWORD *pdwOutFlags, void **ppUpdated)
{
    (void)dwFlags; (void)hwnd;
    if (pdwOutFlags) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwOutFlags), 0u);
    if (ppUpdated) (void)tt::com_clear(ppUpdated);
    if (!pLinkInfo || !pszResolved) return FALSE;
    LinkInfoHdrFixed_s32 hdr{};
    size_t path_bytes = 0;
    if (!link_info_read_hdr(pLinkInfo, &hdr, &path_bytes)) return FALSE;
    const void *src_path = static_cast<const uint8_t *>(pLinkInfo) + offsetof(LinkInfoHdr_s32, path);
    tt::TryBuf snap;
    if (!snap.resize(path_bytes)) return FALSE;
    if (!tt_probe_peek_copy(snap.data(), src_path, path_bytes)) return FALSE;
    reinterpret_cast<WCHAR *>(snap.data())[hdr.cchPath] = 0;
    return tt_probe_poke_copy(pszResolved, snap.data(), path_bytes) ? TRUE : FALSE;
}

/* ---- SHELL32_Rating / AppID / CPL / MountPoint / CDBurn / COM Factories ---- */
static UINT rating_bucket_impl(UINT rating)
{
    if (rating == 0) return 0;
    if (rating <= 12) return 1;
    if (rating <= 37) return 2;
    if (rating <= 62) return 3;
    if (rating <= 87) return 4;
    return 5;
}
static WINAPI UINT tt_SHELL32_GetRatingBucket(UINT rating, void *a2)
{
    (void)a2;
    return rating_bucket_impl(rating);
}
static WINAPI UINT tt_SHELL32_NormalizeRating(UINT rating, void *a2)
{
    (void)a2;
    static constexpr UINT kCanon[6] = { 0, 1, 25, 50, 75, 99 };
    return kCanon[rating_bucket_impl(rating)];
}
namespace shell_ext_com {
struct FilterConditionObj final : tt::IUnknown {
    LONG refs = 1;
    UINT rating;
    explicit FilterConditionObj(UINT r) : rating(r) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        static constexpr GUID kIUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static constexpr GUID kIFilterCondition = { 0xfca2857d, 0x1760, 0x4ad3, { 0x8c, 0x63, 0xc9, 0xb6, 0x02, 0xfc, 0xba, 0xea } };
        if (*g == kIUnk || *g == kIFilterCondition) return tt::com_publish(ppv, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    virtual HRESULT WINAPI GetConditionName(WCHAR **ppsz)
    {
        if (!tt::com_clear(ppsz)) return E_POINTER;
        WCHAR buf[32];
        WCHAR *p = buf;
        const char *pfx = "Rating:";
        for (int i = 0; pfx[i]; i++) *p++ = (WCHAR)pfx[i];
        *p++ = (WCHAR)('0' + (rating > 5 ? 5 : rating));
        *p++ = 0;
        size_t bytes = (size_t)(p - buf) * sizeof(WCHAR);
        WCHAR *out = (WCHAR *)tt_CoTaskMemAlloc(bytes);
        if (!out) return E_OUTOFMEMORY;
        memcpy(out, buf, bytes);
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppsz), out)) {
            tt_CoTaskMemFree(out);
            return E_POINTER;
        }
        return S_OK;
    }
    virtual HRESULT WINAPI GetType(int *pType)
    {
        if (!pType || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pType), 1u /* FC_MV_EQUAL */)) return E_POINTER;
        return S_OK;
    }
    virtual HRESULT WINAPI GetPropertyKey(PROPERTYKEY *pkey)
    {
        if (!pkey) return E_POINTER;
        static constexpr PROPERTYKEY kPKEY_Rating = { { 0x64440492, 0x4c8b, 0x11d1, { 0x8b, 0x70, 0x08, 0x00, 0x36, 0xb1, 0x1a, 0x03 } }, 9 };
        return tt_probe_poke_copy(pkey, &kPKEY_Rating, sizeof(kPKEY_Rating)) ? S_OK : E_POINTER;
    }
};

struct ShellDropTargetObj final : tt::IUnknown {
    LONG refs = 1;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        static constexpr GUID kIUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static constexpr GUID kIDropTarget = { 0x00000122, 0x0000, 0x0000, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        if (*g == kIUnk || *g == kIDropTarget) return tt::com_publish(ppv, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    virtual HRESULT WINAPI DragEnter(void *, DWORD, POINT, DWORD *pe) { if (pe) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pe), 0u); return S_OK; }
    virtual HRESULT WINAPI DragOver(DWORD, POINT, DWORD *pe) { if (pe) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pe), 0u); return S_OK; }
    virtual HRESULT WINAPI DragLeave() { return S_OK; }
    virtual HRESULT WINAPI Drop(void *, DWORD, POINT, DWORD *pe) { if (pe) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pe), 0u); return S_OK; }
};

struct RunnableTaskObj final : tt::IUnknown {
    LONG refs = 1;
    LONG state = 0; /* IRTIR_TASK_NOT_RUNNING */
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        static constexpr GUID kIUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static constexpr GUID kIRunnableTask = { 0x85788d00, 0x6807, 0x11d0, { 0xb8, 0x10, 0x00, 0xc0, 0x4f, 0xd7, 0x06, 0xec } };
        if (*g == kIUnk || *g == kIRunnableTask) return tt::com_publish(ppv, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    virtual HRESULT WINAPI Run() { __atomic_store_n(&state, 4 /* IRTIR_TASK_FINISHED */, __ATOMIC_RELEASE); return S_OK; }
    virtual HRESULT WINAPI Kill(BOOL) { __atomic_store_n(&state, 4, __ATOMIC_RELEASE); return S_OK; }
    virtual HRESULT WINAPI Suspend() { __atomic_store_n(&state, 2 /* IRTIR_TASK_SUSPENDED */, __ATOMIC_RELEASE); return S_OK; }
    virtual HRESULT WINAPI Resume() { __atomic_store_n(&state, 1 /* IRTIR_TASK_RUNNING */, __ATOMIC_RELEASE); return S_OK; }
    virtual ULONG WINAPI IsRunning() { return (ULONG)__atomic_load_n(&state, __ATOMIC_ACQUIRE); }
};

struct ShellFolderViewCBObj final : tt::IUnknown {
    LONG refs = 1;
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        static constexpr GUID kIUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static constexpr GUID kISFV = { 0x2047e320, 0xf2a9, 0x11ce, { 0xae, 0x65, 0x08, 0x00, 0x2b, 0x2e, 0x12, 0x62 } };
        if (*g == kIUnk || *g == kISFV) return tt::com_publish(ppv, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    virtual HRESULT WINAPI MessageSFVCB(UINT, WPARAM, LPARAM) { return S_FALSE; }
};

struct CommandProviderObj final : tt::IUnknown {
    LONG refs = 1;
    GUID folder_type;
    explicit CommandProviderObj(const GUID &ft) : folder_type(ft) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        static constexpr GUID kIUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static constexpr GUID kIExpCmdProv = { 0x64961751, 0x0835, 0x43c0, { 0x8f, 0xfe, 0xd5, 0x76, 0x86, 0x53, 0x0e, 0x64 } };
        if (*g == kIUnk || *g == kIExpCmdProv) return tt::com_publish(ppv, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    virtual HRESULT WINAPI GetCommands(tt::IUnknown *, const GUID &riid, void **ppv)
    {
        if (!zero_out(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        auto *en = new (std::nothrow) EmptyShellEnum(*g);
        return tt::com_publish_owned(ppv, en);
    }
    virtual HRESULT WINAPI GetCommand(const GUID &, const GUID &, void **ppv)
    {
        if (ppv) (void)tt::com_clear(ppv);
        return E_FAIL;
    }
};

struct UICommandObj final : tt::IUnknown {
    LONG refs = 1;
    GUID cmd_guid;
    explicit UICommandObj(const GUID &g) : cmd_guid(g) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        static constexpr GUID kIUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        static constexpr GUID kIUICmd = { 0x4026dfb9, 0x7691, 0x4142, { 0xb7, 0x1c, 0xdc, 0xf0, 0x8e, 0xa4, 0xdd, 0x9c } };
        static constexpr GUID kIExpCmd = { 0xa08ce4d0, 0xfa25, 0x44ab, { 0xb5, 0x7c, 0xc7, 0xb1, 0xc3, 0x23, 0xe0, 0xb9 } };
        if (*g == kIUnk || *g == kIUICmd || *g == kIExpCmd) return tt::com_publish(ppv, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    virtual HRESULT WINAPI GetTitle(void *, WCHAR **ppsz) { return tt::com_clear(ppsz) ? S_FALSE : E_POINTER; }
    virtual HRESULT WINAPI GetIcon(void *, WCHAR **ppsz) { return tt::com_clear(ppsz) ? S_FALSE : E_POINTER; }
    virtual HRESULT WINAPI GetToolTip(void *, WCHAR **ppsz) { return tt::com_clear(ppsz) ? S_FALSE : E_POINTER; }
    virtual HRESULT WINAPI GetCanonicalName(GUID *pguid) { if (!pguid) return E_POINTER; return tt_probe_poke_copy(pguid, &cmd_guid, sizeof(GUID)) ? S_OK : E_POINTER; }
    virtual HRESULT WINAPI GetState(void *, BOOL, DWORD *pState) { if (!pState || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pState), 0u)) return E_POINTER; return S_OK; }
    virtual HRESULT WINAPI Invoke(void *, void *) { return S_OK; }
    virtual HRESULT WINAPI GetFlags(DWORD *pFlags) { if (!pFlags || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pFlags), 0u)) return E_POINTER; return S_OK; }
    virtual HRESULT WINAPI EnumSubCommands(void **pp) { if (pp) (void)tt::com_clear(pp); return E_NOINTERFACE; }
};

struct ShellServiceObj final : tt::IUnknown {
    LONG refs = 1;
    GUID primary_iid;
    explicit ShellServiceObj(const GUID &iid) : primary_iid(iid) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        static constexpr GUID kIUnk = { 0, 0, 0, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
        if (*g == kIUnk || *g == primary_iid) return tt::com_publish(ppv, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS(); return (ULONG)r; }
    virtual HRESULT WINAPI Confirm(const void *, DWORD *pResp, BOOL *pApplyAll)
    {
        if (pResp) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pResp), 0u);
        if (pApplyAll) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pApplyAll), FALSE);
        return S_OK;
    }
};
} // namespace shell_ext_com

static WINAPI HRESULT tt_SHELL32_SimpleRatingToFilterCondition(UINT rating, void **ppCond, void *a3)
{
    (void)a3;
    if (!zero_out(ppCond)) return E_POINTER;
    auto *fc = new (std::nothrow) shell_ext_com::FilterConditionObj(rating_bucket_impl(rating));
    return tt::com_publish_owned(ppCond, fc);
}
static WINAPI HRESULT tt_SHELL32_GenerateAppID(const WCHAR *pszPath, const WCHAR *pszArgs, const WCHAR *pszDesc, WCHAR **ppszAppID)
{
    (void)pszArgs; (void)pszDesc;
    if (!zero_out(ppszAppID)) return E_POINTER;
    if (!pszPath || !tt_mem_readable(pszPath, sizeof(WCHAR))) return E_INVALIDARG;
    size_t len = 0;
    while (len < 1024 && tt_mem_readable(pszPath + len, sizeof(WCHAR)) && pszPath[len]) len++;
    WCHAR *out = (WCHAR *)co_alloc((len + 1) * sizeof(WCHAR));
    if (!out) return E_OUTOFMEMORY;
    if (len) memcpy(out, pszPath, len * sizeof(WCHAR));
    out[len] = 0;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppszAppID), out)) {
        tt_CoTaskMemFree(out);
        return E_POINTER;
    }
    return S_OK;
}
static WINAPI HRESULT tt_SHELL32_GetAppIDRoot(const WCHAR *pszAppID, WCHAR **ppszRoot, void *a3, void *a4)
{
    (void)a3; (void)a4;
    return tt_SHELL32_GenerateAppID(pszAppID, nullptr, nullptr, ppszRoot);
}

/* ---- CDBurn (13) ---- */
static WINAPI HRESULT tt_SHELL32_CDBurn_CloseSession(void *p)
{
    if (!p || !tt_mem_readable(p, sizeof(void *))) return E_INVALIDARG;
    return (HRESULT)0x80070015u; /* HRESULT_FROM_WIN32(ERROR_NOT_READY): no optical burner */
}
static WINAPI BOOL tt_SHELL32_CDBurn_DriveSupportedForDataBurn(const WCHAR *) { return FALSE; }
static WINAPI HRESULT tt_SHELL32_CDBurn_Erase(void *p)
{
    if (!p || !tt_mem_readable(p, sizeof(void *))) return E_INVALIDARG;
    return (HRESULT)0x80070015u; /* HRESULT_FROM_WIN32(ERROR_NOT_READY) */
}
static WINAPI HRESULT tt_SHELL32_CDBurn_GetCDInfo(const WCHAR *pszDrive, DWORD *pInfo, DWORD *pFlags)
{
    if (pInfo) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pInfo), 0u);
    if (pFlags) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pFlags), 0u);
    if (!pszDrive || !tt_mem_readable(pszDrive, sizeof(WCHAR))) return E_INVALIDARG;
    return (HRESULT)0x80070015u; /* HRESULT_FROM_WIN32(ERROR_NOT_READY) */
}
static WINAPI HRESULT tt_SHELL32_CDBurn_GetLiveFSDiscInfo(const WCHAR *pszDrive, DWORD *pInfo, void *a3)
{
    (void)a3;
    if (pInfo) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pInfo), 0u);
    if (!pszDrive || !tt_mem_readable(pszDrive, sizeof(WCHAR))) return E_INVALIDARG;
    return (HRESULT)0x80070015u; /* HRESULT_FROM_WIN32(ERROR_NOT_READY) */
}
static WINAPI HRESULT tt_SHELL32_CDBurn_GetStagingPathOrNormalPath(const void *pidl, WCHAR *buf)
{
    if (!buf) return E_INVALIDARG;
    constexpr UINT kCch = 260u;
    if (!tt_mem_writable(buf, (size_t)kCch * sizeof(WCHAR))) return E_POINTER;
    buf[0] = 0;
    if (!pidl) return E_INVALIDARG;
    auto fn = TT_BUILTIN_FN("shell32", SHGetPathFromIDListEx, BOOL, const void *, WCHAR *, DWORD, DWORD);
    if (fn && fn(pidl, buf, kCch, 0)) return S_OK;
    return E_FAIL;
}
static WINAPI HRESULT tt_SHELL32_CDBurn_GetTaskInfo(void *p1, void *p2, void *p3, void *p4, void *p5)
{
    (void)p4; (void)p5;
    if (!p1 && !p2 && !p3) return E_INVALIDARG;
    return (HRESULT)0x80070015u; /* HRESULT_FROM_WIN32(ERROR_NOT_READY) */
}
static WINAPI BOOL tt_SHELL32_CDBurn_IsBlankDisc(const WCHAR *) { return FALSE; }
static WINAPI BOOL tt_SHELL32_CDBurn_IsBlankDisc2(const WCHAR *) { return FALSE; }
static WINAPI BOOL tt_SHELL32_CDBurn_IsLiveFS(const WCHAR *, void *) { return FALSE; }
static WINAPI void tt_SHELL32_CDBurn_OnDeviceChange(int, const WCHAR *) {}
static WINAPI void tt_SHELL32_CDBurn_OnEject(HWND, int) {}
static WINAPI void tt_SHELL32_CDBurn_OnMediaChange(int, const WCHAR *) {}

/* ---- CMountPoint (6) ---- */
static WINAPI HRESULT tt_SHELL32_CMountPoint_DoAutorun(const WCHAR *, DWORD) { return S_FALSE; }
static WINAPI HRESULT tt_SHELL32_CMountPoint_DoAutorunPrompt(const WCHAR *) { return S_FALSE; }
static WINAPI BOOL tt_SHELL32_CMountPoint_IsAutoRunDriveAndEnabledByPolicy(const WCHAR *) { return FALSE; }
static WINAPI HRESULT tt_SHELL32_CMountPoint_ProcessAutoRunFile(const WCHAR *) { return S_FALSE; }
static WINAPI BOOL tt_SHELL32_CMountPoint_WantAutorunUI(const WCHAR *) { return FALSE; }
static WINAPI BOOL tt_SHELL32_CMountPoint_WantAutorunUIGetReady(const WCHAR *) { return FALSE; }

/* ---- CPL (3) ---- */
static WINAPI HRESULT tt_SHELL32_CPL_CategoryIdArrayFromVariant(const void *pvar, int *pOut)
{
    if (!pOut || !tt_mem_writable(pOut, sizeof(int))) return E_POINTER;
    if (!pvar || !tt_mem_readable(pvar, TT_64 ? 24 : 16)) return E_INVALIDARG;
    USHORT vt = 0;
    memcpy(&vt, pvar, sizeof vt);
    int out_v = 0;
    if (vt == 3 /* VT_I4 */ || vt == 19 /* VT_UI4 */ || vt == 22 /* VT_INT */ || vt == 2 /* VT_I2 */) {
        if (vt == 2) { int16_t s = 0; memcpy(&s, (const char *)pvar + 8, sizeof s); out_v = s; }
        else memcpy(&out_v, (const char *)pvar + 8, sizeof out_v);
    } else if (vt == 8 /* VT_BSTR */) {
        const WCHAR *s = nullptr;
        memcpy(&s, (const char *)pvar + 8, sizeof s);
        if (s && tt_mem_readable(s, sizeof(WCHAR))) {
            size_t i = 0;
            while (tt_mem_readable(s + i, sizeof(WCHAR)) && (s[i] == ' ' || s[i] == ',' || s[i] == ';')) i++;
            if (tt_mem_readable(s + i, sizeof(WCHAR)) && s[i]) {
                bool neg = false, any = false;
                uint64_t uv = 0;
                if (s[i] == '-') { neg = true; i++; }
                while (tt_mem_readable(s + i, sizeof(WCHAR)) && s[i] >= '0' && s[i] <= '9') {
                    uint64_t lim = neg ? 2147483648ull : 2147483647ull;
                    uint64_t d = (uint64_t)(s[i] - '0');
                    uv = (uv > (lim - d) / 10ull) ? lim : (uv * 10ull + d);
                    any = true;
                    i++;
                }
                if (any) out_v = neg ? (uv >= 2147483648ull ? INT32_MIN : -(int)uv) : (int)uv;
            }
        }
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pOut), (uint32_t)out_v) ? S_OK : E_POINTER;
}
static WINAPI BOOL tt_SHELL32_CPL_IsLegacyCanonicalNameListedUnderKey(const WCHAR *, const WCHAR *) { return FALSE; }
static WINAPI HRESULT tt_SHELL32_CPL_ModifyWowDisplayName(WCHAR *pszName, UINT cch)
{
    return (pszName && cch) ? S_OK : E_INVALIDARG;
}

/* ---- Remaining SHELL32_* COM factories / UI / Undo / StateRepo (39) ---- */
static WINAPI HRESULT tt_SHELL32_CCommonPlacesFolder_CreateInstance(tt::IUnknown *outer, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    GUID gi{}; memcpy(&gi, riid, sizeof(gi));
    tt::IUnknown *desk = nullptr;
    HRESULT hr = tt_SHGetDesktopFolder((void **)&desk);
    if (hr < 0 || !desk) return hr < 0 ? hr : E_FAIL;
    hr = desk->QueryInterface(gi, ppv);
    desk->Release();
    return hr;
}
static WINAPI HRESULT tt_SHELL32_CFSDropTarget_CreateInstance(tt::IUnknown *outer, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    GUID gi{}; memcpy(&gi, riid, sizeof(gi));
    auto *dt = new (std::nothrow) shell_ext_com::ShellDropTargetObj();
    if (!dt) return E_OUTOFMEMORY;
    HRESULT hr = dt->QueryInterface(gi, ppv);
    dt->Release();
    return hr;
}
static WINAPI HRESULT tt_SHELL32_CFillPropertiesTask_CreateInstance(tt::IUnknown *outer, const GUID *riid, void **ppv, void *a4)
{
    (void)a4;
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    GUID gi{}; memcpy(&gi, riid, sizeof(gi));
    auto *t = new (std::nothrow) shell_ext_com::RunnableTaskObj();
    if (!t) return E_OUTOFMEMORY;
    HRESULT hr = t->QueryInterface(gi, ppv);
    t->Release();
    return hr;
}
static WINAPI HRESULT tt_SHELL32_CLibraryDropTarget_CreateInstance(tt::IUnknown *outer, const GUID *riid, void **ppv, void *a4)
{
    (void)a4;
    return tt_SHELL32_CFSDropTarget_CreateInstance(outer, riid, ppv);
}
static WINAPI HRESULT tt_SHELL32_CLocationFolderUI_CreateInstance(tt::IUnknown *outer, const GUID *riid, void **ppv, void *a4)
{
    (void)a4;
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    GUID gi{}; memcpy(&gi, riid, sizeof(gi));
    auto *cb = new (std::nothrow) shell_ext_com::ShellFolderViewCBObj();
    if (!cb) return E_OUTOFMEMORY;
    HRESULT hr = cb->QueryInterface(gi, ppv);
    cb->Release();
    return hr;
}
static WINAPI HRESULT tt_SHELL32_CNetFolderUI_CreateInstance(tt::IUnknown *outer, const GUID *riid, void **ppv)
{
    return tt_SHELL32_CLocationFolderUI_CreateInstance(outer, riid, ppv, nullptr);
}
static WINAPI HRESULT tt_SHELL32_CTransferConfirmation_CreateInstance(tt::IUnknown *outer, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    GUID gi{}; memcpy(&gi, riid, sizeof(gi));
    static constexpr GUID kITransferConfirmation = { 0x14cc750c, 0x7b0b, 0x43dc, { 0x91, 0x0e, 0xb6, 0x87, 0xf8, 0x4e, 0x7c, 0x3b } };
    auto *tc = new (std::nothrow) shell_ext_com::ShellServiceObj(kITransferConfirmation);
    if (!tc) return E_OUTOFMEMORY;
    HRESULT hr = tc->QueryInterface(gi, ppv);
    tc->Release();
    return hr;
}
static WINAPI HRESULT tt_UsersLibrariesFolderUI_CreateInstance(tt::IUnknown *outer, const GUID *riid, void **ppv, void *a4)
{
    return tt_SHELL32_CLocationFolderUI_CreateInstance(outer, riid, ppv, a4);
}

static WINAPI HRESULT tt_SHELL32_AreAllItemsAvailable(BOOL, HWND, void *, DWORD) { return S_OK; }
static WINAPI HRESULT tt_SHELL32_CDrivesDropTarget_Create(HWND, const void *, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    auto *obj = new (std::nothrow) shell_ext_com::ShellDropTargetObj();
    return tt::com_publish_owned(ppv, obj);
}
static WINAPI HRESULT tt_SHELL32_CDrives_CreateSFVCB(void *, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    auto *obj = new (std::nothrow) shell_ext_com::ShellFolderViewCBObj();
    return tt::com_publish_owned(ppv, obj);
}
static WINAPI HRESULT tt_SHELL32_CFSFolderCallback_Create(void *, void **ppv)
{
    return tt_SHELL32_CDrives_CreateSFVCB(nullptr, ppv);
}
static WINAPI BOOL tt_SHELL32_CanDisplayWin8CopyDialog(void) { return FALSE; }
static WINAPI void tt_SHELL32_CloseAutoplayPrompt(const WCHAR *) {}
static WINAPI TT_NOSP HRESULT tt_SHELL32_CommandLineFromMsiDescriptor(const WCHAR *desc, WCHAR *out, DWORD *pcch)
{
    DWORD cap = 0;
    if (pcch) {
        if (!tt_peek_copy(&cap, pcch, sizeof(cap)) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pcch), 0u))
            return E_POINTER;
    }
    if (out && cap) (void)tt_poke_zero(out, sizeof(WCHAR));
    if (!desc || !tt_mem_readable(desc, sizeof(WCHAR))) return E_INVALIDARG;
    return (HRESULT)0x80070002u; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND): descriptor not registered in MSI */
}
static WINAPI HRESULT tt_SHELL32_CopySecondaryTiles(const WCHAR *) { return S_OK; }
static WINAPI HRESULT tt_SHELL32_CreateConfirmationInterrupt(const void *, const GUID *riid, void **ppv)
{
    if (!zero_out(ppv)) return E_POINTER;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    GUID gi{}; memcpy(&gi, riid, sizeof(gi));
    auto *obj = new (std::nothrow) shell_ext_com::ShellServiceObj(gi);
    return tt::com_publish_owned(ppv, obj);
}
static WINAPI HRESULT tt_SHELL32_CreateConflictInterrupt(const void *, const GUID *riid, void **ppv, void *a4, void *a5)
{
    (void)a4; (void)a5;
    return tt_SHELL32_CreateConfirmationInterrupt(nullptr, riid, ppv);
}
static WINAPI HRESULT tt_SHELL32_CreateDefaultOperationDataProvider(const GUID *riid, void **ppv)
{
    return tt_SHELL32_CreateConfirmationInterrupt(nullptr, riid, ppv);
}
static WINAPI HRESULT tt_SHELL32_CreateQosRecorder(const GUID *riid, void **ppv, void *a3)
{
    (void)a3;
    return tt_SHELL32_CreateConfirmationInterrupt(nullptr, riid, ppv);
}
static WINAPI HRESULT tt_SHELL32_CreateSharePointView(void *, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    auto fn = TT_BUILTIN_FN("shell32", SHOpenOrGetFolderView, HRESULT, const void *, DWORD, const GUID *, void **);
    return fn ? fn(nullptr, 0, riid, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_SHELL32_Create_IEnumUICommand(tt::IUnknown *, const void *, UINT, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    static constexpr GUID kIID_EnumUICmd = { 0x869447da, 0x9f84, 0x4e2a, { 0xb9, 0x2d, 0x00, 0x64, 0x2d, 0xc8, 0xa9, 0x11 } };
    auto *obj = new (std::nothrow) shell_ext_com::EmptyShellEnum(kIID_EnumUICmd);
    return tt::com_publish_owned(ppv, obj);
}
static WINAPI HRESULT tt_SHELL32_EnumCommonTasks(tt::IUnknown *, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    static constexpr GUID kIID_EnumUIElem = { 0x869447da, 0x9f84, 0x4e2a, { 0xb9, 0x2d, 0x00, 0x64, 0x2d, 0xc8, 0xa9, 0x11 } };
    auto *obj = new (std::nothrow) shell_ext_com::EmptyShellEnum(kIID_EnumUIElem);
    return tt::com_publish_owned(ppv, obj);
}
static WINAPI HRESULT tt_SHELL32_GetCommandProviderForFolderType(const GUID *ftid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!ftid || !riid || !tt_mem_readable(ftid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    GUID ft{}, gi{};
    memcpy(&ft, ftid, sizeof(ft));
    memcpy(&gi, riid, sizeof(gi));
    auto *cp = new (std::nothrow) shell_ext_com::CommandProviderObj(ft);
    if (!cp) return E_OUTOFMEMORY;
    HRESULT hr = cp->QueryInterface(gi, ppv);
    cp->Release();
    return hr;
}
static WINAPI BOOL tt_SHELL32_IsGetKeyboardLayoutPresent(void) { return TRUE; }
static WINAPI BOOL tt_SHELL32_IsSystemUpgradeInProgress(void) { return FALSE; }
static WINAPI HRESULT tt_SHELL32_LegacyEnumSpecialTasksByType(DWORD, void **ppv)
{
    return tt_SHELL32_EnumCommonTasks(nullptr, ppv);
}
static WINAPI HRESULT tt_SHELL32_LegacyEnumTasks(tt::IUnknown *, const GUID *, void **ppv)
{
    return tt_SHELL32_EnumCommonTasks(nullptr, ppv);
}
static WINAPI HRESULT tt_SHELL32_Printers_CreateBindInfo(const WCHAR *pszPrinter, DWORD, void **ppv, void *a4, void *a5)
{
    (void)a4; (void)a5;
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!pszPrinter || !tt_mem_readable(pszPrinter, sizeof(WCHAR))) return E_INVALIDARG;
    auto cbc = TT_BUILTIN_FN("ole32", CreateBindCtx, HRESULT, DWORD, void **);
    return cbc ? cbc(0, ppv) : E_FAIL;
}
static WINAPI HRESULT tt_SHELL32_SHCreateByValueOperationInterrupt(const void *, const GUID *riid, void **ppv)
{
    return tt_SHELL32_CreateConfirmationInterrupt(nullptr, riid, ppv);
}
static WINAPI HRESULT tt_SHELL32_SHCreateLocalServer(const GUID *clsid, DWORD, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!clsid || !riid || !tt_mem_readable(clsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    auto cci = (HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **))TT_BL_CACHED("ole32", "CoCreateInstance");
    return cci ? cci(clsid, nullptr, 5 /* CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER */, riid, ppv) : E_FAIL;
}
static pthread_key_t g_undo_tls_key;
static pthread_once_t g_undo_tls_once = PTHREAD_ONCE_INIT;
static shell_ext_com::ThreadUndoManager *g_retired_undo_mgrs = nullptr;

/* Drains ThreadUndoManagers retired by pthread_key dtors only on shell COM entry points (never in TT_RETIRE_DRAIN_HOOK). */
static void shell_drain_retired_undo_mgrs(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_undo_mgrs, __ATOMIC_ACQUIRE), 1))
        return;
    if (__builtin_expect(tt_unwind_ending || tt_nosuspend != 0 || !tt_thread_has_teb(), 0))
        return;
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<shell_ext_com::ThreadUndoManager *>(p);
        if (!rem) return;
        auto *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        auto *head = __atomic_load_n(&g_retired_undo_mgrs, __ATOMIC_RELAXED);
        do { tail->next_retired = head; }
        while (!__atomic_compare_exchange_n(&g_retired_undo_mgrs, &head, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    shell_ext_com::ThreadUndoManager *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_undo_mgrs, (shell_ext_com::ThreadUndoManager *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        auto *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        DWORD ex = 0;
        tt_seh_guard([](void *arg) {
            static_cast<shell_ext_com::ThreadUndoManager *>(arg)->Release();
        }, cur, nullptr, nullptr, &ex);
    }
    repush.end();
}

static void undo_tls_dtor(void *p)
{
    if (!p) return;
    auto *um = static_cast<shell_ext_com::ThreadUndoManager *>(p);
    auto *head = __atomic_load_n(&g_retired_undo_mgrs, __ATOMIC_RELAXED);
    do { um->next_retired = head; }
    while (!__atomic_compare_exchange_n(&g_retired_undo_mgrs, &head, um, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
static void undo_tls_init(void) { pthread_key_create(&g_undo_tls_key, undo_tls_dtor); }

static WINAPI HRESULT tt_SHELL32_SHGetThreadUndoManager(void **ppv, BOOL fCreate)
{
    shell_drain_retired_undo_mgrs();
    if (!tt::com_clear(ppv)) return E_POINTER;
    pthread_once(&g_undo_tls_once, undo_tls_init);
    auto *um = static_cast<shell_ext_com::ThreadUndoManager *>(pthread_getspecific(g_undo_tls_key));
    if (!um) {
        if (!fCreate) return E_FAIL;
        um = new (std::nothrow) shell_ext_com::ThreadUndoManager();
        if (!um) return E_OUTOFMEMORY;
        if (pthread_setspecific(g_undo_tls_key, um) != 0) {
            um->Release();
            return E_OUTOFMEMORY;
        }
    }
    return tt::com_publish(ppv, um);
}
static WINAPI HRESULT tt_SHELL32_SHUICommandFromGUID(const GUID *guid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!guid || !riid || !tt_mem_readable(guid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    GUID cg{}, gi{};
    memcpy(&cg, guid, sizeof(cg));
    memcpy(&gi, riid, sizeof(gi));
    auto *cmd = new (std::nothrow) shell_ext_com::UICommandObj(cg);
    if (!cmd) return E_OUTOFMEMORY;
    HRESULT hr = cmd->QueryInterface(gi, ppv);
    cmd->Release();
    return hr;
}
static WINAPI void tt_SHELL32_SuspendUndo(BOOL) { shell_drain_retired_undo_mgrs(); }
static WINAPI HRESULT tt_StateRepoNewMenuCache_EnsureCacheAsync(void) { return S_OK; }
static WINAPI HRESULT tt_StateRepoNewMenuCache_RebuildCacheAsync(void) { return S_OK; }

TT_EXPORTS("shell32", shell_ext,
    TT_X(ShellExecuteExW), TT_X(ShellExecuteExA), TT_X(ShellExecuteW), TT_X(ShellExecuteA), TT_X(DragQueryFileW), TT_X(DragQueryFileA), { "DragQueryFile", (void *)tt_DragQueryFileA }, TT_X(DragQueryPoint), TT_X(DragAcceptFiles), TT_X(DragFinish),
    TT_X(SHAppBarMessage), TT_X(SHChangeNotify), TT_X(SHQueryUserNotificationState),
    TT_X(ILFree), TT_X(SHChangeNotifyRegister), TT_X(SHChangeNotifyDeregister), TT_X(SHGetPropertyStoreForWindow), TT_X(SHGetDesktopFolder),
    TT_X(SHOpenFolderAndSelectItems), TT_X(SHOpenWithDialog), TT_X(SHCreateAssociationRegistration), TT_X(SHGetStockIconInfo), TT_X(SHGetMalloc),
    TT_X(SetCurrentProcessExplicitAppUserModelID), TT_X(GetCurrentProcessExplicitAppUserModelID),
    /* Win26100 SHELL32 Extensions (100) */
    { "DllCanUnloadNow",         (void *)tt_shell32_DllCanUnloadNow },
    { "DllGetActivationFactory", (void *)tt_shell32_DllGetActivationFactory },
    { "DllGetClassObject",       (void *)tt_shell32_DllGetClassObject },
    { "DllGetVersion",           (void *)tt_shell32_DllGetVersion },
    { "DllInstall",              (void *)tt_shell32_DllInstall },
    { "DllRegisterServer",       (void *)tt_shell32_DllRegisterServer },
    { "DllUnregisterServer",     (void *)tt_shell32_DllUnregisterServer },
    TT_X(RealShellExecuteA), TT_X(RealShellExecuteW), TT_X(RealShellExecuteExA), TT_X(RealShellExecuteExW),
    TT_X(DragQueryFileAorW), TT_X(SHCreateProcessAsUserW), TT_X(SHCreateSessionKey),
    TT_X(AssocCreateForClasses), TT_X(AssocElemCreateForKey), TT_X(AssocGetDetailsOfPropKey),
    TT_X(SHChangeNotifyRegisterThread), TT_X(SHChangeNotifySuspendResume), TT_X(SHTestTokenMembership),
    TT_X(IsDesktopExplorerProcess), TT_X(IsProcessAnExplorer), TT_X(WaitForExplorerRestartW),
    TT_X(SHEnableServiceObject), TT_X(SHCreateCategoryEnum),
    TT_X(PifMgr_OpenProperties), TT_X(PifMgr_GetProperties), TT_X(PifMgr_SetProperties), TT_X(PifMgr_CloseProperties),
    { "SHELL32_PifMgr_OpenProperties",  (void *)tt_PifMgr_OpenProperties },
    { "SHELL32_PifMgr_GetProperties",   (void *)tt_PifMgr_GetProperties },
    { "SHELL32_PifMgr_SetProperties",   (void *)tt_PifMgr_SetProperties },
    { "SHELL32_PifMgr_CloseProperties", (void *)tt_PifMgr_CloseProperties },
    TT_X(SHELL32_CreateLinkInfoW), TT_X(SHELL32_DestroyLinkInfo), TT_X(SHELL32_GetLinkInfoData),
    TT_X(SHELL32_IsValidLinkInfo), TT_X(SHELL32_ResolveLinkInfoW),
    TT_X(SHELL32_GetRatingBucket), TT_X(SHELL32_NormalizeRating), TT_X(SHELL32_SimpleRatingToFilterCondition),
    TT_X(SHELL32_GenerateAppID), TT_X(SHELL32_GetAppIDRoot),
    TT_X(SHELL32_CDBurn_CloseSession), TT_X(SHELL32_CDBurn_DriveSupportedForDataBurn),
    TT_X(SHELL32_CDBurn_Erase), TT_X(SHELL32_CDBurn_GetCDInfo), TT_X(SHELL32_CDBurn_GetLiveFSDiscInfo),
    TT_X(SHELL32_CDBurn_GetStagingPathOrNormalPath), TT_X(SHELL32_CDBurn_GetTaskInfo),
    TT_X(SHELL32_CDBurn_IsBlankDisc), TT_X(SHELL32_CDBurn_IsBlankDisc2), TT_X(SHELL32_CDBurn_IsLiveFS),
    TT_X(SHELL32_CDBurn_OnDeviceChange), TT_X(SHELL32_CDBurn_OnEject), TT_X(SHELL32_CDBurn_OnMediaChange),
    TT_X(SHELL32_CMountPoint_DoAutorun), TT_X(SHELL32_CMountPoint_DoAutorunPrompt),
    TT_X(SHELL32_CMountPoint_IsAutoRunDriveAndEnabledByPolicy), TT_X(SHELL32_CMountPoint_ProcessAutoRunFile),
    TT_X(SHELL32_CMountPoint_WantAutorunUI), TT_X(SHELL32_CMountPoint_WantAutorunUIGetReady),
    TT_X(SHELL32_CPL_CategoryIdArrayFromVariant), TT_X(SHELL32_CPL_IsLegacyCanonicalNameListedUnderKey),
    TT_X(SHELL32_CPL_ModifyWowDisplayName),
    TT_X(SHELL32_CCommonPlacesFolder_CreateInstance), TT_X(SHELL32_CFSDropTarget_CreateInstance),
    TT_X(SHELL32_CFillPropertiesTask_CreateInstance), TT_X(SHELL32_CLibraryDropTarget_CreateInstance),
    TT_X(SHELL32_CLocationFolderUI_CreateInstance), TT_X(SHELL32_CNetFolderUI_CreateInstance),
    TT_X(SHELL32_CTransferConfirmation_CreateInstance), TT_X(UsersLibrariesFolderUI_CreateInstance),
    TT_X(SHELL32_AreAllItemsAvailable), TT_X(SHELL32_CDrivesDropTarget_Create),
    TT_X(SHELL32_CDrives_CreateSFVCB), TT_X(SHELL32_CFSFolderCallback_Create),
    TT_X(SHELL32_CanDisplayWin8CopyDialog), TT_X(SHELL32_CloseAutoplayPrompt),
    TT_X(SHELL32_CommandLineFromMsiDescriptor), TT_X(SHELL32_CopySecondaryTiles),
    TT_X(SHELL32_CreateConfirmationInterrupt), TT_X(SHELL32_CreateConflictInterrupt),
    TT_X(SHELL32_CreateDefaultOperationDataProvider), TT_X(SHELL32_CreateQosRecorder),
    TT_X(SHELL32_CreateSharePointView), TT_X(SHELL32_Create_IEnumUICommand),
    TT_X(SHELL32_EnumCommonTasks), TT_X(SHELL32_GetCommandProviderForFolderType),
    TT_X(SHELL32_IsGetKeyboardLayoutPresent), TT_X(SHELL32_IsSystemUpgradeInProgress),
    TT_X(SHELL32_LegacyEnumSpecialTasksByType), TT_X(SHELL32_LegacyEnumTasks),
    TT_X(SHELL32_Printers_CreateBindInfo), TT_X(SHELL32_SHCreateByValueOperationInterrupt),
    TT_X(SHELL32_SHCreateLocalServer), TT_X(SHELL32_SHGetThreadUndoManager),
    TT_X(SHELL32_SHUICommandFromGUID), TT_X(SHELL32_SuspendUndo),
    TT_X(StateRepoNewMenuCache_EnsureCacheAsync), TT_X(StateRepoNewMenuCache_RebuildCacheAsync))
TT_EXPORTS("ole32", ole32_ext,
    TT_X(CoGetMalloc), TT_X(ReleaseStgMedium), TT_X(OleDuplicateData),
    TT_X(StringFromCLSID), TT_X(CoAllowSetForegroundWindow),
    TT_X(RoGetAgileReference))
TT_EXPORTS("uxtheme", uxtheme,
    TT_X(OpenThemeData), TT_X(OpenThemeDataEx), TT_X(OpenThemeDataForDpi), TT_X(CloseThemeData), TT_X(IsThemeActive), TT_X(IsAppThemed), TT_X(SetWindowTheme),
    TT_X(DrawThemeBackground), TT_X(DrawThemeBackgroundEx), TT_X(GetThemePartSize), TT_X(GetThemeBackgroundContentRect),
    TT_X(BufferedPaintInit), TT_X(BufferedPaintUnInit), TT_X(BeginBufferedPaint), TT_X(EndBufferedPaint), TT_X(GetBufferedPaintDC),
    TT_X(GetBufferedPaintTargetDC), TT_X(GetBufferedPaintTargetRect), TT_X(GetBufferedPaintBits), TT_X(BufferedPaintClear),
    TT_X(BufferedPaintSetAlpha), TT_X(BufferedPaintRenderAnimation), TT_X(BufferedPaintStopAllAnimations), TT_X(BeginBufferedAnimation),
    TT_X(EndBufferedAnimation), TT_X(DrawThemeText), TT_X(DrawThemeTextEx), TT_X(GetThemeTextExtent), TT_X(GetThemeColor),
    TT_X(IsThemeBackgroundPartiallyTransparent), TT_X(DrawThemeParentBackground), TT_X(EnableThemeDialogTexture), TT_X(GetWindowTheme),
    TT_X(IsCompositionActive), TT_X(GetCurrentThemeName))
TT_EXPORTS("dwmapi", dwm_ext, TT_X(DwmDefWindowProc))
WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI HRESULT tt_oleacc_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    GUID c = {}, i = {};
    memcpy(&c, rclsid, sizeof(GUID));
    memcpy(&i, riid, sizeof(GUID));
    static constexpr GUID kClsidAccPropServices = { 0xb5f8350b, 0x0548, 0x48b1, { 0xa6, 0xee, 0x88, 0xbd, 0x00, 0xb4, 0xa5, 0xe7 } };
    if (c == kClsidAccPropServices) {
        HRESULT hr = tt_com_builtin_class_object(c, i, ppv);
        return hr == REGDB_E_CLASSNOTREG ? (HRESULT)0x80040111u : hr;
    }
    return (HRESULT)0x80040111u; /* CLASS_E_CLASSNOTAVAILABLE */
}
static WINAPI HRESULT tt_oleacc_DllCanUnloadNow() { return S_FALSE; }
static WINAPI HRESULT tt_oleacc_DllRegisterServer() { return S_OK; }
static WINAPI HRESULT tt_oleacc_DllUnregisterServer() { return S_OK; }
static WINAPI HRESULT tt_AccessibleObjectFromWindowTimeout(HWND hwnd, DWORD dwId, const GUID *riid, void **ppv, DWORD timeout, DWORD flags)
{
    (void)timeout; (void)flags;
    return tt_AccessibleObjectFromWindow(hwnd, dwId, riid, ppv);
}
static WINAPI TT_NOSP HRESULT tt_PropMgrClient_LookupProp(void *pIdString, void *dwIdStringLen, DWORD idProp, void *pPropVar, void *pfHasProp, void *a6, void *a7)
{
    (void)pIdString; (void)dwIdStringLen; (void)idProp; (void)a6; (void)a7;
    if (pPropVar && tt_mem_writable(pPropVar, sizeof(AccVar_))) (void)tt_poke_zero(pPropVar, sizeof(AccVar_));
    if (pfHasProp) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfHasProp), FALSE);
    return S_OK;
}

TT_EXPORTS("oleacc", oleacc,
    { "DllGetClassObject",   (void *)tt_oleacc_DllGetClassObject },
    { "DllCanUnloadNow",     (void *)tt_oleacc_DllCanUnloadNow },
    { "DllRegisterServer",   (void *)tt_oleacc_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_oleacc_DllUnregisterServer },
    TT_X(LresultFromObject), TT_X(ObjectFromLresult),
    TT_X(AccessibleObjectFromWindow), TT_X(AccessibleObjectFromWindowTimeout),
    TT_X(AccessibleObjectFromEvent), TT_X(AccessibleObjectFromPoint),
    TT_X(PropMgrClient_LookupProp),
    TT_X(CreateStdAccessibleObject), TT_X(CreateStdAccessibleProxyA), TT_X(CreateStdAccessibleProxyW),
    TT_X(AccessibleChildren), TT_X(WindowFromAccessibleObject),
    TT_X(GetOleaccVersionInfo), TT_X(GetRoleTextA), TT_X(GetRoleTextW), TT_X(GetStateTextA), TT_X(GetStateTextW),
    TT_X(GetProcessHandleFromHwnd),
    TT_X(AccSetRunningUtilityState), TT_X(AccGetRunningUtilityState), TT_X(AccNotifyTouchInteraction)
#ifdef __x86_64__
    , { "IID_IAccessible", (void *)&exp_IID_IAccessible },
    { "IID_IAccessibleHandler", (void *)&exp_IID_IAccessibleHandler },
    { "LIBID_Accessibility", (void *)&exp_LIBID_Accessibility }
#endif
)

#ifndef __x86_64__
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
static tt_export oleacc_iid_exp[3];
static tt_export_table oleacc_iid_tab = { "oleacc", oleacc_iid_exp, 3, NULL };
__attribute__((constructor)) static void oleacc_iid_data_init(void)
{
    auto *g = static_cast<GUID *>(tt_low_data_alloc(3 * sizeof(GUID), alignof(GUID)));
    if (!g) return;
    g[0] = exp_IID_IAccessible;
    g[1] = exp_IID_IAccessibleHandler;
    g[2] = exp_LIBID_Accessibility;
    oleacc_iid_exp[0] = { "IID_IAccessible",        (void *)&g[0] };
    oleacc_iid_exp[1] = { "IID_IAccessibleHandler", (void *)&g[1] };
    oleacc_iid_exp[2] = { "LIBID_Accessibility",    (void *)&g[2] };
    tt_register_exports(&oleacc_iid_tab);
}
#endif
