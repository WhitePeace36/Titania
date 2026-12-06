/*
 * Shell and COM pieces around the desktop: ShellExecute (documents and URLs open with the Linux
 * desktop's handler, xdg-open; programs start as Titania processes), drag and drop registration,
 * storage mediums, PROPVARIANT copies, agile references, and the parts of uxtheme, dwmapi,
 * imm32, oleacc and UI Automation that report "not available" the way Windows does when a
 * feature is switched off (no visual styles, no accessibility clients).
 */
#include "user.h"
#include "com.h"
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <strings.h>
#include <wctype.h>
#include <string>
#include <vector>
#include <algorithm>

extern char **environ;
template <class F> static F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }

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

static void *reap(void *p) { int st; waitpid((pid_t)(intptr_t)p, &st, 0); return nullptr; }
/* a host program, detached: the desktop's handler for documents and URLs. It (and the browser or
 * viewer it starts) outlives the program, so it gets its own session, /dev/null for stdin, stdout
 * and stderr and no other descriptor (bug: it inherited the program's terminal and pipes, so
 * `titania app.exe | tee log` lasted as long as the browser and its messages came after the
 * shell prompt). */
static bool xdg_open(const std::string &what)
{
    if (what.empty() || what[0] == '-') return false;   /* never an option of xdg-open */
    const char *argv[] = { "xdg-open", what.c_str(), nullptr };
    pid_t pid;
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_adddup2(&fa, 1, 2);
    posix_spawn_file_actions_addclosefrom_np(&fa, 3);
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    sigset_t none, def; sigemptyset(&none); sigemptyset(&def); sigaddset(&def, SIGPIPE);
    posix_spawnattr_setsigmask(&at, &none);
    posix_spawnattr_setsigdefault(&at, &def);   /* Titania ignores SIGPIPE; host programs expect the default */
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
    for (size_t i = 0; i < n; i++) if (towlower(a[i]) != (char16_t)tolower((unsigned char)b[i])) return false;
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
    for (auto &c : s) c = (char16_t)towlower(c);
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
/* file:///C:/dir/x -> C:\dir\x (PathCreateFromUrl); empty when it is no local file URL */
static std::u16string file_url_path(const std::u16string &url)
{
    typedef HRESULT (WINAPI *pcfu_t)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    static pcfu_t pcfu = (pcfu_t)tt_builtin_lookup("shlwapi", "PathCreateFromUrlW");
    WCHAR buf[1024]; DWORD n = 1024;
    if (!pcfu || pcfu((LPCWSTR)url.c_str(), buf, &n, 0) != 0) return u"";
    std::u16string p = (const char16_t *)buf;
    bool abs = p.size() >= 3 && p[1] == u':' && p[2] == u'\\';   /* a drive path; never the host namespace */
    return abs ? p : u"";
}

/* ---- HKCR verbs: what a document or URL opens with (registry.cpp seeds Windows' handlers, with the
 * builtin hostopen.exe as the program: the Linux desktop's handler) */
typedef LONG (WINAPI *rgv_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD *, void *, DWORD *);
typedef LONG (WINAPI *rok_t)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *rek_t)(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, LPWSTR, DWORD *, void *);
typedef LONG (WINAPI *rck_t)(HANDLE);
template <class F> static F adv(const char *n) { return (F)tt_builtin_lookup("advapi32", n); }
#define HKCR_ ((HANDLE)(ULONG_PTR)0x80000000)
#define HKCU_ ((HANDLE)(ULONG_PTR)0x80000001)
/* a string value of root\sub (REG_EXPAND_SZ expanded, as ShellExecute does); false when missing */
static bool reg_str(HANDLE root, const std::u16string &sub, const char16_t *name, std::u16string *out)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    std::vector<WCHAR> buf(512);
    for (int tries = 0; tries < 4; tries++) {
        DWORD len = (DWORD)(buf.size() * sizeof(WCHAR));
        LONG r = adv<rgv_t>("RegGetValueW")(root, sub.empty() ? nullptr : (LPCWSTR)sub.c_str(), (LPCWSTR)name, 0x6 /* RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ */, nullptr, buf.data(), &len);
        if (r == 234 /* ERROR_MORE_DATA */) { buf.resize(len / sizeof(WCHAR) + 64); continue; }
        if (r) return false;
        *out = (const char16_t *)buf.data();
        return true;
    }
    return false;
}
/* the verb a class runs: the one asked for, else the shell key's default (the first of a list that
 * exists), else "open", else the first verb (Windows' order) */
static bool class_verb(HANDLE root, const std::u16string &base, const std::u16string &verb, std::u16string *cmd)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    std::u16string shell = base.empty() ? u"shell" : base + u"\\shell";
    if (!verb.empty()) return reg_str(root, shell + u"\\" + verb + u"\\command", nullptr, cmd);
    std::u16string def;
    if (reg_str(root, shell, nullptr, &def))
        for (size_t s = 0; s < def.size();) {
            size_t e = def.find_first_of(u", ", s);
            if (e == std::u16string::npos) e = def.size();
            if (e > s && reg_str(root, shell + u"\\" + def.substr(s, e - s) + u"\\command", nullptr, cmd)) return true;
            s = e + 1;
        }
    if (reg_str(root, shell + u"\\open\\command", nullptr, cmd)) return true;
    HANDLE k;
    if (adv<rok_t>("RegOpenKeyExW")(root, (LPCWSTR)shell.c_str(), 0, 0x20019, &k)) return false;
    bool found = false;
    for (DWORD i = 0; !found; i++) {
        WCHAR name[256]; DWORD n = 256;
        if (adv<rek_t>("RegEnumKeyExW")(k, i, name, &n, nullptr, nullptr, nullptr, nullptr)) break;
        found = reg_str(root, shell + u"\\" + std::u16string((const char16_t *)name) + u"\\command", nullptr, cmd);
    }
    adv<rck_t>("RegCloseKey")(k);
    return found;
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
static bool cr_verb(const std::u16string &cls, const std::u16string &verb, std::u16string *cmd) { return class_verb(HKCR_, cls, verb, cmd); }

/* what the directives of a verb's command stand for */
struct ArgCtx { std::u16string file, params, dir; int show; };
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
        char16_t c = (char16_t)towupper(fmt[i]);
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
        int fd = open(target.c_str(), O_RDONLY | O_CLOEXEC);
        char m[64] = {};
        ssize_t n = fd >= 0 ? read(fd, m, sizeof m - 1) : 0;
        if (fd >= 0) close(fd);
        const char *b = m;
        if (n >= 3 && !memcmp(b, "\xEF\xBB\xBF", 3)) b += 3;
        while (*b == ' ' || *b == '\t' || *b == '\r' || *b == '\n') b++;
        if ((n >= 4 && !memcmp(m, "\x7f" "ELF", 4)) || (n >= 2 && m[0] == '#' && m[1] == '!') ||
            !strncmp(b, "[Desktop Entry]", 15) || (n >= 2 && m[0] == 'M' && m[1] == 'Z'))
            return 1155;
    }
    if (S_ISREG(st.st_mode) && !strcasecmp(ext, ".url")) {
        if (depth) return 1155;   /* a shortcut to a shortcut */
        FILE *f = fopen(target.c_str(), "rb");
        char line[4096]; bool sect = false; std::string url;
        while (f && fgets(line, sizeof line, f)) {
            char *s = line; while (*s == ' ' || *s == '\t') s++;
            size_t n = strcspn(s, "\r\n"); s[n] = 0;
            if (*s == '[') { sect = !strncasecmp(s, "[InternetShortcut]", 18); continue; }
            if (sect && !strncasecmp(s, "URL=", 4)) { url = s + 4; break; }
        }
        if (f) fclose(f);
        tt::U16 w(url.c_str());
        std::u16string uw = (const char16_t *)w.c_str();
        if (url.empty() || !is_url(uw)) return 1155;
        int r = host_open(uw, depth + 1);
        return r == 2 ? 1155 : r;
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
        for (auto &c : low) c = (char16_t)towlower(c);
        size_t q = low.find(u'?');
        if (q != std::u16string::npos && low.find(u"attach", q) != std::u16string::npos) return 1155;
    }
    tt::U8 a8((const WCHAR *)encode_url(arg).c_str());
    return xdg_open(a8.c_str()) ? 0 : 1155;
}
/* system32\hostopen.exe (builtin_programs.cpp): the program Titania's default handlers run */
int tt_hostopen_main(void)
{
    if (tt_argc < 2) return 87;   /* ERROR_INVALID_PARAMETER */
    int rc = 0;
    for (int i = 1; i < tt_argc; i++) {
        tt::U16 w(tt_argv[i]);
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
    WCHAR **av = ((c2a_t)tt_builtin_lookup("shell32", "CommandLineToArgvW"))((LPCWSTR)cmd.c_str(), &n);
    for (int k = 0; av && k < n; k++) r.push_back((const char16_t *)av[k]);
    if (av) k32<void *(WINAPI *)(void *)>("LocalFree")(av);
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
    const WCHAR *cwd = (e->lpDirectory && *e->lpDirectory) ? e->lpDirectory : nullptr;
    BOOL ok = k32<cp_t>("CreateProcessW")(nullptr, buf.data(), nullptr, nullptr, FALSE, 0, nullptr, cwd, &si, &pi);
    tt_spawn_elevate = false;
    if (!ok) return 2;
    k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(pi.t);
    if (e->fMask & SEE_MASK_NOCLOSEPROCESS) e->hProcess = pi.p; else k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(pi.p);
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
/* the file a relative name means: in lpDirectory, else the current directory; a bare name without
 * extension is also looked for as a program on the search path (review F8) */
static std::u16string resolve_file(const std::u16string &file, const WCHAR *dir)
{
    bool abs = (file.size() >= 3 && file[1] == u':' && (file[2] == u'\\' || file[2] == u'/')) || (file.size() >= 1 && (file[0] == u'\\' || file[0] == u'/'));
    typedef DWORD (WINAPI *gfp_t)(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
    WCHAR buf[1024];
    if (!abs && dir && *dir) {
        std::u16string d = (const char16_t *)dir;
        if (!d.empty() && d.back() != u'\\' && d.back() != u'/') d += u'\\';
        std::u16string c = d + file;
        DWORD n = k32<gfp_t>("GetFullPathNameW")((LPCWSTR)c.c_str(), 1024, buf, nullptr);
        if (n && n < 1024 && win_exists((const char16_t *)buf)) return (const char16_t *)buf;
    }
    DWORD n = k32<gfp_t>("GetFullPathNameW")((LPCWSTR)file.c_str(), 1024, buf, nullptr);
    std::u16string full = n && n < 1024 ? std::u16string((const char16_t *)buf) : file;
    if (win_exists(full) || abs || file.find_first_of(u"\\/.") != std::u16string::npos) return full;
    typedef DWORD (WINAPI *sp_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPWSTR, LPWSTR *);
    n = k32<sp_t>("SearchPathW")(nullptr, (LPCWSTR)file.c_str(), (LPCWSTR)u".exe", 1024, buf, nullptr);
    return n && n < 1024 ? std::u16string((const char16_t *)buf) : full;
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
static int shell_execute(SEIW *e)
{
    /* no file name: the item lpIDList names (SEE_MASK_IDLIST / INVOKEIDLIST; audit2 3.5: "open the install folder"
     * of launchers built on PIDLs failed with SE_ERR_FNF). A PIDL without a file system path: not found. */
    WCHAR idpath[1024];
    const WCHAR *fname = e->lpFile;
    if ((!fname || !*fname) && (e->fMask & SEE_MASK_IDLIST) && e->lpIDList) {
        static auto path_of = (BOOL (WINAPI *)(const void *, WCHAR *, DWORD, int))tt_builtin_lookup("shell32", "SHGetPathFromIDListEx");
        if (path_of && path_of(e->lpIDList, idpath, 1024, 0) && idpath[0]) fname = idpath;
    }
    if (!fname || !*fname) return 2;   /* SE_ERR_FNF */
    std::u16string verb = e->lpVerb ? (const char16_t *)e->lpVerb : u"", file = (const char16_t *)fname;
    ArgCtx a;
    a.params = e->lpParameters ? (const char16_t *)e->lpParameters : u"";
    a.show = e->nShow;
    if (e->lpDirectory && *e->lpDirectory) a.dir = (const char16_t *)e->lpDirectory;
    else { WCHAR cwd[1024]; DWORD n = k32<DWORD (WINAPI *)(DWORD, LPWSTR)>("GetCurrentDirectoryW")(1024, cwd); if (n && n < 1024) a.dir = (const char16_t *)cwd; }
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
        file = resolve_file(file, e->lpDirectory);
        /* a quote cannot be in a Windows file name (only a host file on Z: has one): it would end the
         * quoted %1 of a handler's command line (review R3) */
        if (file.find(u'"') != std::u16string::npos || !win_exists(file)) return 2;
        size_t dot = file.rfind(u'.'), sl = file.find_last_of(u"\\/");
        if (dot != std::u16string::npos && (sl == std::u16string::npos || dot > sl)) ext = file.substr(dot);
    }
    a.file = url ? encode_url(file) : file;
    /* the class: given (SEE_MASK_CLASSNAME/CLASSKEY), the URL's scheme, or the extension's ProgID
     * with the extension key itself as the fallback; HKCU\Software\Classes first */
    std::u16string cmd;
    bool found = false;
    int prog = 0;
    if (ckey) found = e->hkeyClass && class_verb(e->hkeyClass, u"", verb, &cmd);
    else if (cls) { found = !cname.empty() && cr_verb(cname, verb, &cmd); if (!found && !url) prog = program_class(cname); }
    else if (url) found = cr_verb(scheme_of(file), verb, &cmd);
    else {
        for (int i = 0; i < 5; i++) if (ieq(ext, program_exts[i])) prog = i + 1;
        if (!prog && !ext.empty()) {
            std::u16string progid;
            found = (cr_str(ext, nullptr, &progid) && !progid.empty() && cr_verb(progid, verb, &cmd)) || cr_verb(ext, verb, &cmd);
        }
    }
    if (prog) {   /* programs run as Windows processes; a Windows Installer package in msiexec.exe /i */
        if (!verb.empty() && !ieq(verb, "open") && !ieq(verb, "runas")) return 31;   /* SE_ERR_NOASSOC */
        std::u16string c = prog == 5 ? u"\"C:\\windows\\system32\\msiexec.exe\" /i \"" + file + u"\"" : u"\"" + file + u"\"";
        if (!a.params.empty()) c += u" " + a.params;
        return run_command(e, c, a, verb, true);   /* the parameters as given: no directives, no expansion (review R1) */
    }
    if (found) return run_command(e, cmd, a, verb);
    /* nothing registered: a URL scheme without a class, a class the program named or a verb other than
     * opening is Windows' "no association" (review F3); a document opens in the desktop's handler */
    if (url || cls || (!verb.empty() && !ieq(verb, "open") && !ieq(verb, "explore") && !ieq(verb, "edit"))) return 31;
    int r = host_open_path(file, 0);
    return r == 0 ? 42 : r == 2 ? 2 : 31;
}
static WINAPI BOOL tt_ShellExecuteExW(SEIW *e)
{
    /* a wrong cbSize: ERROR_ACCESS_DENIED, as Windows (audit2 3.5: was ERROR_INVALID_PARAMETER) */
    if (!e) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (e->cbSize != sizeof(SEIW)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    e->hProcess = nullptr;
    int r = shell_execute(e);
    e->hInstApp = (HINSTANCE)(intptr_t)r;
    if (r <= 32) { tt_set_last_error(r == 2 ? 2 : 1155 /* ERROR_NO_ASSOCIATION */); return FALSE; }
    return TRUE;
}
static WINAPI HINSTANCE tt_ShellExecuteW(HWND h, LPCWSTR op, LPCWSTR file, LPCWSTR par, LPCWSTR dir, int show)
{
    SEIW e = {}; e.cbSize = sizeof e; e.hwnd = h; e.lpVerb = op; e.lpFile = file; e.lpParameters = par; e.lpDirectory = dir; e.nShow = show;
    return (HINSTANCE)(intptr_t)shell_execute(&e);
}
/* SHELLEXECUTEINFOA: the same layout with narrow strings */
typedef struct {
    DWORD cbSize; ULONG fMask; HWND hwnd; LPCSTR lpVerb, lpFile, lpParameters, lpDirectory; int nShow;
    HINSTANCE hInstApp; void *lpIDList; LPCSTR lpClass; HANDLE hkeyClass; DWORD dwHotKey; HANDLE hIcon; HANDLE hProcess;
} SEIA;
static WINAPI BOOL tt_ShellExecuteExA(SEIA *a)
{
    if (!a) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (a->cbSize != sizeof(SEIA)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    tt::A16 verb(a->lpVerb), file(a->lpFile), par(a->lpParameters), dir(a->lpDirectory), cls(a->lpClass);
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
    return tt_ShellExecuteW(h, op ? o.c_str() : nullptr, file ? f.c_str() : nullptr, par ? p.c_str() : nullptr, dir ? d.c_str() : nullptr, show);
}

/* ------------------------------------------------------------------ shell32: the rest */

/* HDROP: an HGLOBAL with DROPFILES { pFiles, pt, fNC, fWide } and the double-NUL path list */
static std::vector<std::u16string> drop_files(HANDLE drop, POINT *pt, BOOL *nc)
{
    std::vector<std::u16string> out;
    typedef void *(WINAPI *gl_t)(HANDLE); typedef BOOL (WINAPI *gu_t)(HANDLE); typedef SIZE_T (WINAPI *gs_t)(HANDLE);
    const BYTE *p = drop ? (const BYTE *)k32<gl_t>("GlobalLock")(drop) : nullptr;
    if (!p) return out;
    SIZE_T size = k32<gs_t>("GlobalSize")(drop);
    if (size < 20) { k32<gu_t>("GlobalUnlock")(drop); return out; }
    DWORD off; LONG x, y; BOOL fnc, wide;
    memcpy(&off, p, 4); memcpy(&x, p + 4, 4); memcpy(&y, p + 8, 4); memcpy(&fnc, p + 12, 4); memcpy(&wide, p + 16, 4);
    if (pt) { pt->x = x; pt->y = y; }
    if (nc) *nc = fnc;
    if (off >= 20 && off < size) {
        for (SIZE_T o = off; o < size;) {
            std::u16string f;
            if (wide) { while (o + 1 < size && (p[o] || p[o + 1])) { f += (char16_t)(p[o] | p[o + 1] << 8); o += 2; } o += 2; }
            else { std::string a; while (o < size && p[o]) a += (char)p[o++]; o++; tt::A16 w(a.c_str()); f = (const char16_t *)w.c_str(); }
            if (f.empty()) break;
            out.push_back(f);
        }
    }
    k32<gu_t>("GlobalUnlock")(drop);
    return out;
}
/* DragQueryFile: 0xFFFFFFFF counts the files; no buffer gives the length of file i, else it is copied */
static WINAPI UINT tt_DragQueryFileW(HANDLE drop, UINT i, LPWSTR buf, UINT n)
{
    std::vector<std::u16string> f = drop_files(drop, nullptr, nullptr);
    if (i == 0xFFFFFFFF) return (UINT)f.size();
    if (i >= f.size()) return 0;
    if (!buf) return (UINT)f[i].size();
    if (!n) return 0;
    UINT k = (UINT)f[i].size() < n - 1 ? (UINT)f[i].size() : n - 1;
    memcpy(buf, f[i].data(), k * 2); buf[k] = 0;
    return k;
}
static WINAPI UINT tt_DragQueryFileA(HANDLE drop, UINT i, LPSTR buf, UINT n)
{
    std::vector<std::u16string> f = drop_files(drop, nullptr, nullptr);
    if (i == 0xFFFFFFFF) return (UINT)f.size();
    if (i >= f.size()) return 0;
    tt::A8 a((const WCHAR *)f[i].c_str());
    UINT len = (UINT)strlen(a.c_str());
    if (!buf) return len;
    if (!n) return 0;
    UINT k = len < n - 1 ? len : n - 1;
    memcpy(buf, a.c_str(), k); buf[k] = 0;
    return k;
}
/* the drop point in the window's client coordinates; FALSE when it was in the non-client area */
static WINAPI BOOL tt_DragQueryPoint(HANDLE drop, POINT *pt)
{
    BOOL nc = TRUE;
    POINT p = { 0, 0 };
    if (!drop) return FALSE;
    drop_files(drop, &p, &nc);
    if (pt) *pt = p;
    return !nc;
}
/* DragAcceptFiles: WS_EX_ACCEPTFILES, which makes the window a target for files dropped from other programs */
static WINAPI void tt_DragAcceptFiles(HWND h, BOOL accept)
{
    typedef LONG_PTR (WINAPI *gwl_t)(HWND, int); typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    gwl_t gwl = (gwl_t)tt_builtin_lookup("user32", "GetWindowLongPtrW"); swl_t swl = (swl_t)tt_builtin_lookup("user32", "SetWindowLongPtrW");
    if (!tt_window_get(h)) return;
    LONG_PTR ex = gwl(h, -20 /* GWL_EXSTYLE */);
    swl(h, -20, accept ? (ex | 0x10) : (ex & ~(LONG_PTR)0x10));
}
static WINAPI void tt_DragFinish(HANDLE drop) { if (drop) k32<HANDLE (WINAPI *)(HANDLE)>("GlobalFree")(drop); }
static WINAPI UINT_PTR tt_SHAppBarMessage(DWORD msg, void *data) { (void)msg; (void)data; return 0; }   /* no taskbar */
static WINAPI void tt_SHChangeNotify(LONG ev, UINT flags, const void *a, const void *b) { (void)ev; (void)flags; (void)a; (void)b; }
static WINAPI HRESULT tt_SHQueryUserNotificationState(int *state) { if (!state) return E_INVALIDARG_; *state = 5; /* QUNS_ACCEPTS_NOTIFICATIONS */ return 0; }
/* item ID lists for file system paths: comdlg.cpp */
static WINAPI void tt_ILFree(void *pidl) { if (pidl) ((void (WINAPI *)(void *))tt_builtin_lookup("ole32", "CoTaskMemFree"))(pidl); }
static WINAPI ULONG tt_SHChangeNotifyRegister(HWND h, int src, LONG ev, UINT msg, int n, const void *entries) { (void)h; (void)src; (void)ev; (void)msg; (void)n; (void)entries; return 0; }
static WINAPI BOOL tt_SHChangeNotifyDeregister(ULONG id) { (void)id; return FALSE; }
#define SHELL_NOTIMPL(name, ...) static WINAPI HRESULT tt_##name(__VA_ARGS__) { return E_NOTIMPL_; }
SHELL_NOTIMPL(SHGetDesktopFolder, void **out)
SHELL_NOTIMPL(SHOpenFolderAndSelectItems, const void *folder, UINT n, const void **items, DWORD flags)
SHELL_NOTIMPL(SHOpenWithDialog, HWND h, const void *info)
SHELL_NOTIMPL(SHCreateAssociationRegistration, const GUID *iid, void **out)
SHELL_NOTIMPL(SHGetStockIconInfo, int id, UINT flags, void *info)

/* SHGetMalloc / CoGetMalloc: an IMalloc on the CoTaskMem heap */
namespace {
struct IMalloc_ : tt::IUnknown {
    virtual void *WINAPI Alloc(SIZE_T) = 0;
    virtual void *WINAPI Realloc(void *, SIZE_T) = 0;
    virtual void WINAPI Free(void *) = 0;
    virtual SIZE_T WINAPI GetSize(void *) = 0;
    virtual int WINAPI DidAlloc(void *) = 0;
    virtual void WINAPI HeapMinimize() = 0;
};
TT_GUID(IID_IMalloc_, 0x00000002, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
TT_GUID(IID_IUnknown_s, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
struct TaskMalloc final : IMalloc_ {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { if (iid == IID_IUnknown_s || iid == IID_IMalloc_) { *out = this; return 0; } *out = nullptr; return (HRESULT)0x80004002; }
    ULONG WINAPI AddRef() override { return 2; }   /* a static object */
    ULONG WINAPI Release() override { return 1; }
    void *WINAPI Alloc(SIZE_T n) override { auto fn = (void *(WINAPI *)(SIZE_T))tt_builtin_lookup("ole32", "CoTaskMemAlloc"); return fn ? fn(n) : nullptr; }
    void *WINAPI Realloc(void *p, SIZE_T n) override { auto fn = (void *(WINAPI *)(void *, SIZE_T))tt_builtin_lookup("ole32", "CoTaskMemRealloc"); return fn ? fn(p, n) : nullptr; }
    void WINAPI Free(void *p) override { if (auto fn = (void (WINAPI *)(void *))tt_builtin_lookup("ole32", "CoTaskMemFree")) fn(p); }
    SIZE_T WINAPI GetSize(void *p) override { return p ? tt_heap_size(p) : (SIZE_T)-1; }
    int WINAPI DidAlloc(void *p) override { return p ? -1 : 0; }
    void WINAPI HeapMinimize() override {}
};
TaskMalloc task_malloc;
}
static WINAPI HRESULT tt_SHGetMalloc(void **out) { if (!out) return E_INVALIDARG_; *out = &task_malloc; return 0; }
static WINAPI HRESULT tt_CoGetMalloc(DWORD ctx, void **out) { (void)ctx; return tt_SHGetMalloc(out); }

/* ------------------------------------------------------------------ ole32 */

typedef struct { DWORD tymed; void *ptr; tt::IUnknown *pUnkForRelease; } STGMEDIUM_;
static WINAPI void tt_ReleaseStgMedium(STGMEDIUM_ *m)
{
    if (!m) return;
    if (m->pUnkForRelease) m->pUnkForRelease->Release();
    else switch (m->tymed) {
    case 1: if (m->ptr) k32<HANDLE (WINAPI *)(HANDLE)>("GlobalFree")(m->ptr); break;                 /* TYMED_HGLOBAL */
    case 2: if (m->ptr) { k32<BOOL (WINAPI *)(LPCWSTR)>("DeleteFileW")((LPCWSTR)m->ptr); tt_heap_free(m->ptr); } break;   /* TYMED_FILE */
    case 4: case 8: if (m->ptr) ((tt::IUnknown *)m->ptr)->Release(); break;                         /* ISTREAM, ISTORAGE */
    case 16: if (m->ptr) ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("gdi32", "DeleteObject"))(m->ptr); break;   /* TYMED_GDI */
    }
    m->tymed = 0; m->ptr = nullptr; m->pUnkForRelease = nullptr;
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
    auto gdi = [](const char *name) { return tt_builtin_lookup("gdi32", name); };
    switch (fmt) {
    case 2 /* CF_BITMAP */:
        return ((HANDLE (WINAPI *)(HANDLE, UINT, int, int, UINT))tt_builtin_lookup("user32", "CopyImage"))(src, 0 /* IMAGE_BITMAP */, 0, 0, 0);
    case 14 /* CF_ENHMETAFILE */:
        return ((HANDLE (WINAPI *)(HANDLE, LPCWSTR))gdi("CopyEnhMetaFileW"))(src, nullptr);
    case 9 /* CF_PALETTE */: {
        struct logpal { WORD version, count; DWORD entries[256]; } lp = { 0x300, 0, {} };
        WORD n = 0;
        if (!((int (WINAPI *)(HANDLE, int, void *))gdi("GetObjectW"))(src, sizeof n, &n) || !n || n > 256) return nullptr;
        lp.count = (WORD)((UINT (WINAPI *)(HANDLE, UINT, UINT, void *))gdi("GetPaletteEntries"))(src, 0, n, lp.entries);
        return lp.count ? ((HANDLE (WINAPI *)(const void *))gdi("CreatePalette"))(&lp) : nullptr;
    }
    }
    auto size = k32<SIZE_T (WINAPI *)(HANDLE)>("GlobalSize");
    auto alloc = k32<HANDLE (WINAPI *)(UINT, SIZE_T)>("GlobalAlloc");
    auto lock = k32<void *(WINAPI *)(HANDLE)>("GlobalLock");
    auto unlock = k32<BOOL (WINAPI *)(HANDLE)>("GlobalUnlock");
    auto gfree = k32<HANDLE (WINAPI *)(HANDLE)>("GlobalFree");
    SIZE_T n = size(src);
    if (!n) return nullptr;   /* not global memory, or discarded */
    HANDLE dst = alloc(flags, n);
    if (!dst) return nullptr;
    void *s = lock(src), *d = lock(dst);
    bool ok = s && d;
    if (ok) memcpy(d, s, n);
    if (ok && fmt == 3 /* CF_METAFILEPICT */) {
        /* METAFILEPICT { LONG mm, xExt, yExt; HMETAFILE hMF; }: the copy gets its own metafile */
        struct mfpict { LONG mm, x, y; HANDLE mf; };
        if (n < sizeof(mfpict)) ok = false;
        else {
            mfpict *m = (mfpict *)d;
            m->mf = ((HANDLE (WINAPI *)(HANDLE, LPCWSTR))gdi("CopyMetaFileW"))(((mfpict *)s)->mf, nullptr);
            ok = m->mf != nullptr;
        }
    }
    if (s) unlock(src);
    if (d) unlock(dst);
    if (!ok) { gfree(dst); return nullptr; }
    return dst;
}
/* PROPVARIANT: 8 bytes of header, two pointers of value (24 bytes on x64, 16 on x86: copying 24
 * there overwrote the next 8 bytes of the caller's memory) */
typedef struct { WORD vt, r1, r2, r3; union { struct { void *p; ULONG_PTR n; }; uint8_t raw[2 * sizeof(void *)]; }; } PROPVARIANT_;
static_assert(sizeof(PROPVARIANT_) == (TT_64 ? 24 : 16), "PROPVARIANT layout");
static void *co_alloc(size_t n) { return ((void *(WINAPI *)(SIZE_T))tt_builtin_lookup("ole32", "CoTaskMemAlloc"))(n); }
static WINAPI HRESULT tt_StringFromCLSID(const GUID *g, WCHAR **out)
{
    if (!g || !out) return E_INVALIDARG_;
    WCHAR *s = (WCHAR *)co_alloc(39 * 2);
    if (!s) return (HRESULT)0x8007000E;
    ((int (WINAPI *)(const GUID *, WCHAR *, int))tt_builtin_lookup("ole32", "StringFromGUID2"))(g, s, 39);
    *out = s;
    return 0;
}
/* IInitializeSpy: registered and released via a mutex-protected table (never pointer-mangled cookies) */
static pthread_mutex_t spy_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::pair<uint64_t, tt::IUnknown *>> init_spies;
static uint64_t init_spy_next = 1;
static WINAPI HRESULT tt_CoRegisterInitializeSpy(tt::IUnknown *spy, uint64_t *cookie)
{
    if (!spy || !cookie) return E_INVALIDARG_;
    spy->AddRef();
    uint64_t c;
    {
        tt::ScopedLock l(spy_lock);
        c = init_spy_next++;
        init_spies.push_back({ c, spy });
    }
    *cookie = c;
    return 0;
}
static WINAPI HRESULT tt_CoRevokeInitializeSpy(uint64_t cookie)
{
    tt::IUnknown *spy = nullptr;
    {
        tt::ScopedLock l(spy_lock);
        for (size_t i = 0; i < init_spies.size(); i++) {
            if (init_spies[i].first == cookie) {
                spy = init_spies[i].second;
                init_spies.erase(init_spies.begin() + (long)i);
                break;
            }
        }
    }
    if (!spy) return E_INVALIDARG_;
    spy->Release();
    return 0;
}
static WINAPI HRESULT tt_CoAllowSetForegroundWindow(tt::IUnknown *unk, void *r) { (void)unk; (void)r; return 0; }
/* RoGetAgileReference: Titania's objects are agile, the reference just holds the object */
namespace {
TT_GUID(IID_IAgileReference_, 0xC03F6A43, 0x65A4, 0x9818, 0x98, 0x7E, 0xE0, 0xB8, 0x10, 0xD2, 0xA6, 0xF2);
struct IAgileReference_ : tt::IUnknown { virtual HRESULT WINAPI Resolve(const GUID &, void **) = 0; };
struct AgileRef final : IAgileReference_ {
    LONG refs = 1; tt::IUnknown *obj;
    explicit AgileRef(tt::IUnknown *o) : obj(o) { obj->AddRef(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    { if (iid == IID_IUnknown_s || iid == IID_IAgileReference_) { AddRef(); *out = this; return 0; } *out = nullptr; return (HRESULT)0x80004002; }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) { obj->Release(); delete this; } return (ULONG)r; }
    HRESULT WINAPI Resolve(const GUID &iid, void **out) override { return obj->QueryInterface(iid, out); }
};
}
static WINAPI HRESULT tt_RoGetAgileReference(int options, const GUID &iid, tt::IUnknown *unk, void **out)
{
    (void)options;
    if (!unk || !out) return E_INVALIDARG_;
    *out = nullptr;
    void *probe = nullptr;
    HRESULT hr = unk->QueryInterface(iid, &probe);
    if (hr) return hr;
    ((tt::IUnknown *)probe)->Release();
    *out = static_cast<IAgileReference_ *>(new AgileRef(unk));
    return 0;
}

/* ------------------------------------------------------------------ uxtheme, dwmapi, imm32 */

/* no visual styles: applications draw the classic look */
#define UXAPI(dll, name, ...) static void *name##_slot_; auto p##name = (__VA_ARGS__)tt_cached_builtin(&name##_slot_, dll, #name)
static bool ux_is_window(HWND w) { UXAPI("user32", IsWindow, BOOL (WINAPI *)(HWND)); return w && pIsWindow(w); }
static WINAPI HANDLE tt_OpenThemeData(HWND h, LPCWSTR classes) { (void)h; (void)classes; tt_set_last_error(0x80070490 /* E_PROP_ID_UNSUPPORTED */); return nullptr; }
static WINAPI HANDLE tt_OpenThemeDataForDpi(HWND h, LPCWSTR classes, UINT dpi) { (void)dpi; return tt_OpenThemeData(h, classes); }
static WINAPI HRESULT tt_CloseThemeData(HANDLE t) { (void)t; return E_HANDLE_; }   /* OpenThemeData never gives one */
static WINAPI BOOL tt_IsThemeActive(void) { return FALSE; }
static WINAPI BOOL tt_IsAppThemed(void) { return FALSE; }
/* SetWindowTheme: with visual styles off there is no theme to pick, but the window and then all its descendants
 * (EnumChildWindows' order: depth first, a window destroyed on the way is skipped) are told (WM_THEMECHANGED), as
 * Windows does (bug: only the window was); an invalid window fails */
static WINAPI BOOL ux_theme_changed(HWND w, LPARAM l)
{
    (void)l;
    UXAPI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    pSendMessageW(w, 0x031A /* WM_THEMECHANGED */, 0, 0);
    return TRUE;
}
static WINAPI HRESULT tt_SetWindowTheme(HWND h, LPCWSTR app, LPCWSTR id)
{
    (void)app; (void)id;
    UXAPI("user32", EnumChildWindows, BOOL (WINAPI *)(HWND, BOOL (WINAPI *)(HWND, LPARAM), LPARAM));
    if (!ux_is_window(h)) return (HRESULT)0x80070578;              /* HRESULT_FROM_WIN32(ERROR_INVALID_WINDOW_HANDLE) */
    ux_theme_changed(h, 0);
    if (ux_is_window(h)) pEnumChildWindows(h, ux_theme_changed, 0);
    return 0;
}
static WINAPI HRESULT tt_DrawThemeBackground(HANDLE t, HDC dc, int part, int state, const RECT *r, const RECT *clip) { (void)t; (void)dc; (void)part; (void)state; (void)r; (void)clip; return E_HANDLE_; }
static WINAPI HRESULT tt_GetThemePartSize(HANDLE t, HDC dc, int part, int state, const RECT *r, int kind, SIZE *sz) { (void)t; (void)dc; (void)part; (void)state; (void)r; (void)kind; (void)sz; return E_HANDLE_; }
static WINAPI HRESULT tt_GetThemeBackgroundContentRect(HANDLE t, HDC dc, int part, int state, const RECT *b, RECT *c) { (void)t; (void)dc; (void)part; (void)state; (void)b; (void)c; return E_HANDLE_; }
static WINAPI HRESULT tt_DrawThemeBackgroundEx(HANDLE t, HDC dc, int part, int state, const RECT *r, const void *opts) { (void)t; (void)dc; (void)part; (void)state; (void)r; (void)opts; return E_HANDLE_; }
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
struct paint_buffer { HDC target, mem; UXOBJ bmp, old, old_font; uint32_t *bits; RECT rc, exclude; int w, h, format; bool blend, has_exclude; UXBLEND bf; };
static std::vector<paint_buffer *> paint_live;                    /* handles are checked against it, never dereferenced blind */
static pthread_mutex_t paint_lock = PTHREAD_MUTEX_INITIALIZER;
static paint_buffer *paint_buf(HANDLE h, bool take = false)
{
    paint_buffer *b = nullptr;
    pthread_mutex_lock(&paint_lock);
    auto it = std::find(paint_live.begin(), paint_live.end(), (paint_buffer *)h);
    if (h && it != paint_live.end()) { b = *it; if (take) paint_live.erase(it); }
    pthread_mutex_unlock(&paint_lock);
    return b;
}
static WINAPI HRESULT tt_BufferedPaintInit(void) { return 0; }
static WINAPI HRESULT tt_BufferedPaintUnInit(void) { return 0; }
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
    if (out) *out = nullptr;
    const BP_PAINTPARAMS_ *pp = (const BP_PAINTPARAMS_ *)params;
    if (!target || !rc || !out || format < 0 || format > 3 || !pGetObjectType(target)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    int w = rc->right - rc->left, h = rc->bottom - rc->top;
    if (w <= 0 || h <= 0 || w > 32767 || h > 32767) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    paint_buffer *b = new paint_buffer{};
    b->target = target; b->rc = *rc; b->w = w; b->h = h; b->format = format;
    if (pp && pp->pBlendFunction) { b->blend = true; b->bf = *pp->pBlendFunction; }
    if (pp && pp->prcExclude) { b->has_exclude = true; b->exclude = *pp->prcExclude; }
    UXBMI bi = {};
    bi.size = 40; bi.w = w; bi.h = format == 1 /* BPBF_DIB */ ? h : -h; bi.planes = 1; bi.bpp = 32;
    void *bits = nullptr;
    b->mem = pCreateCompatibleDC(target);
    b->bmp = b->mem ? pCreateDIBSection(b->mem, &bi, 0 /* DIB_RGB_COLORS */, &bits, nullptr, 0) : nullptr;
    if (!b->bmp) { if (b->mem) pDeleteDC(b->mem); delete b; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    b->bits = (uint32_t *)bits;
    b->old = pSelectObject(b->mem, b->bmp);
    if (UXOBJ font = pGetCurrentObject(target, 6 /* OBJ_FONT */)) b->old_font = pSelectObject(b->mem, font);
    pSetWindowOrgEx(b->mem, rc->left, rc->top, nullptr);
    pSelectClipRgn(b->mem, nullptr);
    if (pp && (pp->dwFlags & 1 /* BPPF_ERASE */)) memset(b->bits, 0, (size_t)w * h * 4);
    pthread_mutex_lock(&paint_lock); paint_live.push_back(b); pthread_mutex_unlock(&paint_lock);
    *out = b->mem;
    return (HANDLE)b;
}
static WINAPI HRESULT tt_EndBufferedPaint(HANDLE h, BOOL update)
{
    UXAPI("gdi32", BitBlt, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD));
    UXAPI("gdi32", GdiAlphaBlend, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, int, int, UXBLEND));
    UXAPI("gdi32", SelectObject, UXOBJ (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXOBJ));
    UXAPI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC));
    UXAPI("gdi32", CreateRectRgn, UXOBJ (WINAPI *)(int, int, int, int));
    UXAPI("gdi32", GetClipRgn, int (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", ExcludeClipRect, int (WINAPI *)(HDC, int, int, int, int));
    paint_buffer *b = paint_buf(h, true);
    if (!b) return E_INVALIDARG_;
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
    if (b->old_font) pSelectObject(b->mem, b->old_font);
    pSelectObject(b->mem, b->old);
    pDeleteObject(b->bmp);
    pDeleteDC(b->mem);
    delete b;
    return 0;
}
static WINAPI HDC tt_GetBufferedPaintDC(HANDLE h) { paint_buffer *b = paint_buf(h); return b ? b->mem : nullptr; }
static WINAPI HDC tt_GetBufferedPaintTargetDC(HANDLE h) { paint_buffer *b = paint_buf(h); return b ? b->target : nullptr; }
static WINAPI HRESULT tt_GetBufferedPaintTargetRect(HANDLE h, RECT *r) { paint_buffer *b = paint_buf(h); if (!b || !r) return E_INVALIDARG_; *r = b->rc; return 0; }
/* the pixels (the DIB's own row order: bottom-up for BPBF_DIB), row width in pixels; a compatible-bitmap buffer has none to give (E_FAIL), as on Windows */
static WINAPI HRESULT tt_GetBufferedPaintBits(HANDLE h, void **bits, int *row)
{
    paint_buffer *b = paint_buf(h);
    if (!b || !bits || !row) return E_INVALIDARG_;
    if (b->format == 0 /* BPBF_COMPATIBLEBITMAP */) { *bits = nullptr; *row = 0; return (HRESULT)0x80004005; }
    *bits = b->bits; *row = b->w;
    return 0;
}
/* a target-coordinate rectangle (NULL: all of it) clipped to the buffer, in buffer pixels; false when empty */
static bool paint_span(const paint_buffer *b, const RECT *r, RECT *o)
{
    RECT q = r ? *r : b->rc;
    o->left = std::max(q.left, b->rc.left) - b->rc.left; o->top = std::max(q.top, b->rc.top) - b->rc.top;
    o->right = std::min(q.right, b->rc.right) - b->rc.left; o->bottom = std::min(q.bottom, b->rc.bottom) - b->rc.top;
    return o->left < o->right && o->top < o->bottom;
}
/* buffer row y (0 = the top of the rectangle) */
static uint32_t *paint_row(const paint_buffer *b, int y) { return b->bits + (size_t)(b->format == 1 ? b->h - 1 - y : y) * b->w; }
static WINAPI HRESULT tt_BufferedPaintClear(HANDLE h, const RECT *r)
{
    paint_buffer *b = paint_buf(h); RECT o;
    if (!b) return E_INVALIDARG_;
    if (paint_span(b, r, &o))
        for (int y = o.top; y < o.bottom; y++) memset(paint_row(b, y) + o.left, 0, (size_t)(o.right - o.left) * 4);
    return 0;
}
static WINAPI HRESULT tt_BufferedPaintSetAlpha(HANDLE h, const RECT *r, BYTE a)
{
    paint_buffer *b = paint_buf(h); RECT o;
    if (!b) return E_INVALIDARG_;
    if (paint_span(b, r, &o))
        for (int y = o.top; y < o.bottom; y++)
            for (int x = o.left; x < o.right; x++) { uint32_t &p = paint_row(b, y)[x]; p = (p & 0x00FFFFFFu) | (uint32_t)a << 24; }
    return 0;
}
/* buffered animations are not run (BeginBufferedAnimation hands out none, so callers paint the end state):
 * there is never one to render or to stop; an invalid window is E_HANDLE */
static WINAPI BOOL tt_BufferedPaintRenderAnimation(HWND w, HDC dc) { (void)dc; (void)w; return FALSE; }
static WINAPI HRESULT tt_BufferedPaintStopAllAnimations(HWND w) { return ux_is_window(w) ? 0 : E_HANDLE_; }
static WINAPI HANDLE tt_BeginBufferedAnimation(HWND w, HDC target, const RECT *rc, int fmt, const void *pp, const void *ap, HDC *from, HDC *to)
{
    (void)w; (void)target; (void)rc; (void)fmt; (void)pp; (void)ap;   /* NULL: the caller paints without animation */
    if (from) *from = nullptr;
    if (to) *to = nullptr;
    return nullptr;
}
static WINAPI HRESULT tt_EndBufferedAnimation(HANDLE h, BOOL update) { (void)h; (void)update; return E_INVALIDARG_; }
/* no theme handles exist (OpenThemeData fails), so the per-part functions report E_HANDLE */
static WINAPI HRESULT tt_DrawThemeText(HANDLE t, HDC dc, int part, int state, LPCWSTR s, int n, DWORD f, DWORD f2, const RECT *r)
{ (void)t; (void)dc; (void)part; (void)state; (void)s; (void)n; (void)f; (void)f2; (void)r; return E_HANDLE_; }
static WINAPI HRESULT tt_DrawThemeTextEx(HANDLE t, HDC dc, int part, int state, LPCWSTR s, int n, DWORD f, RECT *r, const void *o)
{ (void)t; (void)dc; (void)part; (void)state; (void)s; (void)n; (void)f; (void)r; (void)o; return E_HANDLE_; }
static WINAPI HRESULT tt_GetThemeTextExtent(HANDLE t, HDC dc, int part, int state, LPCWSTR s, int n, DWORD f, const RECT *b, RECT *e)
{ (void)t; (void)dc; (void)part; (void)state; (void)s; (void)n; (void)f; (void)b; (void)e; return E_HANDLE_; }
static WINAPI HRESULT tt_GetThemeColor(HANDLE t, int part, int state, int prop, DWORD *c) { (void)t; (void)part; (void)state; (void)prop; (void)c; return E_HANDLE_; }
static WINAPI BOOL tt_IsThemeBackgroundPartiallyTransparent(HANDLE t, int part, int state) { (void)t; (void)part; (void)state; return FALSE; }
/* DrawThemeParentBackground needs no theme: the parent (GetAncestor(GA_PARENT), never an owner) paints its
 * background into the DC through WM_ERASEBKGND and WM_PRINTCLIENT, offset to the child's position and clipped to
 * the rectangle. A top-level window has no parent to ask: nothing is drawn (S_OK). Controls call this from their own
 * WM_ERASEBKGND/WM_PRINTCLIENT: a call for a window already being drawn on this thread draws nothing, so a parent
 * that answers by asking the child again cannot recurse without end. */
static thread_local HWND dtpb_active[8];
static thread_local int dtpb_depth;
static WINAPI HRESULT tt_DrawThemeParentBackground(HWND w, HDC dc, const RECT *r)
{
    UXAPI("user32", GetAncestor, HWND (WINAPI *)(HWND, UINT));
    UXAPI("user32", GetDesktopWindow, HWND (WINAPI *)(void));
    UXAPI("user32", GetClientRect, BOOL (WINAPI *)(HWND, RECT *));
    UXAPI("user32", MapWindowPoints, int (WINAPI *)(HWND, HWND, POINT *, UINT));
    UXAPI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    UXAPI("gdi32", CreateRectRgn, UXOBJ (WINAPI *)(int, int, int, int));
    UXAPI("gdi32", GetClipRgn, int (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", SelectClipRgn, int (WINAPI *)(HDC, UXOBJ));
    UXAPI("gdi32", IntersectClipRect, int (WINAPI *)(HDC, int, int, int, int));
    UXAPI("gdi32", OffsetViewportOrgEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    UXAPI("gdi32", SetViewportOrgEx, BOOL (WINAPI *)(HDC, int, int, POINT *));
    UXAPI("gdi32", DeleteObject, BOOL (WINAPI *)(UXOBJ));
    UXAPI("gdi32", GetObjectType, DWORD (WINAPI *)(UXOBJ));
    if (!ux_is_window(w)) return E_HANDLE_;
    if (!dc || !pGetObjectType(dc)) return E_INVALIDARG_;
    HWND parent = pGetAncestor(w, 1 /* GA_PARENT */);
    if (!parent || parent == pGetDesktopWindow()) return 0;
    for (int i = 0; i < dtpb_depth; i++) if (dtpb_active[i] == w) return 0;
    if (dtpb_depth == (int)(sizeof dtpb_active / sizeof dtpb_active[0])) return 0;
    dtpb_active[dtpb_depth++] = w;
    RECT rt; UXOBJ clip = nullptr;
    if (r) {
        rt = *r;
        clip = pCreateRectRgn(0, 0, 1, 1);
        if (clip && pGetClipRgn(dc, clip) != 1) { pDeleteObject(clip); clip = nullptr; }
        pIntersectClipRect(dc, r->left, r->top, r->right, r->bottom);
    } else pGetClientRect(w, &rt);
    pMapWindowPoints(w, parent, (POINT *)&rt, 2);
    POINT org;
    pOffsetViewportOrgEx(dc, -rt.left + (r ? r->left : 0), -rt.top + (r ? r->top : 0), &org);
    pSendMessageW(parent, 0x0014 /* WM_ERASEBKGND */, (WPARAM)dc, 0);
    pSendMessageW(parent, 0x0318 /* WM_PRINTCLIENT */, (WPARAM)dc, 4 /* PRF_CLIENT */);
    pSetViewportOrgEx(dc, org.x, org.y, nullptr);
    if (r) { pSelectClipRgn(dc, clip); if (clip) pDeleteObject(clip); }
    dtpb_depth--;
    return 0;
}
/* EnableThemeDialogTexture: the texture is part of a visual style, and none is active, so there is nothing to
 * draw (as on Windows with visual styles off); an invalid window fails */
static WINAPI HRESULT tt_EnableThemeDialogTexture(HWND w, DWORD f) { (void)f; return ux_is_window(w) ? 0 : (HRESULT)0x80070578; }
static WINAPI HANDLE tt_GetWindowTheme(HWND w) { (void)w; return nullptr; }
static WINAPI BOOL tt_IsCompositionActive(void) { return FALSE; }
static WINAPI HRESULT tt_GetCurrentThemeName(LPWSTR name, int nn, LPWSTR color, int nc, LPWSTR size, int ns)
{
    if (name && nn > 0) name[0] = 0;
    if (color && nc > 0) color[0] = 0;
    if (size && ns > 0) size[0] = 0;
    return (HRESULT)0x80070490;   /* no theme active */
}
/* hit-testing of caption buttons DWM draws in an extended frame: there are none, so nothing is handled */
static WINAPI BOOL tt_DwmDefWindowProc(HWND h, UINT m, WPARAM w, LPARAM l, LRESULT *r) { (void)h; (void)m; (void)w; (void)l; if (r) *r = 0; return FALSE; }

/* ------------------------------------------------------------------ accessibility */

/* no accessibility clients are connected: raising events succeeds, client-side calls fail */
static WINAPI LRESULT tt_LresultFromObject(const GUID *iid, WPARAM w, tt::IUnknown *unk) { (void)iid; (void)w; (void)unk; return (LRESULT)E_NOTIMPL_; }
SHELL_NOTIMPL(AccessibleObjectFromWindow, HWND h, DWORD id, const GUID *iid, void **out)
SHELL_NOTIMPL(CreateStdAccessibleObject, HWND h, LONG id, const GUID *iid, void **out)
SHELL_NOTIMPL(AccessibleChildren, void *acc, LONG start, LONG n, void *out, LONG *got)
SHELL_NOTIMPL(WindowFromAccessibleObject, void *acc, HWND *out)
static WINAPI BOOL tt_UiaClientsAreListening(void) { return FALSE; }
/* UiaLookupId: the UIA_*Id of a property/pattern/event/control type/text attribute GUID (0: unknown) */
#include "uia_ids.h"
static WINAPI int tt_UiaLookupId(int type, const GUID *guid)
{
    if (!guid) return 0;
    const tt_uia_id *t; size_t n;
    switch (type) {
    case 0: t = uia_property_ids; n = sizeof uia_property_ids / sizeof *t; break;   /* AutomationIdentifierType_Property */
    case 1: t = uia_pattern_ids; n = sizeof uia_pattern_ids / sizeof *t; break;
    case 2: t = uia_event_ids; n = sizeof uia_event_ids / sizeof *t; break;
    case 3: t = uia_controltype_ids; n = sizeof uia_controltype_ids / sizeof *t; break;
    case 4: t = uia_textattribute_ids; n = sizeof uia_textattribute_ids / sizeof *t; break;
    default: return 0;   /* landmark types, annotations, changes, styles */
    }
    for (size_t i = 0; i < n; i++) if (!memcmp(&t[i].guid, guid, sizeof *guid)) return t[i].id;
    return 0;
}
static WINAPI LRESULT tt_UiaReturnRawElementProvider(HWND h, WPARAM w, LPARAM l, void *el) { (void)h; (void)w; (void)l; (void)el; return 0; }
SHELL_NOTIMPL(UiaHostProviderFromHwnd, HWND h, void **out)
static WINAPI HRESULT tt_UiaRaiseAutomationEvent(void *p, int id) { (void)p; (void)id; return 0; }
struct variant_by_value { uint8_t b[sizeof(void *) == 8 ? 24 : 16]; };   /* a VARIANT argument (x86: 16 bytes on the stack) */
static WINAPI HRESULT tt_UiaRaiseAutomationPropertyChangedEvent(void *p, int id, variant_by_value o, variant_by_value n) { (void)p; (void)id; (void)o; (void)n; return 0; }
static WINAPI HRESULT tt_UiaRaiseStructureChangedEvent(void *p, int t, int *ids, int n) { (void)p; (void)t; (void)ids; (void)n; return 0; }
static WINAPI HRESULT tt_UiaDisconnectProvider(void *p) { (void)p; return 0; }
static WINAPI HRESULT tt_UiaDisconnectAllProviders(void) { return 0; }
/* UiaGetReservedMixedAttributeValue / UiaGetReservedNotSupportedValue: the two sentinel objects a text attribute
 * value is compared against, one process-wide object each that is never freed (reference counting does nothing),
 * with IUnknown only. WPF's TextPatternIdentifiers fetch them in a static constructor: E_NOTIMPL there made every
 * WPF window fail at its first keyboard focus (TypeInitializationException in AutomationPeer). */
namespace {
struct UiaReserved final : tt::IUnknown {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return (HRESULT)0x80004003;   /* E_POINTER */
        if (iid == IID_IUnknown) { *out = this; return 0; }
        *out = nullptr;
        return (HRESULT)0x80004002;             /* E_NOINTERFACE */
    }
    ULONG WINAPI AddRef() override { return 1; }
    ULONG WINAPI Release() override { return 1; }
};
UiaReserved uia_mixed, uia_not_supported;
}
static WINAPI HRESULT tt_UiaGetReservedMixedAttributeValue(void **out)
{
    if (!out) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    *out = static_cast<tt::IUnknown *>(&uia_mixed);
    return 0;
}
static WINAPI HRESULT tt_UiaGetReservedNotSupportedValue(void **out)
{
    if (!out) return (HRESULT)0x80070057;
    *out = static_cast<tt::IUnknown *>(&uia_not_supported);
    return 0;
}

/* ------------------------------------------------------------------ virtual desktops: there is one */

namespace {
TT_GUID(CLSID_VirtualDesktopManager_, 0xaa509086, 0x5ca9, 0x4c25, 0x8f, 0x95, 0x58, 0x9d, 0x3c, 0x07, 0xb4, 0x8a);
TT_GUID(IID_IVirtualDesktopManager_, 0xa5cd92ff, 0x29be, 0x454c, 0x8d, 0x04, 0xd8, 0x28, 0x79, 0xfb, 0x3f, 0x1b);
TT_GUID(desktop_id, 0x7469746e, 0x6961, 0x4400, 0x80, 0x00, 0x64, 0x65, 0x73, 0x6b, 0x00, 0x01);   /* the one desktop */
struct IVirtualDesktopManager_ : tt::IUnknown {
    virtual HRESULT WINAPI IsWindowOnCurrentVirtualDesktop(HWND, BOOL *) = 0;
    virtual HRESULT WINAPI GetWindowDesktopId(HWND, GUID *) = 0;
    virtual HRESULT WINAPI MoveWindowToDesktop(HWND, const GUID &) = 0;
};
struct VirtualDesktops final : tt::Com<VirtualDesktops, IVirtualDesktopManager_> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IVirtualDesktopManager_ }); }
    HRESULT WINAPI IsWindowOnCurrentVirtualDesktop(HWND h, BOOL *on) override
    {
        if (!on) return (HRESULT)0x80004003;
        if (!tt_window_get(h)) return E_INVALIDARG_;
        *on = TRUE;
        return 0;
    }
    HRESULT WINAPI GetWindowDesktopId(HWND h, GUID *id) override
    {
        if (!id) return (HRESULT)0x80004003;
        if (!tt_window_get(h)) return E_INVALIDARG_;
        *id = desktop_id;
        return 0;
    }
    HRESULT WINAPI MoveWindowToDesktop(HWND h, const GUID &id) override
    {
        if (!tt_window_get(h)) return E_INVALIDARG_;
        return id == desktop_id ? 0 : E_INVALIDARG_;
    }
};
HRESULT create_virtual_desktops(const GUID &iid, void **out)
{
    VirtualDesktops *v = new VirtualDesktops();
    HRESULT hr = v->QueryInterface(iid, out);
    v->Release();
    return hr;
}
}
TT_COM_CLASS(VirtualDesktopManager, CLSID_VirtualDesktopManager_, create_virtual_desktops)

/* the process's explicit AppUserModelID (taskbar grouping; on Wayland the closest thing is the
 * xdg app id, which is set from the executable): kept and reported back as on Windows */
static pthread_mutex_t appid_lock = PTHREAD_MUTEX_INITIALIZER;
static WCHAR *explicit_appid;
static WINAPI HRESULT tt_SetCurrentProcessExplicitAppUserModelID(const WCHAR *id)
{
    if (!id) return E_INVALIDARG_;
    size_t n = tt_wcslen(id);
    if (n > 128 /* the documented maximum */) return E_INVALIDARG_;
    WCHAR *copy = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!copy) return (HRESULT)0x8007000E;   /* E_OUTOFMEMORY */
    memcpy(copy, id, (n + 1) * sizeof(WCHAR));
    pthread_mutex_lock(&appid_lock);
    WCHAR *old = explicit_appid; explicit_appid = copy;
    pthread_mutex_unlock(&appid_lock);
    free(old);
    return 0;
}
static WINAPI HRESULT tt_GetCurrentProcessExplicitAppUserModelID(WCHAR **out)
{
    if (!out) return E_INVALIDARG_;
    *out = nullptr;
    pthread_mutex_lock(&appid_lock);
    HRESULT hr = (HRESULT)0x80004005;   /* E_FAIL: none was set */
    if (explicit_appid) {
        size_t bytes = (tt_wcslen(explicit_appid) + 1) * sizeof(WCHAR);
        if ((*out = (WCHAR *)co_alloc(bytes))) { memcpy(*out, explicit_appid, bytes); hr = 0; }
        else hr = (HRESULT)0x8007000E;
    }
    pthread_mutex_unlock(&appid_lock);
    return hr;
}
TT_EXPORTS("shell32", shell_ext,
    TT_X(ShellExecuteExW), TT_X(ShellExecuteExA), TT_X(ShellExecuteW), TT_X(ShellExecuteA), TT_X(DragQueryFileW), TT_X(DragQueryFileA), { "DragQueryFile", (void *)tt_DragQueryFileA }, TT_X(DragQueryPoint), TT_X(DragAcceptFiles), TT_X(DragFinish),
    TT_X(SHAppBarMessage), TT_X(SHChangeNotify), TT_X(SHQueryUserNotificationState),
    TT_X(ILFree), TT_X(SHChangeNotifyRegister), TT_X(SHChangeNotifyDeregister), TT_X(SHGetDesktopFolder),
    TT_X(SHOpenFolderAndSelectItems), TT_X(SHOpenWithDialog), TT_X(SHCreateAssociationRegistration), TT_X(SHGetStockIconInfo), TT_X(SHGetMalloc),
    TT_X(SetCurrentProcessExplicitAppUserModelID), TT_X(GetCurrentProcessExplicitAppUserModelID))
TT_EXPORTS("ole32", ole32_ext,
    TT_X(CoGetMalloc), TT_X(ReleaseStgMedium), TT_X(OleDuplicateData),
    TT_X(StringFromCLSID), TT_X(CoRegisterInitializeSpy), TT_X(CoRevokeInitializeSpy), TT_X(CoAllowSetForegroundWindow),
    TT_X(RoGetAgileReference))
TT_EXPORTS("uxtheme", uxtheme,
    TT_X(OpenThemeData), TT_X(OpenThemeDataForDpi), TT_X(CloseThemeData), TT_X(IsThemeActive), TT_X(IsAppThemed), TT_X(SetWindowTheme),
    TT_X(DrawThemeBackground), TT_X(DrawThemeBackgroundEx), TT_X(GetThemePartSize), TT_X(GetThemeBackgroundContentRect),
    TT_X(BufferedPaintInit), TT_X(BufferedPaintUnInit), TT_X(BeginBufferedPaint), TT_X(EndBufferedPaint), TT_X(GetBufferedPaintDC),
    TT_X(GetBufferedPaintTargetDC), TT_X(GetBufferedPaintTargetRect), TT_X(GetBufferedPaintBits), TT_X(BufferedPaintClear),
    TT_X(BufferedPaintSetAlpha), TT_X(BufferedPaintRenderAnimation), TT_X(BufferedPaintStopAllAnimations), TT_X(BeginBufferedAnimation),
    TT_X(EndBufferedAnimation), TT_X(DrawThemeText), TT_X(DrawThemeTextEx), TT_X(GetThemeTextExtent), TT_X(GetThemeColor),
    TT_X(IsThemeBackgroundPartiallyTransparent), TT_X(DrawThemeParentBackground), TT_X(EnableThemeDialogTexture), TT_X(GetWindowTheme),
    TT_X(IsCompositionActive), TT_X(GetCurrentThemeName))
TT_EXPORTS("dwmapi", dwm_ext, TT_X(DwmDefWindowProc))
TT_EXPORTS("oleacc", oleacc,
    TT_X(LresultFromObject), TT_X(AccessibleObjectFromWindow), TT_X(CreateStdAccessibleObject), TT_X(AccessibleChildren), TT_X(WindowFromAccessibleObject))
TT_EXPORTS("uiautomationcore", uia,
    TT_X(UiaClientsAreListening), TT_X(UiaLookupId), TT_X(UiaReturnRawElementProvider), TT_X(UiaHostProviderFromHwnd), TT_X(UiaRaiseAutomationEvent),
    TT_X(UiaRaiseAutomationPropertyChangedEvent), TT_X(UiaRaiseStructureChangedEvent), TT_X(UiaDisconnectProvider), TT_X(UiaDisconnectAllProviders),
    TT_X(UiaGetReservedMixedAttributeValue), TT_X(UiaGetReservedNotSupportedValue))
