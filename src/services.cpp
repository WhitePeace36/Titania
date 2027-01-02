/*
 * Service control manager. Two kinds of services:
 *  - the standard Windows services programs look for (Secondary Logon, WMI, ...): entries
 *    that report "running" (Titania has no such processes, but installers refuse to run
 *    when one looks missing or disabled); what ChangeServiceConfig2 stores is in <name>.std;
 *  - services programs install (CreateService): real ones. Their configuration lives in
 *    <prefix>/services/<name>.conf (and the usual HKLM\SYSTEM\CurrentControlSet\Services keys);
 *    StartService launches the image as a Windows process with TITANIA_SERVICE=<name> in its
 *    environment; StartServiceCtrlDispatcher in that process runs ServiceMain on a new thread
 *    and serves control requests (ControlService) on a socket in the user's private runtime directory
 *    (control_addr: Titania processes of this user only), calling the
 *    HandlerEx on the dispatcher's thread as Windows does. SetServiceStatus writes
 *    <name>.state, which every process reads; a service whose process is gone is stopped, and
 *    services.exe (tt_services_main) runs its failure actions.
 * Changes are made under <prefix>/services/scm.lock (db_lock) and reported only once stored; waits sleep until a file
 * there changes or a process ends (dir_watch, pidfds).
 * Services run as the user, elevated whoever started them (the service token), not as LocalSystem. Access to
 * the SCM and to services follows their security descriptors (service_grant).
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "custom_kinds.h"
#include "util/handle_rights.h"
#include "fingerprint.h"
#include "proclist.h"
#include "util/fd_io.h"
#include "util/readlink_str.h"
#include "util/fd_sync.h"
#include "util/runtime_exe.h"
#include "util/flock_ns.h"
#include "util/plain_lock.h"
#include "util/poll_eintr.h"
#include "util/k32_alloc.h"
#include "util/guest_copy.h"
#include "util/io_threads.h"
#include "util/code_ptr.h"
#include "util/try_alloc.h"
#include <dirent.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/wait.h>
#include <limits.h>
#include <spawn.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <deque>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>
#include "util/fnv1a.h"
#include "util/byte_lock.h"
#include "util/driver_diag.h"
#include "util/known_wait.h"
#include "util/win_id.h"
#include "util/guest_probe.h"
#include "util/keep_errno.h"
#include "util/read_once.h"
#include "util/unwind_undo.h"
#include "security_internal.h"
extern __thread bool tt_spawn_no_job;   /* spawn.cpp */

#define ERROR_INSUFFICIENT_BUFFER_ 122
#define ERROR_INVALID_NAME_ 123
#define ERROR_INVALID_LEVEL_ 124
#define ERROR_BAD_EXE_FORMAT_ 193
#define ERROR_INVALID_ADDRESS_ 487
#define ERROR_MORE_DATA_ 234
#define ERROR_INVALID_SERVICE_CONTROL 1052
#define ERROR_SERVICE_REQUEST_TIMEOUT 1053
#define ERROR_SERVICE_DATABASE_LOCKED 1055
#define ERROR_SERVICE_ALREADY_RUNNING 1056
#define ERROR_SERVICE_DISABLED 1058
#define ERROR_SERVICE_DOES_NOT_EXIST 1060
#define ERROR_SERVICE_CANNOT_ACCEPT_CTRL 1061
#define ERROR_SERVICE_NOT_ACTIVE 1062
#define ERROR_FAILED_SERVICE_CONTROLLER_CONNECT 1063
#define ERROR_SERVICE_MARKED_FOR_DELETE 1072
#define ERROR_SERVICE_EXISTS 1073
#define ERROR_SERVICE_NEVER_STARTED 1077
#define ERROR_DUPLICATE_SERVICE_NAME_ 1078
#define ERROR_SERVICE_NOT_IN_EXE 1083
#define ERROR_ALREADY_REGISTERED_ 1242

enum { SVC_STOPPED = 1, SVC_START_PENDING, SVC_STOP_PENDING, SVC_RUNNING, SVC_CONTINUE_PENDING, SVC_PAUSE_PENDING, SVC_PAUSED };

bool tt_hb_peer_ok(int sock);   /* hbroker.cpp */
const char *tt_rt_dir(void);
DWORD tt_access_check_host(const void *sd, DWORD desired, const DWORD *map, DWORD *granted); /* security_access.cpp */

#define SVC_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#define SVC_K32(name, ...) SVC_API("kernel32", name, __VA_ARGS__)
#define SVC_ADV(name, ...) SVC_API("advapi32", name, __VA_ARGS__)

uint64_t tt_proc_start(pid_t pid);   /* hbroker.cpp: /proc/<pid>/stat's start time, 0: gone */
uint64_t tt_pidns_id(void);          /* hbroker.cpp */
uint64_t tt_ns_cookie(void);         /* hbroker.cpp: boot + pid1 start time, 0 = unknown */
static DWORD shared_host_pid(const char *group_cmd, bool wait);
static DWORD host_pid(int g, bool wait);   /* -1: services.exe */
/* Non-blocking regular-file open: avoids FIFO hangs under locks (H20-S5-15). */
static int open_reg_eintr(const char *path, int flags, mode_t mode = 0)
{
    int fd = tt_open_eintr(path, flags | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK)) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    return fd;
}
namespace {
FILE *fopen_regular_ro(const char *path)
{
    int fd = tt_open_regular_ro(path);
    if (fd < 0) return nullptr;
    FILE *f = fdopen(fd, "r");
    if (!f) close(fd);
    return f;
}
std::string w8(const WCHAR *w, int n = -1) { if (!w) return ""; char *s = tt_w2u(w, n); std::string r = s ? s : ""; free(s); return r; }
/* the A functions: their strings are in the ANSI code page, Titania keeps UTF-8 */
std::string a8(const char *a) { if (!a) return ""; tt::AU u(a); return u.c_str() ? std::string(u.c_str()) : std::string(); }
bool probe_w8(const WCHAR *w, std::string &out, bool allow_null = true)
{
    out.clear();
    if (!w) return allow_null;
    std::u16string u16;
    if (!tt_peek_guest_wstr(w, u16, false)) return false;
    if (u16.size() > (size_t)INT_MAX) return false;
    char *s = tt_w2u((const WCHAR *)u16.c_str(), (int)u16.size());
    if (!s) return false;
    size_t slen = strlen(s);
    if (!tt::try_str_reserve(out, slen)) { free(s); return false; }
    out.assign(s, slen);
    free(s);
    return true;
}
bool probe_a8(const char *a, std::string &out, bool allow_null = true)
{
    out.clear();
    if (!a) return allow_null;
    std::string raw;
    if (!tt_peek_guest_astr(a, raw, false)) return false;
    tt::AU u(raw.c_str());
    const char *cs = u.c_str();
    if (!cs) return false;
    size_t slen = strlen(cs);
    if (!tt::try_str_reserve(out, slen)) return false;
    out.assign(cs, slen);
    return true;
}
bool probe_multi_sz_w(const WCHAR *p, std::string &out)
{
    out.clear();
    if (!p) return true;
    std::u16string seg;
    for (;;) {
        if (!tt_peek_guest_wstr(p, seg, false)) { out.clear(); return false; }
        if (seg.empty()) return true;
        if (seg.size() > (size_t)INT_MAX) { out.clear(); return false; }
        char *s = tt_w2u((const WCHAR *)seg.c_str(), (int)seg.size());
        if (!s) { out.clear(); return false; }
        size_t slen = strlen(s), need = 0;
        if (!tt::checked_add(out.size(), slen, &need) ||
            !tt::checked_add(need, (size_t)1u, &need) ||
            !tt::try_str_reserve(out, need)) {
            free(s);
            out.clear();
            return false;
        }
        out.append(s, slen);
        out.push_back(';');
        free(s);
        size_t step_bytes = 0;
        if (!tt::checked_add(seg.size(), (size_t)1u, &step_bytes) ||
            !tt::checked_mul(step_bytes, sizeof(WCHAR), &step_bytes) ||
            (uintptr_t)p > UINTPTR_MAX - step_bytes) { out.clear(); return false; }
        p = (const WCHAR *)((const uint8_t *)p + step_bytes);
    }
}
bool probe_multi_sz_a(const char *p, std::string &out)
{
    out.clear();
    if (!p) return true;
    std::string seg;
    for (;;) {
        if (!tt_peek_guest_astr(p, seg, false)) { out.clear(); return false; }
        if (seg.empty()) return true;
        if (seg.size() > (size_t)INT_MAX) { out.clear(); return false; }
        tt::AU u(seg.c_str());
        const char *u8 = u.c_str();
        if (!u8) { out.clear(); return false; }
        size_t ulen = strlen(u8), need = 0;
        if (!tt::checked_add(out.size(), ulen, &need) ||
            !tt::checked_add(need, (size_t)1u, &need) ||
            !tt::try_str_reserve(out, need)) { out.clear(); return false; }
        out.append(u8, ulen);
        out.push_back(';');
        size_t step = 0;
        if (!tt::checked_add(seg.size(), (size_t)1u, &step) ||
            (uintptr_t)p > UINTPTR_MAX - step) { out.clear(); return false; }
        p += step;
    }
}
bool ua_try(const std::string &u, std::string &out) { tt::UA a(u.c_str()); if (!a.c_str()) return false; out = a.c_str(); return true; }
std::string ua(const std::string &u) { tt::UA a(u.c_str()); return a.c_str() ? std::string(a.c_str()) : std::string(); }
std::string lower(std::string s) { for (char &c : s) c = (char)tolower((unsigned char)c); return s; }

/* ---- driver service helpers (SERVICE_KERNEL_DRIVER / SERVICE_FILE_SYSTEM_DRIVER / SERVICE_RECOGNIZER_DRIVER) ---- */
bool is_driver_type(DWORD type) { return (type & 0x0Bu) != 0 && !(type & 0x30u); }
bool valid_service_type(DWORD t)
{
    DWORD base = t & ~0x100u; /* SERVICE_INTERACTIVE_PROCESS */
    if (base == 0x10u || base == 0x20u) return true;
    if (t & 0x100u) return false; /* INTERACTIVE_PROCESS is invalid for drivers */
    return t == 0x1u || t == 0x2u || t == 0x8u;
}
bool valid_start_type(DWORD type, DWORD start)
{
    if (start > 4u) return false;
    if ((start == 0u || start == 1u) && !is_driver_type(type)) return false; /* BOOT/SYSTEM start only for drivers */
    return true;
}
bool valid_error_control(DWORD err) { return err <= 3u; }

std::string strip_driver_quotes(const std::string &raw)
{
    auto trim = [](std::string s) {
        size_t a = 0, b = s.size();
        while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
        while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) b--;
        return s.substr(a, b - a);
    };
    std::string p = trim(raw);
    if (p.size() >= 2 && p.front() == '"' && p.back() == '"') p = trim(p.substr(1, p.size() - 2));
    for (char &c : p) if (c == '/') c = '\\';
    return p;
}

/* Normalize relative backslash-separated components, clamping ".." at the root (never escapes drive_c).
 * When strip_trailing is true (Win32 DOS normalization), trailing spaces/dots are stripped per component. */
std::string normalize_win_components(const std::string &in, bool strip_trailing)
{
    std::vector<std::string> parts;
    size_t i = 0, n = in.size();
    while (i < n) {
        while (i < n && in[i] == '\\') i++;
        if (i >= n) break;
        size_t j = in.find('\\', i);
        if (j == std::string::npos) j = n;
        std::string comp = in.substr(i, j - i);
        i = j;
        if (comp == ".") continue;
        if (comp == "..") { if (!parts.empty()) parts.pop_back(); continue; }
        if (strip_trailing) {
            while (!comp.empty() && (comp.back() == '.' || comp.back() == ' ')) comp.pop_back();
            if (comp.empty()) continue;
        }
        parts.push_back(std::move(comp));
    }
    std::string out;
    for (size_t k = 0; k < parts.size(); k++) {
        if (k) out += '\\';
        out += parts[k];
    }
    return out;
}

/* Windows SCM (ScmCanonDriverImagePath) canonicalization for driver ImagePath:
 *  - %SystemRoot%\... / %windir%\... / C:\Windows\... -> \SystemRoot\... (DOS-normalized)
 *  - \\?\... -> \??\...; \\server\share\... -> \??\UNC\server\share\...
 *  - <drive>:\... -> \??\<drive>:\... (DOS-normalized so ".." and trailing dots resolve as on Windows)
 *  - existing NT paths (\??\, \SystemRoot\, \DosDevices\, \GLOBAL??\, \Device\) and relative paths
 *    (System32\drivers\foo.sys) are preserved. */
std::string canon_driver_path(const std::string &raw)
{
    std::string p = strip_driver_quotes(raw);
    if (p.empty()) return "";
    if (!strncasecmp(p.c_str(), "%SystemRoot%\\", 13)) {
        std::string rest = normalize_win_components(p.substr(13), true);
        return rest.empty() ? "" : std::string("\\SystemRoot\\") + rest;
    }
    if (!strncasecmp(p.c_str(), "%windir%\\", 9)) {
        std::string rest = normalize_win_components(p.substr(9), true);
        return rest.empty() ? "" : std::string("\\SystemRoot\\") + rest;
    }
    if (!strncasecmp(p.c_str(), "\\\\?\\UNC\\", 8)) return std::string("\\??\\UNC\\") + p.substr(8);
    if (!strncmp(p.c_str(), "\\\\?\\", 4)) return std::string("\\??\\") + p.substr(4);
    if (p.size() > 2 && p[0] == '\\' && p[1] == '\\' && p[2] != '?' && p[2] != '.')
        return std::string("\\??\\UNC\\") + p.substr(2);
    if (!strncasecmp(p.c_str(), "\\SystemRoot\\", 12)) return std::string("\\SystemRoot\\") + p.substr(12);
    if (!strncmp(p.c_str(), "\\??\\", 4) || !strncasecmp(p.c_str(), "\\DosDevices\\", 12) ||
        !strncasecmp(p.c_str(), "\\GLOBAL??\\", 10) || !strncasecmp(p.c_str(), "\\Device\\", 8))
        return p;
    if (p.size() >= 3 && isalpha((unsigned char)p[0]) && p[1] == ':' && p[2] == '\\') {
        std::string rest = normalize_win_components(p.substr(3), true);
        if (rest.empty()) return "";
        if ((p[0] == 'C' || p[0] == 'c') && !strncasecmp(rest.c_str(), "windows\\", 8))
            return std::string("\\SystemRoot\\") + rest.substr(8);
        return std::string("\\??\\") + p.substr(0, 3) + rest;
    }
    if (p[0] == '\\') return p;
    return normalize_win_components(p, true);
}

/* Resolve a driver's ImagePath to a regular host file path (with native SCM / non-WOW64 semantics) and distinguish
 * ERROR_FILE_NOT_FOUND (missing file in existing directory) vs ERROR_PATH_NOT_FOUND (missing directory / unresolvable
 * device path) vs ERROR_ACCESS_DENIED (not a regular file or permission error). */
bool resolve_driver_unix_path(const std::string &raw, std::string &out_unix, DWORD &out_err)
{
    std::string p = strip_driver_quotes(raw);
    if (p.empty()) { out_err = ERROR_FILE_NOT_FOUND; return false; }

    /* Unwrap NT/Win32 object namespace prefixes (\??\, \\?\, \DosDevices\, \GLOBAL??\, plus GLOBALROOT\). */
    bool explicit_nt = false;
    if (!strncmp(p.c_str(), "\\\\?\\", 4)) { p = p.substr(4); explicit_nt = true; }
    else if (!strncmp(p.c_str(), "\\??\\", 4)) { p = p.substr(4); explicit_nt = true; }
    else if (!strncasecmp(p.c_str(), "\\DosDevices\\", 12)) { p = p.substr(12); explicit_nt = true; }
    else if (!strncasecmp(p.c_str(), "\\GLOBAL??\\", 10)) { p = p.substr(10); explicit_nt = true; }
    for (int depth = 0; depth < 32 && explicit_nt && !strncasecmp(p.c_str(), "GLOBALROOT\\", 11); depth++) {
        p = p.substr(11);
        if (!strncmp(p.c_str(), "??\\", 3)) p = p.substr(3);
        else if (!strncasecmp(p.c_str(), "GLOBAL??\\", 9)) p = p.substr(9);
        else if (!strncasecmp(p.c_str(), "DosDevices\\", 11)) p = p.substr(11);
        else break;
    }

    /* Wildcards are never valid in a driver image path. */
    if (p.empty() || p.find_first_of("*?") != std::string::npos) {
        out_err = ERROR_PATH_NOT_FOUND;
        return false;
    }

    /* Map to a normalized, root-clamped Win32 drive path that cannot traverse above drive_c or fall back to CWD. */
    std::string win;
    if (!strncasecmp(p.c_str(), "UNC\\", 4)) {
        out_err = ERROR_PATH_NOT_FOUND;
        return false;
    } else if ((!explicit_nt && !strncasecmp(p.c_str(), "\\SystemRoot\\", 12)) ||
               (explicit_nt && !strncasecmp(p.c_str(), "SystemRoot\\", 11)) ||
               (!explicit_nt && !strncasecmp(p.c_str(), "%SystemRoot%\\", 13)) ||
               (!explicit_nt && !strncasecmp(p.c_str(), "%windir%\\", 9))) {
        size_t off = !strncasecmp(p.c_str(), "\\SystemRoot\\", 12) ? 12
                   : !strncasecmp(p.c_str(), "SystemRoot\\", 11) ? 11
                   : !strncasecmp(p.c_str(), "%SystemRoot%\\", 13) ? 13 : 9;
        std::string rest = normalize_win_components(p.substr(off), true);
        if (rest.empty()) { out_err = ERROR_PATH_NOT_FOUND; return false; }
        win = std::string("C:\\windows\\") + rest;
    } else if (p.size() >= 3 && isalpha((unsigned char)p[0]) && p[1] == ':' && p[2] == '\\') {
        std::string rest = normalize_win_components(p.substr(3), true);
        if (rest.empty()) { out_err = ERROR_PATH_NOT_FOUND; return false; }
        win = p.substr(0, 3) + rest;
    } else if ((!explicit_nt && !strncasecmp(p.c_str(), "\\Device\\HarddiskVolume", 22)) ||
               (explicit_nt && !strncasecmp(p.c_str(), "Device\\HarddiskVolume", 21))) {
        size_t base_off = explicit_nt ? 21 : 22;
        size_t sl = p.find('\\', base_off);
        if (sl == std::string::npos || sl == base_off) { out_err = ERROR_PATH_NOT_FOUND; return false; }
        std::string vol_str = p.substr(base_off, sl - base_off);
        if (vol_str[0] < '1' || vol_str[0] > '9') { out_err = ERROR_PATH_NOT_FOUND; return false; }
        for (char c : vol_str) if (c < '0' || c > '9') { out_err = ERROR_PATH_NOT_FOUND; return false; }
        std::string want = std::string("\\Device\\HarddiskVolume") + vol_str;
        char letter = 0;
        for (char l = 'A'; l <= 'Z'; l++) {
            if (tt_fp::nt_volume(l) == want) { letter = l; break; }
        }
        if (!letter) { out_err = ERROR_PATH_NOT_FOUND; return false; }
        std::string rest = normalize_win_components(p.substr(sl + 1), true);
        if (rest.empty()) { out_err = ERROR_PATH_NOT_FOUND; return false; }
        win = std::string(1, letter) + ":\\" + rest;
    } else if (explicit_nt && !strncasecmp(p.c_str(), "Volume{", 7) && p.size() >= 45 && p[43] == '}' && p[44] == '\\') {
        char letter = tt_fp::volume_letter(p.substr(6, 38));
        if (!letter) { out_err = ERROR_PATH_NOT_FOUND; return false; }
        std::string rest = normalize_win_components(p.substr(45), true);
        if (rest.empty()) { out_err = ERROR_PATH_NOT_FOUND; return false; }
        win = std::string(1, letter) + ":\\" + rest;
    } else if (!explicit_nt && p[0] == '\\' && (p.size() < 2 || p[1] != '\\') && strncasecmp(p.c_str(), "\\Device\\", 8)) {
        /* Root-relative path on C: (e.g. \windows\system32\drivers\foo.sys) */
        std::string rest = normalize_win_components(p.substr(1), true);
        if (rest.empty()) { out_err = ERROR_PATH_NOT_FOUND; return false; }
        win = std::string("C:\\") + rest;
    } else if (!explicit_nt && p[0] != '\\' && !(p.size() >= 2 && p[1] == ':')) {
        /* Relative driver path (e.g. System32\drivers\foo.sys -> C:\windows\System32\drivers\foo.sys) */
        std::string rest = normalize_win_components(p, true);
        if (rest.empty()) { out_err = ERROR_PATH_NOT_FOUND; return false; }
        win = std::string("C:\\windows\\") + rest;
    } else {
        /* Unmapped NT namespace object (\??\PhysicalDrive0, \??\, \Device\Null, bare drive "C:", etc.) */
        out_err = ERROR_PATH_NOT_FOUND;
        return false;
    }

    /* the 64-bit SCM has no Sysnative alias; tt_win_to_unix has it in a 32-bit process, also with redirection off */
    if (!TT_64 && !strncasecmp(win.c_str(), "C:\\windows\\Sysnative", 20) && (!win[20] || win[20] == '\\')) {
        out_err = win[20] ? ERROR_PATH_NOT_FOUND : ERROR_FILE_NOT_FOUND;
        return false;
    }

    struct ScmRedirGuard {
        DWORD saved;
        ScmRedirGuard() : saved(tt_wow64_fsredir_off) { tt_wow64_fsredir_off = true; }
        ~ScmRedirGuard() { tt_wow64_fsredir_off = saved; }
    } redir_;
    char *u = tt_win_to_unix(win.c_str());
    if (!u || !*u) { free(u); out_err = ERROR_PATH_NOT_FOUND; return false; }
    std::string up = u;
    free(u);
    while (up.size() > 1 && up.back() == '/') up.pop_back();
    if (up.empty() || up[0] != '/') { out_err = ERROR_PATH_NOT_FOUND; return false; }
    struct stat st;
    if (!stat(up.c_str(), &st)) {
        if (!S_ISREG(st.st_mode)) { out_err = ERROR_ACCESS_DENIED; return false; }
        out_unix = std::move(up);
        return true;
    }
    int e = errno;
    if (e == EACCES) { out_err = ERROR_ACCESS_DENIED; return false; }
    if (e == ENOTDIR) { out_err = ERROR_PATH_NOT_FOUND; return false; }
    if (e == ENOENT) {
        size_t sl = up.find_last_of('/');
        std::string parent = (sl == std::string::npos || sl == 0) ? "/" : up.substr(0, sl);
        out_err = (!stat(parent.c_str(), &st) && S_ISDIR(st.st_mode)) ? ERROR_FILE_NOT_FOUND : ERROR_PATH_NOT_FOUND;
        return false;
    }
    out_err = ERROR_FILE_NOT_FOUND;
    return false;
}

/* Validate DOS/PE headers and native 64-bit OS kernel architecture of an on-disk driver binary (MmLoadSystemImage
 * parity: even when called by a 32-bit WOW64 process, 64-bit Windows only loads x64 PE32+ drivers).
 * Returns 0 if valid PE32+ x64 image, else Win32 error (ERROR_BAD_EXE_FORMAT / ERROR_ACCESS_DENIED). */
DWORD validate_driver_pe(const std::string &unix_path)
{
    int fd = tt_open_eintr(unix_path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == EACCES ? ERROR_ACCESS_DENIED : ERROR_FILE_NOT_FOUND;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return ERROR_ACCESS_DENIED; }
    if (st.st_size < 0) { close(fd); return ERROR_BAD_EXE_FORMAT_; }
    uint64_t fsz = (uint64_t)st.st_size;
    auto pread_all = [&](void *buf, size_t len, off_t off) -> bool {
        size_t got = 0;
        while (got < len) {
            ssize_t r = pread(fd, (char *)buf + got, len - got, off + (off_t)got);
            if (r < 0) { if (errno == EINTR) continue; return false; }
            if (r == 0) return false;
            got += (size_t)r;
        }
        return true;
    };
    uint8_t dos[0x40];
    if (!pread_all(dos, sizeof dos, 0) || dos[0] != 'M' || dos[1] != 'Z') {
        close(fd);
        return ERROR_BAD_EXE_FORMAT_;
    }
    uint32_t pe_off = 0;
    memcpy(&pe_off, dos + 0x3C, 4);
    if (pe_off < 0x40 || pe_off > (uint32_t)INT32_MAX || fsz < 26u || (uint64_t)pe_off > fsz - 26u) {
        close(fd);
        return ERROR_BAD_EXE_FORMAT_;
    }
    uint8_t pe[26];
    if (!pread_all(pe, sizeof pe, (off_t)pe_off) || memcmp(pe, "PE\0\0", 4) != 0) {
        close(fd);
        return ERROR_BAD_EXE_FORMAT_;
    }
    uint16_t machine = 0, opt_size = 0, magic = 0;
    memcpy(&machine, pe + 4, 2);
    memcpy(&opt_size, pe + 20, 2);
    memcpy(&magic, pe + 24, 2);
    close(fd);
    constexpr uint16_t WANT_MACHINE = 0x8664u; /* IMAGE_FILE_MACHINE_AMD64 */
    constexpr uint16_t WANT_MAGIC = 0x020Bu;   /* IMAGE_NT_OPTIONAL_HDR64_MAGIC */
    constexpr uint16_t MIN_OPT64 = 0x70u;      /* fixed PE32+ OptionalHeader up through NumberOfRvaAndSizes */
    if (machine != WANT_MACHINE || magic != WANT_MAGIC || opt_size < MIN_OPT64) return ERROR_BAD_EXE_FORMAT_;
    uint64_t hdr_need = 24u + (uint64_t)opt_size;
    if (fsz < hdr_need || (uint64_t)pe_off > fsz - hdr_need) return ERROR_BAD_EXE_FORMAT_;
    return 0;
}

/* ---- the standard services ---- */
/* host: the command line of a builtin that is a real process, started on demand (tt_service_demand_start): Windows
 * runs it in its own svchost; it reports running while it is not (a trigger-start service) */
struct std_svc { const char *name, *display; DWORD type, start; bool running; const char *binary; const char *host = nullptr; const char *group = nullptr; DWORD controls = 1; const char *description = nullptr; };
const std_svc builtins[] = {
    { "seclogon", "Secondary Logon", 0x20, 3, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "Winmgmt", "Windows Management Instrumentation", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "RpcSs", "Remote Procedure Call (RPC)", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k rpcss -p", nullptr, nullptr,
      0xC0 /* POWEREVENT | SESSIONCHANGE (Win11 26100) */ },
    { "RpcEptMapper", "RPC Endpoint Mapper", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k rpcss -p", nullptr, nullptr, 0 },
    { "DcomLaunch", "DCOM Server Process Launcher", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k DcomLaunch -p", nullptr, nullptr, 0 },
    { "LSM", "Local Session Manager", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k DcomLaunch -p", nullptr, nullptr, 0 },
    { "SamSs", "Security Accounts Manager", 0x20, 2, true, "C:\\windows\\system32\\lsass.exe", nullptr, nullptr, 0 },
    { "VaultSvc", "Credential Manager", 0x20, 3, false, "C:\\windows\\system32\\lsass.exe" },
    { "msiserver", "Windows Installer", 0x10, 3, false, "C:\\windows\\system32\\msiexec.exe /V", nullptr, nullptr, 5 /* STOP | SHUTDOWN */,
      "Adds, modifies, and removes applications provided as a Windows Installer (*.msi, *.msp) package. If this service is disabled, any services that explicitly depend on it will fail to start." },
    { "TrustedInstaller", "Windows Modules Installer", 0x10, 3, false, "C:\\windows\\servicing\\TrustedInstaller.exe", nullptr, nullptr, 5 /* STOP | SHUTDOWN */ },
    { "AudioEndpointBuilder", "Windows Audio Endpoint Builder", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p" },
    { "BFE", "Base Filtering Engine", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k LocalServiceNoNetworkFirewall -p" },
    { "mpssvc", "Windows Defender Firewall", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k LocalServiceNoNetworkFirewall -p" },
    { "NlaSvc", "Network Location Awareness", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k NetworkService -p" },
    { "netprofm", "Network List Service", 0x20, 3, true, "C:\\windows\\system32\\svchost.exe -k LocalService -p" },
    { "LanmanServer", "Server", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "WinHttpAutoProxySvc", "WinHTTP Web Proxy Auto-Discovery Service", 0x20, 3, false, "C:\\windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p" },
    { "FontCache", "Windows Font Cache Service", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k LocalService -p" },
    { "SENS", "System Event Notification Service", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "hidserv", "Human Interface Device Service", 0x20, 3, false, "C:\\windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p" },
    { "WlanSvc", "WLAN AutoConfig", 0x20, 3, false, "C:\\windows\\system32\\svchost.exe -k LocalSystemNetworkRestricted -p" },
    { "EventLog", "Windows Event Log", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p", nullptr, "Event Log", 5 /* STOP | SHUTDOWN */,
      "This service manages events and event logs. It supports logging events, querying events, subscribing to events, archiving event logs, and managing event metadata. It can display events in both XML and plain text format. Stopping this service may compromise security and reliability of the system." },
    { "Spooler", "Print Spooler", 0x10, 3, false, "C:\\windows\\system32\\spoolsv.exe" },
    { "WSearch", "Windows Search", 0x10, 2, false, "C:\\windows\\system32\\SearchIndexer.exe /Embedding" },
    { "Audiosrv", "Windows Audio", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p" },
    { "Schedule", "Task Scheduler", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p",
      "C:\\windows\\system32\\svchost.exe -k netsvcs -p -s Schedule", nullptr, 0x12C5 /* Win11 26100 */ },   /* src/taskschd_engine.cpp */
    { "BITS", "Background Intelligent Transfer Service", 0x20, 3, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "stisvc", "Windows Image Acquisition (WIA)", 0x20, 3, false, "C:\\windows\\system32\\svchost.exe -k imgsvc" },
    { "wuauserv", "Windows Update", 0x20, 3, false, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "CryptSvc", "Cryptographic Services", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k NetworkService -p" },
    { "Dnscache", "DNS Client", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k NetworkService -p" },
    { "Dhcp", "DHCP Client", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p" },
    { "nsi", "Network Store Interface Service", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k LocalService -p" },
    { "LanmanWorkstation", "Workstation", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k NetworkService -p" },
    { "W32Time", "Windows Time", 0x20, 3, true, "C:\\windows\\system32\\svchost.exe -k LocalService" },
    { "Themes", "Themes", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "ProfSvc", "User Profile Service", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k netsvcs -p" },
    { "PlugPlay", "Plug and Play", 0x20, 3, true, "C:\\windows\\system32\\svchost.exe -k DcomLaunch -p" },
    { "Power", "Power", 0x20, 2, true, "C:\\windows\\system32\\svchost.exe -k DcomLaunch -p" },
    /* Standard kernel/FS drivers so EnumServicesStatusEx(SERVICE_DRIVER) reports realistic entries */
    { "ACPI", "Microsoft ACPI Driver", 0x01, 0, true, "System32\\drivers\\ACPI.sys" },
    { "AFD", "Ancillary Function Driver for Winsock", 0x01, 1, true, "System32\\drivers\\afd.sys" },
    { "ConDrv", "Console Driver", 0x01, 1, true, "System32\\drivers\\condrv.sys" },
    { "Disk", "Disk Driver", 0x01, 0, true, "System32\\drivers\\disk.sys" },
    { "KsecDD", "KsecDD", 0x01, 0, true, "System32\\drivers\\ksecdd.sys" },
    { "MountMgr", "Mount Point Manager", 0x01, 0, true, "System32\\drivers\\mountmgr.sys" },
    { "Msfs", "Msfs", 0x02, 1, true, "System32\\drivers\\msfs.sys" },
    { "Mup", "Mup", 0x02, 0, true, "System32\\drivers\\mup.sys" },
    { "Npfs", "Npfs", 0x02, 1, true, "System32\\drivers\\npfs.sys" },
    { "nsiproxy", "NSI Proxy Service Driver", 0x01, 1, true, "System32\\drivers\\nsiproxy.sys" },
    { "Ntfs", "Ntfs", 0x02, 0, true, "System32\\drivers\\ntfs.sys" },
    { "Null", "Null", 0x01, 1, true, "System32\\drivers\\null.sys" },
    { "Tcpip", "TCP/IP Protocol Driver", 0x01, 0, true, "System32\\drivers\\tcpip.sys" },
    { "volmgr", "Volume Manager Driver", 0x01, 0, true, "System32\\drivers\\volmgr.sys" },
    { "Serial", "Serial port driver", 0x01, 3, false, "System32\\drivers\\serial.sys" },
    { "cdfs", "CD/DVD File System Reader", 0x02, 3, false, "System32\\drivers\\cdfs.sys" },
};
constexpr int NBUILTIN = sizeof builtins / sizeof builtins[0];
bool builtin_started[NBUILTIN];
/* the account a standard service runs under, by its svchost group, as Windows has it (ObjectName in its registry key,
 * gen/skeleton.txt) */
const char *builtin_account(const std_svc &b)
{
    const char *k = strstr(b.binary, " -k ");
    if (k && (!strncasecmp(k + 4, "LocalService", 12) || !strcasecmp(k + 4, "imgsvc"))) return "NT AUTHORITY\\LocalService";
    if (k && (!strncasecmp(k + 4, "NetworkService", 14) || !strncasecmp(k + 4, "rpcss", 5))) return "NT AUTHORITY\\NetworkService";
    return "LocalSystem";
}
int find_builtin(const std::string &n) { for (int i = 0; i < NBUILTIN; i++) if (!strcasecmp(builtins[i].name, n.c_str())) return i; return -1; }

pthread_mutex_t g_drv_diag_lock = PTHREAD_MUTEX_INITIALIZER;
std::set<std::string> g_drv_diag_logged;
constexpr size_t MAX_DRV_DIAG_LOGGED = 256;

/* ---- installed services ---- */
struct config { std::string name, display, binary, group, deps, account, description, sd /* hex, self-relative */, privileges /* ';'-separated */;
                DWORD type = 0x10, start = 3, error = 1, delayed = 0, preshutdown = 10000 /* Windows 26100: classified.tsv services.c:130 */, failflag = 0, sidtype = 0, prot = 0;
                DWORD fail_reset = 0; std::string fail_reboot, fail_command, fail_actions /* "type,delay;" each */;   /* SERVICE_FAILURE_ACTIONS */
                std::string triggers /* hex, as change_config2 packs them */; int node = -1 /* preferred NUMA node, -1: none */;
                bool deleted = false /* DeleteService's mark (finish_delete) */; };
/* connected: the dispatcher called, also when the service has ended since (StartService succeeded then: bug, a service that
 * stopped or crashed at once gave 1053 when the caller looked too late); STARTING (in the file only): the process is not made yet, pid is the one starting it */
constexpr int STARTING = -1;
struct status { DWORD type = 0x10, state = SVC_STOPPED, controls = 0, exit = 0, specific = 0, checkpoint = 0, wait = 0, pid = 0; int connected = 0; uint64_t start = 0; bool has_start = false; };

bool valid_svc_filename(const std::string &n)
{
    if (n.empty() || n.size() > 256 || n == "." || n == "..") return false;
    for (unsigned char ch : n)
        if (ch == '/' || ch == '\\' || ch == '\0') return false;
    return true;
}
std::string dir(void) { return std::string(tt_prefix) + "/services"; }
/* open_fd(), which makes a file in dir() or watches it, once more when the directory was not there: it is made only then (bug:
 * at each path that was put together, 17 times per start of a program).
 * (no directory where its files' paths cannot fit: a prefix path too long gets nothing made in it) */
template <class F> int in_dir(F open_fd)
{
    int fd = open_fd();
    if (fd >= 0 || errno != ENOENT) return fd;
    const std::string d = dir();
    if (d.size() + sizeof "/svchost-99.lock" > PATH_MAX || (mkdir(d.c_str(), 0755) && errno != EEXIST)) { errno = ENOENT; return -1; }
    return open_fd();
}
/* .std: what ChangeServiceConfig2 changed of a standard service */
std::string conf_path(const std::string &n) { return valid_svc_filename(n) ? dir() + "/" + lower(n) + (find_builtin(n) >= 0 ? ".std" : ".conf") : std::string(); }
std::string state_path(const std::string &n) { return valid_svc_filename(n) ? dir() + "/" + lower(n) + ".state" : std::string(); }
std::string args_path(const std::string &n) { return valid_svc_filename(n) ? dir() + "/" + lower(n) + ".args" : std::string(); }
/* a standard service's stored descriptor (SetServiceObjectSecurity; it has no .conf), as the SCM's scm.sd */
std::string sd_path(const std::string &n) { return valid_svc_filename(n) ? dir() + "/" + lower(n) + ".sd" : std::string(); }
/* 0, or the Windows error (a full disk: ERROR_DISK_FULL), the old file untouched */
DWORD write_atomic(const std::string &path, const void *data, size_t len, bool do_fsync = true)
{
    if (path.empty()) return ERROR_INVALID_NAME_;
    if (in_dir([&] { return tt_write_file_atomic(path.c_str(), data, len, 0644, do_fsync) ? 0 : -1; }))
        return tt_errno_to_win(errno);
    if (do_fsync) (void)tt_sync_parent_dir(path.c_str());
    return 0;
}
DWORD write_atomic(const std::string &path, const std::string &data, bool do_fsync = true)
{
    return write_atomic(path, data.data(), data.size(), do_fsync);
}
/* test hooks from the Windows environment: TITANIA_TEST_SCM_TAG, the tag ControlService sends (tests/services.c peer), and
 * TITANIA_TEST_SCM_TIMEOUT, the ms for 30 s in answer_ms */
bool test_env(const char *name, char (&v)[8])
{
    const DWORD err = tt_get_last_error();   /* (bug: 203 after every successful CreateService and ChangeServiceConfig) */
    DWORD n = SVC_K32("GetEnvironmentVariableA", DWORD (WINAPI *)(const char *, char *, DWORD))(name, v, sizeof v);
    tt_set_last_error(err);
    return n && n < sizeof v;
}
/* how long a service process has for an answer or its start: ServicesPipeTimeout (default 30 s) */
int answer_ms(void) { char v[8]; return test_env("TITANIA_TEST_SCM_TIMEOUT", v) ? atoi(v) : 30000; }
int pipe_timeout_ms(void)
{
    char v[8];
    if (test_env("TITANIA_TEST_SCM_TIMEOUT", v)) return std::max(1, atoi(v));
    tt_reg_system reg_sys_;
    auto get = SVC_ADV("RegGetValueW", LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *));
    DWORD val = 0, cb = sizeof val, type = 0;
    if (get && !get((HANDLE)(ULONG_PTR)0x80000002u /* HKLM */, (const WCHAR *)u"SYSTEM\\CurrentControlSet\\Control",
                    (const WCHAR *)u"ServicesPipeTimeout", 0x10 /* RRF_RT_REG_DWORD */, &type, &val, &cb) && val > 0)
        return (int)std::min<DWORD>(val, (DWORD)INT_MAX);
    return 30000;
}
/* <prefix>/services/scm.lock, held from reading the database to changing it (create, change, delete, the decision to
 * start), in this process and in the others. Readers need none: every file is replaced whole. The holder can be a
 * stopped process (SIGSTOP, a debugger, a frozen cgroup), so nobody waits for it without end: after 5 s the call fails
 * with ERROR_SERVICE_DATABASE_LOCKED, Windows' error for a database another caller keeps locked. */
struct db_lock {
    tt::ScopedFlockFd f;
    bool ok;
    db_lock()
    {
        int fd = in_dir([] { return tt_open_eintr((dir() + "/scm.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600); });
        f.reset(fd);
        ok = fd >= 0 && !f.lock_for(LOCK_EX, (unsigned)std::min(answer_ms(), 5000));
        if (!ok) tt_set_last_error(errno == EWOULDBLOCK ? ERROR_SERVICE_DATABASE_LOCKED : tt_errno_to_win(errno));
    }
};
std::string escape(const std::string &s) { std::string r; for (char c : s) { if (c == '\n') r += "\\n"; else if (c == '\\') r += "\\\\"; else r += c; } return r; }
std::string unescape(const std::string &s) { std::string r; for (size_t i = 0; i < s.size(); i++) { if (s[i] == '\\' && i + 1 < s.size()) { r += s[i + 1] == 'n' ? '\n' : s[i + 1]; i++; } else r += s[i]; } return r; }
/* a config's dependencies (DependOnService, stored ';'-separated; "+name": a load order group) */
std::vector<std::string> dep_list(const std::string &deps)
{
    std::vector<std::string> r;
    for (size_t pos = 0, semi; pos < deps.size(); pos = semi + 1) {
        semi = deps.find(';', pos);
        if (semi == std::string::npos) semi = deps.size();
        if (semi > pos) r.push_back(deps.substr(pos, semi - pos));
    }
    return r;
}
struct sc_action { DWORD type, delay; };   /* SC_ACTION: 0 none, 1 restart, 2 reboot, 3 run a command, 4 restart in a process of its own */
std::vector<sc_action> actions_of(const config &c)
{
    std::vector<sc_action> r;
    for (const std::string &a : dep_list(c.fail_actions)) { sc_action x = {}; if (sscanf(a.c_str(), "%u,%u", &x.type, &x.delay) == 2) r.push_back(x); }
    return r;
}
bool read_line(FILE *f, std::string &l)
{
    if (!tt_getline_str(f, l) || l.empty()) return false;
    if (l.back() == '\n') l.pop_back();
    return true;
}
bool load_config(const std::string &name, config &c)
{
    std::string p = conf_path(name);
    if (p.empty()) return false;
    FILE *f = fopen_regular_ro(p.c_str());
    if (!f) return false;
    for (std::string l; read_line(f, l);) {   /* (bug: lines cut at 8 KB, a long descriptor or command line came back short) */
        size_t eq = l.find('=');
        if (eq == std::string::npos) continue;
        std::string k = l.substr(0, eq), v = unescape(l.substr(eq + 1));
        if (k == "name") c.name = v; else if (k == "display") c.display = v; else if (k == "binary") c.binary = v;
        else if (k == "group") c.group = v; else if (k == "deps") c.deps = v; else if (k == "account") c.account = v;
        else if (k == "description") c.description = v; else if (k == "sd") c.sd = v; else if (k == "type") c.type = (DWORD)strtoul(v.c_str(), nullptr, 0);
        else if (k == "start") c.start = (DWORD)strtoul(v.c_str(), nullptr, 0); else if (k == "error") c.error = (DWORD)strtoul(v.c_str(), nullptr, 0);
        else if (k == "delayed") c.delayed = (DWORD)strtoul(v.c_str(), nullptr, 0); else if (k == "preshutdown") c.preshutdown = (DWORD)strtoul(v.c_str(), nullptr, 0);
        else if (k == "failflag") c.failflag = (DWORD)strtoul(v.c_str(), nullptr, 0); else if (k == "sidtype") c.sidtype = (DWORD)strtoul(v.c_str(), nullptr, 0);
        else if (k == "prot") c.prot = (DWORD)strtoul(v.c_str(), nullptr, 0); else if (k == "privileges") c.privileges = v;
        else if (k == "fail_reset") c.fail_reset = (DWORD)strtoul(v.c_str(), nullptr, 0); else if (k == "fail_reboot") c.fail_reboot = v;
        else if (k == "fail_command") c.fail_command = v; else if (k == "fail_actions") c.fail_actions = v;
        else if (k == "triggers") c.triggers = v; else if (k == "node") c.node = atoi(v.c_str()); else if (k == "deleted") c.deleted = true;
    }
    fclose(f);
    return !c.name.empty();
}
constexpr char DELETED[] = "deleted=1\n";
std::string config_text(const config &c)
{
    std::string s = "name=" + escape(c.name) + "\ndisplay=" + escape(c.display) + "\nbinary=" + escape(c.binary) + "\ngroup=" + escape(c.group) +
                    "\ndeps=" + escape(c.deps) + "\naccount=" + escape(c.account) + "\ndescription=" + escape(c.description) + "\nsd=" + c.sd +
                    "\ntype=" + std::to_string(c.type) + "\nstart=" + std::to_string(c.start) + "\nerror=" + std::to_string(c.error) +
                    "\ndelayed=" + std::to_string(c.delayed) + "\npreshutdown=" + std::to_string(c.preshutdown) + "\nfailflag=" + std::to_string(c.failflag) +
                    "\nsidtype=" + std::to_string(c.sidtype) + "\nprot=" + std::to_string(c.prot) + "\nprivileges=" + escape(c.privileges) + "\n";
    if (!c.fail_actions.empty() || !c.fail_reboot.empty() || !c.fail_command.empty())
        s += "fail_reset=" + std::to_string(c.fail_reset) + "\nfail_reboot=" + escape(c.fail_reboot) + "\nfail_command=" + escape(c.fail_command) +
             "\nfail_actions=" + c.fail_actions + "\n";
    if (!c.triggers.empty()) s += "triggers=" + c.triggers + "\n";
    if (c.node >= 0) s += "node=" + std::to_string(c.node) + "\n";
    if (c.deleted) s += DELETED;
    return s;
}
/* the service process still runs: the PID with the start time the state file recorded (bug: kill(pid, 0) alone took
 * another process that got the PID, in a new PID namespace or after a reboot, for the service, and the stale state
 * blocked StartService). A state file without a start time (an older Titania) has only the PID. Same PID namespace
 * only: a reader in another one sees the writer's PID as someone else's (or none), so a running service reads as
 * stopped there. */
bool alive(const status &s)
{
    if (!s.pid) return false;
    if (s.has_start) return s.start && tt_proc_start((pid_t)s.pid) == s.start;
    return kill((pid_t)s.pid, 0) == 0 || errno == EPERM;
}
status raw_status(const std::string &name)   /* the file as it is */
{
    status s;
    std::string p = state_path(name);
    FILE *f = p.empty() ? nullptr : fopen_regular_ro(p.c_str());
    if (f) {
        unsigned v[9] = { 0x10, SVC_STOPPED, 0, 0, 0, 0, 0, 0, 0 };
        unsigned long long start = 0;
        int got = fscanf(f, "%u %u %u %u %u %u %u %u %u %llu", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &start);
        if (got >= 8) {
            s.type = v[0]; s.state = v[1]; s.controls = v[2]; s.exit = v[3]; s.specific = v[4]; s.checkpoint = v[5]; s.wait = v[6]; s.pid = v[7]; s.connected = (int)v[8];
            s.start = start; s.has_start = got >= 10;
        }
        fclose(f);
    }
    return s;
}
/* the file, and whether the process ended without SERVICE_STOPPED. A service reports that and ends, maybe between the read
 * and the question whether it lives: a dead process is a crash only when the file, read once more, still says the same
 * (bug: a clean stop counted as a failure and the service was started again, or showed 1067 for a moment) */
status look_status(const std::string &name, bool *died)
{
    static const char *const slow = getenv("TITANIA_TEST_SCM_LOOK");   /* tests: this service's process has 500 ms to end in between */
    for (;;) {
        status s = raw_status(name);
        if (__builtin_expect(slow != nullptr, 0) && !strcasecmp(slow, name.c_str())) usleep(500000);
        *died = s.state != SVC_STOPPED && !alive(s);
        if (!*died) return s;
        status t = raw_status(name);
        if (t.pid == s.pid && t.start == s.start && t.state != SVC_STOPPED) return t;
    }
}
status read_status(const std::string &name)
{
    bool died;
    status s = look_status(name, &died);
    if (died) {
        if (s.state != SVC_STOP_PENDING && !s.exit) s.exit = 1067;   /* ERROR_PROCESS_ABORTED */
        s.state = SVC_STOPPED; s.controls = 0; s.checkpoint = 0; s.wait = 0;
    }
    /* a pid only for a process that runs the service and was alive just now: who waits for its end never waits for one that
     * is over (bug: the file keeps a stopped service's pid, so a watch on one looked again and again, a full core) */
    if (s.state == SVC_STOPPED || s.connected == STARTING) s.pid = 0;
    if (s.connected == STARTING) s.connected = 0;
    return s;
}
/* 0 or the Windows error. Windows keeps the state in memory, so a full disk must not stop a service from starting or
 * reporting: the file has one size (blanks at its end), and when it cannot be replaced it is written over in place, which
 * needs no space (bug: the state stayed what it was, StartService waited 30 s and failed). */
DWORD write_status(const std::string &name, const status &s)
{
    constexpr int SIZE = 160;   /* 8 * 11 + 12 + 21 characters at most */
    char b[SIZE + 1];
    uint64_t start = s.pid ? tt_proc_start((pid_t)s.pid) : 0;   /* 0: it has already ended */
    int n = snprintf(b, sizeof b, "%u %u %u %u %u %u %u %u %d %llu", s.type, s.state, s.controls, s.exit, s.specific, s.checkpoint, s.wait, s.pid, s.connected,
                     (unsigned long long)start);
    memset(b + n, ' ', (size_t)(SIZE - 1 - n));
    b[SIZE - 1] = '\n';
    std::string p = state_path(name);
    DWORD err = write_atomic(p, std::string(b, SIZE), false);
    if (!err || p.empty()) return err;
    int fd = open_reg_eintr(p.c_str(), O_WRONLY);
    if (fd < 0) return err;
    ssize_t w;
    do { w = pwrite(fd, b, SIZE, 0); } while (w < 0 && errno == EINTR);
    close(fd);
    return w == SIZE ? 0 : err;
}
uint64_t now_ms(void) { return tt_monotonic_100ns() / 10000; }   /* for deadlines: stands still while the host sleeps, as poll() does */
/* Waits for a change below <prefix>/services (a state, configuration or pid file replaced or removed) without waking up
 * when nothing happens. Made before the first look at the files, so no change is missed: look, wait, look again. */
struct dir_watch {
    int fd;
    dir_watch() : fd(inotify_init1(IN_NONBLOCK | IN_CLOEXEC))
    {
        if (fd >= 0 && in_dir([this] { return inotify_add_watch(fd, dir().c_str(), IN_MOVED_TO | IN_CLOSE_WRITE | IN_DELETE); }) < 0) { close(fd); fd = -1; }
    }
    ~dir_watch() { if (fd >= 0) close(fd); }
    dir_watch(const dir_watch &) = delete;
    dir_watch &operator=(const dir_watch &) = delete;
    /* until a change, `more` is readable or ms are over (-1: no limit): false */
    bool wait(std::vector<pollfd> more, int ms)
    {
        if (fd < 0) ms = ms < 0 || ms > 50 ? 50 : ms;   /* no inotify instance left (128 per user by default): look 20 times a second */
        else more.push_back({ fd, POLLIN, 0 });
        int r = tt_poll_eintr(more.data(), (nfds_t)more.size(), ms);
        alignas(inotify_event) char ev[1024];
        while (fd >= 0 && tt_read_some_fd(fd, ev, sizeof ev) > 0) {}
        return r != 0 || fd < 0;
    }
};
/* readable when the process ends; -1: gone already, or no descriptor left. Never one that is readable by now: it would keep
 * a poll set from sleeping (alive() takes a zombie for a running process where /proc is another PID namespace's) */
int pidfd_of(const status &s)
{
    int fd = s.pid ? (int)syscall(SYS_pidfd_open, (pid_t)s.pid, 0) : -1;
    pollfd p = { fd, POLLIN, 0 };
    if (fd >= 0 && (!alive(s) /* the id was another process's by then */ || tt_poll_eintr(&p, 1, 0))) { close(fd); fd = -1; }
    return fd;
}
/* the service's status as soon as done() accepts it, else the last one after ms milliseconds */
template <class F> status wait_status(dir_watch &w, const std::string &name, int ms, F done)
{
    uint64_t end = now_ms() + (uint64_t)ms;
    for (;;) {
        status s = read_status(name);
        uint64_t now = now_ms();
        if (done(s) || now >= end) return s;
        int p = pidfd_of(s);
        if (s.pid && p < 0 && !alive(s)) continue;   /* it has just ended */
        w.wait({ { p, POLLIN, 0 } }, (int)std::min<uint64_t>(end - now, s.pid && p < 0 ? 50 : INT_MAX));   /* (poll ignores a -1; no descriptor left: look) */
        if (p >= 0) close(p);
    }
}
/* Control channel (review 162): a socket file in the user's private runtime directory (tt_rt_dir: 0700, ours, not a
 * symlink), named after the prefix's identity (device and inode, as the Schedule service's), the service's name and the
 * process that serves it (its id and start time, as the state file has them); created with umask 077. So every instance
 * has a name of its own (bug: one name for all, taken over under <socket>.lock without a time limit: a stopped process
 * holding that lock kept the service from starting, and its predecessor from ending, for good; a new instance also
 * polled up to 2 s for the end of the old one). Both sides check the other with the handle broker's rule (tt_hb_peer_ok: this user, this
 * PID namespace, a Titania runtime). Requests are "tsc<PROTO>\t<control>\n", answered "<error>\n"; a dispatcher
 * of another Titania version answers "badproto\t<its version>\n". (It was an abstract socket named after a hash of
 * the prefix's path, without a peer check: any local user or sandbox sharing the network namespace could control
 * the prefix's services, or squat the name.) */
constexpr int CTL_PROTO = 2;
constexpr char CTL_TAG[] = "tsc2";
bool proc_control_addr(DWORD pid, uint64_t start, sockaddr_un *a, socklen_t *len)
{
    struct stat st;
    const char *d = tt_rt_dir();
    if (!tt_prefix || !*d || stat(tt_prefix, &st)) return false;
    std::string ln = "proc|" + std::to_string(pid) + "|" + std::to_string(start) + "|" + std::to_string(tt_pidns_id());
    uint64_t h = tt_fnv1a_64(ln.data(), ln.size());
    memset(a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    int n = snprintf(a->sun_path, sizeof a->sun_path, "%s/svc-%llx-%llx-%016llx", d, (unsigned long long)st.st_dev,
                     (unsigned long long)st.st_ino, (unsigned long long)h);
    if (n >= (int)sizeof a->sun_path) {   /* a long runtime directory: the prefix's dev and inode hashed in too (review 162 L6) */
        for (uint64_t x : { (uint64_t)st.st_dev, (uint64_t)st.st_ino })
            for (int i = 0; i < 8; i++) h = (h ^ ((x >> (8 * i)) & 0xFF)) * TT_FNV1A_64_PRIME;
        n = snprintf(a->sun_path, sizeof a->sun_path, "%s/svc-%016llx", d, (unsigned long long)h);
    }
    if (n <= 0 || n >= (int)sizeof a->sun_path) return false;
    *len = (socklen_t)(offsetof(sockaddr_un, sun_path) + n + 1);
    return true;
}
/* the socket file of an instance that ended without removing it (a crash) */
void remove_socket(const std::string &name, const status &s)
{
    (void)name;
    sockaddr_un a; socklen_t l;
    if (s.pid && s.has_start && !alive(s) && proc_control_addr(s.pid, s.start, &a, &l)) unlink(a.sun_path);
}
/* one line of at most `max` bytes within timeout_ms (in all) */
bool ctl_read_line(int fd, std::string *out, size_t max, int timeout_ms)
{
    out->clear();
    uint64_t end = now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        uint64_t now = now_ms();
        if (now >= end) return false;
        pollfd p = { fd, POLLIN, 0 };
        uint64_t rem = end - now;
        int pr = tt_poll_eintr(&p, 1, rem > (uint64_t)INT_MAX ? INT_MAX : (int)rem);
        if (pr <= 0) return false;
        char c;
        ssize_t r;
        do { r = read(fd, &c, 1); } while (r < 0 && errno == EINTR);
        if (r != 1) return false;
        if (c == '\n') return true;
        if (out->size() >= max) return false;
        *out += c;
    }
}
bool ctl_write(int fd, const std::string &s, int timeout_ms = 2000)
{
    size_t at = 0;
    bool have_end = false;
    uint64_t end = 0;
    while (at < s.size()) {
        ssize_t n;
        do { n = send(fd, s.data() + at, s.size() - at, MSG_NOSIGNAL | MSG_DONTWAIT); } while (n < 0 && errno == EINTR);
        if (n > 0) { at += (size_t)n; continue; }
        if (n == 0) return false;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return false;
        uint64_t now = now_ms();
        if (!have_end) { end = now + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0); have_end = true; }
        if (now >= end) { errno = EAGAIN; return false; }
        uint64_t rem = end - now;
        int pr = tt_poll_fd_eintr(fd, POLLOUT, rem > (uint64_t)INT_MAX ? INT_MAX : (int)rem);
        if (pr <= 0) { if (pr == 0) errno = EAGAIN; return false; }
    }
    return true;
}
/* (109 ERROR_BROKEN_PIPE: the process ended before its answer; Windows 26100, run14 sweep146)
 * one control for the service process pid/start, its answer within ms milliseconds in all (bug: connect, send and answer had
 * that time each): 0, or ERROR_SERVICE_REQUEST_TIMEOUT (documented for a service that does not answer in time; connect
 * waits too, when the queue of a service that does not run is full), or ERROR_SERVICE_CANNOT_ACCEPT_CTRL */
DWORD ctl_request(const std::string &name, DWORD pid, uint64_t start, const char *tag, DWORD code, int ms, std::string *answer, const char *verb = nullptr)
{
    const uint64_t end = now_ms() + (uint64_t)ms;
    auto left = [&] { uint64_t now = now_ms(); return now < end ? (int)(end - now) : 0; };
    socklen_t al; sockaddr_un a;
    int fd = proc_control_addr(pid, start, &a, &al) ? socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) : -1;
    if (fd < 0) return ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
    bool ok = false;
    for (int l; !ok && (l = left());) {
        struct timeval tv = { l / 1000, l % 1000 * 1000 };
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        ok = !connect(fd, (sockaddr *)&a, al);
        if (!ok && errno != EINTR && errno != EAGAIN) break;
    }
    std::string req = verb ? (std::string(tag) + "\t" + verb + "\t" + name + "\n")
                           : (std::string(tag) + "\t" + std::to_string((unsigned)code) + "\t" + name + "\n");
    const bool reached = ok && tt_hb_peer_ok(fd);   /* the dispatcher: a Titania process of ours */
    ok = reached && ctl_write(fd, req, left()) && ctl_read_line(fd, answer, 64, left());
    close(fd);
    if (reached && !ok && left()) {   /* the socket closed: the process that ends has a moment left to be gone */
        status s; s.pid = pid; s.start = start; s.has_start = true;
        const int pfd = pidfd_of(s);
        pollfd p = { pfd, POLLIN, 0 };
        const bool gone = pfd < 0 ? !alive(s) : tt_poll_eintr(&p, 1, std::min(left(), 1000)) > 0;
        if (pfd >= 0) close(pfd);
        if (gone) return 109 /* ERROR_BROKEN_PIPE */;
    }
    return ok ? 0 : left() ? ERROR_SERVICE_CANNOT_ACCEPT_CTRL : ERROR_SERVICE_REQUEST_TIMEOUT;
}

/* registry mirror: HKLM\SYSTEM\CurrentControlSet\Services\<name> */
typedef LONG (WINAPI *RegCreateKeyExW_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *RegSetValueExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *RegCloseKey_t)(HANDLE);
typedef LONG (WINAPI *RegDeleteTreeW_t)(HANDLE, const WCHAR *);
const HANDLE HKLM = (HANDLE)(ULONG_PTR)0x80000002;
/* what Windows keeps there of a configuration: level 0 what CreateService and ChangeServiceConfig set, else the
 * ChangeServiceConfig2 level's. 0 or the registry's error; *made: the key is new; write_start: false keeps registry Start */
DWORD registry_write(const config &c, DWORD level, bool *made = nullptr, bool write_start = true)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    RegCreateKeyExW_t create = SVC_ADV("RegCreateKeyExW", RegCreateKeyExW_t);
    RegSetValueExW_t set = SVC_ADV("RegSetValueExW", RegSetValueExW_t);
    RegCloseKey_t close = SVC_ADV("RegCloseKey", RegCloseKey_t);
    auto delval = SVC_ADV("RegDeleteValueW", LONG (WINAPI *)(HANDLE, const WCHAR *));
    if (!create || !set || !close || !delval) return ERROR_NOT_ENOUGH_MEMORY;
    tt::U16 path(("SYSTEM\\CurrentControlSet\\Services\\" + c.name).c_str());
    if (!path.c_str()) return ERROR_NOT_ENOUGH_MEMORY;
    HANDLE k = nullptr;
    DWORD disp = 0, err = (DWORD)create(HKLM, path.c_str(), 0, nullptr, 0, 0xF003F, nullptr, &k, &disp);
    if (made) *made = !err && disp == 1 /* REG_CREATED_NEW_KEY */;
    if (err) return err;
    auto put = [&](const char *n, DWORD type, const void *p, size_t cb) {
        tt::U16 wn(n);
        if (!wn.c_str()) { if (!err) err = ERROR_NOT_ENOUGH_MEMORY; return; }
        if (!err) err = (DWORD)set(k, wn.c_str(), 0, type, (const BYTE *)p, (DWORD)cb);
    };
    auto del = [&](const char *n) {
        tt::U16 wn(n);
        if (!wn.c_str()) { if (!err) err = ERROR_NOT_ENOUGH_MEMORY; return; }
        DWORD e = err ? 0 : (DWORD)delval(k, wn.c_str());
        if (e && e != ERROR_FILE_NOT_FOUND) err = e;
    };
    auto str = [&](const char *n, const std::string &v, DWORD type = 1 /* REG_SZ */) {
        if (v.empty()) return del(n);
        tt::U16 wv(v.c_str());
        if (!wv.c_str()) { if (!err) err = ERROR_NOT_ENOUGH_MEMORY; return; }
        put(n, type, wv.c_str(), (tt_wcslen(wv.c_str()) + 1) * 2);
    };
    auto list = [&](const char *n, const std::vector<std::string> &v) {
        std::vector<WCHAR> w;
        for (const std::string &s : v) {
            tt::U16 u(s.c_str());
            if (!u.c_str()) { if (!err) err = ERROR_NOT_ENOUGH_MEMORY; return; }
            w.insert(w.end(), u.c_str(), u.c_str() + tt_wcslen(u.c_str()) + 1);
        }
        if (w.empty()) return del(n);
        w.push_back(0);
        put(n, 7 /* REG_MULTI_SZ */, w.data(), w.size() * 2);
    };
    auto num = [&](const char *n, DWORD v) { put(n, 4 /* REG_DWORD */, &v, 4); };
    if (!level) {
        std::vector<std::string> services, groups;
        for (const std::string &d : dep_list(c.deps)) if (d[0] == '+') groups.push_back(d.substr(1)); else services.push_back(d);
        str("ImagePath", c.binary, 2 /* REG_EXPAND_SZ */);
        str("DisplayName", c.display);
        str("ObjectName", c.account.empty() && !is_driver_type(c.type) ? "LocalSystem" : c.account);
        str("Group", c.group);
        list("DependOnService", services);
        list("DependOnGroup", groups);
        num("Type", c.type);
        if (write_start) num("Start", c.start);
        num("ErrorControl", c.error);
    }
    switch (level) {
    case 1: str("Description", c.description); break;
    case 2: {
        std::vector<DWORD> b = { c.fail_reset, !c.fail_reboot.empty(), !c.fail_command.empty(), 0, 20 /* where the actions begin */ };
        for (const sc_action &a : actions_of(c)) { b.push_back(a.type); b.push_back(a.delay); b[3]++; }
        if (b[3]) put("FailureActions", 3 /* REG_BINARY */, b.data(), b.size() * 4);
        else del("FailureActions");
        str("RebootMessage", c.fail_reboot);
        str("FailureCommand", c.fail_command);
        break;
    }
    case 3: num("DelayedAutostart", c.delayed); break;
    case 4: num("FailureActionsOnNonCrashFailures", c.failflag); break;
    case 5: num("ServiceSidType", c.sidtype); break;
    case 6: list("RequiredPrivileges", dep_list(c.privileges)); break;
    case 7: num("PreshutdownTimeout", c.preshutdown); break;
    case 9: if (c.node >= 0) num("PreferredNode", (DWORD)c.node); else del("PreferredNode"); break;
    case 12: num("LaunchProtected", c.prot); break;
    }
    close(k);
    return err;
}
void registry_delete(const std::string &name)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    RegDeleteTreeW_t del = SVC_ADV("RegDeleteTreeW", RegDeleteTreeW_t);
    if (!del) return;
    tt::U16 path(("SYSTEM\\CurrentControlSet\\Services\\" + name).c_str());
    if (!path.c_str()) return;
    del(HKLM, path.c_str());
}
/* SCM-7 (Win11 26100, RUN24 HB 2): overlay live registry values (ImagePath, Type, ErrorControl, ObjectName, and optionally
 * Start for QueryServiceConfig) from HKLM\SYSTEM\CurrentControlSet\Services\<name>. DisplayName stays from .conf.
 * Sets *key_missing = true if the service's registry key was deleted. */
bool registry_overlay(const std::string &name, config &c, DWORD *reg_start, bool *key_missing)
{
    if (key_missing) *key_missing = false;
    tt_reg_system reg_sys_;
    auto ropen = SVC_ADV("RegOpenKeyExW", LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *));
    auto rqv = SVC_ADV("RegQueryValueExW", LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *));
    auto rclose = SVC_ADV("RegCloseKey", RegCloseKey_t);
    if (!ropen || !rqv || !rclose) return false;
    tt::U16 path(("SYSTEM\\CurrentControlSet\\Services\\" + name).c_str());
    if (!path.c_str()) return false;
    HANDLE k = nullptr;
    LONG rc = ropen(HKLM, path.c_str(), 0, 0x20019 /* KEY_READ */, &k);
    if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) {
        if (key_missing) *key_missing = true;
        return false;
    }
    if (rc || !k) return false;
    auto read_str = [&](const WCHAR *vn, std::string &dst, bool clear_if_absent) {
        DWORD ty = 0, cb = 0;
        LONG r = rqv(k, vn, nullptr, &ty, nullptr, &cb);
        if (r == ERROR_FILE_NOT_FOUND) { if (clear_if_absent) dst.clear(); return; }
        if (r || (ty != 1 && ty != 2)) return;
        size_t wlen = (size_t)cb / 2 + 2;
        if (wlen > SIZE_MAX / sizeof(WCHAR)) return;
        tt::Malloc<WCHAR> w((WCHAR *)calloc(wlen, sizeof(WCHAR)));
        if (!w) return;
        if (!rqv(k, vn, nullptr, &ty, (BYTE *)w.get(), &cb)) dst = w8(w.get());
    };
    auto read_dw = [&](const WCHAR *vn, DWORD &dst) {
        DWORD ty = 0, v = 0, cb = 4;
        if (!rqv(k, vn, nullptr, &ty, (BYTE *)&v, &cb) && ty == 4 && cb == 4) dst = v;
    };
    read_str((const WCHAR *)u"ImagePath", c.binary, true);
    read_str((const WCHAR *)u"ObjectName", c.account, false);
    read_dw((const WCHAR *)u"Type", c.type);
    read_dw((const WCHAR *)u"ErrorControl", c.error);
    if (reg_start) read_dw((const WCHAR *)u"Start", *reg_start);
    rclose(k);
    return true;
}
/* %NAME% in a stored command line, as services.exe expands it: with the system's environment, never the caller's (who may start
 * a service would choose its program, review 162 M4), and of a 64-bit program for a 32-bit caller too. What is not here is one of
 * HKLM's variables; the value of a REG_EXPAND_SZ one is expanded with the REG_SZ ones of its key first, as a process does at its
 * start (process.cpp tt_registry_environment). An unknown name stays as it is written */
std::string system_expand(const std::string &in, bool nested = false)
{
    static const struct { const char *name, *value; } fixed[] = {   /* (process_env.cpp gives programs the same) */
        { "SystemRoot", "C:\\windows" }, { "windir", "C:\\windows" }, { "SystemDrive", "C:" }, { "ComSpec", "C:\\windows\\system32\\cmd.exe" },
        { "ProgramFiles", "C:\\Program Files" }, { "ProgramW6432", "C:\\Program Files" }, { "ProgramFiles(x86)", "C:\\Program Files (x86)" },
        { "CommonProgramFiles", "C:\\Program Files\\Common Files" }, { "CommonProgramW6432", "C:\\Program Files\\Common Files" },
        { "CommonProgramFiles(x86)", "C:\\Program Files (x86)\\Common Files" }, { "ProgramData", "C:\\ProgramData" },
        { "ALLUSERSPROFILE", "C:\\ProgramData" }, { "PUBLIC", "C:\\users\\Public" }, { "TEMP", "C:\\windows\\TEMP" }, { "TMP", "C:\\windows\\TEMP" },
    };
    std::string out;
    for (size_t i = 0; i < in.size();) {
        const size_t e = in[i] == '%' ? in.find('%', i + 1) : std::string::npos;
        if (e == std::string::npos || e == i + 1) { out += in[i++]; continue; }
        const std::string n = in.substr(i + 1, e - i - 1);
        const char *known = nullptr;
        for (auto &f : fixed) if (!strcasecmp(f.name, n.c_str())) known = f.value;
        std::vector<WCHAR> v;
        DWORD type = 0;
        if (nested || !known) {
            tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
            v.resize(32768);   /* (the longest there is) */
            DWORD cb = (DWORD)(v.size() * sizeof(WCHAR));
            auto get = SVC_ADV("RegGetValueW", LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *));
            tt::U16 wn(n.c_str());
            if (!get || !wn.c_str() || get(HKLM, (const WCHAR *)u"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", wn.c_str(),
                            nested ? 0x10000002 : 0x10000006 /* RRF_NOEXPAND, REG_SZ, REG_EXPAND_SZ */, &type, v.data(), &cb)) type = 0;
        }
        if (type) out += type == 2 /* REG_EXPAND_SZ */ ? system_expand(w8(v.data()), true) : w8(v.data());
        else out += known ? known : in.substr(i, e - i + 1);
        i = e + 1;
    }
    return out;
}
/* Stores c (and the registry's copy, registry_write's level) or changes nothing; old: what is stored now, NULL for a
 * new service. 0 or the Windows error: a full disk is ERROR_DISK_FULL (bug: not looked at, CreateService succeeded and
 * the next program found no service). The file is written whole under another name first, so when the registry fails the
 * stored one still stands, and the last step, the rename, needs no space. Under db_lock. */
DWORD store_config(const config &c, const config *old, DWORD level, bool write_start = true)
{
    std::string p = conf_path(c.name), tmp = p + ".new";
    if (DWORD e = write_atomic(tmp, config_text(c), true)) return e;
    bool made = false;
    DWORD e = registry_write(c, level, &made, write_start);
    if (!e && rename(tmp.c_str(), p.c_str())) e = tt_errno_to_win(errno);
    if (!e) { (void)tt_sync_parent_dir(p.c_str()); return 0; }
    unlink(tmp.c_str());
    if (old) registry_write(*old, level, nullptr, write_start);
    else if (made) registry_delete(c.name);
    return e;
}

/* ---- handles ---- */
/* builtin: its index, -1: an installed service, SCM_HANDLE: the SCM's own handle; access: the rights granted at open
 * (service_grant); known: the services NotifyServiceStatusChange last saw installed
 * (scm_seen: there was a first look) */
constexpr int SCM_HANDLE = -2;
struct svc_handle { std::string name; int builtin; DWORD access; DWORD last_notify_state = 0; int firing = 0; std::map<std::string, std::string> known = {}; bool scm_seen = false; };
pthread_mutex_t g_svc_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_svc_fire_cv = PTHREAD_COND_INITIALIZER;
std::map<std::string, int> g_open_refs;
void cancel_svc_watches_locked(svc_handle *sh);
void kick_watches(void);   /* something NotifyServiceStatusChange reports may have changed in this process */
/* Which services some program has a handle to: each process holds the byte at the name's place in <prefix>/services/handles.lock
 * shared while it has one, so that a program that ends without CloseServiceHandle counts no longer */
int open_handles_lock(void) { return in_dir([] { return tt_open_eintr((dir() + "/handles.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600); }); }
off_t handles_at(const std::string &key) { return (off_t)(tt_fnv1a_64(key.data(), key.size()) >> 2); }
int handles_fd(void) { static const int fd = open_handles_lock(); return fd; }
/* a new handle to `name`; false: the service has just been removed */
bool hold_service(const std::string &name)
{
    std::string key = lower(name);
    const std::string cpath = conf_path(name);
    const off_t hat = handles_at(key);
    tt::SysvScopedLock lk(g_svc_lock);
    auto it = g_open_refs.find(key);
    const int n = (it != g_open_refs.end()) ? it->second : 0;
    const bool busy = !n && !tt_byte_lock(handles_fd(), hat, F_RDLCK) && (errno == EAGAIN || errno == EACCES);
    if (!n && (busy || access(cpath.c_str(), F_OK))) {
        if (!busy) tt_byte_lock(handles_fd(), hat, F_UNLCK);
        if (it != g_open_refs.end()) g_open_refs.erase(it);
        return false;
    }
    if (it != g_open_refs.end()) {
        it->second++;
        return true;
    }
    if (!tt::try_alloc_probe(sizeof(decltype(g_open_refs)::value_type) + 64u)) {
        if (!n && !busy) tt_byte_lock(handles_fd(), hat, F_UNLCK);
        return false;
    }
    g_open_refs.emplace(std::move(key), 1);
    return true;
}
/* DeleteService marks a service; it leaves the database once all handles to it are closed and it does not run (DeleteService's
 * page). Looked at when a handle is closed, when it reports SERVICE_STOPPED, when somebody asks for it and at the session's end.
 * Under db_lock. False: not yet */
bool finish_delete(const config &c)
{
    const std::string key = lower(c.name);
    if (read_status(key).state != SVC_STOPPED) return false;
    const int fd = open_handles_lock();
    if (fd >= 0 && !tt_byte_lock(fd, handles_at(key), F_WRLCK) && (errno == EAGAIN || errno == EACCES)) { close(fd); return false; }
    remove_socket(c.name, raw_status(c.name));
    for (const std::string &p : { conf_path(c.name), state_path(c.name), args_path(c.name) }) unlink(p.c_str());
    registry_delete(c.name);
    if (fd >= 0) close(fd);
    return true;
}
/* the same for a service that is perhaps marked; true: it is gone */
bool finish_marked(const std::string &name)
{
    config c;
    if (!load_config(name, c) || !c.deleted) return false;
    db_lock lk;
    config now;   /* (not c: its mark can be that of a service that somebody else has removed and created again meanwhile) */
    return lk.ok && load_config(name, now) && now.deleted && finish_delete(now);
}
void destroy_svc(void *p)
{
    svc_handle *sh = (svc_handle *)p;
    if (!sh) return;
    std::string last;
    bool still_firing = false;
    {
        tt::SysvScopedLock lk(g_svc_lock);
        cancel_svc_watches_locked(sh);
        while (sh->firing > 0 && !tt_process_only_exiter())
            tt_cond_wait_look(&g_svc_fire_cv, &g_svc_lock);
        still_firing = (sh->firing > 0);
        if (sh->builtin == -1) {
            std::string key = lower(sh->name);
            auto it = g_open_refs.find(key);
            if (it != g_open_refs.end()) {
                if (--it->second <= 0) {
                    g_open_refs.erase(it);
                    tt_byte_lock(handles_fd(), handles_at(key), F_UNLCK);
                    last = sh->name;
                }
            }
        }
    }
    if (!last.empty()) finish_marked(last);
    if (!still_firing) delete sh;
}
HANDLE new_handle(int kind, void *data, void (*destroy)(void *))
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { destroy(data); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }   /* (as the release below would) */
    o->u.custom.kind = kind; o->u.custom.destroy = destroy; o->u.custom.data = data;
    HANDLE h = tt_handle_alloc(o);   /* handle table full: destroy(data) runs (destroy_svc drops g_open_refs) */
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
    return h;
}
bool is_scm(HANDLE h, DWORD *rights = nullptr)
{
    DWORD r = 0;
    tt::Ref o = rights ? tt_ref_rights(h, TT_OBJ_CUSTOM, &r) : tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != TT_CK_SCM || o->u.custom.destroy != destroy_svc) return false;
    if (rights) *rights = r;
    return true;
}
/* copies the handle's data: the object may go away while we work */
bool service_of(HANDLE h, svc_handle &out)
{
    tt::Ref r = tt::handle(h, TT_OBJ_CUSTOM);
    if (!r || r->u.custom.kind != TT_CK_SERVICE || r->u.custom.destroy != destroy_svc || !r->u.custom.data) return false;
    out = *(svc_handle *)r->u.custom.data;
    return true;
}

/* one view over both kinds */
struct view : config { status st; bool shared = false; };   /* shared: a running standard service of its group's shared svchost (status_pid) */
config builtin_config(int i)
{
    const std_svc &b = builtins[i];
    config c;
    c.name = b.name; c.display = b.display; c.binary = b.binary;
    c.account = is_driver_type(b.type) ? "" : builtin_account(b);
    c.description = b.description ? b.description : b.display;
    if (b.group) c.group = b.group;
    c.type = b.type; c.start = b.start; c.error = 1;
    return c;
}
/* what ChangeServiceConfig2 stored for a standard service (.std), over what Windows ships */
void builtin_changes(config &c)
{
    config s;
    if (!load_config(c.name, s)) return;
    s.name = c.name; s.display = c.display; s.binary = c.binary; s.account = c.account; s.group = c.group; s.type = c.type; s.start = c.start; s.error = c.error;
    c = s;
}
bool view_of(const svc_handle &h, view &v)
{
    if (h.builtin >= 0) {
        const std_svc &b = builtins[h.builtin];
        static_cast<config &>(v) = builtin_config(h.builtin);
        v.st = status{};
        v.st.type = b.type;
        bool run = b.running;
        DWORD run_pid = 0;
        if (!run && !b.host) {
            status rs = read_status(b.name);
            if (rs.state == SVC_RUNNING) { run = true; run_pid = rs.pid; }
            else if (__atomic_load_n(&builtin_started[h.builtin], __ATOMIC_ACQUIRE)) run = true;
        }
        v.st.state = run ? SVC_RUNNING : SVC_STOPPED; v.st.controls = run ? b.controls : 0;
        v.shared = run && (b.type & 0x20u) != 0;
        if (run && !v.shared && !is_driver_type(b.type) && !b.host) v.st.pid = run_pid ? run_pid : host_pid(-1, true);
        if (b.host) { status real = read_status(b.name); if (real.state != SVC_STOPPED) { v.st = real; v.st.type = b.type; v.shared = false; } }
        /* svchost split (Windows 10 1703+): a running shared service has its own svchost and reports
         * OWN | SHARE (Windows 26100 EventLog: 0x30, oracle p13.scm.evlog_status); the rpcss and DcomLaunch
         * groups are never split (RpcSs reports 0x20) */
        if (v.st.state != SVC_STOPPED && v.st.type == 0x20 && !strstr(b.binary, "-k rpcss") && !strstr(b.binary, "-k DcomLaunch") && !strstr(b.binary, "lsass.exe"))
            v.st.type = 0x30;
        return true;
    }
    static_cast<config &>(v) = config{};
    if (h.builtin != -1 || !load_config(h.name, v)) return false;
    if (v.account.empty() && !is_driver_type(v.type)) v.account = "LocalSystem";
    v.st = read_status(v.name);
    v.st.type = v.type;
    return true;
}
/* SERVICE_STATUS_PROCESS.dwProcessId */
DWORD status_pid(const view &v) { return v.st.state == SVC_STOPPED ? 0 : tt_win_id(v.shared ? shared_host_pid(v.binary.c_str(), true) : v.st.pid); }
void fill_status(const status &s, DWORD *out)   /* SERVICE_STATUS */
{
    out[0] = s.type; out[1] = s.state; out[2] = s.controls; out[3] = s.exit; out[4] = s.specific; out[5] = s.checkpoint; out[6] = s.wait;
}

/* ---- rights (review 162), as Windows: a service handle has the rights its open asked for, granted by the service's
 * security descriptor (SetServiceObjectSecurity's, else Windows' default for a service: SYSTEM and Administrators
 * everything; interactive users and services query, interrogate and user-defined controls); the SCM grants
 * administrators everything, others connect, enumerate, query the lock status and read its security. Only an
 * unelevated, restricted or low-IL token (tt_caller_rights; TITANIA_UAC=1) is ever refused by the defaults. COM's activation of a LocalService starts the
 * service as RPCSS would (tt_scm_system). */
constexpr char DEFAULT_SVC_SD[] = "O:SYG:SYD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
constexpr DWORD SVC_ALL = 0xF01FF, SCM_ALL = 0xF003F, MAX_ALLOWED = 0x02000000;
const DWORD svc_mapping[4] = { 0x2008D, 0x20002, 0x20170, SVC_ALL };   /* GENERIC_MAPPING: read, write, execute, all */
DWORD map_svc(DWORD a)
{
    for (int i = 0; i < 4; i++) if (a & (0x80000000u >> i)) a |= svc_mapping[i];
    return a & ~0xF0000000u;
}
std::string to_hex(const BYTE *p, size_t n)
{
    static const char hex[] = "0123456789abcdef";
    std::string r;
    for (size_t i = 0; i < n; i++) { r += hex[p[i] >> 4]; r += hex[p[i] & 15]; }
    return r;
}
std::vector<BYTE> from_hex(const std::string &h)
{
    std::vector<BYTE> r;
    if (h.size() & 1) return r;
    for (size_t i = 0; i < h.size(); i += 2) r.push_back((BYTE)strtoul(h.substr(i, 2).c_str(), nullptr, 16));
    return r;
}
std::vector<BYTE> sddl_bytes(const char *sddl)
{
    std::vector<BYTE> sd;
    void *p = nullptr; ULONG n = 0;
    if (SVC_ADV("ConvertStringSecurityDescriptorToSecurityDescriptorA", BOOL (WINAPI *)(const char *, DWORD, void **, ULONG *))(sddl, 1, &p, &n) && p) {
        sd.assign((BYTE *)p, (BYTE *)p + n);
        tt_LocalFree(p);
    }
    return sd;
}
/* a small file's text without trailing blanks ("" if absent) */
std::string read_text(const std::string &path)
{
    std::string h;
    if (FILE *f = fopen_regular_ro(path.c_str())) { char b[1024]; size_t n; while ((n = fread(b, 1, sizeof b, f)) > 0) h.append(b, n); fclose(f); }
    while (!h.empty() && (h.back() == '\n' || h.back() == ' ')) h.pop_back();
    return h;
}
/* the service's security descriptor, self-relative: the stored one, else the default */
std::vector<BYTE> service_sd(const svc_handle &h, bool use_stored = true)
{
    std::vector<BYTE> sd;
    config c;
    if (use_stored && h.builtin < 0 && load_config(h.name, c)) sd = from_hex(c.sd);
    else if (use_stored && h.builtin >= 0) sd = from_hex(read_text(sd_path(builtins[h.builtin].name)));
    return sd.empty() ? sddl_bytes(DEFAULT_SVC_SD) : sd;
}
} // namespace
__thread bool tt_scm_system;   /* orpc.cpp: the SCM acts for RPCSS (a LocalService COM server's start) */
extern int tt_caller_rights(void);              /* security.cpp */
namespace {
/* AccessCheck of the caller's token against `sd` (then `fallback`, a descriptor AccessCheck cannot use: no owner, as
 * an older Titania stored it); false: ERROR_ACCESS_DENIED (or AccessCheck's error: ERROR_PRIVILEGE_NOT_HELD) */
bool caller_access(std::vector<BYTE> sd, const std::vector<BYTE> *fallback, const DWORD *mapping, DWORD desired, DWORD *granted)
{
    DWORD got = 0;
    DWORD err = sd.empty() ? 1338u : tt_access_check_host(sd.data(), desired, mapping, &got);
    if (err == 1338u /* ERROR_INVALID_SECURITY_DESCR */ && fallback && !fallback->empty())
        err = tt_access_check_host(fallback->data(), desired, mapping, &got);
    if (err) { tt_set_last_error(err == 1314u ? 1314u : ERROR_ACCESS_DENIED); return false; }
    *granted = got;
    return true;
}
/* ACCESS_SYSTEM_SECURITY (the SACL) is granted only with SeSecurityPrivilege enabled, else the open fails with
 * ERROR_PRIVILEGE_NOT_HELD, as AccessCheck does on Windows; MAXIMUM_ALLOWED never includes it */
constexpr DWORD SYS_SEC = 0x01000000;
bool sys_sec_ok(DWORD desired)
{
    if (!(desired & SYS_SEC) || tt_privilege_enabled(8 /* SeSecurityPrivilege */)) return true;
    tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
    return false;
}
/* the rights to grant for `desired`; false (ERROR_ACCESS_DENIED) when the descriptor does not grant them all.
 * Only a full administrator's token (tt_caller_rights: elevated, not restricted or filtered, High IL; the thread's
 * when it impersonates) skips the check of a default descriptor (M1: not tt_elevated, the process's) */
/* a right the object type does not define is in no ACE: AccessCheck refuses it, even an administrator's
 * (Windows 26100: OpenService(EventLog, 0x00800000) is ERROR_ACCESS_DENIED, oracle p13.scm.svc_bad_access) */
bool rights_defined(DWORD desired, DWORD all)
{
    if (!(desired & ~(all | 0x00100000u /* SYNCHRONIZE */ | MAX_ALLOWED | SYS_SEC))) return true;
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return false;
}
bool service_grant(const svc_handle &h, DWORD desired, DWORD *granted)
{
    desired = map_svc(desired);
    if (!rights_defined(desired, SVC_ALL)) return false;
    desired &= SVC_ALL | MAX_ALLOWED | SYS_SEC;
    if (!desired) { tt_set_last_error(ERROR_ACCESS_DENIED); return false; }
    if (!sys_sec_ok(desired)) return false;
    bool stored = false;
    if (h.builtin < 0) { config c; stored = load_config(h.name, c) && !c.sd.empty(); }
    else stored = !read_text(sd_path(builtins[h.builtin].name)).empty();
    if (tt_scm_system || (!stored && tt_caller_rights() == 2)) { *granted = (desired & MAX_ALLOWED ? SVC_ALL : desired & SVC_ALL) | (desired & SYS_SEC); return true; }
    std::vector<BYTE> dflt = stored ? service_sd(h, false) : std::vector<BYTE>();
    return caller_access(service_sd(h), stored ? &dflt : nullptr, svc_mapping, desired, granted);
}
bool service_has(const svc_handle &h, DWORD right) { if (h.access & right) return true; tt_set_last_error(ERROR_ACCESS_DENIED); return false; }
} // namespace

/* ---- SCM: opening, creating, deleting ---- */
/* the SCM's descriptor: Windows' default (AU connect; IU and SU connect, enumerate, query the lock status, read
 * it; SYSTEM also modify the boot configuration; Administrators all), or the one SetServiceObjectSecurity stored
 * (`sc sdset scmanager`: <prefix>/services/scm.sd, self-relative in hex) */
static const char SCM_SD[] = "O:SYG:SYD:(A;;CC;;;AU)(A;;CCLCRPRC;;;IU)(A;;CCLCRPRC;;;SU)(A;;CCLCRPWPRC;;;SY)(A;;KA;;;BA)";
static const DWORD scm_mapping[4] = { 0x20014, 0x20022 /* CREATE_SERVICE | MODIFY_BOOT_CONFIG */, 0x20009, SCM_ALL };
static std::string scm_sd_path(void) { return dir() + "/scm.sd"; }
static std::vector<BYTE> scm_stored_sd(void) { return from_hex(read_text(scm_sd_path())); }
static std::vector<BYTE> scm_sd(void) { std::vector<BYTE> s = scm_stored_sd(); return s.empty() ? sddl_bytes(SCM_SD) : s; }
/* the SCM handle keeps its granted rights (SC_MANAGER_CONNECT always; generic rights mapped): the descriptor's
 * AccessCheck for the caller's token; a full administrator (tt_caller_rights) skips the default one's */
static HANDLE open_scm(DWORD access)
{
    for (int i = 0; i < 4; i++) if (access & (0x80000000u >> i)) access |= scm_mapping[i];
    access = (access & ~0xF0000000u) | 1 /* SC_MANAGER_CONNECT */;
    if (!rights_defined(access, SCM_ALL) || !sys_sec_ok(access)) return NULL;
    DWORD granted = 0;
    std::vector<BYTE> stored = scm_stored_sd();
    if (tt_scm_system || (stored.empty() && tt_caller_rights() == 2))
        granted = (access & SCM_ALL) | (access & MAX_ALLOWED ? SCM_ALL : 0) | (access & SYS_SEC);
    else if (!caller_access(stored.empty() ? sddl_bytes(SCM_SD) : stored, nullptr, scm_mapping, access & (0x00FFFFFF | MAX_ALLOWED | SYS_SEC), &granted)) {
        TT_TRACE("OpenSCManager(%#x): access denied\n", access);
        return NULL;
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    svc_handle *sh = new (std::nothrow) svc_handle{ "", SCM_HANDLE, granted };
    if (!sh) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    o->u.custom.kind = TT_CK_SCM; o->u.custom.destroy = destroy_svc; o->u.custom.data = sh;
    HANDLE h = tt_handle_alloc_access(o, granted);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
    else tt_set_last_error(ERROR_SUCCESS);
    return h;
}
static bool scm_target_ok(const std::string &machine, const std::string &db, bool db_nonnull)
{
    if (!machine.empty()) {
        std::string m = machine;
        if (m.size() >= 2 && m[0] == '\\' && m[1] == '\\') m.erase(0, 2);
        std::string local = tt_fp::computer_name();
        if (m != "." && strcasecmp(m.c_str(), "localhost") && strcasecmp(m.c_str(), local.c_str())) {
            tt_set_last_error(1722 /* RPC_S_SERVER_UNAVAILABLE */);
            return false;
        }
    }
    if (db_nonnull) {
        if (!strcasecmp(db.c_str(), "ServicesFailed")) {
            tt_set_last_error(1065 /* ERROR_DATABASE_DOES_NOT_EXIST */);
            return false;
        }
        if (strcasecmp(db.c_str(), "ServicesActive")) {
            tt_set_last_error(123 /* ERROR_INVALID_NAME */);
            return false;
        }
    }
    return true;
}
static WINAPI HANDLE tt_OpenSCManagerW(const WCHAR *machine, const WCHAR *db, DWORD access)
{
    std::string m, d;
    if (!probe_w8(machine, m) || !probe_w8(db, d)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return NULL; }
    if (!scm_target_ok(m, d, db != nullptr)) return NULL;
    return open_scm(access);
}
static WINAPI HANDLE tt_OpenSCManagerA(const char *machine, const char *db, DWORD access)
{
    std::string m, d;
    if (!probe_a8(machine, m) || !probe_a8(db, d)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return NULL; }
    if (!scm_target_ok(m, d, db != nullptr)) return NULL;
    return open_scm(access);
}
static HANDLE open_service(HANDLE scm, const std::string &name, DWORD access)
{
    if (!is_scm(scm)) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    if (!valid_svc_filename(name)) { tt_set_last_error(ERROR_INVALID_NAME_); return NULL; }
    int b = find_builtin(name);
    config c;
    if (b < 0 && (!load_config(name, c) || (c.deleted && finish_marked(name)))) { TT_TRACE("OpenService(%s): no such service\n", name.c_str()); tt_set_last_error(ERROR_SERVICE_DOES_NOT_EXIST); return NULL; }
    svc_handle h{ b >= 0 ? builtins[b].name : c.name, b, 0 };
    if (!service_grant(h, access, &h.access)) { TT_TRACE("OpenService(%s, %#x): access denied\n", name.c_str(), access); return NULL; }
    svc_handle *sh = new (std::nothrow) svc_handle(h);
    if (!sh) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    if (h.builtin < 0 && !hold_service(h.name)) { delete sh; tt_set_last_error(ERROR_SERVICE_DOES_NOT_EXIST); return NULL; }
    HANDLE out = new_handle(TT_CK_SERVICE, sh, destroy_svc);
    if (out) tt_set_last_error(ERROR_SUCCESS);
    return out;
}
static WINAPI HANDLE tt_OpenServiceW(HANDLE scm, const WCHAR *name, DWORD access)
{
    if (!is_scm(scm)) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    std::string n;
    if (!probe_w8(name, n, false)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return NULL; }
    return open_service(scm, n, access);
}
static WINAPI HANDLE tt_OpenServiceA(HANDLE scm, const char *name, DWORD access)
{
    if (!is_scm(scm)) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    std::string n;
    if (!probe_a8(name, n, false)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return NULL; }
    return open_service(scm, n, access);
}
/* deps lead back to the service `name` (directly or through other services' dependencies) */
static bool deps_reach(const std::string &deps, const std::string &name, std::set<std::string> &seen)
{
    for (const std::string &d : dep_list(deps)) {
        if (d[0] == '+') continue;
        if (!strcasecmp(d.c_str(), name.c_str())) return true;
        config c;
        if (seen.insert(lower(d)).second && load_config(d, c) && deps_reach(c.deps, name, seen)) return true;
    }
    return false;
}
/* ERROR_CIRCULAR_DEPENDENCY, as Windows' CreateService and ChangeServiceConfig (bug: accepted; a cycle no SCM can start) */
static bool deps_circular(const std::string &deps, const std::string &name)
{
    std::set<std::string> seen;
    if (!deps_reach(deps, name, seen)) return false;
    tt_set_last_error(1059 /* ERROR_CIRCULAR_DEPENDENCY */);
    return true;
}
/* the display name is another service's name: ERROR_DUPLICATE_SERVICE_NAME; two equal display names are fine (Windows 26100
 * run 9, sweep130 q1440.service.CreateServiceW.display_name_*; for ChangeServiceConfig only the second is recorded) */
static std::vector<std::string> installed(void);
static bool display_taken(const config &c)
{
    auto same = [&](const std::string &name) { return strcasecmp(name.c_str(), c.name.c_str()) && !strcasecmp(name.c_str(), c.display.c_str()); };
    bool taken = false;
    for (const std_svc &b : builtins) taken = taken || same(b.name);
    for (const std::string &n : taken ? std::vector<std::string>() : installed()) taken = taken || same(n);
    if (taken) tt_set_last_error(ERROR_DUPLICATE_SERVICE_NAME_);
    return taken;
}
static HANDLE create_service(HANDLE scm, config c, DWORD access)
{
    DWORD granted = 0;
    if (!is_scm(scm, &granted)) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    if (!(granted & 2 /* SC_MANAGER_CREATE_SERVICE */) || (!tt_scm_system && tt_caller_rights() != 2)) { tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; }   /* installing services needs a full administrator's token (M1: the caller's, also an impersonated one) */
    if (!valid_svc_filename(c.name)) {
        tt_set_last_error(ERROR_INVALID_NAME_);
        return NULL;
    }
    if (c.binary.empty() || !valid_service_type(c.type) || !valid_start_type(c.type, c.start) || !valid_error_control(c.error)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    if ((c.type & 0x100u /* SERVICE_INTERACTIVE_PROCESS */) && !c.account.empty() &&
        strcasecmp(c.account.c_str(), "LocalSystem") != 0 &&
        strcasecmp(c.account.c_str(), ".\\LocalSystem") != 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    if (is_driver_type(c.type)) {
        c.binary = canon_driver_path(c.binary);
        if (c.binary.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    }
    if (c.display.empty()) c.display = c.name;
    DWORD a = map_svc(access);   /* the creator gets what it asked for (an administrator: the default descriptor grants all) */
    std::unique_ptr<svc_handle> sh(new (std::nothrow) svc_handle{ c.name, -1, a & MAX_ALLOWED ? SVC_ALL : a & SVC_ALL });
    if (!sh) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    {   /* from the look for an older one to the stored one: exactly one of two callers gets the name (bug: both did) */
        db_lock lk;
        if (!lk.ok) return NULL;
        config old;
        if (find_builtin(c.name) >= 0 || (load_config(c.name, old) && !old.deleted)) { tt_set_last_error(ERROR_SERVICE_EXISTS); return NULL; }
        if (old.deleted && !finish_delete(old)) { tt_set_last_error(ERROR_SERVICE_MARKED_FOR_DELETE); return NULL; }
        if (display_taken(c) || deps_circular(c.deps, c.name)) return NULL;
        status init_st; init_st.type = c.type;
        DWORD err = write_status(c.name, init_st);
        if (!err) err = store_config(c, nullptr, 0);
        if (err) { unlink(state_path(c.name).c_str()); tt_set_last_error(err); return NULL; }
        hold_service(c.name);   /* (nobody removes a service now: db_lock) */
    }
    TT_TRACE("CreateService(%s): %s (type %#x, start %u)\n", c.name.c_str(), c.binary.c_str(), c.type, c.start);
    return new_handle(TT_CK_SERVICE, sh.release(), destroy_svc);
}
static WINAPI HANDLE tt_CreateServiceW(HANDLE scm, const WCHAR *n, const WCHAR *d, DWORD a, DWORD t, DWORD s, DWORD e, const WCHAR *p, const WCHAR *g, DWORD *tag, const WCHAR *dep, const WCHAR *u, const WCHAR *pw)
{
    (void)pw;
    if (!is_scm(scm)) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    if (tag && !tt_mem_writable(tag, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return NULL; }
    config c;
    if (!probe_w8(n, c.name, false) || !probe_w8(p, c.binary, false) || !probe_w8(d, c.display) ||
        !probe_w8(g, c.group) || !probe_multi_sz_w(dep, c.deps) || !probe_w8(u, c.account)) {
        tt_set_last_error(ERROR_INVALID_ADDRESS_);
        return NULL;
    }
    if (tag) *tag = 0;
    c.type = t; c.start = s; c.error = e;
    HANDLE h = create_service(scm, c, a);
    if (h) tt_set_last_error(0);   /* run9/sweep130 q1440.service.CreateServiceW.*; CreateServiceA is not recorded */
    return h;
}
static WINAPI HANDLE tt_CreateServiceA(HANDLE scm, const char *n, const char *d, DWORD a, DWORD t, DWORD s, DWORD e, const char *p, const char *g, DWORD *tag, const char *dep, const char *u, const char *pw)
{
    (void)pw;
    if (!is_scm(scm)) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    if (tag && !tt_mem_writable(tag, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return NULL; }
    config c;
    if (!probe_a8(n, c.name, false) || !probe_a8(p, c.binary, false) || !probe_a8(d, c.display) ||
        !probe_a8(g, c.group) || !probe_multi_sz_a(dep, c.deps) || !probe_a8(u, c.account)) {
        tt_set_last_error(ERROR_INVALID_ADDRESS_);
        return NULL;
    }
    if (tag) *tag = 0;
    c.type = t; c.start = s; c.error = e;
    return create_service(scm, c, a);
}
static WINAPI BOOL tt_DeleteService(HANDLE h)
{
    svc_handle s;
    if (!service_of(h, s)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!service_has(s, 0x10000 /* DELETE */)) return FALSE;
    if (s.builtin >= 0) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    {
        db_lock lk;
        if (!lk.ok) return FALSE;
        config c;
        if (!load_config(s.name, c) || c.deleted) { tt_set_last_error(ERROR_SERVICE_MARKED_FOR_DELETE); return FALSE; }
        const int fd = open_reg_eintr(conf_path(s.name).c_str(), O_WRONLY | O_APPEND);   /* (a line more: hardly ever needs room on a full disk) */
        const bool ok = fd >= 0 && tt_write_all_fd(fd, DELETED, sizeof DELETED - 1);
        const DWORD err = ok ? 0 : tt_errno_to_win(errno);
        if (fd >= 0) close(fd);
        if (!ok) { tt_set_last_error(err); return FALSE; }
    }
    kick_watches();   /* SERVICE_NOTIFY_DELETE_PENDING */
    return TRUE;
}
static WINAPI BOOL tt_CloseServiceHandle(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || (o->u.custom.kind != TT_CK_SCM && o->u.custom.kind != TT_CK_SERVICE) ||
        o->u.custom.destroy != destroy_svc || !tt_handle_close_if(h, o.get())) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return TRUE;
}

/* ---- queries ---- */
static WINAPI BOOL tt_QueryServiceStatus(HANDLE h, DWORD *st)
{
    svc_handle s; view v;
    if (!service_of(h, s) || !view_of(s, v)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!st || !tt_mem_writable(st, 28)) { tt_set_last_error(487 /* ERROR_INVALID_ADDRESS */); return FALSE; }
    if (!service_has(s, 4 /* SERVICE_QUERY_STATUS */)) { memset(st, 0, 28); return FALSE; }   /* Win11 RPC [out] zeroes SERVICE_STATUS */
    fill_status(v.st, st);
    return TRUE;
}
static WINAPI BOOL tt_QueryServiceStatusEx(HANDLE h, int level, BYTE *buf, DWORD size, DWORD *need)
{
    if (level != 0 /* SC_STATUS_PROCESS_INFO */) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    if (!need || !tt_mem_writable(need, sizeof *need)) { tt_set_last_error(487 /* ERROR_INVALID_ADDRESS (bug: a NULL size pointer was taken) */); return FALSE; }
    if (!buf || size < 36) { *need = 36; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    if (!tt_mem_writable(buf, 36)) { tt_set_last_error(487 /* ERROR_INVALID_ADDRESS */); return FALSE; }
    svc_handle s; view v;
    if (!service_of(h, s) || !view_of(s, v)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!service_has(s, 4 /* SERVICE_QUERY_STATUS */)) { *need = 0; return FALSE; }   /* Windows zeroes it */
    *need = 36;
    DWORD *st = (DWORD *)buf;
    fill_status(v.st, st);
    st[7] = status_pid(v); st[8] = 0;   /* dwProcessId, dwServiceFlags */
    return TRUE;
}
/* QUERY_SERVICE_CONFIG(A/W): fixed part, then the strings in the same buffer */
template <class C> static BOOL query_config(HANDLE h, BYTE *buf, DWORD size, DWORD *need)
{
    svc_handle s; view v;
    if (!service_of(h, s) || !view_of(s, v)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!service_has(s, 1 /* SERVICE_QUERY_CONFIG */)) return FALSE;
    if (s.builtin < 0) {
        bool key_missing = false;
        registry_overlay(v.name, v, &v.start, &key_missing);
        if (key_missing) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        if (v.account.empty() && !is_driver_type(v.type)) v.account = "LocalSystem";
    }
    if (!need || !tt_mem_writable(need, sizeof *need)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    std::string deps = v.deps; for (char &ch : deps) if (ch == ';') ch = '\0';
    /* ImagePath as services.exe expands it (Windows 26100, run 24, q1440.path.*: "path CHANGED", the registry's text stays) */
    std::string strs[5] = { is_driver_type(v.type) ? v.binary : system_expand(v.binary), v.group, deps, v.account, v.display };   /* dependencies: a double-NUL list */
    struct qsc { DWORD type, start, error; void *binary, *group; DWORD tag; void *deps, *account, *display; };
    size_t total = sizeof(qsc);
    std::vector<std::vector<C>> enc(5);
    for (int k = 0; k < 5; k++) {
        size_t a = 0, wchars = 0;   /* each part of a list on its own: UTF-16, or the ANSI code page for the A call */
        while (a <= strs[k].size()) { size_t e = strs[k].find('\0', a); std::string part = strs[k].substr(a, e == std::string::npos ? std::string::npos : e - a);
            if constexpr (sizeof(C) == 1) {
                std::string x;
                if (!ua_try(part, x)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                enc[k].insert(enc[k].end(), x.begin(), x.end());
                int wn = tt_utf8_to_utf16(part.c_str(), -1, nullptr, 0);
                wchars += (size_t)(wn > 0 ? wn : 1);
            } else {
                tt::U16 w(part.c_str());
                if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                for (const WCHAR *q = w.c_str(); *q; q++) enc[k].push_back((C)*q);
            }
            if (e == std::string::npos) break; enc[k].push_back(0); a = e + 1; }
        enc[k].push_back(0);
        if (k == 2) { enc[k].push_back(0); wchars++; }
        total += sizeof(C) == 1 ? std::max(wchars * 2, enc[k].size()) : enc[k].size() * 2;
    }
    if (size < total) { *need = (DWORD)total; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    if (!buf || !tt_mem_writable(buf, total)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    *need = (DWORD)total;
    memset(buf, 0, total);
    C *p = (C *)(buf + sizeof(qsc));
    C *ptrs[5];
    for (int k = 0; k < 5; k++) { ptrs[k] = p; memcpy(p, enc[k].data(), enc[k].size() * sizeof(C)); p += enc[k].size(); }
    qsc *q = (qsc *)buf;
    q->type = v.type; q->start = v.start; q->error = v.error;
    q->binary = ptrs[0]; q->group = ptrs[1]; q->tag = 0; q->deps = ptrs[2]; q->account = ptrs[3]; q->display = ptrs[4];
    return TRUE;
}
static WINAPI BOOL tt_QueryServiceConfigW(HANDLE h, BYTE *buf, DWORD size, DWORD *need) { return query_config<WCHAR>(h, buf, size, need); }
static WINAPI BOOL tt_QueryServiceConfigA(HANDLE h, BYTE *buf, DWORD size, DWORD *need) { return query_config<char>(h, buf, size, need); }
/* QueryServiceConfig2(A/W): the levels Windows knows (others ERROR_INVALID_LEVEL, checked first),
 * then a NULL size pointer (ERROR_INVALID_ADDRESS); the description's size counts its characters as
 * UTF-16 in the A call too, as Windows does; an empty description is a NULL pointer. */
static size_t utf16_len(const std::string &s)
{
    int n = tt_utf8_to_utf16(s.c_str(), -1, nullptr, 0);
    return (size_t)(n > 0 ? n : 1);
}
static void write_utf16_str(WCHAR *p, const std::string &s, size_t n)
{
    if (tt_utf8_to_utf16(s.c_str(), -1, p, (int)n) <= 0) p[0] = 0;
}
template <class C> static C *put_text(BYTE *&p, const std::string &s)
{
    C *r = (C *)p;
    if constexpr (sizeof(C) == 1) { memcpy(p, s.c_str(), s.size() + 1); p += s.size() + 1; }
    else { size_t n = utf16_len(s); write_utf16_str((WCHAR *)p, s, n); p += n * 2; }
    return r;
}
/* the real layouts (bug: their x64 alignment padding was left out, 36/20 bytes for 40/24, and the
 * upper half of lpsaActions was not written) */
struct failure_actions_ { DWORD reset; void *reboot, *command; DWORD count; void *actions; };
struct trigger_info_ { DWORD count; void *triggers; BYTE *reserved; };
struct guid_ { DWORD d[4]; };
struct trigger_ { DWORD type, action; guid_ *subtype; DWORD items; void *data; };
struct trigger_item_ { DWORD type, size; BYTE *data; };
/* SERVICE_TRIGGER_INFO as the configuration keeps it: every number a DWORD, each pointer replaced by what it points to.
 * 0 or the error */
static DWORD pack_triggers(const void *info, std::string *hex)
{
    trigger_info_ ti;
    memcpy(&ti, info, sizeof ti);
    std::vector<BYTE> b;
    auto append_bytes = [&](const void *p, size_t n) -> bool {
        if (!n) return true;
        size_t need = 0;
        if (!tt::checked_add(b.size(), n, &need) || !tt::try_vec_grow(b, need)) return false;
        const BYTE *bp = static_cast<const BYTE *>(p);
        b.insert(b.end(), bp, bp + n);
        return true;
    };
    auto num = [&](DWORD v) -> bool { return append_bytes(&v, 4); };
    if (ti.count && !ti.triggers) return ERROR_INVALID_PARAMETER;
    size_t tbytes = 0;
    if (ti.count && (!tt::checked_mul((size_t)ti.count, sizeof(trigger_), &tbytes) || !tt_mem_readable(ti.triggers, tbytes)))
        return 487 /* ERROR_INVALID_ADDRESS */;
    std::vector<trigger_> t;
    if (ti.count) {
        if (!tt::try_vec_grow(t, ti.count)) return ERROR_NOT_ENOUGH_MEMORY;
        t.resize(ti.count);
        memcpy(t.data(), ti.triggers, tbytes);
    }
    if (ti.count && !num(ti.count)) return ERROR_NOT_ENOUGH_MEMORY;
    for (const trigger_ &x : t) {
        if ((x.items && !x.data) || x.action < 1 || x.action > 2 /* SERVICE_TRIGGER_ACTION_SERVICE_START, _STOP */) return ERROR_INVALID_PARAMETER;
        guid_ g = {};
        if (x.subtype) { if (!tt_mem_readable(x.subtype, sizeof g)) return 487; memcpy(&g, x.subtype, sizeof g); }
        size_t ibytes = 0;
        if (x.items && (!tt::checked_mul((size_t)x.items, sizeof(trigger_item_), &ibytes) || !tt_mem_readable(x.data, ibytes)))
            return 487;
        std::vector<trigger_item_> it;
        if (x.items) {
            if (!tt::try_vec_grow(it, x.items)) return ERROR_NOT_ENOUGH_MEMORY;
            it.resize(x.items);
            memcpy(it.data(), x.data, ibytes);
        }
        if (!num(x.type) || !num(x.action) || !num(x.subtype != nullptr) ||
            !append_bytes(&g, sizeof g) || !num(x.items))
            return ERROR_NOT_ENOUGH_MEMORY;
        for (const trigger_item_ &i : it) {
            if (i.size && !i.data) return ERROR_INVALID_PARAMETER;
            if (i.size && !tt_mem_readable(i.data, i.size)) return 487;
            if (!num(i.type) || !num(i.size) || !append_bytes(i.data, i.size))
                return ERROR_NOT_ENOUGH_MEMORY;
        }
    }
    size_t hlen = 0;
    if (!tt::checked_mul(b.size(), (size_t)2, &hlen) || !tt::try_str_reserve(*hex, hlen))
        return ERROR_NOT_ENOUGH_MEMORY;
    static const char hx[] = "0123456789abcdef";
    hex->clear();
    for (BYTE v : b) { hex->push_back(hx[v >> 4]); hex->push_back(hx[v & 15]); }
    return 0;
}
/* the same as QueryServiceConfig2 returns it, with pointers into a buffer at `at` */
static std::vector<BYTE> unpack_triggers(const std::string &hex, BYTE *at)
{
    std::vector<BYTE> in = from_hex(hex), out(sizeof(trigger_info_));
    size_t pos = 0;
    bool ok = true;
    auto take = [&](void *to, size_t n) { ok = ok && in.size() - pos >= n; if (ok && n) { memcpy(to, in.data() + pos, n); pos += n; } };
    auto num = [&] { DWORD v = 0; take(&v, 4); return v; };
    auto room = [&](size_t n) -> size_t {
        size_t o = (out.size() + 7) & ~(size_t)7;
        size_t need = 0;
        if (!tt::checked_add(o, n, &need) || !tt::try_vec_grow(out, need)) { ok = false; return 0; }
        out.resize(need);
        return o;
    };
    if (in.empty()) return out;
    trigger_info_ ti = {};
    ti.count = num();
    size_t tbytes = 0;
    if (!ok || (size_t)ti.count > (in.size() - pos) / 32 || !tt::checked_mul((size_t)ti.count, sizeof(trigger_), &tbytes))
        return out;
    size_t ta = room(tbytes);
    if (!ok) { out.assign(sizeof(trigger_info_), 0); return out; }
    ti.triggers = at + ta;
    for (DWORD i = 0; ok && i < ti.count; i++) {
        trigger_ t = {};
        guid_ g = {};
        t.type = num(); t.action = num();
        bool sub = num() != 0;
        take(&g, sizeof g);
        t.items = num();
        size_t ibytes = 0;
        if (!ok || (size_t)t.items > (in.size() - pos) / 8 || !tt::checked_mul((size_t)t.items, sizeof(trigger_item_), &ibytes)) {
            ok = false; break;
        }
        if (sub) {
            size_t o = room(sizeof g);
            if (!ok) break;
            memcpy(out.data() + o, &g, sizeof g);
            t.subtype = (guid_ *)(at + o);
        }
        size_t ia = room(ibytes);
        if (!ok) break;
        if (t.items) t.data = at + ia;
        for (DWORD k = 0; ok && k < t.items; k++) {
            trigger_item_ it = {};
            it.type = num(); it.size = num();
            if (!ok || (size_t)it.size > in.size() - pos) { ok = false; break; }
            size_t o = room(it.size);
            if (!ok) break;
            it.data = at + o;
            take(out.data() + o, it.size);
            memcpy(out.data() + ia + k * sizeof it, &it, sizeof it);
        }
        memcpy(out.data() + ta + i * sizeof t, &t, sizeof t);
    }
    if (!ok) return std::vector<BYTE>(sizeof(trigger_info_));
    memcpy(out.data(), &ti, sizeof ti);
    return out;
}
template <class C> static BOOL query_config2(HANDLE h, DWORD level, BYTE *buf, DWORD size, DWORD *need)
{
    switch (level) {
    case 1: case 2: case 3: case 4: case 5: case 6: case 7: case 8: case 9: case 11: case 12: break;
    default: tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE;
    }
    svc_handle s; view v;
    if (!service_of(h, s) || !view_of(s, v)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!service_has(s, 1 /* SERVICE_QUERY_CONFIG */)) return FALSE;
    if (s.builtin < 0) {
        bool key_missing = false;
        registry_overlay(v.name, v, &v.start, &key_missing);
        if (key_missing) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        if (v.account.empty() && !is_driver_type(v.type)) v.account = "LocalSystem";
    }
    if (!need || !tt_mem_writable(need, sizeof *need)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    if (s.builtin >= 0) builtin_changes(v);
    if (level == 9 && v.node < 0 /* SERVICE_CONFIG_PREFERRED_NODE: unconfigured returns ERROR_INVALID_PARAMETER with *need = 0 on Win11 */) {
        *need = 0;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const size_t P = sizeof(void *);
    size_t total;
    std::string desc_s, reboot_s, cmd_s;
    std::vector<std::string> priv_s;
    auto prep_text = [](const std::string &t, std::string &out, size_t &bytes) -> bool {   /* 0: a NULL pointer */
        if (t.empty()) { out.clear(); bytes = 0; return true; }
        size_t utf16_bytes = utf16_len(t) * 2;
        if constexpr (sizeof(C) == 1) {
            if (!ua_try(t, out)) return false;
            bytes = std::max(utf16_bytes, out.size() + 1);
        } else {
            out = t;
            bytes = utf16_bytes;
        }
        return true;
    };
    std::vector<sc_action> acts = actions_of(v);
    switch (level) {
    case 1: {
        size_t tb = 0;
        if (!prep_text(v.description, desc_s, tb)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        total = P + tb;
        break;
    }                                                                                          /* SERVICE_DESCRIPTION */
    case 2: {                                                                                  /* SERVICE_FAILURE_ACTIONS */
        size_t rb = 0, cb = 0;
        if (!prep_text(v.fail_reboot, reboot_s, rb) || !prep_text(v.fail_command, cmd_s, cb)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        total = sizeof(failure_actions_) + acts.size() * sizeof(sc_action) + rb + cb;
        break;
    }
    case 3: case 4: case 5: case 7: case 9: case 12: total = 4; break;                         /* delayed auto-start, failure flag, SID type, preshutdown, preferred node, launch protected */
    case 11: total = 1; break;                                                                 /* runlevel (Windows 26100: classified.tsv wave_937.c:299) */
    case 6: {                                                                                  /* SERVICE_REQUIRED_PRIVILEGES_INFO: a double-NUL list */
        size_t wn = 1, an = 1; std::string p = v.privileges; size_t a = 0;
        while (a < p.size()) {
            size_t e = p.find(';', a); if (e == std::string::npos) e = p.size();
            if (e > a) {
                std::string seg = p.substr(a, e - a);
                wn += utf16_len(seg);
                if constexpr (sizeof(C) == 1) {
                    std::string aseg;
                    if (!ua_try(seg, aseg)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                    an += aseg.size() + 1;
                    priv_s.push_back(std::move(aseg));
                } else {
                    priv_s.push_back(std::move(seg));
                }
            }
            a = e + 1;
        }
        total = P + (sizeof(C) == 1 ? std::max(wn * 2, an) : wn * 2);
        break;
    }
    case 8: total = unpack_triggers(v.triggers, nullptr).size(); break;                        /* SERVICE_TRIGGER_INFO */
    default: tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE;
    }
    if (size < total) { *need = (DWORD)total; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    if (!buf || !tt_mem_writable(buf, total)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    if (level != 8) *need = (DWORD)total;   /* Win11 10.0.26100 leaves *need unchanged on level 8 success */
    BYTE *p = buf;
    switch (level) {
    case 1: { BYTE *q = buf + P; *(C **)buf = desc_s.empty() ? nullptr : put_text<C>(q, desc_s); break; }
    case 2: {
        failure_actions_ f = {};
        BYTE *q = buf + sizeof f;
        memset(buf, 0, total);
        f.reset = v.fail_reset; f.count = (DWORD)acts.size();
        if (!acts.empty()) { f.actions = q; memcpy(q, acts.data(), acts.size() * sizeof(sc_action)); q += acts.size() * sizeof(sc_action); }
        if (!reboot_s.empty()) f.reboot = put_text<C>(q, reboot_s);
        if (!cmd_s.empty()) f.command = put_text<C>(q, cmd_s);
        memcpy(buf, &f, sizeof f);
        break;
    }
    case 9: { WORD n[2] = { (WORD)v.node, 0 }; memcpy(buf, n, sizeof n); break; }   /* SERVICE_PREFERRED_NODE_INFO: node, fDelete */
    case 3: *(DWORD *)p = v.delayed; break;
    case 4: *(DWORD *)p = v.failflag; break;
    case 5: *(DWORD *)p = v.sidtype; break;
    case 7: *(DWORD *)p = v.preshutdown; break;
    case 11: *p = 0; break;
    case 12: *(DWORD *)p = v.prot; break;
    case 8: { std::vector<BYTE> t = unpack_triggers(v.triggers, buf); memcpy(buf, t.data(), t.size()); break; }
    case 6: {
        BYTE *q = buf + P; *(C **)buf = (C *)q;
        for (const std::string &seg : priv_s) put_text<C>(q, seg);
        if (sizeof(C) == 1) *q = 0; else *(WCHAR *)q = 0;
        break;
    }
    }
    return TRUE;
}
static WINAPI BOOL tt_QueryServiceConfig2W(HANDLE h, DWORD level, BYTE *buf, DWORD size, DWORD *need) { return query_config2<WCHAR>(h, level, buf, size, need); }
static WINAPI BOOL tt_QueryServiceConfig2A(HANDLE h, DWORD level, BYTE *buf, DWORD size, DWORD *need) { return query_config2<char>(h, level, buf, size, need); }
static BOOL change_config(HANDLE h, DWORD type, DWORD start, DWORD error, const std::string *binary, const std::string *group, const std::string *deps, const std::string *account, const std::string *display)
{
    svc_handle s;
    if (!service_of(h, s)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!service_has(s, 2 /* SERVICE_CHANGE_CONFIG */)) return FALSE;
    if (s.builtin >= 0) {
        const config b = builtin_config(s.builtin);
        DWORD new_type = type != 0xFFFFFFFF ? type : b.type;
        DWORD new_start = start != 0xFFFFFFFF ? start : b.start;
        DWORD new_error = error != 0xFFFFFFFF ? error : b.error;
        if (!valid_service_type(new_type) || !valid_start_type(new_type, new_start) || !valid_error_control(new_error)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        bool noop = new_type == b.type && new_start == b.start && new_error == b.error &&
                    (!binary || binary->empty() || !strcasecmp(binary->c_str(), b.binary.c_str())) &&
                    (!group || !strcasecmp(group->c_str(), b.group.c_str())) &&
                    (!deps || deps->empty()) &&
                    (!account || account->empty() || !strcasecmp(account->c_str(), b.account.c_str())) &&
                    (!display || display->empty() || !strcasecmp(display->c_str(), b.display.c_str()));
        if (noop) return TRUE;
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    db_lock lk;
    if (!lk.ok) return FALSE;
    config c;
    if (!load_config(s.name, c) || c.deleted) { tt_set_last_error(ERROR_SERVICE_MARKED_FOR_DELETE); return FALSE; }
    const config old = c;
    registry_overlay(s.name, c, nullptr, nullptr);   /* preserve live registry edits to unchanged fields (SCM-7) */
    DWORD new_type = type != 0xFFFFFFFF ? type : c.type;   /* SERVICE_NO_CHANGE */
    DWORD new_start = start != 0xFFFFFFFF ? start : c.start;
    DWORD new_error = error != 0xFFFFFFFF ? error : c.error;
    if (!valid_service_type(new_type) || !valid_start_type(new_type, new_start) || !valid_error_control(new_error)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string new_binary = c.binary;
    if (binary && !binary->empty()) {
        new_binary = is_driver_type(new_type) ? canon_driver_path(*binary) : *binary;
        if (new_binary.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    } else if (is_driver_type(new_type) && !is_driver_type(c.type)) {
        if (!c.binary.empty()) {
            std::string cb = canon_driver_path(c.binary);
            if (!cb.empty()) new_binary = cb;
        }
        if (!account) c.account.clear();
    }
    if (deps && deps_circular(*deps, c.name)) return FALSE;
    c.type = new_type;
    c.start = new_start;
    c.error = new_error;
    c.binary = new_binary;
    if (group) c.group = *group;
    if (deps) c.deps = *deps;
    if (account) c.account = *account;
    if (display) c.display = *display;
    if (display && display_taken(c)) return FALSE;
    if (DWORD err = store_config(c, &old, 0, start != 0xFFFFFFFF)) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_ChangeServiceConfigW(HANDLE h, DWORD t, DWORD s, DWORD e, const WCHAR *p, const WCHAR *g, DWORD *tag, const WCHAR *dep, const WCHAR *u, const WCHAR *pw, const WCHAR *d)
{
    (void)pw;
    if (tag && !tt_mem_writable(tag, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    std::string bp, gp, dp, up, dn;
    if (!probe_w8(p, bp) || !probe_w8(g, gp) || !probe_multi_sz_w(dep, dp) || !probe_w8(u, up) || !probe_w8(d, dn)) {
        tt_set_last_error(ERROR_INVALID_ADDRESS_);
        return FALSE;
    }
    if (tag) *tag = 0;
    return change_config(h, t, s, e, p ? &bp : nullptr, g ? &gp : nullptr, dep ? &dp : nullptr, u ? &up : nullptr, d ? &dn : nullptr);
}
static WINAPI BOOL tt_ChangeServiceConfigA(HANDLE h, DWORD t, DWORD s, DWORD e, const char *p, const char *g, DWORD *tag, const char *dep, const char *u, const char *pw, const char *d)
{
    (void)pw;
    if (tag && !tt_mem_writable(tag, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    std::string bp, gp, dp, up, dn;
    if (!probe_a8(p, bp) || !probe_a8(g, gp) || !probe_multi_sz_a(dep, dp) || !probe_a8(u, up) || !probe_a8(d, dn)) {
        tt_set_last_error(ERROR_INVALID_ADDRESS_);
        return FALSE;
    }
    if (tag) *tag = 0;
    return change_config(h, t, s, e, p ? &bp : nullptr, g ? &gp : nullptr, dep ? &dp : nullptr, u ? &up : nullptr, d ? &dn : nullptr);
}
/* ChangeServiceConfig2: the description (NULL: unchanged, "": none), delayed auto-start (TRUE/FALSE
 * only), preshutdown timeout, failure-actions flag, SID type, required privileges, launch protection, preferred node,
 * failure actions (run by services.exe: failure_actions below) and triggers (stored, returned, and evaluated by
 * services.exe for IP availability; shortcut: device/pipe/RPC/ETW/WNF trigger senders live outside services.cpp) */
static BOOL change_config2(HANDLE h, DWORD level, void *info, bool wide)
{
    svc_handle s;
    if (!service_of(h, s)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!service_has(s, 2 /* SERVICE_CHANGE_CONFIG */)) return FALSE;
    if (level < 1 || level > 12 || level == 10 || level == 11) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    const size_t size = level == 1 || level == 6 ? sizeof(void *) : level == 2 ? sizeof(failure_actions_) : level == 8 ? sizeof(trigger_info_) : 4;
    if (!info || !tt_mem_readable(info, size)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    /* the caller's memory is read before the lock is taken */
    auto read_text = [&](const void *p, std::string &out) { return wide ? probe_w8((const WCHAR *)p, out) : probe_a8((const char *)p, out); };
    config in;
    DWORD num = 0;
    const void *ptr = nullptr;
    failure_actions_ f = {};
    if (level == 1 || level == 6) memcpy(&ptr, info, sizeof ptr);
    else if (level != 2 && level != 8) memcpy(&num, info, 4);
    switch (level) {
    case 1: if (ptr && !read_text(ptr, in.description)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; } break;
    case 2: {
        memcpy(&f, info, sizeof f);
        if (f.actions && f.count > 1024 /* [MS-SCMR] 2.2.39 */) { tt_set_last_error(1734 /* RPC_S_INVALID_BOUND: Windows 26100, run14 sweep146 */); return FALSE; }
        std::vector<sc_action> acts(f.actions ? f.count : 0);
        if (!acts.empty() && !tt_mem_readable(f.actions, acts.size() * sizeof(sc_action))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        if (!acts.empty()) memcpy(acts.data(), f.actions, acts.size() * sizeof(sc_action));
        for (const sc_action &a : acts) {
            if (a.type > 4) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            /* ChangeServiceConfig2 page: "the caller must have the SE_SHUTDOWN_NAME privilege" (the error is not recorded) */
            if (a.type == 2 /* SC_ACTION_REBOOT */ && !tt_privilege_enabled(19)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
            if ((a.type == 1 || a.type == 4) && !service_has(s, 0x10 /* SERVICE_START */)) return FALSE;   /* a restart needs that right too (review 162 L3) */
            in.fail_actions += std::to_string(a.type) + "," + std::to_string(a.delay) + ";";
        }
        if (f.reboot && !read_text(f.reboot, in.fail_reboot)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        if (f.command && !read_text(f.command, in.fail_command)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        break;
    }
    case 3: if (num > 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; } break;
    case 6: {
        bool ok = wide ? probe_multi_sz_w((const WCHAR *)ptr, in.privileges)
                       : probe_multi_sz_a((const char *)ptr, in.privileges);
        if (!ok) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        break;
    }
    case 8: if (DWORD err = pack_triggers(info, &in.triggers)) { tt_set_last_error(err); return FALSE; } break;
    case 9: {   /* SERVICE_PREFERRED_NODE_INFO: the node, fDelete */
        ULONG highest = 0;
        auto numa = SVC_K32("GetNumaHighestNodeNumber", BOOL (WINAPI *)(ULONG *));
        if (!((const BYTE *)&num)[2]) in.node = (int)(num & 0xFFFF);
        if (in.node >= 0 && (!numa || !numa(&highest) || (ULONG)in.node > highest)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        break;
    }
    }
    db_lock lk;
    if (!lk.ok) return FALSE;
    config c;
    if (s.builtin >= 0) { c = builtin_config(s.builtin); builtin_changes(c); }
    else if (!load_config(s.name, c) || c.deleted) { tt_set_last_error(ERROR_SERVICE_MARKED_FOR_DELETE); return FALSE; }
    const config old = c;
    switch (level) {
    case 1: if (!ptr) return TRUE; c.description = in.description; break;
    case 2:   /* NULL: that part stays; an array of 0 actions removes the actions and the reset period */
        if (f.reboot) c.fail_reboot = in.fail_reboot;
        if (f.command) c.fail_command = in.fail_command;
        if (f.actions) { c.fail_actions = in.fail_actions; c.fail_reset = f.count ? f.reset : 0; }
        break;
    case 3: c.delayed = num; break;
    case 4: c.failflag = num ? 1 : 0; break;
    case 5: c.sidtype = num; break;
    case 6: c.privileges = in.privileges; break;
    case 7: c.preshutdown = num; break;
    case 8: c.triggers = in.triggers; break;
    case 9: if (in.node < 0 && c.node < 0) { tt_set_last_error(2 /* ERROR_FILE_NOT_FOUND: nothing to delete */); return FALSE; } c.node = in.node; break;
    case 12: c.prot = num; break;
    }
    if (DWORD err = store_config(c, &old, level)) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_ChangeServiceConfig2W(HANDLE h, DWORD level, void *info) { return change_config2(h, level, info, true); }
static WINAPI BOOL tt_ChangeServiceConfig2A(HANDLE h, DWORD level, void *info) { return change_config2(h, level, info, false); }

/* ---- starting and controlling ---- */
/* A builtin service that is a real process (std_svc::host): Windows starts it in its own svchost, whoever triggered
 * the start. So it is not a child of the caller (M2): a top-level runtime process in a session of its own (no job, no
 * console, no process group of the caller; not killed with a launcher's sandbox), with the prefix's default
 * environment (the host's basic variables, none of a game's: tt_init_environment adds the Windows ones), elevated
 * (the service's own token: svchost calls tt_token_elevate_process), stdio on /dev/null. One start at a time per
 * prefix: <name>.lock, which the new process inherits and keeps until it serves (`running` is asked under it).
 * wait: until it serves (the API, StartService); else fire and forget (the process-start hook: the lock taken
 * without blocking, a start already under way is enough). Its exit is reaped by a small host thread. */
static void *reaper(void *p) { while (waitpid((pid_t)(intptr_t)p, nullptr, 0) < 0 && errno == EINTR) {} return nullptr; }
static bool keep_env(const char *e)
{
    static const char *const keep[] = { "HOME=", "USER=", "LOGNAME=", "SHELL=", "PATH=", "LANG=", "LANGUAGE=", "LC_", "TZ=", "XDG_", "WAYLAND_DISPLAY=",
                                        "DBUS_SESSION_BUS_ADDRESS=", "TMPDIR=",
                                        /* only the runtime's own knobs a service needs (DLL lookup, token, logs, locale);
                                         * none of a game's tuning */
                                        "TITANIA_DLL_PATH=", "TITANIA_WINE_DLLS=", "TITANIA_DLLOVERRIDES=", "WINEDLLOVERRIDES=", "TITANIA_BUNDLED=", "TITANIA_PROTON=",
                                        "TITANIA_VCREDIST=", "TITANIA_UAC=", "TITANIA_DEBUG=", "TITANIA_LOG=", "TITANIA_STRICT=",
                                        "TITANIA_USERNAME=", "TITANIA_LOCALE=", "TITANIA_UI_LANGUAGE=", "TITANIA_ACP=", "TITANIA_CODEPAGE=",
                                        "TITANIA_IMAGE_CACHE", "TITANIA_SCHED_STDERR=", "TITANIA_TEST_HOOKS=", "TITANIA_TEST_SKELETON_VERSION=",
                                        "TITANIA_TEST_SCM_LOOK=",
                                        "TITANIA_NO_AUTOSTART_SERVICES=",
                                        "TITANIA32=", "TITANIA64=",
                                        /* the test host's identity (honoured only with TITANIA_TEST_HOOKS): every process seeds
                                         * the prefix's registry from it (HardwareConfig\LastConfig, volume keys); bug: a service
                                         * started with the real host's overwrote the fake host's (tests/fingerprint.sh, flaky) */
                                        "TITANIA_FP_ROOT=", "TITANIA_FP_VOLDEV=" };
    for (const char *k : keep) if (!strncmp(e, k, strlen(k))) return true;
    return false;
}
/* dir()/name opened for flock, at fd 10 or above (never a child's 0-4), close-on-exec; -1 */
static int open_lock(const std::string &name)
{
    int fd = in_dir([&] { return tt_open_eintr((dir() + "/" + name).c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600); });
    if (fd >= 0 && fd < 10) { int f2 = fcntl(fd, F_DUPFD_CLOEXEC, 10); close(fd); fd = f2; }
    return fd;
}
/* now, by the state files' clock (failure_watch): the time a file of theirs gets, which then has its old one again (a start
 * alone changes nothing in the prefix). Empty: the file keeps the time (i386 after January 2038 cannot read it) */
static std::string state_clock(int fd)
{
    struct stat old, st;
    const bool known = !fstat(fd, &old);
    (void)futimens(fd, nullptr);
    if (!known || fstat(fd, &st)) return "";
    const timespec ts[2] = { { 0, UTIME_OMIT }, old.st_mtim };
    (void)futimens(fd, ts);
    return std::to_string(st.st_mtim.tv_sec) + "." + std::to_string(st.st_mtim.tv_nsec);
}
/* Common runtime-resolution, argv/env, stdio, cwd, and posix_spawn helper for service hosts and the lightweight
 * passive svchost batch launcher (PERF-4). Returns 0 or posix_spawn error; *unix_exe is malloc'd on success. */
static int spawn_host_exec(const char *host_cmd, const std::vector<std::string> &extra_env,
                           const std::vector<int> &dup_fds, pid_t *pid, char **unix_exe)
{
    std::vector<std::string> words;
    for (size_t i = 0, e; i < strlen(host_cmd); i = e + 1) {
        e = i; while (host_cmd[e] && host_cmd[e] != ' ') e++;
        words.emplace_back(host_cmd + i, e - i);
        if (!host_cmd[e]) break;
    }
    /* System service hosts (services.exe, svchost.exe) are always 64-bit System32 on 64-bit Windows, even when
     * started by a 32-bit WOW64 process (bug: Battle.net Launcher spawned SysWOW64\services.exe/svchost.exe). */
    struct SpawnPaths {
        char runtime[PATH_MAX];
        char self_exe[PATH_MAX];
        char exec[PATH_MAX];
        char cand[4][PATH_MAX];
    };
    std::unique_ptr<SpawnPaths> paths(new (std::nothrow) SpawnPaths());
    if (!paths) return ENOMEM;
    paths->runtime[0] = '\0';
    paths->self_exe[0] = '\0';
    paths->exec[0] = '\0';
    if (!tt_exe_link_path("/proc/self/exe", paths->self_exe)) return ENOENT;   /* (the environment's TITANIA32) */
    bool use_64 = TT_64;
    if (!TT_64) {
        extern bool tt_other_runtime_candidates(char cand[4][PATH_MAX]);
        extern std::string tt_runtime_dir();
        struct stat me, own_rt;
        bool have_me = !stat("/proc/self/exe", &me);
        std::string rt_dir = tt_runtime_dir();
        bool have_own = !rt_dir.empty() && !stat((rt_dir + "/titania").c_str(), &own_rt);
        if (tt_other_runtime_candidates(paths->cand)) {
            for (const auto &c : paths->cand) {
                if (!c[0] || access(c, X_OK)) continue;
                struct stat st;
                if (!stat(c, &st) &&
                    ((have_me && st.st_dev == me.st_dev && st.st_ino == me.st_ino) ||
                     (have_own && st.st_dev == own_rt.st_dev && st.st_ino == own_rt.st_ino)))
                    continue;
                snprintf(paths->runtime, sizeof paths->runtime, "%s", c);
                use_64 = true;
                break;
            }
        }
    }
    const char *file = paths->runtime[0] ? paths->runtime : tt_runtime_exec(paths->exec);
    struct HostRedirGuard {
        DWORD saved;
        explicit HostRedirGuard(bool off) : saved(tt_wow64_fsredir_off) { if (off) tt_wow64_fsredir_off = true; }
        ~HostRedirGuard() { tt_wow64_fsredir_off = saved; }
    } redir_(use_64);
    char *exe = tt_win_to_unix(words[0].c_str());
    if (!exe || access(exe, R_OK)) { free(exe); return ENOENT; }
    std::vector<std::string> av = { "titania", "--", exe };
    av.insert(av.end(), words.begin() + 1, words.end());
    extern char **environ;
    std::vector<std::string> ev;
    bool has_tt32 = false;
    for (char **e = environ; *e; e++) if (keep_env(*e)) { if (!strncmp(*e, "TITANIA32=", 10)) has_tt32 = true; ev.push_back(*e); }
    if (!TT_64 && use_64 && !has_tt32) {
        if (!strstr(paths->self_exe, "-preloader")) {
            ev.push_back(std::string("TITANIA32=") + paths->self_exe);
        } else {
            extern std::string tt_runtime_dir();
            std::string own = tt_runtime_dir() + "/titania";
            if (own.size() > 8 && !access(own.c_str(), X_OK)) {
                tt::Malloc<char> rp(realpath(own.c_str(), nullptr));
                if (rp) ev.push_back(std::string("TITANIA32=") + rp.get());
            }
        }
    }
    ev.push_back(std::string("TITANIA_PREFIX=") + tt_prefix);
    ev.push_back("TITANIA_SERVICES_ENV=1");   /* its children's, too (proton.cpp) */
    ev.insert(ev.end(), extra_env.begin(), extra_env.end());
    std::vector<char *> argv, envp;
    for (auto &x : av) argv.push_back(x.data());
    for (auto &x : ev) envp.push_back(x.data());
    argv.push_back(nullptr); envp.push_back(nullptr);
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa);
    bool quiet = !getenv("TITANIA_SCHED_STDERR");
    for (int i = 0; i < 3; i++) if (i < 2 || quiet) posix_spawn_file_actions_addopen(&fa, i, "/dev/null", i ? O_WRONLY : O_RDONLY, 0);
    for (size_t i = 0; i < dup_fds.size(); i++) posix_spawn_file_actions_adddup2(&fa, dup_fds[i], 3 + (int)i);
    posix_spawn_file_actions_addclosefrom_np(&fa, 3 + (int)dup_fds.size());
    /* in system32, as Windows' services (bug: the directory of the program that started it, which it then kept from
     * being removed or renamed for as long as it runs) */
    char *cwd = tt_win_to_unix("C:\\windows\\system32");
    if (cwd && !access(cwd, X_OK)) posix_spawn_file_actions_addchdir_np(&fa, cwd);
    free(cwd);
    posix_spawnattr_t at; posix_spawnattr_init(&at);
    sigset_t none, all; sigemptyset(&none); sigfillset(&all);
    posix_spawnattr_setsigmask(&at, &none); posix_spawnattr_setsigdefault(&at, &all);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    int r = posix_spawn(pid, file, &fa, &at, argv.data(), envp.data());
    posix_spawn_file_actions_destroy(&fa); posix_spawnattr_destroy(&at);
    if (r) free(exe);
    else *unix_exe = exe;
    return r;
}
static int spawn_service_host(const char *host_cmd, const char *svc, int fd3, int fd4, pid_t *pid, char **unix_exe, bool boot = false)
{
    std::vector<std::string> extra;
    if (svc && *svc) extra.push_back(std::string("TITANIA_SERVICE=") + svc);
    extra.push_back("TITANIA_SERVICE_LOCKFD=3");
    if (boot) extra.push_back("TITANIA_BOOT_SERVICES=1");
    if (svc && !strcmp(svc, "services")) extra.push_back("TITANIA_SESSION_START=" + state_clock(fd3));
    std::vector<int> fds = { fd3 };
    if (fd4 >= 0) fds.push_back(fd4);
    return spawn_host_exec(host_cmd, extra, fds, pid, unix_exe);
}
static void reap_later(pid_t pid)
{
    pthread_t th; pthread_attr_t pa; pthread_attr_init(&pa); pthread_attr_setdetachstate(&pa, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&pa, 64 << 10);
    if (pthread_create(&th, &pa, reaper, (void *)(intptr_t)pid)) TT_TRACE("service host %d: no reaper thread\n", (int)pid);
    pthread_attr_destroy(&pa);
}
static bool demand_start_raw(const char *name, const char *args_data, size_t args_len, bool (*running)(void), bool wait)
{
    int b = find_builtin(name);
    if (b < 0 || !builtins[b].host) return false;
    tt::ScopedFlockFd lfk(open_lock(lower(name) + ".lock"));
    if (lfk.fd() < 0) return false;
    /* (no wait: another process starts it. The new process holds the lock until it serves: if it was stopped before that,
     * nobody waits longer than for its start below; bug: for good) */
    if ((wait ? lfk.lock_for(LOCK_EX, (unsigned)answer_ms()) : lfk.lock(LOCK_EX | LOCK_NB)) != 0) return !wait || running();
    if (running()) return true;
    status st; st.type = builtins[b].type; st.state = SVC_START_PENDING; st.wait = 30000; st.pid = (DWORD)getpid(); st.connected = STARTING;
    /* before the process runs: from then on the file is the service's (bug: written afterwards, over its "running") */
    if (!args_len) unlink(args_path(name).c_str());
    else if (write_atomic(args_path(name), args_data, args_len, false)) return false;
    (void)write_status(builtins[b].name, st);   /* (a full disk: it starts all the same) */
    dir_watch w;
    pid_t pid;
    char *exe = nullptr;
    DWORD parent = host_pid(-1, true);   /* services.exe's child, as on Windows (up before it: it names its parent at its start) */
    int r = spawn_service_host(builtins[b].host, builtins[b].name, lfk.fd(), -1, &pid, &exe);
    if (!r) {
        tt::U16 cmd(builtins[b].host);
        tt_proclist_register_child(pid, 0, exe, cmd.c_str(), true, parent);
    }
    free(exe);
    if (r) {
        st = status{}; st.type = builtins[b].type;
        (void)write_status(builtins[b].name, st);
        tt_log("%s: cannot start the service process (%s)\n", builtins[b].name, strerror(r));
        return false;
    }
    TT_TRACE("%s: service process %d\n", builtins[b].name, (int)pid);
    bool ok = true;
    if (wait) {
        ok = false;
        int pfd = (int)syscall(SYS_pidfd_open, pid, 0);
        for (uint64_t end = now_ms() + 30000;;) {   /* (it writes its state right after it serves) */
            if (running()) { ok = true; break; }
            int ws;
            pid_t wr;
            {
                tt::KeepErrno keep_errno;
                do { wr = waitpid(pid, &ws, WNOHANG); } while (wr < 0 && errno == EINTR);
            }
            if (wr != 0) { pid = 0; break; }   /* it ended (another one serves, or it failed); -1/ECHILD: another wait() took it */
            uint64_t now = now_ms();
            if (now >= end) break;
            w.wait({ { pfd, POLLIN, 0 } }, (int)std::min<uint64_t>(end - now, pfd < 0 ? 50 : 30000));   /* (no descriptor left: look) */
        }
        if (pfd >= 0) close(pfd);
        if (!ok && pid) TT_TRACE("%s: the service process does not serve\n", builtins[b].name);
        ok = ok || running();
    }
    lfk.close();
    if (pid) reap_later(pid);
    return ok;
}
bool tt_service_demand_start(const char *name, const std::vector<std::string> &args, bool (*running)(void), bool wait)
{
    std::string a;
    for (const std::string &x : args) a += escape(x) + '\n';
    return demand_start_raw(name, a.data(), a.size(), running, wait);
}
/* The standard services that always run live in real svchost.exe processes, one per svchost group, its command line the
 * group's ImagePath (Windows' grouped hosts): the PID a service's status reports is a process whose
 * Win32_Process.CommandLine is that service's Win32_Service.PathName, and services of two groups never share one (bug:
 * one "-k netsvcs -p" host for all 7 groups, RpcSs' "-k rpcss -p" in it; before that invented PIDs, 900 + 4n, that no
 * process had: an anti-cheat opening a service's process found none). Started at the start of a session's process
 * (tt_services_process_start) or by the first query of such a status. Group g's host inherits svchost-<g>.lock, locked
 * exclusively by its starter (held while it lives: a missing or crashed host is started again), and svchost-<g>.pid
 * names it ("pid start"). Every host also inherits svchost.lock shared, so an exclusive flock on it waits for all of
 * them to end (tests). Bug: one exclusive svchost.lock for all hosts; each ends on its own after the session
 * (tt_svchost_main), so one still ending held it while another's group had no host, and its services reported pid 0 all
 * next session.
 * Host -1 is services.exe (services.lock, services.pid), the hosts' parent as on Windows and Proton, started before
 * them; its own parent is System (Windows: wininit.exe, which Titania has not). Bug: every svchost.exe listed with
 * ParentProcessId 0 and no services.exe in any process list (AION 2 NCGuard's Win32_Process sweep). */
/* Map lsass.exe builtins onto netsvcs so no bogus lsass host is spawned while keeping exact Win11 ImagePath/ObjectName. */
static const char *shared_host_cmd(const char *binary)
{
    if (strstr(binary, "lsass.exe"))
        return "C:\\windows\\system32\\svchost.exe -k netsvcs -p";
    return binary;
}
struct host_groups { const char *cmd[NBUILTIN]; bool autostart[NBUILTIN]; int n; };
static const host_groups &shared_hosts()
{
    static const host_groups g = [] {
        host_groups r = {};
        for (const std_svc &b : builtins) {
            if (b.type != 0x20) continue;
            const char *hc = shared_host_cmd(b.binary);
            int i = 0;
            while (i < r.n && strcmp(r.cmd[i], hc)) i++;
            if (i == r.n) { r.cmd[r.n] = hc; r.autostart[r.n] = b.running; r.n++; }
            else if (b.running) r.autostart[i] = true;
        }
        return r;
    }();
    return g;
}
static const char SERVICES_EXE[] = "C:\\windows\\system32\\services.exe";
static const char EXPLORER_EXE[] = "C:\\windows\\explorer.exe";
/* the host <name>.pid names, if that process lives (0: none, gone, or a line that is not whole) */
static DWORD listed(const std::string &name)
{
    unsigned long pid = 0; unsigned long long start = 0;
    FILE *f = fopen_regular_ro((dir() + "/" + name + ".pid").c_str());
    if (!f) return 0;
    std::string b;
    const bool whole = tt_getline_str(f, b) && b.find('\n') != std::string::npos && sscanf(b.c_str(), "%lu %llu", &pid, &start) == 2;
    fclose(f);
    return whole && pid && start && tt_proc_start((pid_t)pid) == start ? (DWORD)pid : 0;
}
DWORD tt_services_explorer_pid(void) { return tt_prefix && *tt_prefix ? listed("explorer") : 0; }
/* Passive explorer.exe infrastructure processes (services.cpp desktop host, COM -Embedding / /Automation / /desktop):
 * excluded from session-alive / steam.exe waits so services caching IShellWindows cannot deadlock at shutdown. */
bool tt_is_passive_explorer(const tt_procinfo &p)
{
    DWORD ex = tt_services_explorer_pid();
    if (ex && p.pid == ex) return true;
    const char *img = p.image.c_str(), *base = img;
    for (const char *s = img; *s; s++) if (*s == '\\' || *s == '/') base = s + 1;
    if (strcasecmp(base, "explorer.exe") != 0) return false;
    const char *c = p.cmd.c_str();
    while (*c == ' ' || *c == '\t') c++;
    if (*c == '"') {
        c++;
        while (*c && *c != '"') c++;
        if (*c == '"') c++;
    } else {
        while (*c && *c != ' ' && *c != '\t') c++;
    }
    while (*c == ' ' || *c == '\t') c++;
    if (!*c) return true;
    while (*c) {
        const char *tok = c;
        while (*c && *c != ' ' && *c != '\t') c++;
        size_t len = (size_t)(c - tok);
        if ((len == 10 && (!strncasecmp(tok, "-Embedding", 10) || !strncasecmp(tok, "/Embedding", 10))) ||
            (len == 11 && !strncasecmp(tok, "/Automation", 11)) ||
            (len >= 8 && !strncasecmp(tok, "/desktop", 8) && (len == 8 || tok[8] == '=' || tok[8] == ',')))
            return true;
        while (*c == ' ' || *c == '\t') c++;
    }
    return false;
}
/* "pid start" of a host into <name>.pid: in place, one write of a fixed width, the file's time stays. Bug: each start of a
 * host made a new file, so a prefix changed whenever a program came after the last hosts' end. A regular file: older
 * versions replace it with a new one, never a link */
static void list_host(const std::string &name, pid_t child)
{
    const int fd = in_dir([&] { return tt_open_eintr((dir() + "/" + name + ".pid").c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0644); });
    if (fd < 0) return;
    char e[64];
    const int n = snprintf(e, sizeof e, "%-10u %-20llu\n", (unsigned)child, (unsigned long long)tt_proc_start(child));
    struct stat st;
    const bool timed = !fstat(fd, &st);
    if (tt_pwrite_all(fd, e, (size_t)n, 0) && timed) {
        const timespec ts[2] = { { 0, UTIME_OMIT }, st.st_mtim };
        (void)futimens(fd, ts);
    }
    close(fd);
}
static void start_explorer_host(void)
{
    if (!tt_prefix || !*tt_prefix) return;
    int fd = open_lock("explorer.lock");
    if (fd < 0) return;
    if (!tt_flock_eintr_blocked(fd, LOCK_EX | LOCK_NB)) {
        int all = open_lock("svchost.lock");
        if (all >= 0) {
            tt_flock_eintr_blocked(all, LOCK_SH | LOCK_NB);
            pid_t child; char *exe = nullptr;
            int r = spawn_service_host(EXPLORER_EXE, nullptr, fd, all, &child, &exe);
            close(all);
            if (!r) {
                list_host("explorer", child);
                tt::U16 cmd(EXPLORER_EXE);
                tt_proclist_register_child(child, 0, exe, cmd.c_str(), false, 0);
                free(exe);
                reap_later(child);
            }
        }
    }
    close(fd);
}
static const char *host_cmd(int g) { return g < 0 ? SERVICES_EXE : shared_hosts().cmd[g]; }
static std::string host_file(int g, const char *ext) { return (g < 0 ? std::string("services") : "svchost-" + std::to_string(g)) + ext; }
/* the host's TITANIA_SERVICE: its group's name ("netsvcs"), services.exe's "services" */
static std::string host_name(int g)
{
    if (g < 0) return "services";
    const char *k = strstr(host_cmd(g), " -k ");
    if (!k) return "";
    k += 4;
    return std::string(k, strcspn(k, " "));
}
static DWORD host_listed(int g) { return listed(host_file(g, "")); }
static bool any_autostart_installed(bool *immediate = nullptr);
extern void tt_proclist_register_light_host(pid_t pid, const char *unix_exe, const WCHAR *cmdline, DWORD parent, uint64_t peb, uint32_t wow64);
/* PERF-4: spawn all needed passive svchost.exe group hosts via ONE lightweight titania process (tt_svchost_light_main
 * forks the remaining groups before PE/registry/PEB/thread init, returning (group, pid, peb, wow64) over ready pipe). */
static void spawn_passive_svchost_batch(const std::vector<int> &groups, const std::vector<int> &lock_fds, DWORD parent,
                                        std::vector<DWORD> *out_pids, bool *failed)
{
    if (out_pids) out_pids->assign(groups.size(), 0);
    if (groups.empty() || groups.size() != lock_fds.size()) return;
    int all = open_lock("svchost.lock");
    if (all < 0) return;
    tt_flock_eintr_blocked(all, LOCK_SH | LOCK_NB);
    int rp[2] = { -1, -1 };
    if (pipe2(rp, O_CLOEXEC)) { close(all); return; }
    /* Move source fds >= 24 so adddup2 to 3, 4, 5..5+k-1 can never collide with a later source fd */
    auto dup_hi = [](int fd) -> int { return fcntl(fd, F_DUPFD_CLOEXEC, 24); };
    std::vector<int> hi_fds;
    hi_fds.reserve(2 + lock_fds.size());
    int hi_rp1 = dup_hi(rp[1]), hi_all = dup_hi(all);
    close(rp[1]); close(all);
    bool fds_ok = hi_rp1 >= 0 && hi_all >= 0;
    if (hi_rp1 >= 0) hi_fds.push_back(hi_rp1);
    if (hi_all >= 0) hi_fds.push_back(hi_all);
    for (int fd : lock_fds) {
        int h = fds_ok ? dup_hi(fd) : -1;
        if (h < 0) fds_ok = false;
        else hi_fds.push_back(h);
    }
    if (!fds_ok) {
        for (int h : hi_fds) close(h);
        close(rp[0]);
        return;
    }
    std::string spec;
    for (size_t i = 0; i < groups.size(); i++) { if (i) spec += ','; spec += std::to_string(groups[i]); }
    pid_t launcher = 0;
    char *exe = nullptr;
    int r = spawn_host_exec(host_cmd(groups[0]), { "TITANIA_SVCHOST_LIGHT=" + spec }, hi_fds, &launcher, &exe);
    for (int h : hi_fds) close(h);
    if (r) {
        tt_log("cannot start passive service hosts (%s)\n", strerror(r));
        close(rp[0]);
        if (failed) *failed = true;
        return;
    }
    struct light_rec { int32_t group; int32_t pid; uint64_t peb; uint32_t wow64; uint32_t pad; };
    std::vector<light_rec> recs(groups.size());
    size_t want = recs.size() * sizeof(light_rec), got = 0;
    uint8_t *dst = (uint8_t *)recs.data();
    while (got < want) {
        ssize_t n = tt_read_some_fd(rp[0], dst + got, want - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(rp[0]);
    size_t count = got / sizeof(light_rec);
    for (size_t i = 0; i < count; i++) {
        int g = recs[i].group;
        pid_t child = (pid_t)recs[i].pid;
        if (child <= 1) continue;
        const char *hc = host_cmd(g);
        tt::U16 cmd(hc);
        tt_proclist_register_light_host(child, exe, cmd.c_str(), parent, recs[i].peb, recs[i].wow64);
        list_host(host_file(g, ""), child);
        if (out_pids) {
            for (size_t j = 0; j < groups.size(); j++) if (groups[j] == g) (*out_pids)[j] = (DWORD)child;
        }
    }
    free(exe);
    reap_later(launcher);
}
/* starts host g with its lock fd (held); 0: not started (*failed: no program to run) */
static DWORD start_host(int g, int fd, bool *failed)
{
    const char *hc = host_cmd(g);
    DWORD parent = g < 0 ? (DWORD)TT_SYSTEM_ID : host_pid(-1, true);   /* (before the host: it names its parent at its start) */
    /* the boot's first program asks the netsvcs host for the auto-start services (taskschd_engine.cpp). Decided here, before
     * the program's code: the host comes up later, maybe after a short program's end, when nothing writes to the prefix */
    extern bool tt_boot_services_due(bool any);
    bool imm_auto = false, any_auto = false;
    const bool is_netsvcs = g >= 0 && host_name(g) == "netsvcs";
    if (is_netsvcs) any_auto = any_autostart_installed(&imm_auto);
    bool boot = is_netsvcs && !tt_service_name && !tt_session0 && tt_boot_services_due(imm_auto);
    if (g >= 0 && !boot && !any_auto) {
        std::vector<DWORD> pids;
        spawn_passive_svchost_batch({ g }, { fd }, parent, &pids, failed);
        return pids.empty() ? 0 : pids[0];
    }
    int all = open_lock("svchost.lock");
    if (all < 0) return 0;
    /* (not blocking: held exclusively only by a waiter for the hosts' end; a host then just is not waited for) */
    tt_flock_eintr_blocked(all, LOCK_SH | LOCK_NB);
    pid_t child; char *exe = nullptr;
    int r = spawn_service_host(hc, host_name(g).c_str(), fd, all, &child, &exe, boot);
    close(all);   /* (the host's descriptor keeps it) */
    if (r) { tt_log("cannot start the service host %s (%s)\n", hc, strerror(r)); *failed = true; return 0; }
    tt::U16 cmd(hc);
    tt_proclist_register_child(child, 0, exe, cmd.c_str(), true, parent);   /* listed before anybody knows its id */
    free(exe);
    list_host(host_file(g, ""), child);
    reap_later(child);
    return (DWORD)child;
}
extern bool tt_process_is_shutting_down(void);
/* host g's pid, started when none runs; wait: up to 1 s for another process's start */
static DWORD host_pid(int g, bool wait)
{
    /* services.exe's and the groups' (that order: a group's start asks for services.exe without holding mu[1]) */
    static pthread_mutex_t mu[2] = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER };
    static pthread_cond_t cv[2] = { PTHREAD_COND_INITIALIZER, PTHREAD_COND_INITIALIZER };
    static DWORD pid[NBUILTIN + 1];
    static uint64_t start[NBUILTIN + 1], retry_at[NBUILTIN + 1];
    static pid_t starter[NBUILTIN + 1];
    static bool failed[2];   /* services.exe's, svchost.exe's */
    const int i = g + 1, b = g >= 0;
    const pid_t me = (pid_t)syscall(SYS_gettid);
    {
        tt::SysvScopedLock l(mu[b]);
        for (;;) {
            if (pid[i] && start[i] && tt_proc_start((pid_t)pid[i]) == start[i]) return pid[i];
            /* (no retry from a process whose start failed: no program to run) */
            if (failed[b] || !tt_prefix || tt_process_is_shutting_down()) return 0;
            /* a lookup that found no host (its pid file never validated) is not repeated for 5 s: each one waits up to 1 s, and
             * EnumServicesStatusEx asks once per service (rev-829) */
            if (tt_monotonic_100ns() < retry_at[i]) return 0;
            if (!starter[i] || tt_thread_tid_stopped(starter[i], false)) { starter[i] = me; break; }
            if (!wait) return 0;
            tt_cond_wait_look(&cv[b], &mu[b]);
        }
    }
    DWORD got = 0;
    bool local_failed = false;
    int fd = open_lock(host_file(g, ".lock"));
    if (fd >= 0) {
        std::unique_ptr<dir_watch> w;   /* (only made when there is something to wait for) */
        for (uint64_t end = now_ms() + 1000;;) {   /* another process may be starting it: its pid file comes right after the lock */
            if (!tt_flock_eintr_blocked(fd, LOCK_EX | LOCK_NB)) { got = start_host(g, fd, &local_failed); break; }
            if ((got = host_listed(g)) || !wait) break;
            uint64_t now = now_ms();
            if (now >= end) break;
            if (!w) {
                w.reset(new (std::nothrow) dir_watch);
                if (!w) { usleep((useconds_t)(std::min<uint64_t>(50, end - now) * 1000)); continue; }
                continue;
            }
            w->wait({}, (int)(end - now));
        }
        close(fd);   /* (the host's descriptor keeps the lock) */
    }
    uint64_t st = got ? tt_proc_start((pid_t)got) : 0;
    {
        tt::SysvScopedLock l(mu[b]);
        if (local_failed) failed[b] = true;
        if (got || starter[i] == me) {
            pid[i] = got; start[i] = st;
            if (!got && wait) retry_at[i] = tt_monotonic_100ns() + 5 * 10000000ull;   /* (no wait: a lost start race is no failed lookup) */
        }
        if (starter[i] == me) starter[i] = 0;
        pthread_cond_broadcast(&cv[b]);
    }
    return got;
}
static DWORD shared_host_pid(const char *group_cmd, bool wait)
{
    const char *hc = shared_host_cmd(group_cmd);
    const host_groups &hs = shared_hosts();
    int g = 0;
    while (g < hs.n && strcasecmp(hs.cmd[g], hc)) g++;
    return g < hs.n ? host_pid(g, wait) : 0;
}
/* proclist.cpp: the parent a service host names itself (no CreateProcess made it): services.exe's, System for services.exe */
DWORD tt_services_host_parent(void)
{
    if (!tt_service_name || !tt_prefix) return 0;
    return !strcmp(tt_service_name, "services") ? (DWORD)TT_SYSTEM_ID : host_listed(-1);
}
/* Send an SCM-originated control (SHUTDOWN/STOP/PRESHUTDOWN) to a running installed service with short timeouts so
 * a wedged handler cannot block session-end teardown in services.exe. */
static void send_scm_control(const std::string &name, DWORD pid, uint64_t start, DWORD code)
{
    std::string r;
    (void)ctl_request(name, pid, start, CTL_TAG, code, 500, &r);
}
/* failure commands (failure_watch) that may still run; they end with the session, as the services do. Programs that a
 * service, a command or a task started run on (an updater's setup, a game started elevated by a task) */
static pthread_mutex_t g_fail_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<status> g_fail_commands;
/* SCM-3 (with SVQ-1/SVQ-4 guards): record each started installed service process in <prefix>/services/started
 * prefixed with tt_ns_cookie() (0 = unknown /proc namespace -> write nothing) so session shutdown reaps
 * stopped services whose process stayed alive (Win11 RUN24 HC 4) without ever matching another session/namespace. */
static std::string started_path(void) { return dir() + "/started"; }
static void record_started_service(DWORD pid, uint64_t start)
{
    const uint64_t cookie = tt_ns_cookie();
    if (!cookie || pid <= 1 || !start) return;
    char line[96];
    int n = snprintf(line, sizeof line, "%llu %u %llu\n", (unsigned long long)cookie, (unsigned)pid, (unsigned long long)start);
    if (n <= 0 || n >= (int)sizeof line) return;
    int fd = in_dir([] { return open_reg_eintr(started_path().c_str(), O_WRONLY | O_CREAT | O_APPEND, 0600); });
    if (fd < 0) return;
    (void)tt_write_all_fd(fd, line, (size_t)n);
    close(fd);
}
/* Session-end teardown of user-installed services: after all user-session processes have exited, deliver
 * SERVICE_CONTROL_SHUTDOWN (or STOP / PRESHUTDOWN if accepted) to every running installed service verified to belong
 * to this prefix's SCM (pidfd + recorded start time + session-0 proclist entry), wait up to 2 s for clean exit, and
 * terminate stragglers (including stopped services whose process kept living, SCM-3) via pidfd so lingering
 * updater/anti-cheat services do not outlive the session and pin Steam's reaper. Returns false if a new user-session
 * process appeared before termination. */
static bool shutdown_installed_services(bool (*session_alive)(void))
{
    struct ctl_req { std::string name; DWORD pid; uint64_t start; DWORD code; };
    struct target { std::string name; DWORD pid; uint64_t start; int pidfd; };
    std::vector<ctl_req> ctls;
    std::vector<target> live;
    std::set<DWORD> seen_pids;
    std::string d = dir();
    DIR *dp = opendir(d.c_str());
    if (!dp) return true;
    const DWORD self_pid = (DWORD)getpid();
    auto add_verified = [&](const std::string &name, DWORD pid, uint64_t start) -> bool {
        if (pid <= 1 || pid == self_pid || !start) return false;
        if (seen_pids.count(pid)) return true;
        int pfd = (int)syscall(SYS_pidfd_open, (pid_t)pid, 0);
        if (pfd < 0) return false;
        tt_procinfo pi;
        if (tt_proc_start((pid_t)pid) != start || !tt_procinfo_of(pid, pi) || pi.session != 0) {
            close(pfd);
            return false;
        }
        seen_pids.insert(pid);
        live.push_back({ name, pid, start, pfd });
        return true;
    };
    while (dirent *e = readdir(dp)) {
        size_t n = strlen(e->d_name);
        if (n <= 6 || strcmp(e->d_name + n - 6, ".state")) continue;
        std::string stem(e->d_name, n - 6);
        if (find_builtin(stem) >= 0) continue;
        status st = raw_status(stem);   /* raw_status: keeps pid/start after SERVICE_STOPPED (SCM-3) */
        if (st.pid <= 1 || st.pid == self_pid || !st.has_start || !st.start || st.connected == STARTING) continue;
        if (!add_verified(stem, st.pid, st.start)) continue;
        if (st.state != SVC_STOPPED) {
            DWORD code = (st.controls & 4u) ? 5u /* SERVICE_CONTROL_SHUTDOWN */
                       : (st.controls & 1u) ? 1u /* SERVICE_CONTROL_STOP */
                       : (st.controls & 0x100u) ? 15u /* SERVICE_CONTROL_PRESHUTDOWN */
                       : 0u;
            if (code) ctls.push_back({ std::move(stem), st.pid, st.start, code });
        }
    }
    closedir(dp);
    const uint64_t my_cookie = tt_ns_cookie();
    bool had_started = false;
    if (my_cookie) {
        if (FILE *sf = fopen_regular_ro(started_path().c_str())) {
            had_started = true;
            for (std::string l; read_line(sf, l);) {   /* line-by-line (SVQ-4) */
                unsigned long long c = 0, st_t = 0; unsigned pid = 0;
                if (sscanf(l.c_str(), "%llu %u %llu", &c, &pid, &st_t) != 3 || !c || !pid || !st_t) continue;
                if (c != my_cookie) continue;
                (void)add_verified("a stopped service", (DWORD)pid, (uint64_t)st_t);
            }
            fclose(sf);
        }
    }
    auto prune_started = [&] {
        if (!had_started || !my_cookie) return;
        db_lock lk;
        if (!lk.ok) return;
        FILE *sf = fopen_regular_ro(started_path().c_str());
        if (!sf) return;
        std::string keep;
        for (std::string l; read_line(sf, l);) {
            unsigned long long c = 0, st_t = 0; unsigned pid = 0;
            if (sscanf(l.c_str(), "%llu %u %llu", &c, &pid, &st_t) == 3 && c && c != my_cookie) keep += l + "\n";
        }
        fclose(sf);
        if (keep.empty()) unlink(started_path().c_str());
        else (void)write_atomic(started_path(), keep, false);
    };
    {
        tt::SysvScopedLock lk(g_fail_lock);
        for (const status &c : g_fail_commands) {
            if (seen_pids.count(c.pid)) continue;
            int pfd = pidfd_of(c);
            if (pfd >= 0) {
                std::string label;
                if (!tt::try_str_reserve(label, 17u) ||
                    !tt::try_vec_grow(live, live.size() + 1u) ||
                    !tt::try_alloc_probe(sizeof(DWORD) + 64u)) {
                    close(pfd);
                    continue;
                }
                label = "a failure command";
                seen_pids.insert(c.pid);
                live.push_back({ std::move(label), c.pid, c.start, pfd });
            }
        }
    }
    if (live.empty()) {
        prune_started();
        return true;
    }

    auto close_all = [&] { for (target &t : live) if (t.pidfd >= 0) { close(t.pidfd); t.pidfd = -1; } };
    auto still_alive = [&](target &t) -> bool {
        if (t.pidfd < 0) return false;
        pollfd p = { t.pidfd, POLLIN, 0 };
        int pr;
        do { pr = poll(&p, 1, 0); } while (pr < 0 && errno == EINTR);
        if (pr > 0 && (p.revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL))) { close(t.pidfd); t.pidfd = -1; return false; }
        return true;
    };

    if (session_alive()) { close_all(); return false; }
    for (const ctl_req &c : ctls) {
        TT_TRACE("services: session end, sending control %u to %s (pid %u)\n", (unsigned)c.code, c.name.c_str(), (unsigned)c.pid);
        send_scm_control(c.name, c.pid, c.start, c.code);
    }

    uint64_t deadline = now_ms() + (ctls.empty() ? 0 : 2000);
    for (;;) {
        std::vector<pollfd> pfds;
        for (target &t : live) if (still_alive(t)) pfds.push_back({ t.pidfd, POLLIN, 0 });
        if (pfds.empty()) {
            close_all();
            prune_started();
            return true;
        }
        if (session_alive()) { close_all(); return false; }
        uint64_t now = now_ms();
        if (now >= deadline) break;
        tt_poll_eintr(pfds.data(), pfds.size(), (int)std::min<uint64_t>(deadline - now, 100));
    }

    if (session_alive()) { close_all(); return false; }

    bool any_signaled = false;
    for (target &t : live) {
        if (!still_alive(t)) continue;
        TT_TRACE("services: session end, terminating straggler %s (pid %u)\n", t.name.c_str(), (unsigned)t.pid);
        syscall(SYS_pidfd_send_signal, t.pidfd, SIGTERM, NULL, 0);
        any_signaled = true;
    }
    if (any_signaled) {
        uint64_t kill_dl = now_ms() + 500;
        for (;;) {
            std::vector<pollfd> pfds;
            for (target &t : live) if (still_alive(t)) pfds.push_back({ t.pidfd, POLLIN, 0 });
            if (pfds.empty()) break;
            uint64_t now = now_ms();
            if (now >= kill_dl) {
                for (target &t : live) if (still_alive(t)) syscall(SYS_pidfd_send_signal, t.pidfd, SIGKILL, NULL, 0);
                uint64_t drain_dl = now_ms() + 300;
                for (;;) {
                    std::vector<pollfd> kfds;
                    for (target &t : live) if (still_alive(t)) kfds.push_back({ t.pidfd, POLLIN, 0 });
                    uint64_t kn = now_ms();
                    if (kfds.empty() || kn >= drain_dl) break;
                    tt_poll_eintr(kfds.data(), kfds.size(), (int)std::min<uint64_t>(drain_dl - kn, 50));
                }
                break;
            }
            tt_poll_eintr(pfds.data(), pfds.size(), (int)std::min<uint64_t>(kill_dl - now, 50));
        }
    }
    close_all();
    prune_started();
    return true;
}
/* A program of the user's session that has not listed itself yet (it still loads, or is stopped): every such process
 * holds <run dir>/prefix-live.lock from its first steps on (process_env.cpp); a service's program does not. (Bug: only
 * listed programs counted, so when one needed over 3 s to load after the last one had ended, the session ended under it and
 * its services were stopped: tests/services.c uac-user, "the service that uac-setup started is not running", now and then.) */
extern const char *tt_prefix_run_dir(void);
extern bool tt_prefix_live_try(int fd);
static bool session_starting(void)
{
    const char *rd = tt_prefix_run_dir();
    const int fd = rd && *rd ? tt_open_eintr((std::string(rd) + "/prefix-live.lock").c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW) : -1;
    if (fd < 0) return false;
    const bool none = tt_prefix_live_try(fd);
    if (none) tt_flock_close_ns(fd);
    else close(fd);
    return !none;
}
/* a program of the user's session runs or starts: what services.exe, the svchost.exe hosts and explorer.exe live for */
bool tt_services_session_alive(void)
{
    for (const tt_procinfo &p : tt_proclist()) if (p.session && p.pid != (DWORD)getpid() && !tt_is_passive_explorer(p)) return true;
    return session_starting();
}
/* Failure actions (SERVICE_CONFIG_FAILURE_ACTIONS), run by services.exe as by Windows' SCM. A service has failed when its
 * process ends without having reported SERVICE_STOPPED, or, with SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, when it reports
 * SERVICE_STOPPED with an error. The nth failure takes the nth action (the last one again after that), after its delay;
 * the count starts again when the reset period went by without a failure (Microsoft's SERVICE_FAILURE_ACTIONS page). A
 * process that ended before it called StartServiceCtrlDispatcher is a failed start, not a failure.
 * SC_ACTION_REBOOT never touches the computer: refused and logged, as InitiateSystemShutdown is (security_access.cpp).
 * shortcut: the counts live as long as services.exe (a session, not a boot), keep them in a file if a program needs it. */
static BOOL start_service(HANDLE h, const char *args_data = nullptr, size_t args_len = 0);
static WINAPI BOOL tt_ControlService(HANDLE h, DWORD code, DWORD *st);
static bool runs_svchost(const std::string &cmd);
struct parsed_trigger { DWORD type, action; bool has_subtype; guid_ subtype; };
static std::vector<parsed_trigger> parse_triggers(const std::string &hex)
{
    std::vector<parsed_trigger> res;
    std::vector<BYTE> in = from_hex(hex);
    size_t pos = 0;
    bool ok = true;
    auto take = [&](void *to, size_t n) { ok = ok && in.size() - pos >= n; if (ok && n) { if (to) memcpy(to, in.data() + pos, n); pos += n; } };
    auto num = [&] { DWORD v = 0; take(&v, 4); return v; };
    if (in.empty()) return res;
    DWORD count = num();
    if (!ok || (size_t)count > (in.size() - pos) / 32) return res;
    for (DWORD i = 0; ok && i < count; i++) {
        parsed_trigger pt = {};
        pt.type = num(); pt.action = num();
        pt.has_subtype = num() != 0;
        take(&pt.subtype, sizeof pt.subtype);
        DWORD items = num();
        if (!ok || (size_t)items > (in.size() - pos) / 8) { ok = false; break; }
        for (DWORD k = 0; ok && k < items; k++) {
            (void)num();
            DWORD sz = num();
            if (!ok || (size_t)sz > in.size() - pos) { ok = false; break; }
            take(nullptr, sz);
        }
        if (ok) {
            if (!tt::try_vec_grow(res, res.size() + 1)) { ok = false; break; }
            res.push_back(pt);
        }
    }
    if (!ok) res.clear();
    return res;
}
static bool has_ip_address(void)
{
    struct ifaddrs *ifa = nullptr;
    if (getifaddrs(&ifa) != 0) return false;
    bool ok = false;
    for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || !(p->ifa_flags & IFF_UP)) continue;
        int fam = p->ifa_addr->sa_family;
        if (fam == AF_INET || fam == AF_INET6) { ok = true; break; }
    }
    freeifaddrs(ifa);
    return ok;
}
static int open_rtnetlink(void)
{
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return -1;
    struct sockaddr_nl nl = {};
    nl.nl_family = AF_NETLINK;
    nl.nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR;
    if (bind(fd, (struct sockaddr *)&nl, sizeof nl) < 0) { close(fd); return -1; }
    return fd;
}
struct failure_watch {
    static constexpr DWORD JOB_TRIGGER_STOP = 100;
    struct service { std::string name; DWORD pid = 0; uint64_t start = 0; bool over = true; int pidfd = -1; DWORD count = 0, rapid = 0; uint64_t last = 0, due = 0, last_delay = 0; sc_action act = {}; };
    struct trig_entry {
        ino_t ino = 0;
        off_t size = 0;
        struct timespec mtim = {};
        std::string hex;
        std::vector<parsed_trigger> list;
        bool disabled = false, skip = false;
        bool ip_start_fired = false, ip_stop_fired = false;
        bool noip_start_fired = false, noip_stop_fired = false;
    };
    struct job { std::string name, command; DWORD type; };
    std::map<std::string, service> all;
    std::map<std::string, trig_entry> trigs;
    struct timespec since;   /* when this session's services.exe was started (state_clock) */
    bool blind = false;      /* a running service without a pidfd (no descriptor left): scan once a second */
    int rtnl_fd = -1;
    bool ip_known = false, ip_up = false;
    static inline std::atomic<int> busy{ 0 };   /* actions that run now */
    explicit failure_watch(const struct timespec &t) : since(t) {}
    ~failure_watch()
    {
        for (auto &x : all) if (x.second.pidfd >= 0) { close(x.second.pidfd); x.second.pidfd = -1; }
        if (rtnl_fd >= 0) close(rtnl_fd);
    }

    static WINAPI DWORD act(void *p)
    {
        std::unique_ptr<job> j((job *)p);
        if (j->type == 3 /* SC_ACTION_RUN_COMMAND */) {
            tt::U16 cmd(j->command.c_str());
            if (!cmd.c_str()) return 0;
            std::vector<WCHAR> line(cmd.c_str(), cmd.c_str() + tt_wcslen(cmd.c_str()) + 1);
            struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
            si.cb = sizeof si;
            si.flags = 0x100;   /* STARTF_USESTDHANDLES, none */
            struct { HANDLE p, t; DWORD pid, tid; } pi = {};
            typedef BOOL (WINAPI *cp_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
            tt_spawn_no_job = true;
            tt_spawn_elevate = true;   /* as the service itself: LocalSystem's token on Windows */
            BOOL ok = SVC_K32("CreateProcessW", cp_t)(nullptr, line.data(), nullptr, nullptr, FALSE, 0x08000000 /* CREATE_NO_WINDOW */, nullptr,
                                                  (const WCHAR *)u"C:\\windows\\system32", &si, &pi);
            tt_spawn_elevate = false;
            tt_spawn_no_job = false;
            if (!ok) tt_log("service %s: its failure command cannot run (error %u): %s\n", j->name.c_str(), tt_get_last_error(), j->command.c_str());
            else {
                status c; c.pid = tt_linux_id(pi.pid); c.start = tt_proc_start((pid_t)c.pid); c.has_start = true;
                tt::SysvScopedLock lk(g_fail_lock);
                std::erase_if(g_fail_commands, [](const status &x) { return !alive(x); });
                if (tt::try_vec_grow(g_fail_commands, g_fail_commands.size() + 1u))
                    g_fail_commands.push_back(c);
            }
            for (HANDLE h : { pi.p, pi.t }) if (h) SVC_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(h);
        } else if (j->type == JOB_TRIGGER_STOP) {
            tt_scm_system = true;
            HANDLE scm = open_scm(1 /* SC_MANAGER_CONNECT */), h = scm ? open_service(scm, j->name, 0x24 /* SERVICE_STOP | SERVICE_QUERY_STATUS */) : nullptr;
            DWORD st[7] = {};
            BOOL ok = h && tt_ControlService(h, 1 /* SERVICE_CONTROL_STOP */, st);
            TT_TRACE("service %s: trigger stop: %s (error %u)\n", j->name.c_str(), ok ? "yes" : "no", ok ? 0 : tt_get_last_error());
            if (h) tt_CloseServiceHandle(h);
            if (scm) tt_CloseServiceHandle(scm);
            tt_scm_system = false;
        } else {   /* a restart or trigger start; not when somebody started it meanwhile, disabled or deleted it */
            tt_scm_system = true;
            HANDLE scm = open_scm(1 /* SC_MANAGER_CONNECT */), h = scm ? open_service(scm, j->name, 0x14 /* SERVICE_START | SERVICE_QUERY_STATUS */) : nullptr;
            BOOL ok = h && start_service(h);
            TT_TRACE("service %s: started by services.exe: %s (error %u)\n", j->name.c_str(), ok ? "yes" : "no", ok ? 0 : tt_get_last_error());
            if (h) tt_CloseServiceHandle(h);
            if (scm) tt_CloseServiceHandle(scm);
            tt_scm_system = false;
        }
        busy--;
        return 0;
    }
    void dispatch_job(const std::string &name, const std::string &cmd, DWORD type)
    {
        busy++;
        job *j = new (std::nothrow) job{ name, cmd, type };
        if (!j) { busy--; return; }
        typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
        HANDLE t = SVC_K32("CreateThread", ct_t)(nullptr, 0, act, j, 0, nullptr);   /* (a start takes up to 30 s) */
        if (t) SVC_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(t);
        else { delete j; busy--; }
    }
    void failed(service &s)
    {
        config c;
        if (!load_config(s.name, c)) return;
        std::vector<sc_action> a = actions_of(c);
        const uint64_t now = tt_monotonic_100ns();
        if (c.fail_reset != 0xFFFFFFFF /* INFINITE */ && now - s.last >= c.fail_reset * 10000000ull) s.count = 0;
        /* SV-9 crash-loop brake: after 5 rapid consecutive crashes (within 10s of prior restart/failure),
         * apply exponential backoff (250ms..5000ms) so delay=0/reset=0 crash loops cannot respawn endlessly. */
        constexpr uint64_t kRapidWindow = 100000000ull;   /* 10 s */
        if (s.last && now - s.last < kRapidWindow + s.last_delay) s.rapid++;
        else s.rapid = 1;
        s.count++; s.last = now; s.due = 0; s.last_delay = 0;
        if (a.empty()) return;
        s.act = a[std::min<size_t>(s.count, a.size()) - 1];
        uint64_t delay_ms = s.act.delay;
        if (s.rapid > 5 && (s.act.type == 1 || s.act.type == 3 || s.act.type == 4)) {
            uint64_t brake_ms = std::min<uint64_t>(5000ull, 250ull << std::min<DWORD>(s.rapid - 6, 5));
            if (delay_ms < brake_ms) delay_ms = brake_ms;
        }
        TT_TRACE("service %s: failure %u (rapid %u), action %u in %llu ms\n", s.name.c_str(), s.count, s.rapid, s.act.type, (unsigned long long)delay_ms);
        if (s.act.type) { s.last_delay = delay_ms * 10000ull; s.due = now + s.last_delay; }
    }
    /* looks at every installed service's state file and stored SERVICE_TRIGGER_INFO */
    void scan(bool allow_triggers)
    {
        /* an ended process's pidfd leaves the set here, whatever became of its state file (bug: DeleteService removed the
         * file first, the descriptor stayed, always readable: a full core until the session's end) */
        for (auto &x : all) {
            pollfd p = { x.second.pidfd, POLLIN, 0 };
            if (p.fd >= 0 && tt_poll_eintr(&p, 1, 0)) { close(p.fd); x.second.pidfd = -1; }
        }
        bool rtnl_changed = false;
        if (rtnl_fd >= 0) {
            char nb[512];
            for (;;) {
                ssize_t r = recv(rtnl_fd, nb, sizeof nb, MSG_DONTWAIT);
                if (r > 0) { rtnl_changed = true; continue; }
                if (r < 0 && errno == EINTR) continue;
                if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                if (r < 0 && errno == ENOBUFS) { rtnl_changed = true; continue; }
                close(rtnl_fd); rtnl_fd = -1; break;
            }
        }
        blind = false;
        std::set<std::string> seen_conf;
        DIR *d = opendir(dir().c_str());
        if (!d) return;
        while (dirent *e = readdir(d)) {
            size_t n = strlen(e->d_name);
            if (n > 5 && !strcmp(e->d_name + n - 5, ".conf")) {
                std::string name(e->d_name, n - 5);
                if (find_builtin(name) >= 0) continue;
                seen_conf.insert(name);
                struct stat cf;
                if (stat(conf_path(name).c_str(), &cf)) continue;
                trig_entry &te = trigs[name];
                if (te.ino != cf.st_ino || te.size != cf.st_size || te.mtim.tv_sec != cf.st_mtim.tv_sec || te.mtim.tv_nsec != cf.st_mtim.tv_nsec) {
                    config c;
                    if (load_config(name, c)) {
                        te.ino = cf.st_ino; te.size = cf.st_size; te.mtim = cf.st_mtim;
                        te.disabled = (c.start == 4 /* SERVICE_DISABLED */);
                        te.skip = c.deleted || is_driver_type(c.type) || runs_svchost(c.binary);
                        if (c.triggers != te.hex) {
                            te.hex = c.triggers;
                            te.list = parse_triggers(c.triggers);
                            te.ip_start_fired = te.ip_stop_fired = te.noip_start_fired = te.noip_stop_fired = false;
                        }
                    }
                }
                continue;
            }
            if (n <= 6 || strcmp(e->d_name + n - 6, ".state")) continue;
            std::string name(e->d_name, n - 6);
            if (find_builtin(name) >= 0) continue;
            struct stat f;
            if (stat(state_path(name).c_str(), &f)) continue;   /* (before the read: the time is never newer than the content) */
            bool ended;
            status st = look_status(name, &ended);
            if (!st.pid || !st.has_start || st.connected == STARTING) continue;
            service &s = all[name];
            if (s.pid != st.pid || s.start != st.start) {
                /* a new instance. One that had ended before this session is no failure now (bug: "ended at the first look" took
                 * a crash in the session's first moments for an old one, and an old stop with an error for a new one). A time
                 * still to come is old too: the clock was set back since.
                 * shortcut: set back during the session, a crash before the first look is taken for old, too rare for more */
                struct timespec now;
                clock_gettime(CLOCK_REALTIME, &now);
                auto before = [](const struct timespec &x, const struct timespec &y) { return x.tv_sec != y.tv_sec ? x.tv_sec < y.tv_sec : x.tv_nsec < y.tv_nsec; };
                const bool old = before(f.st_mtim, since) || before(now, f.st_mtim);
                if (s.pidfd >= 0) close(s.pidfd);
                s.name = name; s.pid = st.pid; s.start = st.start; s.over = old && (ended || st.state == SVC_STOPPED); s.pidfd = -1;
            }
            if (s.over) continue;
            if (st.state != SVC_STOPPED && !ended) {
                if (s.pidfd < 0) s.pidfd = pidfd_of(st);
                blind = blind || s.pidfd < 0;
                continue;
            }
            s.over = true;
            if (s.pidfd >= 0) { close(s.pidfd); s.pidfd = -1; }
            config c;
            if (ended ? st.connected : st.exit && load_config(name, c) && c.failflag) failed(s);
            if (ended) remove_socket(name, st);
        }
        closedir(d);

        /* SV-1: evaluate stored SERVICE_TRIGGER_INFO triggers (event-driven via dir_watch + lazy NETLINK_ROUTE) */
        for (auto it = trigs.begin(); it != trigs.end();) {
            if (!seen_conf.count(it->first)) it = trigs.erase(it);
            else ++it;
        }
        bool want_ip = false;
        for (const auto &kv : trigs) {
            if (kv.second.disabled || kv.second.skip) continue;
            for (const parsed_trigger &pt : kv.second.list)
                if (pt.type == 2 /* IP_ADDRESS_AVAILABILITY */) want_ip = true;
        }
        if (want_ip && rtnl_fd < 0) rtnl_fd = open_rtnetlink();
        else if (!want_ip && rtnl_fd >= 0) { close(rtnl_fd); rtnl_fd = -1; ip_known = false; }
        if (want_ip && (!ip_known || rtnl_changed)) {
            bool now_ip = has_ip_address();
            if (ip_known && now_ip != ip_up) {
                for (auto &kv : trigs) {
                    if (now_ip) { kv.second.ip_start_fired = false; kv.second.ip_stop_fired = false; }
                    else { kv.second.noip_start_fired = false; kv.second.noip_stop_fired = false; }
                }
            }
            ip_up = now_ip; ip_known = true;
        }
        if (!allow_triggers || !want_ip) return;
        /* NETWORK_MANAGER_FIRST_IP_ADDRESS_ARRIVAL_GUID {4F27F2DE-14E2-430B-A549-7CD48CBC8245} */
        static const BYTE kFirstIp[16] = { 0xDE,0xF2,0x27,0x4F, 0xE2,0x14, 0x0B,0x43, 0xA5,0x49,0x7C,0xD4,0x8C,0xBC,0x82,0x45 };
        /* NETWORK_MANAGER_LAST_IP_ADDRESS_REMOVAL_GUID  {CC4BA62A-162E-4648-847A-B6BDF993E335} */
        static const BYTE kLastIp[16]  = { 0x2A,0xA6,0x4B,0xCC, 0x2E,0x16, 0x48,0x46, 0x84,0x7A,0xB6,0xBD,0xF9,0x93,0xE3,0x35 };
        for (auto &kv : trigs) {
            trig_entry &te = kv.second;
            if (te.disabled || te.skip || te.list.empty()) continue;
            for (const parsed_trigger &pt : te.list) {
                bool fire = false;
                if (pt.type == 2 && pt.has_subtype) {
                    if (ip_up && !memcmp(&pt.subtype, kFirstIp, 16)) {
                        if (pt.action == 1 && !te.ip_start_fired) { te.ip_start_fired = true; fire = true; }
                        else if (pt.action == 2 && !te.ip_stop_fired) { te.ip_stop_fired = true; fire = true; }
                    } else if (!ip_up && !memcmp(&pt.subtype, kLastIp, 16)) {
                        if (pt.action == 1 && !te.noip_start_fired) { te.noip_start_fired = true; fire = true; }
                        else if (pt.action == 2 && !te.noip_stop_fired) { te.noip_stop_fired = true; fire = true; }
                    }
                }
                if (!fire) continue;
                status st = read_status(kv.first);
                if (pt.action == 1 && st.state == SVC_STOPPED) dispatch_job(kv.first, "", 1);
                else if (pt.action == 2 && st.state != SVC_STOPPED) dispatch_job(kv.first, "", JOB_TRIGGER_STOP);
            }
        }
    }
    /* starts what is due; ms until the next one (at most `ms`) */
    int run_due(int ms)
    {
        const uint64_t now = tt_monotonic_100ns();
        for (auto &x : all) {
            service &s = x.second;
            if (!s.due) continue;
            if (s.due > now) { ms = (int)std::min<uint64_t>((uint64_t)ms, (s.due - now + 9999) / 10000); continue; }
            s.due = 0;
            if (s.act.type == 2 /* SC_ACTION_REBOOT */) {
                tt_log("service %s: its failure action is to restart the computer: refused, a Windows program cannot do that here\n", s.name.c_str());
                continue;
            }
            config c;
            if (!load_config(s.name, c)) continue;
            std::string cmd;   /* "%1%": the number of failures ("/fail=%1%", as Windows' services console writes it) */
            const std::string &src = c.fail_command;
            const std::string cnt = std::to_string(s.count);
            size_t from = 0, p;
            bool oom = false;
            while ((p = src.find("%1%", from)) != std::string::npos) {
                size_t need = 0;
                if (!tt::checked_add(cmd.size(), p - from, &need) || !tt::checked_add(need, cnt.size(), &need) ||
                    !tt::try_str_reserve(cmd, need)) { oom = true; break; }
                cmd.append(src, from, p - from);
                cmd.append(cnt);
                from = p + 3;
            }
            if (!oom) {
                size_t need = 0;
                if (!tt::checked_add(cmd.size(), src.size() - from, &need) || !tt::try_str_reserve(cmd, need))
                    oom = true;
                else
                    cmd.append(src, from, src.size() - from);
            }
            if (oom) continue;
            if (s.act.type == 3 && cmd.empty()) continue;
            dispatch_job(s.name, cmd, s.act.type);
        }
        return ms;
    }
    std::vector<pollfd> fds() const
    {
        std::vector<pollfd> r;
        for (auto &x : all) if (x.second.pidfd >= 0) r.push_back({ x.second.pidfd, POLLIN, 0 });
        if (rtnl_fd >= 0) r.push_back({ rtnl_fd, POLLIN, 0 });
        return r;
    }
};
extern bool tt_sched_running(void) __attribute__((weak));   /* taskschd_engine.cpp */
static bool sched_running(void) { return tt_sched_running && tt_sched_running(); }
extern bool tt_sched_process_there(void) __attribute__((weak));
extern bool tt_sched_test_hook(const char *file) __attribute__((weak));
static bool test_hook(const char *file) { return tt_sched_test_hook && tt_sched_test_hook(file); }
/* the time between two looks at the session: its hosts end at the third one without a program. Asked once per host */
unsigned tt_session_look_ms(void) { return test_hook("test-fast") ? 100 : 1000; }
/* Once no installed service runs any more: waits for the svchost.exe children, the Schedule service's too, 10 s at most (one
 * can hang, and a long task does not hold the session open). False: a program of the session came. Bug: each counted its own three
 * seconds, so services.exe could end before a child that was held up or still started the boot's services */
static bool hosts_ended(unsigned look)
{
    const uint64_t end = now_ms() + 10000 / (test_hook("test-short-limit") ? 10 : 1);
    for (int gone = 0;;) {
        bool runs = tt_sched_process_there && tt_sched_process_there();   /* (not its socket: closed before it ends; one of another container on the prefix counts too: up to 10 s longer) */
        for (int g = 0; g < shared_hosts().n; g++) runs = runs || host_listed(g);
        gone = runs && now_ms() < end ? 0 : gone + 1;
        if (tt_services_session_alive()) return false;
        if (gone == 2) return true;   /* (seen twice: never at the same moment as the last one) */
        usleep(look * 200);
    }
}
/* services.exe (builtin program, as host_pid starts it): the session-0 process the service hosts are children of (Titania's
 * SCM itself is a library in every process). It holds services.lock (fd 3) and svchost.lock shared (fd 4), runs the
 * services' failure actions and ends with the session, as the hosts do (tt_svchost_main): 3 s after the last
 * user-session process, shutting down any running installed services first. */
int tt_services_main(void)
{
    /* only with services.lock at fd 3 (a program's child with the marker in its environment has not): no second one */
    struct stat a, l;
    const char *lfd = getenv("TITANIA_SERVICE_LOCKFD");
    if (!tt_service_name || strcmp(tt_service_name, "services") || !lfd || atoi(lfd) != 3 || !tt_prefix || fstat(3, &a) ||
        stat((dir() + "/services.lock").c_str(), &l) || a.st_dev != l.st_dev || a.st_ino != l.st_ino)
        return 1;
    extern void tt_unix_env_unset(const char *name);
    tt_unix_env_unset("TITANIA_SERVICE_LOCKFD"); tt_env_set("TITANIA_SERVICE_LOCKFD", nullptr);
    fcntl(3, F_SETFD, FD_CLOEXEC); fcntl(4, F_SETFD, FD_CLOEXEC);
    extern void tt_kuser_stop(void); tt_kuser_stop();   /* kuser.cpp: no program here, no clock to keep */
    struct timespec since = a.st_mtim;
    if (const char *s = getenv("TITANIA_SESSION_START")) { long long sec; long ns; if (sscanf(s, "%lld.%ld", &sec, &ns) == 2) since = { (time_t)sec, ns }; }
    tt_unix_env_unset("TITANIA_SESSION_START"); tt_env_set("TITANIA_SESSION_START", nullptr);
    dir_watch w;
    failure_watch services(since);
    bool here = true;
    const unsigned look = tt_session_look_ms();
    do {
        uint64_t next = now_ms() + look;
        bool changed = true;
        for (int idle = 0; idle < 3;) {   /* (the session is asked for once a second) */
            if (changed) services.scan(here);
            uint64_t now = now_ms();
            if (now >= next) {
                next = now + look;
                const bool was = here;
                here = tt_services_session_alive();
                idle = here || services.busy ? 0 : idle + 1;
                changed = services.blind || (!was && here);
                continue;
            }
            int ms = (int)(next - now);
            /* no action once the session is over: one that still runs delays the end but starts no other (bug: a service that
             * crashed at every start kept the session open, and was started again, for as long as it liked) */
            changed = w.wait(services.fds(), here ? services.run_due(ms) : ms);
        }
        /* (the services before the hosts: one that asks for a status starts an ended host again; and after them: a host that
         * was held up can still have started the boot's) */
    } while (!shutdown_installed_services(tt_services_session_alive) || !hosts_ended(look) || !shutdown_installed_services(tt_services_session_alive));
    for (const std::string &n : installed()) finish_marked(n);   /* the deleted ones that ran until now */
    return 0;
}
/* Process start (process.cpp, before any DllMain or entry point): Windows' always-running services are up before any
 * program of the session, so their hosts are in every process list a program takes. Bug: started by the first service
 * query, it appeared mid-run although its CreateTime (proclist.cpp session0_create_time) predates the program and the
 * lists that lacked it, as a hidden process does (AION 2 NCGuard: Win32_Service in its sweep, E0000015 at the next scan).
 * services.exe first, then every group's (a missing or crashed one started again). Cost once they run: per host an open,
 * a flock and a pid file read. */
void tt_services_process_start(void)
{
    if (tt_service_name || tt_session0 || getenv("TITANIA_SERVICE_LOCKFD")) return;
    DWORD spid = host_pid(-1, false);
    const host_groups &hg = shared_hosts();
    extern bool tt_boot_services_due(bool any);
    std::vector<int> passive_g, passive_fd;
    for (int g = 0; g < hg.n; g++) {
        if (!hg.autostart[g]) continue;
        int fd = open_lock(host_file(g, ".lock"));
        if (fd < 0) continue;
        if (tt_flock_eintr_blocked(fd, LOCK_EX | LOCK_NB)) { close(fd); continue; }   /* already running */
        bool imm = false, any_auto = false;
        if (host_name(g) == "netsvcs") any_auto = any_autostart_installed(&imm);
        if (any_auto) {
            bool failed = false;
            (void)start_host(g, fd, &failed);
            close(fd);
        } else {
            if (host_name(g) == "netsvcs") (void)tt_boot_services_due(false);
            passive_g.push_back(g);
            passive_fd.push_back(fd);
        }
    }
    if (!passive_g.empty()) {
        DWORD parent = spid ? spid : host_pid(-1, true);
        spawn_passive_svchost_batch(passive_g, passive_fd, parent, nullptr, nullptr);
        for (int fd : passive_fd) close(fd);
    }
    start_explorer_host();
}
static bool runs_svchost(const std::string &cmd);
/* What the service `name` depends on runs first, each started as by StartService, in the order of its list and with its own
 * dependencies before it, by the SCM itself (Windows does not ask whether the caller may start them). 0; 1068: one does not
 * run, or no member of a group after all were tried. What Titania runs no program for does not hold the service up. */
static DWORD start_dependencies(const std::string &name, const std::string &deps)
{
    struct link { const std::string &name; link *up; };
    static __thread link *chain;   /* the starts this one is part of: a member of a group can depend on that group */
    for (link *l = chain; l; l = l->up) if (!strcasecmp(l->name.c_str(), name.c_str())) return 1059 /* ERROR_CIRCULAR_DEPENDENCY */;
    const std::vector<std::string> list = dep_list(deps);
    config c;
    const bool was = tt_scm_system;
    tt_scm_system = true;
    link self = { name, chain };
    chain = &self;
    HANDLE scm = open_scm(1 /* SC_MANAGER_CONNECT */);
    auto runs = [&](const std::string &d) {
        config x;   /* not installed: a service of Windows that has no entry here, or (Windows: 1075) none at all */
        if (find_builtin(d) < 0 && (!load_config(d, x) || is_driver_type(x.type) || runs_svchost(x.binary))) return true;
        dir_watch w;
        HANDLE h = open_service(scm, d, 0x14 /* SERVICE_START | SERVICE_QUERY_STATUS */);
        bool ok = h && (start_service(h) || tt_get_last_error() == ERROR_SERVICE_ALREADY_RUNNING);
        if (h) tt_CloseServiceHandle(h);
        if (!ok || find_builtin(d) >= 0) return ok;
        status s;   /* as long as it reports progress: 30 s for a step */
        DWORD step;
        do { step = s.checkpoint; s = wait_status(w, d, 30000, [&](const status &x) { return x.state != SVC_START_PENDING || x.checkpoint != step; }); }
        while (s.state == SVC_START_PENDING && s.checkpoint != step);
        return s.state >= SVC_RUNNING;   /* (a paused one too) */
    };
    DWORD err = 0;
    for (const std::string &d : list) {
        bool ok = false, known = false;
        if (d[0] != '+') ok = runs(d);
        else {
            for (const std_svc &b : builtins) if (b.group && !strcasecmp(b.group, d.c_str() + 1)) ok = b.running || ok;
            for (const std::string &n : ok ? std::vector<std::string>() : installed())
                if (load_config(n, c = {}) && !strcasecmp(c.group.c_str(), d.c_str() + 1)) { known = true; ok = (c.start != 4 && runs(n)) || ok; }
            ok = ok || !known;   /* (a group without a member here is one of Windows' own: "NetworkProvider", "TDI") */
        }
        if (!ok) { TT_TRACE("StartService(%s): %s does not run\n", name.c_str(), d.c_str()); err = 1068 /* ERROR_SERVICE_DEPENDENCY_FAIL */; break; }
    }
    if (scm) tt_CloseServiceHandle(scm);
    chain = self.up;
    tt_scm_system = was;
    return err;
}
static bool host_running(int b) { return !strcasecmp(builtins[b].name, "Schedule") && sched_running(); }
static BOOL start_service(HANDLE h, const char *args_data, size_t args_len)
{
    svc_handle s; view v;
    if (!service_of(h, s) || !view_of(s, v)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!service_has(s, 0x10 /* SERVICE_START */)) return FALSE;
    if (v.deleted) { tt_set_last_error(ERROR_SERVICE_DISABLED); return FALSE; }   /* (not 1072, and in every state: Windows 26100, run 24, q1440.del.*) */
    if (s.builtin >= 0 && builtins[s.builtin].host) {   /* it really starts (Low: StartService("Schedule") only marked it) */
        if (host_running(s.builtin)) { tt_set_last_error(ERROR_SERVICE_ALREADY_RUNNING); return FALSE; }
        if (demand_start_raw(builtins[s.builtin].name, args_data, args_len, sched_running, true)) return TRUE;
        tt_set_last_error(ERROR_SERVICE_NEVER_STARTED);
        return FALSE;
    }
    if (v.st.state != SVC_STOPPED) { tt_set_last_error(ERROR_SERVICE_ALREADY_RUNNING); return FALSE; }
    if (s.builtin >= 0) {
        const std_svc &b = builtins[s.builtin];
        DWORD saved_err = tt_get_last_error();
        DWORD spid = host_pid(-1, true);
        {
            db_lock lk;
            if (read_status(b.name).state == SVC_RUNNING || __atomic_load_n(&builtin_started[s.builtin], __ATOMIC_ACQUIRE)) {
                tt_set_last_error(ERROR_SERVICE_ALREADY_RUNNING);
                return FALSE;
            }
            status st; st.type = b.type; st.state = SVC_RUNNING; st.controls = b.controls; st.pid = spid;
            if (!spid || write_status(b.name, st))
                __atomic_store_n(&builtin_started[s.builtin], true, __ATOMIC_RELEASE);
            else
                __atomic_store_n(&builtin_started[s.builtin], false, __ATOMIC_RELEASE);
        }
        tt_set_last_error(saved_err);
        kick_watches();
        return TRUE;
    }
    if (v.start == 4 /* SERVICE_DISABLED */) { tt_set_last_error(ERROR_SERVICE_DISABLED); return FALSE; }
    const std::string pre_conf_binary = v.binary;
    {
        bool key_missing = false;
        registry_overlay(v.name, v, nullptr, &key_missing);   /* SCM-7: live ImagePath/Type; keep .conf Start for DISABLED check */
        if (key_missing) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    }
    if (is_driver_type(v.type)) {
        std::string unix_path;
        DWORD err = 0;
        if (!resolve_driver_unix_path(v.binary, unix_path, err)) {
            TT_TRACE("StartService(%s): driver image %s missing (error %u)\n", v.name.c_str(), v.binary.c_str(), err);
        } else if ((err = validate_driver_pe(unix_path)) != 0) {
            TT_TRACE("StartService(%s): driver image %s invalid PE (error %u)\n", v.name.c_str(), v.binary.c_str(), err);
        } else {
            err = 1275 /* ERROR_DRIVER_BLOCKED */;
            tt_log_unsupported_driver(v.binary, v.name);
        }
        status st; st.type = v.type; st.state = SVC_STOPPED; st.exit = err;
        (void)write_status(v.name, st);   /* (the call fails with that error anyway) */
        tt_set_last_error(err);
        return FALSE;
    }
    if (!(v.type & 0x30)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (DWORD err = v.deps.empty() ? 0 : start_dependencies(v.name, v.deps)) { tt_set_last_error(err); return FALSE; }
    const int timeout_ms = pipe_timeout_ms();
    status st; st.type = v.type;
    DWORD share_pid = 0;
    uint64_t share_start = 0;
    {   /* one start at a time, whichever process asks: the first one writes START_PENDING, the others see it (bug: two
         * callers both read "stopped" and ran the service twice) */
        db_lock lk;
        if (!lk.ok) return FALSE;
        config c;
        if (!load_config(v.name, c) || c.deleted) { tt_set_last_error(ERROR_SERVICE_DISABLED); return FALSE; }
        if (read_status(v.name).state != SVC_STOPPED) { tt_set_last_error(ERROR_SERVICE_ALREADY_RUNNING); return FALSE; }
        /* Preserve direct .conf rewrites made while waiting on scm.lock (fix_services_1440.sh deleted-again). */
        if (c.binary == pre_conf_binary) {
            bool key_missing = false;
            registry_overlay(v.name, c, nullptr, &key_missing);
            if (key_missing) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
        }
        v.binary = c.binary; v.type = c.type; st.type = c.type;   /* (changed while this waited for the lock or for what it depends on) */
        remove_socket(v.name, raw_status(v.name));   /* a crashed instance's */
        DWORD err = 0;
        if (!args_len) unlink(args_path(v.name).c_str());
        else err = write_atomic(args_path(v.name), args_data, args_len, false);
        /* SCM-6 (Win11 RUN24 HC 1): SERVICE_WIN32_SHARE_PROCESS joins an already-running dispatcher with identical ImagePath */
        if (!err && (v.type & 0x20u) && !(v.type & 0x10u) && !v.binary.empty()) {
            std::string want_cmd = system_expand(v.binary);
            for (const std::string &other : installed()) {
                if (!strcasecmp(other.c_str(), v.name.c_str())) continue;
                config oc;
                if (!load_config(other, oc) || oc.deleted) continue;
                registry_overlay(other, oc, nullptr, nullptr);
                if (!(oc.type & 0x20u) || (oc.type & 0x10u)) continue;
                if (strcasecmp(system_expand(oc.binary).c_str(), want_cmd.c_str())) continue;
                status ost = read_status(other);
                if (ost.state != SVC_STOPPED && ost.connected > 0 && ost.pid && ost.has_start && alive(ost)) {
                    share_pid = ost.pid;
                    share_start = ost.start;
                    break;
                }
            }
        }
        st.state = SVC_START_PENDING; st.wait = (DWORD)timeout_ms; st.pid = (DWORD)getpid(); st.connected = STARTING;
        if (!err) err = write_status(v.name, st);
        if (err) { tt_set_last_error(err); return FALSE; }
    }
    if (share_pid) {
        std::string ans;
        DWORD cerr = ctl_request(v.name, share_pid, share_start, CTL_TAG, 0, timeout_ms, &ans, "start");
        if (!cerr) {
            char *end = nullptr;
            unsigned long rc = !ans.empty() ? strtoul(ans.c_str(), &end, 10) : ERROR_SERVICE_NOT_IN_EXE;
            if (end && !*end && rc == 0) return TRUE;
            DWORD fail_err = (end && !*end && rc) ? (DWORD)rc : ERROR_SERVICE_NOT_IN_EXE;
            status stopped; stopped.type = st.type; stopped.state = SVC_STOPPED;
            (void)write_status(v.name, stopped);
            tt_set_last_error(fail_err);
            return FALSE;
        }
        if (cerr == ERROR_SERVICE_REQUEST_TIMEOUT) {
            status stopped; stopped.type = st.type; stopped.state = SVC_STOPPED;
            (void)write_status(v.name, stopped);
            tt_set_last_error(ERROR_SERVICE_REQUEST_TIMEOUT);
            return FALSE;
        }
        /* Shared host exited in the race window: fall through to spawning a fresh process. */
    }
    dir_watch w;
    /* the image as a Windows process; TITANIA_SERVICE tells its dispatcher which service it is. Its environment is
     * the system's, as services.exe gives it (the process builds it at start: src/process.cpp, the machine variables
     * and HKLM's, none of HKCU's), and it starts in System32: nothing of the caller's (review 162 M4: an unelevated
     * caller with SERVICE_START chose PATH, DLL search and all, of a process that runs elevated) */
    tt::U16 mark(("TITANIA_SERVICE=" + v.name).c_str());
    if (!mark.c_str()) {
        st.state = SVC_STOPPED; st.wait = 0; st.exit = ERROR_NOT_ENOUGH_MEMORY; st.pid = 0; st.connected = 0;
        (void)write_status(v.name, st);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    std::vector<WCHAR> block(mark.c_str(), mark.c_str() + tt_wcslen(mark.c_str()) + 1);
    block.push_back(0);
    std::string line = system_expand(v.binary);   /* (Windows 26100, run 24, q1440.path.*) */
    if (line.empty()) {
        st.state = SVC_STOPPED; st.wait = 0; st.exit = ERROR_PATH_NOT_FOUND; st.pid = 0; st.connected = 0;
        (void)write_status(v.name, st);
        tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return FALSE;
    }
    const bool nt = !line.compare(0, 4, "\\??\\");
    if (!strncasecmp(line.c_str(), "system32\\", 9)) line = "C:\\windows\\" + line;
    tt::U16 cmd(line.c_str());
    if (!cmd.c_str()) {
        st.state = SVC_STOPPED; st.wait = 0; st.exit = ERROR_NOT_ENOUGH_MEMORY; st.pid = 0; st.connected = 0;
        (void)write_status(v.name, st);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    std::vector<WCHAR> cmdline(cmd.c_str(), cmd.c_str() + tt_wcslen(cmd.c_str()) + 1);
    struct { DWORD cb; WCHAR *r, *desk, *title; DWORD x, y, w, h, cx, cy, fill, flags; WORD show, r2; void *r3; HANDLE in, out, err; } si = {};
    si.cb = sizeof si;
    si.flags = 0x100;   /* STARTF_USESTDHANDLES, none (/dev/null): as services.exe's children, not the caller's fds 0-2 (a
                         * pipe the caller reads `sc start` through would never see EOF while the service runs) */
    struct { HANDLE p, t; DWORD pid, tid; } pi = {};
    typedef BOOL (WINAPI *cp_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
    tt_spawn_no_job = true;
    tt_spawn_elevate = true;   /* a service runs with the service's token (LocalSystem's on Windows), whoever may start it */
    BOOL ok = !nt && SVC_K32("CreateProcessW", cp_t)(nullptr, cmdline.data(), nullptr, nullptr, FALSE, 0x400 /* CREATE_UNICODE_ENVIRONMENT */ | 0x08000000 /* CREATE_NO_WINDOW */ | 4 /* CREATE_SUSPENDED */,
                                          block.data(), (const WCHAR *)u"C:\\windows\\system32", &si, &pi);
    tt_spawn_elevate = false;
    tt_spawn_no_job = false;
    st.connected = 0;
    if (!ok) {
        DWORD err = nt ? 123 /* ERROR_INVALID_NAME */ : tt_get_last_error();
        const DWORD attr = err == 2 ? SVC_K32("GetFileAttributesW", DWORD (WINAPI *)(const WCHAR *))(cmd.c_str()) : ~0u;
        if (attr != ~0u && (attr & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */)) err = ERROR_ACCESS_DENIED;
        tt_log("StartService(%s): cannot run %s (error %u)\n", v.name.c_str(), v.binary.c_str(), err);
        st.state = SVC_STOPPED; st.wait = 0; st.exit = err; st.pid = 0; (void)write_status(v.name, st);
        tt_set_last_error(err == 2 || err == 3 ? 2 : err);
        return FALSE;
    }
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    /* the host PID: the state file's liveness check. Written before the process runs: from its first step on the file is
     * the service's (bug: written while it ran, so a quick service's "running" could be replaced by this "start pending") */
    typedef DWORD (WINAPI *gpid_t)(HANDLE);
    DWORD pid = tt_linux_id(SVC_K32("GetProcessId", gpid_t)(pi.p));
    uint64_t proc_start = pid ? tt_proc_start((pid_t)pid) : 0;
    st.pid = pid; (void)write_status(v.name, st);
    record_started_service(pid, proc_start);   /* SCM-3: track process for session-end reaping even if it stays after STOPPED */
    SVC_K32("ResumeThread", DWORD (WINAPI *)(HANDLE))(pi.t);
    SVC_K32("CloseHandle", ch_t)(pi.t);
    TT_TRACE("StartService(%s): pid %u\n", v.name.c_str(), pid);
    /* Windows returns once the dispatcher has connected and ServiceMain runs */
    status now = wait_status(w, v.name, timeout_ms, [](const status &x) { return x.connected || x.state != SVC_START_PENDING; });
    if (now.connected || (now.state != SVC_START_PENDING && now.state != SVC_STOPPED)) {
        SVC_K32("CloseHandle", ch_t)(pi.p);
        return TRUE;
    }
    if (now.state == SVC_STOPPED) {
        SVC_K32("CloseHandle", ch_t)(pi.p);
        tt_set_last_error(now.exit == ERROR_SERVICE_NOT_IN_EXE ? ERROR_SERVICE_NOT_IN_EXE : ERROR_SERVICE_REQUEST_TIMEOUT);
        return FALSE;
    }
    /* SCM-8 (Win11 RUN25 HT 5): check once more if it connected right at deadline; otherwise terminate and set STOPPED. */
    status cur = raw_status(v.name);
    if (cur.connected > 0) {
        SVC_K32("CloseHandle", ch_t)(pi.p);
        return TRUE;
    }
    tt_log("StartService(%s): the process did not call StartServiceCtrlDispatcher\n", v.name.c_str());
    SVC_K32("TerminateProcess", BOOL (WINAPI *)(HANDLE, UINT))(pi.p, 0);
    SVC_K32("WaitForSingleObject", DWORD (WINAPI *)(HANDLE, DWORD))(pi.p, 2000);
    SVC_K32("CloseHandle", ch_t)(pi.p);
    {
        db_lock lk;
        if (lk.ok) {
            status cur2 = raw_status(v.name);
            if (cur2.pid == pid && (!cur2.has_start || cur2.start == proc_start) && !cur2.connected) {
                status stopped; stopped.type = st.type; stopped.state = SVC_STOPPED;
                (void)write_status(v.name, stopped);
                remove_socket(v.name, cur2);
            }
        }
    }
    tt_set_last_error(ERROR_SERVICE_REQUEST_TIMEOUT);
    return FALSE;
}
static WINAPI BOOL tt_StartServiceW(HANDLE h, DWORD argc, const WCHAR **argv)
{
    tt::TryBuf packed;
    if (argc && argv) {
        if (!tt_probe_read_array(argv, argc, sizeof(argv[0]))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        for (DWORD i = 0; i < argc; i++) {
            const WCHAR *p = nullptr;
            tt_read_once(p, &argv[i]);
            if (p) {
                std::string s;
                if (!probe_w8(p, s, false)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
                std::string esc = escape(s);
                if (!packed.append(esc.data(), esc.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            }
            if (!packed.append("\n", 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
    }
    return start_service(h, packed.data(), packed.size());
}
static WINAPI BOOL tt_StartServiceA(HANDLE h, DWORD argc, const char **argv)
{
    tt::TryBuf packed;
    if (argc && argv) {
        if (!tt_probe_read_array(argv, argc, sizeof(argv[0]))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        for (DWORD i = 0; i < argc; i++) {
            const char *p = nullptr;
            tt_read_once(p, &argv[i]);
            if (p) {
                std::string s;
                if (!probe_a8(p, s, false)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
                std::string esc = escape(s);
                if (!packed.append(esc.data(), esc.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            }
            if (!packed.append("\n", 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
    }
    return start_service(h, packed.data(), packed.size());
}
/* the right a control needs (SERVICE_STOP, _PAUSE_CONTINUE, _INTERROGATE, _USER_DEFINED_CONTROL); 0: a control
 * no caller may send (SHUTDOWN, PRESHUTDOWN and the others only the SCM sends; 11..127, above 255):
 * ERROR_INVALID_PARAMETER, as Windows (review 162 H1: they went to the service without any right) */
DWORD control_right(DWORD code)
{
    if (code == 1) return 0x20;
    if (code == 2 || code == 3 || (code >= 6 && code <= 10)) return 0x40;   /* pause, continue, paramchange, netbind* */
    if (code == 4) return 0x80;
    if (code >= 128 && code <= 255) return 0x100;
    return 0;
}
static BOOL control(HANDLE h, DWORD code, DWORD *out, bool *filled = nullptr, bool with_pid = false)
{
    svc_handle s; view v;
    auto emit = [&](const status &st) {
        if (out) {
            fill_status(st, out);
            if (with_pid) {
                view tmp = v;
                tmp.st = st;
                out[7] = status_pid(tmp);
                out[8] = 0;
            }
        }
        if (filled) *filled = true;
    };
    if (!service_of(h, s) || !view_of(s, v)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    DWORD need = control_right(code);
    if (!need) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!service_has(s, need)) return FALSE;
    if (s.builtin >= 0) {
        const std_svc &b = builtins[s.builtin];
        if (v.st.state == SVC_STOPPED) {
            emit(v.st);
            tt_set_last_error(ERROR_SERVICE_NOT_ACTIVE);
            return FALSE;
        }
        if (code == 4 /* INTERROGATE */) {
            emit(v.st);
            return TRUE;
        }
        bool ok_code = (code == 1 && (v.st.controls & 1 /* ACCEPT_STOP */)) ||
                       ((code == 2 || code == 3) && (v.st.controls & 2 /* ACCEPT_PAUSE_CONTINUE */)) ||
                       (code == 6 && (v.st.controls & 8 /* ACCEPT_PARAMCHANGE */)) ||
                       (code >= 7 && code <= 10 && (v.st.controls & 0x10 /* ACCEPT_NETBINDCHANGE */)) ||
                       (code >= 128 && code <= 255);
        if (!ok_code) {
            emit(v.st);
            tt_set_last_error(ERROR_INVALID_SERVICE_CONTROL);
            return FALSE;
        }
        if (code == 1 /* SERVICE_CONTROL_STOP */ && !b.running) {
            DWORD saved_err = tt_get_last_error();
            {
                db_lock lk;
                if (read_status(b.name).state != SVC_RUNNING && !__atomic_load_n(&builtin_started[s.builtin], __ATOMIC_ACQUIRE)) {
                    v.st.type = b.type; v.st.state = SVC_STOPPED; v.st.controls = 0; v.st.pid = 0; v.shared = false;
                    emit(v.st); tt_set_last_error(ERROR_SERVICE_NOT_ACTIVE); return FALSE;
                }
                __atomic_store_n(&builtin_started[s.builtin], false, __ATOMIC_RELEASE);
                status stopped; stopped.type = b.type; stopped.state = SVC_STOPPED;
                (void)write_status(b.name, stopped);
            }
            tt_set_last_error(saved_err);
            kick_watches();
            v.st.type = b.type;
            v.st.state = SVC_STOPPED;
            v.st.controls = 0;
            v.st.pid = 0;
            v.shared = false;
            emit(v.st);
            return TRUE;
        }
        emit(v.st);
        tt_set_last_error(ERROR_ACCESS_DENIED);   /* system services: not ours to stop */
        return FALSE;
    }
    if (v.st.state == SVC_STOPPED) { emit(v.st); tt_set_last_error(ERROR_SERVICE_NOT_ACTIVE); return FALSE; }
    /* Windows 26100 (run 24, q1440.control.*): one that stops takes nothing; one that starts INTERROGATE, and STOP if it accepts it */
    if (v.st.state == SVC_STOP_PENDING || (v.st.state == SVC_START_PENDING && code != 4 && code != 1)) {
        emit(v.st);
        tt_set_last_error(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
        return FALSE;
    }
    bool ok_code = code == 4 || (code == 1 && (v.st.controls & 1 /* ACCEPT_STOP */)) || ((code == 2 || code == 3) && (v.st.controls & 2 /* ACCEPT_PAUSE_CONTINUE */)) ||
                   (code == 6 && (v.st.controls & 8 /* ACCEPT_PARAMCHANGE */)) || (code >= 7 && code <= 10 && (v.st.controls & 0x10 /* ACCEPT_NETBINDCHANGE */)) ||
                   (code >= 128 && code <= 255);
    if (!ok_code) { emit(v.st); tt_set_last_error(ERROR_INVALID_SERVICE_CONTROL); return FALSE; }
    char tag[8];
    std::string r;
    DWORD reply = ctl_request(v.name, v.st.pid, v.st.start, test_env("TITANIA_TEST_SCM_TAG", tag) ? tag : CTL_TAG, code, answer_ms(), &r);
    if (!reply) {
        reply = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
        char *end = nullptr;
        unsigned long e = strtoul(r.c_str(), &end, 10);
        if (!r.empty() && end && !*end) reply = (DWORD)e;
        else if (!r.compare(0, 9, "badproto\t")) tt_log("ControlService(%s): the service's dispatcher speaks protocol %s, not %d (another Titania version)\n", v.name.c_str(), r.c_str() + 9, CTL_PROTO);
    }
    status now = read_status(v.name);
    now.type = v.type;
    emit(now);
    if (reply) { tt_set_last_error(reply); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_ControlService(HANDLE h, DWORD code, DWORD *st)
{
    if (!st || !tt_mem_writable(st, 7 * sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    return control(h, code, st);
}
static WINAPI BOOL tt_ControlServiceExW(HANDLE h, DWORD code, DWORD level, void *params)
{
    if (level != 1) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    if (!params || !tt_mem_writable(params, 2 * sizeof(void *) + 9 * sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_ADDRESS_);
        return FALSE;
    }
    DWORD st[9] = {};
    bool filled = false;
    BOOL r = control(h, code, st, &filled, true);
    if (filled) memcpy((BYTE *)params + 2 * sizeof(void *), st, sizeof st);   /* SERVICE_CONTROL_STATUS_REASON_PARAMS: ..., ServiceStatus (process form) */
    return r;
}
static WINAPI BOOL tt_ControlServiceExA(HANDLE h, DWORD code, DWORD level, void *params) { return tt_ControlServiceExW(h, code, level, params); }

/* ---- names and enumeration ---- */
static std::vector<std::string> installed(void)
{
    std::vector<std::string> r;
    DIR *d = opendir(dir().c_str());
    if (!d) return r;
    while (dirent *e = readdir(d)) {
        size_t n = strlen(e->d_name);
        if (n > 5 && !strcmp(e->d_name + n - 5, ".conf")) { config c; if (load_config(std::string(e->d_name, n - 5), c)) r.push_back(c.name); }
    }
    closedir(d);
    std::sort(r.begin(), r.end(), [](const std::string &a, const std::string &b) { return strcasecmp(a.c_str(), b.c_str()) < 0; });
    return r;
}

/* ---- SERVICE_AUTO_START: the boot of a prefix session ----
 * Windows' SCM starts the auto-start services at boot, each after its dependencies (DependOnService) have reported
 * SERVICE_RUNNING; delayed ones (DelayedAutoStart) about 120 s later. Here the boot is the first prefix session since the
 * host booted (taskschd_engine.cpp first_since; delayed: 120 s into a session), run by its shared svchost.exe
 * (tt_svchost_main, the netsvcs group's): one per prefix session (its svchost-<g>.lock), a session-0 process no
 * program waits for and that no service
 * process starts a session through. Only installed Win32 services (CreateService: a .conf) are candidates, not the
 * standard ones (no process of their own) or drivers; an image that is svchost.exe is not run either (Titania's
 * svchost hosts no ServiceDll). A service in a dependency cycle (Windows: ERROR_CIRCULAR_DEPENDENCY) or whose dependency
 * failed (ERROR_SERVICE_DEPENDENCY_FAIL) is not started. Started as StartService starts
 * a service (its process, token and lifetime: running until stopped). TITANIA_NO_AUTOSTART_SERVICES=1 turns it off. */
enum { AS_NEW, AS_VISITING, AS_RUNNING, AS_FAILED };
/* the program a service's command line runs is svchost.exe: its file name (quoted, or up to the first space), not a
 * substring (mysvchost.exe, an argument naming svchost.exe); CreateProcess adds a missing .exe */
static bool runs_svchost(const std::string &cmd)
{
    size_t b = cmd[0] == '"', e = cmd.find(b ? '"' : ' ', b);
    std::string img = cmd.substr(b, e == std::string::npos ? std::string::npos : e - b);
    size_t sl = img.find_last_of("\\/");
    if (sl != std::string::npos) img.erase(0, sl + 1);
    return !strcasecmp(img.c_str(), "svchost.exe") || !strcasecmp(img.c_str(), "svchost");
}
static bool autostart(const std::string &name, std::map<std::string, int> &mark, HANDLE scm)
{
    int &m = mark[lower(name)];   /* (map references stay valid across inserts) */
    if (m != AS_NEW) return m == AS_RUNNING;   /* AS_VISITING: a cycle */
    m = AS_VISITING;
    config c;
    bool ok = load_config(name, c) && c.start != 4 && (c.type & 0x30) && !is_driver_type(c.type);
    for (const std::string &dep : ok ? dep_list(c.deps) : std::vector<std::string>()) {
        config x;   /* (groups and what is not installed: start_service) */
        if (dep[0] != '+' && find_builtin(dep) < 0 && load_config(dep, x) && !(ok = autostart(dep, mark, scm))) break;
    }
    if (ok && read_status(c.name).state == SVC_STOPPED) {
        if (runs_svchost(c.binary)) ok = false;
        else {
            HANDLE h = open_service(scm, c.name, 0x14 /* SERVICE_START | SERVICE_QUERY_STATUS */);
            ok = h && start_service(h);
            if (h) tt_CloseServiceHandle(h);
            /* dependents start once it runs (start_service returns when its dispatcher has connected) */
            dir_watch w;
            ok = ok && wait_status(w, c.name, 30000, [](const status &s) { return s.state != SVC_START_PENDING; }).state == SVC_RUNNING;
        }
        TT_TRACE("auto-start %s: %s\n", c.name.c_str(), ok ? "running" : "not started");
    }
    m = ok ? AS_RUNNING : AS_FAILED;
    return ok;
}
static bool any_autostart_installed(bool *immediate)
{
    bool any = false;
    if (immediate) *immediate = false;
    for (const std::string &n : installed()) {
        config c;
        if (!load_config(n, c) || c.start != 2) continue;
        any = true;
        if (!c.delayed && immediate) *immediate = true;
    }
    return any;
}
/* the auto-start services (delayed: the DelayedAutoStart ones); called by the session's shared svchost.exe */
void tt_services_autostart(bool delayed)
{
    if (!tt_prefix) return;
    std::map<std::string, int> mark;
    tt_scm_system = true;   /* the SCM itself starts them, whatever the services' descriptors grant (this thread only) */
    HANDLE scm = open_scm(1 /* SC_MANAGER_CONNECT */);
    for (const std::string &n : scm ? installed() : std::vector<std::string>()) {
        config c;
        /* no more once services.exe is gone: the session is over, nobody would stop them (bug: a host held up for longer than
         * hosts_ended waits started the rest) */
        if (!host_listed(-1)) break;
        if (load_config(n, c) && c.start == 2 && (c.delayed != 0) == delayed) autostart(n, mark, scm);
    }
    if (!host_listed(-1)) shutdown_installed_services(tt_services_session_alive);   /* the one that it still started */
    if (scm) tt_CloseServiceHandle(scm);
    tt_scm_system = false;
}
template <class C> static BOOL name_lookup(HANDLE scm, const C *raw_in, C *out, DWORD *len, bool display)
{
    if (!is_scm(scm)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!len) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cur_len = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_copy(&cur_len, len, sizeof(cur_len))) {
        tt_set_last_error(ERROR_INVALID_ADDRESS_);
        return FALSE;
    }
    if (!raw_in) {
        if constexpr (sizeof(C) == 1) {
            if (!out) { DWORD one = 1; (void)tt_poke_copy(len, &one, sizeof one); }
        }
        tt_set_last_error(ERROR_INVALID_ADDRESS_);
        return FALSE;
    }
    std::string in;
    bool in_ok = false;
    if constexpr (sizeof(C) == 1) in_ok = probe_a8(raw_in, in, false);
    else in_ok = probe_w8(raw_in, in, false);
    if (!in_ok) {
        tt_set_last_error(ERROR_INVALID_ADDRESS_);
        return FALSE;
    }
    std::string r;
    for (int k = 0; k < NBUILTIN && r.empty(); k++) if (!strcasecmp(display ? builtins[k].name : builtins[k].display, in.c_str())) r = display ? builtins[k].display : builtins[k].name;
    if (r.empty()) for (const std::string &n : installed()) {
        config c; if (!load_config(n, c)) continue;
        if (!strcasecmp(display ? c.name.c_str() : c.display.c_str(), in.c_str())) { r = display ? c.display : c.name; break; }
    }
    if (r.empty()) {
        if constexpr (sizeof(C) == 1) {
            if (!out || cur_len == 0) {
                DWORD one = 1;
                if (!tt_poke_copy(len, &one, sizeof one)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
            } else {
                C zero = 0;
                if (!tt_poke_copy(out, &zero, sizeof zero)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
            }
        } else {
            if (!out || cur_len < 2) {
                DWORD two = 2;
                if (!tt_poke_copy(len, &two, sizeof two)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
            } else {
                C zero = 0;
                if (!tt_poke_copy(out, &zero, sizeof zero)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
            }
        }
        tt_set_last_error(ERROR_SERVICE_DOES_NOT_EXIST);
        return FALSE;
    }
    std::vector<C> o;   /* UTF-16, or the ANSI code page for the A call (bug: UTF-8 bytes widened one by one) */
    if constexpr (sizeof(C) == 1) {
        std::string a;
        if (!ua_try(r, a)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        o.assign(a.begin(), a.end());
        /* Windows GetServiceDisplayNameA / GetServiceKeyNameA report needed size in UTF-16 bytes
         * (2 * wlen) on insufficient buffer and leave *len unchanged on success (advapi32:service). */
        int wn = tt_utf8_to_utf16(r.c_str(), -1, nullptr, 0);
        DWORD wbytes = (DWORD)((wn > 1 ? wn - 1 : 0) * 2);
        if (!out || cur_len < o.size() + 1) {
            if (!tt_poke_copy(len, &wbytes, sizeof wbytes)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
            return FALSE;
        }
        if (!tt_mem_writable(out, (o.size() + 1) * sizeof(C))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        C zero = 0;
        if ((!o.empty() && !tt_poke_copy(out, o.data(), o.size())) ||
            !tt_poke_copy(out + o.size(), &zero, sizeof zero)) {
            tt_set_last_error(ERROR_INVALID_ADDRESS_);
            return FALSE;
        }
        return TRUE;
    } else {
        tt::U16 w(r.c_str());
        if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        o.assign(w.c_str(), w.c_str() + tt_wcslen(w.c_str()));
    }
    if (!out || cur_len < o.size() + 1) {
        if (out && cur_len > 0) {
            C zero = 0;
            (void)tt_poke_copy(out, &zero, sizeof zero);
        }
        DWORD need = (DWORD)o.size();
        if (!tt_poke_copy(len, &need, sizeof need)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    if (!tt_mem_writable(out, (o.size() + 1) * sizeof(C))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    C zero = 0;
    DWORD written = (DWORD)o.size();
    if ((!o.empty() && !tt_poke_copy(out, o.data(), o.size() * sizeof(C))) ||
        !tt_poke_copy(out + o.size(), &zero, sizeof zero) ||
        !tt_poke_copy(len, &written, sizeof written)) {
        tt_set_last_error(ERROR_INVALID_ADDRESS_);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_GetServiceDisplayNameW(HANDLE scm, const WCHAR *n, WCHAR *out, DWORD *len) { return name_lookup(scm, n, out, len, true); }
static WINAPI BOOL tt_GetServiceDisplayNameA(HANDLE scm, const char *n, char *out, DWORD *len) { return name_lookup(scm, n, out, len, true); }
static WINAPI BOOL tt_GetServiceKeyNameW(HANDLE scm, const WCHAR *n, WCHAR *out, DWORD *len) { return name_lookup(scm, n, out, len, false); }
static WINAPI BOOL tt_GetServiceKeyNameA(HANDLE scm, const char *n, char *out, DWORD *len) { return name_lookup(scm, n, out, len, false); }
/* EnumServicesStatus(Ex)(A/W): the services of a type and state (and group) in name order. Checks
 * as Windows: the handle, the two output pointers (ERROR_INVALID_ADDRESS, untouched), type and state
 * (ERROR_INVALID_PARAMETER), SC_MANAGER_ENUMERATE_SERVICE (ERROR_ACCESS_DENIED), an unknown group
 * (ERROR_SERVICE_DOES_NOT_EXIST). What does not fit: ERROR_MORE_DATA, *need the bytes the rest takes
 * (in UTF-16 sizes for the A calls too, as Windows reports), *resume where to go on. The array comes
 * first, the strings after the entries that fit. */
static size_t wlen(const std::string &s) { return utf16_len(s); }
template <class C> static void put_str(C *&p, const std::string &s, C **slot)
{
    *slot = p;
    if constexpr (sizeof(C) == 1) { memcpy(p, s.c_str(), s.size() + 1); p += s.size() + 1; return; }
    size_t n = wlen(s);
    write_utf16_str((WCHAR *)p, s, n);
    p += n;
}
/* Resume handles this process was given: the position the list had reached, and the last service returned (its name;
 * the handle is the position plus a multiple of 65536 when that stands for another name already). The next call goes on after
 * that name (bug: at the position: a service deleted or created in between was left out or given twice). Entries are refcounted
 * so concurrent/interleaved enumerations sharing a cursor cannot evict each other, and each page advance/completion retires the
 * previous handle; no artificial cap evicts live cursors. A handle that is not known is a position. */
struct ResumeSlot { std::string last; uint32_t refs; };
static pthread_mutex_t g_resume_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, ResumeSlot> g_resume;
static uint16_t g_resume_tag = 0;   /* advances on retire (1..0xFFFF) so retired handles are not immediately reused */
static DWORD resume_handle(DWORD pos, const std::string &last)
{
    tt::SysvScopedLock l(g_resume_lock);
    DWORD lo = pos & 0xFFFFu;
    DWORD start_h = ((DWORD)g_resume_tag << 16) | lo;
    if (!start_h) start_h = 0x10000u | lo;
    DWORD h = start_h;
    for (;;) {
        auto it = g_resume.find(h);
        if (it == g_resume.end()) break;
        if (it->second.last == last) {
            if (it->second.refs < UINT32_MAX) it->second.refs++;
            return h;
        }
        DWORD next = h + 0x10000u;
        if (!next) next = 0x10000u;
        if (next == start_h) return start_h;
        h = next;
    }
    size_t extra = 0;
    if (tt::checked_add(last.size(), (size_t)1u, &extra) && tt::try_hash_insert_probe(g_resume, extra))
        g_resume.emplace(h, ResumeSlot{ last, 1u });
    return h;
}
static void resume_erase(DWORD h)
{
    if (!h) return;
    tt::SysvScopedLock l(g_resume_lock);
    auto it = g_resume.find(h);
    if (it != g_resume.end()) {
        if (it->second.refs > 1u) it->second.refs--;
        else {
            g_resume.erase(it);
            g_resume_tag = (g_resume_tag == 0xFFFFu) ? 1u : (uint16_t)(g_resume_tag + 1u);
        }
    }
}
static size_t resume_start(DWORD h, const std::vector<view> &list)
{
    tt::SysvScopedLock l(g_resume_lock);
    auto it = g_resume.find(h);
    if (it == g_resume.end()) return std::min<size_t>(h & 0xFFFF, list.size());
    return std::upper_bound(list.begin(), list.end(), it->second.last, [](const std::string &n, const view &v) { return strcasecmp(n.c_str(), v.name.c_str()) < 0; }) - list.begin();
}
template <class C> static BOOL enum_services(HANDLE scm, bool ex, int level, DWORD type, DWORD state, BYTE *buf, DWORD size, DWORD *need, DWORD *count,
                                             DWORD *resume, const std::string *group)
{
    if (ex && level != 0 /* SC_ENUM_PROCESS_INFO */) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    DWORD granted = 0;
    if (!is_scm(scm, &granted)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!need || !count || !tt_mem_writable(need, sizeof *need) || !tt_mem_writable(count, sizeof *count) ||
        (resume && !tt_mem_writable(resume, sizeof *resume))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    *need = 0; *count = 0;
    if (!(type & 0x3B) || (type & ~0x3FFu) || state < 1 || state > 3) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (size && (!buf || !tt_mem_writable(buf, size))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    if (granted && !(granted & 0x4 /* SC_MANAGER_ENUMERATE_SERVICE */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    std::vector<view> pick;
    bool group_known = !group || group->empty();
    auto consider = [&](const svc_handle &h) {
        view v;
        if (!view_of(h, v) || (v.deleted && finish_marked(v.name))) return;
        if (group && !group->empty() && !strcasecmp(v.group.c_str(), group->c_str())) group_known = true;
        if (!((v.type | v.st.type) & type)) return;
        if (group && strcasecmp(v.group.c_str(), group->c_str())) return;
        bool active = v.st.state != SVC_STOPPED;
        if ((state == 1 && active) || (state == 2 && !active) || state == 3) pick.push_back(v);   /* SERVICE_ACTIVE / INACTIVE / STATE_ALL */
    };
    for (int i = 0; i < NBUILTIN; i++) consider(svc_handle{ builtins[i].name, i });
    for (const std::string &n : installed()) consider(svc_handle{ n, -1 });
    if (!group_known) { tt_set_last_error(ERROR_SERVICE_DOES_NOT_EXIST); return FALSE; }
    std::sort(pick.begin(), pick.end(), [](const view &a, const view &b) { return strcasecmp(a.name.c_str(), b.name.c_str()) < 0; });
    const size_t P = sizeof(void *);
    size_t entry = ((ex ? 2 * P + 36 : 2 * P + 28) + P - 1) & ~(P - 1);   /* ENUM_SERVICE_STATUS(_PROCESS) */
    DWORD in_resume = resume ? *resume : 0;
    size_t start = resume ? resume_start(in_resume, pick) : 0;
    std::vector<std::pair<std::string, std::string>> ansi_pick;
    if constexpr (sizeof(C) == 1) {
        ansi_pick.reserve(pick.size() > start ? pick.size() - start : 0);
        for (size_t i = start; i < pick.size(); i++) {
            std::string na, da;
            if (!ua_try(pick[i].name, na) || !ua_try(pick[i].display, da)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            ansi_pick.emplace_back(std::move(na), std::move(da));
        }
    }
    auto clen_pair = [&](size_t i) -> size_t {
        if constexpr (sizeof(C) == 1) return ansi_pick[i - start].first.size() + 1 + ansi_pick[i - start].second.size() + 1;
        else return wlen(pick[i].name) + wlen(pick[i].display);
    };
    size_t used = 0, n = 0;
    for (size_t i = start; i < pick.size(); i++) {
        size_t add = entry + clen_pair(i) * sizeof(C);
        if (!buf || used + add > size) break;
        used += add; n++;
    }
    if (n) {
        C *str = (C *)(buf + entry * n);
        for (size_t k = 0; k < n; k++) {
            const view &v = pick[start + k];
            BYTE *e = buf + entry * k;
            if constexpr (sizeof(C) == 1) {
                put_str(str, ansi_pick[k].first, (C **)e);
                put_str(str, ansi_pick[k].second, (C **)(e + P));
            } else {
                put_str(str, v.name, (C **)e);
                put_str(str, v.display, (C **)(e + P));
            }
            DWORD *st = (DWORD *)(e + 2 * P);
            fill_status(v.st, st);
            if (ex) { st[7] = status_pid(v); st[8] = 0; }
        }
    }
    *count = (DWORD)n;
    if (start + n < pick.size()) {
        size_t rest = 0;
        for (size_t i = start + n; i < pick.size(); i++) {
            size_t utf16_b = (wlen(pick[i].name) + wlen(pick[i].display)) * 2;
            size_t text_b = sizeof(C) == 1 ? std::max(utf16_b, clen_pair(i)) : utf16_b;
            rest += entry + text_b;
        }
        *need = (DWORD)rest;
        if (resume && n) {
            DWORD next = resume_handle((DWORD)(start + n), pick[start + n - 1].name);
            resume_erase(in_resume);
            *resume = next;
        }
        tt_set_last_error(ERROR_MORE_DATA_);
        return FALSE;
    }
    if (resume) {
        resume_erase(in_resume);
        *resume = 0;
    }
    return TRUE;
}
static std::string group_a(const char *g) { return a8(g); }
static WINAPI BOOL tt_EnumServicesStatusExW(HANDLE scm, int level, DWORD type, DWORD state, BYTE *buf, DWORD size, DWORD *need, DWORD *count, DWORD *resume, const WCHAR *group)
{
    if (level != 0 /* SC_ENUM_PROCESS_INFO */) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    std::string g;
    if (group) {
        std::u16string gw;
        bool oom = false;
        if (!tt_peek_guest_wstr(group, gw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_ADDRESS_); return FALSE; }
        g = w8((const WCHAR *)gw.c_str());
    }
    return enum_services<WCHAR>(scm, true, level, type, state, buf, size, need, count, resume, group ? &g : nullptr);
}
static WINAPI BOOL tt_EnumServicesStatusExA(HANDLE scm, int level, DWORD type, DWORD state, BYTE *buf, DWORD size, DWORD *need, DWORD *count, DWORD *resume, const char *group)
{
    if (level != 0 /* SC_ENUM_PROCESS_INFO */) { tt_set_last_error(ERROR_INVALID_LEVEL_); return FALSE; }
    std::string g;
    if (group) {
        std::string ga;
        bool oom = false;
        if (!tt_peek_guest_astr(group, ga, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_ADDRESS_); return FALSE; }
        g = group_a(ga.c_str());
    }
    return enum_services<char>(scm, true, level, type, state, buf, size, need, count, resume, group ? &g : nullptr);
}
static WINAPI BOOL tt_EnumServicesStatusW(HANDLE scm, DWORD type, DWORD state, BYTE *buf, DWORD size, DWORD *need, DWORD *count, DWORD *resume)
{ return enum_services<WCHAR>(scm, false, 0, type, state, buf, size, need, count, resume, nullptr); }
static WINAPI BOOL tt_EnumServicesStatusA(HANDLE scm, DWORD type, DWORD state, BYTE *buf, DWORD size, DWORD *need, DWORD *count, DWORD *resume)
{ return enum_services<char>(scm, false, 0, type, state, buf, size, need, count, resume, nullptr); }
/* EnumServiceGroupA/W (advapi32_etw_elf_reg.cpp, which has checked the pointers) */
BOOL tt_enum_service_group(bool wide, HANDLE scm, DWORD type, DWORD state, BYTE *buf, DWORD size, DWORD *need, DWORD *count, DWORD *resume, const void *group)
{
    std::string g = wide ? w8((const WCHAR *)group) : group_a((const char *)group);
    return (wide ? enum_services<WCHAR> : enum_services<char>)(scm, false, 0, type, state, buf, size, need, count, resume, group ? &g : nullptr);
}

/* ================================================================== inside a service process */
namespace {
typedef void (WINAPI *service_main_w)(DWORD, WCHAR **);
typedef DWORD (WINAPI *handler_ex)(DWORD, DWORD, void *, void *);
typedef void (WINAPI *handler_plain)(DWORD);
struct running {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_t io_lock = PTHREAD_MUTEX_INITIALIZER;
    uint64_t state_gen = 0, flushed_gen = 0;
    std::string name;
    handler_ex hex = nullptr; handler_plain h = nullptr; void *ctx = nullptr;
    status st;
    bool stopped = false;
    DWORD bits = 0;   /* SetServiceBits: what the LanMan server would announce (Titania announces nothing) */
    bool stop_sent = false;   /* a STOP went to the handler, no status since: the next one is ERROR_SERVICE_CANNOT_ACCEPT_CTRL */
    std::vector<std::vector<WCHAR>> argv_store;
    std::vector<WCHAR *> argv;
    service_main_w main = nullptr;
    bool wide = true;
    ~running() { pthread_mutex_destroy(&io_lock); pthread_mutex_destroy(&lock); }
};
struct disp_state {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    bool wide = true;
    int stop_fd = -1;
    int ls = -1;
    std::string sun_path;
    char sun_path_buf[sizeof(sockaddr_un::sun_path)] = {};
    std::vector<std::pair<std::string, void *>> table;
    std::vector<running *> active;
    std::vector<running *> retired;
    ~disp_state() { pthread_mutex_destroy(&lock); }
};
disp_state *g_disp;
WINAPI DWORD service_thread(void *p)
{
    running *r = (running *)p;
    r->main((DWORD)r->argv.size(), r->argv.data());
    return 0;
}
DWORD disp_start_service(disp_state *d, const std::string &svc_name, DWORD svc_type, bool is_first)
{
    void *proc = nullptr;
    for (const auto &e : d->table) {
        if (!strcasecmp(e.first.c_str(), svc_name.c_str()) || (is_first && !(svc_type & 0x20u) && e.first.empty())) {
            proc = e.second;
            break;
        }
    }
    if (!proc && is_first && !(svc_type & 0x20u) && !d->table.empty()) proc = d->table[0].second;
    if (!proc) return ERROR_SERVICE_NOT_IN_EXE;
    running *r = new (std::nothrow) running;
    if (!r) return ERROR_NOT_ENOUGH_MEMORY;
    r->name = svc_name;
    r->main = (service_main_w)proc;
    r->wide = d->wide;
    r->st.type = svc_type ? svc_type : 0x10;
    r->st.state = SVC_START_PENDING;
    r->st.pid = (DWORD)getpid();
    r->st.connected = 1;
    std::vector<std::string> args = { svc_name };
    if (FILE *f = fopen_regular_ro(args_path(svc_name).c_str())) {
        for (std::string l; read_line(f, l);) args.push_back(unescape(l));
        fclose(f);
    }
    for (const std::string &a : args) {
        if (d->wide) { tt::U16 w(a.c_str()); const WCHAR *wp = w.c_str() ? w.c_str() : (const WCHAR *)u""; r->argv_store.emplace_back(wp, wp + tt_wcslen(wp) + 1); }
        else { std::string n = ua(a); std::vector<WCHAR> b((n.size() + 2) / 2 + 1, 0); memcpy(b.data(), n.c_str(), n.size() + 1); r->argv_store.push_back(b); }
    }
    for (auto &v : r->argv_store) r->argv.push_back(v.data());
    r->argv.push_back(nullptr);
    r->argv.pop_back();
    bool oom = false;
    {
        tt::SysvScopedLock dl(d->lock);
        if (!tt::try_vec_grow(d->active, d->active.size() + 1) ||
            !tt::try_vec_grow(d->retired, d->retired.size() + d->active.size() + 1)) {
            oom = true;
        } else {
            d->active.push_back(r);
        }
    }
    if (oom) {
        delete r;
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (DWORD err = write_status(svc_name, r->st)) tt_log("service %s: cannot write its state (error %u)\n", svc_name.c_str(), err);
    TT_TRACE("service %s: dispatcher connected, starting ServiceMain\n", svc_name.c_str());
    typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    HANDLE t = SVC_K32("CreateThread", ct_t)(nullptr, 0, service_thread, r, 0, nullptr);
    if (!t) {
        DWORD err = tt_get_last_error();
        if (!err) err = ERROR_NOT_ENOUGH_MEMORY;
        {
            tt::SysvScopedLock dl(d->lock);
            auto it = std::find(d->active.begin(), d->active.end(), r);
            if (it != d->active.end()) d->active.erase(it);
        }
        status stopped; stopped.type = r->st.type; stopped.state = SVC_STOPPED; stopped.exit = err;
        (void)write_status(svc_name, stopped);
        delete r;
        return err;
    }
    SVC_K32("CloseHandle", BOOL (WINAPI *)(HANDLE))(t);
    return 0;
}
}
template <class C> struct table_entry { C *name; void *proc; };
template <class C> static BOOL dispatcher(const table_entry<C> *table, bool wide)
{
    const char *me_c = tt_service_name ? tt_service_name : "";
    if (!*me_c || !table) { tt_set_last_error(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT); return FALSE; }   /* not started by the SCM */
    std::vector<std::pair<std::string, void *>> entries;
    for (size_t idx = 0;; idx++) {
        if (idx > (SIZE_MAX - (uintptr_t)table) / sizeof(*table)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        const table_entry<C> *e = table + idx;
        if (!tt_mem_readable(e, sizeof(*e))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        table_entry<C> snap;
        tt_read_once(snap, e);
        if (!snap.name && !snap.proc) break;
        std::string n;
        if (snap.name) {
            bool ok = wide ? probe_w8((const WCHAR *)snap.name, n, false) : probe_a8((const char *)snap.name, n, false);
            if (!ok) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
        }
        entries.emplace_back(std::move(n), snap.proc);
    }
    disp_state *d = new (std::nothrow) disp_state;
    if (!d) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    d->wide = wide;
    d->stop_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    d->table = std::move(entries);
    DWORD svc_type = 0x10;
    {
        std::string me(me_c);
        config cfg;
        load_config(me, cfg);
        registry_overlay(me, cfg, nullptr, nullptr);
        if (cfg.type) svc_type = cfg.type;
    }
    __atomic_store_n(&g_disp, d, __ATOMIC_RELEASE);
    socklen_t al; sockaddr_un a;
    if (!proc_control_addr((DWORD)getpid(), tt_proc_start(getpid()), &a, &al)) tt_log("service %s: no private runtime directory: it cannot be controlled\n", me_c);
    else if ((d->ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)) >= 0) {
        d->sun_path = a.sun_path;
        snprintf(d->sun_path_buf, sizeof(d->sun_path_buf), "%s", a.sun_path);
        unlink(d->sun_path.c_str());   /* (the name is this process's alone: at most a file from before a reboot) */
        mode_t um = umask(077);
        bool bound = !bind(d->ls, (sockaddr *)&a, al);
        umask(um);
        if (!bound || listen(d->ls, 8)) {
            tt_log("service %s: control channel: %s\n", me_c, strerror(errno));
            close(d->ls);
            if (bound) unlink(d->sun_path.c_str());
            d->ls = -1;
            d->sun_path.clear();
            d->sun_path_buf[0] = '\0';
        }
    }
    if (DWORD err = disp_start_service(d, std::string(me_c), svc_type, true)) {
        if (err == ERROR_SERVICE_NOT_IN_EXE) {
            status st; st.type = svc_type; st.state = SVC_STOPPED; st.exit = ERROR_SERVICE_NOT_IN_EXE;
            (void)write_status(std::string(me_c), st);
        }
        if (d->ls >= 0) { unlink(d->sun_path.c_str()); close(d->ls); d->ls = -1; }
        if (d->stop_fd >= 0) close(d->stop_fd);
        __atomic_store_n(&g_disp, nullptr, __ATOMIC_RELEASE);
        delete d;
        tt_set_last_error(err);
        return FALSE;
    }
    auto has_active = [&] { tt::SysvScopedLock dl(d->lock); return !d->active.empty(); };
    tt::UnwindUndo disp_undo(d, [](void *p) {
        auto *ds = (disp_state *)p;
        int old_ls = -1, old_sfd = -1;
        std::string sp;
        {
            tt::SysvScopedLock dl(ds->lock);
            old_ls = ds->ls; ds->ls = -1;
            sp = std::move(ds->sun_path);
            ds->sun_path_buf[0] = '\0';
            old_sfd = ds->stop_fd; ds->stop_fd = -1;
        }
        if (old_ls >= 0) { if (!sp.empty()) unlink(sp.c_str()); close(old_ls); }
        if (old_sfd >= 0) close(old_sfd);
    });
    tt::UnwindUndo disp_end(d, [](void *p) {
        if (!tt_unwind_ending || !p) return;
        auto *ds = (disp_state *)p;
        int old_ls = -1, old_sfd = -1;
        char sp[sizeof(ds->sun_path_buf)];
        sp[0] = '\0';
        {
            tt::PlainLock dl(ds->lock);
            old_ls = ds->ls; ds->ls = -1;
            old_sfd = ds->stop_fd; ds->stop_fd = -1;
            memcpy(sp, ds->sun_path_buf, sizeof(sp));
            ds->sun_path_buf[0] = '\0';
        }
        if (old_ls >= 0) { if (sp[0]) unlink(sp); close(old_ls); }
        if (old_sfd >= 0) close(old_sfd);
    }, /*at_end=*/true);
    /* control and shared-process start requests until every started service reports SERVICE_STOPPED */
    while (has_active()) {
        int sfd = __atomic_load_n(&d->stop_fd, __ATOMIC_RELAXED);
        pollfd p[2] = { { d->ls, POLLIN, 0 }, { sfd, POLLIN, 0 } };
        int n;
        { tt_known_wait known; n = tt_poll_eintr(p, 2, sfd < 0 ? 200 : -1); }
        if (n <= 0) continue;   /* (200 ms: no descriptor left for the eventfd) */
        if (p[0].revents & ~POLLIN) {
            tt::SysvScopedLock dl(d->lock);
            if (d->sun_path_buf[0]) { unlink(d->sun_path_buf); d->sun_path_buf[0] = '\0'; }
            d->sun_path.clear();
            d->ls = -1;
        }   /* closed under us: always "ready", and not ours to close any more */
        if (p[1].revents & ~POLLIN) __atomic_store_n(&d->stop_fd, -1, __ATOMIC_RELAXED);   /* the same: not ours to write to */
        if (sfd >= 0 && (p[1].revents & POLLIN)) { uint64_t v; (void)tt_read_some_fd(sfd, &v, sizeof v); }
        if (!has_active()) break;
        if (d->ls < 0 || !(p[0].revents & POLLIN)) continue;
        int c;
        do { c = accept4(d->ls, nullptr, nullptr, SOCK_CLOEXEC); } while (c < 0 && errno == EINTR);
        if (c < 0) { if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) usleep(100000); continue; }   /* out of fds: the socket stays readable, no spin */
        tt::UnwindUndo c_undo((void *)(intptr_t)c, [](void *p) { close((int)(intptr_t)p); }, /*at_end=*/true);
        /* Scope all std::string parsing before guest AppCall so SEH unwind leaks zero strings. */
        bool invoke_ctrl = false;
        running *ctrl_r = nullptr;
        DWORD ctrl_code = 0;
        {
            std::string line;
            if (!tt_hb_peer_ok(c)) TT_TRACE("service %s: a control request from another user or a program that is not Titania refused\n", me_c);
            else if (ctl_read_line(c, &line, 512, 2000)) {
                const std::string prefix = std::string(CTL_TAG) + "\t";
                if (line.size() <= prefix.size() || line.compare(0, prefix.size(), prefix)) {
                    char b[32]; snprintf(b, sizeof b, "badproto\t%d\n", CTL_PROTO);
                    ctl_write(c, b);
                    TT_TRACE("service %s: a control request of another protocol refused\n", me_c);
                } else {
                    std::string rest = line.substr(prefix.size());
                    size_t tab = rest.find('\t');
                    std::string op = tab == std::string::npos ? rest : rest.substr(0, tab);
                    std::string target = tab == std::string::npos ? "" : rest.substr(tab + 1);
                    if (op == "start" && !target.empty()) {
                        /* If caller already timed out and closed the socket while we were busy, drop the stale start. */
                        char peek = 0;
                        ssize_t pr;
                        do { pr = recv(c, &peek, 1, MSG_PEEK | MSG_DONTWAIT); } while (pr < 0 && errno == EINTR);
                        if (pr == 0 || (pr < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) { c_undo.end(); close(c); continue; }
                        config tc;
                        load_config(target, tc);
                        registry_overlay(target, tc, nullptr, nullptr);
                        DWORD rc = disp_start_service(d, target, tc.type ? tc.type : 0x20, false);
                        char b[16]; snprintf(b, sizeof b, "%u\n", (unsigned)rc);
                        ctl_write(c, b);
                    } else {
                        char *end = nullptr;
                        unsigned long code = strtoul(op.c_str(), &end, 10);
                        if (!end || *end || end == op.c_str() || code > 0xFFFFFFFFul) {
                            char b[32]; snprintf(b, sizeof b, "badproto\t%d\n", CTL_PROTO);
                            ctl_write(c, b);
                        } else {
                            tt::SysvScopedLock dl(d->lock);
                            for (running *x : d->active) {
                                if (target.empty() || !strcasecmp(x->name.c_str(), target.c_str())) { ctrl_r = x; break; }
                            }
                            ctrl_code = (DWORD)code;
                            invoke_ctrl = true;
                        }
                    }
                }
            }
        }
        if (invoke_ctrl) {
            DWORD reply = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
            if (ctrl_r) {
                reply = 0;
                handler_ex hex; handler_plain h; void *ctx;
                bool again;
                {
                    tt::SysvScopedLock l(ctrl_r->lock);
                    hex = ctrl_r->hex; h = ctrl_r->h; ctx = ctrl_r->ctx;
                    again = ctrl_code == 1 && ctrl_r->stop_sent;
                    if (ctrl_code == 1 && (hex || h)) ctrl_r->stop_sent = true;
                }
                if (again) reply = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
                else if (hex && tt_code_callable((const void *)hex)) {
                    { tt::AppCall ac; reply = hex(ctrl_code, 0, nullptr, ctx); }
                    if (ctrl_code <= 10 || (ctrl_code >= 128 && ctrl_code <= 255)) reply = 0;
                } else if (h && tt_code_callable((const void *)h)) {
                    tt::AppCall ac;
                    h(ctrl_code);
                } else reply = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
            }
            char b[16]; snprintf(b, sizeof b, "%u\n", reply);
            ctl_write(c, b);
        }
        c_undo.end();
        close(c);
    }
    {
        int old_ls = -1, old_sfd = -1;
        std::string sp;
        {
            tt::SysvScopedLock dl(d->lock);
            disp_end.end();
            disp_undo.end();
            old_ls = d->ls; d->ls = -1;
            sp = std::move(d->sun_path);
            d->sun_path_buf[0] = '\0';
            old_sfd = d->stop_fd; d->stop_fd = -1;
        }
        if (old_ls >= 0) { if (!sp.empty()) unlink(sp.c_str()); close(old_ls); }
        if (old_sfd >= 0) close(old_sfd);
    }
    TT_TRACE("service %s: stopped, dispatcher returns\n", me_c);
    return TRUE;
}
static WINAPI BOOL tt_StartServiceCtrlDispatcherW(const table_entry<WCHAR> *t) { return dispatcher(t, true); }
static WINAPI BOOL tt_StartServiceCtrlDispatcherA(const table_entry<char> *t) { return dispatcher(t, false); }
static void *register_handler(const std::string &name, handler_ex hex, handler_plain h, void *ctx)
{
    if ((hex && !tt_code_callable((const void *)hex)) || (h && !tt_code_callable((const void *)h))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    disp_state *d = __atomic_load_n(&g_disp, __ATOMIC_ACQUIRE);
    if (!d) { tt_set_last_error(ERROR_SERVICE_DOES_NOT_EXIST); return nullptr; }
    running *r = nullptr;
    {
        tt::SysvScopedLock dl(d->lock);
        for (running *x : d->active) if (!strcasecmp(x->name.c_str(), name.c_str())) { r = x; break; }
        if (!r && d->active.size() == 1 && !(d->active[0]->st.type & 0x20u)) r = d->active[0];
    }
    if (!r) { tt_set_last_error(ERROR_SERVICE_DOES_NOT_EXIST); return nullptr; }
    { tt::SysvScopedLock l(r->lock); r->hex = hex; r->h = h; r->ctx = ctx; }
    return r;
}
static WINAPI void *tt_RegisterServiceCtrlHandlerExW(const WCHAR *n, handler_ex h, void *ctx)
{
    std::u16string nw;
    bool oom = false;
    if (n && !tt_peek_guest_wstr(n, nw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_ADDRESS_); return nullptr; }
    return register_handler(n ? w8((const WCHAR *)nw.c_str()) : std::string(), h, nullptr, ctx);
}
static WINAPI void *tt_RegisterServiceCtrlHandlerExA(const char *n, handler_ex h, void *ctx)
{
    std::string na;
    bool oom = false;
    if (n && !tt_peek_guest_astr(n, na, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_ADDRESS_); return nullptr; }
    return register_handler(n ? a8(na.c_str()) : std::string(), h, nullptr, ctx);
}
static WINAPI void *tt_RegisterServiceCtrlHandlerW(const WCHAR *n, handler_plain h)
{
    std::u16string nw;
    bool oom = false;
    if (n && !tt_peek_guest_wstr(n, nw, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_ADDRESS_); return nullptr; }
    return register_handler(n ? w8((const WCHAR *)nw.c_str()) : std::string(), nullptr, h, nullptr);
}
static WINAPI void *tt_RegisterServiceCtrlHandlerA(const char *n, handler_plain h)
{
    std::string na;
    bool oom = false;
    if (n && !tt_peek_guest_astr(n, na, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_ADDRESS_); return nullptr; }
    return register_handler(n ? a8(na.c_str()) : std::string(), nullptr, h, nullptr);
}
static running *find_active_running(void *h)
{
    disp_state *d = __atomic_load_n(&g_disp, __ATOMIC_ACQUIRE);
    if (!d || !h) return nullptr;
    tt::ScopedLock dl(d->lock);
    for (running *x : d->active) if (x == (running *)h) return x;
    return nullptr;
}
static WINAPI BOOL tt_SetServiceStatus(void *h, const DWORD *st)
{
    running *r = find_active_running(h);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!st || !tt_mem_readable(st, 7 * sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    DWORD local[7];
    memcpy(local, st, sizeof local);
    status snap;
    uint64_t gen;
    DWORD err = 0;
    {
        tt::SysvScopedLock l(r->lock);
        bool pending = (local[1] == SVC_START_PENDING || local[1] == SVC_STOP_PENDING ||
                        local[1] == SVC_CONTINUE_PENDING || local[1] == SVC_PAUSE_PENDING);
        r->st.type = local[0]; r->st.state = local[1]; r->st.controls = local[2]; r->st.exit = local[3]; r->st.specific = local[4];
        if (!pending && local[1] != SVC_STOPPED) r->st.exit = r->st.specific = 0;   /* Windows 26100 (run 9, sweep130 q1440.service.PAUSED.1421): 5, 6 read back as 0, 0 */
        r->st.checkpoint = pending ? local[5] : 0;
        r->st.wait = pending ? local[6] : 0;
        r->st.pid = (DWORD)getpid(); r->st.connected = 1;
        r->stop_sent = false;   /* (a service that goes on can be told again) */
        snap = r->st;
        gen = ++r->state_gen;
    }
    {
        tt::SysvScopedLock io(r->io_lock);
        if (gen > r->flushed_gen) {
            err = write_status(r->name, snap);
            r->flushed_gen = gen;
        }
    }
    if (__builtin_expect(tt_debug > 1, 0)) TT_TRACE("service %s: state %u controls %#x\n", r->name.c_str(), local[1], local[2]);
    if (local[1] == SVC_STOPPED) {
        finish_marked(r->name);   /* (before the dispatcher returns: the process can end then) */
        __atomic_store_n(&r->stopped, true, __ATOMIC_RELEASE);
        disp_state *d = __atomic_load_n(&g_disp, __ATOMIC_ACQUIRE);
        if (d) {
            tt::SysvScopedLock dl(d->lock);
            auto it = std::find(d->active.begin(), d->active.end(), r);
            if (it != d->active.end()) {
                d->active.erase(it);
                if (tt::try_vec_grow(d->retired, d->retired.size() + 1))
                    d->retired.push_back(r);
            }
            if (d->active.empty() && d->stop_fd >= 0) {
                const uint64_t one = 1;
                (void)tt_write_all_fd(d->stop_fd, &one, sizeof one);
            }
        }
    }
    if (err) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}
/* service security (review 162): the service's descriptor (service_sd: stored or Windows' default), the SCM's default
 * one; the parts `what` asks for, which need READ_CONTROL (the SACL: ACCESS_SYSTEM_SECURITY, never granted) */
static bool sd_rights(DWORD granted, DWORD what, bool set)
{
    DWORD need = (what & 8 ? 0x01000000u : 0u) | (set ? ((what & 4 ? 0x40000u : 0u) | (what & 0x13u ? 0x80000u : 0u)) : (what & 0x17u ? 0x20000u : 0u));
    if ((granted & need) == need) return true;
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return false;
}
static WINAPI BOOL tt_QueryServiceObjectSecurity(HANDLE h, DWORD what, BYTE *sd, DWORD len, DWORD *need)
{
    svc_handle s{};
    DWORD granted = 0;
    bool scm = is_scm(h, &granted);
    if (!scm && !service_of(h, s)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!need) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(need, sizeof *need) || (len && sd && !tt_mem_writable(sd, len))) {
        tt_set_last_error(ERROR_INVALID_ADDRESS_);
        return FALSE;
    }
    if (!sd_rights(scm ? granted : s.access, what, false)) return FALSE;
    std::vector<BYTE> cur = scm ? scm_sd() : service_sd(s);
    if (cur.empty()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return SVC_ADV("GetPrivateObjectSecurity", BOOL (WINAPI *)(void *, DWORD, BYTE *, DWORD, DWORD *))(cur.data(), what, sd, len, need);
}
/* the parts `what` names replace the SCM's or the service's (WRITE_DAC for the DACL, WRITE_OWNER for owner and group,
 * an owner the caller's token may set), stored self-relative (a standard service's in <name>.sd, review 162 re-check) */
static WINAPI BOOL tt_SetServiceObjectSecurity(HANDLE h, DWORD what, void *sd)
{
    svc_handle s{};
    DWORD granted = 0;
    bool scm = is_scm(h, &granted);
    if (!scm && !service_of(h, s)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!sd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!sd_rights(scm ? granted : s.access, what, true)) return FALSE;
    /* a copy, self-relative: the caller's memory is not read under the lock; non-clamped so host-heap SDs on non-LAA i386 work */
    sd_snap snap;
    if (!tt_sec::sd_copy(snap, (const SD_ *)sd)) { tt_set_last_error(snap.err); return FALSE; }
    std::vector<BYTE> mine = tt_sec::build_sd(snap, 0xF);
    db_lock lk;
    if (!lk.ok) return FALSE;
    config c;
    if (!scm && s.builtin < 0 && !load_config(s.name, c)) { tt_set_last_error(ERROR_SERVICE_MARKED_FOR_DELETE); return FALSE; }
    std::vector<BYTE> cur = scm ? scm_sd() : service_sd(s);
    void *obj = cur.empty() ? nullptr : tt_heap_alloc(cur.size(), false);
    if (!obj) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(obj, cur.data(), cur.size());
    BOOL ok = SVC_ADV("SetPrivateObjectSecurity", BOOL (WINAPI *)(DWORD, void *, void **, const DWORD *, HANDLE))(what, mine.data(), &obj, scm ? scm_mapping : svc_mapping, nullptr);
    if (!ok) { tt_heap_free(obj); return FALSE; }
    std::string hex = to_hex((BYTE *)obj, SVC_ADV("GetSecurityDescriptorLength", DWORD (WINAPI *)(void *))(obj));
    tt_heap_free(obj);
    c.sd = hex;
    DWORD err = write_atomic(scm ? scm_sd_path() : s.builtin >= 0 ? sd_path(builtins[s.builtin].name) : conf_path(c.name), scm || s.builtin >= 0 ? hex : config_text(c));
    if (err) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}
/* the handle must be this process's running service's, as for SetServiceStatus */
static WINAPI BOOL tt_SetServiceBits(void *h, DWORD bits, BOOL set, BOOL immediate)
{
    (void)immediate;
    running *r = find_active_running(h);
    if (!r) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock l(r->lock);
    r->bits = set ? r->bits | bits : r->bits & ~bits;
    return TRUE;
}
/* ---- SCM database lock (LockServiceDatabase / UnlockServiceDatabase / QueryServiceLockStatus) ---- */
namespace {
pthread_mutex_t scm_db_lock = PTHREAD_MUTEX_INITIALIZER;
struct scm_lock_obj { DWORD magic; };
scm_lock_obj *active_db_lock = nullptr;
std::string active_db_lock_owner;
int64_t active_db_lock_since = 0;
static int64_t mono_sec_now() { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (int64_t)ts.tv_sec; }

template <class C> struct QSLS_ {
    DWORD fIsLocked;
    C *lpLockOwner;
    DWORD dwLockDuration;
};
TT_ASSERT64(sizeof(QSLS_<WCHAR>) == 24 && sizeof(QSLS_<char>) == 24, "QUERY_SERVICE_LOCK_STATUS64");
#ifdef __i386__
static_assert(sizeof(QSLS_<WCHAR>) == 12 && sizeof(QSLS_<char>) == 12, "QUERY_SERVICE_LOCK_STATUS32");
#endif

struct SERVICE_NOTIFY_2W_ {
    DWORD dwVersion;
    void (WINAPI *pfnNotifyCallback)(void *);
    void *pContext;
    DWORD dwNotificationStatus;
    DWORD ServiceStatus[9];   /* SERVICE_STATUS_PROCESS */
    DWORD dwNotificationTriggered;
    WCHAR *pszServiceNames;
};
} // namespace

static WINAPI void *tt_LockServiceDatabase(HANDLE scm)
{
    DWORD granted = 0;
    if (!is_scm(scm, &granted)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    if (granted && !(granted & 0x8 /* SC_MANAGER_LOCK */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return nullptr; }
    WCHAR user[256] = {};
    DWORD ulen = 256;
    auto gun = SVC_ADV("GetUserNameW", BOOL (WINAPI *)(WCHAR *, DWORD *));
    std::string owner = (gun && gun(user, &ulen)) ? w8(user) : "Administrator";
    tt::SysvScopedLock l(scm_db_lock);
    if (active_db_lock) { tt_set_last_error(1055 /* ERROR_SERVICE_DATABASE_LOCKED */); return nullptr; }
    auto *obj = new (std::nothrow) scm_lock_obj{ 0x4B434C53 };
    if (!obj) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    active_db_lock = obj;
    active_db_lock_since = mono_sec_now();
    active_db_lock_owner = std::move(owner);
    return obj;
}

static WINAPI BOOL tt_UnlockServiceDatabase(void *lock)
{
    if (!lock) { tt_set_last_error(1071 /* ERROR_INVALID_SERVICE_LOCK */); return FALSE; }
    tt::SysvScopedLock l(scm_db_lock);
    if (!active_db_lock || lock != active_db_lock) { tt_set_last_error(1071 /* ERROR_INVALID_SERVICE_LOCK */); return FALSE; }
    delete active_db_lock;
    active_db_lock = nullptr;
    active_db_lock_owner.clear();
    active_db_lock_since = 0;
    return TRUE;
}

template <class C> static BOOL query_lock_status(HANDLE scm, QSLS_<C> *out, DWORD size, DWORD *needed)
{
    DWORD granted = 0;
    if (!is_scm(scm, &granted)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (granted && !(granted & 0x10 /* SC_MANAGER_QUERY_LOCK_STATUS */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!needed || !tt_mem_writable(needed, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool locked = false;
    std::string owner;
    DWORD dur = 0;
    {
        tt::SysvScopedLock l(scm_db_lock);
        if (active_db_lock) {
            locked = true;
            owner = active_db_lock_owner;
            int64_t now = mono_sec_now();
            dur = now > active_db_lock_since ? (DWORD)(now - active_db_lock_since) : 0;
        }
    }
    std::string owner_out = owner;
    size_t str_chars = 0;
    if constexpr (sizeof(C) == 1) {
        if (!ua_try(owner, owner_out)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        str_chars = owner_out.size() + 1;
    } else {
        str_chars = wlen(owner);
    }
    size_t req = sizeof(QSLS_<C>) + str_chars * sizeof(C);
    *needed = (DWORD)req;
    if (!out || size < req) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return FALSE; }
    if (!tt_mem_writable(out, req)) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    out->fIsLocked = locked ? 1u : 0u;
    out->dwLockDuration = dur;
    C *str = (C *)((BYTE *)out + sizeof(QSLS_<C>));
    put_str(str, owner_out, &out->lpLockOwner);
    return TRUE;
}
static WINAPI BOOL tt_QueryServiceLockStatusW(HANDLE scm, QSLS_<WCHAR> *out, DWORD size, DWORD *needed) { return query_lock_status<WCHAR>(scm, out, size, needed); }
static WINAPI BOOL tt_QueryServiceLockStatusA(HANDLE scm, QSLS_<char> *out, DWORD size, DWORD *needed) { return query_lock_status<char>(scm, out, size, needed); }

template <class C> static BOOL enum_dependent_services(HANDLE h, DWORD state, BYTE *buf, DWORD size, DWORD *need, DWORD *count)
{
    svc_handle target;
    if (!service_of(h, target)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!service_has(target, 0x8 /* SERVICE_ENUMERATE_DEPENDENTS */)) return FALSE;
    if (!need || !count || !tt_mem_writable(need, sizeof(DWORD)) || !tt_mem_writable(count, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_ADDRESS_);
        return FALSE;
    }
    *need = 0; *count = 0;
    if (state < 1 || state > 3) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (size && (!buf || !tt_mem_writable(buf, size))) { tt_set_last_error(ERROR_INVALID_ADDRESS_); return FALSE; }
    std::string target_l = lower(target.name);
    std::vector<view> pick;
    for (const std::string &n : installed()) {
        config c;
        if (!load_config(n, c) || c.deps.empty()) continue;
        bool depends = false;
        for (const std::string &dep : dep_list(c.deps)) if (lower(dep) == target_l) { depends = true; break; }
        if (!depends) continue;
        view v;
        if (!view_of(svc_handle{ n, -1 }, v)) continue;
        bool active = v.st.state != SVC_STOPPED;
        if ((state == 1 && active) || (state == 2 && !active) || state == 3) pick.push_back(v);
    }
    std::sort(pick.begin(), pick.end(), [](const view &a, const view &b) { return strcasecmp(a.name.c_str(), b.name.c_str()) < 0; });
    const size_t P = sizeof(void *);
    size_t entry = ((2 * P + 28) + P - 1) & ~(P - 1);
    std::vector<std::pair<std::string, std::string>> ansi_pick;
    if constexpr (sizeof(C) == 1) {
        ansi_pick.reserve(pick.size());
        for (const view &v : pick) {
            std::string na, da;
            if (!ua_try(v.name, na) || !ua_try(v.display, da)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            ansi_pick.emplace_back(std::move(na), std::move(da));
        }
    }
    size_t req = 0;
    for (size_t i = 0; i < pick.size(); i++) {
        const view &v = pick[i];
        size_t utf16_b = (wlen(v.name) + wlen(v.display)) * 2;
        size_t text_b = sizeof(C) == 1 ? std::max(utf16_b, ansi_pick[i].first.size() + 1 + ansi_pick[i].second.size() + 1) : utf16_b;
        req += entry + text_b;
    }
    if (pick.empty()) return TRUE;
    if (!buf || size < req) {
        *need = (DWORD)req;
        tt_set_last_error(ERROR_MORE_DATA_);
        return FALSE;
    }
    C *str = (C *)(buf + entry * pick.size());
    for (size_t k = 0; k < pick.size(); k++) {
        const view &v = pick[k];
        BYTE *e = buf + entry * k;
        if constexpr (sizeof(C) == 1) {
            put_str(str, ansi_pick[k].first, (C **)e);
            put_str(str, ansi_pick[k].second, (C **)(e + P));
        } else {
            put_str(str, v.name, (C **)e);
            put_str(str, v.display, (C **)(e + P));
        }
        fill_status(v.st, (DWORD *)(e + 2 * P));
    }
    *count = (DWORD)pick.size();
    return TRUE;
}
static WINAPI BOOL tt_EnumDependentServicesW(HANDLE h, DWORD state, BYTE *buf, DWORD size, DWORD *need, DWORD *count)
{ return enum_dependent_services<WCHAR>(h, state, buf, size, need, count); }
static WINAPI BOOL tt_EnumDependentServicesA(HANDLE h, DWORD state, BYTE *buf, DWORD size, DWORD *need, DWORD *count)
{ return enum_dependent_services<char>(h, state, buf, size, need, count); }

namespace {
struct SvcWatch {
    svc_handle *sh;
    uint64_t id;
    std::string name;
    int builtin;
    DWORD mask;
    SERVICE_NOTIFY_2W_ *notify;
    void *callback;
    tt_object *th_obj;
    bool wide;
};
std::unordered_map<svc_handle *, SvcWatch> g_svc_watches;
uint64_t g_svc_watch_id;
bool g_svc_watcher_running = false;
int g_svc_kick = -1;   /* eventfd: wakes the watcher; made with the first watch, never closed */

void kick_watches(void)
{
    const uint64_t one = 1;
    int fd = __atomic_load_n(&g_svc_kick, __ATOMIC_ACQUIRE);
    if (fd >= 0) (void)tt_write_all_fd(fd, &one, sizeof one);
}

DWORD svc_state_bit(DWORD state)
{
    switch (state) {
    case SVC_STOPPED:          return 0x01;
    case SVC_START_PENDING:    return 0x02;
    case SVC_STOP_PENDING:     return 0x04;
    case SVC_RUNNING:          return 0x08;
    case SVC_CONTINUE_PENDING: return 0x10;
    case SVC_PAUSE_PENDING:    return 0x20;
    case SVC_PAUSED:           return 0x40;
    default:                   return 0;
    }
}

void cancel_svc_watches_locked(svc_handle *sh)
{
    auto it = g_svc_watches.find(sh);
    if (it != g_svc_watches.end()) {
        tt_object_release(it->second.th_obj);
        g_svc_watches.erase(it);
    }
}

extern "C" volatile int tt_process_exiting; /* process_thread.cpp */

/* the installed services, by lower-case name */
std::map<std::string, std::string> installed_now()
{
    std::map<std::string, std::string> m;
    for (const std::string &n : installed()) m[lower(n)] = n;
    return m;
}
/* what a watch may report now. DELETE_PENDING, and for the SCM's handle the services made and removed since `known`
 * (pszServiceNames: a MULTI_SZ the callback frees with LocalFree, "/" before the created ones) */
struct Sight { DWORD bit = 0; DWORD state = 0; DWORD st[9] = {}; DWORD pid = 0; bool gone = false, marked = false; std::map<std::string, std::string> now; };
Sight look(const std::string &name, int builtin, DWORD mask, const std::map<std::string, std::string> &known, std::string *names)
{
    Sight r;
    if (builtin == SCM_HANDLE) {
        r.now = installed_now();
        for (auto &k : r.now) if ((mask & 0x80 /* SERVICE_NOTIFY_CREATED */) && !known.count(k.first)) { *names += "/" + k.second + '\0'; r.bit |= 0x80; }
        for (auto &k : known) if ((mask & 0x100 /* SERVICE_NOTIFY_DELETED */) && !r.now.count(k.first)) { *names += k.second + '\0'; r.bit |= 0x100; }
        return r;
    }
    view v;
    r.gone = !view_of(svc_handle{ name, builtin, 0 }, v);
    if (!r.gone) {
        r.state = v.st.state;
        r.marked = v.deleted;
        r.bit = svc_state_bit(r.state) & mask;
        fill_status(v.st, r.st);
        r.pid = v.st.pid;
        if (r.bit) r.st[7] = status_pid(v);
    }
    return r;
}
/* off every lock: the caller's structure, then its callback as an APC of its thread */
void deliver(tt_object *th, SERVICE_NOTIFY_2W_ *n, void *cb, const Sight &r, const std::string &names, bool wide)
{
    if (!th->u.thread.t || __atomic_load_n(&th->u.thread.t->finished, __ATOMIC_ACQUIRE) || !tt_mem_writable(n, sizeof *n)) return;
    WCHAR *list = nullptr;
    if (!names.empty()) {
        if (wide) {
            std::vector<WCHAR> w;
            bool ok = true;
            for (size_t at = 0; at < names.size(); at += strlen(names.c_str() + at) + 1) {
                tt::U16 u(names.c_str() + at);
                if (!u.c_str()) { ok = false; break; }
                w.insert(w.end(), u.c_str(), u.c_str() + tt_wcslen(u.c_str()) + 1);
            }
            if (ok) {
                w.push_back(0);
                list = (WCHAR *)tt_heap_alloc(w.size() * sizeof(WCHAR), false);
                if (list) memcpy(list, w.data(), w.size() * sizeof(WCHAR));
            }
        } else {
            std::vector<char> a;
            for (size_t at = 0; at < names.size(); at += strlen(names.c_str() + at) + 1) {
                std::string s = ua(names.c_str() + at);
                a.insert(a.end(), s.begin(), s.end());
                a.push_back('\0');
            }
            a.push_back('\0');
            list = (WCHAR *)tt_heap_alloc(a.size(), false);
            if (list) memcpy(list, a.data(), a.size());
        }
    }
    bool poked = tt_poke(&n->dwNotificationStatus, (DWORD)0) &&
                 tt_poke_copy(n->ServiceStatus, r.st, sizeof r.st) &&
                 tt_poke(&n->dwNotificationTriggered, r.bit) &&
                 tt_poke(&n->pszServiceNames, list);
    if (!poked) {
        if (list) tt_heap_free(list);
        return;
    }
    if (!tt_queue_apc(th->u.thread.t, (void (WINAPI *)(ULONG_PTR))cb, (ULONG_PTR)n) && list) {
        tt_poke(&n->pszServiceNames, (WCHAR *)nullptr);
        tt_heap_free(list);
    }
}

/* Sleeps until a file below <prefix>/services changes, a watched service's process ends or kick_watches() (bug: woke
 * 100 times a second and read every watched state each time) */
void *svc_watch_thread(void *)
{
    dir_watch w;
    for (;;) {
        struct Seen { svc_handle *sh; uint64_t id; std::string name; int builtin; DWORD mask; std::map<std::string, std::string> known; Sight r; std::string names; };
        std::vector<Seen> seen;
        {
            tt::SysvScopedLock lk(g_svc_lock);
            for (auto it = g_svc_watches.begin(); it != g_svc_watches.end(); ) {
                tt_thread *t = it->second.th_obj->u.thread.t;
                if (t && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) { ++it; continue; }
                tt_object_release(it->second.th_obj);   /* (nobody left to tell) */
                it = g_svc_watches.erase(it);
            }
            if (__atomic_load_n(&tt_process_exiting, __ATOMIC_ACQUIRE) || g_svc_watches.empty()) {
                g_svc_watcher_running = false;
                return nullptr;
            }
            if (tt::try_vec_grow(seen, g_svc_watches.size())) {
                for (const auto &kv : g_svc_watches) {
                    const SvcWatch &x = kv.second;
                    seen.push_back({ x.sh, x.id, x.name, x.builtin, x.mask, x.sh->known, {}, "" });
                }
            }
        }
        int ms = -1;
        std::vector<pollfd> fds = { { g_svc_kick, POLLIN, 0 } };
        for (Seen &x : seen) {
            x.r = look(x.name, x.builtin, x.mask, x.known, &x.names);
            if (!x.r.pid || x.builtin >= 0) continue;
            status s; s.pid = x.r.pid; s.start = tt_proc_start((pid_t)s.pid); s.has_start = true;
            int p = pidfd_of(s);
            if (p >= 0 && tt::try_vec_grow(fds, fds.size() + 1u)) fds.push_back({ p, POLLIN, 0 });
            else {
                if (p >= 0) close(p);
                if (ms) ms = alive(s) ? 50 : 0;   /* no descriptor left: look; ended just now: the next look finds it stopped, without a pid */
            }
        }
        std::vector<SvcWatch> fire;
        std::vector<Seen *> what;
        bool can_fire = tt::try_vec_grow(fire, seen.size()) && tt::try_vec_grow(what, seen.size());
        {
            tt::SysvScopedLock lk(g_svc_lock);
            for (Seen &x : seen) {
                auto it = g_svc_watches.find(x.sh);
                if (it == g_svc_watches.end() || it->second.id != x.id) continue;   /* cancelled or replaced meanwhile */
                if (x.r.state == x.sh->last_notify_state) x.r.bit = x.builtin == SCM_HANDLE ? x.r.bit : 0;
                if ((x.mask & 0x200 /* SERVICE_NOTIFY_DELETE_PENDING */) && (x.r.gone || x.r.marked)) x.r.bit |= 0x200;
                if (x.r.bit) {
                    if (!can_fire) continue;
                    if (x.r.state) x.sh->last_notify_state = x.r.state;
                    if (x.builtin == SCM_HANDLE) x.sh->known = x.r.now;
                    x.sh->firing++;
                    fire.push_back(std::move(it->second));
                    what.push_back(&x);
                } else if (!x.r.gone) continue;
                else tt_object_release(it->second.th_obj);
                g_svc_watches.erase(it);
            }
        }
        for (size_t i = 0; i < fire.size(); i++) {
            deliver(fire[i].th_obj, fire[i].notify, fire[i].callback, what[i]->r, what[i]->names, fire[i].wide);
            tt_object_release(fire[i].th_obj);
        }
        if (!fire.empty()) {
            tt::SysvScopedLock lk(g_svc_lock);
            for (SvcWatch &f : fire) f.sh->firing--;
            pthread_cond_broadcast(&g_svc_fire_cv);
        }
        if (fire.empty()) {
            w.wait(fds, ms);
            uint64_t n;
            (void)tt_read_some_fd(g_svc_kick, &n, sizeof n);
        }
        for (size_t i = 1; i < fds.size(); i++) close(fds[i].fd);
    }
}
} // namespace

DWORD tt_notify_service_status_change(HANDLE h, DWORD mask, void *notify_raw, bool wide)
{
    SERVICE_NOTIFY_2W_ *notify = (SERVICE_NOTIFY_2W_ *)notify_raw;
    if (!mask || (mask & ~0x3FFu)) return ERROR_INVALID_PARAMETER;
    if (!notify || !tt_mem_writable(notify, sizeof(*notify))) return ERROR_INVALID_PARAMETER;
    DWORD ver = notify->dwVersion;
    void *cb = (void *)notify->pfnNotifyCallback;
    if (ver != 2 /* SERVICE_NOTIFY_STATUS_CHANGE */ || !cb) return ERROR_INVALID_PARAMETER;
    DWORD granted = 0;
    tt::Ref hobj = tt_ref_rights(h, TT_OBJ_CUSTOM, &granted);
    const bool ok_svc = hobj && hobj->u.custom.destroy == destroy_svc && hobj->u.custom.data;
    const bool scm = ok_svc && hobj->u.custom.kind == TT_CK_SCM;
    if (!scm && (!ok_svc || hobj->u.custom.kind != TT_CK_SERVICE)) return ERROR_INVALID_HANDLE;
    svc_handle *sh = (svc_handle *)hobj->u.custom.data;
    if (scm) {
        if (granted && !(granted & 0x4 /* SC_MANAGER_ENUMERATE_SERVICE */)) return ERROR_ACCESS_DENIED;
        if (!(mask & (0x80u /* SERVICE_NOTIFY_CREATED */ | 0x100u /* SERVICE_NOTIFY_DELETED */))) return ERROR_INVALID_PARAMETER;
    } else if (!(sh->access & 4 /* SERVICE_QUERY_STATUS */)) return ERROR_ACCESS_DENIED;
    std::string none;
    std::map<std::string, std::string> now;
    Sight r;
    if (scm) now = installed_now();
    else r = look(sh->name, sh->builtin, mask, {}, &none);
    if (r.gone) return ERROR_SERVICE_DOES_NOT_EXIST;
    tt::Ref th = tt::handle((HANDLE)(LONG_PTR)-2, TT_OBJ_THREAD);
    if (!th || !th->u.thread.t) return ERROR_INVALID_HANDLE;
    {
        tt::SysvScopedLock lk(g_svc_lock);
        if (g_svc_watches.find(sh) != g_svc_watches.end()) return ERROR_ALREADY_REGISTERED_;
        if (scm || sh->last_notify_state == r.state) r.bit = 0;
        /* the handle's first watch sees what changes from now on, a later one also what changed since the last report */
        if (scm && !sh->scm_seen) { sh->known = std::move(now); sh->scm_seen = true; }
        if (r.bit) sh->last_notify_state = r.state;
        else {
            if (g_svc_kick < 0) __atomic_store_n(&g_svc_kick, eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK), __ATOMIC_RELEASE);
            if (g_svc_kick < 0) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
            if (!g_svc_watcher_running) {
                pthread_t tid;
                pthread_attr_t attr;
                pthread_attr_init(&attr);
                pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                int rc = pthread_create(&tid, &attr, svc_watch_thread, nullptr);
                pthread_attr_destroy(&attr);
                if (rc != 0) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
                g_svc_watcher_running = true;
            }
            size_t extra = 0;
            if (!tt::checked_add(sh->name.size(), (size_t)1u, &extra) ||
                !tt::try_hash_insert_probe(g_svc_watches, extra))
                return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
            g_svc_watches.emplace(sh, SvcWatch{ sh, ++g_svc_watch_id, sh->name, sh->builtin, mask, notify, cb, th.release(), wide });
        }
    }
    if (r.bit) deliver(th.get(), notify, cb, r, "", wide);
    else kick_watches();
    return 0 /* ERROR_SUCCESS */;
}

static WINAPI DWORD tt_NotifyServiceStatusChangeW(HANDLE h, DWORD mask, SERVICE_NOTIFY_2W_ *notify)
{
    return tt_notify_service_status_change(h, mask, notify, true);
}

/* Boot configuration status (Windows defaults to AutoAcceptBoot unless
 * HKLM\SYSTEM\CurrentControlSet\Control\BootVerificationProgram\ImagePath is configured). */
static std::atomic<int> g_boot_config_state{ 0 }; /* 0=not explicitly notified, 1=accepted, -1=rejected */

static bool boot_verification_program_configured()
{
    typedef LONG (WINAPI *ropen_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rqv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rclose_t)(HANDLE);
    auto ropen = SVC_ADV("RegOpenKeyExW", ropen_t);
    auto rqv = SVC_ADV("RegQueryValueExW", rqv_t);
    auto rclose = SVC_ADV("RegCloseKey", rclose_t);
    if (!ropen || !rqv || !rclose) return false;
    HANDLE hk = nullptr;
    static const char16_t sub[] = u"SYSTEM\\CurrentControlSet\\Control\\BootVerificationProgram";
    static const char16_t val[] = u"ImagePath";
    if (ropen((HANDLE)(ULONG_PTR)0x80000002u /* HKLM */, (const WCHAR *)sub, 0, 0x20019 /* KEY_READ */, &hk) || !hk)
        return false;
    DWORD ty = 0, sz = 0;
    bool has_prog = (!rqv(hk, (const WCHAR *)val, nullptr, &ty, nullptr, &sz) && (ty == 1 || ty == 2) && sz > 2);
    rclose(hk);
    return has_prog;
}

static WINAPI BOOL tt_NotifyBootConfigStatus(BOOL ok)
{
    if (!boot_verification_program_configured()) {
        tt_set_last_error(1076 /* ERROR_BOOT_ALREADY_ACCEPTED */);
        return FALSE;
    }
    int expected = 0;
    int next = ok ? 1 : -1;
    if (!g_boot_config_state.compare_exchange_strong(expected, next, std::memory_order_acq_rel)) {
        tt_set_last_error(1076 /* ERROR_BOOT_ALREADY_ACCEPTED */);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

DWORD tt_validate_driver_image(const std::string &image_path)
{
    std::string unix_path;
    DWORD err = 0;
    if (!resolve_driver_unix_path(image_path, unix_path, err)) return err;
    return validate_driver_pe(unix_path);
}

bool tt_is_builtin_running_driver(const std::string &service_name)
{
    int b = find_builtin(service_name);
    if (b < 0 || !is_driver_type(builtins[b].type)) return false;
    return builtins[b].running || read_status(builtins[b].name).state == SVC_RUNNING || __atomic_load_n(&builtin_started[b], __ATOMIC_ACQUIRE);
}

void tt_log_unsupported_driver(const std::string &image_path, const std::string &service_name)
{
    std::string base = tt_driver_basename(image_path, service_name);
    std::string key = lower(base);
    bool should_log = false;
    {
        tt::SysvScopedLock lk(g_drv_diag_lock);
        if (g_drv_diag_logged.size() < MAX_DRV_DIAG_LOGGED &&
            g_drv_diag_logged.find(key) == g_drv_diag_logged.end() &&
            tt::try_alloc_probe(sizeof(std::string) + 64u)) {
            g_drv_diag_logged.insert(std::move(key));
            should_log = true;
        }
    }
    if (should_log) tt_log("unsupported kernel driver requested: %s\n", base.c_str());
}

TT_EXPORTS("advapi32", services,
    TT_X(OpenSCManagerW), TT_X(OpenSCManagerA), TT_X(OpenServiceW), TT_X(OpenServiceA), TT_X(CreateServiceW), TT_X(CreateServiceA),
    TT_X(DeleteService), TT_X(CloseServiceHandle), TT_X(QueryServiceStatus), TT_X(QueryServiceStatusEx), TT_X(QueryServiceConfigW),
    TT_X(QueryServiceConfigA), TT_X(QueryServiceConfig2W), TT_X(QueryServiceConfig2A), TT_X(ChangeServiceConfigW), TT_X(ChangeServiceConfigA),
    TT_X(ChangeServiceConfig2W), TT_X(ChangeServiceConfig2A), TT_X(StartServiceW), TT_X(StartServiceA), TT_X(ControlService),
    TT_X(ControlServiceExW), TT_X(ControlServiceExA), TT_X(GetServiceDisplayNameW), TT_X(GetServiceDisplayNameA), TT_X(GetServiceKeyNameW),
    TT_X(GetServiceKeyNameA), TT_X(EnumServicesStatusExW), TT_X(EnumServicesStatusExA), TT_X(EnumServicesStatusW), TT_X(EnumServicesStatusA), TT_X(StartServiceCtrlDispatcherW), TT_X(StartServiceCtrlDispatcherA),
    TT_X(RegisterServiceCtrlHandlerExW), TT_X(RegisterServiceCtrlHandlerExA), TT_X(RegisterServiceCtrlHandlerW), TT_X(RegisterServiceCtrlHandlerA),
    TT_X(SetServiceStatus), TT_X(SetServiceBits), TT_X(QueryServiceObjectSecurity), TT_X(SetServiceObjectSecurity), TT_X(NotifyBootConfigStatus),
    TT_X(LockServiceDatabase), TT_X(UnlockServiceDatabase), TT_X(QueryServiceLockStatusW), TT_X(QueryServiceLockStatusA),
    TT_X(EnumDependentServicesW), TT_X(EnumDependentServicesA), TT_X(NotifyServiceStatusChangeW))
