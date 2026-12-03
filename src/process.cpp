/*
 * Process & thread runtime: TEB/PEB on the GS segment, thread creation, environment,
 * command line, UTF-16 conversion, Windows<->Unix path mapping, entry point.
 */
#include "titania.h"
#include "fingerprint.h"
#include "amd_gpu.h"
#include <atomic>
#include <sys/resource.h>
#include <dlfcn.h>
#include <string>
#include <vector>
#include <algorithm>
#include <asm/prctl.h>
#include <asm/ldt.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <linux/futex.h>
#include <unistd.h>
#include <stdarg.h>
#include <setjmp.h>
#include <dirent.h>
#include <strings.h>
#include <errno.h>
#include <time.h>
#include <pwd.h>
#include <sched.h>
#include <limits.h>
#include <ctype.h>
#include <signal.h>
#include <link.h>
#include <sys/auxv.h>
#include <ucontext.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <unwind.h>
#include <gnu/libc-version.h>

uint8_t *tt_peb;
int tt_debug;
bool tt_list_imports;
char *tt_prefix;
char *tt_cmdline_a;
WCHAR *tt_cmdline_w;
int tt_argc;
char **tt_argv;                 /* Windows-style argv (argv[0] = C:\... or Z:\... path) */
tt_thread *tt_threads;
pthread_mutex_t tt_threads_lock = PTHREAD_MUTEX_INITIALIZER;
extern char *tt_dll_path;

static int tt_log_fd(void);
void tt_log(const char *fmt, ...)
{
    char buf[2048];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n >= (int)sizeof buf) n = sizeof buf - 1;
    char out[2100];
    int m = snprintf(out, sizeof out, "[titania:%d] %s", (int)syscall(SYS_gettid), buf);
    /* TITANIA_LOG=<file>: every Titania process appends there, including children whose stderr
     * was redirected (the fd is opened once; O_APPEND keeps lines whole across processes) */
    int log_fd = tt_log_fd();
    if (write(log_fd >= 0 ? log_fd : 2, out, m) < 0) {}
}
static int log_fd_cached = -2;
static int tt_log_fd(void)
{
    if (log_fd_cached == -2) { const char *p = getenv("TITANIA_LOG"); log_fd_cached = p && *p ? open(p, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644) : -1; }
    return log_fd_cached;
}

void tt_milestone(int kind, const char *what)
{
    static int enabled = -1;
    static int seen[TT_MS_COUNT];
    if (enabled < 0) { const char *e = getenv("TITANIA_MILESTONES"); enabled = e && *e && strcmp(e, "0"); }
    if (!enabled || kind < 0 || kind >= TT_MS_COUNT || __atomic_exchange_n(&seen[kind], 1, __ATOMIC_RELAXED)) return;
    tt_log("milestone: %s\n", what);
}

int tt_futex_wait(uint32_t *addr, uint32_t val, const struct timespec *rel)
{
    return (int)syscall(SYS_futex, addr, FUTEX_WAIT_PRIVATE, val, rel, NULL, 0);
}
int tt_futex_wake(uint32_t *addr, int n) { return (int)syscall(SYS_futex, addr, FUTEX_WAKE_PRIVATE, n, NULL, NULL, 0); }

uint64_t tt_monotonic_100ns(void)
{
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 10000000ull + ts.tv_nsec / 100;
}
int32_t tt_suspend_test_ms;   /* kuser.cpp: TITANIA_TEST_SUSPEND_OFFSET_MS; written once, by one thread */
/* a simulated suspend of N ms lasts N ms and 51 ns: a real one is no multiple of QPC's 100 ns tick either, and
 * the tests should see how CLOCK_MONOTONIC times convert then (never ahead of QPC) */
enum { suspend_test_sub_ns = 51 };
uint64_t tt_boottime_100ns(void)
{
    struct timespec ts; clock_gettime(CLOCK_BOOTTIME, &ts);
    int32_t ms = __atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED);
    return (uint64_t)ts.tv_sec * 10000000ull + ((uint32_t)ts.tv_nsec + (ms ? suspend_test_sub_ns : 0)) / 100 + (uint64_t)((int64_t)ms * 10000);
}

/* CLOCK_BOOTTIME - CLOCK_MONOTONIC in ns (include/titania.h). The kernel keeps the difference constant between
 * two suspends, so it is measured once and cached: converted time stamps then differ by exactly what the
 * originals did. Every call checks the cache against one reading of both clocks (the caller's CLOCK_MONOTONIC
 * reading and a CLOCK_BOOTTIME read): a suspend lasts milliseconds at least, so a disagreement of more than
 * 0.5 ms is a resume (or a reading that is not fresh, the thread was preempted in between) and measures again.
 * The check does not depend on how fast the clocks are read: with a clocksource that is a system call (hpet,
 * acpi_pm, what the kernel falls back to when it marks the TSC unstable, often at a resume) the pair is a few
 * us apart, far below the threshold. The KUSER_SHARED_DATA updater (kuser.cpp) calls it for the page's
 * InterruptTimeBias when its tick's own two clock reads say the difference moved. */
uint32_t tt_test_clock_slow_ns;   /* TITANIA_TEST_SLOW_CLOCK_US (tests, kuser.cpp): the bias' clock reads take that long, as with hpet */
static __attribute__((noinline, cold)) void clock_spin(uint32_t ns)
{
    struct timespec a, b; clock_gettime(CLOCK_MONOTONIC_RAW, &a);
    do { __builtin_ia32_pause(); clock_gettime(CLOCK_MONOTONIC_RAW, &b); } while ((b.tv_sec - a.tv_sec) * 1000000000LL + (b.tv_nsec - a.tv_nsec) < (long long)ns);
}
static inline int64_t clock_ns(clockid_t id)
{
    uint32_t slow = tt_test_clock_slow_ns;
    struct timespec ts;
    if (__builtin_expect(slow != 0, 0)) clock_spin(slow / 2);   /* the reading falls somewhere inside the slow call */
    clock_gettime(id, &ts);
    if (__builtin_expect(slow != 0, 0)) clock_spin(slow / 2);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
static inline int64_t boot_ns(void)
{
    int32_t ms = __atomic_load_n(&tt_suspend_test_ms, __ATOMIC_RELAXED);
    return clock_ns(CLOCK_BOOTTIME) + (int64_t)ms * 1000000 + (ms ? suspend_test_sub_ns : 0);
}
static int64_t suspend_bias = INT64_MIN;   /* INT64_MIN: not measured yet */
/* The bias lies in [b - m2, b - m1] for every BOOTTIME reading b between two MONOTONIC readings m1 <= m2: the
 * intersection of a few such intervals (a few ns wide with vDSO clocks; as wide as a clock read otherwise, or
 * when the thread keeps being preempted). A resume between two tries moves the bias: the intervals no longer
 * intersect and the measurement starts over.
 * The result is the interval's lower end rounded down to QPC's tick (100 ns), or 0 when the interval holds 0:
 *  - never more than the true difference (but for the width of the interval when it holds 0), so a converted
 *    time is never ahead of what QueryPerformanceCounter reads at that instant (at most one tick plus the
 *    interval's width behind);
 *  - a multiple of the tick, so a grid of CLOCK_MONOTONIC times rounds in QPC ticks as it did unconverted;
 *  - exactly 0 on a host that never suspended (the difference is 0 there, the interval starts a few ns below);
 *  - negative, with its sign, when CLOCK_BOOTTIME is behind CLOCK_MONOTONIC: a time namespace can set them so
 *    (unshare -T, CRIU restores). Bug: that was clamped to 0, so converted times ran ahead of QPC by the
 *    difference and every conversion took the measuring path (the cache never agreed with the clocks). Only
 *    the page's unsigned InterruptTimeBias is clamped (kuser.cpp). */
static int64_t suspend_bias_measure(void)
{
    int64_t lo = INT64_MIN, hi = INT64_MAX;
    for (int i = 0; i < 8 || hi - lo > 1000; i++) {
        int64_t m1 = clock_ns(CLOCK_MONOTONIC), b = boot_ns(), m2 = clock_ns(CLOCK_MONOTONIC);
        if (b - m2 > hi || b - m1 < lo) { lo = b - m2; hi = b - m1; i = 0; continue; }
        if (b - m2 > lo) lo = b - m2;
        if (b - m1 < hi) hi = b - m1;
        if (i >= 24) break;   /* slow clock reads, or preempted every time: the best there is */
    }
    if (lo > 0) return lo - lo % 100;
    if (hi >= 0) return 0;
    return lo - (lo % 100 + 100) % 100;   /* rounded down, also below 0 */
}
static __attribute__((noinline, cold)) int64_t suspend_bias_refresh(int64_t seen)
{
    int64_t bias = suspend_bias_measure();
    /* no resume, the caller's readings were only far apart: the cached value stays, to the ns */
    if (seen != INT64_MIN && bias - seen > -500000 && bias - seen < 500000) return seen;
    /* several threads may notice a resume at once: the first to store wins, so all convert alike */
    if (__atomic_compare_exchange_n(&suspend_bias, &seen, bias, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return bias;
    int64_t d = seen - bias;
    return d > -500000 && d < 500000 ? seen : bias;   /* seen: what the other thread stored (unless there was another resume) */
}
int64_t tt_suspend_bias_ns_at(int64_t mono_ns)
{
    int64_t b = boot_ns();
    int64_t cached = __atomic_load_n(&suspend_bias, __ATOMIC_RELAXED);
    if (__builtin_expect(cached != INT64_MIN, 1)) {   /* the sentinel is tested first: b - mono_ns - INT64_MIN overflows */
        int64_t d = b - mono_ns - cached;
        if (__builtin_expect(d > -500000 && d < 500000, 1)) return cached;
    }
    return suspend_bias_refresh(cached);
}
int64_t tt_suspend_bias_ns(void) { return tt_suspend_bias_ns_at(clock_ns(CLOCK_MONOTONIC)); }

/* ------------------------------------------------------------------ unicode */

size_t tt_wcslen(const WCHAR *w) { size_t n = 0; if (w) while (w[n]) n++; return n; }

int tt_utf8_to_utf16(const char *s, int slen, WCHAR *out, int outlen)
{
    const unsigned char *p = (const unsigned char *)s, *e = p + (slen < 0 ? strlen(s) + 1 : (size_t)slen);
    int n = 0;
    while (p < e) {
        uint32_t c = *p++;
        if (c >= 0xC0 && c < 0xE0 && p < e) c = ((c & 0x1F) << 6) | (*p++ & 0x3F);
        else if (c >= 0xE0 && c < 0xF0 && p + 1 < e) { c = ((c & 0x0F) << 12) | ((p[0] & 0x3F) << 6) | (p[1] & 0x3F); p += 2; }
        else if (c >= 0xF0 && p + 2 < e) { c = ((c & 0x07) << 18) | ((p[0] & 0x3F) << 12) | ((p[1] & 0x3F) << 6) | (p[2] & 0x3F); p += 3; }
        else if (c >= 0x80) c = 0xFFFD;
        if (c >= 0x10000) {
            if (out) { if (n + 2 > outlen) return -1; out[n] = 0xD800 + ((c - 0x10000) >> 10); out[n + 1] = 0xDC00 + ((c - 0x10000) & 0x3FF); }
            n += 2;
        } else {
            if (out) { if (n + 1 > outlen) return -1; out[n] = (WCHAR)c; }
            n++;
        }
    }
    return n;
}

int tt_utf16_to_utf8(const WCHAR *w, int wlen, char *out, int outlen)
{
    size_t len = wlen < 0 ? tt_wcslen(w) + 1 : (size_t)wlen;
    int n = 0;
    for (size_t i = 0; i < len; i++) {
        uint32_t c = w[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < len && w[i + 1] >= 0xDC00 && w[i + 1] < 0xE000) {
            c = 0x10000 + ((c - 0xD800) << 10) + (w[i + 1] - 0xDC00); i++;
        }
        char b[4]; int k;
        if (c < 0x80) { b[0] = (char)c; k = 1; }
        else if (c < 0x800) { b[0] = 0xC0 | (c >> 6); b[1] = 0x80 | (c & 0x3F); k = 2; }
        else if (c < 0x10000) { b[0] = 0xE0 | (c >> 12); b[1] = 0x80 | ((c >> 6) & 0x3F); b[2] = 0x80 | (c & 0x3F); k = 3; }
        else { b[0] = 0xF0 | (c >> 18); b[1] = 0x80 | ((c >> 12) & 0x3F); b[2] = 0x80 | ((c >> 6) & 0x3F); b[3] = 0x80 | (c & 0x3F); k = 4; }
        if (out) { if (n + k > outlen) return -1; memcpy(out + n, b, k); }
        n += k;
    }
    return n;
}

char *tt_w2u(const WCHAR *w, int len)
{
    if (!w) return NULL;
    int wl = len < 0 ? (int)tt_wcslen(w) : len;
    int n = tt_utf16_to_utf8(w, wl, NULL, 0);
    char *s = ((char*)malloc(n + 1));
    tt_utf16_to_utf8(w, wl, s, n);
    s[n] = 0;
    return s;
}

WCHAR *tt_u2w(const char *s, int len)
{
    if (!s) return NULL;
    int sl = len < 0 ? (int)strlen(s) : len;
    int n = tt_utf8_to_utf16(s, sl, NULL, 0);
    WCHAR *w = ((WCHAR*)malloc((n + 1) * 2));
    tt_utf8_to_utf16(s, sl, w, n);
    w[n] = 0;
    return w;
}

/* ------------------------------------------------------------------ paths */

DWORD tt_errno_to_win(int e)
{
    switch (e) {
    case 0: return 0;
    case ENOENT: return ERROR_FILE_NOT_FOUND;
    case ENOTDIR: return ERROR_PATH_NOT_FOUND;
    case EACCES: case EPERM: case EROFS: return ERROR_ACCESS_DENIED;
    case EEXIST: return ERROR_ALREADY_EXISTS;
    case EBADF: return ERROR_INVALID_HANDLE;
    case ENOMEM: return ERROR_NOT_ENOUGH_MEMORY;
    case ENOTEMPTY: return ERROR_DIR_NOT_EMPTY;
    case ENOSPC: return 112;  /* ERROR_DISK_FULL */
    case EISDIR: return ERROR_ACCESS_DENIED;
    case EINVAL: return ERROR_INVALID_PARAMETER;
    case EBUSY: return 32;    /* ERROR_SHARING_VIOLATION */
    case EFAULT: return 998;  /* ERROR_NOACCESS: a bad buffer (STATUS_ACCESS_VIOLATION) */
    case ECANCELED: return 995;   /* ERROR_OPERATION_ABORTED: CancelSynchronousIo (tt::SyncIo) */
    default: return 31;       /* ERROR_GEN_FAILURE */
    }
}

/* Resolve a unix path case-insensitively, component by component. Only does directory
 * scans when the exact-case lookup fails (fast path = one lstat). Casefolded file systems
 * (ext4/f2fs +F) make the slow path unnecessary. */
static char *resolve_ci(const char *path)
{
    struct stat st;
    if (lstat(path, &st) == 0) return strdup(path);
    char *out = ((char*)malloc(strlen(path) + 2));
    size_t ol = 0;
    const char *p = path;
    if (*p == '/') { out[ol++] = '/'; p++; }
    out[ol] = 0;
    while (*p) {
        const char *e = strchr(p, '/');
        size_t cl = e ? (size_t)(e - p) : strlen(p);
        char comp[NAME_MAX + 1];
        if (cl > NAME_MAX) cl = NAME_MAX;
        memcpy(comp, p, cl); comp[cl] = 0;
        char *cand = ((char*)malloc(ol + cl + 2));
        memcpy(cand, out, ol); memcpy(cand + ol, comp, cl + 1);
        if (lstat(cand, &st) != 0) {
            DIR *d = opendir(ol ? out : ".");
            if (d) {
                struct dirent *de;
                while ((de = readdir(d))) if (!strcasecmp(de->d_name, comp)) { snprintf(comp, sizeof comp, "%s", de->d_name); break; }
                closedir(d);
            }
        }
        free(cand);
        memcpy(out + ol, comp, strlen(comp) + 1); ol += strlen(comp);
        p += cl;
        if (*p == '/') { out[ol++] = '/'; out[ol] = 0; while (*p == '/') p++; }
    }
    return out;
}

/* Win32 path normalisation (RtlGetFullPathName_U), in place on a '/'-separated path: "." and ".."
 * elements go lexically (".." never above the root of a rooted path; "C:\no\..\x" is "C:\x" even
 * when "no" does not exist), the last element loses its trailing dots and spaces ("file." is
 * "file"), and an inner element ending in a dot loses that one dot ("dir.\x" is "dir\x", "dir..\x"
 * is "dir.\x"). \\?\ paths are taken as they are. */
static void normalize_win_path(char *p, bool rooted)
{
    std::vector<std::string> out;
    size_t lead = 0;   /* leading ".." of a relative path stay */
    bool trailing_sep = false;
    for (char *c = p; *c; ) {
        while (*c == '/') c++;
        if (!*c) break;
        char *e = strchr(c, '/');
        std::string comp(c, e ? (size_t)(e - c) : strlen(c));
        bool last = !e;
        if (e) { char *n = e; while (*n == '/') n++; if (!*n) { last = true; trailing_sep = true; } }
        c = e ? e : c + comp.size();
        if (comp == ".") continue;
        if (comp == "..") {
            if (out.size() > lead) out.pop_back();
            else if (!rooted) { out.push_back(comp); lead++; }
            continue;
        }
        bool dots = comp.find_first_not_of('.') == std::string::npos;
        if (!dots) {
            if (last && !trailing_sep) { while (!comp.empty() && (comp.back() == '.' || comp.back() == ' ')) comp.pop_back(); }
            else if (comp.back() == '.') comp.pop_back();
        }
        if (comp.empty()) continue;
        out.push_back(comp);
    }
    std::string r = rooted || p[0] == '/' ? "/" : "";
    for (size_t i = 0; i < out.size(); i++) { if (i) r += '/'; r += out[i]; }
    if (r.empty()) r = ".";
    if (trailing_sep && !out.empty()) r += '/';
    memcpy(p, r.c_str(), r.size() + 1);   /* never longer than the input */
}
/* WOW64 file-system redirection: in a 32-bit process, C:\windows\system32 is SysWOW64 (except the
 * directories Windows exempts: catroot, catroot2, driverstore, drivers\etc, logfiles, spool) and
 * C:\windows\Sysnative is the real system32; Wow64DisableWow64FsRedirection turns it off per thread.
 * It applies to every form that names C:\windows\system32: drive-absolute, \\?\ and \\.\ (and NT
 * \??\ paths, which arrive here as drive paths), root-relative (\windows\system32 on drive C:) and
 * relative paths that the current directory completes into it. As on Windows, another route to the
 * same directory (Z:\<prefix>\drive_c\...) is not redirected.
 * rest: the path after "C:\", normalised, '/'-separated; a malloc'd rewritten path, or NULL. */
__thread bool tt_wow64_fsredir_off;
static char *wow64_redirect(const char *rest)
{
    if (TT_64 || tt_wow64_fsredir_off || strncasecmp(rest, "windows/", 8)) return NULL;
    const char *r = rest + 8;
    size_t n = strlen(rest) + 16;
    char *out;
    if (!strncasecmp(r, "sysnative", 9) && (!r[9] || r[9] == '/')) {
        out = (char *)malloc(n);
        snprintf(out, n, "windows/system32%s", r + 9);
        return out;
    }
    if (strncasecmp(r, "system32", 8) || (r[8] && r[8] != '/')) return NULL;
    const char *sub = r[8] ? r + 9 : "";
    static const char *const exempt[] = { "catroot", "catroot2", "driverstore", "drivers/etc", "logfiles", "spool" };
    for (const char *e : exempt) {
        size_t l = strlen(e);
        if (!strncasecmp(sub, e, l) && (!sub[l] || sub[l] == '/')) return NULL;
    }
    out = (char *)malloc(n);
    snprintf(out, n, "windows/SysWOW64%s", r + 8);
    return out;
}

/* The current directory of a 32-bit process as SetCurrentDirectory set it (Windows keeps the string:
 * C:\windows\system32 stays that, while the host directory is SysWOW64 under redirection) and the
 * host directory it led to. Valid while the host cwd is still that directory (a plain chdir() by
 * other code makes it stale: the host cwd converted is used then). */
static pthread_mutex_t cwd_lock = PTHREAD_MUTEX_INITIALIZER;
static char *cwd_win, *cwd_host;
void tt_cwd_set(const char *win, const char *host)
{
    char *w = strdup(win), *h = strdup(host);
    pthread_mutex_lock(&cwd_lock);
    char *ow = cwd_win, *oh = cwd_host;
    cwd_win = w; cwd_host = h;
    pthread_mutex_unlock(&cwd_lock);
    free(ow); free(oh);
}
char *tt_cwd_get(void)
{
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof cwd)) return NULL;
    char *r = NULL;
    pthread_mutex_lock(&cwd_lock);
    if (cwd_host && !strcmp(cwd, cwd_host)) r = strdup(cwd_win);
    pthread_mutex_unlock(&cwd_lock);
    return r ? r : tt_unix_to_win(cwd);
}

char *tt_win_to_unix(const char *win)
{
    if (!win) return NULL;
    char *tmp = strdup(win);
    for (char *c = tmp; *c; c++) if (*c == '\\') *c = '/';
    char *s = tmp;
    bool verbatim = !strncmp(s, "//?/", 4);
    if (!strncmp(s, "//?/", 4) || !strncmp(s, "//./", 4)) s += 4;
    /* "\\?\Volume{G}\path" (GetVolumeNameForVolumeMountPoint's names): the drive with that GUID (src/fingerprint.cpp) */
    if (s != tmp && !strncasecmp(s, "Volume{", 7) && strlen(s) >= 45 && s[43] == '}' && s[44] == '/') {
        if (char l = tt_fp::volume_letter(std::string(s + 6, 38))) {
            std::string d = std::string(verbatim ? "\\\\?\\" : "") + l + ":" + (s + 44);
            free(tmp);
            return tt_win_to_unix(d.c_str());
        }
    }
    char *res;
    if (s[0] && s[1] == ':') {
        char drive = (char)tolower((unsigned char)s[0]);
        char *rest = s + 2;
        while (*rest == '/') rest++;
        if (!verbatim && *rest) { rest--; *rest = '/'; normalize_win_path(rest, true); rest++; }
        char *redir = drive == 'c' ? wow64_redirect(rest) : NULL;
        if (redir) rest = redir;
        if (drive == 'z') { res = ((char*)malloc(strlen(rest) + 2)); sprintf(res, "/%s", rest); }
        else {
            char link[64]; snprintf(link, sizeof link, "dosdevices/%c:", drive);
            char base[4096];
            if (drive == 'c') snprintf(base, sizeof base, "%s/drive_c", tt_prefix);
            else snprintf(base, sizeof base, "%s/%s", tt_prefix, link);
            res = ((char*)malloc(strlen(base) + strlen(rest) + 2));
            sprintf(res, "%s/%s", base, rest);
        }
        free(redir);
    } else if (s[0] == '/' && strncmp(s, tt_prefix, strlen(tt_prefix)) && access(s, F_OK) != 0 &&
               s[1] != 0 && strncmp(s, "/tmp", 4) && strncmp(s, "/home", 5) && strncmp(s, "/usr", 4)) {
        /* "\foo" = root of the current drive (C:) */
        if (!verbatim && s[1] != '/') normalize_win_path(s, true);
        char *redir = s[1] != '/' ? wow64_redirect(s + 1) : NULL;
        const char *r = redir ? redir : s + 1;
        size_t n = strlen(tt_prefix) + strlen(r) + 16;
        res = (char *)malloc(n);
        snprintf(res, n, "%s/drive_c/%s", tt_prefix, r);   /* sprintf: a false -Wformat-overflow on i386 */
        free(redir);
    } else {
        /* relative to the current directory. A 32-bit process: one the current directory's Windows
         * string completes into C:\windows\... is resolved as that full path (redirection applies,
         * with the thread's state now, as on Windows) */
        if (!TT_64 && !verbatim && s[0] != '/' && *s) {
            char *cw = tt_cwd_get();
            if (cw && (cw[0] == 'C' || cw[0] == 'c') && cw[1] == ':' && cw[2] == '\\') {
                std::string full = cw;
                if (full.back() != '\\') full += '\\';
                full += s;
                for (char &c : full) if (c == '/') c = '\\';
                if (full.size() >= 10 && !strncasecmp(full.c_str() + 3, "windows", 7) && (full[10] == '\\' || !full[10])) {
                    free(cw); free(tmp);
                    return tt_win_to_unix(full.c_str());
                }
            }
            free(cw);
        }
        if (!verbatim && s[0] != '/' && *s) normalize_win_path(s, false);   /* relative to the current directory */
        res = strdup(s);
    }
    free(tmp);
    size_t l = strlen(res);
    while (l > 1 && res[l - 1] == '/') res[--l] = 0;
    char *r = resolve_ci(res);
    free(res);
    return r;
}

char *tt_unix_to_win(const char *up)
{
    char abs[PATH_MAX];
    if (up[0] != '/') { if (!getcwd(abs, sizeof abs)) abs[0] = 0; strncat(abs, "/", sizeof abs - strlen(abs) - 1); strncat(abs, up, sizeof abs - strlen(abs) - 1); }
    else snprintf(abs, sizeof abs, "%s", up);
    char dc[PATH_MAX]; snprintf(dc, sizeof dc, "%s/drive_c", tt_prefix);
    size_t dl = strlen(dc);
    char *out = ((char*)malloc(strlen(abs) + 4));
    if (!strncmp(abs, dc, dl) && (abs[dl] == '/' || abs[dl] == 0)) sprintf(out, "C:%s", abs[dl] ? abs + dl : "/");
    else sprintf(out, "Z:%s", abs);
    for (char *c = out; *c; c++) if (*c == '/') *c = '\\';
    return out;
}

static void mkdirs(const char *path)
{
    char tmp[PATH_MAX]; snprintf(tmp, sizeof tmp, "%s", path);
    for (char *p = tmp + 1; *p; p++) if (*p == '/') { *p = 0; mkdir(tmp, 0755); *p = '/'; }
    mkdir(tmp, 0755);
}

/* TITANIA_USERNAME: the Steam tool sets it to steamuser, the name Proton prefixes have and Steam
 * Cloud's paths (compatdata/<id>/pfx/drive_c/users/steamuser/...) expect */
bool tt_user_name_valid(const char *n)
{
    size_t l = n ? strlen(n) : 0;
    if (!l || l > 20 || n[0] == '.' || n[l - 1] == '.') return false;
    for (size_t i = 0; i < l; i++) if (!isalnum((unsigned char)n[i]) && !strchr("._-", n[i])) return false;
    return true;
}
const char *tt_user_name(void)
{
    static std::atomic<const char *> cached;   /* constant-initialised: no guard needed */
    const char *c = cached.load(std::memory_order_acquire);
    if (c) return c;
    const char *u = getenv("TITANIA_USERNAME");
    if (u && !tt_user_name_valid(u)) {
        fprintf(stderr, "titania: TITANIA_USERNAME '%s' ignored (letters, digits, . _ -, at most 20 characters)\n", u);
        u = NULL;
    }
    if (!u || !*u) u = getenv("USER");
    if (!u || !*u) { struct passwd *pw = getpwuid(getuid()); u = pw ? pw->pw_name : "user"; }
    char *d = strdup(u);
    const char *expect = NULL;
    if (!cached.compare_exchange_strong(expect, d, std::memory_order_acq_rel)) { free(d); return expect; }
    return d;
}
static const char *user_name(void) { return tt_user_name(); }

/* WOW64 migration, once per prefix. Before WOW64 file-system redirection, a 32-bit program writing
 * C:\windows\system32\x wrote the real system32; now it finds SysWOW64 there. Files of system32 that
 * have no counterpart in SysWOW64 and are not 64-bit images (DLLs of non-MSI 32-bit installers, ini
 * files, licence data) are copied to SysWOW64, with their subdirectories (not the exempt ones, which
 * redirection leaves alone). Copied, never moved or deleted: 64-bit programs keep seeing them in
 * system32. A copy lands under a temporary name and is renamed without replacing anything. Symbolic
 * links, special files and files over 256 MB are left alone. The marker file wow64-migrated in the
 * prefix records it (with the count); a new prefix only gets the marker. */
static bool is_64bit_image(int dfd, const char *name)
{
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    uint8_t h[512];
    ssize_t n = read(fd, h, sizeof h);
    close(fd);
    if (n < 0x40 || h[0] != 'M' || h[1] != 'Z') return false;
    uint32_t pe; memcpy(&pe, h + 0x3C, 4);
    if (pe > (uint32_t)n - 6 || memcmp(h + pe, "PE\0\0", 4)) return false;
    uint16_t m; memcpy(&m, h + pe + 4, 2);
    return m == 0x8664 || m == 0xAA64;
}
static bool migrate_copy(int from, const char *name, int to, mode_t mode)
{
    int in = openat(from, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in < 0) return false;
    char tmp[NAME_MAX + 32];
    snprintf(tmp, sizeof tmp, ".tt-wow64-%d.tmp", (int)getpid());
    int out = openat(to, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode & 0777);
    if (out < 0) { close(in); return false; }
    bool ok = true;
    char b[65536];
    ssize_t r;
    while ((r = read(in, b, sizeof b)) > 0)
        for (ssize_t o = 0; o < r; ) { ssize_t w = write(out, b + o, (size_t)(r - o)); if (w <= 0) { ok = false; break; } o += w; }
    if (r < 0) ok = false;
    close(in);
    if (close(out)) ok = false;
    if (ok && syscall(SYS_renameat2, to, tmp, to, name, 1 /* RENAME_NOREPLACE */) == 0) return true;
    unlinkat(to, tmp, 0);   /* our own temporary file */
    return false;
}
static int migrate_dir(int from, int to, const std::string &rel, int depth)
{
    static const char *const exempt[] = { "catroot", "catroot2", "driverstore", "drivers/etc", "logfiles", "spool" };
    /* what the target has, case-folded (a counterpart under another case counts: resolve_ci finds it) */
    std::vector<std::pair<std::string, std::string>> have;   /* folded, as it is */
    if (DIR *td = fdopendir(dup(to))) {
        while (struct dirent *te = readdir(td)) { std::string x = te->d_name; for (char &c : x) c = (char)tolower((unsigned char)c); have.push_back({ x, te->d_name }); }
        closedir(td);
    }
    std::sort(have.begin(), have.end());
    auto find = [&](const char *n) -> const std::string * {
        std::string low = n;
        for (char &c : low) c = (char)tolower((unsigned char)c);
        auto it = std::lower_bound(have.begin(), have.end(), std::make_pair(low, std::string()));
        return it != have.end() && it->first == low ? &it->second : nullptr;
    };
    DIR *d = fdopendir(dup(from));
    if (!d) return 0;
    int copied = 0;
    while (struct dirent *de = readdir(d)) {
        const char *n = de->d_name;
        if (!strcmp(n, ".") || !strcmp(n, "..") || !strncmp(n, ".tt-wow64-", 10)) continue;
        struct stat st;
        if (fstatat(from, n, &st, AT_SYMLINK_NOFOLLOW)) continue;
        std::string r = rel.empty() ? std::string(n) : rel + "/" + n;
        if (S_ISDIR(st.st_mode)) {
            bool ex = false;
            for (const char *e : exempt) ex |= !strcasecmp(r.c_str(), e);
            if (ex || depth >= 16) continue;
            const std::string *tn = find(n);
            if (!tn && mkdirat(to, n, 0755)) continue;
            int f2 = openat(from, n, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            int t2 = openat(to, tn ? tn->c_str() : n, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);   /* a file or link there: no */
            if (f2 >= 0 && t2 >= 0) copied += migrate_dir(f2, t2, r, depth + 1);
            if (f2 >= 0) close(f2);
            if (t2 >= 0) close(t2);
        } else if (S_ISREG(st.st_mode)) {
            if (find(n) || st.st_size > (off_t)256 << 20 || is_64bit_image(from, n)) continue;
            if (migrate_copy(from, n, to, st.st_mode)) copied++;
        }
    }
    closedir(d);
    return copied;
}
static void wow64_migrate(const char *prefix, bool fresh)
{
    char buf[PATH_MAX];
    snprintf(buf, sizeof buf, "%s/wow64-migrated", prefix);
    if (!access(buf, F_OK)) return;
    int mfd = open(buf, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (mfd < 0) return;   /* another process has it */
    int copied = 0;
    if (!fresh) {
        snprintf(buf, sizeof buf, "%s/drive_c/windows/system32", prefix);
        int from = open(buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        snprintf(buf, sizeof buf, "%s/drive_c/windows/SysWOW64", prefix);
        int to = open(buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (from >= 0 && to >= 0) copied = migrate_dir(from, to, "", 0);
        if (from >= 0) close(from);
        if (to >= 0) close(to);
    }
    char line[64];
    int l = snprintf(line, sizeof line, "copied=%d\n", copied);
    ssize_t w = write(mfd, line, (size_t)l); (void)w;
    close(mfd);
}

/* the prefix's path as given: TITANIA_PREFIX, unset or empty the default (review 117 L7: one lookup for prefix_init,
 * --native-path, the .msi and BattlEye paths and Wine's DOS program paths; "" meant "" in prefix_init alone) */
static const char *prefix_path(char *buf, size_t n)
{
    const char *p = getenv("TITANIA_PREFIX");
    if (p && *p) return p;
    const char *h = getenv("HOME");
    snprintf(buf, n, "%s/.local/share/titania/default", h ? h : "/tmp");
    return buf;
}

static void prefix_init(void)
{
    char buf[PATH_MAX];
    const char *p = prefix_path(buf, sizeof buf);
    mkdirs(p);
    char *old = tt_prefix;   /* set early by a DOS program path (wine_cli_dos_program) */
    tt_prefix = realpath(p, NULL);
    free(old);
    bool fresh = true;   /* a new prefix: no registry and no VC++ runtime state yet (src/redist.cpp) */
    for (const char *f : { "system.reg", "user.reg", "registry.gen", "vcredist.state" }) {
        snprintf(buf, sizeof buf, "%s/%s", tt_prefix, f);
        if (!access(buf, F_OK)) fresh = false;
    }
    const char *dirs[] = { "drive_c/windows/system32", "drive_c/windows/SysWOW64", "drive_c/windows/temp", "drive_c/ProgramData",
                           "drive_c/Program Files", "drive_c/Program Files (x86)", "dosdevices", NULL };
    for (int i = 0; dirs[i]; i++) { snprintf(buf, sizeof buf, "%s/%s", tt_prefix, dirs[i]); mkdirs(buf); }
    wow64_migrate(tt_prefix, fresh);
    /* win.ini and system.ini as a fresh Windows 10 has them (programs read them through the profile API);
     * created once, never overwritten */
    static const char *const inis[][2] = {
        { "win.ini", "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n" },
        { "system.ini", "; for 16-bit app support\r\n[386Enh]\r\nwoafont=dosapp.fon\r\nEGA80WOA.FON=EGA80WOA.FON\r\nEGA40WOA.FON=EGA40WOA.FON\r\n"
                        "CGA80WOA.FON=CGA80WOA.FON\r\nCGA40WOA.FON=CGA40WOA.FON\r\n\r\n[drivers]\r\nwave=mmdrv.dll\r\ntimer=timer.drv\r\n\r\n[mci]\r\n" },
    };
    for (auto &ini : inis) {
        snprintf(buf, sizeof buf, "%s/drive_c/windows/%s", tt_prefix, ini[0]);
        int fd = open(buf, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (fd >= 0) { ssize_t w = write(fd, ini[1], strlen(ini[1])); (void)w; close(fd); }
    }
    const char *ud[] = { "AppData/Roaming", "AppData/Local/Temp", "Documents", "Saved Games", NULL };
    for (int i = 0; ud[i]; i++) { snprintf(buf, sizeof buf, "%s/drive_c/users/%s/%s", tt_prefix, user_name(), ud[i]); mkdirs(buf); }
    extern void tt_fonts_dir_sync(void);
    tt_fonts_dir_sync();
    extern void tt_builtin_programs_install(const char *prefix);
    tt_builtin_programs_install(tt_prefix);
    extern void tt_vcredist_prefix_hook(const char *prefix, bool fresh);   /* src/redist.cpp */
    tt_vcredist_prefix_hook(tt_prefix, fresh);
}

/* ------------------------------------------------------------------ environment */

pthread_mutex_t tt_env_lock = PTHREAD_MUTEX_INITIALIZER;
char **tt_env;      /* UTF-8 "NAME=value" */
int tt_env_n;

static int env_find(const char *name, size_t nl)
{
    for (int i = 0; i < tt_env_n; i++)
        if (!strncasecmp(tt_env[i], name, nl) && tt_env[i][nl] == '=') return i;
    return -1;
}

static void env_set_locked(const char *name, size_t nl, const char *value);
void tt_env_set(const char *name, const char *value)
{
    pthread_mutex_lock(&tt_env_lock);
    env_set_locked(name, strlen(name), value);
    pthread_mutex_unlock(&tt_env_lock);
}
static void env_set_locked(const char *name, size_t nl, const char *value)
{
    int i = env_find(name, nl);
    if (!value) {
        if (i >= 0) { free(tt_env[i]); tt_env[i] = tt_env[--tt_env_n]; }
    } else {
        char *e = ((char*)malloc(nl + strlen(value) + 2));
        sprintf(e, "%.*s=%s", (int)nl, name, value);
        if (i >= 0) { free(tt_env[i]); tt_env[i] = e; }
        else { tt_env = ((char**)realloc(tt_env, sizeof(char *) * (tt_env_n + 2))); tt_env[tt_env_n++] = e; tt_env[tt_env_n] = NULL; }
    }
}

/* returns malloc'd copy or NULL */
char *tt_env_get(const char *name)
{
    pthread_mutex_lock(&tt_env_lock);
    int i = env_find(name, strlen(name));
    char *r = i >= 0 ? strdup(tt_env[i] + strlen(name) + 1) : NULL;
    pthread_mutex_unlock(&tt_env_lock);
    return r;
}

static void append_arg(char **cl, size_t *len, const char *a)
{
    bool quote = !*a || strpbrk(a, " \t\"");
    size_t need = *len + strlen(a) * 2 + 4;
    *cl = ((char*)realloc(*cl, need));
    char *o = *cl + *len;
    if (*len) *o++ = ' ';
    if (quote) *o++ = '"';
    for (const char *p = a; *p; p++) { if (*p == '"') *o++ = '\\'; *o++ = *p; }
    if (quote) *o++ = '"';
    *o = 0;
    *len = o - *cl;
}

/* argv by the MSVC CRT's rules: 2n backslashes + quote -> n backslashes and a quote toggle,
 * 2n+1 backslashes + quote -> n backslashes and a literal quote, "" inside quotes -> a quote */
static void split_command_line(const char *cl)
{
    std::vector<char *> out;
    const char *p = cl;
    for (;;) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        std::string a; bool q = false;
        while (*p && (q || (*p != ' ' && *p != '\t'))) {
            size_t bs = 0; while (p[bs] == '\\') bs++;
            if (p[bs] == '"') {
                a.append(bs / 2, '\\');
                if (bs & 1) { a += '"'; p += bs + 1; continue; }
                p += bs;
                if (q && p[1] == '"') { a += '"'; p += 2; continue; }
                q = !q; p++;
                continue;
            }
            if (bs) { a.append(bs, '\\'); p += bs; continue; }
            a += *p++;
        }
        out.push_back(strdup(a.c_str()));
    }
    tt_argc = (int)out.size();
    tt_argv = ((char**)calloc(out.size() + 1, sizeof(char *)));
    for (size_t i = 0; i < out.size(); i++) tt_argv[i] = out[i];
}
/* The variables WOW64 gives a process of its own bitness, whatever the parent passed (Windows sets them at
 * process start): a 32-bit program sees ProgramFiles and CommonProgramFiles in Program Files (x86) and
 * PROCESSOR_ARCHITECTURE x86 with PROCESSOR_ARCHITEW6432 AMD64; a 64-bit one the 64-bit folders and AMD64.
 * ProgramW6432, CommonProgramW6432 and the (x86) names are the same for both. 32-bit installers put their
 * files where these point (EdgeUpdate in Program Files (x86)\Microsoft). */
/* TITANIA_SERVICE: the SCM names the service a process runs (src/services.cpp). Taken out of the environment at
 * process start, so the service's children (a user-session program from CreateProcessAsUser) are not services:
 * WTSQueryUserToken and StartServiceCtrlDispatcher fail there as on Windows (review 133 R1) */
const char *tt_service_name;
static void service_marker(void)
{
    free((void *)tt_service_name);
    char *v = tt_env_get("TITANIA_SERVICE");
    tt_service_name = v && *v ? v : nullptr;
    if (!tt_service_name) free(v);
    tt_env_set("TITANIA_SERVICE", nullptr);
    unsetenv("TITANIA_SERVICE");
}
static void wow64_environment(void)
{
    service_marker();
    const bool w32 = sizeof(void *) == 4;
    tt_env_set("ProgramFiles", w32 ? "C:\\Program Files (x86)" : "C:\\Program Files");
    tt_env_set("CommonProgramFiles", w32 ? "C:\\Program Files (x86)\\Common Files" : "C:\\Program Files\\Common Files");
    tt_env_set("ProgramFiles(x86)", "C:\\Program Files (x86)");
    tt_env_set("CommonProgramFiles(x86)", "C:\\Program Files (x86)\\Common Files");
    tt_env_set("ProgramW6432", "C:\\Program Files");
    tt_env_set("CommonProgramW6432", "C:\\Program Files\\Common Files");
    tt_env_set("PROCESSOR_ARCHITECTURE", w32 ? "x86" : "AMD64");
    tt_env_set("PROCESSOR_ARCHITEW6432", w32 ? "AMD64" : nullptr);
}
/* a process started by CreateProcess: the parent's environment block replaces the host's, and the
 * command line is exactly what the parent passed. A service the SCM starts (its block names it: TITANIA_SERVICE,
 * src/services.cpp) keeps the system environment instead, as services.exe gives it on Windows: the defaults
 * here, then HKLM's variables (tt_registry_environment), none of the caller's (review 162 M4) */
static bool spawn_service = false;
static void spawn_environment(void)
{
    const BYTE *base = (const BYTE *)tt_spawn_info;
    const WCHAR *e = (const WCHAR *)(base + tt_spawn_info->env_off), *end = e + tt_spawn_info->env_chars;
    static const char16_t svc[] = u"TITANIA_SERVICE=";
    for (const WCHAR *p = e; p < end && *p; p += tt_wcslen(p) + 1)
        if (end - p > 16 && !memcmp(p, svc, sizeof svc - 2)) {
            char *v = tt_w2u(p + 16, -1);
            tt_env_set("TITANIA_SERVICE", v);
            free(v);
            spawn_service = true;
        }
    if (spawn_service) e = end;
    else {
        pthread_mutex_lock(&tt_env_lock);
        for (int i = 0; i < tt_env_n; i++) free(tt_env[i]);
        tt_env_n = 0;
        if (tt_env) tt_env[0] = NULL;
        pthread_mutex_unlock(&tt_env_lock);
    }
    while (e < end && *e) {
        size_t n = tt_wcslen(e);
        char *kv = tt_w2u(e, (int)n), *eq = strchr(kv + 1, '=');   /* "=C:=C:\x" entries start with '=' */
        if (eq) { *eq = 0; tt_env_set(kv, eq + 1); }
        free(kv);
        e += n + 1;
    }
    const WCHAR *c = (const WCHAR *)(base + tt_spawn_info->cmdline_off);
    tt_cmdline_w = (WCHAR *)malloc((tt_spawn_info->cmdline_chars + 1) * 2);
    memcpy(tt_cmdline_w, c, (tt_spawn_info->cmdline_chars + 1) * 2);
    tt_cmdline_a = tt_w2u(tt_cmdline_w, -1);
    split_command_line(tt_cmdline_a);
    wow64_environment();
}

void tt_init_environment(int argc, char **argv, const char *exe_unix)
{
    prefix_init();
    { extern void tt_kuser_init(void); tt_kuser_init(); }   /* KUSER_SHARED_DATA at 0x7FFE0000 */
    tt_dll_path = getenv("TITANIA_DLL_PATH");
    extern char **environ;
    const char *te = getenv("TITANIA_TEST_ENV");
    const bool test_env = te && !strcmp(te, "1");
    for (char **e = environ; *e; e++) {
        /* TZ names the host's zone in POSIX/tzdata form ("Europe/Berlin"); Windows programs see that zone
         * through GetTimeZoneInformation, and the CRT would misread the host form as "Eur" at UTC+0 */
        if (!strncmp(*e, "PATH=", 5) || !strncmp(*e, "TEMP=", 5) || !strncmp(*e, "TMP=", 4) || !strncmp(*e, "TZ=", 3)) continue;
        /* Titania's own settings stay in the Linux environment (children inherit that; the runtime reads them with
         * getenv): a Windows program never sees them (bug: GetEnvironmentStrings listed TITANIA_PREFIX, TITANIA_DLL_PATH, ...).
         * TITANIA_SERVICE is the exception: service_marker takes it out of the block right away. The test runner's
         * TITANIA_TEST_ENV=1 keeps them (the tests read their settings with GetEnvironmentVariable). */
        if (!strncmp(*e, "TITANIA_", 8) && strncmp(*e, "TITANIA_SERVICE=", 16) && !test_env) continue;
        char *eq = strchr(*e, '=');
        if (!eq) continue;
        char name[256]; snprintf(name, sizeof name, "%.*s", (int)(eq - *e), *e);
        tt_env_set(name, eq + 1);
    }
    char buf[PATH_MAX];
    const char *u = user_name();
    tt_env_set("SystemRoot", "C:\\windows"); tt_env_set("windir", "C:\\windows"); tt_env_set("SystemDrive", "C:");
    tt_env_set("PATH", "C:\\windows\\system32;C:\\windows");
    tt_env_set("PATHEXT", ".COM;.EXE;.BAT;.CMD");
    tt_env_set("OS", "Windows_NT");
    snprintf(buf, sizeof buf, "%d", tt_ncpus()); tt_env_set("NUMBER_OF_PROCESSORS", buf);
    wow64_environment();
    tt_env_set("ProgramData", "C:\\ProgramData"); tt_env_set("ALLUSERSPROFILE", "C:\\ProgramData");
    tt_env_set("PUBLIC", "C:\\users\\Public");
    tt_env_set("USERNAME", u);   /* COMPUTERNAME and USERDOMAIN: win_main_thread, once the registry can be read */
    snprintf(buf, sizeof buf, "C:\\users\\%s", u); tt_env_set("USERPROFILE", buf);
    snprintf(buf, sizeof buf, "C:\\users\\%s\\AppData\\Roaming", u); tt_env_set("APPDATA", buf);
    snprintf(buf, sizeof buf, "C:\\users\\%s\\AppData\\Local", u); tt_env_set("LOCALAPPDATA", buf);
    snprintf(buf, sizeof buf, "C:\\users\\%s\\AppData\\Local\\Temp", u); tt_env_set("TEMP", buf); tt_env_set("TMP", buf);

    if (tt_spawn_info) { spawn_environment(); return; }

    /* titania --open of a .lnk: the shortcut's arguments verbatim, as Windows passes them */
    if (const char *raw = getenv("TITANIA_RAW_ARGS")) {
        char *w = tt_unix_to_win(exe_unix);
        size_t len = 0;
        append_arg(&tt_cmdline_a, &len, w);
        free(w);
        tt_cmdline_a = (char *)realloc(tt_cmdline_a, len + strlen(raw) + 2);
        if (*raw) { tt_cmdline_a[len] = ' '; strcpy(tt_cmdline_a + len + 1, raw); }
        split_command_line(tt_cmdline_a);
        tt_cmdline_w = tt_u2w(tt_cmdline_a, -1);
        tt_env_set("TITANIA_RAW_ARGS", NULL);   /* not for child processes */
        unsetenv("TITANIA_RAW_ARGS");
        return;
    }
    tt_argc = argc;
    tt_argv = ((char**)calloc(argc + 1, sizeof(char *)));
    tt_argv[0] = tt_unix_to_win(exe_unix);
    for (int i = 1; i < argc; i++) tt_argv[i] = strdup(argv[i]);
    size_t len = 0;
    for (int i = 0; i < argc; i++) append_arg(&tt_cmdline_a, &len, tt_argv[i]);
    if (!tt_cmdline_a) tt_cmdline_a = strdup("");
    tt_cmdline_w = tt_u2w(tt_cmdline_a, -1);
}

/* ------------------------------------------------------------------ TEB / PEB */

/* Does this thread have a TEB of its own (a Windows thread)? A thread created by host code running on
 * a Windows thread inherits the creator's GS base (FS selector on i386), so that cannot tell; the
 * Windows thread this host thread is bound to (thread_bind; never unbound: a thread's TEB lives as
 * long as the host thread). Thread-local storage is the host thread's own, so unlike GS/FS it is not
 * inherited by threads host code creates: tt_thread_has_teb needs no system call (it made two,
 * arch_prctl and gettid, on every tt_ensure_thread: ~110 of PeekMessage's ~150 ns). Async-signal-safe
 * (local-exec TLS of the executable). */
static __thread tt_thread *bound_thread;
bool tt_thread_has_teb(void) { return bound_thread != NULL; }
#ifdef __x86_64__
static void set_gs(void *teb)
{
    if (syscall(SYS_arch_prctl, ARCH_SET_GS, teb) != 0) { perror("arch_prctl(ARCH_SET_GS)"); abort(); }
}
#else
/* 32-bit: the TEB is reached through %fs (glibc uses %gs). Each thread gets its own copy of a
 * GDT TLS entry (set_thread_area) whose base is its TEB; the selector goes into %fs. */
static int teb_gdt_entry = -1;
static void set_gs(void *teb)
{
    struct user_desc d;
    memset(&d, 0, sizeof d);
    d.entry_number = (unsigned)__atomic_load_n(&teb_gdt_entry, __ATOMIC_ACQUIRE);
    d.base_addr = (unsigned)(uintptr_t)teb;
    d.limit = TEB_SIZE - 1;
    d.seg_32bit = 1;
    d.useable = 1;
    if (syscall(SYS_set_thread_area, &d) != 0) { perror("set_thread_area"); abort(); }
    __atomic_store_n(&teb_gdt_entry, (int)d.entry_number, __ATOMIC_RELEASE);
    unsigned short sel = (unsigned short)((d.entry_number << 3) | 3);
    __asm__ volatile("movw %0, %%fs" : : "r"(sel));
}
#endif

static void peb_init(void)
{
    tt_peb = ((uint8_t*)mmap(NULL, PEB_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    *(ULONG *)(tt_peb + PEB_OSMajorVersion) = TT_WIN_MAJOR;
    *(ULONG *)(tt_peb + PEB_OSMinorVersion) = TT_WIN_MINOR;
    *(USHORT *)(tt_peb + PEB_OSBuildNumber) = TT_WIN_BUILD;
    *(ULONG *)(tt_peb + PEB_OSPlatformId) = 2;
    *(ULONG *)(tt_peb + PEB_NumberOfProcessors) = (ULONG)tt_ncpus();
    tt_loader_publish_lock();
    *(HANDLE *)(tt_peb + PEB_ProcessHeap) = (HANDLE)0x10000;   /* see heap code */
    RTL_USER_PROCESS_PARAMETERS *pp = ((RTL_USER_PROCESS_PARAMETERS*)calloc(1, sizeof *pp + 64));
    pp->MaximumLength = pp->Length = sizeof *pp;
    *(RTL_USER_PROCESS_PARAMETERS **)(tt_peb + PEB_ProcessParameters) = pp;
}

/* PATH gets the directories of `dirs` (';'-separated) it does not have yet (any case, a trailing backslash
 * ignored), in one step under the environment lock (a SetEnvironmentVariable("PATH") of another thread is
 * not lost); true when it changed */
static bool env_path_merge(const std::string &dirs)
{
    pthread_mutex_lock(&tt_env_lock);
    int i = env_find("PATH", 4);
    std::string path = i >= 0 ? tt_env[i] + 5 : "";
    bool changed = false;
    for (size_t s = 0; s <= dirs.size();) {
        size_t e = dirs.find(';', s);
        if (e == std::string::npos) e = dirs.size();
        std::string d = dirs.substr(s, e - s);
        s = e + 1;
        if (d.empty()) continue;
        size_t dn = d.size() - (d.back() == '\\' ? 1 : 0);
        bool have = false;
        for (size_t q = 0; q <= path.size() && !have;) {
            size_t qe = path.find(';', q);
            if (qe == std::string::npos) qe = path.size();
            size_t pn = qe - q - (qe > q && path[qe - 1] == '\\' ? 1 : 0);
            have = pn == dn && !strncasecmp(path.c_str() + q, d.c_str(), pn);
            q = qe + 1;
        }
        if (have) continue;
        if (!path.empty() && path.back() != ';') path += ';';
        path += d;
        changed = true;
    }
    if (changed) env_set_locked("PATH", 4, path.c_str());
    pthread_mutex_unlock(&tt_env_lock);
    return changed;
}

/* The environment Windows gives a new logon's programs from the registry: the values of
 * HKLM\System\CurrentControlSet\Control\Session Manager\Environment, then those of HKCU\Environment, which
 * win (except Path: the system's followed by the user's). Per key the REG_SZ values first, then the
 * REG_EXPAND_SZ ones, expanded against what is known by then (Windows' order: an expandable Path may name
 * a plain variable of its key). The Path directories are appended to PATH when it does not have them yet
 * (installers put theirs there: the PhysX System Software, SDK tools); other variables are set when the
 * environment did not have them before (what the host passes in and Titania's defaults win). Values longer
 * than 32767 characters and names with '=' are skipped. Called by a process started from Linux (a child of
 * a Windows process inherits its parent's block) and, path_only, when a redistributable install added a
 * directory to the Path (src/redist.cpp): then only PATH changes, so a variable the program removed stays
 * removed. True when PATH changed. Needs a TEB. */
bool tt_registry_environment(bool path_only)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *enum_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto open = (open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto enumv = (enum_t)tt_builtin_lookup("advapi32", "RegEnumValueW");
    auto close = (close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    if (!open || !enumv || !close) return false;
    DWORD saved = tt_get_last_error();
    struct var { std::string name, value; };
    std::vector<var> vars;   /* the registry's block: HKLM's, overlaid by HKCU's */
    auto find = [&](const std::string &n) -> var * {
        for (var &v : vars) if (!strcasecmp(v.name.c_str(), n.c_str())) return &v;
        return nullptr;
    };
    /* %NAME% from the registry's block so far, else the environment; unknown names stay as written */
    auto expand = [&](const std::string &in) {
        std::string out;
        for (size_t i = 0; i < in.size();) {
            size_t e = in[i] == '%' ? in.find('%', i + 1) : std::string::npos;
            if (e == std::string::npos || e == i + 1) { out += in[i++]; continue; }
            std::string n = in.substr(i + 1, e - i - 1);
            if (var *v = find(n)) out += v->value;
            else if (char *c = tt_env_get(n.c_str())) { out += c; free(c); }
            else out += in.substr(i, e - i + 1);
            i = e + 1;
        }
        return out;
    };
    static const struct { LONG_PTR root; const char16_t *path; } keys[] = {
        { (LONG)0x80000002, u"System\\CurrentControlSet\\Control\\Session Manager\\Environment" },
        { (LONG)0x80000001, u"Environment" },
    };
    const int nkeys = tt_service_name ? 1 : 2;   /* a service: the system environment, no user's (review 162 M4) */
    std::string sys_path, user_path;
    std::vector<WCHAR> name(16384), data(4096);
    for (int k = 0; k < nkeys; k++) {
        HANDLE h;
        if (open((HANDLE)keys[k].root, (const WCHAR *)keys[k].path, 0, 0x20019 /* KEY_READ */, &h)) continue;
        std::vector<std::pair<std::string, std::string>> expand_later;
        for (DWORD i = 0; i < 100000; i++) {
            DWORD nl = (DWORD)name.size(), dl = (DWORD)(data.size() * 2 - 2), type = 0;
            LONG r = enumv(h, i, name.data(), &nl, nullptr, &type, (BYTE *)data.data(), &dl);
            if (r == 234 /* ERROR_MORE_DATA */) {
                if (data.size() < 32768) { data.resize(32768); i--; }
                continue;   /* longer than an environment variable can be: this one only */
            }
            if (r) break;   /* ERROR_NO_MORE_ITEMS */
            if ((type != 1 /* REG_SZ */ && type != 2 /* REG_EXPAND_SZ */) || !nl) continue;
            name[std::min<size_t>(nl, name.size() - 1)] = 0;
            data[std::min<size_t>(dl / 2, data.size() - 1)] = 0;
            char *n8 = tt_w2u(name.data(), -1), *v8 = tt_w2u(data.data(), -1);
            if (!strchr(n8, '=')) {
                if (type == 1) {
                    if (var *v = find(n8)) v->value = v8; else vars.push_back({ n8, v8 });
                } else expand_later.push_back({ n8, v8 });
            }
            free(n8); free(v8);
        }
        close(h);
        for (auto &x : expand_later) {
            std::string v = expand(x.second);
            if (var *o = find(x.first)) o->value = v; else vars.push_back({ x.first, v });
        }
        if (var *p = find("PATH")) { (k ? user_path : sys_path) = p->value; p->value.clear(); }
    }
    tt_set_last_error(saved);
    if (!path_only)
        for (var &v : vars) {
            if (!strcasecmp(v.name.c_str(), "PATH")) continue;
            if (char *cur = tt_env_get(v.name.c_str())) free(cur);
            else tt_env_set(v.name.c_str(), v.value.c_str());
        }
    return env_path_merge(sys_path + ";" + user_path);
}

static void process_params_fill(void)
{
    RTL_USER_PROCESS_PARAMETERS *pp = *(RTL_USER_PROCESS_PARAMETERS **)(tt_peb + PEB_ProcessParameters);
    pp->CommandLine.Buffer = tt_cmdline_w;
    pp->CommandLine.Length = (USHORT)(tt_wcslen(tt_cmdline_w) * 2);
    pp->CommandLine.MaximumLength = pp->CommandLine.Length + 2;
    WCHAR *ip = tt_u2w(tt_argv[0], -1);
    pp->ImagePathName.Buffer = ip;
    pp->ImagePathName.Length = (USHORT)(tt_wcslen(ip) * 2);
    pp->ImagePathName.MaximumLength = pp->ImagePathName.Length + 2;
    pp->StdInput = tt_std_handle(0); pp->StdOutput = tt_std_handle(1); pp->StdError = tt_std_handle(2);
}

void tt_thread_list_add(tt_thread *t)
{
    pthread_mutex_lock(&tt_threads_lock);
    t->next = tt_threads; tt_threads = t;
    pthread_mutex_unlock(&tt_threads_lock);
}

/* Threads that have ended and whose thread object still exists (open handles, waits): OpenThread finds them by
 * ID until the object goes, as on Windows, where the ID stays valid while the thread object lives. (Bug:
 * OpenThread on a thread that had exited failed although the program still held a handle to it.) */
static tt_thread *ended_threads;   /* tt_threads_lock */
static void thread_list_remove(tt_thread *t)
{
    pthread_mutex_lock(&tt_threads_lock);
    for (tt_thread **pp = &tt_threads; *pp; pp = &(*pp)->next) if (*pp == t) {
        *pp = t->next;
        t->next = NULL;
        if (t->handle_obj) { t->next = ended_threads; ended_threads = t; }
        break;
    }
    pthread_mutex_unlock(&tt_threads_lock);
}
/* The tt_thread itself: recycled when the last reference goes -- the host thread's (dropped once reap_threads has
 * joined it: threads ended by TerminateThread or ExitProcess, the main thread and adopted host threads keep theirs)
 * and the thread objects' (OpenThread, handles, waits). (Bug: it was never freed, 320 bytes a thread, more with a
 * description or a suspension context: a program that starts threads for short jobs grew without end.) Pointers
 * kept elsewhere for good -- a window's or message queue's thread, an APC target -- pin it.
 * The memory is type-stable: it goes to thread_pool, never back to the heap, and the next thread_alloc reuses it
 * with wake_seq kept as it is. A signaller that published a wait's result and wakes the waiter afterwards
 * (sync.cpp wake_deferred, iocp.cpp wake_thread, tt_thread_wake) may still do that after the waiter saw the
 * result, ended and was recycled: its wake_seq++ and futex wake hit a live tt_thread word, a spurious wake that
 * every wait loop tolerates. (Review 100 F1: returned to malloc, that late wake wrote into freed heap memory.)
 * serial tells one use of the memory from the next: code that only compares a thread (CancelIo's "issued by
 * this thread") compares serials, never the pointer. */
static pthread_mutex_t thread_pool_lock = PTHREAD_MUTEX_INITIALIZER;   /* no-suspend region: thread_alloc needs it */
static tt_thread *thread_pool;   /* recycled tt_threads, linked through reap_next */
static uint64_t thread_serial;   /* (thread_pool_lock) */
void tt_thread_ref(tt_thread *t) { __atomic_add_fetch(&t->refs, 1, __ATOMIC_RELAXED); }
static void pe_thread_gone(tt_thread *t);
void tt_thread_unref(tt_thread *t)
{
    if (__atomic_sub_fetch(&t->refs, 1, __ATOMIC_ACQ_REL)) return;
    pe_thread_gone(t);
    tt_dr_clear(t);   /* its breakpoints' descriptors, also when it did not end by itself (TerminateThread; review 157 L7) */
    free(t->susp_ctx); free(t->susp_shown); free(t->init_ctx); free(t->description);
    t->susp_ctx = NULL; t->susp_shown = NULL; t->init_ctx = NULL; t->description = NULL;
    tt_nosuspend_enter();
    pthread_mutex_lock(&thread_pool_lock);
    t->reap_next = thread_pool; thread_pool = t;
    pthread_mutex_unlock(&thread_pool_lock);
    tt_nosuspend_leave();
}
void tt_thread_pin_slow(tt_thread *t) { if (!__atomic_exchange_n(&t->pinned, 1, __ATOMIC_ACQ_REL)) tt_thread_ref(t); }
/* the thread object is being destroyed (its last reference went): nothing names it through the thread any more */
void tt_thread_object_destroy(tt_object *o)
{
    tt_thread *t = o->u.thread.t;
    if (!t) {   /* a child's primary thread (spawn.cpp): its process object */
        if (o->u.thread.rtoken) { tt_token_release(o->u.thread.rtoken); o->u.thread.rtoken = NULL; }   /* SetThreadToken's */
        if (o->u.thread.end_fd >= 0) close(o->u.thread.end_fd);   /* (never registered: the monitor holds a reference while it is) */
        if (o->u.thread.proc) tt_object_release(o->u.thread.proc);
        o->u.thread.proc = NULL;
        return;
    }
    pthread_mutex_lock(&tt_threads_lock);
    for (tt_thread **pp = &ended_threads; *pp; pp = &(*pp)->next) if (*pp == t) { *pp = t->next; t->next = NULL; break; }
    if (t->handle_obj == o) t->handle_obj = NULL;
    pthread_mutex_unlock(&tt_threads_lock);
    o->u.thread.t = NULL;
    tt_thread_unref(t);   /* the object's */
}
/* OpenThread: the object of the thread with this ID, with a reference; NULL: no such thread */
tt_object *tt_thread_object_by_id(DWORD tid)
{
    tt_object *obj = NULL;
    if (!tid) return NULL;
    pthread_mutex_lock(&tt_threads_lock);
    for (tt_thread *t = tt_threads; t && !obj; t = t->next)
        if ((DWORD)t->tid == tid && t->handle_obj) { obj = t->handle_obj; __atomic_add_fetch(&obj->refs, 1, __ATOMIC_ACQ_REL); }
    /* an ended one (a running thread may have its ID again: that one was found above). Its object may be on its
     * way out: a reference only while one is left (the object is not reused before tt_thread_object_destroy
     * has taken this lock). */
    for (tt_thread *t = ended_threads; t && !obj; t = t->next) {
        if ((DWORD)t->tid != tid || !t->handle_obj) continue;
        int n = __atomic_load_n(&t->handle_obj->refs, __ATOMIC_ACQUIRE);
        while (n > 0 && !__atomic_compare_exchange_n(&t->handle_obj->refs, &n, n + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { }
        if (n > 0) obj = t->handle_obj;
    }
    pthread_mutex_unlock(&tt_threads_lock);
    return obj;
}

/* A thread's memory is one mapping, [signal alt stack][TEB] (an overflowing alt stack runs off the mapping,
 * not into the TEB), plus its TLS arrays. It is freed once the thread has ended (reap_threads); the small
 * tt_thread itself goes to thread_pool once nothing references it (tt_thread_unref).
 * Bug: nothing was ever freed (~90 KB a thread: TEB, alt stack, TLS arrays), and the mmap results were not
 * checked: a 32-bit process crashed in thread_alloc once ~50000 threads had used up its address space. */
#define ALTSTACK_SIZE 0x10000
#define THREAD_BLOCK (ALTSTACK_SIZE + TEB_SIZE)
#define SIG_SUSPEND (SIGRTMIN + 4)
static pthread_mutex_t suspend_lock = PTHREAD_MUTEX_INITIALIZER;   /* SuspendThread/ResumeThread/TerminateThread */
/* dead_lock: the threads that ended but whose host thread may still run, and a few mappings kept for the
 * next threads (a program that starts and ends threads all the time pays no mmap/munmap and page faults) */
static pthread_mutex_t dead_lock = PTHREAD_MUTEX_INITIALIZER;
/* dead_lock is a no-suspend region, like every lock a later thread start needs: a thread stopped for good
 * while holding it (TerminateThread, ExitProcess) would block every CreateThread and every ending thread.
 * Bug: it was a plain mutex, taken on every CreateThread. */
static inline void dead_lock_enter(void) { tt_nosuspend_enter(); pthread_mutex_lock(&dead_lock); }
static inline void dead_lock_leave(void) { pthread_mutex_unlock(&dead_lock); tt_nosuspend_leave(); }
static tt_thread *dead_threads;
static uint8_t *block_pool[16];
static int block_pool_n;
static uint8_t *thread_block_alloc(void)
{
    uint8_t *blk = NULL;
    dead_lock_enter();
    if (block_pool_n) blk = block_pool[--block_pool_n];
    dead_lock_leave();
    if (blk) { memset(blk + ALTSTACK_SIZE, 0, TEB_SIZE); return blk; }
    blk = (uint8_t *)mmap(NULL, THREAD_BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return blk == MAP_FAILED ? NULL : blk;
}
/* NULL when out of memory */
static tt_thread *thread_alloc(void)
{
    size_t sz = (sizeof(tt_thread) + 63) & ~(size_t)63;   /* own cache lines: other threads write wake_seq */
    void *exp = calloc(TLS_EXPANSION_SLOTS, sizeof(void *));
    uint8_t *blk = exp ? thread_block_alloc() : NULL;
    if (!blk) { free(exp); return NULL; }
    tt_nosuspend_enter();
    pthread_mutex_lock(&thread_pool_lock);
    tt_thread *t = thread_pool;
    if (t) thread_pool = t->reap_next;
    uint64_t serial = ++thread_serial;
    pthread_mutex_unlock(&thread_pool_lock);
    tt_nosuspend_leave();
    if (t) {   /* recycled (see tt_thread_unref): everything but wake_seq, which a late waker may still bump */
        size_t a = offsetof(tt_thread, wake_seq), b = a + sizeof t->wake_seq;
        memset(t, 0, a); memset((uint8_t *)t + b, 0, sz - b);
    } else if ((t = (tt_thread *)aligned_alloc(64, sz))) memset(t, 0, sz);
    else {   /* (the block goes back the way thread_free_memory hands it on) */
        syscall(SYS_munmap, blk, (size_t)THREAD_BLOCK); free(exp); return NULL;
    }
    t->serial = serial;
    t->teb = blk + ALTSTACK_SIZE;
    *(void **)(t->teb + TEB_Self) = t->teb;
    *(void **)(t->teb + TEB_Peb) = tt_peb;
    *(void **)(t->teb + TEB_ExceptionList) = (void *)-1;
    *(void **)(t->teb + TEB_TlsExpansionSlots) = exp;
    *(void **)(t->teb + TEB_ReservedForOle) = NULL;   /* a pooled block may hold the last thread's */
    *(tt_thread **)(t->teb + 0x1FF8) = t;
    t->exit_code = STILL_ACTIVE;
    t->refs = 1;   /* the host thread's */
    return t;
}
/* the memory of a thread that never started, or whose host thread is gone (dead_lock not held: the heap
 * calls stay outside it) */
static void thread_free_memory(tt_thread *t)
{
    uint8_t *blk = t->teb - ALTSTACK_SIZE;
    free(*(void **)(t->teb + TEB_TlsExpansionSlots));
    free(*(void **)(t->teb + TEB_ReservedForOle));   /* ole32's SOleTlsData (src/misc.cpp) */
    *(void **)(t->teb + TEB_ReservedForOle) = NULL;
    if (t->tls_blocks) { for (int i = 0; i < 64; i++) free(t->tls_blocks[i]); free(t->tls_blocks); t->tls_blocks = NULL; }
    free(t->init_ctx); t->init_ctx = NULL;
    dead_lock_enter();
    if (block_pool_n < (int)(sizeof block_pool / sizeof block_pool[0])) { block_pool[block_pool_n++] = blk; blk = NULL; }
    dead_lock_leave();
    if (blk) syscall(SYS_munmap, blk, (size_t)THREAD_BLOCK);
}
/* An ended CreateThread thread (ended: the caller, about to return from its start routine) is listed until
 * its host thread is really gone: that still runs on the TEB's selector and may take a signal on the alt
 * stack while libc winds it down. Every thread start and end frees the listed threads that are gone by
 * then (never waiting for one), so only the last few ended threads are held. Threads ended by
 * TerminateThread or ExitProcess stay parked and keep their memory (Windows does not free a terminated
 * thread's stack either). */
static void reap_threads(tt_thread *ended)
{
    tt_thread *gone = NULL;
    tt_nosuspend_enter();   /* also across the frees: the heap's lock is one a thread start needs, too */
    dead_lock_enter();
    if (ended) { ended->reap_next = dead_threads; dead_threads = ended; }
    for (tt_thread **pp = &dead_threads; *pp; ) {
        tt_thread *l = *pp;
        if (l == ended || pthread_tryjoin_np(l->pthread, NULL) != 0) { pp = &l->reap_next; continue; }
        *pp = l->reap_next;
        l->reap_next = gone; gone = l;
    }
    dead_lock_leave();
    while (gone) { tt_thread *l = gone; gone = l->reap_next; thread_free_memory(l); tt_thread_unref(l); }
    tt_nosuspend_leave();
}

static int bind_delay_ms, create_delay_ms;   /* test hook: the next thread start sleeps this long right after publishing its tid */
static int create_fail_ms;   /* test hook (op 22): the next CreateThread's host thread fails to start; it sleeps this long before cleaning up */
/* bind the calling host thread to t: GS, ids, stack bounds */
static void thread_bind(tt_thread *t)
{
    set_gs(t->teb);
    /* Bound before the tid is published (review F1): SuspendThread signals as soon as it sees the tid, and a
     * suspend_handler that finds no bound thread returns without acknowledging, so the suspender waited forever
     * holding suspend_lock (and ExitProcess with it). tt_current() is valid once GS is set. */
    bound_thread = t;
    /* signal alt stack: fault handlers build the SEH frame on the thread's own stack */
    stack_t ss = {}; ss.ss_sp = t->teb - ALTSTACK_SIZE; ss.ss_size = ALTSTACK_SIZE;
    sigaltstack(&ss, NULL);
    /* system calls the program makes itself (syscall.cpp): Syscall User Dispatch on x86-64, after the alt stack
     * (its SIGSYS handler runs there); WOW64's "call fs:[0xC0]" (WOW32Reserved) on i386 */
    { extern void tt_syscall_thread_init(void); tt_syscall_thread_init(); }
#ifndef __x86_64__
    { extern void *tt_syscall_wow64_transition(void); *(void **)(t->teb + 0xC0) = tt_syscall_wow64_transition(); }
#endif
    __atomic_store_n(&t->tid, (pid_t)syscall(SYS_gettid), __ATOMIC_RELEASE);   /* after GS: SuspendThread signals once it sees the tid */
    if (__builtin_expect(bind_delay_ms, 0)) {   /* the test hook (TitaniaRegionTest op 20): widen the window after the tid store */
        int ms = __atomic_exchange_n(&bind_delay_ms, 0, __ATOMIC_ACQ_REL);
        struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000 };
        while (ms > 0 && nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
    }
    tt_futex_wake((uint32_t *)&t->tid, INT32_MAX);   /* tt_thread_id() callers waiting for a new thread to start */
    t->pthread = pthread_self();
    *(ULONG_PTR *)(t->teb + TEB_ClientId) = (ULONG_PTR)getpid();
    *(ULONG_PTR *)(t->teb + TEB_ClientId + sizeof(ULONG_PTR)) = (ULONG_PTR)t->tid;
    pthread_attr_t a;
    if (pthread_getattr_np(pthread_self(), &a) == 0) {
        void *lo; size_t sz;
        pthread_attr_getstack(&a, &lo, &sz);
        pthread_attr_destroy(&a);
        t->stack_limit = (uint8_t *)lo + 0x10000;   /* stay above the guard area */
        t->stack_base = (uint8_t *)lo + sz;
        *(void **)(t->teb + TEB_StackBase) = t->stack_base;
        *(void **)(t->teb + TEB_StackLimit) = t->stack_limit;
        *(void **)(t->teb + TEB_DeallocationStack) = lo;
        { extern void tt_stack_guard_arm(tt_thread *t, void *lo, size_t size); tt_stack_guard_arm(t, lo, sz); }   /* STATUS_STACK_OVERFLOW at the end */
    }
}

/* the thread's ID. Windows assigns it at creation; here it is the Linux tid, known once the new
 * thread runs: wait for that (a new thread binds before anything else, even CREATE_SUSPENDED) */
DWORD tt_thread_id(tt_thread *t)
{
    pid_t id;
    while (!(id = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE))) {
        /* a thread whose host thread failed to start never gets one (CreateThread marks it finished before it
         * takes it off the list: a Toolhelp snapshot waits here holding the list lock). The timeout covers a
         * wake between the check and the wait. */
        /* (the tid is read again: a thread that started and ended between the two loads has one. Bug: CreateThread
         * returned thread ID 0 for a short thread when the creator was preempted right there; process.exe
         * threadlife's OpenThread race hit it about once in 150000 threads.) */
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return (DWORD)__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
        struct timespec ts = { 0, 10000000 };
        tt_futex_wait((uint32_t *)&t->tid, 0, &ts);
    }
    return (DWORD)id;
}

tt_thread *tt_thread_setup(void *sb, void *sl)
{
    (void)sb; (void)sl;
    tt_thread *t = thread_alloc();
    if (!t) { tt_log("out of memory for a thread's TEB\n"); abort(); }
    thread_bind(t);
    tt_thread_list_add(t);
    tt_tls_alloc_for_thread(t);
    return t;
}

/* Foreign host threads (driver/audio threads) that call into PE code get a TEB on demand. */
tt_thread *tt_ensure_thread(void)
{
    if (tt_thread_has_teb()) return tt_current();
    tt_thread *t = tt_thread_setup(NULL, NULL);
    extern tt_object *tt_thread_object_new(tt_thread *t);
    t->handle_obj = tt_thread_object_new(t);
    return t;
}

/* ------------------------------------------------------------------ CreateThread */

typedef struct tt_fls_cb { void (WINAPI *cb)(void *); } tt_fls_cb;
extern void tt_fls_thread_exit(tt_thread *t);

static void apply_pending(tt_thread *t);
extern void tt_stack_guard_disarm(tt_thread *t);   /* kernel32.cpp */
/* Windows threads alive (CreateThread threads and the main thread): the process ends with the last
 * one, as ExitProcess with that thread's exit code (RtlExitUserThread) */
static int live_threads = 1;
static tt_thread *main_thread;
void __attribute__((noreturn)) tt_process_shutdown(UINT code);
/* t no longer keeps the process alive: once only, whether it ended itself or TerminateThread ended
 * it (a thread terminated while on its way out must not be dropped twice) */
static void drop_live(tt_thread *t, DWORD code)
{
    if (__atomic_exchange_n(&t->counted, false, __ATOMIC_ACQ_REL) && __atomic_sub_fetch(&live_threads, 1, __ATOMIC_ACQ_REL) == 0)
        tt_process_shutdown(code);   /* the last thread */
}
/* A CreateThread thread's way to its start routine, in tt_thread.resume_futex: created suspended, released
 * to start, in its start routine, or terminated before it got there. TerminateThread ends a thread that has
 * not reached its start routine by taking it to START_KILLED instead of stopping it where it is: on its way
 * there it holds Titania's own locks (the loader lock around DLL_THREAD_ATTACH, the heap's), and a thread
 * parked for good inside one blocked every later thread start. Bug: terminating a thread right after
 * CreateThread did that now and then (tests/process.c does it 50 times; under load the next thread hung). */
enum { START_SUSPENDED = 0, START_GO = 1, START_RUNNING = 2, START_KILLED = 3 };
/* ---- the initial context of a thread that was created suspended and has not run yet. Windows shows it at
 * RtlUserThreadStart with the start routine and its argument in rcx and rdx (x86: eax and ebx) and lets the
 * program change it before the first ResumeThread: another routine or argument, or another place to start at
 * altogether. */
#ifdef __x86_64__
#define TT_CTX_SP Rsp
#else
#define TT_CTX_SP Esp
#endif
static WINAPI void __attribute__((noreturn)) tt_ExitThread(DWORD code);
#ifdef __x86_64__
static WINAPI void __attribute__((noreturn)) tt_RtlUserThreadStart(DWORD (WINAPI *start)(void *), void *arg) { tt_ExitThread(start(arg)); }
#else
/* x86: Windows' RtlUserThreadStart takes the start routine in eax and its argument in ebx, as the initial context
 * shows them. (Bug: it was a stdcall function of two arguments. A program that saves the initial Eip, points Eip
 * at a stub of its own and lets the stub end in a jump to the saved address, eax and ebx untouched, started a
 * function that read its arguments from a stack that held none.) */
extern "C" WINAPI void __attribute__((noreturn, used)) tt_rtl_user_thread_start(DWORD (WINAPI *start)(void *), void *arg) { tt_ExitThread(start(arg)); }
extern "C" void tt_RtlUserThreadStart(void);
__asm__(".pushsection .text\n.globl tt_RtlUserThreadStart\n.type tt_RtlUserThreadStart,@function\ntt_RtlUserThreadStart:\n"
        "    pushl %ebx\n    pushl %eax\n    call tt_rtl_user_thread_start\n    ud2\n.size tt_RtlUserThreadStart,.-tt_RtlUserThreadStart\n.popsection\n");
#endif
extern "C" WINAPI void __attribute__((noreturn)) tt_thread_exit_thunk(DWORD code) { tt_ExitThread(code); }
/* where code started through a changed instruction pointer returns to: the thread ends with what it returned */
extern "C" char tt_thread_start_ret[];
#ifdef __x86_64__
__asm__(".pushsection .text\n.globl tt_thread_start_ret\ntt_thread_start_ret:\n    movl %eax, %ecx\n    subq $32, %rsp\n    call tt_thread_exit_thunk\n    ud2\n.popsection\n");
#else
__asm__(".pushsection .text\n.globl tt_thread_start_ret\ntt_thread_start_ret:\n    pushl %eax\n    call tt_thread_exit_thunk\n    ud2\n.popsection\n");
#endif
static void initial_context_at(CONTEXT *c, uintptr_t sp, const void *start, const void *arg)
{
    memset(c, 0, sizeof *c);
#ifdef __x86_64__
    c->ContextFlags = CONTEXT_FULL | CONTEXT_AMD64 | 0x4 | 0x10;   /* with the segments and the debug registers */
    c->Rip = (DWORD64)(uintptr_t)tt_RtlUserThreadStart; c->Rsp = sp;
    c->Rcx = (DWORD64)(uintptr_t)start; c->Rdx = (DWORD64)(uintptr_t)arg;
    c->SegCs = 0x33; c->SegDs = c->SegEs = c->SegSs = c->SegGs = 0x2b; c->SegFs = 0x53;
    c->EFlags = 0x200; c->MxCsr = 0x1F80;
    c->FltSave.ControlWord = 0x27F; c->FltSave.MxCsr = 0x1F80;
#else
    c->ContextFlags = CONTEXT_FULL | CONTEXT_FLOATING_POINT | 0x10 | 0x20;
    c->Eip = (DWORD)(uintptr_t)tt_RtlUserThreadStart; c->Esp = sp;
    c->Eax = (DWORD)(uintptr_t)start; c->Ebx = (DWORD)(uintptr_t)arg;
    c->SegCs = 0x23; c->SegDs = c->SegEs = c->SegSs = c->SegGs = 0x2b; c->SegFs = 0x53;   /* (gs: what a 32-bit thread shows under WoW64) */
    c->EFlags = 0x200;
    c->FloatSave.ControlWord = 0xFFFF027F; c->FloatSave.StatusWord = 0xFFFF0000; c->FloatSave.TagWord = 0xFFFFFFFF;
#endif
}
static void initial_context(const tt_thread *t, CONTEXT *c) { initial_context_at(c, t->init_sp, (const void *)t->start, t->arg); }
void tt_thread_initial_context(tt_thread *t, CONTEXT *c) { initial_context(t, c); }
/* the thread goes on at the context's instruction pointer with its registers (the general ones; the rest is as
 * new threads have it) */
static void __attribute__((noreturn)) thread_start_at(const CONTEXT *c)
{
#ifdef __x86_64__
    __asm__ volatile("movq %c[sp](%%rax), %%rsp\n    pushq %c[ip](%%rax)\n"
                     "movq %c[cx](%%rax), %%rcx\n    movq %c[dx](%%rax), %%rdx\n    movq %c[bx](%%rax), %%rbx\n    movq %c[bp](%%rax), %%rbp\n"
                     "movq %c[si](%%rax), %%rsi\n    movq %c[di](%%rax), %%rdi\n    movq %c[r8](%%rax), %%r8\n    movq %c[r9](%%rax), %%r9\n"
                     "movq %c[r10](%%rax), %%r10\n    movq %c[r11](%%rax), %%r11\n    movq %c[r12](%%rax), %%r12\n    movq %c[r13](%%rax), %%r13\n"
                     "movq %c[r14](%%rax), %%r14\n    movq %c[r15](%%rax), %%r15\n    movq %c[ax](%%rax), %%rax\n    ret"
                     : : "a"(c), [sp] "i"(offsetof(CONTEXT, Rsp)), [ip] "i"(offsetof(CONTEXT, Rip)), [cx] "i"(offsetof(CONTEXT, Rcx)),
                     [dx] "i"(offsetof(CONTEXT, Rdx)), [bx] "i"(offsetof(CONTEXT, Rbx)), [bp] "i"(offsetof(CONTEXT, Rbp)), [si] "i"(offsetof(CONTEXT, Rsi)),
                     [di] "i"(offsetof(CONTEXT, Rdi)), [r8] "i"(offsetof(CONTEXT, R8)), [r9] "i"(offsetof(CONTEXT, R9)), [r10] "i"(offsetof(CONTEXT, R10)),
                     [r11] "i"(offsetof(CONTEXT, R11)), [r12] "i"(offsetof(CONTEXT, R12)), [r13] "i"(offsetof(CONTEXT, R13)), [r14] "i"(offsetof(CONTEXT, R14)),
                     [r15] "i"(offsetof(CONTEXT, R15)), [ax] "i"(offsetof(CONTEXT, Rax)));
#else
    __asm__ volatile("movl %c[sp](%%eax), %%esp\n    pushl %c[ip](%%eax)\n"
                     "movl %c[cx](%%eax), %%ecx\n    movl %c[dx](%%eax), %%edx\n    movl %c[bx](%%eax), %%ebx\n    movl %c[bp](%%eax), %%ebp\n"
                     "movl %c[si](%%eax), %%esi\n    movl %c[di](%%eax), %%edi\n    movl %c[ax](%%eax), %%eax\n    ret"
                     : : "a"(c), [sp] "i"(offsetof(CONTEXT, Esp)), [ip] "i"(offsetof(CONTEXT, Eip)), [cx] "i"(offsetof(CONTEXT, Ecx)),
                     [dx] "i"(offsetof(CONTEXT, Edx)), [bx] "i"(offsetof(CONTEXT, Ebx)), [bp] "i"(offsetof(CONTEXT, Ebp)), [si] "i"(offsetof(CONTEXT, Esi)),
                     [di] "i"(offsetof(CONTEXT, Edi)), [ax] "i"(offsetof(CONTEXT, Eax)));
#endif
    __builtin_unreachable();
}
/* What a thread does before its start routine: TLS, pending priority and affinity, DLL_THREAD_ATTACH. */
static void thread_attach_calls(void *p)
{
    tt_thread *t = (tt_thread *)p;
    tt_tls_alloc_for_thread(t);
    apply_pending(t);   /* priority/affinity set before it ran */
    if (tt_dbg_on) tt_dbg_thread_start(t);   /* CREATE_THREAD_DEBUG_EVENT, before DLL_THREAD_ATTACH as on Windows */
    tt_thread_attach_all(t, 2 /* DLL_THREAD_ATTACH */);
}
/* fn(arg) with the stack pointer at sp (16-byte aligned) */
extern "C" void tt_call_at_sp(void (*fn)(void *), void *arg, uintptr_t sp);
#ifdef __x86_64__
__asm__(".pushsection .text\n.type tt_call_at_sp,@function\ntt_call_at_sp:\n    .cfi_startproc\n"
        "    pushq %rbp\n    .cfi_def_cfa_offset 16\n    .cfi_offset %rbp, -16\n    movq %rsp, %rbp\n    .cfi_def_cfa_register %rbp\n"
        "    movq %rdx, %rsp\n    movq %rdi, %rax\n    movq %rsi, %rdi\n    call *%rax\n"
        "    movq %rbp, %rsp\n    popq %rbp\n    .cfi_def_cfa %rsp, 8\n    ret\n    .cfi_endproc\n.size tt_call_at_sp,.-tt_call_at_sp\n.popsection\n");
#else
__asm__(".pushsection .text\n.type tt_call_at_sp,@function\ntt_call_at_sp:\n    .cfi_startproc\n"
        "    pushl %ebp\n    .cfi_def_cfa_offset 8\n    .cfi_offset %ebp, -8\n    movl %esp, %ebp\n    .cfi_def_cfa_register %ebp\n"
        "    movl 8(%ebp), %eax\n    movl 12(%ebp), %ecx\n    movl 16(%ebp), %esp\n    subl $12, %esp\n    pushl %ecx\n    call *%eax\n"
        "    movl %ebp, %esp\n    popl %ebp\n    .cfi_def_cfa %esp, 4\n    ret\n    .cfi_endproc\n.size tt_call_at_sp,.-tt_call_at_sp\n.popsection\n");
#endif
static void freeze_gate(tt_thread *t);
static void *thread_trampoline(void *p)
{
    tt_thread *t = ((tt_thread*)p);
    /* what its initial context shows as the stack pointer: below everything this function uses, placed as at the
     * entry of a function */
    t->init_sp = (((uintptr_t)__builtin_frame_address(0) - 32768) & ~(uintptr_t)15) - sizeof(void *);
    thread_bind(t);
    uint32_t st;
    while ((st = __atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE)) == START_SUSPENDED) tt_futex_wait(&t->resume_futex, START_SUSPENDED, NULL);
    if (st != START_KILLED) { freeze_gate(t); st = __atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE); }   /* a debugger's freeze */
    /* ended before it ran: by ExitProcess (it stays parked), or by a TerminateThread that came just after the
     * load above (it takes the kill path; it used to park here, keeping its stack and TEB) */
    if (st != START_KILLED && __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
        st = __atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE);
        if (st != START_KILLED) for (;;) pause();
    }
    if (st != START_KILLED) {
        /* With a context set before it ran, they run below the stack pointer that context was given, as Windows'
         * thread initialisation runs below the initial context: what the program put on the stack above it (the
         * arguments of the code it starts the thread at) is still there when that code runs. (Bug: they ran in
         * the 32 KiB above it, and a DllMain that used enough stack overwrote it.) */
        if (t->init_ctx) tt_call_at_sp(thread_attach_calls, t, (t->init_sp - 1024) & ~(uintptr_t)15);
        else thread_attach_calls(t);
        st = START_GO;
        __atomic_compare_exchange_n(&t->resume_futex, &st, START_RUNNING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }
    if (st == START_KILLED) {
        /* to the program it ended when TerminateThread returned (handle signalled with the exit code, no
         * DLL_THREAD_DETACH); holding no lock, the host thread really ends: a mutex its DllMain code took is
         * abandoned here, and its memory is freed */
        /* TerminateThread holds suspend_lock until the exit code is stored: nobody is told that the thread
         * ended (tt_thread_finished signals the handle again) while it still reads STILL_ACTIVE */
        pthread_mutex_lock(&suspend_lock); pthread_mutex_unlock(&suspend_lock);
        thread_list_remove(t);
        sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_SUSPEND);
        pthread_sigmask(SIG_BLOCK, &m, NULL);
        tt_stack_guard_disarm(t);
        tt_thread_finished(t);
        reap_threads(t);
        return NULL;
    }
    sigjmp_buf jb;
    t->exit_jmp = &jb;
    DWORD code;
    if (!sigsetjmp(jb, 0)) {
        DWORD (WINAPI *start)(void *) = t->start; void *arg = t->arg;
        if (const CONTEXT *ic = t->init_ctx) {   /* SetThreadContext before it ran */
#ifdef __x86_64__
            bool moved = ic->Rip != (DWORD64)(uintptr_t)tt_RtlUserThreadStart || ic->Rsp != t->init_sp;
            start = (DWORD (WINAPI *)(void *))(uintptr_t)ic->Rcx; arg = (void *)(uintptr_t)ic->Rdx;
#else
            bool moved = ic->Eip != (DWORD)(uintptr_t)tt_RtlUserThreadStart || ic->Esp != t->init_sp;
            start = (DWORD (WINAPI *)(void *))(uintptr_t)ic->Eax; arg = (void *)(uintptr_t)ic->Ebx;
#endif
            if (moved) {
                /* on the stack this thread was given, a return ends the thread (Windows has no return address there) */
                if ((uintptr_t)ic->TT_CTX_SP == t->init_sp) *(void **)t->init_sp = (void *)tt_thread_start_ret;
                thread_start_at(ic);
            }
        }
        code = start(arg);
    }
    else { extern void tt_syscall_pc_set(uintptr_t pc); tt_syscall_pc_set(0); code = t->exit_code; }   /* (selector at BLOCK: DLL_THREAD_DETACH runs the program's code) */
    t->exit_code = code;
    drop_live(t, code);
    tt_fls_thread_exit(t);
    tt_thread_attach_all(t, 3 /* DLL_THREAD_DETACH */);
    if (tt_dbg_on) tt_dbg_thread_exit(t, code);   /* EXIT_THREAD_DEBUG_EVENT (the last thread's is EXIT_PROCESS, from drop_live) */
    if (t->dr7) tt_dr_clear(t);   /* its hardware breakpoints */
    if (t->sock_pins || t->sock_waiters) tt_sock_thread_gone(t);   /* its Winsock pin table (and what an unwind left in it) */
    { extern void tt_xusb_thread_gone(uint64_t); tt_xusb_thread_gone(t->serial); }   /* its pending device waits (xusb.cpp) */
    { extern void tt_user_thread_exit(tt_thread *); tt_user_thread_exit(t); }   /* user32: message queue, raw input scratch */
    thread_list_remove(t);
    /* no SuspendThread/TerminateThread stop from here on: a thread that counts as ended must really end, or
     * its memory would never be freed. A suspender waiting for it gives up when it sees it finished, which
     * is certain to come: only object locks are taken until then, and nobody is stopped holding one. (After
     * the list removal: ExitProcess suspends the listed threads while it holds the list lock.) */
    sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_SUSPEND);
    pthread_sigmask(SIG_BLOCK, &m, NULL);
    tt_stack_guard_disarm(t);   /* glibc gives this stack to the next thread: without the zone at its end (kernel32.cpp) */
    tt_thread_finished(t);
    /* a SuspendThread that signalled after the mask waits for an answer that will not come */
    if (__atomic_load_n(&t->susp_count, __ATOMIC_SEQ_CST) > 0) tt_futex_wake(&t->susp_ack, INT32_MAX);
    reap_threads(t);
    return NULL;
}

extern tt_object *tt_thread_object_new(tt_thread *t);

/* err: the error goes there, not to the TEB (a native thread: the debug port's, the handle broker's; review 157 L5) */
static HANDLE create_thread(SIZE_T stack, DWORD (WINAPI *start)(void *), void *arg, DWORD flags, DWORD *tid, DWORD *err)
{
    auto fail = [err](DWORD e) { if (err) *err = e; else tt_set_last_error(e); return (HANDLE)NULL; };
    /* The host side of a thread start (memory, object, handle; then the host thread) runs in no-suspend
     * regions: a thread that TerminateThread or ExitProcess stops for good must not be parked inside the heap,
     * the handle table or libc's thread-creation locks, which the next thread start needs. Bug: a thread
     * terminated while it was creating a thread hung every later CreateThread (seen parked in pthread_create).
     * One region from the allocation to the started host thread: a creator terminated after listing the new
     * thread and before starting it left a listed thread that never got a tid, and every Toolhelp snapshot
     * (tt_thread_id) and SuspendThread of it waited for good; it also kept the process alive (counted). The
     * thread list lock inside the region is safe: a creator blocked on it while ExitProcess holds it counts as
     * stopped at once (susp_in 4). */
    tt_nosuspend_enter();
    reap_threads(NULL);
    tt_thread *t = thread_alloc();
    if (!t) { tt_nosuspend_leave(); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    t->start = start; t->arg = arg;
    /* a Linux thread inherits its creator's affinity: one Titania pinned is undone when this one starts */
    if (tt_thread *cur = tt_thread_has_teb() ? tt_current() : nullptr) t->affinity_applied = __atomic_load_n(&cur->affinity_applied, __ATOMIC_RELAXED);
    t->suspended = (flags & 4) != 0;   /* CREATE_SUSPENDED */
    t->resume_futex = t->suspended ? START_SUSPENDED : START_GO;
    tt_object *o = tt_thread_object_new(t);
    t->handle_obj = o;
    HANDLE h = tt_handle_alloc(o);          /* handle holds a reference */
    if (!h) {   /* the handle table is full */
        tt_object_release(o); tt_object_release(o);   /* the creator's and the thread's own reference */
        thread_free_memory(t); tt_thread_unref(t);
        tt_nosuspend_leave();
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    tt_thread_list_add(t);
    if (__builtin_expect(create_delay_ms, 0)) {   /* the test hook (TitaniaRegionTest op 21): listed, not started yet */
        int ms = __atomic_exchange_n(&create_delay_ms, 0, __ATOMIC_ACQ_REL);
        struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000 };
        while (ms > 0 && nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
    }
    /* threads of the program count, Titania's own service threads (start in host code) do not, like
     * Windows' system worker threads */
    {
        tt_module *sm = tt_find_module_by_addr((void *)start);
        t->counted = sm && !sm->builtin;
    }
    if (t->counted) __atomic_add_fetch(&live_threads, 1, __ATOMIC_ACQ_REL);
    pthread_attr_t a; pthread_attr_init(&a);
    /* The reservation: the size given with STACK_SIZE_PARAM_IS_A_RESERVATION, else (size 0, or a commit size) the
     * program image's SizeOfStackReserve, as on Windows. Host code (Vulkan drivers, shader compilers) runs on
     * these stacks too, so there is a floor: 8 MiB, on 32-bit 2 MiB (2 GiB of address space: 8 MiB a thread ended
     * CreateThread after some 200 threads, terminated ones included).
     * Bug: the image's reservation was never read; the 8 MiB floor hid that, the 2 MiB one did not (a 32-bit
     * program linked with an 8 MiB stack overflowed it at 2 MiB). */
    size_t image = 0;
    if (tt_main_module && tt_main_module->base) {
        const uint8_t *mb = (const uint8_t *)tt_main_module->base, *oh = mb + *(const uint32_t *)(mb + 0x3C) + 24;
        image = *(const uint16_t *)oh == 0x20B ? (size_t)*(const uint64_t *)(oh + 72) : *(const uint32_t *)(oh + 72);
    }
    size_t floor = TT_64 ? (8u << 20) : (2u << 20);
    size_t want = (flags & 0x10000 /* STACK_SIZE_PARAM_IS_A_RESERVATION */) ? stack : (stack > image ? stack : image);
    size_t ss = want > floor ? want : floor;
    pthread_attr_setstacksize(&a, ss);
    int fail_ms = __builtin_expect(create_fail_ms, 0) ? __atomic_exchange_n(&create_fail_ms, 0, __ATOMIC_ACQ_REL) : 0;
    int r = fail_ms ? EAGAIN : pthread_create(&t->pthread, &a, thread_trampoline, t);   /* joinable: reap_threads */
    pthread_attr_destroy(&a);
    if (r) {   /* no memory for the stack, or the system's thread limit. Bug: the TEB and the thread object leaked here */
        if (fail_ms > 0) {   /* the test hook: between the failed start and the cleanup */
            struct timespec ts = { fail_ms / 1000, (long)(fail_ms % 1000) * 1000000 };
            while (nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
        }
        /* still inside the region (review R2: it was left before this cleanup, so a creator terminated here left
         * the listed, never-started thread the region is there to prevent) */
        /* never started: tt_thread_id callers (a snapshot waiting on it with the list lock held, which
         * thread_list_remove needs) stop waiting for its id */
        __atomic_store_n(&t->finished, 1, __ATOMIC_RELEASE);
        tt_futex_wake((uint32_t *)&t->tid, INT32_MAX);
        if (t->counted) __atomic_sub_fetch(&live_threads, 1, __ATOMIC_ACQ_REL);
        thread_list_remove(t);
        tt_handle_close(h);
        tt_object_release(o);   /* the reference the thread would have held */
        thread_free_memory(t); tt_thread_unref(t);
        tt_nosuspend_leave();
        return fail(ERROR_NOT_ENOUGH_MEMORY);
    }
    tt_nosuspend_leave();
    if (tid) *tid = tt_thread_id(t);
    return h;
}
static WINAPI HANDLE tt_CreateThread(void *sa, SIZE_T stack, DWORD (WINAPI *start)(void *), void *arg, DWORD flags, DWORD *tid)
{
    (void)sa;
    return create_thread(stack, start, arg, flags, tid, NULL);
}
/* a thread of the program started by a thread without a TEB (the error in *err) */
HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err) { return create_thread(0, (DWORD (WINAPI *)(void *))start, arg, 0, NULL, err); }

/* SuspendThread on a running thread: a signal stops it in a handler that saves its registers
 * (GetThreadContext reads them, SetThreadContext changes them) and waits on a futex until the
 * count drops to zero. Suspension is synchronous: SuspendThread returns once the thread stopped. */
extern void tt_ucontext_to_context(const void *uc, CONTEXT *c);
extern void tt_context_to_ucontext(const CONTEXT *c, void *uc);
static long futex_op(void *a, int op, int v, const struct timespec *t) { return syscall(SYS_futex, a, op, v, t, NULL, 0); }
/* ---- where a thread may be stopped ----
 * Titania's own locks are no-suspend regions (titania.h). libc's are not counted anywhere: instead a thread is
 * not stopped while it executes inside libc, the dynamic linker, libstdc++ or libgcc_s (their arena, stdio,
 * dl, time-zone and unwinder locks are held only while the PC is in there). The handler then answers "busy"
 * and the suspender signals again a few dozen microseconds later. (An earlier version made malloc & co.
 * regions by defining them in the executable: 1-2 ns on every allocation, and stdio, malloc_trim and the dl
 * locks were still open.) One refinement keeps that from starving the suspender:
 *  - A system call is a place to stop: the signal is delivered when the call returns (or is put back to be
 *    restarted), so a thread that does I/O in a loop always shows up on the instruction after it. What it can
 *    hold there is a stream's own lock at most. Not so in the calls malloc makes under its arena locks (mmap,
 *    munmap, mremap, brk, madvise, mprotect): there it is busy.
 * (The string and memory functions cannot be stop points: realloc copies under its arena's lock.) */
struct pc_range { uintptr_t lo, hi; };
static pc_range nostop[24], memcalls[16], libc_text[4], ldso_text[4];
static int nlibc_text, nldso_text;
#ifndef __x86_64__
static uintptr_t vsyscall_stub;   /* __kernel_vsyscall */
#endif
static int nnostop, nmemcalls;
static int nostop_collect(struct dl_phdr_info *info, size_t, void *)
{
    const char *n = info->dlpi_name ? info->dlpi_name : "";
    const char *b = strrchr(n, '/'); b = b ? b + 1 : n;
    static const char *const libs[] = { "libc.so", "ld-linux", "libstdc++.so", "libgcc_s.so", "libpthread.so" };
    bool take = false;
    for (const char *l : libs) if (!strncmp(b, l, strlen(l))) take = true;
    if (!take) return 0;
    for (int i = 0; i < info->dlpi_phnum && nnostop < (int)(sizeof nostop / sizeof nostop[0]); i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
        nostop[nnostop].lo = info->dlpi_addr + ph->p_vaddr; nostop[nnostop].hi = nostop[nnostop].lo + ph->p_memsz; nnostop++;
        if (!strncmp(b, "libc.so", 7) && nlibc_text < (int)(sizeof libc_text / sizeof libc_text[0])) libc_text[nlibc_text++] = nostop[nnostop - 1];
        if (!strncmp(b, "ld-linux", 8) && nldso_text < (int)(sizeof ldso_text / sizeof ldso_text[0])) ldso_text[nldso_text++] = nostop[nnostop - 1];
    }
    return 0;
}
/* a function of libc itself (the executable defines some of these names too: its munmap is a debugging wrapper) */
static void *libc_handle;
static bool sym_range(const char *name, pc_range *r)
{
    void *a = dlsym(libc_handle ? libc_handle : RTLD_DEFAULT, name);
    Dl_info di; ElfW(Sym) *sym = NULL;
    if (!a || !dladdr1(a, &di, (void **)&sym, RTLD_DL_SYMENT) || !sym || !sym->st_size) return false;
    r->lo = (uintptr_t)a; r->hi = r->lo + sym->st_size;
    return true;
}
static inline bool in_ranges(const pc_range *r, int n, uintptr_t pc);
/* suspend_at_return's table: the functions (by the start of their unwind entry) whose return is a place to stop */
static uintptr_t ret_adm[128];
static int nret_adm;
static bool pe_walk_ok;   /* the stop handler may walk host frames (pe_find): the unwinder takes no lock, no shadow stack */
static const uintptr_t *libc_exports;   /* while nostop_init runs: every function libc exports, sorted */
static size_t nlibc_exports;
/* the unwind entry (FDE) that covers pc: the function's start and end. libgcc's lookup (lock-free with glibc
 * >= 2.35: _dl_find_object); glibc's tables are all "pc-relative, 4 bytes", anything else is not understood. */
struct tt_eh_bases { void *tbase, *dbase, *func; };
extern "C" const void *_Unwind_Find_FDE(void *pc, struct tt_eh_bases *bases);
static bool fde_range(uintptr_t pc, pc_range *r)
{
    tt_eh_bases b = {};
    const uint8_t *f = (const uint8_t *)_Unwind_Find_FDE((void *)pc, &b);
    if (!f || !b.func) return false;
    int32_t rel; uint32_t len;
    memcpy(&rel, f + 8, 4); memcpy(&len, f + 12, 4);
    if ((uintptr_t)(f + 8) + (intptr_t)rel != (uintptr_t)b.func || !len) return false;
    r->lo = (uintptr_t)b.func; r->hi = r->lo + len;
    return pc >= r->lo && pc < r->hi;
}
static bool ret_admitted(uintptr_t fn) { for (int i = 0; i < nret_adm; i++) if (ret_adm[i] == fn) return true; return false; }
static bool libc_exported(uintptr_t fn)
{
    size_t lo = 0, hi = nlibc_exports;
    while (lo < hi) { size_t mid = (lo + hi) / 2; if (libc_exports[mid] < fn) lo = mid + 1; else hi = mid; }
    return lo < nlibc_exports && libc_exports[lo] == fn;
}
/* fn (the start of an unwind entry inside libc) is admitted, and so is what it jumps to at its end: glibc's
 * malloc, free, calloc and memalign leave through "jmp" into internal functions (their slow paths), which are
 * then the outermost libc frame. Those are found in the function's own code: a "jmp rel32" (E9) that leaves
 * the function and lands exactly on the start of another unwind entry of libc that is no exported function.
 * (The bytes are scanned, not decoded: an E9 inside another instruction counts only if those four conditions
 * hold for the address it happens to form.) Two levels: the targets' own jumps as well. */
static void ret_admit(uintptr_t fn, int depth)
{
    pc_range r;
    if (ret_admitted(fn) || nret_adm >= (int)(sizeof ret_adm / sizeof ret_adm[0])) return;
    if (!fde_range(fn, &r) || r.lo != fn || r.hi - r.lo > (1u << 16)) return;
    ret_adm[nret_adm++] = fn;
    if (depth <= 0 || !libc_exports) return;
    for (const uint8_t *p = (const uint8_t *)r.lo; (uintptr_t)p + 5 <= r.hi; p++) {
        if (*p != 0xE9) continue;
        int32_t rel; memcpy(&rel, p + 1, 4);
        uintptr_t tgt = (uintptr_t)p + 5 + (intptr_t)rel;
        pc_range tr;
        if ((tgt >= r.lo && tgt < r.hi) || !in_ranges(libc_text, nlibc_text, tgt) || libc_exported(tgt)) continue;
        if (fde_range(tgt, &tr) && tr.lo == tgt) ret_admit(tgt, depth - 1);
    }
}
/* The dynamic linker's own locks. A host library that calls dlopen itself (the Vulkan loader loading an ICD,
 * NSS, gconv; Titania's own calls are no-suspend regions) holds the load lock while the new library's
 * constructors run, and those run with the PC in that library: outside libc and ld.so, a place to stop by the
 * rules above. Stopped there, the thread kept the lock, and the suspender's next dlopen, dlsym or
 * dl_iterate_phdr (a GC that loads a library, an unwinder of an older libgcc) waited until the thread was resumed,
 * which the suspender never got to: a hang that Windows does not have (its loader lock is only held for PE
 * DLLs, whose DllMain a suspension may indeed stop). The same with the lock dl_iterate_phdr holds around its
 * callbacks. So a thread that owns one of them is "busy" like a thread inside libc: the suspender asks again and
 * the thread stops once it has let go (and is out of libc), which is where SuspendThread then returns.
 * The locks are recursive pthread mutexes in ld.so's _rtld_global (the load lock, the write lock dl_iterate_phdr
 * takes, the TLS lock, one per namespace); their owner field is the owning thread's ID. They are found by
 * their initial state (no thread holds one while Titania starts) and the finding is checked: inside a
 * dl_iterate_phdr callback one of them must be ours. (A false match is harmless: its "owner" word is some other
 * field of the structure, which would have to hold this thread's ID.) Anything else (another libc) and the table stays
 * empty: the old behaviour, a thread is stopped wherever its PC allows. */
static pthread_mutex_t *ldso_locks[64];
static int nldso_locks;
static bool ldso_lock_held(pid_t tid)
{
    for (int i = 0; i < nldso_locks; i++) if (__atomic_load_n(&ldso_locks[i]->__data.__owner, __ATOMIC_RELAXED) == tid) return true;
    return false;
}
static int ldso_locks_check(struct dl_phdr_info *, size_t, void *arg)
{
    pid_t me = (pid_t)syscall(SYS_gettid);
    int *r = (int *)arg;   /* [0] how many of them are ours, [1] the index of the first */
    r[0] = 0;
    for (int i = 0; i < nldso_locks; i++) if (ldso_locks[i]->__data.__owner == me && !r[0]++) r[1] = i;
    return 1;
}
static void ldso_locks_init(void)
{
    void *g = dlsym(RTLD_DEFAULT, "_rtld_global");
    Dl_info di; ElfW(Sym) *sym = NULL;
    if (!g || !dladdr1(g, &di, (void **)&sym, RTLD_DL_SYMENT) || !sym || sym->st_size < sizeof(pthread_mutex_t)) return;
    static const pthread_mutex_t fresh = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    const size_t al = alignof(pthread_mutex_t);
    uintptr_t lo = ((uintptr_t)g + al - 1) & ~(uintptr_t)(al - 1), hi = (uintptr_t)g + sym->st_size;
    for (uintptr_t p = lo; p + sizeof(pthread_mutex_t) <= hi && nldso_locks < (int)(sizeof ldso_locks / sizeof ldso_locks[0]); p += al)
        if (!memcmp((const void *)p, &fresh, sizeof fresh)) ldso_locks[nldso_locks++] = (pthread_mutex_t *)p;
    /* (every position is looked at, also inside a match: a field that happens to read 1 in front of a lock makes
     * a false match that overlaps the real one; skipping past it lost i386's load lock) */
    int mine[2] = { -1, -1 };
    dl_iterate_phdr(ldso_locks_check, mine);
    if (mine[0] < 1) {
        if (nldso_locks) tt_log("the dynamic linker's locks were not recognised (%d candidates, %d held in dl_iterate_phdr): a thread may be suspended holding one\n", nldso_locks, mine[0]);
        nldso_locks = 0;
        return;
    }
    /* The load lock, the one dlopen holds, is right in front of that write lock (_dl_load_lock, then
     * _dl_load_write_lock in every glibc since 2.3). Held by another thread right now (an LD_PRELOAD's or a
     * driver's dlopen), it did not read as fresh: taken by its place then, a recursive mutex with an owner.
     * (Review 100 F5: only the write lock was validated, and a load lock held at startup left N4 off for dlopen.) */
    pthread_mutex_t *load = (pthread_mutex_t *)((uintptr_t)ldso_locks[mine[1]] - sizeof(pthread_mutex_t));
    bool have = false;
    for (int i = 0; i < nldso_locks; i++) have |= ldso_locks[i] == load;
    if (!have && mine[0] == 1 && (uintptr_t)load >= (uintptr_t)g && nldso_locks < (int)(sizeof ldso_locks / sizeof ldso_locks[0])
        && load->__data.__kind == fresh.__data.__kind && load->__data.__owner) {
        ldso_locks[nldso_locks++] = load;
        have = true;
    }
    if (!have) tt_log("the dynamic linker's load lock was not found in front of its write lock: a thread inside dlopen may be suspended holding it\n");
}
/* Is the unwinder's frame lookup free of locks? libgcc 13 and later keep registered frames (a JIT's, Mesa's LLVM)
 * in a lock-free table; older ones take object_mutex there, and a handler that interrupts its holder would wait
 * for good. The libgcc_s in use is known by the newest version node it defines (GCC_13.0.0 and later); an
 * unwinder linked in statically is the compiler's own. (Review 82 R2: only glibc's side was checked.) */
static int gcc_verdef_max;
static int gcc_verdef_scan(struct dl_phdr_info *info, size_t, void *)
{
    const char *n = info->dlpi_name ? info->dlpi_name : "", *b = strrchr(n, '/'); b = b ? b + 1 : n;
    if (strncmp(b, "libgcc_s.so", 11)) return 0;
    const ElfW(Dyn) *dyn = NULL;
    for (int i = 0; i < info->dlpi_phnum; i++) if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) dyn = (const ElfW(Dyn) *)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
    if (!dyn) return 1;
    const char *strtab = NULL; const ElfW(Verdef) *vd = NULL; size_t nvd = 0;
    for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; d++) {
        uintptr_t v = d->d_un.d_ptr; if (v < info->dlpi_addr) v += info->dlpi_addr;
        if (d->d_tag == DT_STRTAB) strtab = (const char *)v;
        if (d->d_tag == DT_VERDEF) vd = (const ElfW(Verdef) *)v;
        if (d->d_tag == DT_VERDEFNUM) nvd = d->d_un.d_val;
    }
    for (size_t i = 0; vd && strtab && i < nvd && i < 256; i++) {
        const ElfW(Verdaux) *a = (const ElfW(Verdaux) *)((const char *)vd + vd->vd_aux);
        int major = 0;
        if (sscanf(strtab + a->vda_name, "GCC_%d.", &major) == 1 && major > gcc_verdef_max) gcc_verdef_max = major;
        if (!vd->vd_next) break;
        vd = (const ElfW(Verdef) *)((const char *)vd + vd->vd_next);
    }
    return 1;
}
static bool unwinder_lock_free(void)
{
    Dl_info di = {};
    if (!dladdr((void *)_Unwind_Backtrace, &di) || !di.dli_fname) return false;
    const char *b = strrchr(di.dli_fname, '/'); b = b ? b + 1 : di.dli_fname;
    if (strncmp(b, "libgcc_s.so", 11)) return __GNUC__ >= 13;   /* (static libgcc_eh: this compiler's) */
    gcc_verdef_max = 0;
    dl_iterate_phdr(gcc_verdef_scan, NULL);
    return gcc_verdef_max >= 13;
}
static _Unwind_Reason_Code unwind_first(struct _Unwind_Context *, void *) { return _URC_END_OF_STACK; }
static void nostop_init(void)
{
    ldso_locks_init();
    dl_iterate_phdr(nostop_collect, NULL);
    libc_handle = (dlopen)("libc.so.6", RTLD_LAZY | RTLD_NOLOAD);
#ifndef __x86_64__
    vsyscall_stub = (uintptr_t)getauxval(AT_SYSINFO);
#endif
    for (const char *n : { "mmap", "mmap64", "munmap", "mremap", "brk", "sbrk", "madvise", "mprotect" })
        if (nmemcalls < 15 && sym_range(n, &memcalls[nmemcalls])) nmemcalls++;
    pc_range m = { ~(uintptr_t)0, 0 }, r;   /* the allocator's own code, should it make those calls inline */
    for (const char *n : { "malloc", "free", "calloc", "realloc", "memalign", "aligned_alloc", "posix_memalign", "valloc", "pvalloc",
                           "malloc_trim", "malloc_usable_size", "mallopt", "mallinfo2", "malloc_info", "malloc_stats" })
        if (sym_range(n, &r)) { if (r.lo < m.lo) m.lo = r.lo; if (r.hi > m.hi) m.hi = r.hi; }
    if (m.hi && m.hi - m.lo < (1u << 20)) memcalls[nmemcalls++] = m;
#ifndef __x86_64__
    /* at_syscall knows libc's helper for system calls with six arguments by its code ("call *%gs:0x10; pop %ebp;
     * pop %edi; pop %ebx; ret"). A libc built differently would silently make malloc's mmap2 a place to stop:
     * say so. */
    {
        static const uint8_t helper[] = { 0x65, 0xFF, 0x15, 0x10, 0x00, 0x00, 0x00, 0x5D, 0x5F, 0x5B, 0xC3 };
        bool found = false;
        for (int i = 0; i < nlibc_text && !found; i++)
            found = memmem((const void *)libc_text[i].lo, libc_text[i].hi - libc_text[i].lo, helper, sizeof helper) != NULL;
        if (nlibc_text && !found) tt_log("libc's six-argument system call helper is not the one known: a thread may be suspended inside malloc's mmap\n");
    }
#endif
    /* every function libc exports, sorted: its .dynsym, counted through the GNU hash table */
    struct link_map *lm = NULL;
    if (!libc_handle || dlinfo(libc_handle, RTLD_DI_LINKMAP, &lm) || !lm || !lm->l_ld) return;
    const ElfW(Sym) *symtab = NULL; const uint32_t *gnu = NULL;
    for (const ElfW(Dyn) *d = lm->l_ld; d->d_tag != DT_NULL; d++) {
        uintptr_t v = d->d_un.d_ptr; if (v < lm->l_addr) v += lm->l_addr;
        if (d->d_tag == DT_SYMTAB) symtab = (const ElfW(Sym) *)v;
        if (d->d_tag == DT_GNU_HASH) gnu = (const uint32_t *)v;
    }
    if (!symtab || !gnu) return;
    uint32_t nbuckets = gnu[0], symoffset = gnu[1], bloom_size = gnu[2], nsyms = 0;
    const uint32_t *buckets = (const uint32_t *)((const ElfW(Addr) *)(gnu + 4) + bloom_size), *chain = buckets + nbuckets;
    for (uint32_t i = 0; i < nbuckets; i++) {
        uint32_t k = buckets[i];
        if (k < symoffset) continue;
        while (!(chain[k - symoffset] & 1)) k++;
        if (k + 1 > nsyms) nsyms = k + 1;
    }
    uintptr_t *tab = nsyms ? (uintptr_t *)malloc(nsyms * sizeof *tab) : NULL;
    if (!tab) return;
    size_t n = 0;
    for (uint32_t i = 0; i < nsyms; i++) {
        int type = ELF64_ST_TYPE(symtab[i].st_info);   /* (the same macro for both classes) */
        if ((type == STT_FUNC || type == STT_GNU_IFUNC) && symtab[i].st_shndx != SHN_UNDEF && symtab[i].st_value) tab[n++] = lm->l_addr + symtab[i].st_value;
    }
    qsort(tab, n, sizeof *tab, [](const void *x, const void *y) { uintptr_t p = *(const uintptr_t *)x, q = *(const uintptr_t *)y; return p < q ? -1 : p > q; });
    libc_exports = tab; nlibc_exports = n;
    /* The functions whose return is a place to stop (suspend_at_return): the allocator's entry points and the
     * memory and string functions, by name, and nothing else. dlsym gives the implementation the calls really
     * reach (the IFUNC's choice for this CPU); ret_admit adds the internal functions these leave through. */
    bool shadow_stack = false;
#ifdef __x86_64__
    { unsigned long features = 0; shadow_stack = syscall(SYS_arch_prctl, 0x5005 /* ARCH_SHSTK_STATUS */, &features) == 0 && (features & 1); }
#endif
    int glibc_major = 0, glibc_minor = 0;
    sscanf(gnu_get_libc_version(), "%d.%d", &glibc_major, &glibc_minor);
    if (shadow_stack) tt_log("shadow stacks are on: SuspendThread does not stop threads at the return from libc calls\n");
    else if (glibc_major < 2 || (glibc_major == 2 && glibc_minor < 35)) { }   /* its unwinder's lookup takes a lock */
    else if (!unwinder_lock_free()) tt_log("libgcc older than 13: SuspendThread does not stop threads at the return from libc calls\n");
    else if ((pe_walk_ok = true)) for (const char *name : { "malloc", "calloc", "realloc", "free", "reallocarray", "memalign", "aligned_alloc", "posix_memalign", "valloc",
                           "malloc_usable_size", "memset", "memcpy", "memmove", "mempcpy", "memcmp", "bcmp", "memchr", "memrchr",
                           "strlen", "strnlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat", "strchr", "strrchr", "strstr",
                           "strdup", "wcslen", "wmemset", "wmemcpy", "wmemmove", "wcscmp", "wcscpy", "wcschr" }) {
        void *a = dlsym(libc_handle, name);
        if (a && in_ranges(libc_text, nlibc_text, (uintptr_t)a)) ret_admit((uintptr_t)a, 2);
    }
    /* libgcc before 14 sets up its register sizes (pthread_once) on the first unwind: not inside a stop handler that
     * interrupted that very setup (review 178 L2) */
    if (pe_walk_ok) _Unwind_Backtrace(unwind_first, NULL);
    libc_exports = NULL; nlibc_exports = 0;
    free(tab);
    /* (review 82 R3: a libc where the table collapses to a handful of entries is noticed; 46 on glibc 2.44 x86-64) */
    if (tt_debug) tt_log("suspend: %d functions whose return is a place to stop, %d dynamic-linker locks\n", nret_adm, nldso_locks);
}
static inline bool in_ranges(const pc_range *r, int n, uintptr_t pc) { for (int i = 0; i < n; i++) if (pc >= r[i].lo && pc < r[i].hi) return true; return false; }
#ifdef __x86_64__
#define UC_PC(uc) ((uintptr_t)((ucontext_t *)(uc))->uc_mcontext.gregs[REG_RIP])
#define UC_SP(uc) ((uintptr_t)((ucontext_t *)(uc))->uc_mcontext.gregs[REG_RSP])
#else
#define UC_PC(uc) ((uintptr_t)((ucontext_t *)(uc))->uc_mcontext.gregs[REG_EIP])
#define UC_SP(uc) ((uintptr_t)((ucontext_t *)(uc))->uc_mcontext.gregs[REG_ESP])
#endif
static inline bool syscall_insn(const uint8_t *p) { return (p[0] == 0x0F && (p[1] == 0x05 || p[1] == 0x34)) || (p[0] == 0xCD && p[1] == 0x80); }
/* The thread is on a system call: about to make it, put back on it to restart it, or just returned from it.
 * *caller: the code that made the call (i386 libc calls through the vDSO: the return address on the stack). */
static bool at_syscall(void *uc, uintptr_t *caller)
{
    const uint8_t *pc = (const uint8_t *)UC_PC(uc);
    /* Only where system calls are made is the code looked at: libc and its companions, and on i386 the vDSO's
     * stub. Anywhere else the thread is not on one. (Bug: the two bytes before any interrupted PC were read:
     * SuspendThread on a thread running at the first byte of a page with an unreadable page below it, JIT code
     * or a trampoline, crashed the process in the signal handler.) */
    bool lib = in_ranges(nostop, nnostop, (uintptr_t)pc) && in_ranges(nostop, nnostop, (uintptr_t)pc + 1);
    bool before = lib && in_ranges(nostop, nnostop, (uintptr_t)pc - 2);
#ifdef __x86_64__
    if (!lib) return false;
    /* after one: "syscall" leaves its return address in rcx (the bytes alone can be the tail of another instruction) */
    if (before && syscall_insn(pc - 2) && (uintptr_t)((ucontext_t *)uc)->uc_mcontext.gregs[REG_RCX] != (uintptr_t)pc) before = false;
#else
    if (!lib) {
        if ((uintptr_t)pc - vsyscall_stub >= 32) return false;
        before = (uintptr_t)pc - vsyscall_stub >= 2;
    }
#endif
    if (!syscall_insn(pc) && !(before && syscall_insn(pc - 2))) return false;
    *caller = (uintptr_t)pc;
#ifndef __x86_64__
    /* __kernel_vsyscall: "int $0x80; ret", or "push %ecx; push %edx; push %ebp; mov %esp,%ebp; sysenter|syscall; int $0x80; pop %ebp; ..." */
    if (!in_ranges(nostop, nnostop, (uintptr_t)pc)) {
        const uint8_t *after = syscall_insn(pc) ? pc + 2 : pc;
        if (syscall_insn(after)) after += 2;   /* sysenter followed by the int $0x80 its restart uses */
        const uintptr_t *sp = (const uintptr_t *)UC_SP(uc);
        int ret = *after == 0xC3 ? 0 : 3;
        *caller = sp[ret];
        /* libc's helper for calls with six arguments (mmap2 among them): "push %ebx; push %edi; push %ebp; ...; call
         * *%gs:0x10; pop %ebp; pop %edi; pop %ebx; ret": the code that made the call is one frame up. (Found by
         * the suspend test: a thread stopped in malloc's mmap, arena locked.) */
        const uint8_t *c = (const uint8_t *)*caller;
        if (in_ranges(nostop, nnostop, *caller) && c[0] == 0x5D && c[1] == 0x5F && c[2] == 0x5B && c[3] == 0xC3 && c[-7] == 0x65 && c[-6] == 0xFF && c[-5] == 0x15)
            *caller = sp[ret + 4];
    }
#endif
    return true;
}
/* true: do not stop here, the suspender asks again */
static int guard_fault_test, guard_faults __attribute__((unused));   /* test hook op 44 (x86-64) */
static bool pc_no_stop(void *uc)
{
    uintptr_t pc = UC_PC(uc), caller;
    /* busy: the calls malloc makes under its arena lock, and every call of the dynamic linker (it reads and maps
     * files under its load lock when a host library calls dlopen: the Vulkan loader's ICDs, NSS and gconv
     * modules; stopped there, the thread kept that lock and the suspender's next dlopen waited for good).
     * Still open: the constructors of the library being loaded run under that lock with the PC in the library. */
    if (at_syscall(uc, &caller)) return in_ranges(nostop, nnostop, caller) && (in_ranges(memcalls, nmemcalls, caller) || in_ranges(ldso_text, nldso_text, caller));
    /* host code's system call repeated by tt_sud_host_entry (syscall.cpp), whose selector says ALLOW: on the
     * call itself the same rule for the code that made it (ld.so's); anywhere else in it, a few instructions */
    extern int tt_syscall_host_entry_pc(uintptr_t pc, uintptr_t *caller);
    if (int h = tt_syscall_host_entry_pc(pc, &caller)) return h == 2 || __atomic_load_n(&guard_fault_test, __ATOMIC_RELAXED) || in_ranges(memcalls, nmemcalls, caller) || in_ranges(ldso_text, nldso_text, caller);
#ifndef __x86_64__
    /* in the vDSO's system-call stub, before or after the call itself (its pushes and pops): whoever called it
     * is not known from here. (Found by the suspend test: stopped on the way into malloc's munmap.) */
    if (pc - vsyscall_stub < 32) return true;
#endif
    return in_ranges(nostop, nnostop, pc);
}
static bool in_waiting_syscall(void *uc) { uintptr_t caller; return at_syscall(uc, &caller); }
/* A thread that lives inside libc (a loop of large zeroed allocations spends 99 % of its time in calloc's
 * memset) is hardly ever met outside it by asking again: SuspendThread took 11-170 ms at worst there. So the
 * handler, when it answers "busy" from inside libc itself, arranges for the stop to happen when the libc call
 * returns: it walks the libc frames with their unwind tables up to the first frame outside libc and puts a
 * trampoline in place of that return address. Back out of libc no libc lock is held, and the thread stops
 * there before it runs any more of its caller.
 * Only when the function of the outermost libc frame, the one that will return to the caller, is in the table
 * nostop_init builds (ret_adm): the allocator's entry points and the memory and string functions by name, the
 * implementations those names resolve to, and the internal functions they jump to at their end. These return
 * once, do not look at who called them and call nothing back. Everything else is refused and the suspender
 * keeps asking, as before: setjmp, vfork, dlsym, and every function that calls back into the program (qsort,
 * nftw: an unwind from the callback would meet the trampoline). (Bug: the rule was "one of those names, or any
 * function libc does not export". 252 exported functions of glibc 2.44 end in a jump to such an internal
 * function or have .cold/.part fragments, stdio, strtod, pthread_mutex_lock and qsort_r among them, and all of
 * them were stopped at their return.) An exported function outside the table that ends in a jump to one inside
 * (closedir's free) is stopped at that one's return: it has finished by then.
 * A fault inside the unwinder (wrong tables) or in the reads here comes back through tt_unwind_guard.
 * The unwinder runs in the signal handler: _Unwind_Backtrace takes no lock with glibc >= 2.35
 * (_dl_find_object) and libgcc >= 13 (lock-free table of registered frames, which a JIT such as Mesa's LLVM
 * fills). Older ones can take dl_iterate_phdr's or libgcc's object lock; a handler that interrupts their
 * holder would wait for it. Titania's packages build against newer ones; nostop_init refuses the mechanism
 * on an older glibc. The handler needs some 5 KiB of stack for the walk. */
extern "C" char tt_susp_ret_tramp[];
__thread sigjmp_buf *tt_unwind_guard;   /* the fault handlers (seh.cpp, seh32.cpp) jump here when set */
static __thread uintptr_t susp_ret_addr, *susp_ret_slot;
static uint32_t susp_ret_stops, susp_busy_answers;   /* statistics (test hook) */
/* The trampoline. It is entered by the libc function's "ret": the stack pointer is where the caller expects it,
 * and everything a function can return a result in is live and must reach the caller unchanged: rax and rdx,
 * xmm0 and xmm1, st(0) and st(1) (long double, complex) -- eax, edx and st(0) on i386. (Bug: only rax and rdx
 * were kept. The stop's own code cleared xmm0 (stop_signal's memset): strtod, atof and sscanf("%lf") returned
 * 0.0 when the thread was stopped at their return.) The integer pair is pushed, the whole x87/SSE state goes
 * through fxsave/fxrstor, so nothing the stop runs (or a compiler makes of it) can touch a result. A
 * SetThreadContext while it is stopped there changes the registers of the stop's system call; of those the
 * integer and floating-point result registers are put back by the trampoline, as at any stop inside a call.
 * Unwind information: the frame's CFA is the stack pointer at entry and the return address is in the slot it
 * came from once tt_susp_ret_take has put it back, so stack dumps, core files and perf walk on into the caller
 * while a thread is stopped here. Before that (and for a walker that meets the trampoline's address in a
 * swapped slot of a call still running: the real address is in a thread-local then, out of reach of a table)
 * the return address is "undefined": the walk ends cleanly. The nop in front is part of the table's range:
 * walkers look up "return address - 1".
 * Shadow stacks (CET SHSTK): a return to an address the matching call did not push is a control-protection
 * fault. Titania is not built with -fcf-protection and its assembly carries no SHSTK note, so glibc never
 * turns the shadow stack on; should a build or a kernel policy do so, nostop_init sees it and the trampoline
 * is not used (the suspender keeps asking instead). */
extern "C" uintptr_t tt_susp_ret_take(void);
extern "C" void tt_susp_ret_stop(void);
#ifdef __x86_64__
__asm__(".pushsection .text\n.type tt_susp_ret_tramp,@function\n"
        "    .cfi_startproc\n    .cfi_def_cfa %rsp, 0\n    .cfi_undefined %rip\n"
        "    nop\n"
        ".globl tt_susp_ret_tramp\n"
        "tt_susp_ret_tramp:\n"
        "    subq $8, %rsp\n    .cfi_adjust_cfa_offset 8\n"                    /* the return address goes here */
        "    pushq %rax\n    .cfi_adjust_cfa_offset 8\n"                       /* the libc function's result */
        "    pushq %rdx\n    .cfi_adjust_cfa_offset 8\n"
        "    pushq %rbp\n    .cfi_adjust_cfa_offset 8\n    .cfi_offset %rbp, -32\n"
        "    movq %rsp, %rbp\n    .cfi_def_cfa_register %rbp\n"
        "    subq $512, %rsp\n    andq $-16, %rsp\n"
        "    fxsave64 (%rsp)\n"                                                /* xmm0/xmm1, st(0)/st(1), and the rest */
        "    call tt_susp_ret_take\n"
        "    movq %rax, 24(%rbp)\n    .cfi_offset %rip, -8\n"
        "    call tt_susp_ret_stop\n"
        "    fxrstor64 (%rsp)\n"
        "    movq %rbp, %rsp\n    popq %rbp\n    .cfi_def_cfa %rsp, 24\n    .cfi_restore %rbp\n"
        "    popq %rdx\n    .cfi_adjust_cfa_offset -8\n"
        "    popq %rax\n    .cfi_adjust_cfa_offset -8\n"
        "    ret\n    .cfi_endproc\n.size tt_susp_ret_tramp,.-tt_susp_ret_tramp\n.popsection\n");
#else
__asm__(".pushsection .text\n.type tt_susp_ret_tramp,@function\n"
        "    .cfi_startproc\n    .cfi_def_cfa %esp, 0\n    .cfi_undefined %eip\n"
        "    nop\n"
        ".globl tt_susp_ret_tramp\n"
        "tt_susp_ret_tramp:\n"
        "    subl $4, %esp\n    .cfi_adjust_cfa_offset 4\n"
        "    pushl %eax\n    .cfi_adjust_cfa_offset 4\n"
        "    pushl %edx\n    .cfi_adjust_cfa_offset 4\n"
        "    pushl %ebp\n    .cfi_adjust_cfa_offset 4\n    .cfi_offset %ebp, -16\n"
        "    movl %esp, %ebp\n    .cfi_def_cfa_register %ebp\n"
        "    subl $512, %esp\n    andl $-16, %esp\n"
        "    fxsave (%esp)\n"                                                  /* st(0) (float, double, long double), xmm0 */
        "    call tt_susp_ret_take\n"
        "    movl %eax, 12(%ebp)\n    .cfi_offset %eip, -4\n"
        "    call tt_susp_ret_stop\n"
        "    fxrstor (%esp)\n"
        "    movl %ebp, %esp\n    popl %ebp\n    .cfi_def_cfa %esp, 12\n    .cfi_restore %ebp\n"
        "    popl %edx\n    .cfi_adjust_cfa_offset -4\n"
        "    popl %eax\n    .cfi_adjust_cfa_offset -4\n"
        "    ret\n    .cfi_endproc\n.size tt_susp_ret_tramp,.-tt_susp_ret_tramp\n.popsection\n");
#endif
static void stop_signal(pid_t tid, bool force);
static __thread bool susp_ret_probing;   /* the test hook: take the stop's path without a suspension */
/* the libc call has returned: the address to go on at */
extern "C" uintptr_t tt_susp_ret_take(void)
{
    uintptr_t ra = susp_ret_addr;
    susp_ret_addr = 0; susp_ret_slot = NULL;
    if (!ra) { static const char msg[] = "titania: return trampoline without a return address\n"; if (write(2, msg, sizeof msg - 1) < 0) { } abort(); }
    return ra;
}
/* ... and the stop, if the suspension still stands */
extern "C" void tt_susp_ret_stop(void)
{
    tt_thread *t = tt_current();
    /* returning into code that runs under a dynamic-linker lock (malloc called by a library constructor): not here,
     * the suspender keeps asking until the lock is free */
    if ((__atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) > 0 || susp_ret_probing) && !(nldso_locks && ldso_lock_held(t->tid))) {
        int e = errno;   /* the libc function's */
        __atomic_add_fetch(&susp_ret_stops, 1, __ATOMIC_RELAXED);
        if (tt_nosuspend > 0) tt_suspend_pending = 1;   /* (never: the handler defers inside a region itself) */
        else stop_signal((pid_t)syscall(SYS_gettid), true);
        errno = e;
    }
}
static bool pc_inside_libc(uintptr_t pc)
{
#ifndef __x86_64__
    if (pc - vsyscall_stub < 32) return true;
#endif
    return in_ranges(libc_text, nlibc_text, pc);
}
struct ret_walk { uintptr_t pc, fn, ra, *slot; bool started, sigframe; int frames; };
static _Unwind_Reason_Code ret_frame(struct _Unwind_Context *uc, void *arg)
{
    ret_walk *w = (ret_walk *)arg;
    uintptr_t ip = (uintptr_t)_Unwind_GetIP(uc);
    if (++w->frames > 24 || !ip) return _URC_END_OF_STACK;
    if (!w->started) {   /* the handler's own frames, up to the interrupted one */
        if (ip != w->pc) return _URC_NO_REASON;
        w->started = true;
    } else {
        int before = 0;
        _Unwind_GetIPInfo(uc, &before);
        if (before) { w->sigframe = true; return _URC_END_OF_STACK; }   /* a signal handler inside libc: no call to return from */
    }
    if (pc_inside_libc(ip)) { w->fn = (uintptr_t)_Unwind_GetRegionStart(uc); return _URC_NO_REASON; }
    w->ra = ip;
    w->slot = (uintptr_t *)_Unwind_GetCFA(uc) - 1;   /* where the frame below keeps this address */
    return _URC_END_OF_STACK;
}
/* is there a call instruction right in front of ra (so that ra is a return address)? "call rel32", or one of
 * the "call *r/m" forms (FF /2): the length its ModRM byte gives must end exactly at ra */
static bool call_before(const uint8_t *ra)
{
    if (ra[-5] == 0xE8) return true;
    for (int n = 2; n <= 7; n++) {
        if (ra[-n] != 0xFF || (ra[-n + 1] >> 3 & 7) != 2) continue;
        int mod = ra[-n + 1] >> 6, rm = ra[-n + 1] & 7, len = 2;
        if (mod != 3 && rm == 4) { len++; if (mod == 0 && n >= 3 && (ra[-n + 2] & 7) == 5) len += 4; }   /* SIB (base-less: disp32) */
        if (mod == 1) len++; else if (mod == 2 || (mod == 0 && rm == 5)) len += 4;
        if (len == n) return true;
    }
    return false;
}
/* The walk for a thread that holds a dynamic-linker lock (dl: ldso_lock_held): the place to stop is the return
 * from the call that took it, dlopen or dl_iterate_phdr, into its caller. Frames are walked from the interrupted
 * one (a constructor of the library being loaded, a dl_iterate_phdr callback) to the first run of libc and ld.so
 * frames and past it: the first frame after that run is the caller. A constructor that itself calls dlopen
 * (the lock is recursive) gives the inner call's return; still under the lock there, the stop is not taken
 * (tt_susp_ret_stop) and the next request walks again from the constructor. A frame without unwind information
 * (a constructor in hand-written code) ends the walk without a slot: the suspender then keeps asking.
 * Interrupted inside libc (a constructor's malloc or printf, or dl_iterate_phdr itself), the first run may be
 * only that libc call: without an ld.so frame in it (dlopen's run has _dl_open and _dl_init) its return is
 * patched only for a function of the vetted table, like any libc return (libc_only, fn). (Review 100 F6: the
 * return of any libc function was patched, vfork's and a ymm0-returning one's included.) */
struct dl_walk { uintptr_t pc, ra, *slot; bool started, in_run, sigframe; int frames; bool first_run, run_ldso, libc_only; uintptr_t fn; };
static _Unwind_Reason_Code dl_frame(struct _Unwind_Context *uc, void *arg)
{
    dl_walk *w = (dl_walk *)arg;
    uintptr_t ip = (uintptr_t)_Unwind_GetIP(uc);
    if (++w->frames > 64 || !ip) return _URC_END_OF_STACK;
    if (!w->started) {
        if (ip != w->pc) return _URC_NO_REASON;
        w->started = true;
    } else {
        int before = 0;
        _Unwind_GetIPInfo(uc, &before);
        if (before) { w->sigframe = true; return _URC_END_OF_STACK; }
    }
    bool ldso = in_ranges(ldso_text, nldso_text, ip);
    if (ldso || pc_inside_libc(ip)) {
        if (!w->in_run && ip == w->pc) w->first_run = true;
        w->in_run = true; w->run_ldso |= ldso;
        if (!ldso) w->fn = (uintptr_t)_Unwind_GetRegionStart(uc);
        return _URC_NO_REASON;
    }
    if (!w->in_run) return _URC_NO_REASON;
    w->libc_only = w->first_run && !w->run_ldso;
    w->ra = ip;
    w->slot = (uintptr_t *)_Unwind_GetCFA(uc) - 1;
    return _URC_END_OF_STACK;
}
static void suspend_at_return(void *uc, bool dl)
{
    uintptr_t pc = UC_PC(uc), sp = UC_SP(uc);
    if (!nret_adm) return;
    /* Interrupted on the signal stack (a fault handler's libc call): nothing is done. Slots are on the thread's
     * stack, and from here a live one looks stale: "below the stack pointer" compares two different stacks.
     * (Bug: its state was dropped and a second trampoline installed; the first return then found no address.) */
    const stack_t *ss = &((ucontext_t *)uc)->uc_stack;
    if (ss->ss_size && sp - (uintptr_t)ss->ss_sp < ss->ss_size) return;
    ret_walk w = { pc, 0, 0, NULL, false, false, 0 };
    sigjmp_buf jb;
    /* 1: a trampoline is in place; 2: the walk found a slot to put one in. Every read of memory that may be gone
     * or may not be what the tables say is under the guard. (Bug: the slot left behind by a call that never
     * returned -- a longjmp or an SEH unwind out of it -- was read outside it: on a fiber stack freed since,
     * the handler faulted and the process died.) */
    volatile int state = 0;
    if (sigsetjmp(jb, 1) == 0) {
        tt_unwind_guard = &jb;
#ifdef __x86_64__
        uintptr_t c;
        extern int tt_syscall_host_entry_pc(uintptr_t pc, uintptr_t *caller);
        if (__atomic_load_n(&guard_fault_test, __ATOMIC_RELAXED) && tt_syscall_host_entry_pc(pc, &c)) {
            __atomic_add_fetch(&guard_faults, 1, __ATOMIC_RELAXED);
            volatile uintptr_t *bad = (volatile uintptr_t *)(uintptr_t)16;
            __asm__("" : "+r"(bad));
            (void)*bad;   /* a fault the guard takes, inside the host entry */
        }
#endif
        if (susp_ret_slot && (uintptr_t)susp_ret_slot >= sp && *susp_ret_slot == (uintptr_t)tt_susp_ret_tramp) state = 1;
        else if (dl) {
            dl_walk d = { pc, 0, NULL, false, false, false, 0, false, false, false, 0 };
            _Unwind_Backtrace(dl_frame, &d);
            w.sigframe = d.sigframe; w.slot = d.slot; w.ra = d.ra;
            w.fn = d.libc_only ? d.fn : 1;   /* (1: dlopen's or dl_iterate_phdr's return, no table for these) */
            if (!w.sigframe && w.slot && (uintptr_t)w.slot >= sp && (uintptr_t)w.slot - sp <= (64u << 20)
                && !((uintptr_t)w.slot & (sizeof(void *) - 1)) && *w.slot == w.ra && !in_ranges(nostop, nnostop, w.ra)
                && w.ra != (uintptr_t)tt_susp_ret_tramp && w.ra > 16 && call_before((const uint8_t *)w.ra))
                state = 2;
        } else if (pc_inside_libc(pc)) {
            _Unwind_Backtrace(ret_frame, &w);
            /* a live slot of this stack; it holds the address the walk reported; that is an address behind a call
             * instruction, in code outside libc and its companions. (The second test alone said nothing: the walk
             * had read the address from that very slot. With an inexact table, hand-written assembly, the "slot"
             * is some word of the caller's.) */
            if (!w.sigframe && w.slot && w.fn && (uintptr_t)w.slot >= sp && (uintptr_t)w.slot - sp <= (64u << 20)
                && !((uintptr_t)w.slot & (sizeof(void *) - 1)) && *w.slot == w.ra && !in_ranges(nostop, nnostop, w.ra)
                && w.ra != (uintptr_t)tt_susp_ret_tramp && w.ra > 16 && call_before((const uint8_t *)w.ra))
                state = 2;
        }
    }
    tt_unwind_guard = NULL;
    if (state == 1) return;
    susp_ret_slot = NULL; susp_ret_addr = 0;   /* none, or left behind by a call that never returned */
    if (state != 2 || (!(dl && w.fn == 1) && !ret_admitted(w.fn))) return;
    susp_ret_addr = w.ra; susp_ret_slot = w.slot;
    *w.slot = (uintptr_t)tt_susp_ret_tramp;
}
#define SUSP_FORCE 0x5454   /* si_value of a stop that is taken wherever the thread is (its own, or the last resort) */
static void stop_signal(pid_t tid, bool force)
{
    if (!force) { syscall(SYS_tgkill, getpid(), tid, SIG_SUSPEND); return; }
    siginfo_t si; memset(&si, 0, sizeof si);
    si.si_signo = SIG_SUSPEND; si.si_code = SI_QUEUE; si.si_pid = getpid(); si.si_uid = getuid(); si.si_value.sival_int = SUSP_FORCE;
    syscall(SYS_rt_tgsigqueueinfo, getpid(), tid, SIG_SUSPEND, &si);
}
/* A thread stopped right at a return whose address the stack-overflow code replaced (kernel32.cpp: the overflow
 * pending for the return to the program; the address of a page without access): GetThreadContext shows where the
 * thread really is, the return address, not that page. (A sampling profiler or a garbage collector that looks
 * the program counter up would find no module there.) true: the saved context was changed. */
extern "C" uintptr_t tt_stack_overflow_magic(void);
#ifdef __x86_64__
#define UC_PC_LV(uc) (((ucontext_t *)(uc))->uc_mcontext.gregs[REG_RIP])
#define CTX_PC(c) ((c)->Rip)
#else
#define UC_PC_LV(uc) (((ucontext_t *)(uc))->uc_mcontext.gregs[REG_EIP])
#define CTX_PC(c) ((c)->Eip)
#endif
static bool so_show_return(tt_thread *t, void *uc)
{
    uintptr_t magic = tt_stack_overflow_magic();
    if (!magic || !t->so_slot || UC_PC(uc) != magic) return false;
    CTX_PC(t->susp_ctx) = (uintptr_t)t->so_ret;
    return true;
}
/* susp_ctx and susp_shown are written by the stopping thread's handler and by context calls on other threads: each
 * side holds this for the copy (the context calls inside a no-suspend region, so a holder is never stopped).
 * 0 free, 1 held, 2 held with a sleeper. A short spin, then the futex (async-signal-safe): a waiter of higher
 * priority (an SCHED_RR thread) on the holder's CPU must not spin forever on a holder it keeps from running. */
static void susp_ctx_lock(tt_thread *t)
{
    uint32_t c = 0;
    for (int i = 0; i < 100; i++, c = 0) {
        if (__atomic_compare_exchange_n(&t->susp_ctx_busy, &c, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
        __builtin_ia32_pause();
    }
    while (__atomic_exchange_n(&t->susp_ctx_busy, 2, __ATOMIC_ACQUIRE) != 0) futex_op(&t->susp_ctx_busy, FUTEX_WAIT_PRIVATE, 2, NULL);
}
static void susp_ctx_unlock(tt_thread *t)
{
    if (__atomic_exchange_n(&t->susp_ctx_busy, 0, __ATOMIC_RELEASE) == 2) futex_op(&t->susp_ctx_busy, FUTEX_WAKE_PRIVATE, 1, NULL);
}
/* A SetThreadContext on a thread whose context was taken inside a no-suspend region takes effect where the thread
 * really stops, when it leaves the region (as Windows applies one made while the thread is in a system call on its
 * return to user mode): only the registers the program changed from what it was shown go into the stop's context.
 * Bug: the whole context taken inside the region was applied there, a GetThreadContext/SetThreadContext round trip
 * sent the thread back into the region with a stack that had moved on and a region count already down: it jumped
 * to a stale return address (i386 process test under load: "execute of address 0") or ran on unprotected. */
/* an FXSAVE image, field by field: the x87 control/status/tag words, the instruction and operand pointers, MXCSR,
 * then each ST and XMM register (16 bytes each). (Bug: compared as one block, changing one XMM register also
 * applied every other floating-point register taken inside the region.) */
static void fx_merge(uint8_t *now, const uint8_t *set, const uint8_t *shown)
{
    static const uint8_t span[][2] = { {0, 2}, {2, 2}, {4, 2}, {6, 2}, {8, 8}, {16, 8}, {24, 4}, {28, 4} };
    for (auto &f : span) if (memcmp(set + f[0], shown + f[0], f[1])) memcpy(now + f[0], set + f[0], f[1]);
    for (unsigned o = 32; o < 416; o += 16) if (memcmp(set + o, shown + o, 16)) memcpy(now + o, set + o, 16);
}
static void context_merge(CONTEXT *now, const CONTEXT *set, const CONTEXT *shown)
{
#define CM_REG(f) if (set->f != shown->f) now->f = set->f
#ifdef __x86_64__
    static_assert(sizeof now->FltSave == 512, "FXSAVE image");
    CM_REG(Rax); CM_REG(Rcx); CM_REG(Rdx); CM_REG(Rbx); CM_REG(Rsp); CM_REG(Rbp); CM_REG(Rsi); CM_REG(Rdi);
    CM_REG(R8); CM_REG(R9); CM_REG(R10); CM_REG(R11); CM_REG(R12); CM_REG(R13); CM_REG(R14); CM_REG(R15);
    CM_REG(Rip); CM_REG(EFlags); CM_REG(MxCsr);
    fx_merge((uint8_t *)&now->FltSave, (const uint8_t *)&set->FltSave, (const uint8_t *)&shown->FltSave);
#else
    CM_REG(Eax); CM_REG(Ecx); CM_REG(Edx); CM_REG(Ebx); CM_REG(Esp); CM_REG(Ebp); CM_REG(Esi); CM_REG(Edi);
    CM_REG(Eip); CM_REG(EFlags);
    CM_REG(FloatSave.ControlWord); CM_REG(FloatSave.StatusWord); CM_REG(FloatSave.TagWord); CM_REG(FloatSave.ErrorOffset);
    CM_REG(FloatSave.ErrorSelector); CM_REG(FloatSave.DataOffset); CM_REG(FloatSave.DataSelector); CM_REG(FloatSave.Cr0NpxState);
    for (unsigned o = 0; o < sizeof now->FloatSave.RegisterArea; o += 10)   /* ST0-7, 10 bytes each */
        if (memcmp(set->FloatSave.RegisterArea + o, shown->FloatSave.RegisterArea + o, 10))
            memcpy(now->FloatSave.RegisterArea + o, set->FloatSave.RegisterArea + o, 10);
    fx_merge(now->ExtendedRegisters, set->ExtendedRegisters, shown->ExtendedRegisters);
#endif
#undef CM_REG
}
/* The program's last frame. A thread stopped inside Titania's code (a wait, a no-suspend region, the return from a
 * libc call) shows, as on Windows for a thread in a system call, its user-mode context: where the call into Titania
 * returns to the program, with the stack pointer after that return and the nonvolatile registers as the program's
 * frame has them (the host frames' unwind tables give them back). Debuggers, crash reporters and anti-cheat walk
 * the program's stack from there. The scratch registers are those of a returned call (rcx the return address and
 * r11 the flags as after "syscall", the rest 0); rax (i386: edx:eax, a 64-bit result) and the volatile
 * floating-point registers are the live ones. x64 xmm6-15 are nonvolatile too: the ms_abi host frames save them, and
 * pe_xmm reads where from their unwind tables (libgcc has no rules for registers past 16).
 * A SetThreadContext that changes it takes effect when the call returns to the program: its return address is
 * replaced by tt_pe_ret_tramp, whose ud2 the fault handlers give to tt_pe_ret_apply. Through the signal frame every
 * register and the trap flag are applied at once, so a single step traps after the first instruction of the
 * program's. Not found (no unwind table on the way, a signal frame in between: a fault's dispatch, an emulated
 * system call): the host context, as before.
 * Bug: the context of a thread stopped in host code was Titania's: stack walks met host frames, a SetThreadContext
 * that moved the stack pointer left it in a dead part of the host stack, and the trap flag trapped in host code
 * ("fatal signal 5"). */
extern "C" char tt_pe_ret_tramp[];
#ifdef __x86_64__
__asm__(".pushsection .text\n.type tt_pe_ret_tramp,@function\n"
        "    .cfi_startproc\n    .cfi_def_cfa %rsp, 0\n    .cfi_undefined %rip\n"
        "    nop\n"   /* (walkers look up "return address - 1") */
        ".globl tt_pe_ret_tramp\n"
        "tt_pe_ret_tramp:\n"
        "    ud2\n    .cfi_endproc\n.size tt_pe_ret_tramp,.-tt_pe_ret_tramp\n.popsection\n");
#define CTX_SP(c) ((c)->Rsp)
#else
__asm__(".pushsection .text\n.type tt_pe_ret_tramp,@function\n"
        "    .cfi_startproc\n    .cfi_def_cfa %esp, 0\n    .cfi_undefined %eip\n"
        "    nop\n"
        ".globl tt_pe_ret_tramp\n"
        "tt_pe_ret_tramp:\n"
        "    ud2\n    .cfi_endproc\n.size tt_pe_ret_tramp,.-tt_pe_ret_tramp\n.popsection\n");
#define CTX_SP(c) ((c)->Esp)
#endif
extern bool tt_pe_code_addr(uintptr_t addr);   /* loader.cpp */
extern "C" bool tt_fiber_switch_fn(uintptr_t fn);   /* fiber.cpp: SwitchToFiber and the like (they leave the stack) */
#ifdef __x86_64__
static const int pe_gr[] = { 3, 4, 5, 6, 12, 13, 14, 15 };   /* DWARF: rbx rsi rdi rbp r12-r15 */
#define PE_GR_SP 7
#else
static const int pe_gr[] = { 3, 5, 6, 7 };                      /* DWARF: ebx ebp esi edi */
#define PE_GR_SP 4
/* The bytes the outermost host function's "ret N" takes off the stack (stdcall): the program's stack pointer after
 * the return. Its code, as its unwind table bounds it, is searched for a "ret imm16" behind an epilogue (pop,
 * leave, add/lea to esp); none: a cdecl function, 0. (A wrong guess costs only the stack pointer shown: one set is
 * applied relative to the real one.) */
static unsigned ret_pop(uintptr_t ip)
{
    pc_range r;
    if (!fde_range(ip, &r) || r.hi - r.lo > (1u << 20)) return 0;
    const uint8_t *s = (const uint8_t *)r.lo;
    uint32_t range = (uint32_t)(r.hi - r.lo);
    for (uint32_t i = 1; i + 3 <= range; i++) {
        if (s[i] != 0xC2 || (s[i + 1] & 3) || s[i + 2] > 1) continue;
        uint8_t p = s[i - 1];
        /* pop r, leave, add imm8/imm32 to esp, lea disp8/disp32(r) to esp (realigned stacks: "lea -4(%ecx),%esp"),
         * a tail without epilogue: "call rel32; ret N" (review 178 L4: most of the 1.2% the epilogue rule missed. The
         * exact source, Wine's argument sizes for every stdcall export looked up by address, is not worth a table
         * in the stop handler for the stack pointer shown alone) */
        if ((p >= 0x58 && p <= 0x5F) || p == 0xC9 || (i >= 5 && s[i - 5] == 0xE8) || (i >= 3 && ((s[i - 3] == 0x83 && s[i - 2] == 0xC4) || (s[i - 3] == 0x8D && (s[i - 2] & 0xF8) == 0x60)))
            || (i >= 6 && ((s[i - 6] == 0x81 && s[i - 5] == 0xC4) || (s[i - 6] == 0x8D && (s[i - 5] & 0xF8) == 0xA0))))
            return s[i + 1] | s[i + 2] << 8;
    }
    return 0;
}
#endif
#ifdef __x86_64__
/* xmm6-15 as the program left them. GCC saves them in the prologue of an ms_abi function that may call SysV code and
 * describes the saves in its unwind table (DWARF registers 23-32); libgcc keeps rules only for 17 registers, so the
 * save rules of these are read here from the frame's FDE: its CIE's and its own instructions up to its pc. */
static uint64_t cfi_uleb(const uint8_t **p, const uint8_t *e)
{
    uint64_t v = 0; unsigned s = 0;
    while (*p < e) { uint8_t b = *(*p)++; if (s < 64) v |= (uint64_t)(b & 0x7F) << s; s += 7; if (!(b & 0x80)) break; }
    return v;
}
static int64_t cfi_sleb(const uint8_t **p, const uint8_t *e)
{
    uint64_t v = 0; unsigned s = 0; uint8_t b = 0;
    while (*p < e) { b = *(*p)++; if (s < 64) v |= (uint64_t)(b & 0x7F) << s; s += 7; if (!(b & 0x80)) break; }
    if (s < 64 && (b & 0x40)) v |= ~(uint64_t)0 << s;
    return (int64_t)v;
}
struct cfi_xmm { uint16_t saved; int32_t off[10]; };   /* xmm6+i is saved at CFA + off[i] (bit i of saved) */
/* the instructions [p, e) from loc while loc < limit, keeping only the rules of xmm6-15 (init: the CIE's, for
 * DW_CFA_restore). false: something not understood (DW_CFA_set_loc, an unknown opcode) */
static bool cfi_run(const uint8_t *p, const uint8_t *e, uintptr_t loc, uintptr_t limit, uint64_t caf, int64_t daf,
                    cfi_xmm *st, const cfi_xmm *init)
{
    cfi_xmm stack[4];
    int depth = 0;
    while (p < e && loc < limit) {
        uint8_t op = *p++;
        uint64_t reg = ~(uint64_t)0, n;
        int64_t off = 0;
        int rule;   /* 1 saved at off, 2 any other rule, 3 back to the CIE's */
        switch (op & 0xC0) {
        case 0x40: loc += (op & 0x3F) * caf; continue;
        case 0x80: reg = op & 0x3F; off = (int64_t)cfi_uleb(&p, e) * daf; rule = 1; break;
        case 0xC0: reg = op & 0x3F; rule = 3; break;
        default:
            switch (op) {
            case 0x00: continue;
            case 0x02: if (e - p < 1) return false; loc += p[0] * caf; p += 1; continue;
            case 0x03: { if (e - p < 2) return false; uint16_t d; memcpy(&d, p, 2); p += 2; loc += d * caf; continue; }
            case 0x04: { if (e - p < 4) return false; uint32_t d; memcpy(&d, p, 4); p += 4; loc += d * caf; continue; }
            case 0x05: reg = cfi_uleb(&p, e); off = (int64_t)cfi_uleb(&p, e) * daf; rule = 1; break;
            case 0x06: reg = cfi_uleb(&p, e); rule = 3; break;
            case 0x07: case 0x08: reg = cfi_uleb(&p, e); rule = 2; break;
            case 0x09: case 0x14: reg = cfi_uleb(&p, e); cfi_uleb(&p, e); rule = 2; break;
            case 0x15: reg = cfi_uleb(&p, e); cfi_sleb(&p, e); rule = 2; break;
            case 0x0A: if (depth == 4) return false; stack[depth++] = *st; continue;
            case 0x0B: if (!depth) return false; *st = stack[--depth]; continue;
            case 0x0C: cfi_uleb(&p, e); cfi_uleb(&p, e); continue;
            case 0x0D: case 0x0E: case 0x2E: cfi_uleb(&p, e); continue;
            case 0x12: cfi_uleb(&p, e); cfi_sleb(&p, e); continue;
            case 0x13: cfi_sleb(&p, e); continue;
            case 0x0F: n = cfi_uleb(&p, e); if (n > (uint64_t)(e - p)) return false; p += n; continue;
            case 0x10: case 0x16: reg = cfi_uleb(&p, e); n = cfi_uleb(&p, e); if (n > (uint64_t)(e - p)) return false; p += n; rule = 2; break;
            case 0x11: reg = cfi_uleb(&p, e); off = cfi_sleb(&p, e) * daf; rule = 1; break;
            case 0x2F: reg = cfi_uleb(&p, e); off = -(int64_t)cfi_uleb(&p, e) * daf; rule = 1; break;
            default: return false;
            }
        }
        if (reg < 23 || reg > 32) continue;
        unsigned i = (unsigned)reg - 23;
        uint16_t bit = (uint16_t)(1u << i);
        if (rule == 1) { st->saved |= bit; st->off[i] = (int32_t)off; }
        else if (rule == 3 && init) { st->saved = (uint16_t)((st->saved & ~bit) | (init->saved & bit)); st->off[i] = init->off[i]; }
        else st->saved &= (uint16_t)~bit;
    }
    return true;
}
static int cfi_enc_size(uint8_t enc)
{
    if ((enc & 0x70) == 0x50) return -1;   /* DW_EH_PE_aligned */
    switch (enc & 0x0F) { case 0: case 4: case 0xC: return 8; case 2: case 0xA: return 2; case 3: case 0xB: return 4; }
    return -1;
}
#endif
struct pe_walk {
    uintptr_t pc, ra, *slot, host_ip, gr[16];
    bool started, pend;
    int frames, rec;
#ifdef __x86_64__
    uintptr_t x_ip;     /* the host frame whose saves of xmm6-15 are read at the next frame (which has its CFA) */
    bool x_exact;       /* x_ip: the interrupted instruction itself, not a return address */
    uint16_t xmm_set;   /* the registers of xmm[] found saved */
    M128A xmm[10];      /* xmm6-15: the outermost host frame's save of each, the program's own value */
#endif
};
#ifdef __x86_64__
/* the host frame at pc ip (exact: interrupted there; else a return address) with its CFA: the xmm6-15 it saved
 * go to w->xmm. Inner frames come first, so the outermost frame's save, the program's value, is what stays. Under
 * the walk's tt_unwind_guard. */
static void pe_xmm_frame(pe_walk *w, uintptr_t ip, bool exact, uintptr_t cfa)
{
    tt_eh_bases b = {};
    const uint8_t *f = (const uint8_t *)_Unwind_Find_FDE((void *)(exact ? ip : ip - 1), &b);
    uint32_t len, clen;
    int32_t cid;
    if (!f || !b.func) return;
    memcpy(&len, f, 4); memcpy(&cid, f + 4, 4);
    if (len == 0xFFFFFFFFu || len < 8) return;
    const uint8_t *fe = f + 4 + len, *c = f + 4 - cid;
    memcpy(&clen, c, 4);
    if (clen == 0xFFFFFFFFu || clen < 8) return;
    const uint8_t *ce = c + 4 + clen, *p = c + 9;   /* past the length, the CIE id and the version */
    const char *aug = (const char *)p;
    size_t al = strnlen(aug, 8);
    if (al == 8 || (al && aug[0] != 'z')) return;
    p += al + 1;
    uint64_t caf = cfi_uleb(&p, ce);
    int64_t daf = cfi_sleb(&p, ce);
    if (c[8] == 1) p++; else cfi_uleb(&p, ce);   /* the return address column */
    uint8_t enc = 0;
    if (al) {
        uint64_t n = cfi_uleb(&p, ce);
        if (n > (uint64_t)(ce - p)) return;
        const uint8_t *a = p;
        p += n;
        for (const char *s = aug + 1; *s; s++) {
            if (*s == 'R') enc = *a++;
            else if (*s == 'L') a++;
            else if (*s == 'P') { int sz = cfi_enc_size(*a++); if (sz < 0) return; a += sz; }
            else if (*s != 'S' && *s != 'B') return;
        }
    }
    int sz = cfi_enc_size(enc);
    if (sz < 0) return;
    const uint8_t *q = f + 8 + 2 * sz;   /* past the start and the length of the function */
    if (al) { uint64_t n = cfi_uleb(&q, fe); if (n > (uint64_t)(fe - q)) return; q += n; }
    cfi_xmm init = {}, st;
    if (!cfi_run(p, ce, (uintptr_t)b.func, ~(uintptr_t)0, caf, daf, &init, NULL)) return;
    st = init;
    if (!cfi_run(q, fe, (uintptr_t)b.func, exact ? ip + 1 : ip, caf, daf, &st, &init)) return;
    for (unsigned i = 0; i < 10; i++)
        if (st.saved >> i & 1) { memcpy(&w->xmm[i], (const void *)(cfa + (intptr_t)st.off[i]), 16); w->xmm_set |= (uint16_t)(1u << i); }
}
#endif
/* SetThreadContexts pending on a return to the program, keyed by the slot of that return address (on the stack of
 * the thread or fiber that runs it): a nested one (a Set while the thread is in a callback inside the call) keeps the
 * outer one, as on Windows, and a fiber that goes on on another thread finds its own. state: generation << 2 | 0 free,
 * 1 being written or applied, 2 pending. Only the thread that runs the stack arms, shows and applies a record. */
struct alignas(16) pe_ctx16 { CONTEXT c; };
struct pe_rec { pe_ctx16 set, shown; uintptr_t *slot, ra; uint32_t state; };
enum { PE_RECS = 16 };
static pe_rec *pe_recs;   /* allocated with the first suspension (suspend_begin) */
static bool pe_rec_take(pe_rec *r, uint32_t v, uint32_t to) { return __atomic_compare_exchange_n(&r->state, &v, (v & ~3u) | to, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED); }
/* the record pending at slot (which holds tt_pe_ret_tramp), or -1 */
static int pe_rec_at(const uintptr_t *slot)
{
    pe_rec *tab = __atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE);
    for (int i = 0; tab && i < PE_RECS; i++)
        if ((__atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE) & 3) == 2 && tab[i].slot == slot) return i;
    return -1;
}
/* a record for a new Set pending at slot, taken (state 1; *gen: its state). Records of returns that cannot come any
 * more are freed first: the same slot (its call was left another way), slots of this stack below where it stopped
 * (sp); when none is free, slots that no longer hold tt_pe_ret_tramp or are gone (read under the guard). */
static pe_rec *pe_rec_claim(tt_thread *t, uintptr_t *slot, uintptr_t sp, uint32_t *gen)
{
    pe_rec *tab = __atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE);
    if (!tab) return NULL;
    uintptr_t lo = (uintptr_t)t->stack_limit, hi = (uintptr_t)t->stack_base;
    bool own = lo && sp >= lo && sp < hi;
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < PE_RECS; i++) {
            uint32_t v = __atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE);
            uintptr_t s = (uintptr_t)tab[i].slot;
            if ((v & 3) == 2 && (tab[i].slot == slot || (own && s >= lo && s < sp))) pe_rec_take(&tab[i], v, 0);
        }
        for (int i = 0; i < PE_RECS; i++) {
            uint32_t v = __atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE);
            if ((v & 3) == 0 && __atomic_compare_exchange_n(&tab[i].state, &v, v + 5, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                *gen = v + 5;
                return &tab[i];
            }
        }
        extern __thread sigjmp_buf *tt_unwind_guard;
        sigjmp_buf jb, *outer = tt_unwind_guard;
        volatile int i = 0;
        volatile uint32_t v = 0;
        if (sigsetjmp(jb, 1)) { pe_rec_take(&tab[i], v, 0); i = i + 1; }   /* its stack is gone */
        tt_unwind_guard = &jb;
        for (; i < PE_RECS; i = i + 1) {
            v = __atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE);
            if ((v & 3) == 2 && *tab[i].slot != (uintptr_t)tt_pe_ret_tramp && *tab[i].slot != tt_stack_overflow_magic()) pe_rec_take(&tab[i], v, 0);
        }
        tt_unwind_guard = outer;
    }
    return NULL;
}
/* a Set that changes the program's last frame shown takes its record now (fails when none is free; bug: it was
 * dropped at the arm after SetThreadContext had returned TRUE), from the context call (susp_ctx_lock held) */
static bool pe_reserve(tt_thread *t)
{
    uint32_t gen;
    pe_rec *r = pe_rec_claim(t, t->susp_pe_slot, (uintptr_t)t->susp_pe_slot, &gen);   /* (below the slot: dead, the walk met no trampoline there) */
    if (!r) return false;
    t->susp_pe_resv = (int)(r - pe_recs) + 1;
    return true;
}
static void pe_unreserve(tt_thread *t)
{
    if (!t->susp_pe_resv) return;
    pe_rec *r = &pe_recs[t->susp_pe_resv - 1];
    __atomic_store_n(&r->state, __atomic_load_n(&r->state, __ATOMIC_ACQUIRE) & ~3u, __ATOMIC_RELEASE);
    t->susp_pe_resv = 0;
}
/* a stack that no program code runs on any more (its thread ended or was terminated, its fiber deleted): its pending
 * records are freed */
extern "C" void tt_pe_stack_gone(const void *lo, const void *hi)
{
    pe_rec *tab = __atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE);
    for (int i = 0; tab && lo && i < PE_RECS; i++) {
        uint32_t v = __atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE);
        if ((v & 3) == 2 && (const void *)tab[i].slot >= lo && (const void *)tab[i].slot < hi) pe_rec_take(&tab[i], v, 0);
    }
}
static void pe_thread_gone(tt_thread *t)
{
    pe_unreserve(t);
    tt_pe_stack_gone(t->stack_limit, t->stack_base);
}
static _Unwind_Reason_Code pe_frame(struct _Unwind_Context *uc, void *arg)
{
    pe_walk *w = (pe_walk *)arg;
    int before = 0;
    uintptr_t ip = (uintptr_t)_Unwind_GetIPInfo(uc, &before);
    if (++w->frames > 128 || !ip) return _URC_END_OF_STACK;
    if (!w->started) {   /* the handler's own frames, up to the interrupted one */
        if (ip != w->pc) return _URC_NO_REASON;
        w->started = true; w->host_ip = ip;
        /* SwitchToFiber: the program's frame may be on the stack it leaves; the host context is shown */
        if (tt_fiber_switch_fn((uintptr_t)_Unwind_GetRegionStart(uc))) return _URC_END_OF_STACK;
#ifdef __x86_64__
        w->x_ip = ip; w->x_exact = true;
#endif
        return _URC_NO_REASON;
    }
#ifdef __x86_64__
    if (w->x_ip) { pe_xmm_frame(w, w->x_ip, w->x_exact, (uintptr_t)_Unwind_GetCFA(uc)); w->x_ip = 0; }
#endif
    if (before) return _URC_END_OF_STACK;   /* a signal handler's code: not a call that returns to the program */
    uintptr_t *slot = (uintptr_t *)_Unwind_GetCFA(uc) - 1;   /* the callee's CFA: right above this return address */
    if (ip == (uintptr_t)tt_pe_ret_tramp) { w->slot = slot; w->pend = true; return _URC_END_OF_STACK; }
    if (!tt_pe_code_addr(ip)) {
        if (tt_fiber_switch_fn((uintptr_t)_Unwind_GetRegionStart(uc))) return _URC_END_OF_STACK;
        w->host_ip = ip - 1;
#ifdef __x86_64__
        w->x_ip = ip; w->x_exact = false;
#endif
        return _URC_NO_REASON;
    }
    w->ra = ip; w->slot = slot;
    for (int r : pe_gr) w->gr[r] = (uintptr_t)_Unwind_GetGR(uc, r);
    w->gr[PE_GR_SP] = (uintptr_t)(slot + 1);   /* (the stack pointer is the CFA: libgcc's GetGR of it faults here) */
    return _URC_END_OF_STACK;
}
/* the walk from the stop handler (uc: where it stopped); false: stopped in the program's code, or no frame found */
static bool pe_find(tt_thread *t, void *uc, pe_walk *w)
{
    (void)t;
    uintptr_t pc = UC_PC(uc), sp = UC_SP(uc);
    if (!pe_walk_ok || !__atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE) || !pc || tt_pe_code_addr(pc)) return false;
    const stack_t *ss = &((ucontext_t *)uc)->uc_stack;   /* interrupted on the signal stack: a handler's code */
    if (ss->ss_size && sp - (uintptr_t)ss->ss_sp < ss->ss_size) return false;
    memset(w, 0, sizeof *w);
    w->pc = pc;
    int e = errno;
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    volatile bool ok = false;
    if (sigsetjmp(jb, 1) == 0) {   /* a wrong table or a bad read: no frame (the fault handlers jump back) */
        tt_unwind_guard = &jb;
        _Unwind_Backtrace(pe_frame, w);
        uintptr_t s = (uintptr_t)w->slot;
        if (s && s >= sp && s - sp <= (64u << 20) && !(s & (sizeof(void *) - 1))) {
            if (w->pend) ok = *w->slot == (uintptr_t)tt_pe_ret_tramp && (w->rec = pe_rec_at(w->slot)) >= 0;
            else ok = *w->slot == w->ra && w->ra > 16 && call_before((const uint8_t *)w->ra);
#ifndef __x86_64__
            if (ok && !w->pend) w->gr[4] += ret_pop(w->host_ip);
#endif
        }
    }
    tt_unwind_guard = outer;
    errno = e;
    return ok;
}
/* susp_ctx (just taken from the stop) becomes the program's last frame w found */
static void pe_show(tt_thread *t, const pe_walk *w, CONTEXT *c)
{
    if (w->pend) {   /* a SetThreadContext is still pending there: what it set */
        const pe_rec *r = &pe_recs[w->rec];
        DWORD f = c->ContextFlags;
        memcpy(c, &r->set.c, sizeof *c);
        c->ContextFlags = f;
        t->susp_pe_slot = w->slot; t->susp_pe_ra = r->ra; t->susp_pe_rec = w->rec;
    } else {
#ifdef __x86_64__
        c->Rip = w->ra; c->Rsp = w->gr[7]; c->Rbx = w->gr[3]; c->Rsi = w->gr[4]; c->Rdi = w->gr[5]; c->Rbp = w->gr[6];
        c->R12 = w->gr[12]; c->R13 = w->gr[13]; c->R14 = w->gr[14]; c->R15 = w->gr[15];
        c->EFlags &= ~0x100u;
        c->Rcx = w->ra; c->R11 = c->EFlags; c->Rdx = c->R8 = c->R9 = c->R10 = 0;
        for (unsigned i = 0; i < 10; i++) if (w->xmm_set >> i & 1) c->FltSave.XmmRegisters[6 + i] = w->xmm[i];
#else
        c->Eip = w->ra; c->Esp = w->gr[4]; c->Ebx = w->gr[3]; c->Ebp = w->gr[5]; c->Esi = w->gr[6]; c->Edi = w->gr[7];
        c->EFlags &= ~0x100u;
        c->Ecx = 0;   /* (edx: the high half of a 64-bit result) */
#endif
        t->susp_pe_slot = w->slot; t->susp_pe_ra = w->ra;
    }
    t->susp_pe = true; t->susp_pe_pend = w->pend;
}
/* live: the registers at the return to the program (its program counter already the return address). The call's
 * result (rax; edx:eax), the nonvolatile and the floating-point registers: those the program changed. The call's
 * scratch registers (dead after a return), the program counter and the flags: as set. The stack pointer moves by
 * what the program moved it by. Bug (i386): edx was taken as set, the 0 shown, and a 64-bit result lost its high
 * half. */
static void pe_apply(CONTEXT *live, const CONTEXT *set, const CONTEXT *shown)
{
    uintptr_t sp = CTX_SP(live);
    context_merge(live, set, shown);
#ifdef __x86_64__
    live->Rcx = set->Rcx; live->Rdx = set->Rdx; live->R8 = set->R8; live->R9 = set->R9; live->R10 = set->R10; live->R11 = set->R11;
#else
    live->Ecx = set->Ecx;
#endif
    CTX_PC(live) = CTX_PC(set); live->EFlags = set->EFlags;
    CTX_SP(live) = sp + (CTX_SP(set) - CTX_SP(shown));
}
static bool pe_changed(const CONTEXT *set, const CONTEXT *shown)
{
    CONTEXT c = *shown;
    context_merge(&c, set, shown);
    return memcmp(&c, shown, sizeof c) != 0;
}
/* At the end of the stop (uc: where it stopped): a SetThreadContext changed the program's last frame shown; it
 * applies on the return. Bug: one record per thread: a Set inside a callback gave up one pending further out, and
 * a fiber that went on on another thread found none there (abort). */
static void pe_arm(tt_thread *t, void *uc)
{
    pe_rec *tab = __atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE);
    if (!tab || !pe_changed(t->susp_ctx, t->susp_shown)) return;   /* a round trip: nothing to do */
    uintptr_t *slot = t->susp_pe_slot;
    if (t->susp_pe_pend) {   /* still pending there: the context set is replaced (it applies against the first view) */
        pe_rec *r = &tab[t->susp_pe_rec];
        uint32_t v = __atomic_load_n(&r->state, __ATOMIC_ACQUIRE);
        if ((v & 3) == 2 && r->slot == slot && pe_rec_take(r, v, 1)) {
            memcpy(&r->set.c, t->susp_ctx, sizeof r->set.c);
            __atomic_store_n(&r->state, (v & ~3u) | 2, __ATOMIC_RELEASE);
        }
        return;
    }
    uint32_t gen;
    pe_rec *r;
    if (t->susp_pe_resv) { r = &tab[t->susp_pe_resv - 1]; gen = __atomic_load_n(&r->state, __ATOMIC_ACQUIRE); t->susp_pe_resv = 0; }
    else r = pe_rec_claim(t, slot, UC_SP(uc), &gen);
    if (!r) { tt_log("SetThreadContext: more than %d pending at returns to the program, this one is dropped\n", (int)PE_RECS); return; }
    r->slot = slot; r->ra = t->susp_pe_ra;
    memcpy(&r->shown.c, t->susp_shown, sizeof r->shown.c);
    memcpy(&r->set.c, t->susp_ctx, sizeof r->set.c);
    *slot = (uintptr_t)tt_pe_ret_tramp;
    __atomic_store_n(&r->state, (gen & ~3u) | 2, __ATOMIC_RELEASE);
}
/* From the fault handlers (seh.cpp, seh32.cpp): the ud2 of tt_pe_ret_tramp, reached by the return to the program.
 * The pending context goes into the signal frame. false: none is pending for this return. */
extern "C" bool tt_pe_ret_apply(void *uc)
{
    pe_rec *tab = __atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE);
    if (!tab) return false;
    uintptr_t sp = UC_SP(uc);
#ifndef __x86_64__
    tt_thread *t = tt_thread_has_teb() ? tt_current() : NULL;
    uintptr_t lo = t && t->stack_limit ? (uintptr_t)t->stack_limit : sp - 4;
#endif
    int best = -1;
    uint32_t bv = 0;
    for (int i = 0; i < PE_RECS; i++) {
        uint32_t v = __atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE);
        uintptr_t s = (uintptr_t)tab[i].slot;
        if ((v & 3) != 2) continue;
#ifdef __x86_64__
        if (s + 8 != sp) continue;
#else
        /* after a "ret N": the nearest below sp on this stack that still holds the trampoline */
        if (s < lo || s + 4 > sp || sp - (s + 4) > 0xFFFF || (best >= 0 && s < (uintptr_t)tab[best].slot)) continue;
#endif
        uintptr_t held = *(const uintptr_t *)s;   /* (a stack overflow raised at this return took the slot: kernel32.cpp) */
        if (held != (uintptr_t)tt_pe_ret_tramp && (!held || held != tt_stack_overflow_magic())) continue;
        best = i; bv = v;
    }
    if (best < 0 || !pe_rec_take(&tab[best], bv, 1)) return false;
    pe_rec *r = &tab[best];
    CONTEXT live;
    tt_ucontext_to_context(uc, &live);
    CTX_PC(&live) = r->ra;
    pe_apply(&live, &r->set.c, &r->shown.c);
    __atomic_store_n(&r->state, bv & ~3u, __ATOMIC_RELEASE);
    tt_context_to_ucontext(&live, uc);
    { extern void tt_syscall_pc_set(uintptr_t pc); tt_syscall_pc_set(UC_PC(uc)); }
    return true;
}
/* tt_thread.susp_in: 0 running; 1 stopped in the handler, susp_ctx saved; 2 saw the request inside a no-suspend
 * region and stops when it leaves it; 3 busy inside libc, signal again; 4 counted as stopped while it waits
 * inside a region holding more than what it waits for (it stops itself when it comes out) */
extern bool tt_signal_foreign(int sig, siginfo_t *si, void *ucv);   /* syscall.cpp: a host handler took a delivery from outside */
static void suspend_handler(int sig, siginfo_t *si, void *ucv)
{
    if (si && tt_signal_foreign(sig, si, ucv)) return;
    if (!tt_thread_has_teb()) return;   /* not a Titania thread */
    tt_thread *t = tt_current();
    bool force = si && si->si_code == SI_QUEUE && si->si_value.sival_int == SUSP_FORCE;
    if (tt_nosuspend > 0) {
        /* Waiting in the kernel for the one region lock it has asked for (a contended mutex, a namespace file's
         * flock, the atom lock): it holds nothing and stops right here. Anywhere else in a region it stops when
         * it leaves it. */
        if (!(tt_ns_blocked && tt_nosuspend == 1 && in_waiting_syscall(ucv))) {
            tt_suspend_pending = 1;
            pe_walk pw;   /* (not walked when the view is kept anyway; a racy read, rechecked below) */
            bool pe = !t->susp_dirty && !t->susp_seen && pe_find(t, ucv, &pw);
            susp_ctx_lock(t);
            if (!t->susp_dirty && !t->susp_seen) {   /* what GetThreadContext shows if it never gets out */
                tt_ucontext_to_context(ucv, t->susp_ctx); so_show_return(t, ucv);
                t->susp_pe = false;
                if (pe && t->susp_shown) pe_show(t, &pw, t->susp_ctx);
                if (t->susp_shown) { memcpy(t->susp_shown, t->susp_ctx, sizeof *t->susp_shown); t->susp_rgn = true; }
            }
            susp_ctx_unlock(t);
            __atomic_store_n(&t->susp_in, tt_ns_blocked ? 4 : 2, __ATOMIC_RELEASE);
            if (tt_ns_blocked)   /* runs none of the program's code before it stops itself; the suspender may hold what it waits for */
                __atomic_store_n(&t->susp_ack, __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
            futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
            return;
        }
    } else if (!force && (pc_no_stop(ucv) || ldso_lock_held(t->tid))) {
        int saved_errno = errno;
        /* (holding a dynamic-linker lock, the return from a libc call is no place to stop: the constructor that made
         * the call goes on under the lock. The return from the dlopen is.) */
        bool dl = nldso_locks && ldso_lock_held(t->tid);
        suspend_at_return(ucv, dl);
        errno = saved_errno;
        __atomic_store_n(&t->susp_dl, dl, __ATOMIC_RELAXED);
        __atomic_add_fetch(&susp_busy_answers, 1, __ATOMIC_RELAXED);
        __atomic_store_n(&t->susp_in, 3, __ATOMIC_RELEASE);
        futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
        return;
    }
    int saved_errno = errno;
    pe_walk pw;
    bool pe = pe_find(t, ucv, &pw);
    susp_ctx_lock(t);
    /* (dirty: SetThreadContext came while it was on its way here. Seen: a GetThreadContext showed the context taken
     * inside the region; it stays what the program sees, and a SetThreadContext is merged against it. Bug: the real
     * stop replaced it but kept the merge, so two GetThreadContext calls returned different contexts and a register
     * set to a value equal to the stale one (often 0) was dropped.) */
    bool fresh = !t->susp_dirty && !t->susp_seen;
    if (fresh) { tt_ucontext_to_context(ucv, t->susp_ctx); t->susp_rgn = t->susp_pe = false; }
    bool at_overflow_return = fresh && so_show_return(t, ucv);
    if (fresh && pe && t->susp_shown) { pe_show(t, &pw, t->susp_ctx); memcpy(t->susp_shown, t->susp_ctx, sizeof *t->susp_shown); }
    susp_ctx_unlock(t);
    __atomic_store_n(&t->susp_in, 1, __ATOMIC_SEQ_CST);
    /* declared terminated while it was still inside a region (tt_thread_terminated_at_exit): out of it now (this is
     * its own stop, outside every lock), it leaves its waits and abandons its mutexes itself */
    if (__atomic_load_n(&t->term_deferred, __ATOMIC_SEQ_CST) && __atomic_exchange_n(&t->term_deferred, 0, __ATOMIC_SEQ_CST)) {
        extern void tt_thread_teardown(tt_thread *t);
        tt_thread_teardown(t);
    }
    /* acknowledge the newest request each time round: a ResumeThread followed at once by another
     * SuspendThread can find this thread still here, and that suspender waits for its own ack */
    for (;;) {   /* susp_req changes on every SuspendThread and ResumeThread: the one word to wait on */
        uint32_t r = __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE);
        __atomic_store_n(&t->susp_ack, r, __ATOMIC_RELEASE);
        futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
        if (__atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) <= 0) break;
        futex_op(&t->susp_req, FUTEX_WAIT_PRIVATE, (int)r, NULL);
    }
    uintptr_t old_pc = UC_PC(ucv);
    susp_ctx_lock(t);
    bool dirty = t->susp_dirty, at_pe = dirty && t->susp_pe;
    if (at_pe) pe_arm(t, ucv);   /* shown the program's last frame: applies on the return to it */
    else if (dirty && t->susp_rgn) {   /* set while it was inside a region: the changes, onto where it stopped */
        CONTEXT now;
        tt_ucontext_to_context(ucv, &now);
        context_merge(&now, t->susp_ctx, t->susp_shown);
        tt_context_to_ucontext(&now, ucv);
    } else if (dirty) tt_context_to_ucontext(t->susp_ctx, ucv);
    pe_unreserve(t);   /* not armed (a round trip) */
    t->susp_dirty = t->susp_rgn = t->susp_seen = t->susp_pe = false;
    susp_ctx_unlock(t);
    if (dirty && !at_pe) {
        /* (moved out of tt_sud_host_entry's window: its resume slot is given up, the selector must not stay at ALLOW) */
        { extern void tt_syscall_context_moved(uintptr_t old_pc, uintptr_t new_pc); tt_syscall_context_moved(old_pc, UC_PC(ucv)); }
        /* a context written back with the program counter it was shown: the overflow is still to come */
        if (at_overflow_return && t->so_slot && UC_PC(ucv) == (uintptr_t)t->so_ret) UC_PC_LV(ucv) = (greg_t)tt_stack_overflow_magic();
    }
    __atomic_store_n(&t->susp_in, 0, __ATOMIC_RELEASE);
    errno = saved_errno;
}
__thread int tt_nosuspend, tt_suspend_pending, tt_ns_blocked;
void tt_nosuspend_leave_slow(void)
{
    tt_suspend_pending = 0;
    stop_signal((pid_t)syscall(SYS_gettid), true);   /* the deferred suspension */
}
/* a region lock that is taken: wait for it as a blocked thread (see titania.h). The plain function: the name is
 * redirected to the region wrapper. */
int tt_mutex_lock_blocked(pthread_mutex_t *m)
{
    tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
    int r = (pthread_mutex_lock)(m);
    __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--;
    return r;
}
/* Condition variables: a sequence word and a waiter count in the pthread_cond_t's storage, on futexes
 * (titania.h redirects pthread_cond_wait/timedwait/signal/broadcast). The wait releases the mutex through the
 * region wrapper, so a waiter is outside every region and is stopped like any thread that sleeps in the
 * kernel: an idle worker shows its real context and takes SetThreadContext. (glibc's own condition variables
 * cannot be waited on that way: a waiter parked inside one holds a group reference its signallers wait for.) */
int tt_cond_wait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *abs)
{
    uint32_t *w = (uint32_t *)c;
    uint32_t seq = __atomic_load_n(&w[0], __ATOMIC_ACQUIRE);
    __atomic_add_fetch(&w[1], 1, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(m);
    long r = syscall(SYS_futex, &w[0], FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME, seq, abs, NULL, 0xFFFFFFFFu);
    int e = r < 0 ? errno : 0;
    __atomic_sub_fetch(&w[1], 1, __ATOMIC_ACQ_REL);
    pthread_mutex_lock(m);
    return e == ETIMEDOUT ? ETIMEDOUT : 0;
}
void tt_cond_wake(pthread_cond_t *c, bool all)
{
    uint32_t *w = (uint32_t *)c;
    __atomic_add_fetch(&w[0], 1, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&w[1], __ATOMIC_ACQUIRE)) syscall(SYS_futex, &w[0], FUTEX_WAKE_PRIVATE, all ? INT32_MAX : 1, NULL, NULL, 0);
}
/* recursive mutexes that are regions all the same: the loader lock (its calls into the program are tt::AppCall),
 * the function-table lock of the unwinder (a suspender walks its target's stack), the registry, the console */
static const pthread_mutex_t *named_regions[16] = { &tt_loader_lock };
/* every bit set until tt_suspend_init has run: a constructor may lock a mutex before the table is complete */
uint64_t tt_region_filter = ~(uint64_t)0;
static bool region_filter_ready;
static __thread unsigned region_scans;   /* table lookups of this thread (the test hook reads it) */
void tt_mutex_region(pthread_mutex_t *m)
{
    for (auto &slot : named_regions) if (!slot || slot == m) {
        slot = m;
        if (region_filter_ready) tt_region_filter |= (uint64_t)1 << tt_region_bit(m);
        return;
    }
    /* (bug: a registration beyond the table's size was only logged, and that lock was silently no region) */
    static const char msg[] = "titania: tt_mutex_region: table full\n";
    if (write(2, msg, sizeof msg - 1) < 0) { /* dropped */ }
    abort();
}
bool tt_mutex_region_named(const pthread_mutex_t *m)
{
    region_scans++;
    for (const pthread_mutex_t *r : named_regions) { if (r == m) return true; if (!r) break; }
    return false;
}
void tt_suspend_init(void)
{
    nostop_init();
    uint64_t f = 0;
    for (const pthread_mutex_t *r : named_regions) if (r) f |= (uint64_t)1 << tt_region_bit(r);
    region_filter_ready = true;
    tt_region_filter = f;
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    /* On the thread's signal stack (thread_bind), like the fault handlers. Bug: the frame went onto the thread's
     * own stack, and a thread within a signal frame (1-4 KiB) of the end of its stack (the zone without access
     * below StackLimit, kernel32.cpp) could not take it: the kernel killed the delivery with a SIGSEGV that looked
     * like an access violation of the program, and SuspendThread never got its answer. */
    sa.sa_sigaction = suspend_handler; sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaction(SIG_SUSPEND, &sa, NULL);
}
/* the thread a handle names; ref keeps it (and its tt_thread) while the caller uses it. (Bug: the reference was
 * dropped on return: a handle closed by another thread meanwhile left the caller with a thread that could go.) */
static tt_thread *thread_from_handle(HANDLE h, tt::Ref &ref)
{
    if (h == (HANDLE)(LONG_PTR)-2) return tt_current();
    ref = tt::handle(h, TT_OBJ_THREAD);
    return ref ? ref->u.thread.t : NULL;
}
static bool thread_from_handle_ok(HANDLE h) { tt::Ref r; return thread_from_handle(h, r) != NULL; }
/* the stop count fell to 0 (suspend_lock): the thread goes on, from the suspend handler or the freeze gate. The one
 * place for what ends with a suspension (ResumeThread, the end of a debugger's freeze, TerminateThread). */
static void susp_release(tt_thread *t)
{
    t->susp_slow = false;   /* (the next suspension waits for its stop again) */
    __atomic_add_fetch(&t->susp_req, 1, __ATOMIC_ACQ_REL);
    futex_op(&t->susp_req, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL);
}
/* the previous suspend count; no TEB needed (the handle broker resumes our main thread for the parent) */
static DWORD resume_thread(tt_thread *t)
{
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return 0;   /* ended (or terminated by ExitProcess: it stays stopped) */
    {   /* SuspendThread on a running thread */
        pthread_mutex_lock(&suspend_lock);
        int c = __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) - t->dbg_frozen;   /* (a debugger's freeze is no suspension) */
        if (c > 0) {
            DWORD prev_all = (DWORD)c + (t->suspended ? 1 : 0);
            if (__atomic_sub_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL) == 0) susp_release(t);
            pthread_mutex_unlock(&suspend_lock);
            return prev_all;
        }
        /* (still under the lock: a context call on a thread that has not started sees it started or not) */
        DWORD prev = t->suspended ? 1 : 0;
        if (t->suspended) {
            t->suspended = 0;
            uint32_t st = START_SUSPENDED;   /* not over a concurrent TerminateThread's START_KILLED */
            __atomic_compare_exchange_n(&t->resume_futex, &st, START_GO, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            tt_futex_wake(&t->resume_futex, 1);
        }
        pthread_mutex_unlock(&suspend_lock);
        return prev;
    }
}
static WINAPI DWORD tt_ResumeThread(HANDLE h)
{
    tt::Ref o = tt::handle(h, TT_OBJ_THREAD);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return (DWORD)-1; }
    if (tt_thread_obj_remote(o.get())) {   /* a child's primary thread, another process's (OpenThread: its rights) */
        if (!tt_process_access_ok(h, 0x1002 /* THREAD_SUSPEND_RESUME, THREAD_RESUME */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1; }
        return tt_rthread_suspend(o.get(), true);
    }
    return resume_thread(o->u.thread.t);
}
static DWORD suspend_thread(tt_thread *t, bool locked, DWORD *err = NULL);
static WINAPI DWORD tt_SuspendThread(HANDLE h)
{
    tt::Ref href; tt_thread *t = thread_from_handle(h, href);
    if (!t) {
        if (href && tt_thread_obj_remote(href.get())) {   /* a child's primary thread, another process's */
            if (!tt_process_access_ok(h, 0x2 /* THREAD_SUSPEND_RESUME */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1; }
            return tt_rthread_suspend(href.get(), false);
        }
        tt_set_last_error(ERROR_INVALID_HANDLE); return (DWORD)-1;
    }
    if (t->finished) { tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1; }
    return suspend_thread(t, false);
}
/* The three steps of a suspension, under suspend_lock. begin: one more on the count; true if the thread has
 * to be stopped for it (gen: the request it has to acknowledge). */
static bool suspend_begin(tt_thread *t, uint32_t *gen)
{
    if (__atomic_fetch_add(&t->susp_count, 1, __ATOMIC_ACQ_REL) != 0 || t->suspended) return false;
    if (!t->susp_ctx) t->susp_ctx = (CONTEXT *)aligned_alloc(16, (sizeof(CONTEXT) + 15) & ~(size_t)15);
    if (!t->susp_shown) t->susp_shown = (CONTEXT *)aligned_alloc(16, (sizeof(CONTEXT) + 15) & ~(size_t)15);
    if (!__atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE)) {
        pe_rec *n = (pe_rec *)aligned_alloc(alignof(pe_rec), PE_RECS * sizeof(pe_rec)), *none = NULL;
        if (n) memset(n, 0, PE_RECS * sizeof(pe_rec));
        if (n && !__atomic_compare_exchange_n(&pe_recs, &none, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) free(n);
    }
    t->susp_slow = false;
    *gen = __atomic_add_fetch(&t->susp_req, 1, __ATOMIC_ACQ_REL);
    futex_op(&t->susp_req, FUTEX_WAKE_PRIVATE, 1, NULL);   /* a thread still in the handler acks again */
    return true;
}
/* signal: the stop signal for another thread; false if it is gone */
static bool suspend_signal(tt_thread *t)
{
    while (!__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) && !t->finished) sched_yield();   /* just created: not started yet */
    return syscall(SYS_tgkill, getpid(), t->tid, SIG_SUSPEND) == 0;
}
/* wait: until it has stopped. A thread inside libc answers "busy" (susp_in 3) and is signalled again after
 * 30 us (holding a dynamic-linker lock 200 us; after 250 ms: every millisecond); one that never leaves libc is stopped where it is after 5 s. A thread
 * inside one of Titania's no-suspend regions stops when it leaves it; if it stays for 250 ms after it saw the
 * request (blocking I/O under a lock) the suspender goes on: it runs none of the program's code until it stops
 * itself. start: when it was signalled; seen: 0, or since when to count those 250 ms (process shutdown). */
static void suspend_wait(tt_thread *t, uint32_t gen, uint64_t start, uint64_t seen)
{
    bool forced = false;
    for (uint32_t a; (int32_t)((a = __atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE)) - gen) < 0 && !t->finished; ) {
        uint32_t st = __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE);
        uint64_t now = tt_monotonic_100ns();
        if (st == 3) {
            /* (woken at once when it stops at the return from the libc call it was in) A thread holding a
             * dynamic-linker lock is in a library load (tens of ms): asked every 30 us, its walk to the dlopen
             * return slowed the load down (review 100 F7), so it is asked again after 200 us. */
            struct timespec nap = { 0, now - start > 2500000 ? 1000000 : __atomic_load_n(&t->susp_dl, __ATOMIC_RELAXED) ? 200000 : 30000 };
            futex_op(&t->susp_ack, FUTEX_WAIT_PRIVATE, a, &nap);
            if ((int32_t)(__atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE) - gen) >= 0) break;
            uint32_t busy = 3;
            __atomic_compare_exchange_n(&t->susp_in, &busy, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            if (now - start > 50000000 && !forced) { forced = true; stop_signal(t->tid, true); }   /* 5 s inside libc: stuck there */
            else if (!forced) syscall(SYS_tgkill, getpid(), t->tid, SIG_SUSPEND);
            continue;
        }
        if (st == 2) { if (!seen) seen = now; else if (now - seen > 2500000) break; }
        struct timespec ts = { 0, st == 2 ? 5000000 : 100000 };
        futex_op(&t->susp_ack, FUTEX_WAIT_PRIVATE, a, &ts);
    }
}
/* locked: the caller holds suspend_lock (never for the calling thread). err: the error goes there instead of the
 * TEB (the handle broker, a native thread, suspends our main thread for the parent) */
static DWORD suspend_thread(tt_thread *t, bool locked, DWORD *err)
{
    auto fail = [err](DWORD e) { if (err) *err = e; else tt_set_last_error(e); return (DWORD)-1; };
    if (!locked) {
        pthread_mutex_lock(&suspend_lock);
        /* under the lock: a TerminateThread that killed it on its way to its start routine (it still runs to
         * its end) must not be followed by a stop that nobody can lift (ResumeThread refuses ended threads) */
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) { pthread_mutex_unlock(&suspend_lock); return fail(ERROR_ACCESS_DENIED); }
    }
    DWORD prev = (DWORD)(t->susp_count - t->dbg_frozen) + (t->suspended ? 1 : 0);   /* (a debugger's freeze is no suspension) */
    if (prev >= 127) { if (!locked) pthread_mutex_unlock(&suspend_lock); return fail(156 /* ERROR_SIGNAL_REFUSED */); }   /* MAXIMUM_SUSPEND_COUNT */
    uint32_t gen;
    if (suspend_begin(t, &gen)) {
        if (t == bound_thread) { pthread_mutex_unlock(&suspend_lock); stop_signal(t->tid, true); return prev; }   /* sleeps here until resumed */
        if (suspend_signal(t)) suspend_wait(t, gen, tt_monotonic_100ns(), 0);
    }
    if (!locked) pthread_mutex_unlock(&suspend_lock);
    return prev;
}
/* The test hook (TITANIA_TEST_HOOKS=1) for the no-suspend regions; -1: hooks off or unknown op.
 * op 0: the calling thread stays inside a region for arg ms (what blocking I/O under a lock would do); its region count
 *       afterwards: 0.
 * op 1: locks and unlocks a recursive mutex that is no region arg times; the number of lookups in the table of
 *       named regions that took (0: the filter in tt_mutex_is_region kept them all away).
 * op 2: how many stops were taken at the return from a libc call; op 3: how often a thread answered "busy".
 * op 4: loads and unloads a host library with the plain dlopen, and spends arg * 2000 loop rounds inside a
 *       dl_iterate_phdr callback (Titania code under the dynamic linker's write lock); 1, 0: no library.
 * op 5: the same without the spin: returns (1) only once the dynamic linker's locks are free.
 * op 10: sends known values through the return trampoline as a libc function's result, with the stop taken; the
 *       registers that did not arrive: 1 rax, 2 rdx, 4 xmm0, 8 xmm1, 16 st(0), 32 st(1) (i386: eax, edx, xmm0, st(0),
 *       st(1)); -2 on a thread that was never suspended.
 * op 11-14: the calling thread spends arg ms inside libc: 11 in strtod (not in the table of functions whose return
 *       is a place to stop); the number of wrong results. 12 in memset, with the slot of an earlier trampoline left
 *       behind in memory that is gone; 0. 13 in memset on the signal stack, with a trampoline in place on the thread's
 *       stack; 1 when that one's state was lost, else 0. 14 in a memset that was entered by a jump, its return
 *       address pushed by hand (no call instruction in front of it); 0.
 * op 15: the size of that table.
 * op 16: from now on the end of the process stalls after the CRT streams were flushed (a registry save that never
 *       finishes): the watchdog ends it.
 * op 17: the flush of the CRT streams as exit() does it (arg 0) or as TerminateProcess, _exit and abort do (arg 1); 0.
 * op 20: the next thread that starts sleeps arg ms right after publishing its thread id (the window in which a
 *       SuspendThread signal must already find it bound); 0.
 * op 21: the next CreateThread sleeps arg ms after listing the new thread, before starting it; 0.
 * op 22: the next CreateThread's host thread fails to start (as with EAGAIN) and it waits arg ms before cleaning up; 0.
 * op 30: a broker thread call (suspend, then resume) on the main thread of process arg: 0 or the Win32 error.
 * op 50: sleeps arg ms with xmm6-15 overwritten (x64: in host code, saved by this function's prologue as any ms_abi
 *       export that calls SysV code does); 0x5A5A5A5A00000000 | arg, a 64-bit result (i386: in edx:eax). */
extern "C" unsigned tt_susp_ret_probe(void);
extern "C" void tt_susp_ret_plant(uintptr_t ra) { susp_ret_addr = ra; susp_ret_probing = true; }
extern "C" void tt_susp_ret_planted(void) { susp_ret_probing = false; }
extern "C" void *tt_susp_test_jmp(void *d, int c, size_t n, void *(*fn)(void *, int, size_t));
extern "C" void tt_susp_test_on_stack(void (*fn)(void *), void *arg, uintptr_t sp);
#ifdef __x86_64__
__asm__(".pushsection .text\n.type tt_susp_ret_probe,@function\ntt_susp_ret_probe:\n"
        "    pushq %rbx\n"
        "    leaq 1f(%rip), %rdi\n    call tt_susp_ret_plant\n"
        "    movabsq $0x1111111122222222, %rax\n    movabsq $0x3333333344444444, %rdx\n"
        "    movq %rax, %xmm0\n    punpcklqdq %xmm0, %xmm0\n    movq %rdx, %xmm1\n    punpcklqdq %xmm1, %xmm1\n"
        "    fldpi\n    fld1\n"
        "    jmp tt_susp_ret_tramp\n"            /* as the libc function's ret would arrive there */
        "1:  xorl %ebx, %ebx\n"
        "    movabsq $0x1111111122222222, %rcx\n    cmpq %rcx, %rax\n    je 2f\n    orl $1, %ebx\n"
        "2:  movq %xmm0, %rsi\n    movhlps %xmm0, %xmm2\n    movq %xmm2, %rdi\n    cmpq %rcx, %rsi\n    jne 3f\n    cmpq %rcx, %rdi\n    je 4f\n"
        "3:  orl $4, %ebx\n"
        "4:  movabsq $0x3333333344444444, %rcx\n    cmpq %rcx, %rdx\n    je 5f\n    orl $2, %ebx\n"
        "5:  movq %xmm1, %rsi\n    movhlps %xmm1, %xmm2\n    movq %xmm2, %rdi\n    cmpq %rcx, %rsi\n    jne 6f\n    cmpq %rcx, %rdi\n    je 7f\n"
        "6:  orl $8, %ebx\n"
        "7:  fld1\n    fucomip %st(1), %st\n    fstp %st(0)\n    jp 8f\n    je 9f\n"
        "8:  orl $16, %ebx\n"
        "9:  fldpi\n    fucomip %st(1), %st\n    fstp %st(0)\n    jp 10f\n    je 11f\n"
        "10: orl $32, %ebx\n"
        "11: call tt_susp_ret_planted\n    movl %ebx, %eax\n    popq %rbx\n    ret\n"
        ".size tt_susp_ret_probe,.-tt_susp_ret_probe\n"
        ".type tt_susp_test_jmp,@function\ntt_susp_test_jmp:\n"
        "    subq $8, %rsp\n    leaq 1f(%rip), %rax\n    pushq %rax\n    jmp *%rcx\n"
        "1:  addq $8, %rsp\n    ret\n.size tt_susp_test_jmp,.-tt_susp_test_jmp\n"
        ".type tt_susp_test_on_stack,@function\ntt_susp_test_on_stack:\n"
        "    pushq %rbp\n    movq %rsp, %rbp\n    movq %rdx, %rsp\n    movq %rdi, %rax\n    movq %rsi, %rdi\n    call *%rax\n"
        "    movq %rbp, %rsp\n    popq %rbp\n    ret\n.size tt_susp_test_on_stack,.-tt_susp_test_on_stack\n.popsection\n");
#else
__asm__(".pushsection .text\n.type tt_susp_ret_probe,@function\ntt_susp_ret_probe:\n"
        "    pushl %ebx\n    subl $8, %esp\n"
        "    call 0f\n0:  popl %eax\n    addl $(1f-0b), %eax\n    subl $12, %esp\n    pushl %eax\n    call tt_susp_ret_plant\n    addl $16, %esp\n"
        "    movl $0x11112222, %eax\n    movl $0x33334444, %edx\n    movd %eax, %xmm0\n"
        "    fldpi\n    fld1\n"
        "    jmp tt_susp_ret_tramp\n"
        "1:  xorl %ebx, %ebx\n"
        "    cmpl $0x11112222, %eax\n    je 2f\n    orl $1, %ebx\n"
        "2:  cmpl $0x33334444, %edx\n    je 3f\n    orl $2, %ebx\n"
        "3:  movd %xmm0, %ecx\n    cmpl $0x11112222, %ecx\n    je 4f\n    orl $4, %ebx\n"
        "4:  fld1\n    fucomip %st(1), %st\n    fstp %st(0)\n    jp 5f\n    je 6f\n"
        "5:  orl $16, %ebx\n"
        "6:  fldpi\n    fucomip %st(1), %st\n    fstp %st(0)\n    jp 7f\n    je 8f\n"
        "7:  orl $32, %ebx\n"
        "8:  call tt_susp_ret_planted\n    movl %ebx, %eax\n    addl $8, %esp\n    popl %ebx\n    ret\n"
        ".size tt_susp_ret_probe,.-tt_susp_ret_probe\n"
        ".type tt_susp_test_jmp,@function\ntt_susp_test_jmp:\n"
        "    pushl 12(%esp)\n    pushl 12(%esp)\n    pushl 12(%esp)\n    movl 28(%esp), %ecx\n"
        "    call 2f\n2:  addl $(1f-2b), (%esp)\n    jmp *%ecx\n"
        "1:  addl $12, %esp\n    ret\n.size tt_susp_test_jmp,.-tt_susp_test_jmp\n"
        ".type tt_susp_test_on_stack,@function\ntt_susp_test_on_stack:\n"
        "    pushl %ebp\n    movl %esp, %ebp\n    movl 8(%ebp), %eax\n    movl 12(%ebp), %ecx\n    movl 16(%ebp), %esp\n"
        "    subl $12, %esp\n    pushl %ecx\n    call *%eax\n"
        "    movl %ebp, %esp\n    popl %ebp\n    ret\n.size tt_susp_test_on_stack,.-tt_susp_test_on_stack\n.popsection\n");
#endif
static uint64_t susp_test_until;
static size_t susp_test_len;
static void *(*volatile susp_test_fn)(void *, int, size_t) = memset;   /* libc's, not the compiler's inline one */
static void susp_test_memset(void *buf)
{
    while (tt_monotonic_100ns() < susp_test_until) susp_test_fn(buf, 0x5A, susp_test_len);
}
static LONG susp_test_spin(int op, DWORD ms)
{
    uint64_t until = tt_monotonic_100ns() + (uint64_t)ms * 10000;
    LONG r = 0;
    if (op == 11) {
        static const char num[] = "1234.5";
        while (tt_monotonic_100ns() < until)
            for (int i = 0; i < 64; i++) if (strtod(num, NULL) != 1234.5) r++;
        return r;
    }
    /* (no allocation: the allocator's functions are stopped at their return, which op 14's caller counts) */
    static uint8_t buf[4u << 20];
    susp_test_until = until;
    /* 12: long calls, the thread is met only through the trampoline; 13, 14: short ones, it is met between them too */
    susp_test_len = op == 12 ? sizeof buf : 65536;
    if (op == 12) {
        susp_ret_addr = 0x1234; susp_ret_slot = (uintptr_t *)~(uintptr_t)0xFFF;   /* above every stack, not mapped */
        susp_test_memset(buf);
        if (susp_ret_addr == 0x1234) { susp_ret_addr = 0; susp_ret_slot = NULL; }
    } else if (op == 13) {
        stack_t ss = {};
        uintptr_t fake = (uintptr_t)tt_susp_ret_tramp;   /* what a slot with a trampoline in place holds */
        if (sigaltstack(NULL, &ss) || !ss.ss_size) r = -1;
        else {
            susp_ret_addr = 0x1234; susp_ret_slot = &fake;
            tt_susp_test_on_stack(susp_test_memset, buf, ((uintptr_t)ss.ss_sp + ss.ss_size - 256) & ~(uintptr_t)15);
            r = !(susp_ret_addr == 0x1234 && susp_ret_slot == &fake);
            susp_ret_addr = 0; susp_ret_slot = NULL;
        }
    } else {
        while (tt_monotonic_100ns() < until)
            if (tt_susp_test_jmp(buf, 0x5A, susp_test_len, susp_test_fn) != buf) r++;
    }
    return r;
}
/* ops 4/5: a host library loaded with the plain dlopen (as host libraries do), and work under the dynamic linker's
 * lock with the PC outside libc and ld.so (as a constructor of the loaded library runs) */
static const char *dl_test_lib(void) { return "libanl.so.1"; }
static int dl_test_spin(struct dl_phdr_info *, size_t, void *arg)
{
    for (DWORD k = 0, n = *(DWORD *)arg * 2000; k < n; k++) __asm__ volatile("" ::: "memory");
    return 1;
}
static WINAPI LONGLONG tt_TitaniaRegionTest(int op, DWORD arg)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return -1;
    if (op == 50) {
#ifdef __x86_64__
        __asm__ volatile("pcmpeqd %%xmm6,%%xmm6\n    pcmpeqd %%xmm7,%%xmm7\n    pcmpeqd %%xmm8,%%xmm8\n    pcmpeqd %%xmm9,%%xmm9\n"
                         "    pcmpeqd %%xmm10,%%xmm10\n    pcmpeqd %%xmm11,%%xmm11\n    pcmpeqd %%xmm12,%%xmm12\n"
                         "    pcmpeqd %%xmm13,%%xmm13\n    pcmpeqd %%xmm14,%%xmm14\n    pcmpeqd %%xmm15,%%xmm15\n"
                         ::: "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
#endif
        struct timespec ts = { (time_t)(arg / 1000), (long)(arg % 1000) * 1000000 };
        while (nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
        return (LONGLONG)(0x5A5A5A5A00000000ull | arg);
    }
    if (op == 0) {
        tt_nosuspend_enter();
        struct timespec ts = { (time_t)(arg / 1000), (long)(arg % 1000) * 1000000 };
        while (nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
        tt_nosuspend_leave();
        return tt_nosuspend;   /* 0: the region count came back to where it was */
    }
    if (op == 1) {
        static pthread_mutex_t pool[64];
        static pthread_mutex_t pool_lock = PTHREAD_MUTEX_INITIALIZER;
        pthread_mutex_t *m = NULL;
        for (auto &c : pool) if (!(tt_region_filter >> tt_region_bit(&c) & 1)) { m = &c; break; }
        if (!m) return -1;
        pthread_mutex_lock(&pool_lock);
        if ((m->__data.__kind & 127) != PTHREAD_MUTEX_RECURSIVE_NP) {
            pthread_mutexattr_t at; pthread_mutexattr_init(&at); pthread_mutexattr_settype(&at, PTHREAD_MUTEX_RECURSIVE);
            pthread_mutex_init(m, &at); pthread_mutexattr_destroy(&at);
        }
        pthread_mutex_unlock(&pool_lock);
        unsigned before = region_scans;
        for (DWORD k = 0; k < arg; k++) { pthread_mutex_lock(m); pthread_mutex_lock(m); pthread_mutex_unlock(m); pthread_mutex_unlock(m); }
        return (LONG)(region_scans - before);
    }
    if (op == 4 || op == 5) {
        void *h = (dlopen)(dl_test_lib(), RTLD_NOW | RTLD_LOCAL);   /* (not the region wrapper) */
        if (!h) return 0;
        DWORD spin = op == 4 ? arg : 0;
        dl_iterate_phdr(dl_test_spin, &spin);   /* its callback runs under ld.so's write lock */
        (dlclose)(h);
        return 1;
    }
    if (op == 2) return (LONG)__atomic_load_n(&susp_ret_stops, __ATOMIC_RELAXED);
    if (op == 3) return (LONG)__atomic_load_n(&susp_busy_answers, __ATOMIC_RELAXED);
    if (op == 10) return tt_current()->susp_ctx ? (LONG)tt_susp_ret_probe() : -2;   /* (a stop needs the thread's context buffer) */
    if (op >= 11 && op <= 14) return susp_test_spin(op, arg);
    if (op == 15) return nret_adm;
    if (op == 16) { extern void tt_exit_stall_for_test(void); tt_exit_stall_for_test(); return 0; }
    if (op == 17 && arg <= 1) { extern void tt_crt_flush_all_exit(int mode); tt_crt_flush_all_exit((int)arg); return 0; }
    if (op == 20) { __atomic_store_n(&bind_delay_ms, (int)(arg > 5000 ? 5000 : arg), __ATOMIC_RELEASE); return 0; }
    if (op == 21) { __atomic_store_n(&create_delay_ms, (int)(arg > 5000 ? 5000 : arg), __ATOMIC_RELEASE); return 0; }
    /* op 30: a broker thread call on the main thread of process arg (suspend, then resume): 0 or the Win32 error */
    if (op == 30) {
        DWORD out = 0, e = tt_hbroker_thread_op((pid_t)arg, TT_MT_SUSPEND, 0, NULL, &out);
        if (!e) tt_hbroker_thread_op((pid_t)arg, TT_MT_RESUME, 0, NULL, &out);
        return (LONG)e;
    }
    if (op == 22) { __atomic_store_n(&create_fail_ms, (int)(arg > 5000 ? 5000 : arg ? arg : -1), __ATOMIC_RELEASE); return 0; }
#ifdef __x86_64__
    /* ops 40-42, direct system calls (syscall.cpp, tests/syscall.c). 40: a host thread started with every signal
     * blocked gets a TEB (as a GL/Vulkan debug callback's thread does), then makes system calls outside libc (an
     * inline one, ld.so's in a dlopen): 1 if it lived. 41: arg ms of host system calls outside libc (each one
     * repeated by tt_sud_host_entry). 42: the low 32 bits of tt_sud_host_entry's address. 43: the calling thread's
     * tt_sud_resume slots in use. 44: see below. */
    if (op == 40) {
        pthread_t th; sigset_t all, old; sigfillset(&all);
        pthread_sigmask(SIG_SETMASK, &all, &old);
        int ok = pthread_create(&th, NULL, [](void *) -> void * {
            tt_ensure_thread();
            long r;
            __asm__ volatile("syscall" : "=a"(r) : "a"((long)SYS_getpid) : "rcx", "r11", "memory");
            void *h = (dlopen)(dl_test_lib(), RTLD_NOW | RTLD_LOCAL);
            if (h) (dlclose)(h);
            return (void *)(uintptr_t)(r == getpid() && h);
        }, NULL);
        pthread_sigmask(SIG_SETMASK, &old, NULL);
        void *res = NULL;
        if (ok || pthread_join(th, &res)) return -1;
        return (LONG)(uintptr_t)res;
    }
    if (op == 41) {
        LONG n = 0;
        for (uint64_t end = tt_monotonic_100ns() + (uint64_t)arg * 10000; tt_monotonic_100ns() < end; n++)
            for (int k = 0; k < 64; k++) { long r; __asm__ volatile("syscall" : "=a"(r) : "a"((long)SYS_getppid) : "rcx", "r11", "memory"); }
        return n;
    }
    if (op == 42) { extern char tt_sud_host_entry[]; return (LONG)(uint32_t)(uintptr_t)tt_sud_host_entry; }
    if (op == 43) { extern long tt_syscall_resume_depth(void); return (LONG)tt_syscall_resume_depth(); }   /* resume slots in use */
    if (op == 44) { extern uintptr_t tt_syscall_host_syscall_pc(void); return (LONG)(uint32_t)(tt_syscall_host_syscall_pc() >> (arg ? 32 : 0)); }   /* the host entry's syscall (arg 0 low, 1 high half) */
    if (op == 44) {   /* stops in the host entry answer "busy" and fault under tt_unwind_guard (arg 1) or not (0): the faults so far */
        __atomic_store_n(&guard_fault_test, arg ? 1 : 0, __ATOMIC_RELAXED);
        return __atomic_load_n(&guard_faults, __ATOMIC_RELAXED);
    }
#endif
    if (op == 43) {   /* context_merge: one XMM register changed, every other register keeps its live value */
        static CONTEXT now, set, shown, live;
        memset(&shown, 0x11, sizeof shown); memset(&live, 0x22, sizeof live);
        set = shown; now = live;
#ifdef __x86_64__
        memset(&set.FltSave.XmmRegisters[3], 0x33, 16);
        context_merge(&now, &set, &shown);
        CONTEXT want = live; memset(&want.FltSave.XmmRegisters[3], 0x33, 16);
#else
        memset(set.ExtendedRegisters + 160 + 3 * 16, 0x33, 16);
        context_merge(&now, &set, &shown);
        CONTEXT want = live; memset(want.ExtendedRegisters + 160 + 3 * 16, 0x33, 16);
#endif
        return memcmp(&now, &want, sizeof now) ? 1 : 0;
    }
    return -1;
}
static WINAPI BOOL tt_GetThreadPriorityBoost(HANDLE h, BOOL *disabled)
{
    if (!thread_from_handle_ok(h) || !disabled) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *disabled = FALSE;
    return TRUE;
}
/* GetThreadContext/SetThreadContext for another thread: its saved registers while suspended
 * (a running thread is stopped for the copy, as the registers would be stale anyway) */
/* another thread's context: 0 or a Win32 error (no TEB needed: the handle broker does this for the parent on our
 * main thread) */
static DWORD thread_context_regs(tt_thread *t, CONTEXT *c, bool set);
/* ... and its debug registers (CONTEXT_DEBUG_REGISTERS: Dr0-3/Dr7 are its hardware breakpoints, debugapi.cpp) */
static DWORD thread_context(tt_thread *t, CONTEXT *c, bool set)
{
    DWORD err = thread_context_regs(t, c, set);
    if (!err && (c->ContextFlags & (CONTEXT_ARCH | 0x10)) == (CONTEXT_ARCH | 0x10)) { if (set) tt_dr_set(t, c); else tt_dr_get(t, c); }
    return err;
}
static DWORD thread_context_regs(tt_thread *t, CONTEXT *c, bool set)
{
    bool temp = false;
    /* stopped at a debug event: the context of the event (the exception's; what a debugger changes there is where the
     * thread goes on), not the registers of the wait it sits in */
    if (__atomic_load_n(&t->dbg_ctx, __ATOMIC_ACQUIRE) && tt_dbg_thread_context(t, c, set)) return 0;
    /* Created suspended and not started yet: its initial context, which a SetThreadContext changes for the start
     * (thread_trampoline). (Bug: both calls failed with ERROR_NOT_SUPPORTED; before that, with a SuspendThread
     * on top, they waited 250 ms and read a context that was never allocated.) */
    if (t->suspended || t->dbg_gate) {   /* (dbg_gate: held before its start by a debugger's freeze, freeze_gate) */
        tt_thread_id(t);   /* it has bound: its stack is known */
        pthread_mutex_lock(&suspend_lock);
        bool unstarted = !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) &&
                         ((t->suspended && __atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE) == START_SUSPENDED) || t->dbg_gate);
        if (unstarted) {
            CONTEXT init, *s = t->init_ctx;
            if (!s) { initial_context(t, &init); s = &init; }
            DWORD f = c->ContextFlags;
            extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
            /* only the parts asked for. (Bug: the whole context was copied whatever ContextFlags said.) */
            if (!set) { tt_context_copy(c, s, f & ~(DWORD)0x40 /* no XSTATE part in it */); c->ContextFlags = f; }
            else if (!t->init_ctx && !(t->init_ctx = (CONTEXT *)aligned_alloc(16, (sizeof(CONTEXT) + 15) & ~(size_t)15))) unstarted = false;
            else {
                if (s == &init) *t->init_ctx = init;
                DWORD all = t->init_ctx->ContextFlags;
                tt_context_copy(t->init_ctx, c, f);
                t->init_ctx->ContextFlags = all;
            }
        }
        pthread_mutex_unlock(&suspend_lock);
        if (unstarted) return 0;
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return ERROR_ACCESS_DENIED;   /* terminated before it ran */
        if (t->suspended) return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (__atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) <= 0) {
        if (set || t->suspended) return ERROR_NOT_SUPPORTED;   /* not started, or not suspended */
        if (t->finished) return ERROR_ACCESS_DENIED;
        DWORD err = 0;
        if (suspend_thread(t, false, &err) == (DWORD)-1) return err;
        temp = true;
    }
    /* Created suspended and not started yet: it has no registers of its own so far. (Bug: with a SuspendThread
     * on top of CREATE_SUSPENDED the call waited 250 ms and then read a context that was never allocated.) */
    if (t->suspended || !t->susp_ctx) return ERROR_NOT_SUPPORTED;
    /* A suspended thread that has not stopped yet (it saw the request inside a no-suspend region, susp_in 2 or
     * 4): wait for the stop, as Windows' GetThreadContext waits for the thread to leave the kernel. If it stays
     * in there (250 ms), Get returns what it was doing when the request arrived and Set is applied when it
     * stops. Bug: SetThreadContext failed with ERROR_NOT_SUPPORTED for such a thread. */
    for (uint64_t start = tt_monotonic_100ns(); !t->susp_slow && __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) != 1 && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE); ) {
        if (tt_monotonic_100ns() - start > 2500000) { t->susp_slow = true; break; }   /* later calls on this suspension do not wait again */
        struct timespec nap = { 0, 50000 };
        nanosleep(&nap, NULL);
    }
    /* (the program's buffer is copied outside the lock: a fault there must not leave it held. In a region: the handler
     * of a thread that stops now waits for the copy, and its holder is not stopped meanwhile.) */
    DWORD f = c->ContextFlags;
    CONTEXT mine;
    if (set) memcpy(&mine, c, sizeof mine);   /* (memcpy: the program's may be less aligned) */
    DWORD err = 0;
    tt_nosuspend_enter();
    susp_ctx_lock(t);
    if (!set) { mine = *t->susp_ctx; if (t->susp_rgn) t->susp_seen = true; }
    else {
        CONTEXT *s = t->susp_ctx;
        extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
        DWORD had = t->susp_dirty ? s->ContextFlags : 0;
        bool resv = t->susp_pe && !t->susp_pe_pend && !t->susp_pe_resv && t->susp_shown;
        CONTEXT keep;
        if (resv) memcpy(&keep, s, sizeof keep);
        tt_context_copy(s, &mine, f);
        /* (bug: a second call with other flags replaced the first one's, whose registers were then not applied) */
        s->ContextFlags = had | f;
        /* applies on the return to the program: a record for it now, or the Set fails (more than PE_RECS pending) */
        if (resv && pe_changed(s, t->susp_shown) && !pe_reserve(t)) { memcpy(s, &keep, sizeof keep); err = ERROR_NO_SYSTEM_RESOURCES; }
        else t->susp_dirty = true;
    }
    susp_ctx_unlock(t);
    tt_nosuspend_leave();
    if (!set) { memcpy(c, &mine, sizeof mine); c->ContextFlags = f; }
    if (temp) resume_thread(t);
    return err;
}
BOOL tt_thread_context(HANDLE h, CONTEXT *c, bool set)
{
    tt::Ref href; tt_thread *t = thread_from_handle(h, href);
    if (!t && href && tt_thread_obj_remote(href.get()) && c) {   /* a child's primary thread, another process's */
        if (!tt_process_access_ok(h, set ? 0x10 : 0x8 /* THREAD_SET/GET_CONTEXT */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
        return tt_rthread_context(href.get(), c, set);
    }
    if (!t || !c) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (t == tt_current()) {
        /* only its debug registers (hardware breakpoints on itself, as anti-tamper and hooking code sets them) */
        DWORD f = c->ContextFlags & ~(DWORD)CONTEXT_ARCH;
        if (set && f == 0x10) { tt_dr_set(t, c); return TRUE; }
        tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE;   /* the rest of the current thread is handled by the caller */
    }
    DWORD err = thread_context(t, c, set);
    if (err) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}

/* The main thread may end before the others (Windows): it detaches like any thread and stays parked;
 * the process ends with the last thread */
static void __attribute__((noreturn)) main_thread_exit(tt_thread *t, DWORD code)
{
    drop_live(t, code);
    tt_fls_thread_exit(t);
    tt_thread_attach_all(t, 3 /* DLL_THREAD_DETACH */);
    if (tt_dbg_on) tt_dbg_thread_exit(t, code);
    { extern void tt_user_thread_exit(tt_thread *); tt_user_thread_exit(t); }   /* user32: message queue, raw input scratch */
    thread_list_remove(t);
    tt_thread_finished(t);
    tt_spawn_main_ended(code);   /* the parent's handle of it */
    for (;;) pause();   /* main() joins this pthread: it never returns */
}
static WINAPI void __attribute__((noreturn)) tt_ExitThread(DWORD code)
{
    tt_thread *t = tt_current();
    t->exit_code = code;
    tt_nosuspend = tt_ns_blocked = 0;   /* called from the program: also from a callback made inside a no-suspend region, which ends here */
    if (t->sock_pins || t->sock_waiters) tt_sock_thread_gone(t);   /* from an APC or hook inside a Winsock call: no destructor runs */
    if (t->sio & 3) tt_sio_drop(t);   /* the same for a synchronous I/O wait's mark (tt::SyncIo) */
    if (t->exit_jmp) tt_real_siglongjmp(*(sigjmp_buf *)t->exit_jmp, 1);
    if (t == main_thread) main_thread_exit(t, code);
    tt_exit_process((int)code);   /* a host thread that was given a TEB */
}
/* Worker threads of a DLL end with this (VKD3D-Proton does): it must never return */
static WINAPI void __attribute__((noreturn)) tt_FreeLibraryAndExitThread(HMODULE h, DWORD code)
{
    tt_free_library(h);
    tt_ExitThread(code);
}

static WINAPI BOOL tt_GetExitCodeThread(HANDLE h, DWORD *code)
{
    if (h == (HANDLE)(LONG_PTR)-2) { *code = STILL_ACTIVE; return TRUE; }
    tt::Ref o = tt::handle(h, TT_OBJ_THREAD);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (tt_thread_obj_remote(o.get())) { DWORD c; *code = tt_rthread_ended(o.get(), &c) ? c : STILL_ACTIVE; return TRUE; }
    *code = o->u.thread.t->finished ? o->u.thread.t->exit_code : STILL_ACTIVE;
    return TRUE;
}

static WINAPI DWORD tt_GetThreadId(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-2) return (DWORD)tt_current()->tid;
    tt::Ref o = tt::handle(h, TT_OBJ_THREAD);
    if (!o) return 0;
    if (tt_thread_obj_remote(o.get())) return tt_rthread_tid(o.get());   /* a child's primary thread */
    return tt_thread_id(o->u.thread.t);   /* bug: 0 for a thread that had not started running yet */
}
static WINAPI DWORD tt_GetCurrentThreadId(void) { return (DWORD)*(ULONG_PTR *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR)); }
static WINAPI DWORD tt_GetCurrentProcessId(void) { return (DWORD)getpid(); }
static WINAPI HANDLE tt_GetCurrentThread(void) { return (HANDLE)(LONG_PTR)-2; }
static WINAPI HANDLE tt_GetCurrentProcess(void) { return (HANDLE)(LONG_PTR)-1; }
static WINAPI void *tt_NtCurrentTeb(void) { return tt_teb(); }
static WINAPI DWORD tt_GetProcessId(HANDLE h)
{
    extern DWORD tt_spawn_pid(HANDLE h);
    if (h == (HANDLE)(LONG_PTR)-1) return (DWORD)getpid();
    DWORD pid = tt_spawn_pid(h);
    if (!pid) tt_set_last_error(ERROR_INVALID_HANDLE);
    return pid;
}
/* ---- priorities and affinity: kept as Windows reports them and applied to the Linux thread as far as the
 * system allows (lowering always works; raising needs CAP_SYS_NICE or RLIMIT_NICE, otherwise the value is
 * only recorded, as a non-elevated Windows process would see a clamp) */
static DWORD prio_class = 0x20;                 /* NORMAL_PRIORITY_CLASS */
static bool proc_background;
static DWORD_PTR proc_affinity;                 /* 0: every CPU */
/* the CPUs Windows reports: fixed at the first query (tt_ncpus follows the current affinity, which we change) */
static DWORD_PTR system_mask(void)
{
    static DWORD_PTR m;
    if (!__atomic_load_n(&m, __ATOMIC_ACQUIRE)) {
        int n = tt_ncpus();
        __atomic_store_n(&m, n >= (int)(8 * sizeof(DWORD_PTR)) ? ~(DWORD_PTR)0 : (((DWORD_PTR)1 << n) - 1), __ATOMIC_RELEASE);
    }
    return m;
}
static DWORD_PTR process_mask(void) { return proc_affinity ? proc_affinity : system_mask(); }
static int class_nice(DWORD c)
{
    switch (c) { case 0x40: return 10; case 0x4000: return 5; case 0x8000: return -5; case 0x80: return -10; case 0x100: return -15; default: return 0; }
}
static int thread_nice(const tt_thread *t)
{
    if (t->background || proc_background) return 19;
    if (t->priority == -15) return 19;                                        /* THREAD_PRIORITY_IDLE */
    if (t->priority == 15) return -15;                                        /* THREAD_PRIORITY_TIME_CRITICAL */
    int n = class_nice(prio_class) - 2 * t->priority;
    return n < -20 ? -20 : n > 19 ? 19 : n;
}
/* CPU sets (SetProcessDefaultCpuSets as logical indexes, 0: none; ntdll_sysinfo.cpp) are soft: they narrow the
 * hard affinity (thread mask within the process mask) but never widen it, and when they share no CPU with it
 * the hard affinity wins, as on Windows */
uint64_t tt_proc_cpu_sets;
static void apply_thread(tt_thread *t)
{
    pid_t tid = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
    if (!tid) return;                                                         /* applied when it starts (thread_trampoline) */
    setpriority(PRIO_PROCESS, (id_t)tid, thread_nice(t));
    tt_kuser_follow_nice(tid);                                                /* the KUSER updater must not fall behind it */
    /* the Linux affinity is Titania's only while a Windows mask or CPU set narrows the thread: otherwise it is
     * left alone (taskset, gamemode pinning), and a thread Titania pinned goes back to the whole startup set
     * (including CPUs beyond the 64 / 32 a processor group shows), not to the CPUs the mask can name */
    uint64_t sys = system_mask();
    uint64_t m = t->affinity ? t->affinity & process_mask() : process_mask();
    uint64_t soft = __atomic_load_n(&t->cpu_sets, __ATOMIC_RELAXED);
    if (!soft) soft = __atomic_load_n(&tt_proc_cpu_sets, __ATOMIC_RELAXED);
    if (m & soft) m &= soft;
    if (m && m != sys) {
        cpu_set_t set; CPU_ZERO(&set);
        for (unsigned i = 0; i < 64; i++)
            if (m >> i & 1) { int c = tt_topo_cpu_id((int)i); if (c >= 0 && c < CPU_SETSIZE) CPU_SET(c, &set); }
        if (CPU_COUNT(&set) && !sched_setaffinity(tid, sizeof set, &set)) __atomic_store_n(&t->affinity_applied, true, __ATOMIC_RELAXED);
    } else if (__atomic_load_n(&t->affinity_applied, __ATOMIC_RELAXED)) {
        extern const cpu_set_t *tt_startup_affinity(void);
        if (const cpu_set_t *all = tt_startup_affinity()) sched_setaffinity(tid, sizeof *all, all);
        __atomic_store_n(&t->affinity_applied, false, __ATOMIC_RELAXED);
    }
}
void tt_thread_apply_affinity(tt_thread *t) { apply_thread(t); }
/* The process affinity mask covers every thread of the process: the Linux threads that are not Windows threads
 * as well (the process's original thread, which waits in main() and is what `taskset -p <pid>` and
 * /proc/<pid>/status show; Titania's service threads; threads of host libraries). Bug: SetProcessAffinityMask
 * reached only the Windows threads; the original thread and everything host code ran stayed on all CPUs.
 * Called with tt_threads_lock held (the listed threads are skipped: apply_thread did them, with their own masks). */
/* A host thread that pinned itself (a driver's worker policy) keeps its own set: only threads still on the
 * startup set, or on the set Titania gave them last, are moved. */
static bool host_affinity_applied;
static cpu_set_t host_set;   /* what apply_host_threads set last */
static void apply_host_threads(void)
{
    extern const cpu_set_t *tt_startup_affinity(void);
    const cpu_set_t *startup = tt_startup_affinity();
    uint64_t m = process_mask();
    cpu_set_t set; const cpu_set_t *use;
    bool had = host_affinity_applied;
    cpu_set_t last = host_set;
    if (m != system_mask()) {
        CPU_ZERO(&set);
        for (unsigned i = 0; i < 64; i++)
            if (m >> i & 1) { int c = tt_topo_cpu_id((int)i); if (c >= 0 && c < CPU_SETSIZE) CPU_SET(c, &set); }
        if (!CPU_COUNT(&set)) return;
        use = &set; host_affinity_applied = true; host_set = set;
    } else {   /* back to every CPU: the startup set, if Titania narrowed it before */
        if (!had || !(use = startup)) return;
        host_affinity_applied = false;
    }
    DIR *d = opendir("/proc/self/task");
    if (!d) { sched_setaffinity(getpid(), sizeof *use, use); return; }   /* at least the original thread */
    while (struct dirent *e = readdir(d)) {
        pid_t tid = (pid_t)atoi(e->d_name);
        if (tid <= 0) continue;
        bool windows = false;
        for (tt_thread *t = tt_threads; t && !windows; t = t->next) windows = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) == tid;
        if (windows) continue;
        cpu_set_t cur;
        if (sched_getaffinity(tid, sizeof cur, &cur)) continue;
        bool ours = (had && CPU_EQUAL(&cur, &last)) || (startup && CPU_EQUAL(&cur, startup));
        if (ours) sched_setaffinity(tid, sizeof *use, use);
    }
    closedir(d);
}
static tt_thread *thread_of(HANDLE h, tt::Ref &ref) { return thread_from_handle(h, ref); }
static bool thread_of_ok(HANDLE h) { return thread_from_handle_ok(h); }
static bool is_current_process(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1) return true;
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    return o && ((DWORD (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "GetProcessId"))(h) == (DWORD)getpid();
}
static void apply_pending(tt_thread *t) { if (t->priority || t->affinity || t->cpu_sets || t->affinity_applied || t->background || prio_class != 0x20 || proc_affinity || proc_background || tt_proc_cpu_sets) apply_thread(t); }
static WINAPI BOOL tt_SetThreadPriority(HANDLE h, int p)
{
    tt::Ref href; tt_thread *t = thread_of(h, href);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (p == 0x10000 || p == 0x20000) {                                       /* THREAD_MODE_BACKGROUND_BEGIN/END: the current thread only */
        if (t != tt_current()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        bool begin = p == 0x10000;
        if (t->background == begin) { tt_set_last_error(begin ? 400 /* THREAD_MODE_ALREADY_BACKGROUND */ : 401 /* THREAD_MODE_NOT_BACKGROUND */); return FALSE; }
        t->background = begin;
        apply_thread(t);
        return TRUE;
    }
    if (!(p == -15 || p == 15 || (p >= -2 && p <= 2))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    t->priority = p;
    apply_thread(t);
    return TRUE;
}
static WINAPI int tt_GetThreadPriority(HANDLE h)
{
    tt::Ref href; tt_thread *t = thread_of(h, href);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0x7FFFFFFF; /* THREAD_PRIORITY_ERROR_RETURN */ }
    return t->priority;
}
static WINAPI BOOL tt_SetThreadPriorityBoost(HANDLE h, BOOL b) { (void)b; if (!thread_of_ok(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; } return TRUE; }
static WINAPI BOOL tt_SetPriorityClass(HANDLE h, DWORD c)
{
    if (!is_current_process(h)) {
        tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
        if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        DWORD pid = ((DWORD (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "GetProcessId"))(h);
        if (pid) setpriority(PRIO_PROCESS, (id_t)pid, class_nice(c));      /* another process: its main thread */
        return TRUE;
    }
    if (c == 0x100000 || c == 0x200000) {                                    /* PROCESS_MODE_BACKGROUND_BEGIN/END */
        bool begin = c == 0x100000;
        if (proc_background == begin) { tt_set_last_error(begin ? 402 /* PROCESS_MODE_ALREADY_BACKGROUND */ : 403 /* PROCESS_MODE_NOT_BACKGROUND */); return FALSE; }
        proc_background = begin;
    } else if (c == 0x40 || c == 0x4000 || c == 0x20 || c == 0x8000 || c == 0x80 || c == 0x100) prio_class = c;
    else { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    pthread_mutex_lock(&tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) apply_thread(t);
    pthread_mutex_unlock(&tt_threads_lock);
    return TRUE;
}
static WINAPI DWORD tt_GetPriorityClass(HANDLE h)
{
    if (is_current_process(h)) return prio_class;
    if (!tt::handle(h, TT_OBJ_PROCESS)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    return 0x20;
}
static WINAPI DWORD_PTR tt_SetThreadAffinityMask(HANDLE h, DWORD_PTR m)
{
    tt::Ref href; tt_thread *t = thread_of(h, href);
    if (!t) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (!m || (m & ~process_mask())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    DWORD_PTR prev = t->affinity ? t->affinity : process_mask();
    t->affinity = m;
    apply_thread(t);
    return prev;
}
static WINAPI BOOL tt_SetProcessAffinityMask(HANDLE h, DWORD_PTR m)
{
    if (!is_current_process(h)) { tt_set_last_error(tt::handle(h, TT_OBJ_PROCESS) ? ERROR_ACCESS_DENIED : ERROR_INVALID_HANDLE); return FALSE; }
    if (!m || (m & ~system_mask())) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    proc_affinity = m;
    pthread_mutex_lock(&tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next) { if (t->affinity && !(t->affinity & m)) t->affinity = 0; apply_thread(t); }
    apply_host_threads();
    pthread_mutex_unlock(&tt_threads_lock);
    return TRUE;
}
static WINAPI BOOL tt_GetProcessAffinityMask(HANDLE h, DWORD_PTR *pm, DWORD_PTR *sm)
{
    if (!pm || !sm) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!is_current_process(h) && !tt::handle(h, TT_OBJ_PROCESS)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *sm = system_mask();
    *pm = is_current_process(h) ? process_mask() : *sm;
    return TRUE;
}
/* Windows yields only when another thread is ready to run (on this processor for SwitchToThread):
 * otherwise NtYieldExecution returns STATUS_NO_YIELD_PERFORMED and SwitchToThread FALSE.
 * sched_yield always returns 0. A yield that switched comes back after at least two context
 * switches and the other thread's run, a yield that found nobody after ~0.15 us, so the time it took
 * tells them apart (two vDSO clock reads, ~40 ns; counting context switches with getrusage was
 * exact but doubled the cost of the spin-yield loops runtimes like ConcRT run while idle). A yield
 * that was only delayed by an interrupt past the threshold reports TRUE, the harmless direction. */
bool tt_yield(void)
{
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    sched_yield();
    clock_gettime(CLOCK_MONOTONIC, &b);
    int64_t ns = (int64_t)(b.tv_sec - a.tv_sec) * 1000000000 + (b.tv_nsec - a.tv_nsec);
    return ns >= 1500;
}
static WINAPI BOOL tt_SwitchToThread(void) { return tt_yield(); }
static WINAPI DWORD tt_GetCurrentProcessorNumber(void) { int c = sched_getcpu(); return c < 0 ? 0 : (DWORD)c; }
/* descriptions are kept per thread (GetThreadDescription) and become the host thread name
 * (15 characters: what tools like top and gdb show) */
static pthread_mutex_t desc_lock = PTHREAD_MUTEX_INITIALIZER;
/* the thread a handle names, or the HRESULT_FROM_NT error Windows returns */
static tt_thread *desc_thread(HANDLE h, tt::Ref &o, LONG *hr)
{
    if (h == (HANDLE)(LONG_PTR)-2) return tt_current();
    o = tt::handle(h, 0);
    if (!o) { *hr = (LONG)0xD0000008; return NULL; }                                       /* STATUS_INVALID_HANDLE */
    if (o->type != TT_OBJ_THREAD) { *hr = (LONG)0xD0000024; return NULL; }                 /* STATUS_OBJECT_TYPE_MISMATCH */
    return o->u.thread.t;
}
/* a NULL description clears it (Windows) */
static WINAPI LONG tt_SetThreadDescription(HANDLE h, LPCWSTR d)
{
    tt::Ref o; LONG hr = 0;
    tt_thread *t = desc_thread(h, o, &hr);
    if (!t) return hr;
    static const WCHAR empty[1] = { 0 };
    if (!d) d = empty;
    size_t n = tt_wcslen(d);
    WCHAR *copy = (WCHAR *)malloc((n + 1) * 2);
    memcpy(copy, d, (n + 1) * 2);
    pthread_mutex_lock(&desc_lock);
    WCHAR *old = t->description; t->description = copy;
    pthread_mutex_unlock(&desc_lock);
    free(old);
    /* an ended thread keeps the name on its object only: glibc gives its pthread descriptor to new threads */
    if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
        char *s = tt_w2u(d, -1);
        if (strlen(s) > 15) s[15] = 0;
        pthread_setname_np(t->pthread, s);
        free(s);
    }
    return 0;
}
static WINAPI LONG tt_GetThreadDescription(HANDLE h, WCHAR **out)
{
    if (!out) return (LONG)0x80070057;   /* E_INVALIDARG */
    *out = NULL;
    tt::Ref o; LONG hr = 0;
    tt_thread *t = desc_thread(h, o, &hr);
    if (!t) return hr;
    pthread_mutex_lock(&desc_lock);
    const WCHAR *d = t->description;
    size_t n = d ? tt_wcslen(d) : 0;
    WCHAR *r = (WCHAR *)tt_local_alloc((n + 1) * 2, false);   /* the caller frees it with LocalFree */
    if (r) { if (n) memcpy(r, d, n * 2); r[n] = 0; }
    pthread_mutex_unlock(&desc_lock);
    if (!r) return (LONG)0x8007000E;   /* E_OUTOFMEMORY */
    *out = r;
    return 0;
}
/* WOW64: a process is 32-bit when it runs in the 32-bit runtime (ELF class of /proc/<pid>/exe);
 * the system is always x86-64. -1: unknown process. */
int tt_process_is_32bit(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1 || !h) return TT_64 ? 0 : 1;
    extern DWORD tt_spawn_pid(HANDLE h);
    DWORD pid = tt_spawn_pid(h);
    if (!pid) return -1;
    if (pid == (DWORD)getpid()) return TT_64 ? 0 : 1;
    char path[64]; snprintf(path, sizeof path, "/proc/%u/exe", (unsigned)pid);
    unsigned char hdr[5] = {};
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, hdr, 5);
    close(fd);
    return n == 5 && hdr[4] == 1 /* ELFCLASS32 */ ? 1 : 0;
}
static WINAPI BOOL tt_IsWow64Process(HANDLE h, BOOL *w)
{
    if (!w) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int r = tt_process_is_32bit(h);
    if (r < 0) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *w = r;
    return TRUE;
}

int tt_exit_signal;   /* the console control default handler: end by this signal after the cleanup */
static void exit_by_signal(void)   /* async-signal-safe (the shutdown watchdog) */
{
    int sig = __atomic_load_n(&tt_exit_signal, __ATOMIC_ACQUIRE);
    struct sigaction old;
    /* a signal the parent made us ignore (nohup) was never replaced: keep it, the caller's _exit follows */
    if (!sig || sigaction(sig, NULL, &old) || old.sa_handler == SIG_IGN) return;
    signal(sig, SIG_DFL);   /* a host parent sees the signal death; a Titania parent the exit code already claimed */
    sigset_t s; sigemptyset(&s); sigaddset(&s, sig);
    pthread_sigmask(SIG_UNBLOCK, &s, NULL);
    raise(sig);
}
static void shutdown_watchdog_arm(UINT code, bool detach);
static pid_t shutdown_tid;
static bool exit_stall_test;   /* the test hook: the step after the streams never finishes */
void tt_exit_stall_for_test(void) { exit_stall_test = true; }
/* The owner of a lock that will not let go of it: a thread that is terminated or gone, or (suspended_too)
 * suspended (tid: the Linux thread id; 0: no owner known). A thread that is not in the list counts as gone:
 * that is also a native thread of a host library that holds the lock, which is not waited for. */
bool tt_thread_tid_stopped(pid_t tid, bool suspended_too)
{
    if (tid <= 0) return false;
    bool stopped = true;   /* no such thread any more: it ended holding the lock */
    pthread_mutex_lock(&tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next)
        if (__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) == tid) {
            stopped = __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) || (suspended_too && __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) > 0);
            break;
        }
    pthread_mutex_unlock(&tt_threads_lock);
    return stopped;
}
/* The end of the process for every way out: ExitProcess after the DLLs were detached, TerminateProcess on the
 * process itself, exit, _exit, abort, an unhandled exception. Windows' TerminateProcess waits for nothing.
 * (Bug: this flushed every CRT stream under its stream lock without a watchdog: with a thread suspended or
 * terminated inside printf, fputs or fclose, TerminateProcess(GetCurrentProcess()), _exit and abort never
 * returned and the process stayed for good.) The streams are flushed with try-locks (a stream whose lock a
 * stopped thread holds is left out, a running holder is waited for), and the watchdog ends the process if any
 * step blocks. The streams come first: what the program wrote must not depend on the steps after it. (Bug:
 * they came last, behind the registry save, which waits for the hive's file lock and compacts with fsync:
 * with a slow disk or several processes ending together the watchdog's 5 s ran out there and ExitProcess lost
 * the CRT buffers.) */
void tt_exit_process(int code)
{
    if (tt_dbg_on) tt_dbg_process_exit((DWORD)code);   /* EXIT_PROCESS_DEBUG_EVENT: the debugger sees it before the process ends */
    shutdown_watchdog_arm((UINT)code, false);
    tt_timer_rundown(NULL);   /* the process's threads end: its timers with a completion routine stop everywhere */
    for (FILE *f : { stdout, stderr })   /* the runtime's own streams: not while a stopped thread is inside one */
        if (ftrylockfile(f) == 0) { fflush_unlocked(f); funlockfile(f); }
    extern void tt_crt_flush_all_exit(int mode);
    tt_crt_flush_all_exit(__atomic_load_n(&shutdown_tid, __ATOMIC_ACQUIRE) == (pid_t)syscall(SYS_gettid) ? 2 : 1);   /* 2: ExitProcess stopped the others */
    if (exit_stall_test) for (;;) pause();
    { extern void tt_proclist_unregister(void); tt_proclist_unregister(); }
    { extern void tt_anticheat_process_exit(void); tt_anticheat_process_exit(); }
    { extern void tt_orpc_exit(void); tt_orpc_exit(); }
    { extern void tt_hbroker_stop(void); tt_hbroker_stop(); }   /* its socket file */
    { extern void tt_relay_counts_dump(void); tt_relay_counts_dump(); }
    tt_registry_save();
    { extern void tt_shortcuts_exit(void); tt_shortcuts_exit(); }
    { extern void tt_share_exit(void); tt_share_exit(); }   /* lock files of closed files (share.cpp) */
    if (tt_spawn_info) tt_spawn_claim_exit(tt_spawn_info, (uint32_t)code);   /* a TerminateProcess may have come first */
    exit_by_signal();
    _exit(code);
}
/* ExitProcess (RtlExitUserProcess, LdrShutdownProcess): with the loader lock held, the other threads are
 * stopped (Windows terminates them), the calling thread's FLS callbacks run, then every attached module
 * gets DLL_PROCESS_DETACH (lpReserved != NULL) in reverse initialisation order. A second thread calling
 * it meanwhile ends with the process; ExitProcess from a DLL_PROCESS_DETACH ends it at once. A
 * watchdog ends the process if the shutdown blocks (on a lock a stopped thread holds: Windows then
 * terminates the process as well). */
/* an alarm, not a thread: an extra thread makes the kernel release the dying process's files (and
 * the flock holds of named objects) after its parent already saw it end */
static UINT shutdown_code;
static volatile int shutdown_in_progress;   /* RtlDllShutdownInProgress */
static bool shutdown_in_detach;
static void shutdown_watchdog(int sig)
{
    (void)sig;
    if (tt_spawn_info) tt_spawn_claim_exit(tt_spawn_info, shutdown_code);
    /* the message must not block the exit: TITANIA_LOG (a file) or stderr when it is a file, else a
     * non-blocking reopen of stderr (a pipe nobody reads, a stopped terminal: the line is dropped) */
    static const char msg_detach[] = "titania: ExitProcess: DLL_PROCESS_DETACH did not finish within 5 s, ending the process\n";
    static const char msg_exit[] = "titania: the process exit did not finish within 5 s, ending the process\n";
    const char *msg = shutdown_in_detach ? msg_detach : msg_exit;
    size_t len = shutdown_in_detach ? sizeof msg_detach - 1 : sizeof msg_exit - 1;
    int fd = log_fd_cached >= 0 ? log_fd_cached : -1;
    struct stat st;
    if (fd < 0 && fstat(2, &st) == 0) fd = S_ISREG(st.st_mode) ? 2 : open("/proc/self/fd/2", O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd >= 0 && write(fd, msg, len) < 0) { /* dropped */ }
    exit_by_signal();
    syscall(SYS_exit_group, (int)shutdown_code);
}
/* armed once: by ExitProcess before the DLLs are detached (detach), else by the exit itself; the first one's
 * 5 s and exit code count */
static void shutdown_watchdog_arm(UINT code, bool detach)
{
    static int armed;
    if (__atomic_exchange_n(&armed, 1, __ATOMIC_ACQ_REL)) return;
    shutdown_code = code;
    shutdown_in_detach = detach;
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    sa.sa_handler = shutdown_watchdog;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, NULL);
    sigset_t alrm; sigemptyset(&alrm); sigaddset(&alrm, SIGALRM);
    pthread_sigmask(SIG_UNBLOCK, &alrm, NULL);   /* at least the shutdown thread takes it */
    (void)tt_log_fd();   /* opened now: the handler only reads it */
    alarm(5);
}
static void terminate_other_threads(UINT code);
void __attribute__((noreturn)) tt_process_shutdown(UINT code)
{
    pid_t me = (pid_t)syscall(SYS_gettid), prev = 0;
    if (!__atomic_compare_exchange_n(&shutdown_tid, &prev, me, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        if (prev == me) tt_exit_process((int)code);   /* from a DLL_PROCESS_DETACH */
        for (;;) pause();                             /* another thread is ending the process */
    }
    TT_TRACE("process shutdown, exit code %u\n", code);
    __atomic_store_n(&shutdown_in_progress, 1, __ATOMIC_RELEASE);   /* LdrShutdownProcess: DXVK skips its waits on threads then */
    shutdown_watchdog_arm(code, true);
    pthread_mutex_lock(&tt_loader_lock);
    terminate_other_threads(code);
    tt_fls_thread_exit(tt_current());
    extern void tt_loader_process_detach(void);
    tt_loader_process_detach();
    tt_exit_process((int)code);
}
/* NtTerminateProcess(NULL, code): every thread but the caller ends with that code; the caller goes on (it is the
 * first step of RtlExitUserProcess, and programs that end themselves through ntdll make it too). */
void tt_terminate_other_threads(UINT code)
{
    pthread_mutex_lock(&tt_loader_lock);   /* as the shutdown: no thread is stopped holding it */
    terminate_other_threads(code);
    pthread_mutex_unlock(&tt_loader_lock);
    /* they no longer keep the process alive: it ends when the caller does */
    pthread_mutex_lock(&tt_threads_lock);
    tt_thread *self = tt_current();
    for (tt_thread *t = tt_threads; t; t = t->next)
        if (t != self && t->finished && __atomic_exchange_n(&t->counted, false, __ATOMIC_ACQ_REL)) __atomic_sub_fetch(&live_threads, 1, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(&tt_threads_lock);
}
/* A debug event: every other program thread stops while the debugger looks at it (Windows freezes the process), all
 * signalled first and waited for afterwards (as terminate_other_threads). Callable without a TEB (the debug port's
 * thread). The freeze is the process's, apart from the suspend counts (Windows' freeze count): a frozen thread holds
 * one stop more (tt_thread.dbg_frozen) that SuspendThread/ResumeThread neither show nor lift, and a thread that
 * starts meanwhile (created, or released from CREATE_SUSPENDED) stops before it runs anything (freeze_gate). Bug:
 * the freeze was a SuspendThread of each thread: a debugger's SuspendThread during the event returned 1, and its
 * ResumeThread let the thread run while the process was frozen. One freeze at a time (the debug event lock). */
static int dbg_freeze;   /* the process is frozen (suspend_lock) */
void tt_freeze_others(void)
{
    tt_thread *self = tt_thread_has_teb() ? tt_current() : NULL;
    pthread_mutex_lock(&suspend_lock);
    pthread_mutex_lock(&tt_threads_lock);
    __atomic_store_n(&dbg_freeze, 1, __ATOMIC_SEQ_CST);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* (store before the tids are read; freeze_gate: the other way round) */
    size_t n = 0;
    for (tt_thread *t = tt_threads; t; t = t->next) n++;
    struct pending_stop { tt_thread *t; uint32_t gen; } *stops = (pending_stop *)malloc((n + 1) * sizeof *stops);
    size_t k = 0;
    uint64_t signalled = tt_monotonic_100ns();
    for (tt_thread *t = tt_threads; t; t = t->next) {
        /* (not started: freeze_gate stops it when it does) */
        if (t == self || t->finished || t->dbg_frozen || !__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) || t->suspended) continue;
        uint32_t gen;
        bool stop = suspend_begin(t, &gen);
        if (stop && !suspend_signal(t)) { __atomic_sub_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL); continue; }
        t->dbg_frozen = 1;
        if (stop && stops) { stops[k].t = t; stops[k++].gen = gen; }
    }
    for (size_t i = 0; i < k; i++) suspend_wait(stops[i].t, stops[i].gen, signalled, 0);
    free(stops);
    pthread_mutex_unlock(&tt_threads_lock);
    pthread_mutex_unlock(&suspend_lock);
}
void tt_unfreeze(void)
{
    pthread_mutex_lock(&suspend_lock);
    pthread_mutex_lock(&tt_threads_lock);
    __atomic_store_n(&dbg_freeze, 0, __ATOMIC_SEQ_CST);
    for (tt_thread *t = tt_threads; t; t = t->next) {
        if (!t->dbg_frozen) continue;
        t->dbg_frozen = 0;
        if (__atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) > 0 && __atomic_sub_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL) == 0) susp_release(t);
    }
    pthread_mutex_unlock(&tt_threads_lock);
    pthread_mutex_unlock(&suspend_lock);
}
/* a thread on its way to its start routine while the process is frozen: it waits here, before anything of the program
 * ran, until its stop count is 0 again (the freeze over and no SuspendThread meanwhile). It counts as not started
 * (dbg_gate): Get/SetThreadContext show and change its initial context, which it starts with (review 183 M1: it was
 * stopped by a signal, showed Titania's start code, and a changed RIP skipped its TLS and DLL_THREAD_ATTACH calls). */
static void freeze_gate(tt_thread *t)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* (its tid store before this load; tt_freeze_others: the other way round) */
    if (!__atomic_load_n(&dbg_freeze, __ATOMIC_SEQ_CST)) return;
    pthread_mutex_lock(&suspend_lock);
    if (!dbg_freeze || t->dbg_frozen || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) { pthread_mutex_unlock(&suspend_lock); return; }
    t->dbg_frozen = 1;
    t->dbg_gate = 1;
    __atomic_add_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(&suspend_lock);
    for (;;) {
        uint32_t r = __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) <= 0) break;
        futex_op(&t->susp_req, FUTEX_WAIT_PRIVATE, (int)r, NULL);
    }
    pthread_mutex_lock(&suspend_lock);
    t->dbg_gate = 0;
    pthread_mutex_unlock(&suspend_lock);
}
static void terminate_other_threads(UINT code)
{
    {   /* stop the other threads; the list lock keeps them listed (and allocated) meanwhile */
        tt_thread *self = tt_current();
        pthread_mutex_lock(&suspend_lock);
        pthread_mutex_lock(&tt_threads_lock);
        /* All of them are signalled first and waited for afterwards. (Bug: they were stopped one after the other,
         * so every thread that sat in a no-suspend region cost its own 250 ms: twenty of them, and the 5 s
         * watchdog ended the process before any DLL saw DLL_PROCESS_DETACH.) */
        size_t n = 0, i = 0;
        for (tt_thread *t = tt_threads; t; t = t->next) n++;
        struct pending_stop { tt_thread *t; uint32_t gen; } *stops = (pending_stop *)malloc((n + 1) * sizeof *stops);
        uint64_t signalled = tt_monotonic_100ns();
        n = 0;
        for (tt_thread *t = tt_threads; t; t = t->next) {
            if (t == self || t->finished || !__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE)) continue;
            if (t->susp_count + (t->suspended ? 1 : 0) >= 127) continue;   /* MAXIMUM_SUSPEND_COUNT: stopped already */
            uint32_t gen;
            if (stops && suspend_begin(t, &gen) && suspend_signal(t)) { stops[n].t = t; stops[n++].gen = gen; }
        }
        for (i = 0; i < n; i++) suspend_wait(stops[i].t, stops[i].gen, signalled, signalled);
        free(stops);
        /* the stopped threads are terminated as far as the program can tell: their handles are
         * signalled with the exit code, their mutexes abandoned (DXVK's and VKD3D-Proton's detach
         * code joins threads; on Windows those waits return at once) */
        for (tt_thread *t = tt_threads; t; t = t->next)
            if (t != self && !t->finished) tt_thread_terminated_at_exit(t, code);
        pthread_mutex_unlock(&tt_threads_lock);
        pthread_mutex_unlock(&suspend_lock);
    }
}
static WINAPI void tt_ExitProcess(UINT code) { TT_TRACE("ExitProcess(%u)\n", code); if (tt_debug && getenv("TITANIA_RELAY")) { extern void tt_relay_dump(int n); tt_relay_dump(150); } tt_process_shutdown(code); }
static WINAPI BOOL tt_TerminateProcess(HANDLE h, UINT code)
{
    TT_TRACE("TerminateProcess(%p, %u)\n", h, code);
    { static int n; if (tt_debug && getenv("TITANIA_RELAY") && n++ < 2) { extern void tt_relay_dump(int n); tt_relay_dump(120); } }
    if (h == (HANDLE)(LONG_PTR)-1) { if (tt_debug && getenv("TITANIA_RELAY")) { extern void tt_relay_dump(int n); tt_relay_dump(150); } tt_exit_process((int)code); }
    extern bool tt_spawn_terminate(HANDLE h, UINT code);
    if (tt::handle(h, TT_OBJ_PROCESS) && !tt_process_access_ok(h, 0x1 /* PROCESS_TERMINATE */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (tt_spawn_terminate(h, code)) return TRUE;
    tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE;
}
/* Another thread: stopped where it is (outside Titania's own locks, as SuspendThread stops it) and
 * parked for good; to the program it has ended: its handle is signalled with the exit code, its
 * mutexes are abandoned, no DLL detach runs and its stack is not freed (as on Windows). The process
 * ends when the remaining threads end. Bug: this was a stub that failed without an error code. */
static void terminate_thread(tt_thread *t, DWORD code);
static WINAPI BOOL tt_TerminateThread(HANDLE h, DWORD code)
{
    tt::Ref href; tt_thread *t = thread_from_handle(h, href);
    if (!t) {
        if (href && tt_thread_obj_remote(href.get())) {   /* a child's primary thread, another process's */
            if (!tt_process_access_ok(h, 0x1 /* THREAD_TERMINATE */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
            return tt_rthread_terminate(href.get(), code);
        }
        tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE;
    }
    if (t == tt_current()) tt_ExitThread(code);
    terminate_thread(t, code);
    drop_live(t, code);
    return TRUE;
}
/* everything but the drop from the live threads (no TEB needed) */
static void terminate_thread(tt_thread *t, DWORD code)
{
    pthread_mutex_lock(&suspend_lock);
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) { pthread_mutex_unlock(&suspend_lock); return; }
    bool killed = false;
    if (t->start) {   /* a CreateThread thread that has not reached its start routine ends without being stopped (thread_trampoline) */
        uint32_t st = __atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE);
        while (st != START_RUNNING && !(killed = __atomic_compare_exchange_n(&t->resume_futex, &st, START_KILLED, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))) { }
    }
    if (killed) {
        /* it still runs (up to the check before its start routine), so its wait and mutex lists are its own:
         * only the handle is signalled here */
        tt_object *o = t->handle_obj;
        tt_obj_lock(o);
        t->exit_code = code;
        __atomic_store_n(&t->finished, 1, __ATOMIC_RELEASE);
        tt_obj_wake_locked(o);
        tt_obj_unlock(o);
        tt_futex_wake(&t->resume_futex, 1);
        t->dbg_frozen = 0;
        if (__atomic_exchange_n(&t->susp_count, 0, __ATOMIC_ACQ_REL) > 0) susp_release(t);   /* SuspendThread or a freeze had stopped it on its way: let it get to its end */
    } else {
        DWORD ignored; suspend_thread(t, true, &ignored);   /* (no TEB write: the handle broker gets here) */
        /* it may have ended by itself meanwhile (its exit code stays) */
        if (!__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
            tt_thread_terminated_at_exit(t, code);
            if (t->sock_pins || t->sock_waiters) tt_sock_thread_gone(t);   /* its Winsock calls never return: their fds close with the socket */
            { extern void tt_xusb_thread_gone(uint64_t); tt_xusb_thread_gone(t->serial); }   /* its device waits (xusb.cpp) */
            if (t->dr7) tt_dr_clear(t);   /* its hardware breakpoints (it stays parked: bug, their descriptors stayed; review 157 L7) */
            susp_ctx_lock(t); pe_thread_gone(t); susp_ctx_unlock(t);   /* SetThreadContexts pending on its stack (parked: never freed) */
        }
    }
    pthread_mutex_unlock(&suspend_lock);
    if (t == main_thread) tt_spawn_main_ended(t->exit_code);   /* the parent's handle of it (its own code if it ended first) */
}

/* The handle broker (a native thread, no TEB) does a call on our primary thread for the parent, which holds the
 * thread handle CreateProcess gave it: 0 or a Win32 error. */
/* TerminateThread from another process, on a native thread: the last thread ends the process with its code, as
 * TerminateProcess ends it (no ExitProcess here: this thread has no TEB) */
static DWORD terminate_for_peer(tt_thread *t, DWORD code)
{
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return 0;
    terminate_thread(t, code);
    if (__atomic_exchange_n(&t->counted, false, __ATOMIC_ACQ_REL) && __atomic_sub_fetch(&live_threads, 1, __ATOMIC_ACQ_REL) == 0) {
        if (!tt_spawn_info || tt_spawn_claim_exit(tt_spawn_info, code)) kill(getpid(), SIGKILL);
        for (;;) pause();
    }
    return 0;
}
DWORD tt_main_thread_id(void) { tt_thread *t = main_thread; return t && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) ? (DWORD)t->tid : 0; }
DWORD tt_main_thread_op(int op, DWORD arg, CONTEXT *c, DWORD *out)
{
    tt_thread *t = main_thread;
    if (!t) return ERROR_INVALID_HANDLE;
    *out = 0;
    switch (op) {
    case TT_MT_SUSPEND: {
        DWORD err = 0;
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return ERROR_ACCESS_DENIED;
        DWORD prev = suspend_thread(t, false, &err);
        if (prev == (DWORD)-1) return err;
        *out = prev;
        return 0;
    }
    case TT_MT_RESUME: *out = resume_thread(t); return 0;
    case TT_MT_GETCTX: case TT_MT_SETCTX: return c ? thread_context(t, c, op == TT_MT_SETCTX) : ERROR_INVALID_PARAMETER;
    case TT_MT_TERMINATE: return terminate_for_peer(t, arg);
    default: return ERROR_INVALID_PARAMETER;
    }
}
/* the handle broker's calls on any thread of ours by its id, for another process (its OpenThread handles, a debugger's
 * thread handles; hbroker.cpp HB_TTHREAD), on a native thread: 0 or a Win32 error. INFO fills *info. */
DWORD tt_thread_op_by_id(DWORD tid, int op, DWORD arg, CONTEXT *c, DWORD *out, tt_rthread_info *info)
{
    tt_object *o = tt_thread_object_by_id(tid);
    if (!o) return ERROR_INVALID_PARAMETER;   /* (what OpenThread says for a thread that does not exist) */
    tt_thread *t = o->u.thread.t;
    DWORD err = 0;
    *out = 0;
    bool ended = __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE);
    switch (op) {
    case TT_MT_SUSPEND: {
        if (ended) { err = ERROR_ACCESS_DENIED; break; }
        DWORD prev = suspend_thread(t, false, &err);
        if (prev != (DWORD)-1) { *out = prev; err = 0; }
        break;
    }
    case TT_MT_RESUME: *out = ended ? 0 : resume_thread(t); break;
    case TT_MT_GETCTX: case TT_MT_SETCTX:
        err = !c ? ERROR_INVALID_PARAMETER : ended ? ERROR_ACCESS_DENIED : thread_context(t, c, op == TT_MT_SETCTX);
        break;
    case TT_MT_TERMINATE: err = terminate_for_peer(t, arg); break;
    case TT_MT_INFO:
        if (!info) { err = ERROR_INVALID_PARAMETER; break; }
        info->teb = (uint64_t)(uintptr_t)t->teb; info->start = (uint64_t)(uintptr_t)t->start;
        info->exit_code = ended ? t->exit_code : 0x103 /* STILL_ACTIVE */; info->ended = ended;
        break;
    default: err = ERROR_INVALID_PARAMETER;
    }
    tt_object_release(o);
    return err;
}
/* the ids and TEBs of our program's threads, from the skip'th on: how many were written (hbroker HB_TTHREAD's LIST) */
uint32_t tt_thread_list_ids(tt_rthread_ent *e, uint32_t max, uint32_t skip)
{
    uint32_t n = 0, i = 0;
    pthread_mutex_lock(&tt_threads_lock);
    for (tt_thread *t = tt_threads; t && n < max; t = t->next) {
        if (t->finished || !t->tid || !t->teb) continue;
        if (i++ < skip) continue;
        e[n].tid = (uint32_t)t->tid; e[n].pad = 0; e[n].teb = (uint64_t)(uintptr_t)t->teb; n++;
    }
    pthread_mutex_unlock(&tt_threads_lock);
    return n;
}

/* ------------------------------------------------------------------ environment APIs */

/* the A functions: names and values in the ANSI code page (the environment itself is UTF-8) */
static WINAPI DWORD tt_GetEnvironmentVariableA(LPCSTR name, LPSTR buf, DWORD size)
{
    if (!name || !*name) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return 0; }   /* not the "=C:" entries either */
    char *v = tt_env_get(tt::AU(name));
    if (!v) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return 0; }
    if (!tt_au_same(v, tt_acp)) { char *a = tt_u2a(v, -1, tt_acp); free(v); v = a; }   /* ASCII needs no copy */
    DWORD n = (DWORD)strlen(v);
    if (n + 1 > size) { free(v); return n + 1; }
    memcpy(buf, v, n + 1); free(v);
    return n;
}
static WINAPI DWORD tt_GetEnvironmentVariableW(LPCWSTR name, LPWSTR buf, DWORD size)
{
    if (!name || !*name) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return 0; }
    char *n8 = tt_w2u(name, -1), *v = tt_env_get(n8); free(n8);
    if (!v) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return 0; }
    WCHAR *w = tt_u2w(v, -1); free(v);
    DWORD n = (DWORD)tt_wcslen(w);
    if (n + 1 > size) { free(w); return n + 1; }
    memcpy(buf, w, (n + 1) * 2); free(w);
    return n;
}
static WINAPI BOOL tt_SetEnvironmentVariableA(LPCSTR n, LPCSTR v)
{
    if (!n) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return FALSE; }
    tt_env_set(tt::AU(n), tt::AU(v));
    return TRUE;
}
static WINAPI BOOL tt_SetEnvironmentVariableW(LPCWSTR n, LPCWSTR v) { if (!n) { tt_set_last_error(ERROR_ENVVAR_NOT_FOUND); return FALSE; } char *a = tt_w2u(n, -1), *b = tt_w2u(v, -1); tt_env_set(a, b); free(a); free(b); return TRUE; }
static LPSTR env_block_u8(void);
static WINAPI LPSTR tt_GetEnvironmentStringsA(void)
{
    char *u = env_block_u8();
    if (tt_cp_is_utf8(tt_acp)) return u;
    size_t len = 0; while (u[len] || u[len + 1]) len++;
    len += 2;
    int wl = tt_mb_to_utf16(65001, u, (int)len, NULL, 0);   /* the whole double-NUL block */
    WCHAR *w = tt_a2w(u, (int)len, 65001);
    free(u);
    char *a = w ? tt_w2a(w, wl, tt_acp) : NULL;
    free(w);
    return a;
}
static LPSTR env_block_u8(void)
{
    pthread_mutex_lock(&tt_env_lock);
    size_t len = 1; for (int i = 0; i < tt_env_n; i++) len += strlen(tt_env[i]) + 1;
    char *b = ((char*)malloc(len)), *p = b;
    for (int i = 0; i < tt_env_n; i++) { size_t l = strlen(tt_env[i]) + 1; memcpy(p, tt_env[i], l); p += l; }
    *p = 0;
    pthread_mutex_unlock(&tt_env_lock);
    return b;
}
static WINAPI LPWSTR tt_GetEnvironmentStringsW(void)
{
    char *a = env_block_u8();
    size_t len = 0; while (a[len] || a[len + 1]) len++;
    len += 2;
    int n = tt_utf8_to_utf16(a, (int)len, NULL, 0);
    WCHAR *w = ((WCHAR*)malloc((n + 1) * 2));
    tt_utf8_to_utf16(a, (int)len, w, n);
    free(a);
    return w;
}
static WINAPI BOOL tt_FreeEnvironmentStringsA(LPSTR p) { free(p); return TRUE; }
static WINAPI BOOL tt_FreeEnvironmentStringsW(LPWSTR p) { free(p); return TRUE; }
/* RtlExpandEnvironmentStrings: the size needed (with the NUL). What fits of the result is copied: text
 * up to count - 1 characters, a variable's value whole or not at all, with a NUL right after it (or
 * where it would start); an unknown %NAME% is copied verbatim, an unfinished one as text (Windows,
 * Wine's kernel32 environ tests) */
static DWORD expand_env(const WCHAR *src, WCHAR *dst, DWORD count)
{
    size_t total = 1, src_len = src ? tt_wcslen(src) : 0;
    while (src_len) {
        const WCHAR *var; size_t len, copy; WCHAR *val = NULL;
        if (*src != '%') {
            for (len = 0; len < src_len && src[len] != '%'; len++) {}
            var = src; src += len; src_len -= len; copy = len;
        } else {
            for (len = 1; len < src_len && src[len] != '%'; len++) {}
            char *name = len < src_len ? tt_w2u(src + 1, (int)(len - 1)) : NULL;
            char *v = name && *name ? tt_env_get(name) : NULL;
            free(name);
            if (v) {
                val = tt_u2w(v, -1); free(v);
                var = val; src += len + 1; src_len -= len + 1;
                len = copy = tt_wcslen(val);
                if (count <= copy) copy = 0;
                if (count && dst) dst[copy] = 0;
            } else if (len < src_len) { var = src; len++; src += len; src_len -= len; copy = len; }   /* unknown: verbatim */
            else { var = src; src += len; src_len = 0; copy = len; }                                /* unfinished */
        }
        total += len;
        if (count && dst) {
            if (count < len) len = count;
            if (count <= copy) copy = count - 1;
            memcpy(dst, var, copy * sizeof(WCHAR));
            count -= (DWORD)len; dst += copy;
        }
        free(val);
    }
    if (count && dst) *dst = 0;
    return (DWORD)total;
}
static WINAPI DWORD tt_ExpandEnvironmentStringsW(LPCWSTR src, LPWSTR dst, DWORD size)
{
    return expand_env(src, dst, size < 0x7FFF ? size : 0x7FFF);   /* UNICODE_STRING_MAX_CHARS */
}
/* the A function needs one byte more than the result: with less it writes only a NUL and returns the
 * size + 1 (Windows) */
static WINAPI DWORD tt_ExpandEnvironmentStringsA(LPCSTR src, LPSTR dst, DWORD size)
{
    WCHAR *ws = src ? tt_a2w(src, -1, tt_acp) : NULL;
    DWORD nw = expand_env(ws, NULL, 0);
    WCHAR *wd = (WCHAR *)calloc(nw, sizeof(WCHAR));
    if (wd) expand_env(ws, wd, nw);
    free(ws);
    char *a = wd ? tt_w2a(wd, -1, tt_acp) : NULL;
    free(wd);
    DWORD need = a ? (DWORD)strlen(a) + 1 : 1;
    if (size > need && dst && a) memcpy(dst, a, need);
    else if (dst) *dst = 0;
    free(a);
    return need >= size ? need + 1 : need;
}
/* the command line and argv in the ANSI code page: made once (the program may keep the pointers) */
char *tt_cmdline_acp(void)
{
    static std::atomic<char *> c;
    char *r = c.load(std::memory_order_acquire);
    if (r) return r;
    r = tt_cp_is_utf8(tt_acp) ? tt_cmdline_a : tt_u2a(tt_cmdline_a, -1, tt_acp);
    char *expected = nullptr;
    if (!c.compare_exchange_strong(expected, r, std::memory_order_acq_rel)) { if (r != tt_cmdline_a) free(r); r = expected; }
    return r;
}
static WINAPI LPSTR tt_GetCommandLineA(void) { return tt_cmdline_acp(); }
static WINAPI LPWSTR tt_GetCommandLineW(void) { return tt_cmdline_w; }

typedef struct { DWORD cb; LPSTR lpReserved, lpDesktop, lpTitle; DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; WORD wShowWindow, cbReserved2; BYTE *lpReserved2; HANDLE hStdInput, hStdOutput, hStdError; } STARTUPINFOA;
static WINAPI void tt_GetStartupInfoA(STARTUPINFOA *si)
{
    memset(si, 0, sizeof *si); si->cb = sizeof *si; si->wShowWindow = 1;
    si->hStdInput = tt_std_handle(0); si->hStdOutput = tt_std_handle(1); si->hStdError = tt_std_handle(2);
    if (tt_spawn_info && tt_spawn_info->size >= sizeof(tt_spawn_shared) && tt_spawn_info->reserved2_size) {
        si->cbReserved2 = (WORD)tt_spawn_info->reserved2_size;
        si->lpReserved2 = (BYTE *)tt_spawn_info + tt_spawn_info->reserved2_off;
    }
}
static WINAPI void tt_GetStartupInfoW(STARTUPINFOA *si) { tt_GetStartupInfoA(si); }

/* ------------------------------------------------------------------ entry point */

static const char *exe_path;
static int exit_status;

/* A .NET Framework executable (an IL-only image: the loader mapped it without imports or entry point)
 * starts as on Windows, in the shim mscoree.dll's _CorExeMain, which picks the runtime the program
 * asks for (its metadata version, <supportedRuntime> in its .config) and runs it. mscoree.dll and the
 * runtime are Microsoft's: the .NET Framework installed into the prefix. Titania has no builtin
 * mscoree, so a prefix without the framework gets it installed now (src/redist.cpp, entry dotnet48,
 * trigger "mscoree"); without it the program cannot run. */
static const char *clr_metadata_version(const uint8_t *base, size_t size, uint32_t cor_rva, char *out, size_t n)
{
    out[0] = 0;
    if ((uint64_t)cor_rva + 16 > size) return out;
    const uint8_t *cor = base + cor_rva;
    uint32_t md = *(const uint32_t *)(cor + 8);   /* IMAGE_COR20_HEADER.MetaData.VirtualAddress */
    if (!md || (uint64_t)md + 16 > size) return out;   /* a header pointing outside the image: no version to name */
    const uint8_t *root = base + md;
    if (*(const uint32_t *)root != 0x424A5342 /* BSJB */) return out;
    uint32_t len = *(const uint32_t *)(root + 12);
    if (len > 255 || (uint64_t)md + 16 + len > size) return out;
    snprintf(out, n, "%.*s", (int)len, (const char *)root + 16);
    return out;
}
static int clr_exe_main(const uint8_t *base, size_t size, uint32_t cor_rva)
{
    char ver[256];
    clr_metadata_version(base, size, cor_rva, ver, sizeof ver);
    TT_TRACE("%s is a .NET Framework program (runtime %s)\n", exe_path, ver[0] ? ver : "?");
    DWORD err = 0;
    extern tt_module *tt_load_library_at_start(const char *name, DWORD *err);   /* src/loader.cpp */
    tt_module *ee = tt_load_library_at_start("mscoree.dll", &err);
    if (!ee) {
        tt_log("%s is a .NET Framework program (runtime %s) and the .NET Framework is not installed in this prefix: it cannot run "
               "(titania --install-redist dotnet48 installs it)\n", exe_path, ver[0] ? ver : "?");
        return (int)0xC0000135;   /* STATUS_DLL_NOT_FOUND */
    }
    tt_process_attach_all();
    int (WINAPI *cor_exe_main)(void) = (int (WINAPI *)(void))tt_get_proc_address(ee, "_CorExeMain", 0);
    if (!cor_exe_main) {
        tt_log("%s: mscoree.dll has no _CorExeMain\n", exe_path);
        return (int)0xC0000139;   /* STATUS_ENTRYPOINT_NOT_FOUND */
    }
    return cor_exe_main();
}

static void *win_main_thread(void *p)
{
    (void)p;
    tt_thread *t = tt_thread_setup(NULL, NULL);
    t->handle_obj = tt_thread_object_new(t);
    t->resume_futex = 1;
    t->counted = true;   /* the 1 live_threads starts with */
    main_thread = t;
    process_params_fill();   /* before the parent learns our PEB (tt_load_exe publishes it): ProcessParameters complete then */
    tt_spawn_main_started(t->tid, t->teb);   /* CreateProcess in the parent waits for the id */
    tt_seh_init();
    /* about 2 ms in a small prefix, 4-6 ms with a 2 MB system.reg, nearly all of it the registry's load, which a
     * program that touches the registry pays anyway (review 77-78 F7: hello.exe +2.0 / +5.7 ms, a registry
     * user +0.5 / +0.4 ms) */
    if (!tt_spawn_info || spawn_service) {   /* a child has its parent's block; a service the system's */
        tt_registry_environment(false);
        /* the prefix's computer name (GetComputerName's, from the registry: only now readable), and a local account's
         * domain is the computer, as Windows sets it at logon (bug: COMPUTERNAME=TITANIA, no USERDOMAIN) */
        std::string cn = tt_fp::computer_name();
        tt_env_set("COMPUTERNAME", cn.c_str());
        tt_env_set("USERDOMAIN", cn.c_str()); tt_env_set("USERDOMAIN_ROAMINGPROFILE", cn.c_str());
        tt_env_set("LOGONSERVER", ("\\\\" + cn).c_str());
    }
    tt_module *m = tt_load_exe(exe_path);
    if (!m) {   /* a missing DLL: STATUS_DLL_NOT_FOUND, as a parent's GetExitCodeProcess sees it on Windows (review 120 L2) */
        extern DWORD tt_exe_load_status;
        tt_log("failed to load %s\n", exe_path);
        exit_status = (int)tt_exe_load_status;
        return NULL;
    }
    if (tt_list_imports) { fflush(stdout); _exit(0); }   /* nothing from the PE side has run */
    {   /* the ANSI and OEM code pages, before any DLL or program code runs */
        extern const char *tt_main_manifest(size_t *len); extern void tt_codepage_init(const char *manifest, size_t len);
        size_t ml = 0; const char *man = tt_main_manifest(&ml);
        tt_codepage_init(man, ml);
        extern void tt_token_main_image(const WCHAR *win_path, const char *manifest, size_t len);   /* security.cpp: UAC */
        tt_token_main_image(m->win_path, man, ml);
    }
    { extern void tt_proclist_register(void); tt_proclist_register(); }
    { extern void tt_anticheat_process_start(void); tt_anticheat_process_start(); }   /* EOS Easy Anti-Cheat's pid record, after the process list entry it leads to (anticheat.cpp) */
    { extern void tt_steam_bridge_setup(const char *unix_exe); tt_steam_bridge_setup(exe_path); }   /* src/steam.cpp: before any DllMain or entry point */
    /* CREATE_SUSPENDED: nothing of the program runs before ResumeThread (no DllMain, no TLS callback), as on Windows,
     * where the image is mapped and the thread waits at RtlUserThreadStart with the entry point in rcx (eax) and the
     * PEB in rdx (ebx). The parent may read and change that context (launchers, injectors); a changed one is where
     * the thread goes on after the DLL initialisation, which then runs below its stack pointer. */
    alignas(16) static CONTEXT start_ctx;   /* (not on this stack: thread_start_at pushes below the new stack pointer) */
    uintptr_t init_sp = (((uintptr_t)__builtin_frame_address(0) - 32768) & ~(uintptr_t)15) - sizeof(void *);
    bool ctx_set = false;
    if (tt_spawn_info) {
        /* test hook (TITANIA_TEST_HOOKS=1): TT_TEST_START_DELAY_MS in the environment holds the start this long before the
         * start wait (the thread id is out already), so a parent's call sees a child that has not started yet */
        if (const char *h = getenv("TITANIA_TEST_HOOKS"); h && h[0] == '1')
            if (char *d = tt_env_get("TT_TEST_START_DELAY_MS")) { int ms = atoi(d); free(d); if (ms > 0 && ms <= 5000) usleep((useconds_t)ms * 1000); }
        alignas(16) CONTEXT init;
        initial_context_at(&init, init_sp, m->entry, tt_peb);
        ctx_set = tt_spawn_child_wait_resume(&init, &start_ctx);
    }
    /* created by a debugger (DEBUG_PROCESS): CREATE_PROCESS, LOAD_DLL for the static imports and the initial breakpoint,
     * before any DllMain or TLS callback runs (ntdll's LdrpDoDebuggerBreak) */
    if (tt_spawn_info && (tt_spawn_info->flags & TT_SPAWN_DEBUG)) { extern void tt_dbg_process_start(tt_module *m); tt_dbg_process_start(m); }
    if (ctx_set) tt_call_at_sp([](void *) { tt_process_attach_all(); }, NULL, (init_sp - 1024) & ~(uintptr_t)15);
    else tt_process_attach_all();
    extern int (*tt_builtin_program_entry(const void *base, const char *unix_exe))(void);
    if (int (*builtin)(void) = tt_builtin_program_entry(m->base, m->unix_path)) tt_exit_process((UINT)builtin());   /* msiexec.exe etc. */
    { extern void tt_sched_process_start(void); tt_sched_process_start(); }   /* the Task Scheduler's session start (src/taskschd_engine.cpp) */
    if (!m->entry) {
        const uint8_t *b = (const uint8_t *)m->base;
        const uint8_t *nt = b + *(const uint32_t *)(b + 0x3C);
        bool pe64 = *(const uint16_t *)(nt + 24) == 0x20B;
        const uint32_t *clr = (const uint32_t *)(nt + 24 + (pe64 ? 112 : 96) + 14 * 8);
        static const uint32_t none[2] = {};
        if (*(const uint32_t *)(nt + 24 + (pe64 ? 108 : 92)) <= 14) clr = none;   /* NumberOfRvaAndSizes: no CLR directory (review 121) */
        if (!clr[0]) { tt_log("%s has no entry point\n", exe_path); tt_exit_process(0xC000007B /* STATUS_INVALID_IMAGE_FORMAT */); }
        tt_exit_process((UINT)clr_exe_main(b, m->size, clr[0]));
    }
    TT_TRACE("calling entry point %p\n", m->entry);
    int (WINAPI *entry)(void *) = ((int (WINAPI *)(void*))m->entry);
    void *entry_arg = tt_peb;
    if (ctx_set) {   /* the parent changed the initial context */
        const CONTEXT *ic = &start_ctx;
#ifdef __x86_64__
        bool moved = ic->Rip != (DWORD64)(uintptr_t)tt_RtlUserThreadStart || ic->Rsp != init_sp;
        entry = (int (WINAPI *)(void *))(uintptr_t)ic->Rcx; entry_arg = (void *)(uintptr_t)ic->Rdx;
#else
        bool moved = ic->Eip != (DWORD)(uintptr_t)tt_RtlUserThreadStart || ic->Esp != init_sp;
        entry = (int (WINAPI *)(void *))(uintptr_t)ic->Eax; entry_arg = (void *)(uintptr_t)ic->Ebx;
#endif
        if (moved) {
            /* a return on the stack it was given ends the thread (Windows has no return address there) */
            if ((uintptr_t)ic->TT_CTX_SP == init_sp) *(void **)init_sp = (void *)tt_thread_start_ret;
            thread_start_at(ic);
        }
    }
    int code = entry(entry_arg);
    tt_process_shutdown((UINT)code);   /* returning from the entry point: ExitProcess, as the CRT's exit() does */
}

static pid_t main_early_tid;
static uint32_t main_go;
static void *win_main_thread_early(void *p)
{
    __atomic_store_n(&main_early_tid, (pid_t)syscall(SYS_gettid), __ATOMIC_RELEASE);
    tt_futex_wake((uint32_t *)&main_early_tid, 1);
    while (!__atomic_load_n(&main_go, __ATOMIC_ACQUIRE)) tt_futex_wait(&main_go, 0, NULL);
    /* what the setup gave the original thread (PROTON_CPU_TOPOLOGY's CPUs) */
    cpu_set_t cs;
    if (!sched_getaffinity(getpid(), sizeof cs, &cs)) sched_setaffinity(0, sizeof cs, &cs);
    return win_main_thread(p);
}

/* EOS Easy Anti-Cheat's bootstrapper starts its game the way it would under Proton: its Linux module reads
 * /proc/self/exe, takes it for Wine's preloader and runs "<exe> <dir>/<exe without -preloader> Z:\...\game.exe"
 * (traced under Proton 11: .../wine64-preloader .../wine64 ...). With the runtime under its own name it gives up
 * and the game never starts. So the bootstrapper's process runs under the preloader name of its runtime: the
 * runtime's hard link beside it, "wine64-preloader" (64-bit) or "wine-preloader" (32-bit, as Proton's
 * i386-unix/wine-preloader runs a 32-bit bootstrapper; make, packaging/install.sh and the Steam tool ship both; a
 * different file under that name is never run). Only for the bootstrapper with TITANIA_EAC on (the default;
 * tt_anticheat_launcher: 2), in the runtime of its image (a 32-bit image is handed on first: review 117 L3), before
 * anything is set up; the game it starts arrives through wine_cli_drop_loader.
 * The file checked is the file run: execveat on the descriptor (review 117 L4: no stat-then-exec race). */
/* a byte-identical copy of this runtime (review 117 L5: a Steam tool unpacked from a zip, or copied with cp -r or rsync
 * without -H, has a copy, not the hard link). fd: the copy, read with pread (its offset stays for execveat) */
static bool same_bytes(int fd, const struct stat &st, const struct stat &me)
{
    if (!S_ISREG(st.st_mode) || st.st_size != me.st_size) return false;
    int sf = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (sf < 0) return false;
    static char a[1 << 16], b[1 << 16];   /* (once, before any other thread) */
    bool same = true;
    for (off_t off = 0; same && off < st.st_size;) {
        ssize_t x = pread(fd, a, sizeof a, off), y = pread(sf, b, sizeof b, off);
        same = x > 0 && x == y && !memcmp(a, b, (size_t)x);
        off += x > 0 ? x : 0;
    }
    close(sf);
    return same;
}
static void eos_bootstrapper_as_preloader(char **argv)
{
    char self[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    if (n <= 0) return;
    self[n] = 0;
    const char *base = strrchr(self, '/');
    if (!base || strstr(base, "-preloader")) return;   /* already */
    std::string pre(self, (size_t)(base - self));
    pre += TT_64 ? "/wine64-preloader" : "/wine-preloader";
    struct stat me, st;
    int fd = open(pre.c_str(), O_RDONLY | O_CLOEXEC);
    if (stat("/proc/self/exe", &me) || fd < 0 || fstat(fd, &st) || ((st.st_dev != me.st_dev || st.st_ino != me.st_ino) && !same_bytes(fd, st, me))) {
        fprintf(stderr, "titania: anticheat: %s is missing or not this runtime: Easy Anti-Cheat (EOS) cannot start the game "
                        "(make, make install and the Steam tool create it as a hard link of %s)\n", pre.c_str(), self);
        if (fd >= 0) close(fd);
        return;
    }
    extern char **environ;
    char *arg0 = argv[0];
    argv[0] = (char *)pre.c_str();
    syscall(SYS_execveat, fd, "", argv, environ, AT_EMPTY_PATH);
    int e = errno;
    argv[0] = arg0;   /* argv is used again; pre dies here (review 117 M1: argv[0] pointed into the freed string) */
    close(fd);
    fprintf(stderr, "titania: anticheat: cannot run %s: %s\n", pre.c_str(), strerror(e));
}

/* Wine's command line, as Proton's runtimes and programs that start a game the way Wine does use it. Wine's
 * preloader runs as "<dir>/wine64-preloader <dir>/wine64 PROGRAM ARGS..." (argv[1] is the loader it maps); EOS Easy
 * Anti-Cheat starts its game like that, built from /proc/self/exe (docs/ANTICHEAT.md). Under a "*-preloader" name a
 * following "wine"/"wine64" path is that loader: it is removed from argv (re-execs below then pass an ordinary
 * command line on). Returns the new argc. */
static int wine_cli_drop_loader(int argc, char **argv)
{
    auto base = [](const char *p) { const char *s = strrchr(p, '/'); return s ? s + 1 : p; };
    const char *me = argv[0] ? base(argv[0]) : "";
    size_t n = strlen(me), k = strlen("-preloader");
    if (argc < 2 || n <= k || strcmp(me + n - k, "-preloader")) return argc;
    const char *l = base(argv[1]);
    if (strcmp(l, "wine") && strcmp(l, "wine64")) return argc;
    memmove(argv + 1, argv + 2, (size_t)(argc - 1) * sizeof *argv);   /* with the terminating NULL */
    return argc - 1;
}

/* a program named by a DOS path ("Z:\games\x.exe", "C:/x.exe"), as Wine accepts it: its Linux path in the
 * prefix, or NULL when it is not one (a Linux path, even a relative "c:" file that exists, stays as it is) */
static char *wine_cli_dos_program(const char *exe)
{
    if (!isalpha((unsigned char)exe[0]) || exe[1] != ':' || (exe[2] != '\\' && exe[2] != '/') || !access(exe, F_OK)) return NULL;
    if (!tt_prefix) {
        char buf[PATH_MAX];
        const char *p = prefix_path(buf, sizeof buf);
        char *rp = realpath(p, NULL);
        tt_prefix = rp ? rp : strdup(p);
    }
    return tt_win_to_unix(exe);
}

/* A program of the other architecture runs in the other runtime: the 64-bit titania hands 32-bit
 * programs to the 32-bit one (and back). .NET IL-only images stay in the 64-bit runtime, which
 * maps them as PE32+. Found through TITANIA32/TITANIA64, then in the installed layout
 * (<libdir>/titania/i386/titania next to <libdir>/titania/x86_64/titania, packaging/install.sh),
 * next to this binary ("titania32" / "titania"), then in the build tree (build32/titania, build/titania).
 * tt_other_runtime_candidates: those paths (empty: unset); the handle broker accepts both runtimes as peers. */
bool tt_other_runtime_candidates(char cand[4][PATH_MAX])
{
    const char *env = getenv(TT_64 ? "TITANIA32" : "TITANIA64");
    char self[PATH_MAX];
    ssize_t sl = readlink("/proc/self/exe", self, sizeof self - 1);
    if (sl <= 0) return false;
    self[sl] = 0;
    char *slash = strrchr(self, '/');
    if (!slash) return false;
    *slash = 0;
    snprintf(cand[0], PATH_MAX, "%s", env ? env : "");
    snprintf(cand[1], PATH_MAX, "%s/%s", self, TT_64 ? "titania32" : "titania");
    snprintf(cand[2], PATH_MAX, "%s/../%s/titania", self, TT_64 ? "i386" : "x86_64");
    snprintf(cand[3], PATH_MAX, "%s/../%s/titania", self, TT_64 ? "build32" : "build");
    return true;
}
static void run_in_other_runtime(char **argv, const char *exe)
{
    int fd = open(exe, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    uint8_t h[1024]; ssize_t n = read(fd, h, sizeof h); close(fd);
    if (n < 0x40 || h[0] != 'M' || h[1] != 'Z') return;
    uint32_t pe = *(uint32_t *)(h + 0x3C);
    if (pe + 24 + 0xE0 > (uint32_t)n || memcmp(h + pe, "PE\0\0", 4)) return;
    uint16_t machine = *(uint16_t *)(h + pe + 4);
    const uint8_t *oh = h + pe + 24;
    /* an IL-only PE32 image (AnyCPU) runs as 64-bit; one that requires 32 bits (COMIMAGE_FLAGS_32BITREQUIRED,
     * also set for "prefer 32-bit") or has native code (no COMIMAGE_FLAGS_ILONLY) runs in the 32-bit runtime */
    bool managed = false;
    uint32_t cor_rva = machine == 0x14C && *(uint16_t *)oh == 0x10B ? *(uint32_t *)(oh + 96 + 14 * 8) : 0;
    if (cor_rva) {
        uint16_t nsec = *(uint16_t *)(h + pe + 6), opt = *(uint16_t *)(h + pe + 20);
        uint32_t flags = 0;
        for (uint32_t i = 0, sec = pe + 24 + opt; i < nsec && sec + 40 * (i + 1) <= (uint32_t)n; i++) {
            const uint8_t *sh = h + sec + 40 * i;
            uint32_t va = *(uint32_t *)(sh + 12), vs = *(uint32_t *)(sh + 8), raw = *(uint32_t *)(sh + 20);
            if (!vs) vs = *(uint32_t *)(sh + 16);
            if (cor_rva < va || cor_rva - va >= vs) continue;
            int f = open(exe, O_RDONLY | O_CLOEXEC);
            if (f >= 0 && pread(f, &flags, 4, (off_t)raw + (cor_rva - va) + 16) != 4) flags = 0;
            if (f >= 0) close(f);
            break;
        }
        managed = (flags & 1) && !(flags & 2);
    }
    /* in the 32-bit runtime an AnyCPU program goes to the 64-bit one, as on 64-bit Windows; without a 64-bit
     * runtime it stays (as on 32-bit Windows) */
    bool other = TT_64 ? (machine == 0x14C && !managed) : (machine == 0x8664 || managed);
    if (!other) return;
    char cand[4][PATH_MAX];
    if (!tt_other_runtime_candidates(cand)) return;
    struct stat me;
    bool have_me = !stat("/proc/self/exe", &me);
    for (auto &c : cand) {
        if (!c[0] || access(c, X_OK)) continue;
        /* never this runtime itself: "<dir>/titania" next to the 32-bit runtime is the 32-bit runtime
         * (build32/titania, <libdir>/titania/i386/titania), and exec'ing it looped forever (bug: a
         * 32-bit program starting a 64-bit one, such as msiexec.exe, never ran) */
        struct stat st;
        if (have_me && !stat(c, &st) && st.st_dev == me.st_dev && st.st_ino == me.st_ino) continue;
        /* review 141 M1: the other runtime learns where this one is, so its handle broker accepts us (our parent: a
         * resume of its suspended start, DuplicateHandle into it) when we are not where it would look */
        char me_path[PATH_MAX];
        if (realpath("/proc/self/exe", me_path)) {
            /* under a preloader name (the EOS bootstrapper and the game it starts) the runtime's own name: later
             * children run as titania, not as Wine's preloader (review 184 L1) */
            char *sl = strrchr(me_path, '/');
            size_t bl = sl ? strlen(sl) : 0, k = strlen("-preloader");
            struct stat ts;
            if (sl && bl > k && !strcmp(sl + bl - k, "-preloader") && (size_t)(sl - me_path) + sizeof "/titania" <= sizeof me_path) {
                char own[PATH_MAX];
                snprintf(own, sizeof own, "%.*s/titania", (int)(sl - me_path), me_path);
                if (have_me && !stat(own, &ts) && ts.st_dev == me.st_dev && ts.st_ino == me.st_ino) strcpy(me_path, own);
            }
            setenv(TT_64 ? "TITANIA64" : "TITANIA32", me_path, 0);
        }
        argv[0] = c;
        execv(c, argv);
    }
    if (!TT_64 && managed) return;
    fprintf(stderr, "titania: %s is a %d-bit program and the %d-bit runtime was not found (make %s; or set %s)\n", exe,
            TT_64 ? 32 : 64, TT_64 ? 32 : 64, TT_64 ? "all32" : "runtime", TT_64 ? "TITANIA32" : "TITANIA64");
    exit(2);
}

int main(int argc, char **argv)
{
    argc = wine_cli_drop_loader(argc, argv);
    int ai = 1;
    while (ai < argc && argv[ai][0] == '-') {
        if (!strcmp(argv[ai], "--debug") || !strcmp(argv[ai], "-d")) tt_debug = 1;
        else if (!strcmp(argv[ai], "--imports")) tt_list_imports = true;
        else if (!strcmp(argv[ai], "--version")) { printf("titania 0.1.0 (%s, Wayland-only)\n", TT_64 ? "x86-64" : "i386"); return 0; }
        else if (!strcmp(argv[ai], "--clean-cache")) {
            extern int tt_image_cache_clean(void); extern void tt_vcredist_cache_clean(void);
            tt_vcredist_cache_clean();
            return tt_image_cache_clean();
        }
        else if (!strcmp(argv[ai], "--install-vcredist") || !strcmp(argv[ai], "--vcredist-job") || !strcmp(argv[ai], "--install-redist") ||
                 !strcmp(argv[ai], "--list-redist")) {
            extern int tt_vcredist_main(int argc, char **argv, int ai);
            return tt_vcredist_main(argc, argv, ai);
        }
        else if (!strcmp(argv[ai], "--redist-ui")) {
            /* the window of runtime installs (src/redist_ui.cpp): the builtin titaniasetup.exe of this runtime's
             * architecture in the prefix named last, with the arguments before it */
            if (ai + 2 >= argc) { fprintf(stderr, "usage: titania --redist-ui [--for NAME] [--failed ID REASON]... IDS PREFIX\n"); return 2; }
            extern void tt_builtin_programs_install(const char *prefix);
            char pfx[PATH_MAX], dir[PATH_MAX + 64], stub[PATH_MAX + 64];
            mkdirs(argv[argc - 1]);
            if (!realpath(argv[argc - 1], pfx)) { fprintf(stderr, "titania: cannot use the prefix %s\n", argv[argc - 1]); return 2; }
            const char *p = pfx;   /* absolute: the window and the install it runs agree on it whatever their directories */
            snprintf(dir, sizeof dir, "%s/drive_c/windows/%s", p, TT_64 ? "system32" : "SysWOW64");
            mkdirs(dir);
            tt_builtin_programs_install(p);
            snprintf(stub, sizeof stub, "%s/titaniasetup.exe", dir);
            setenv("TITANIA_PREFIX", p, 1);
            std::vector<char *> nargv;
            nargv.push_back(argv[0]);
            for (int i = 1; i < ai; i++) if (strcmp(argv[i], "--")) nargv.push_back(argv[i]);
            nargv.push_back((char *)"--"); nargv.push_back(stub);
            for (int i = ai + 1; i < argc - 1; i++) nargv.push_back(argv[i]);
            nargv.push_back(nullptr);
            char self[PATH_MAX]; ssize_t sl = readlink("/proc/self/exe", self, sizeof self - 1);
            if (sl > 0) { self[sl] = 0; execv(self, nargv.data()); }
            fprintf(stderr, "titania: cannot start the install window\n");
            return 2;
        }
        else if (!strcmp(argv[ai], "--open") || !strcmp(argv[ai], "--sync-shortcuts") || !strcmp(argv[ai], "--remove-shortcuts")) {
            extern int tt_shortcuts_main(int argc, char **argv, int ai);
            return tt_shortcuts_main(argc, argv, ai);
        }
        else if (!strcmp(argv[ai], "--ffmpeg")) {
#ifdef TT_HAVE_FFMPEG
            extern int tt_av_report(void);
            return tt_av_report();
#else
            fprintf(stderr, "titania: built without FFmpeg's headers: no video or compressed audio\n");
            return 1;
#endif
        }
        else if (!strcmp(argv[ai], "--check-exports")) {
            extern int tt_check_exports(void);
            return tt_check_exports();
        }
        else if (!strcmp(argv[ai], "--native-path")) {
            /* the Linux path of a Windows path in TITANIA_PREFIX, case resolved as a program's file
             * calls do; creates nothing (the Steam tool's getnativepath and run with C:\... paths) */
            if (ai + 1 >= argc) { fprintf(stderr, "titania: --native-path needs a path\n"); return 2; }
            char buf[PATH_MAX];
            const char *p = prefix_path(buf, sizeof buf);
            char *rp = realpath(p, NULL);
            tt_prefix = rp ? rp : strdup(p);
            char *r = tt_win_to_unix(argv[ai + 1]);
            if (!r) return 1;
            printf("%s\n", r);
            free(r);
            return 0;
        }
        else if (!strcmp(argv[ai], "--vk-devices")) {
            /* the host's Vulkan physical devices (amd_gpu.cpp tt_vk_has_device asks this in a child process) */
            printf("%d\n", tt_vk_device_count());
            return 0;
        }
        else if (!strcmp(argv[ai], "--resolve")) {
            /* stdin: "dll!name" lines; stdout: the ones no builtin table resolves (gen/wine_gap.py) */
            char line[512];
            while (fgets(line, sizeof line, stdin)) {
                line[strcspn(line, "\r\n")] = 0;
                char *bang = strchr(line, '!');
                if (!bang) continue;
                *bang = 0;
                if (!tt_builtin_lookup(line, bang + 1)) printf("%s!%s\n", line, bang + 1);
            }
            return 0;
        }
        else if (!strcmp(argv[ai], "--")) { ai++; break; }
        else break;
        ai++;
    }
    if (getenv("TITANIA_DEBUG")) tt_debug = atoi(getenv("TITANIA_DEBUG"));
    if (ai >= argc) {
        fprintf(stderr, "usage: titania [--debug] program.exe [args...]\n"
                        "       titania --imports program.exe   (list unresolved imports of it and its DLLs, run nothing)\n"
                        "       titania --native-path WINPATH (the Linux path of a Windows path in TITANIA_PREFIX)\n"
                        "       titania --resolve < names       (print the dll!name lines no builtin resolves)\n"
                        "       titania --check-exports         (list names two builtin tables export for one DLL)\n"
                        "       titania --ffmpeg                (where this runtime's FFmpeg comes from; exit 1: none)\n"
                        "       titania --clean-cache           (delete the image cache and cached installers, ~/.cache/titania)\n"
                        "       titania --install-vcredist [PFX] (install Microsoft's Visual C++ runtime into PFX)\n"
                        "       titania --install-redist IDS|all [PFX] (install the named redistributables into PFX)\n"
                        "       titania --list-redist [PFX]     (the redistributables Titania can install, and their state in PFX)\n"
                        "       titania --open FILE             (run a .exe/.lnk from the desktop; the prefix is the one FILE is in)\n"
                        "       titania --sync-shortcuts [PFX]  (menu entries for the Windows shortcuts of a prefix)\n"
                        "       titania --remove-shortcuts [PFX] (remove the menu entries Titania made, for PFX or all)\n"
                        "env: TITANIA_PREFIX, TITANIA_DLL_PATH (dirs with native DLLs, e.g. DXVK), TITANIA_FFMPEG_PATH (a dir with FFmpeg's\n"
                        "     libraries; TITANIA_FFMPEG=0: none), TITANIA_DEBUG, TITANIA_STRICT\n");
        return 2;
    }
    if (char *u = wine_cli_dos_program(argv[ai])) argv[ai] = u;   /* the program stays allocated for the process */
    exe_path = argv[ai];
    /* a Windows Installer package runs in msiexec.exe (the builtin stub in the prefix's system32) */
    if (strlen(exe_path) > 4 && !strcasecmp(exe_path + strlen(exe_path) - 4, ".msi") && !access(exe_path, R_OK)) {
        extern void tt_builtin_programs_install(const char *prefix);
        char buf[PATH_MAX], stub[PATH_MAX + 64], pkg[PATH_MAX];
        const char *p = prefix_path(buf, sizeof buf);
        mkdirs(p);
        snprintf(stub, sizeof stub, "%s/drive_c/windows/system32", p);
        mkdirs(stub);
        tt_builtin_programs_install(p);
        snprintf(stub, sizeof stub, "%s/drive_c/windows/system32/msiexec.exe", p);
        if (!realpath(exe_path, pkg)) snprintf(pkg, sizeof pkg, "%s", exe_path);
        std::vector<char *> nargv;
        nargv.push_back(argv[0]);
        for (int i = 1; i < ai; i++) if (strcmp(argv[i], "--")) nargv.push_back(argv[i]);   /* Titania's own options stay */
        nargv.push_back((char *)"--"); nargv.push_back(stub); nargv.push_back((char *)"/i"); nargv.push_back(pkg);
        for (int i = ai + 1; i < argc; i++) nargv.push_back(argv[i]);
        nargv.push_back(nullptr);
        char self[PATH_MAX]; ssize_t sl = readlink("/proc/self/exe", self, sizeof self - 1);
        if (sl > 0) { self[sl] = 0; execv(self, nargv.data()); }
        fprintf(stderr, "titania: cannot start msiexec for %s\n", exe_path);
        return 2;
    }
    /* a program is a regular file: a FIFO or device by that name blocked the first open() forever (review 88 L5) */
    { struct stat st; if (access(exe_path, R_OK) != 0 || stat(exe_path, &st) || !S_ISREG(st.st_mode)) { fprintf(stderr, "titania: cannot read %s\n", exe_path); return 2; } }
    /* a game's BattlEye launcher started directly (Steam's launch option): the builtin belauncher.exe runs in its
     * place, as CreateProcess does it for one a program starts (src/anticheat.cpp; with BattlEye on, the
     * default, and a BattlEye runtime). The original's path goes along as a Z: path */
    int launcher = 0;
    {
        extern int tt_anticheat_launcher(const char *unix_exe);
        extern void tt_anticheat_main_program(int kind);
        extern void tt_builtin_programs_install(const char *prefix);
        extern bool tt_belauncher_install(const char *prefix);
        char real[PATH_MAX];
        launcher = tt_anticheat_launcher(exe_path);   /* 0 at once with both switches off; else stat()s in the program's directory */
        tt_anticheat_main_program(launcher);          /* the EOS pieces are scoped by it (anticheat.cpp) */
        if (!getenv("PROTON_ORIG_LAUNCHER_NAME") && !getenv("TITANIA_SPAWN_FD") && launcher == 3 && realpath(exe_path, real)) {
            char buf[PATH_MAX], stub[PATH_MAX + 64];
            const char *p = prefix_path(buf, sizeof buf);
            mkdirs(p);
            snprintf(stub, sizeof stub, "%s/drive_c/windows/system32", p);
            mkdirs(stub);
            tt_builtin_programs_install(p);
            tt_belauncher_install(p);
            snprintf(stub, sizeof stub, "%s/drive_c/windows/system32/belauncher.exe", p);
            struct stat sst;
            if (stat(stub, &sst) || !S_ISREG(sst.st_mode)) {   /* a prefix that cannot take the stub: the launcher runs as before */
                tt_log("anticheat: cannot install belauncher.exe in %s: the game's BattlEye launcher runs as it is\n", p);
            } else {
                std::string orig = std::string("Z:") + real;
                for (char &c : orig) if (c == '/') c = '\\';
                setenv("PROTON_ORIG_LAUNCHER_NAME", orig.c_str(), 1);
                std::vector<char *> nargv;
                nargv.push_back(argv[0]);
                for (int i = 1; i < ai; i++) if (strcmp(argv[i], "--")) nargv.push_back(argv[i]);   /* Titania's own options stay (review 88 L6) */
                nargv.push_back((char *)"--"); nargv.push_back(stub);
                for (int i = ai + 1; i < argc; i++) nargv.push_back(argv[i]);
                nargv.push_back(nullptr);
                char self[PATH_MAX]; ssize_t sl = readlink("/proc/self/exe", self, sizeof self - 1);
                if (sl > 0) { self[sl] = 0; execv(self, nargv.data()); }
                unsetenv("PROTON_ORIG_LAUNCHER_NAME");   /* could not start it: the game's launcher runs as it is */
            }
        }
    }
    run_in_other_runtime(argv, exe_path);
    if (launcher == 2) eos_bootstrapper_as_preloader(argv);   /* the image stays in this runtime */
    { extern void tt_address_space_init(const char *exe, char **argv); tt_address_space_init(exe_path, argv); }   /* before anything is mapped for the program */
    /* The program's main thread starts now and waits until the process is set up: its id is what a parent's
     * CreateProcess reports, and the parent waits for it (the setup below takes 3-6 ms, the start before it 7) */
    { extern void tt_proton_host_env_init(void); tt_proton_host_env_init(); }   /* host setenv: before the first thread */
    pthread_attr_t a; pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, 16u << 20);
    pthread_t th;
    pthread_create(&th, &a, win_main_thread_early, NULL);
    pid_t early;
    while (!(early = __atomic_load_n(&main_early_tid, __ATOMIC_ACQUIRE))) tt_futex_wait((uint32_t *)&main_early_tid, 0, NULL);
    tt_spawn_publish_tid_early((DWORD)early);
    signal(SIGPIPE, SIG_IGN);   /* a write to a closed pipe or socket fails with an error, as on Windows */
    /* TITANIA_ABORT_AFTER=<seconds>: after that long, log every Windows thread's stack
     * (module+offset frames) and dump core (host stacks through coredumpctl; gdb cannot attach) */
    if (const char *s = getenv("TITANIA_ABORT_AFTER")) {
        static unsigned secs; secs = (unsigned)atoi(s);
        pthread_t th;
        if (secs) pthread_create(&th, NULL, [](void *) -> void * {
            sleep(secs);
            extern void tt_dump_thread_stacks(void);
            tt_log("TITANIA_ABORT_AFTER: thread stacks\n");
            tt_dump_thread_stacks();
            sleep(1);
            tt_log("TITANIA_ABORT_AFTER: aborting\n");
            signal(SIGABRT, SIG_DFL); abort();
        }, NULL);
    }
    /* other processes of this user may read our memory (ReadProcessMemory: crash reporters,
     * debuggers, anti-cheat-free tools), as same-user processes can on Windows; under Yama
     * ptrace_scope 1 that otherwise works only from an ancestor */
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
    tt_suspend_init();
    peb_init();
    tt_spawn_child_init();
    { extern void tt_hbroker_start(void); tt_hbroker_start(); }   /* after the inherited handles took their values */
    tt_init_environment(argc - ai, argv + ai, exe_path);
    { extern void tt_proton_process_init(void); tt_proton_process_init(); }
    {   /* the process affinity is final now (PROTON_CPU_TOPOLOGY): the CPUs Windows reports, what an unpinned thread runs on */
        extern void tt_affinity_snapshot(void); tt_affinity_snapshot();
        char n[16]; snprintf(n, sizeof n, "%d", tt_ncpus()); tt_env_set("NUMBER_OF_PROCESSORS", n);
        *(ULONG *)(tt_peb + PEB_NumberOfProcessors) = (ULONG)tt_ncpus();
    }
    { extern void tt_syscall_init(const char *exe); tt_syscall_init(exe_path); }   /* after KUSER_SHARED_DATA, before the first Windows thread */
    __atomic_store_n(&main_go, 1, __ATOMIC_RELEASE);
    tt_futex_wake(&main_go, 1);
    pthread_join(th, NULL);
    return exit_status;
}

TT_EXPORTS("kernel32", process,
    TT_X(CreateThread), TT_X(ResumeThread), TT_X(SuspendThread), TT_X(TitaniaRegionTest), TT_X(GetThreadPriorityBoost), TT_X(ExitThread), TT_X(FreeLibraryAndExitThread), TT_X(GetExitCodeThread),
    TT_X(GetThreadId), TT_X(GetCurrentThreadId), TT_X(GetCurrentProcessId), TT_X(GetCurrentThread), TT_X(GetCurrentProcess),
    TT_X(NtCurrentTeb), TT_X(GetProcessId), TT_X(SetProcessAffinityMask), TT_X(SetThreadPriority), TT_X(GetThreadPriority), TT_X(SetThreadPriorityBoost),
    TT_X(SetPriorityClass), TT_X(GetPriorityClass), TT_X(SetThreadAffinityMask), TT_X(GetProcessAffinityMask),
    TT_X(SwitchToThread), TT_X(GetCurrentProcessorNumber), TT_X(SetThreadDescription), TT_X(GetThreadDescription), TT_X(IsWow64Process),
    TT_X(ExitProcess), TT_X(TerminateProcess), TT_X(TerminateThread),
    TT_X(GetEnvironmentVariableA), TT_X(GetEnvironmentVariableW), TT_X(SetEnvironmentVariableA), TT_X(SetEnvironmentVariableW),
    TT_X(GetEnvironmentStringsA), TT_X(GetEnvironmentStringsW), { "GetEnvironmentStrings", (void *)tt_GetEnvironmentStringsA }, TT_X(FreeEnvironmentStringsA), TT_X(FreeEnvironmentStringsW),
    TT_X(ExpandEnvironmentStringsA), TT_X(ExpandEnvironmentStringsW),
    TT_X(GetCommandLineA), TT_X(GetCommandLineW), TT_X(GetStartupInfoA), TT_X(GetStartupInfoW))

/* ntdll bits DXVK & CRTs look up with GetProcAddress */
/* TRUE from the start of ExitProcess's shutdown (Windows' LdrpShutdownInProgress) */
static WINAPI BOOLEAN tt_RtlDllShutdownInProgress(void) { return shutdown_in_progress != 0; }
/* timer resolution in 100ns units; Linux hrtimers give us ~0.5ms effective sleeps already. The value
 * reported is what waits deliver, not the period of the clocks in KUSER_SHARED_DATA (kuser.cpp: 1 ms
 * by default, never finer) */
static WINAPI NTSTATUS tt_NtQueryTimerResolution(ULONG *min, ULONG *max, ULONG *cur)
{
    if (!min || !max || !cur) return (NTSTATUS)0xC0000005;   /* STATUS_ACCESS_VIOLATION, nothing written */
    *min = 156250; *max = 5000; *cur = 5000;
    return 0;
}
/* a request drives the KUSER clock period like timeBeginPeriod (misc.cpp); the reported resolution
 * stays 0.5 ms, which is what our waits deliver whatever was requested */
static WINAPI NTSTATUS tt_NtSetTimerResolution(ULONG want, BOOLEAN set, ULONG *cur)
{
    extern LONG tt_timer_resolution_request(ULONG want, bool set);
    if (!cur) return (NTSTATUS)0xC0000005;   /* STATUS_ACCESS_VIOLATION before any change */
    NTSTATUS st = (NTSTATUS)tt_timer_resolution_request(want, set != 0);
    *cur = 5000;
    return st;
}
TT_EXPORTS("ntdll", ntdll_misc, TT_X(RtlUserThreadStart), TT_X(RtlDllShutdownInProgress), TT_X(NtQueryTimerResolution), TT_X(NtSetTimerResolution))

/* TITANIA_DEBUG: catch unmaps (from Titania code: libc's internal ones are not interposed) that
 * would take a live thread's TEB with them */
extern "C" int munmap(void *addr, size_t len)
{
    if (tt_debug) {
        uint8_t *a = (uint8_t *)addr, *e = a + len;
        pthread_mutex_lock(&tt_threads_lock);
        for (tt_thread *t = tt_threads; t; t = t->next)
            if (!t->finished && t->teb && t->teb < e && t->teb + TEB_SIZE > a) {
                pthread_mutex_unlock(&tt_threads_lock);
                void *c0 = __builtin_return_address(0);
                Dl_info di = {};
                dladdr(c0, &di);
                tt_log("munmap(%p, %#zx) would unmap the TEB of thread %d; caller %p (%s+%#lx)\n", addr, len, (int)t->tid, c0,
                       di.dli_sname ? di.dli_sname : "titania", (unsigned long)((uint8_t *)c0 - (uint8_t *)(di.dli_sname ? di.dli_saddr : di.dli_fbase)));
                errno = EINVAL;
                return -1;
            }
        pthread_mutex_unlock(&tt_threads_lock);
    }
    return (int)syscall(SYS_munmap, addr, len);
}
