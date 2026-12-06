/*
 * rstrtmgr.dll: Windows Restart Manager API.
 *
 * Manages Restart Manager sessions (RmStartSession / RmJoinSession / RmEndSession), registered
 * resources (files, processes, services), real Linux /proc lock inspection in RmGetList
 * (/proc/<pid>/fd, /proc/<pid>/exe, /proc/<pid>/maps), filter management (RmAddFilter /
 * RmRemoveFilter / RmGetFilterList), and safe shutdown/restart/cancel lifecycle.
 */
#include "titania.h"
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <climits>
#include <cstring>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

constexpr DWORD RM_ERR_SUCCESS              = 0;
constexpr DWORD RM_ERR_INVALID_HANDLE       = 6;
constexpr DWORD RM_ERR_NOT_ENOUGH_MEMORY    = 8;
constexpr DWORD RM_ERR_INVALID_PARAMETER    = 87;
constexpr DWORD RM_ERR_BAD_ARGUMENTS        = 160;
constexpr DWORD RM_ERR_MORE_DATA            = 234;
constexpr DWORD RM_ERR_MAX_SESSIONS_REACHED = 353;
constexpr DWORD RM_ERR_NOACCESS             = 998;
constexpr DWORD RM_ERR_CANCELLED            = 1223;

constexpr size_t RM_MAX_SESSIONS            = 64;
constexpr size_t RM_SESSION_KEY_LEN_        = 16;
constexpr size_t CCH_RM_SESSION_KEY_        = RM_SESSION_KEY_LEN_ * 2; /* 32 */
constexpr size_t CCH_RM_MAX_APP_NAME_       = 255;
constexpr size_t CCH_RM_MAX_SVC_NAME_       = 63;
constexpr UINT   RM_MAX_REG_ITEMS           = 65536;
constexpr size_t RM_MAX_WSTRING_LEN         = 32768;

/* RM_APP_STATUS */
constexpr ULONG RM_STATUS_UNKNOWN           = 0x0;
constexpr ULONG RM_STATUS_RUNNING           = 0x1;
constexpr ULONG RM_STATUS_STOPPED           = 0x2;
constexpr ULONG RM_STATUS_RESTARTED         = 0x8;
constexpr ULONG RM_STATUS_SHUTDOWN_MASKED   = 0x40;
constexpr ULONG RM_STATUS_RESTART_MASKED    = 0x80;

/* RM_SHUTDOWN_TYPE */
constexpr ULONG RM_FORCE_SHUTDOWN           = 0x1;
constexpr ULONG RM_SHUTDOWN_ONLY_REGISTERED = 0x10;

/* RM_APP_TYPE */
constexpr DWORD RM_APP_UNKNOWN              = 0;
constexpr DWORD RM_APP_MAIN_WINDOW          = 1;
constexpr DWORD RM_APP_OTHER_WINDOW         = 2;
constexpr DWORD RM_APP_SERVICE              = 3;
constexpr DWORD RM_APP_EXPLORER             = 4;
constexpr DWORD RM_APP_CONSOLE              = 5;
constexpr DWORD RM_APP_CRITICAL             = 1000;

/* RM_REBOOT_REASON */
constexpr DWORD RM_REBOOT_NONE              = 0x0;
constexpr DWORD RM_REBOOT_DETECTED_SELF     = 0x10;

/* RM_FILTER_TRIGGER */
constexpr DWORD RM_FILTER_TRIGGER_INVALID   = 0;
constexpr DWORD RM_FILTER_TRIGGER_FILE      = 1;
constexpr DWORD RM_FILTER_TRIGGER_PROCESS   = 2;
constexpr DWORD RM_FILTER_TRIGGER_SERVICE   = 3;

/* RM_FILTER_ACTION */
constexpr DWORD RM_FILTER_ACTION_INVALID    = 0;
constexpr DWORD RM_FILTER_ACTION_NO_RESTART = 1;
constexpr DWORD RM_FILTER_ACTION_NO_SHUTDOWN = 2;

struct RM_FILETIME_ {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};
static_assert(sizeof(RM_FILETIME_) == 8, "RM_FILETIME ABI size");

struct RM_UNIQUE_PROCESS_ {
    DWORD        dwProcessId;
    RM_FILETIME_ ProcessStartTime;
};
static_assert(sizeof(RM_UNIQUE_PROCESS_) == 12, "RM_UNIQUE_PROCESS ABI size");

struct RM_PROCESS_INFO_ {
    RM_UNIQUE_PROCESS_ Process;
    WCHAR              strAppName[CCH_RM_MAX_APP_NAME_ + 1];
    WCHAR              strServiceShortName[CCH_RM_MAX_SVC_NAME_ + 1];
    DWORD              ApplicationType;
    ULONG              AppStatus;
    DWORD              TSSessionId;
    BOOL               bRestartable;
};
static_assert(sizeof(RM_PROCESS_INFO_) == 668, "RM_PROCESS_INFO ABI size");

struct RM_FILTER_INFO_ {
    DWORD FilterAction;
    DWORD FilterTrigger;
    DWORD cbNextOffset;
    union {
        WCHAR             *strFilename;
        RM_UNIQUE_PROCESS_ Process;
        WCHAR             *strServiceShortName;
    };
};
static_assert(sizeof(RM_FILTER_INFO_) == (TT_64 ? 32 : 24), "RM_FILTER_INFO ABI size");

/* Windows SDK RestartManager.h declares RM_WRITE_STATUS_CALLBACK without WINAPI -> __cdecl */
typedef void (CDECL *RM_WRITE_STATUS_CALLBACK_)(UINT nPercentComplete);

/* ---- UTF-16 & path helpers ---- */

static inline uint64_t ft_to_u64(RM_FILETIME_ ft)
{
    return (uint64_t)ft.dwLowDateTime | ((uint64_t)ft.dwHighDateTime << 32);
}

static inline RM_FILETIME_ u64_to_ft(uint64_t v)
{
    RM_FILETIME_ ft;
    ft.dwLowDateTime = (DWORD)(v & 0xFFFFFFFFu);
    ft.dwHighDateTime = (DWORD)(v >> 32);
    return ft;
}

static inline WCHAR wascii_lower(WCHAR c)
{
    return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + ('a' - 'A')) : c;
}

static bool wcs_ieq(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        if (wascii_lower((WCHAR)a[i]) != wascii_lower((WCHAR)b[i])) return false;
    }
    return true;
}

static bool read_guest_wstr(const WCHAR *p, std::u16string &out, DWORD *err)
{
    if (!p) { *err = RM_ERR_BAD_ARGUMENTS; return false; }
    size_t len = 0;
    if (!tt_safe_wcsnlen(p, RM_MAX_WSTRING_LEN, &len)) {
        *err = RM_ERR_NOACCESS;
        return false;
    }
    if (len >= RM_MAX_WSTRING_LEN) {
        *err = RM_ERR_BAD_ARGUMENTS;
        return false;
    }
    out.assign((const char16_t *)p, len);
    return true;
}

static std::string u16_to_utf8(const std::u16string &ws)
{
    if (ws.empty()) return {};
    char *u = tt_w2u((const WCHAR *)ws.data(), (int)ws.size());
    if (!u) return {};
    std::string s(u);
    free(u);
    return s;
}

static std::string win_u16_to_unix(const std::u16string &ws)
{
    std::string u8 = u16_to_utf8(ws);
    if (u8.empty()) return {};
    char *up = tt_win_to_unix(u8.c_str());
    if (!up) return {};
    std::string res(up);
    free(up);
    return res;
}

static void copy_utf8_to_wbuf(const std::string &s, WCHAR *dst, size_t cap)
{
    if (cap == 0) return;
    dst[0] = 0;
    if (s.empty()) return;
    int needed = tt_utf8_to_utf16(s.c_str(), (int)s.size(), nullptr, 0);
    if (needed <= 0) return;
    std::vector<WCHAR> tmp((size_t)needed);
    int n = tt_utf8_to_utf16(s.c_str(), (int)s.size(), tmp.data(), needed);
    if (n <= 0) return;
    size_t copy = std::min<size_t>((size_t)n, cap - 1);
    memcpy(dst, tmp.data(), copy * sizeof(WCHAR));
    dst[copy] = 0;
}

static void copy_u16_to_wbuf(const std::u16string &s, WCHAR *dst, size_t cap)
{
    if (cap == 0) return;
    size_t copy = std::min<size_t>(s.size(), cap - 1);
    if (copy > 0) memcpy(dst, s.data(), copy * sizeof(WCHAR));
    dst[copy] = 0;
}

static std::string basename_any(const std::string &path)
{
    size_t p = path.find_last_of("/\\");
    return (p == std::string::npos) ? path : path.substr(p + 1);
}

/* ---- /proc inspection helpers ---- */

static bool read_all_eintr(const char *path, std::string &out, size_t max_bytes = 262144)
{
    out.clear();
    int fd;
    do {
        fd = open(path, O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    char buf[4096];
    while (out.size() < max_bytes) {
        size_t want = std::min(sizeof(buf), max_bytes - out.size());
        ssize_t r;
        do {
            r = read(fd, buf, want);
        } while (r < 0 && errno == EINTR);
        if (r < 0) { close(fd); return false; }
        if (r == 0) break;
        out.append(buf, (size_t)r);
    }
    close(fd);
    return true;
}

struct ProcStatInfo {
    pid_t    ppid = 0;
    uint64_t start_ticks = 0;
    char     state = 0;
    std::string comm;
};

static bool read_proc_stat(pid_t pid, ProcStatInfo &info)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%u/stat", (unsigned)pid);
    std::string s;
    if (!read_all_eintr(path, s, 4096) || s.empty()) return false;
    size_t lp = s.find('(');
    size_t rp = s.rfind(')');
    if (lp == std::string::npos || rp == std::string::npos || rp <= lp) return false;
    info.comm = s.substr(lp + 1, rp - lp - 1);
    const char *p = s.c_str() + rp + 1;
    while (*p == ' ') p++;
    if (!*p) return false;
    info.state = *p++;
    if (info.state == 'Z' || info.state == 'X') return false; /* zombie / dead */
    unsigned long long v[23] = {};
    for (int f = 4; f <= 22; f++) {
        char *end = nullptr;
        v[f] = strtoull(p, &end, 10);
        if (end == p) return false;
        p = end;
    }
    info.ppid = (pid_t)v[4];
    info.start_ticks = (uint64_t)v[22];
    return true;
}

/* Matches src/kernel32_sysinfo.cpp's boot_to_filetime so GetProcessTimes matches RM_UNIQUE_PROCESS */
static RM_FILETIME_ ticks_to_filetime(uint64_t start_ticks)
{
    long hz = sysconf(_SC_CLK_TCK);
    if (hz <= 0) hz = 100;
    uint64_t since_boot = start_ticks * 10000000ull / (uint64_t)hz;
    struct timespec now = {}, boot = {};
    clock_gettime(CLOCK_REALTIME, &now);
    clock_gettime(CLOCK_BOOTTIME, &boot);
    uint64_t real = (uint64_t)now.tv_sec * 10000000ull + (uint64_t)now.tv_nsec / 100 + 116444736000000000ull;
    uint64_t up = (uint64_t)boot.tv_sec * 10000000ull + (uint64_t)boot.tv_nsec / 100;
    uint64_t ft = (real >= up) ? (real - up + since_boot) : since_boot;
    return u64_to_ft(ft);
}

static bool start_time_matches(RM_FILETIME_ expected, RM_FILETIME_ actual)
{
    uint64_t e = ft_to_u64(expected);
    if (e == 0) return true;
    uint64_t a = ft_to_u64(actual);
    uint64_t diff = (e > a) ? (e - a) : (a - e);
    /* Allow up to 5 seconds tolerance for CLOCK_REALTIME vs CLOCK_BOOTTIME jitter */
    return diff <= 50000000ull;
}

static std::string proc_friendly_name(pid_t pid, const ProcStatInfo &st_info)
{
    if (pid == getpid() && tt_main_module && tt_main_module->win_path) {
        size_t len = tt_wcslen(tt_main_module->win_path);
        std::u16string wp((const char16_t *)tt_main_module->win_path, len);
        std::string bn = basename_any(u16_to_utf8(wp));
        if (!bn.empty()) return bn;
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%u/cmdline", (unsigned)pid);
    std::string cmd;
    if (read_all_eintr(path, cmd, 8192) && !cmd.empty()) {
        std::vector<std::string> args;
        size_t i = 0;
        while (i < cmd.size()) {
            size_t z = cmd.find('\0', i);
            if (z == std::string::npos) z = cmd.size();
            if (z > i) args.push_back(cmd.substr(i, z - i));
            i = z + 1;
        }
        /* For Titania child processes, argv[0] is titania and a later arg is the .exe */
        for (size_t k = 1; k < args.size(); k++) {
            const std::string &a = args[k];
            if (a.size() >= 4) {
                std::string tail = a.substr(a.size() - 4);
                for (char &ch : tail) ch = (char)tolower((unsigned char)ch);
                if (tail == ".exe") {
                    std::string bn = basename_any(a);
                    if (!bn.empty()) return bn;
                }
            }
        }
        if (!args.empty()) {
            std::string bn = basename_any(args[0]);
            if (!bn.empty()) return bn;
        }
    }
    return st_info.comm.empty() ? std::string("process") : st_info.comm;
}

static std::string proc_exe_unix_path(pid_t pid)
{
    if (pid == getpid() && tt_main_module && tt_main_module->unix_path) {
        return std::string(tt_main_module->unix_path);
    }
    char linkp[64], buf[PATH_MAX];
    snprintf(linkp, sizeof(linkp), "/proc/%u/exe", (unsigned)pid);
    ssize_t n = readlink(linkp, buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf, (size_t)n);
}

struct DevIno {
    dev_t dev;
    ino_t ino;
    bool operator==(const DevIno &o) const { return dev == o.dev && ino == o.ino; }
};

struct DevInoHash {
    size_t operator()(const DevIno &k) const
    {
        return std::hash<uint64_t>()((uint64_t)k.dev) ^ (std::hash<uint64_t>()((uint64_t)k.ino) * 0x9e3779b97f4a7c15ull);
    }
};

static bool pid_holds_any_target(pid_t pid, const std::unordered_set<DevIno, DevInoHash> &targets)
{
    if (targets.empty()) return false;

    /* 1. Check /proc/<pid>/fd via fstatat (follows symlink directly to underlying inode) */
    char fddir_path[64];
    snprintf(fddir_path, sizeof(fddir_path), "/proc/%u/fd", (unsigned)pid);
    DIR *d = opendir(fddir_path);
    if (d) {
        int dfd = dirfd(d);
        struct dirent *de;
        while ((de = readdir(d)) != nullptr) {
            if (de->d_name[0] == '.') continue;
            struct stat st = {};
            if (fstatat(dfd, de->d_name, &st, 0) == 0) {
                if (targets.count({ st.st_dev, st.st_ino })) {
                    closedir(d);
                    return true;
                }
            }
        }
        closedir(d);
    }

    /* 2. Check /proc/<pid>/exe */
    char exep[64];
    snprintf(exep, sizeof(exep), "/proc/%u/exe", (unsigned)pid);
    struct stat est = {};
    if (stat(exep, &est) == 0 && targets.count({ est.st_dev, est.st_ino }))
        return true;

    /* 3. Stream /proc/<pid>/maps line-by-line (no truncation cap for large processes) */
    char mapsp[64];
    snprintf(mapsp, sizeof(mapsp), "/proc/%u/maps", (unsigned)pid);
    FILE *mf = fopen(mapsp, "re");
    if (mf) {
        char line[1024];
        bool skip_rest = false;
        bool matched = false;
        while (fgets(line, sizeof(line), mf)) {
            size_t len = strlen(line);
            bool has_nl = (len > 0 && line[len - 1] == '\n');
            if (skip_rest) {
                if (has_nl) skip_rest = false;
                continue;
            }
            if (!has_nl) skip_rest = true;
            /* Format: start-end perms offset maj:min inode [pathname] */
            const char *p = line;
            const char *end = line + len;
            int fields = 0;
            while (p < end && fields < 3) {
                while (p < end && *p != ' ' && *p != '\t') p++;
                while (p < end && (*p == ' ' || *p == '\t')) p++;
                fields++;
            }
            unsigned maj = 0, min = 0;
            unsigned long long ino = 0;
            if (fields == 3 && p < end && sscanf(p, "%x:%x %llu", &maj, &min, &ino) == 3 && ino != 0) {
                if (targets.count({ makedev(maj, min), (ino_t)ino })) {
                    matched = true;
                    break;
                }
            }
        }
        fclose(mf);
        if (matched) return true;
    }
    return false;
}

/* ---- Session state ---- */

struct RmRegFile {
    std::u16string win_path;
    std::string    unix_path;
};

struct RmFilterEntry {
    DWORD              action = RM_FILTER_ACTION_INVALID;
    DWORD              trigger = RM_FILTER_TRIGGER_INVALID;
    std::u16string     str;       /* module filename or service short name */
    std::string        unix_path; /* resolved unix path for file filter */
    RM_UNIQUE_PROCESS_ proc = {};
};

struct StoppedProcInfo {
    RM_UNIQUE_PROCESS_ proc = {};
    std::string        app_name;
    std::string        exe_unix;
};

struct RmSession {
    std::u16string key;
    uint32_t       refcount = 1;
    bool           ended = false;
    std::atomic<bool> cancelled{ false };

    std::vector<RmRegFile>                        files;
    std::vector<RM_UNIQUE_PROCESS_>               processes;
    std::vector<std::u16string>                   services;
    std::vector<RmFilterEntry>                    filters;
    std::unordered_map<DWORD, StoppedProcInfo>    stopped_procs;
};

struct RmHandleEntry {
    std::shared_ptr<RmSession> session;
    bool is_primary = false;
};

pthread_mutex_t rm_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<DWORD, RmHandleEntry> rm_handles;
std::unordered_map<std::string, std::shared_ptr<RmSession>> rm_sessions_by_key;
DWORD rm_next_handle = 1;

static std::string key_to_upper_ascii(const std::u16string &k)
{
    std::string out;
    out.reserve(k.size());
    for (char16_t ch : k) {
        if (ch >= 'a' && ch <= 'f') out.push_back((char)(ch - 'a' + 'A'));
        else if ((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'F')) out.push_back((char)ch);
        else return {};
    }
    return out;
}

static bool generate_session_key(WCHAR out_key[CCH_RM_SESSION_KEY_ + 1], std::string &upper_ascii)
{
    uint8_t bytes[RM_SESSION_KEY_LEN_];
    ssize_t got = 0;
    while (got < (ssize_t)sizeof(bytes)) {
        ssize_t r = getrandom(bytes + got, sizeof(bytes) - (size_t)got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            /* Fallback: clock + pid mix if getrandom unavailable */
            struct timespec ts = {};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t seed = (uint64_t)ts.tv_nsec ^ ((uint64_t)ts.tv_sec << 21) ^ ((uint64_t)getpid() << 32) ^ (uint64_t)(uintptr_t)out_key;
            for (size_t i = (size_t)got; i < sizeof(bytes); i++) {
                seed = seed * 6364136223846793005ull + 1442695040888963407ull;
                bytes[i] = (uint8_t)(seed >> 56);
            }
            break;
        }
        got += r;
    }
    static const char hex[] = "0123456789ABCDEF";
    upper_ascii.clear();
    upper_ascii.reserve(CCH_RM_SESSION_KEY_);
    for (size_t i = 0; i < RM_SESSION_KEY_LEN_; i++) {
        char hi = hex[(bytes[i] >> 4) & 0xF];
        char lo = hex[bytes[i] & 0xF];
        upper_ascii.push_back(hi);
        upper_ascii.push_back(lo);
        out_key[i * 2]     = (WCHAR)hi;
        out_key[i * 2 + 1] = (WCHAR)lo;
    }
    out_key[CCH_RM_SESSION_KEY_] = 0;
    return true;
}

static std::shared_ptr<RmSession> lookup_session_locked(DWORD handle)
{
    auto it = rm_handles.find(handle);
    if (it == rm_handles.end()) return nullptr;
    if (!it->second.session || it->second.session->ended) return nullptr;
    return it->second.session;
}

static DWORD alloc_handle_locked()
{
    for (uint32_t tries = 0; tries < 0x10000u; tries++) {
        DWORD h = rm_next_handle++;
        if (h == 0) h = rm_next_handle++;
        if (rm_handles.find(h) == rm_handles.end()) return h;
    }
    return 0;
}

struct SessionSnapshot {
    std::vector<RmRegFile>                     files;
    std::vector<RM_UNIQUE_PROCESS_>            processes;
    std::vector<std::u16string>                services;
    std::vector<RmFilterEntry>                 filters;
    std::unordered_map<DWORD, StoppedProcInfo> stopped_procs;
};

static bool filter_matches_proc(const RmFilterEntry &flt, DWORD pid, RM_FILETIME_ start_time,
                                const std::string &app_name, const std::string &exe_unix,
                                const std::u16string &svc_name)
{
    if (flt.trigger == RM_FILTER_TRIGGER_PROCESS) {
        return flt.proc.dwProcessId == pid && start_time_matches(flt.proc.ProcessStartTime, start_time);
    }
    if (flt.trigger == RM_FILTER_TRIGGER_SERVICE) {
        return !svc_name.empty() && wcs_ieq(flt.str, svc_name);
    }
    if (flt.trigger == RM_FILTER_TRIGGER_FILE) {
        if (!flt.unix_path.empty() && !exe_unix.empty()) {
            struct stat st1 = {}, st2 = {};
            if (stat(flt.unix_path.c_str(), &st1) == 0 && stat(exe_unix.c_str(), &st2) == 0) {
                if (st1.st_dev == st2.st_dev && st1.st_ino == st2.st_ino) return true;
            }
            if (flt.unix_path == exe_unix) return true;
        }
        /* Also compare basenames case-insensitively (e.g. caller filtered "foo.exe" or full Win path) */
        std::string fbn = basename_any(u16_to_utf8(flt.str));
        if (!fbn.empty() && !app_name.empty() && strcasecmp(fbn.c_str(), app_name.c_str()) == 0)
            return true;
    }
    return false;
}

struct DiscoveredApp {
    RM_PROCESS_INFO_ info;
    std::string      app_name;
    std::string      exe_unix;
    uint64_t         start_ticks = 0;
    bool             no_shutdown = false;
    bool             no_restart = false;
    bool             is_self = false;
    pid_t            ppid = 0;
};

static void discover_affected_apps(const SessionSnapshot &snap, std::vector<DiscoveredApp> &out, DWORD &reboot_reasons)
{
    out.clear();
    reboot_reasons = RM_REBOOT_NONE;

    /* Resolve registered files to (st_dev, st_ino) */
    std::unordered_set<DevIno, DevInoHash> target_inodes;
    for (const auto &rf : snap.files) {
        std::string up = rf.unix_path;
        struct stat st = {};
        if (up.empty() || stat(up.c_str(), &st) != 0) {
            std::string fresh = win_u16_to_unix(rf.win_path);
            if (!fresh.empty() && stat(fresh.c_str(), &st) == 0) {
                up = std::move(fresh);
                target_inodes.insert({ st.st_dev, st.st_ino });
            }
        } else {
            target_inodes.insert({ st.st_dev, st.st_ino });
        }
        if (!up.empty()) {
            char resolved[PATH_MAX];
            if (realpath(up.c_str(), resolved)) {
                struct stat rst = {};
                if (stat(resolved, &rst) == 0) {
                    target_inodes.insert({ rst.st_dev, rst.st_ino });
                }
            }
        }
    }

    std::unordered_set<DWORD> seen_pids;
    std::vector<pid_t> matched_pids;

    /* 1. Explicitly registered RM_UNIQUE_PROCESS entries (alive or previously stopped by RmShutdown) */
    for (const auto &rp : snap.processes) {
        if (rp.dwProcessId == 0 || rp.dwProcessId == (DWORD)-1 || rp.dwProcessId > (DWORD)INT_MAX) continue;
        ProcStatInfo psi;
        if (read_proc_stat((pid_t)rp.dwProcessId, psi)) {
            RM_FILETIME_ actual_start = ticks_to_filetime(psi.start_ticks);
            if (!start_time_matches(rp.ProcessStartTime, actual_start)) continue;
            if (seen_pids.insert(rp.dwProcessId).second)
                matched_pids.push_back((pid_t)rp.dwProcessId);
        } else {
            auto sit = snap.stopped_procs.find(rp.dwProcessId);
            if (sit != snap.stopped_procs.end() &&
                start_time_matches(rp.ProcessStartTime, sit->second.proc.ProcessStartTime)) {
                if (seen_pids.insert(rp.dwProcessId).second)
                    matched_pids.push_back((pid_t)rp.dwProcessId);
            }
        }
    }

    /* 2. Scan /proc for processes holding open fds / mappings / exe to registered files */
    if (!target_inodes.empty()) {
        DIR *proc = opendir("/proc");
        if (proc) {
            struct dirent *de;
            while ((de = readdir(proc)) != nullptr) {
                if (!isdigit((unsigned char)de->d_name[0])) continue;
                char *end = nullptr;
                unsigned long ul = strtoul(de->d_name, &end, 10);
                if (!end || *end != '\0' || ul == 0 || ul > (unsigned long)INT_MAX) continue;
                pid_t pid = (pid_t)ul;
                if (seen_pids.count((DWORD)pid)) continue;
                if (pid_holds_any_target(pid, target_inodes)) {
                    if (seen_pids.insert((DWORD)pid).second)
                        matched_pids.push_back(pid);
                }
            }
            closedir(proc);
        }
    }

    /* 3. Include processes previously shut down by RmShutdown in this session */
    for (const auto &kv : snap.stopped_procs) {
        DWORD pid = kv.first;
        if (pid > 0 && pid <= (DWORD)INT_MAX && seen_pids.insert(pid).second)
            matched_pids.push_back((pid_t)pid);
    }

    pid_t self_pid = getpid();
    for (pid_t pid : matched_pids) {
        ProcStatInfo psi;
        bool alive = read_proc_stat(pid, psi);
        auto sit = snap.stopped_procs.find((DWORD)pid);
        bool was_stopped = (sit != snap.stopped_procs.end());
        if (!alive && !was_stopped) continue;
        /* If PID was stopped by us and is now alive as a different (reused) process, report our stopped record */
        bool same_alive = alive;
        if (alive && was_stopped &&
            !start_time_matches(sit->second.proc.ProcessStartTime, ticks_to_filetime(psi.start_ticks))) {
            same_alive = false;
        }

        DiscoveredApp da = {};
        da.info.Process.dwProcessId = (DWORD)pid;
        if (same_alive) {
            da.info.Process.ProcessStartTime = ticks_to_filetime(psi.start_ticks);
            da.start_ticks = psi.start_ticks;
            da.ppid = psi.ppid;
            da.is_self = (pid == self_pid);
            da.app_name = proc_friendly_name(pid, psi);
            da.exe_unix = proc_exe_unix_path(pid);
        } else {
            da.info.Process.ProcessStartTime = sit->second.proc.ProcessStartTime;
            da.start_ticks = 0;
            da.ppid = 0;
            da.is_self = false;
            da.app_name = sit->second.app_name.empty() ? std::string("process") : sit->second.app_name;
            da.exe_unix = sit->second.exe_unix;
        }
        copy_utf8_to_wbuf(da.app_name, da.info.strAppName, CCH_RM_MAX_APP_NAME_ + 1);
        da.info.strServiceShortName[0] = 0;

        da.info.ApplicationType = RM_APP_CONSOLE;
        da.info.AppStatus = same_alive ? RM_STATUS_RUNNING : RM_STATUS_STOPPED;
        da.info.TSSessionId = 1;
        da.info.bRestartable = da.is_self ? FALSE : TRUE;

        std::u16string empty_svc;
        for (const auto &flt : snap.filters) {
            if (filter_matches_proc(flt, (DWORD)pid, da.info.Process.ProcessStartTime, da.app_name, da.exe_unix, empty_svc)) {
                if (flt.action == RM_FILTER_ACTION_NO_SHUTDOWN) {
                    da.no_shutdown = true;
                    da.info.AppStatus |= RM_STATUS_SHUTDOWN_MASKED;
                } else if (flt.action == RM_FILTER_ACTION_NO_RESTART) {
                    da.no_restart = true;
                    da.info.AppStatus |= RM_STATUS_RESTART_MASKED;
                    da.info.bRestartable = FALSE;
                }
            }
        }

        if (da.is_self) {
            reboot_reasons |= RM_REBOOT_DETECTED_SELF;
        }
        out.push_back(std::move(da));
    }
}

static inline size_t align_up(size_t v, size_t a)
{
    return (v + (a - 1)) & ~(a - 1);
}

} // namespace

/* ================================================================== exports */

static WINAPI DWORD tt_RmStartSession(DWORD *pSessionHandle, DWORD dwSessionFlags, WCHAR *strSessionKey)
{
    if (dwSessionFlags != 0) return RM_ERR_BAD_ARGUMENTS;
    if (!pSessionHandle || !strSessionKey) return RM_ERR_BAD_ARGUMENTS;
    if (!tt_mem_writable(pSessionHandle, sizeof(DWORD))) return RM_ERR_NOACCESS;
    if (!tt_mem_writable(strSessionKey, (CCH_RM_SESSION_KEY_ + 1) * sizeof(WCHAR))) return RM_ERR_NOACCESS;

    WCHAR key_w[CCH_RM_SESSION_KEY_ + 1];
    std::string key_ascii;
    generate_session_key(key_w, key_ascii);

    auto sess = std::make_shared<RmSession>();
    sess->key.assign((const char16_t *)key_w, CCH_RM_SESSION_KEY_);

    DWORD handle = 0;
    {
        tt::ScopedLock lock(rm_lock);
        if (rm_sessions_by_key.size() >= RM_MAX_SESSIONS)
            return RM_ERR_MAX_SESSIONS_REACHED;
        handle = alloc_handle_locked();
        if (handle == 0) return RM_ERR_NOT_ENOUGH_MEMORY;
        rm_handles[handle] = { sess, true };
        rm_sessions_by_key[key_ascii] = sess;
    }

    *pSessionHandle = handle;
    memcpy(strSessionKey, key_w, (CCH_RM_SESSION_KEY_ + 1) * sizeof(WCHAR));
    return RM_ERR_SUCCESS;
}

static WINAPI DWORD tt_RmJoinSession(DWORD *pSessionHandle, const WCHAR *strSessionKey)
{
    if (!pSessionHandle || !strSessionKey) return RM_ERR_BAD_ARGUMENTS;
    if (!tt_mem_writable(pSessionHandle, sizeof(DWORD))) return RM_ERR_NOACCESS;

    std::u16string key_u16;
    DWORD err = RM_ERR_SUCCESS;
    if (!read_guest_wstr(strSessionKey, key_u16, &err)) return err;
    if (key_u16.size() != CCH_RM_SESSION_KEY_) return RM_ERR_BAD_ARGUMENTS;
    std::string key_ascii = key_to_upper_ascii(key_u16);
    if (key_ascii.size() != CCH_RM_SESSION_KEY_) return RM_ERR_BAD_ARGUMENTS;

    DWORD handle = 0;
    {
        tt::ScopedLock lock(rm_lock);
        auto it = rm_sessions_by_key.find(key_ascii);
        if (it == rm_sessions_by_key.end() || !it->second || it->second->ended)
            return RM_ERR_INVALID_HANDLE;
        handle = alloc_handle_locked();
        if (handle == 0) return RM_ERR_NOT_ENOUGH_MEMORY;
        it->second->refcount++;
        rm_handles[handle] = { it->second, false };
    }

    *pSessionHandle = handle;
    return RM_ERR_SUCCESS;
}

static WINAPI DWORD tt_RmEndSession(DWORD dwSessionHandle)
{
    tt::ScopedLock lock(rm_lock);
    auto it = rm_handles.find(dwSessionHandle);
    if (it == rm_handles.end()) return RM_ERR_INVALID_HANDLE;

    auto sess = it->second.session;
    bool primary = it->second.is_primary;
    rm_handles.erase(it);

    if (sess) {
        if (sess->refcount > 0) sess->refcount--;
        if (primary || sess->refcount == 0) {
            sess->ended = true;
            std::string key_ascii = key_to_upper_ascii(sess->key);
            auto kit = rm_sessions_by_key.find(key_ascii);
            if (kit != rm_sessions_by_key.end() && kit->second == sess)
                rm_sessions_by_key.erase(kit);
            /* Evict any remaining secondary handles for this ended session so RmSession does not leak */
            for (auto hit = rm_handles.begin(); hit != rm_handles.end(); ) {
                if (hit->second.session == sess) hit = rm_handles.erase(hit);
                else ++hit;
            }
        }
    }
    return RM_ERR_SUCCESS;
}

static WINAPI DWORD tt_RmRegisterResources(DWORD dwSessionHandle,
                                           UINT nFiles, const WCHAR *const *rgsFileNames,
                                           UINT nApplications, const RM_UNIQUE_PROCESS_ *rgApplications,
                                           UINT nServices, const WCHAR *const *rgsServiceNames)
{
    if (nFiles > RM_MAX_REG_ITEMS || nApplications > RM_MAX_REG_ITEMS || nServices > RM_MAX_REG_ITEMS)
        return RM_ERR_BAD_ARGUMENTS;
    if (nFiles > 0 && !rgsFileNames) return RM_ERR_BAD_ARGUMENTS;
    if (nApplications > 0 && !rgApplications) return RM_ERR_BAD_ARGUMENTS;
    if (nServices > 0 && !rgsServiceNames) return RM_ERR_BAD_ARGUMENTS;

    /* Probe and copy all guest inputs before taking rm_lock */
    std::vector<RmRegFile> new_files;
    if (nFiles > 0) {
        size_t arr_bytes = (size_t)nFiles * sizeof(const WCHAR *);
        if (!tt_mem_readable(rgsFileNames, arr_bytes)) return RM_ERR_NOACCESS;
        new_files.reserve(nFiles);
        for (UINT i = 0; i < nFiles; i++) {
            std::u16string wp;
            DWORD err = RM_ERR_SUCCESS;
            if (!read_guest_wstr(rgsFileNames[i], wp, &err)) return err;
            if (wp.empty()) return RM_ERR_BAD_ARGUMENTS;
            RmRegFile rf;
            rf.win_path = std::move(wp);
            rf.unix_path = win_u16_to_unix(rf.win_path);
            new_files.push_back(std::move(rf));
        }
    }

    std::vector<RM_UNIQUE_PROCESS_> new_procs;
    if (nApplications > 0) {
        size_t arr_bytes = 0;
        if (__builtin_mul_overflow((size_t)nApplications, sizeof(RM_UNIQUE_PROCESS_), &arr_bytes))
            return RM_ERR_BAD_ARGUMENTS;
        if (!tt_mem_readable(rgApplications, arr_bytes)) return RM_ERR_NOACCESS;
        new_procs.assign(rgApplications, rgApplications + nApplications);
    }

    std::vector<std::u16string> new_svcs;
    if (nServices > 0) {
        size_t arr_bytes = (size_t)nServices * sizeof(const WCHAR *);
        if (!tt_mem_readable(rgsServiceNames, arr_bytes)) return RM_ERR_NOACCESS;
        new_svcs.reserve(nServices);
        for (UINT i = 0; i < nServices; i++) {
            std::u16string sn;
            DWORD err = RM_ERR_SUCCESS;
            if (!read_guest_wstr(rgsServiceNames[i], sn, &err)) return err;
            if (sn.empty()) return RM_ERR_BAD_ARGUMENTS;
            new_svcs.push_back(std::move(sn));
        }
    }

    tt::ScopedLock lock(rm_lock);
    auto sess = lookup_session_locked(dwSessionHandle);
    if (!sess) return RM_ERR_INVALID_HANDLE;

    for (auto &rf : new_files) {
        bool dup = false;
        for (const auto &ex : sess->files) {
            if (wcs_ieq(ex.win_path, rf.win_path)) { dup = true; break; }
        }
        if (!dup) sess->files.push_back(std::move(rf));
    }
    for (const auto &rp : new_procs) {
        bool dup = false;
        for (const auto &ex : sess->processes) {
            if (ex.dwProcessId == rp.dwProcessId &&
                ft_to_u64(ex.ProcessStartTime) == ft_to_u64(rp.ProcessStartTime)) {
                dup = true;
                break;
            }
        }
        if (!dup) sess->processes.push_back(rp);
    }
    for (auto &sn : new_svcs) {
        bool dup = false;
        for (const auto &ex : sess->services) {
            if (wcs_ieq(ex, sn)) { dup = true; break; }
        }
        if (!dup) sess->services.push_back(std::move(sn));
    }

    return RM_ERR_SUCCESS;
}

static WINAPI DWORD tt_RmGetList(DWORD dwSessionHandle, UINT *pnProcInfoNeeded, UINT *pnProcInfo,
                                 RM_PROCESS_INFO_ *rgAffectedApps, DWORD *lpdwRebootReasons)
{
    if (!pnProcInfoNeeded || !pnProcInfo || !lpdwRebootReasons) return RM_ERR_BAD_ARGUMENTS;
    if (!tt_mem_writable(pnProcInfoNeeded, sizeof(UINT)) ||
        !tt_mem_writable(pnProcInfo, sizeof(UINT)) ||
        !tt_mem_writable(lpdwRebootReasons, sizeof(DWORD)))
        return RM_ERR_NOACCESS;

    UINT cap = *pnProcInfo;
    if (cap > 0) {
        if (!rgAffectedApps) return RM_ERR_BAD_ARGUMENTS;
        size_t out_bytes = 0;
        if (__builtin_mul_overflow((size_t)cap, sizeof(RM_PROCESS_INFO_), &out_bytes))
            return RM_ERR_BAD_ARGUMENTS;
        if (!tt_mem_writable(rgAffectedApps, out_bytes)) return RM_ERR_NOACCESS;
    }

    SessionSnapshot snap;
    {
        tt::ScopedLock lock(rm_lock);
        auto sess = lookup_session_locked(dwSessionHandle);
        if (!sess) return RM_ERR_INVALID_HANDLE;
        snap.files = sess->files;
        snap.processes = sess->processes;
        snap.services = sess->services;
        snap.filters = sess->filters;
        snap.stopped_procs = sess->stopped_procs;
    }

    std::vector<DiscoveredApp> apps;
    DWORD reboot_reasons = RM_REBOOT_NONE;
    discover_affected_apps(snap, apps, reboot_reasons);

    *pnProcInfoNeeded = (UINT)apps.size();
    *lpdwRebootReasons = reboot_reasons;

    if (apps.empty()) {
        *pnProcInfo = 0;
        return RM_ERR_SUCCESS;
    }

    if (cap < apps.size()) {
        for (UINT i = 0; i < cap; i++)
            rgAffectedApps[i] = apps[i].info;
        *pnProcInfo = cap;
        return RM_ERR_MORE_DATA;
    }

    for (size_t i = 0; i < apps.size(); i++)
        rgAffectedApps[i] = apps[i].info;
    *pnProcInfo = (UINT)apps.size();
    return RM_ERR_SUCCESS;
}

static WINAPI DWORD tt_RmShutdown(DWORD dwSessionHandle, ULONG lActionFlags, RM_WRITE_STATUS_CALLBACK_ fnStatus)
{
    if (lActionFlags & ~(RM_FORCE_SHUTDOWN | RM_SHUTDOWN_ONLY_REGISTERED))
        return RM_ERR_BAD_ARGUMENTS;

    std::shared_ptr<RmSession> sess;
    SessionSnapshot snap;
    {
        tt::ScopedLock lock(rm_lock);
        sess = lookup_session_locked(dwSessionHandle);
        if (!sess) return RM_ERR_INVALID_HANDLE;
        sess->cancelled.store(false, std::memory_order_release);
        snap.files = sess->files;
        snap.processes = sess->processes;
        snap.services = sess->services;
        snap.filters = sess->filters;
        snap.stopped_procs = sess->stopped_procs;
    }

    if (fnStatus) fnStatus(0);
    if (sess->cancelled.load(std::memory_order_acquire)) return RM_ERR_CANCELLED;

    std::vector<DiscoveredApp> apps;
    DWORD reboot_reasons = RM_REBOOT_NONE;
    discover_affected_apps(snap, apps, reboot_reasons);

    std::vector<StoppedProcInfo> newly_stopped;
    auto commit_stopped = [&]() {
        if (newly_stopped.empty()) return;
        tt::ScopedLock lock(rm_lock);
        if (!sess->ended) {
            for (auto &sp : newly_stopped)
                sess->stopped_procs[sp.proc.dwProcessId] = std::move(sp);
        }
        newly_stopped.clear();
    };

    pid_t self_pid = getpid();
    size_t total = apps.size();
    for (size_t i = 0; i < total; i++) {
        if (sess->cancelled.load(std::memory_order_acquire)) {
            commit_stopped();
            return RM_ERR_CANCELLED;
        }
        const auto &da = apps[i];
        DWORD pid = da.info.Process.dwProcessId;
        if (!da.no_shutdown && !da.is_self && (da.info.AppStatus & RM_STATUS_RUNNING) &&
            pid > 1 && pid <= (DWORD)INT_MAX) {
            /* Safety: only signal verified Titania child processes; never touch unrelated host OS processes */
            DWORD child_il = 0;
            bool is_our_child = tt_spawn_child_il((pid_t)pid, &child_il);
            if (!is_our_child && da.ppid == self_pid && da.start_ticks != 0) {
                /* Re-verify ppid and start_ticks immediately before kill() to narrow PID-reuse TOCTOU */
                ProcStatInfo cur_psi;
                if (read_proc_stat((pid_t)pid, cur_psi) &&
                    cur_psi.ppid == self_pid && cur_psi.start_ticks == da.start_ticks) {
                    is_our_child = true;
                }
            }
            if (is_our_child) {
                int sig = (lActionFlags & RM_FORCE_SHUTDOWN) ? SIGKILL : SIGTERM;
                if (kill((pid_t)pid, sig) == 0 || errno == ESRCH) {
                    newly_stopped.push_back({ da.info.Process, da.app_name, da.exe_unix });
                }
            }
        }
        if (fnStatus && total > 0) {
            UINT pct = (UINT)(((i + 1) * 90) / total);
            fnStatus(pct);
        }
    }

    commit_stopped();

    if (sess->cancelled.load(std::memory_order_acquire)) return RM_ERR_CANCELLED;
    if (fnStatus) fnStatus(100);
    return RM_ERR_SUCCESS;
}

static WINAPI DWORD tt_RmRestart(DWORD dwSessionHandle, DWORD dwRestartFlags, RM_WRITE_STATUS_CALLBACK_ fnStatus)
{
    if (dwRestartFlags != 0) return RM_ERR_BAD_ARGUMENTS;

    std::shared_ptr<RmSession> sess;
    {
        tt::ScopedLock lock(rm_lock);
        sess = lookup_session_locked(dwSessionHandle);
        if (!sess) return RM_ERR_INVALID_HANDLE;
        sess->cancelled.store(false, std::memory_order_release);
    }

    if (fnStatus) fnStatus(0);
    if (sess->cancelled.load(std::memory_order_acquire)) return RM_ERR_CANCELLED;
    if (fnStatus) fnStatus(100);
    return RM_ERR_SUCCESS;
}

static WINAPI DWORD tt_RmCancelCurrentTask(DWORD dwSessionHandle)
{
    tt::ScopedLock lock(rm_lock);
    auto sess = lookup_session_locked(dwSessionHandle);
    if (!sess) return RM_ERR_INVALID_HANDLE;
    sess->cancelled.store(true, std::memory_order_release);
    return RM_ERR_SUCCESS;
}

static WINAPI DWORD tt_RmAddFilter(DWORD dwSessionHandle, const WCHAR *strModuleName,
                                   const RM_UNIQUE_PROCESS_ *pProcess, const WCHAR *strServiceShortName,
                                   DWORD FilterAction)
{
    if (FilterAction != RM_FILTER_ACTION_NO_RESTART && FilterAction != RM_FILTER_ACTION_NO_SHUTDOWN)
        return RM_ERR_BAD_ARGUMENTS;

    int non_null = (strModuleName != nullptr) + (pProcess != nullptr) + (strServiceShortName != nullptr);
    if (non_null != 1) return RM_ERR_BAD_ARGUMENTS;

    RmFilterEntry entry;
    entry.action = FilterAction;
    if (strModuleName) {
        DWORD err = RM_ERR_SUCCESS;
        if (!read_guest_wstr(strModuleName, entry.str, &err)) return err;
        if (entry.str.empty()) return RM_ERR_BAD_ARGUMENTS;
        entry.trigger = RM_FILTER_TRIGGER_FILE;
        entry.unix_path = win_u16_to_unix(entry.str);
    } else if (pProcess) {
        if (!tt_mem_readable(pProcess, sizeof(RM_UNIQUE_PROCESS_))) return RM_ERR_NOACCESS;
        entry.trigger = RM_FILTER_TRIGGER_PROCESS;
        entry.proc = *pProcess;
    } else {
        DWORD err = RM_ERR_SUCCESS;
        if (!read_guest_wstr(strServiceShortName, entry.str, &err)) return err;
        if (entry.str.empty()) return RM_ERR_BAD_ARGUMENTS;
        entry.trigger = RM_FILTER_TRIGGER_SERVICE;
    }

    tt::ScopedLock lock(rm_lock);
    auto sess = lookup_session_locked(dwSessionHandle);
    if (!sess) return RM_ERR_INVALID_HANDLE;

    for (auto &ex : sess->filters) {
        if (ex.trigger != entry.trigger) continue;
        bool same = false;
        if (ex.trigger == RM_FILTER_TRIGGER_PROCESS) {
            same = (ex.proc.dwProcessId == entry.proc.dwProcessId &&
                    ft_to_u64(ex.proc.ProcessStartTime) == ft_to_u64(entry.proc.ProcessStartTime));
        } else {
            same = wcs_ieq(ex.str, entry.str);
        }
        if (same) {
            ex.action = entry.action;
            return RM_ERR_SUCCESS;
        }
    }
    sess->filters.push_back(std::move(entry));
    return RM_ERR_SUCCESS;
}

static WINAPI DWORD tt_RmRemoveFilter(DWORD dwSessionHandle, const WCHAR *strModuleName,
                                      const RM_UNIQUE_PROCESS_ *pProcess, const WCHAR *strServiceShortName)
{
    int non_null = (strModuleName != nullptr) + (pProcess != nullptr) + (strServiceShortName != nullptr);
    if (non_null != 1) return RM_ERR_BAD_ARGUMENTS;

    DWORD trigger = RM_FILTER_TRIGGER_INVALID;
    std::u16string target_str;
    RM_UNIQUE_PROCESS_ target_proc = {};
    if (strModuleName) {
        DWORD err = RM_ERR_SUCCESS;
        if (!read_guest_wstr(strModuleName, target_str, &err)) return err;
        trigger = RM_FILTER_TRIGGER_FILE;
    } else if (pProcess) {
        if (!tt_mem_readable(pProcess, sizeof(RM_UNIQUE_PROCESS_))) return RM_ERR_NOACCESS;
        target_proc = *pProcess;
        trigger = RM_FILTER_TRIGGER_PROCESS;
    } else {
        DWORD err = RM_ERR_SUCCESS;
        if (!read_guest_wstr(strServiceShortName, target_str, &err)) return err;
        trigger = RM_FILTER_TRIGGER_SERVICE;
    }

    tt::ScopedLock lock(rm_lock);
    auto sess = lookup_session_locked(dwSessionHandle);
    if (!sess) return RM_ERR_INVALID_HANDLE;

    auto &vec = sess->filters;
    vec.erase(std::remove_if(vec.begin(), vec.end(), [&](const RmFilterEntry &ex) {
        if (ex.trigger != trigger) return false;
        if (trigger == RM_FILTER_TRIGGER_PROCESS) {
            return ex.proc.dwProcessId == target_proc.dwProcessId &&
                   ft_to_u64(ex.proc.ProcessStartTime) == ft_to_u64(target_proc.ProcessStartTime);
        }
        return wcs_ieq(ex.str, target_str);
    }), vec.end());
    return RM_ERR_SUCCESS;
}

static WINAPI DWORD tt_RmGetFilterList(DWORD dwSessionHandle, BYTE *pbFilterBuf, DWORD cbFilterBuf,
                                       DWORD *cbFilterBufNeeded)
{
    if (!cbFilterBufNeeded) return RM_ERR_BAD_ARGUMENTS;
    if (!tt_mem_writable(cbFilterBufNeeded, sizeof(DWORD))) return RM_ERR_NOACCESS;
    if (cbFilterBuf > 0) {
        if (!pbFilterBuf) return RM_ERR_BAD_ARGUMENTS;
        if (!tt_mem_writable(pbFilterBuf, cbFilterBuf)) return RM_ERR_NOACCESS;
    }

    std::vector<RmFilterEntry> filters;
    {
        tt::ScopedLock lock(rm_lock);
        auto sess = lookup_session_locked(dwSessionHandle);
        if (!sess) return RM_ERR_INVALID_HANDLE;
        filters = sess->filters;
    }

    if (filters.empty()) {
        *cbFilterBufNeeded = 0;
        return RM_ERR_SUCCESS;
    }

    constexpr size_t kAlign = alignof(RM_FILTER_INFO_);
    size_t total = 0;
    std::vector<size_t> entry_sizes;
    entry_sizes.reserve(filters.size());
    for (const auto &f : filters) {
        size_t str_bytes = 0;
        if (f.trigger == RM_FILTER_TRIGGER_FILE || f.trigger == RM_FILTER_TRIGGER_SERVICE) {
            size_t chars = f.str.size() + 1;
            if (__builtin_mul_overflow(chars, sizeof(WCHAR), &str_bytes))
                return RM_ERR_NOT_ENOUGH_MEMORY;
        }
        size_t sz = 0;
        if (__builtin_add_overflow(sizeof(RM_FILTER_INFO_), str_bytes, &sz))
            return RM_ERR_NOT_ENOUGH_MEMORY;
        sz = align_up(sz, kAlign);
        if (__builtin_add_overflow(total, sz, &total) || total > (size_t)UINT32_MAX)
            return RM_ERR_NOT_ENOUGH_MEMORY;
        entry_sizes.push_back(sz);
    }

    *cbFilterBufNeeded = (DWORD)total;
    if (!pbFilterBuf || cbFilterBuf < (DWORD)total)
        return RM_ERR_MORE_DATA;

    memset(pbFilterBuf, 0, total);
    size_t off = 0;
    for (size_t i = 0; i < filters.size(); i++) {
        const auto &f = filters[i];
        size_t esz = entry_sizes[i];
        auto *info = (RM_FILTER_INFO_ *)(pbFilterBuf + off);
        info->FilterAction = f.action;
        info->FilterTrigger = f.trigger;
        info->cbNextOffset = (i + 1 < filters.size()) ? (DWORD)esz : 0;

        if (f.trigger == RM_FILTER_TRIGGER_PROCESS) {
            info->Process = f.proc;
        } else {
            WCHAR *str_dst = (WCHAR *)(pbFilterBuf + off + sizeof(RM_FILTER_INFO_));
            copy_u16_to_wbuf(f.str, str_dst, f.str.size() + 1);
            if (f.trigger == RM_FILTER_TRIGGER_FILE)
                info->strFilename = str_dst;
            else
                info->strServiceShortName = str_dst;
        }
        off += esz;
    }
    return RM_ERR_SUCCESS;
}

static HANDLE rm_reserved_heap = nullptr;
static DWORD  rm_reserved_heap_bytes = 0;

static WINAPI DWORD tt_RmReserveHeap(DWORD *pSize)
{
    constexpr DWORD kDefaultReserve = 64u * 1024u;
    constexpr DWORD kMaxReserve = 256u * 1024u * 1024u;
    DWORD req = kDefaultReserve;
    if (pSize) {
        if (!tt_mem_readable(pSize, sizeof(DWORD)))
            return RM_ERR_INVALID_PARAMETER;
        req = *pSize;
    }
    if (req > kMaxReserve)
        return RM_ERR_NOT_ENOUGH_MEMORY;

    tt::ScopedLock lock(rm_lock);
    if (req == 0) {
        if (rm_reserved_heap) {
            typedef BOOL (WINAPI *hdest_t)(HANDLE);
            if (auto pDestroy = (hdest_t)tt_builtin_lookup("kernel32", "HeapDestroy"))
                pDestroy(rm_reserved_heap);
            rm_reserved_heap = nullptr;
            rm_reserved_heap_bytes = 0;
        }
        return RM_ERR_SUCCESS;
    }
    if (rm_reserved_heap && rm_reserved_heap_bytes >= req)
        return RM_ERR_SUCCESS;

    typedef HANDLE (WINAPI *hcreate_t)(DWORD, SIZE_T, SIZE_T);
    typedef BOOL   (WINAPI *hdest_t)(HANDLE);
    auto pCreate = (hcreate_t)tt_builtin_lookup("kernel32", "HeapCreate");
    auto pDestroy = (hdest_t)tt_builtin_lookup("kernel32", "HeapDestroy");
    if (!pCreate)
        return RM_ERR_NOT_ENOUGH_MEMORY;
    HANDLE h = pCreate(0, (SIZE_T)req, 0);
    if (!h)
        return RM_ERR_NOT_ENOUGH_MEMORY;
    if (rm_reserved_heap && pDestroy)
        pDestroy(rm_reserved_heap);
    rm_reserved_heap = h;
    rm_reserved_heap_bytes = req;
    return RM_ERR_SUCCESS;
}

TT_EXPORTS("rstrtmgr", rstrtmgr,
    TT_X(RmStartSession),
    TT_X(RmJoinSession),
    TT_X(RmEndSession),
    TT_X(RmRegisterResources),
    TT_X(RmGetList),
    TT_X(RmShutdown),
    TT_X(RmRestart),
    TT_X(RmCancelCurrentTask),
    TT_X(RmAddFilter),
    TT_X(RmRemoveFilter),
    TT_X(RmGetFilterList),
    TT_X(RmReserveHeap))
