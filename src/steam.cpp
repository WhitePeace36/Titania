/*
 * Steam bridge setup: what a Proton prefix and Proton's steam.exe give a Steam game, so that the
 * game's steam_api(64).dll finds the running Linux Steam client.
 *
 * steam_api(64).dll (Steamworks SDK) on Windows:
 *   - SteamAPI_IsSteamRunning: HKCU\Software\Valve\Steam\ActiveProcess "pid", OpenProcess +
 *     GetExitCodeProcess == STILL_ACTIVE;
 *   - SteamAPI_Init: loads the client from ActiveProcess "SteamClientDll64" ("SteamClientDll" for
 *     32-bit) and asks it for ISteamClient ("Could not determine Steam client install directory" /
 *     "Steam API initialization failed" when the key is missing).
 * Proton provides this with wine.inf (SteamPath, SteamExe, ActiveProcess\SteamClientDll(64),
 * SteamPath, HKLM\Software\Wow6432Node\Valve\Steam\InstallPath), its prefix setup (Steam's legacycompat
 * steamclient(64).dll, GameOverlayRenderer(64).dll, Steam.dll and SteamService.exe as steam.exe copied into
 * C:\Program Files (x86)\Steam) and steam.exe (the game's parent: ActiveProcess "pid" = its own pid).
 * Titania has no steam.exe process, so "pid" names the Linux Steam
 * client itself (~/.steam/steam.pid, checked to be a running "steam" process), which to the game is a process
 * steam.exe that it can ask, and nothing else (proclist.h TT_SCOPE_HOST). When Steam is not running, "pid" is 0,
 * which is what Windows Steam leaves there when it exits. The files are symlinks to Steam's copies, so
 * a Steam update is picked up. Loading such a steamclient(64).dll is redirected to Proton's
 * lsteamclient (loader.cpp steam_redirect; Titania's own build when no Proton has one, src/proton.cpp), whose Linux
 * half loads ~/.steam/sdk64/steamclient.so.
 *
 * When: at process start, before any DLL of the program runs (Steam's DRM wrapper reads the key from
 * the program's entry point), only for a Steam game or compat-tool helper (SteamAppId, SteamGameId,
 * SteamOverlayGameId, STEAM_COMPAT_APP_ID, a valid STEAM_COMPAT_CLIENT_INSTALL_PATH, or a steam_appid.txt
 * beside the program; the install-path env is inherited by every child of a Steam launch, which is deliberate:
 * SteamService and iscriptevaluator run without SteamAppId), only with a Steam installation (STEAM_COMPAT_CLIENT_INSTALL_PATH, ~/.steam/root,
 * ~/.local/share/Steam), and not with PROTON_DISABLE_LSTEAMCLIENT=1. Values are written only when they differ.
 * Reused by the Steam package (topic 93): call tt_steam_bridge_setup with the program's unix path.
 */
#include "titania.h"
#include "nls.h"
#include "proclist.h"
#include "util/fd_io.h"
#include "util/open_eintr.h"
#include "util/poll_eintr.h"
#include "util/runtime_exe.h"
#include "util/task_children.h"
#include "util/try_alloc.h"
#include "util/readlink_str.h"
#include "util/win_id.h"
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <string>
#include <vector>

extern const char *tt_prefix_run_dir(void);   /* orpc.cpp */
extern bool tt_is_passive_explorer(const tt_procinfo &p);   /* services.cpp */

bool tt_steam_game(const char *unix_exe);
uint64_t tt_proc_start(pid_t pid);   /* hbroker.cpp */
bool tt_proc_alive(pid_t pid, uint64_t start);
extern uint64_t tt_reg_generation(void);   /* registry.cpp */
struct tt_stage_item { const char *dst_name; const char *src; };
void tt_stage_files_at(int dirfd, const tt_stage_item *items, size_t count,
                       const char *manifest_rel, const char *stamp_rel, const char *src_dir,
                       bool (*is_legacy_link)(const char *tgt, int dirfd, const char *ename, void *ctx));   /* proton.cpp */
bool tt_stage_is_owned(const char *unix_path, const char *dst_name, const char *manifest_rel);

namespace {
typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *close_t)(HANDLE);
#define TT_API(dll, name, ...) ({ static void *tt_slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#define TT_ADV(name, ...) TT_API("advapi32", name, __VA_ARGS__)
const HANDLE HKCU_ = (HANDLE)(LONG_PTR)(LONG)0x80000001;
const HANDLE HKLM_ = (HANDLE)(LONG_PTR)(LONG)0x80000002;
const DWORD KEY_WOW64_64KEY_ = 0x0100;
const DWORD KEY_WOW64_32KEY_ = 0x0200;
const char BRIDGE_EXE_SUFFIX[] = "/legacycompat/SteamService.exe";

bool env_set(const char *n) { const char *v = getenv(n); return v && *v; }
bool is_dir(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISDIR(st.st_mode); }

/* the Steam installation: the one Steam told us about, else the usual places */
std::string steam_root(void)
{
    if (const char *c = getenv("STEAM_COMPAT_CLIENT_INSTALL_PATH")) if (*c == '/' && is_dir(std::string(c) + "/legacycompat")) return c;
    const char *h = getenv("HOME");
    if (!h || *h != '/') return "";
    for (const char *sub : { "/.steam/root", "/.local/share/Steam", "/.steam/steam" }) {
        std::string r = std::string(h) + sub;
        if (is_dir(r + "/legacycompat")) return r;
    }
    return "";
}

/* the running Linux Steam client's pid, or 0: ~/.steam/steam.pid, and the process must be "steam" (a stale
 * file can name a recycled pid) */
DWORD steam_pid(void)
{
    const char *h = getenv("HOME");
    if (!h) return 0;
    static constexpr char suffix[] = "/.steam/steam.pid";
    const size_t hlen = strlen(h);
    char sbuf[PATH_MAX];
    tt::TryBuf hbuf;
    const char *path = sbuf;
    if (hlen <= sizeof sbuf - sizeof suffix) {
        memcpy(sbuf, h, hlen);
        memcpy(sbuf + hlen, suffix, sizeof suffix);
    } else {
        size_t need = 0;
        if (__builtin_add_overflow(hlen, sizeof suffix, &need) || !hbuf.reserve(need)) return 0;
        memcpy(hbuf.data(), h, hlen);
        memcpy(hbuf.data() + hlen, suffix, sizeof suffix);
        path = hbuf.data();
    }
    char buf[32];
    int fd = tt_open_eintr(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st;
    size_t got = 0;
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && tt_read_all_fd(fd, buf, sizeof buf - 1, &got) && got > 0;
    close(fd);
    if (!ok) return 0;
    buf[got] = 0;
    char *end; long pid = strtol(buf, &end, 10);
    while (*end == '\n' || *end == ' ') end++;
    if (*end || pid <= 1 || pid > 0x3FFFFFFF) return 0;
    snprintf(buf, sizeof buf, "/proc/%ld/comm", pid);
    fd = tt_open_eintr(buf, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    got = 0;
    ok = tt_read_all_fd(fd, buf, sizeof buf - 1, &got) && got > 0;
    close(fd);
    if (!ok) return 0;
    buf[got] = 0;
    return !strcmp(buf, "steam\n") ? (DWORD)pid : 0;
}

bool set_if(HANDLE k, const char *name, DWORD type, const void *data, DWORD size)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    tt::U16 n(name);
    if (name && !n.c_str()) return false;
    BYTE cur[1024]; DWORD ct = 0, cs = sizeof cur;
    if (!TT_ADV("RegQueryValueExW", query_t)(k, n, NULL, &ct, cur, &cs) && ct == type && cs == size && !memcmp(cur, data, size)) return false;
    return !TT_ADV("RegSetValueExW", set_t)(k, n, 0, type, (const BYTE *)data, size);
}
void set_sz(HANDLE k, const char *name, const char *v)
{
    tt::U16 w(v);
    if (!w.c_str()) return;
    set_if(k, name, 1 /* REG_SZ */, (const WCHAR *)w, (DWORD)(tt_wcslen(w) + 1) * 2);
}
void set_sz_if_missing(HANDLE k, const char *name, const char *v)
{
    tt_reg_system reg_sys_;
    tt::U16 n(name);
    if (name && !n.c_str()) return;
    DWORD ct = 0, cs = 0;
    if (!TT_ADV("RegQueryValueExW", query_t)(k, n, NULL, &ct, NULL, &cs) && ct == 1 /* REG_SZ */ && cs > 2) return;
    tt::U16 w(v);
    if (!w.c_str()) return;
    TT_ADV("RegSetValueExW", set_t)(k, n, 0, 1 /* REG_SZ */, (const BYTE *)(const WCHAR *)w, (DWORD)(tt_wcslen(w) + 1) * 2);
}
void set_dword_if_missing(HANDLE k, const char *name, DWORD v)
{
    tt_reg_system reg_sys_;
    tt::U16 n(name);
    if (name && !n.c_str()) return;
    DWORD ct = 0, cs = 0;
    if (!TT_ADV("RegQueryValueExW", query_t)(k, n, NULL, &ct, NULL, &cs) && ct == 4 /* REG_DWORD */ && cs == sizeof(DWORD)) return;
    TT_ADV("RegSetValueExW", set_t)(k, n, 0, 4 /* REG_DWORD */, (const BYTE *)&v, sizeof v);
}
DWORD parse_steam_appid(void)
{
    for (const char *name : { "SteamAppId", "STEAM_COMPAT_APP_ID" }) {
        const char *v = getenv(name);
        if (!v || *v < '0' || *v > '9') continue;
        char *end = nullptr;
        errno = 0;
        unsigned long long n = strtoull(v, &end, 10);
        if (!errno && end && !*end && n > 0 && n <= 0xFFFFFFFFull) return (DWORD)n;
    }
    return 0;
}
/* Map UI BCP-47 locale (tt_nls_ui) to Proton/Steam's lowercase Language registry string. */
const char *steam_language(void)
{
    const WCHAR *wn = tt_nls_name(tt_nls_ui());
    char tag[32] = {};
    if (wn && *wn) tt_utf16_to_utf8(wn, -1, tag, sizeof tag);
    if (!tag[0]) return "english";
    if (!strncasecmp(tag, "zh", 2) && (!tag[2] || tag[2] == '-')) {
        if (strcasestr(tag, "-tw") || strcasestr(tag, "-hk") || strcasestr(tag, "-mo") || strcasestr(tag, "-hant")) return "tchinese";
        return "schinese";
    }
    if (!strncasecmp(tag, "pt-br", 5) && (!tag[5] || tag[5] == '-')) return "brazilian";
    if (!strncasecmp(tag, "es-419", 6) && (!tag[6] || tag[6] == '-')) return "latam";
    static const struct { const char *iso; const char *steam; } map[] = {
        { "en", "english" },   { "de", "german" },    { "fr", "french" },     { "it", "italian" },
        { "es", "spanish" },   { "pt", "portuguese" },{ "ru", "russian" },    { "ja", "japanese" },
        { "ko", "koreana" },   { "pl", "polish" },    { "nl", "dutch" },      { "sv", "swedish" },
        { "da", "danish" },    { "fi", "finnish" },   { "nb", "norwegian" },  { "nn", "norwegian" },
        { "no", "norwegian" }, { "tr", "turkish" },   { "cs", "czech" },      { "hu", "hungarian" },
        { "ro", "romanian" },  { "uk", "ukrainian" }, { "th", "thai" },       { "vi", "vietnamese" },
        { "el", "greek" },     { "bg", "bulgarian" }, { "ar", "arabic" },     { "id", "indonesian" },
    };
    for (const auto &m : map) {
        size_t n = strlen(m.iso);
        if (!strncasecmp(tag, m.iso, n) && (!tag[n] || tag[n] == '-')) return m.steam;
    }
    return "english";
}
HANDLE create_key(HANDLE root, const char *path, DWORD extra_sam = 0)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    HANDLE k = NULL;
    tt::U16 p(path);
    return TT_ADV("RegCreateKeyExW", create_t)(root, p, 0, NULL, 0, 0xF003F /* KEY_ALL_ACCESS */ | extra_sam, NULL, &k, NULL) ? NULL : k;
}

/* a Windows Steam client installed in this prefix (HKCU\Software\Valve\Steam\SteamExe names an existing regular file,
 * not our own symlink to legacycompat/SteamService.exe) keeps its files and registry values (re-check N2) */
bool has_windows_steam(void)
{
    tt_reg_system reg_sys_;
    HANDLE k = NULL;
    if (TT_ADV("RegOpenKeyExW", open_t)(HKCU_, (const WCHAR *)u"Software\\Valve\\Steam", 0, 0x20019 /* KEY_READ */, &k)) return false;
    auto rq = TT_ADV("RegQueryValueExW", query_t);
    WCHAR sbuf[512];
    std::vector<WCHAR> hbuf;
    WCHAR *buf = sbuf;
    DWORD cap_bytes = (DWORD)(sizeof sbuf - sizeof(WCHAR));
    DWORD t = 0, n = cap_bytes;
    LONG rc = rq(k, (const WCHAR *)u"SteamExe", NULL, &t, (BYTE *)buf, &n);
    for (int tries = 0; rc == 234 /* ERROR_MORE_DATA */ && tries < 4; tries++) {
        size_t wlen = 0;
        if (!tt::checked_add((size_t)(n / sizeof(WCHAR)), (size_t)2u, &wlen) ||
            wlen > (size_t)(UINT32_MAX / sizeof(WCHAR) - 1u) ||
            !tt::try_vec_grow(hbuf, wlen))
            break;
        hbuf.resize(wlen);
        buf = hbuf.data();
        cap_bytes = (DWORD)((wlen - 1u) * sizeof(WCHAR));
        n = cap_bytes;
        rc = rq(k, (const WCHAR *)u"SteamExe", NULL, &t, (BYTE *)buf, &n);
    }
    bool found = false;
    if (!rc && t == 1 /* REG_SZ */) {
        size_t chars = n / sizeof(WCHAR);
        if (chars > cap_bytes / sizeof(WCHAR)) chars = cap_bytes / sizeof(WCHAR);
        buf[chars] = 0;
        tt::U8 w(buf);
        char *u = w.c_str() ? tt_win_to_unix(w.c_str()) : NULL;
        struct stat st;
        if (u && !lstat(u, &st)) {
            if (S_ISLNK(st.st_mode)) {
                std::string tgt;
                bool got = tt_readlink_str(u, tgt);
                size_t slen = sizeof BRIDGE_EXE_SUFFIX - 1;
                bool ours = got && tgt.size() >= slen && !tgt.compare(tgt.size() - slen, slen, BRIDGE_EXE_SUFFIX);
                found = !ours && !stat(u, &st) && S_ISREG(st.st_mode);
            } else if (S_ISREG(st.st_mode)) {
                found = !tt_stage_is_owned(u, "steam.exe", ".titania-steam-files");
            }
        }
        free(u);
    }
    TT_ADV("RegCloseKey", close_t)(k);
    return found;
}
bool active_steam_launcher_alive(HANDLE k)
{
    tt_reg_system reg_sys_;
    DWORD pid = 0, t = 0, sz = sizeof pid;
    if (TT_ADV("RegQueryValueExW", query_t)(k, (const WCHAR *)u"pid", NULL, &t, (BYTE *)&pid, &sz) || t != 4 /* REG_DWORD */ || sz != sizeof pid)
        return false;
    pid = tt_linux_id(pid);
    if (pid <= 1) return false;
    if (pid == (DWORD)getpid()) return true;
    tt_procinfo pi;
    if (!tt_procinfo_of(pid, pi) || pi.image.empty()) return false;
    const char *base = pi.image.c_str();
    for (const char *p = base; *p; p++) if (*p == '\\' || *p == '/') base = p + 1;
    return !strcasecmp(base, "steam.exe") && kill((pid_t)pid, 0) == 0;
}

/* the Linux Steam client this process published (or lazily validated from ActiveProcess "pid"):
 * its pid (0: none), start time, registry gen, and monotonic probe timestamp (100ns),
 * published atomically via seqlock presented_seq (writer under presented_lock). */
uint32_t presented_seq;
DWORD presented_steam;
uint64_t presented_start;
uint64_t presented_reg_gen;
uint64_t presented_checked_100ns;
pthread_mutex_t presented_lock = PTHREAD_MUTEX_INITIALIZER;
constexpr uint64_t PRESENTED_TTL_100NS = 10'000'000ull;   /* 1 s */

DWORD reg_active_pid(void)
{
    if (!tt_prefix) return 0;
    auto reg_open = TT_ADV("RegOpenKeyExW", open_t);
    auto reg_query = TT_ADV("RegQueryValueExW", query_t);
    auto reg_close = TT_ADV("RegCloseKey", close_t);
    if (!reg_open || !reg_query || !reg_close) return 0;
    tt_reg_system reg_sys_;
    HANDLE k = NULL;
    if (reg_open(HKCU_, (const WCHAR *)u"Software\\Valve\\Steam\\ActiveProcess", 0, 0x20019 /* KEY_READ */, &k) || !k)
        return 0;
    DWORD pid = 0, t = 0, sz = sizeof pid;
    LONG r = reg_query(k, (const WCHAR *)u"pid", NULL, &t, (BYTE *)&pid, &sz);
    reg_close(k);
    return !r && t == 4 /* REG_DWORD */ && sz == sizeof pid ? tt_linux_id(pid) : 0;
}

void cache_presented_steam(DWORD pid, uint64_t st, uint64_t now, uint64_t reg_gen)
{
    tt::ScopedLock lk(presented_lock);
    const uint32_t s = __atomic_load_n(&presented_seq, __ATOMIC_RELAXED);
    __atomic_store_n(&presented_seq, s + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&presented_start, st, __ATOMIC_RELAXED);
    __atomic_store_n(&presented_steam, st ? pid : 0, __ATOMIC_RELAXED);
    __atomic_store_n(&presented_reg_gen, reg_gen, __ATOMIC_RELAXED);
    __atomic_store_n(&presented_checked_100ns, now ? now : 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&presented_seq, s + 2u, __ATOMIC_RELEASE);
}

void steam_bridge_setup_impl(const char *unix_exe, bool force)
{
    const char *off = getenv("PROTON_DISABLE_LSTEAMCLIENT");
    if ((off && *off && strcmp(off, "0")) || (!force && !tt_steam_game(unix_exe))) return;
    std::string root = steam_root();
    if (root.empty() || !tt_prefix) return;
    /* a migrated Proton prefix has a regular steam.exe too: it still needs the client DLLs and the pid refresh */
    const bool win_steam = has_windows_steam();
    /* C:\Program Files (x86)\Steam with Steam's Windows client files (Proton copies them; links follow updates). Every
     * component is opened without following links: a prefix whose "Program Files (x86)" or "Steam" is a link to
     * a directory elsewhere gets nothing created or removed there (re-check N1) */
    int dfd = tt_open_eintr(tt_prefix, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (const char *c : { "drive_c", "Program Files (x86)", "Steam" }) {
        if (dfd < 0) break;
        mkdirat(dfd, c, 0755);
        int n = tt_openat_eintr(dfd, c, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dfd);
        dfd = n;
    }
    if (dfd >= 0) {
        struct Link { const char *src, *dst; };
        static const Link links[] = {
            { "steamclient.dll", "steamclient.dll" },
            { "steamclient64.dll", "steamclient64.dll" },
            { "GameOverlayRenderer.dll", "GameOverlayRenderer.dll" },
            { "GameOverlayRenderer64.dll", "GameOverlayRenderer64.dll" },
            { "Steam.dll", "Steam.dll" },
            { "SteamService.exe", "steam.exe" },
        };
        auto is_steam_legacy_link = [](const char *tgt, int dirfd, const char *ename, void *) -> bool {
            struct stat tst;
            if (fstatat(dirfd, ename, &tst, 0)) return true;   /* dangling link Steam's move left behind */
            return strstr(tgt, "/legacycompat/") != NULL;
        };
        std::string ldir = root + "/legacycompat";
        std::string srcs[sizeof links / sizeof links[0]];
        tt_stage_item items[sizeof links / sizeof links[0]];
        size_t n = 0;
        for (const Link &l : links) {
            if (win_steam && !strcmp(l.dst, "steam.exe")) continue;
            srcs[n] = ldir + "/" + l.src;
            items[n] = { l.dst, srcs[n].c_str() };
            n++;
        }
        tt_stage_files_at(dfd, items, n, ".titania-steam-files", ".titania-steam-stamp", ldir.c_str(), is_steam_legacy_link);
        close(dfd);
    }
    const DWORD appid = parse_steam_appid();
    const char *wdir = "C:\\Program Files (x86)\\Steam";
    if (HANDLE k = create_key(HKCU_, "Software\\Valve\\Steam")) {
        if (!win_steam) {
            set_sz(k, "SteamPath", wdir);
            set_sz(k, "SteamExe", TT_STEAM_EXE);
        }
        set_sz_if_missing(k, "Language", steam_language());
        if (appid) set_if(k, "RunningAppID", 4 /* REG_DWORD */, &appid, sizeof appid);
        TT_ADV("RegCloseKey", close_t)(k);
    }
    if (appid) {
        char sub[64];
        snprintf(sub, sizeof sub, "Software\\Valve\\Steam\\Apps\\%u", (unsigned)appid);
        if (HANDLE k = create_key(HKCU_, sub)) {
            DWORD one = 1, zero = 0;
            set_if(k, "Installed", 4 /* REG_DWORD */, &one, sizeof one);
            set_if(k, "Running", 4 /* REG_DWORD */, &one, sizeof one);
            set_if(k, "Updating", 4 /* REG_DWORD */, &zero, sizeof zero);
            TT_ADV("RegCloseKey", close_t)(k);
        }
    }
    /* SteamService / iscriptevaluator look up HKLM\SOFTWARE\Valve\Steam\InstallPath in both 64-bit and 32-bit
     * (WOW6432Node) registry views */
    for (DWORD view : { KEY_WOW64_64KEY_, KEY_WOW64_32KEY_ }) {
        if (win_steam) break;
        if (HANDLE k = create_key(HKLM_, "Software\\Valve\\Steam", view)) {
            set_sz(k, "InstallPath", wdir);
            TT_ADV("RegCloseKey", close_t)(k);
        }
    }
    if (HANDLE k = create_key(HKCU_, "Software\\Valve\\Steam\\ActiveProcess")) {
        set_sz(k, "SteamClientDll", "C:\\Program Files (x86)\\Steam\\steamclient.dll");
        set_sz(k, "SteamClientDll64", "C:\\Program Files (x86)\\Steam\\steamclient64.dll");
        set_sz(k, "SteamPath", wdir);
        set_sz_if_missing(k, "Universe", "Public");
        set_dword_if_missing(k, "ActiveUser", 0);
        uint64_t reg_gen = tt_reg_generation();
        if (!active_steam_launcher_alive(k)) {
            DWORD pid = steam_pid(), shown = tt_win_id(pid);
            if (set_if(k, "pid", 4 /* REG_DWORD */, &shown, sizeof shown))
                reg_gen = tt_reg_generation();
            cache_presented_steam(pid, pid ? tt_proc_start((pid_t)pid) : 0, tt_monotonic_100ns(), reg_gen);
        } else {
            cache_presented_steam(0, 0, tt_monotonic_100ns(), reg_gen);
        }
        TT_ADV("RegCloseKey", close_t)(k);
    }
}

/* Windows CommandLineToArgvW quoting for a single UTF-8 argument */
void append_win_arg(std::string &out, const char *arg)
{
    if (!out.empty()) out.push_back(' ');
    bool need = !*arg;
    for (const char *p = arg; *p && !need; p++)
        if (*p == ' ' || *p == '\t' || *p == '"') need = true;
    if (!need) { out += arg; return; }
    out.push_back('"');
    for (const char *p = arg; *p; p++) {
        size_t bs = 0;
        while (*p == '\\') { bs++; p++; }
        if (!*p) {
            out.append(bs * 2, '\\');
            break;
        }
        if (*p == '"') {
            out.append(bs * 2 + 1, '\\');
            out.push_back('"');
        } else {
            out.append(bs, '\\');
            out.push_back(*p);
        }
    }
    out.push_back('"');
}

/* Passive Session-1 infrastructure processes that must not keep steam.exe alive after the game exits:
 * passive explorer.exe hosts (services.cpp desktop / COM -Embedding / /Automation / /desktop) or another --builtin steam. */
static bool is_passive_session1_host(const tt_procinfo &p)
{
    if (tt_is_passive_explorer(p)) return true;
    const char *img = p.image.c_str(), *base = img;
    for (const char *s = img; *s; s++) if (*s == '\\' || *s == '/') base = s + 1;
    return !strcasecmp(base, "steam.exe") && p.cmd == "\"" TT_STEAM_EXE "\"";
}

/* The launcher's live children are all Titania service hosts or session-0 services (spawn_service_host uses
 * POSIX_SPAWN_SETSID, while StartService-launched user services and their session-0 children run via CreateProcessW
 * with session == 0 in tt_proclist): they are not the game, and services.exe/svchost.exe run while any user-session
 * process does, steam.exe included (bug: each waited for the other forever, the game "Running" in Steam after it
 * closed). Orphans of any of its threads count, so every task's list is read; an empty read (a racing fork or exit)
 * is never "only hosts". *until_exit: a program of the prefix is among them: nothing changes before a child ends (a
 * child that the process list does not know yet may still become a host). */
static bool only_service_hosts_left(bool *until_exit, std::vector<pid_t> *pending)
{
    *until_exit = false;
    if (pending) pending->clear();
    std::string kids;   /* (bug: a child was overlooked when a thread of ours ended meanwhile, the launcher could end while the game ran) */
    if (!tt_task_children(kids)) { *until_exit = true; return false; }
    bool any = false, other = false;
    for (size_t at = 0; (at = kids.find(':', at)) != std::string::npos; ) {
        const char *p = kids.c_str() + ++at;
        for (char *end; *p != '\n'; p = end) {
            long c = strtol(p, &end, 10);
            if (end == p) break;
            while (*end == ' ') end++;
            any = true;
            if (getsid((pid_t)c) != (pid_t)c) {
                tt_procinfo pi;
                bool known = c > 0 && tt_procinfo_of((DWORD)c, pi);
                bool active_user = known && pi.session != 0 && !is_passive_session1_host(pi);
                if (!known || active_user) other = true;
                if (active_user ||
                    (!known && (c <= 0 || tt_pid_is_runtime_exe((pid_t)c) != 1))) {
                    *until_exit = true;
                } else if (!known && pending) {
                    pending->push_back((pid_t)c);
                }
            }
        }
    }
    if (!any) *until_exit = true;   /* racing child exit between waitid(WNOHANG) and /proc scan: blocking waitid reaps immediately */
    return any && !other;
}

/* Event-driven wait for Titania runtime children that have not yet published to tt_proclist:
 * blocks with timeout = -1 on inotify(procs/) + pidfd_open(all pending) so unknown children wake
 * 0 times while still waking immediately whenever a late-starting session-0 service publishes or
 * any child exits. Falls back to a 150 ms wait only if inotify or pidfd_open cannot track all. */
static void wait_pending_runtime(const std::vector<pid_t> &pending)
{
    std::vector<struct pollfd> pf;
    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd >= 0) {
        const char *base = tt_prefix_run_dir();
        if (base && *base) {
            std::string pdir = std::string(base) + "/procs";
            if (inotify_add_watch(ifd, pdir.c_str(), IN_MOVED_TO | IN_CREATE) >= 0) pf.push_back({ ifd, POLLIN, 0 });
            else { close(ifd); ifd = -1; }
        } else { close(ifd); ifd = -1; }
    }
    std::vector<int> pidfds;
    bool all_tracked = (ifd >= 0) && !pending.empty();
#ifdef SYS_pidfd_open
    for (pid_t pid : pending) {
        int fd = (int)syscall(SYS_pidfd_open, pid, 0);
        if (fd >= 0) {
            pidfds.push_back(fd);
            pf.push_back({ fd, POLLIN, 0 });
        } else if (errno == ESRCH) {
            for (int f : pidfds) close(f);
            if (ifd >= 0) close(ifd);
            return;
        } else {
            all_tracked = false;
        }
    }
#else
    all_tracked = false;
#endif
    /* Close the registration race between only_service_hosts_left() and arming inotify/pidfd */
    bool changed = false;
    for (pid_t pid : pending) {
        tt_procinfo pi;
        if (getsid(pid) == pid || tt_procinfo_of((DWORD)pid, pi)) { changed = true; break; }
    }
    if (!changed) {
        tt_poll_eintr(pf.empty() ? nullptr : pf.data(), (nfds_t)pf.size(), all_tracked ? -1 : 150);
    }
    for (int f : pidfds) close(f);
    if (ifd >= 0) close(ifd);
}

volatile sig_atomic_t steam_stop_sig;

/* Event-driven wait for service-launched Session-1 prefix apps (e.g. EABackgroundService -> explorer.exe -Embedding
 * -> EADesktop.exe -> game) that are not Linux descendants of steam.exe: blocks via pidfd_open + poll(-1),
 * waking immediately on SIGTERM/SIGINT to forward stop signals. */
static void wait_session1_prefix_procs(void)
{
    const DWORD self = (DWORD)getpid();
    for (;;) {
        std::vector<pid_t> active;
        for (const tt_procinfo &p : tt_proclist()) {
            if (!p.pid || p.pid == self || p.session == 0) continue;
            if (is_passive_session1_host(p)) continue;
            active.push_back((pid_t)p.pid);
        }
        if (active.empty()) break;

        if (sig_atomic_t sig = steam_stop_sig) {
            steam_stop_sig = 0;
            for (pid_t pid : active) if (pid > 1) kill(pid, (int)sig);
        }

        std::vector<int> fds;
        std::vector<struct pollfd> pf;
        bool any_gone = false, all_tracked = true;
#ifdef SYS_pidfd_open
        for (pid_t pid : active) {
            int fd = (int)syscall(SYS_pidfd_open, pid, 0);
            if (fd >= 0) {
                fds.push_back(fd);
                pf.push_back({ fd, POLLIN, 0 });
            } else if (errno == ESRCH) {
                any_gone = true;
                break;
            } else {
                all_tracked = false;
            }
        }
#else
        all_tracked = false;
#endif
        if (!any_gone && !steam_stop_sig && (!pf.empty() || !all_tracked)) {
            int64_t deadline_ms = 0;
            if (!all_tracked) {
                struct timespec ts;
                clock_gettime(CLOCK_MONOTONIC, &ts);
                deadline_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + 100;
            }
            int timeout = all_tracked ? -1 : 100;
            while (poll(pf.empty() ? nullptr : pf.data(), (nfds_t)pf.size(), timeout) < 0 && errno == EINTR) {
                if (steam_stop_sig) break;
                if (!all_tracked) {
                    struct timespec ts;
                    clock_gettime(CLOCK_MONOTONIC, &ts);
                    int64_t now_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
                    int64_t rem = deadline_ms - now_ms;
                    if (rem <= 0) break;
                    timeout = (int)rem;
                }
            }
        }
        for (int fd : fds) close(fd);
        for (;;) {
            pid_t wp = waitpid(-1, NULL, WNOHANG);
            if (wp > 0 || (wp < 0 && errno == EINTR)) continue;
            break;
        }
    }
}

char steam_children_path[64];
volatile sig_atomic_t steam_child_pid;
void steam_sig_forward(int sig)
{
    int saved = errno;
    steam_stop_sig = sig;
    pid_t direct = (pid_t)steam_child_pid;
    if (direct > 1) kill(direct, sig);
    if (steam_children_path[0]) {
        int fd = tt_open_eintr(steam_children_path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            char buf[2048];
            ssize_t n;
            do { n = read(fd, buf, sizeof buf - 1); } while (n < 0 && errno == EINTR);
            close(fd);
            if (n > 0) {
                if (n == (ssize_t)(sizeof buf - 1)) while (n > 0 && buf[n - 1] >= '0' && buf[n - 1] <= '9') n--;
                buf[n] = 0;
                for (ssize_t i = 0; i < n; ) {
                    while (i < n && (buf[i] == ' ' || buf[i] == '\n' || buf[i] == '\t')) i++;
                    long p = 0;
                    bool any = false;
                    while (i < n && buf[i] >= '0' && buf[i] <= '9') {
                        any = true;
                        if (p < 0x3FFFFFFF) p = p * 10 + (buf[i] - '0');
                        i++;
                    }
                    if (any && p > 1 && (pid_t)p != direct) kill((pid_t)p, sig);
                }
            }
        }
    }
    errno = saved;
}
}

bool tt_steam_game(const char *unix_exe)
{
    if (env_set("SteamAppId") || env_set("SteamGameId") || env_set("SteamOverlayGameId") || env_set("STEAM_COMPAT_APP_ID")) return true;
    if (const char *c = getenv("STEAM_COMPAT_CLIENT_INSTALL_PATH")) if (*c == '/' && is_dir(std::string(c) + "/legacycompat")) return true;
    if (!unix_exe) return false;
    const char *slash = strrchr(unix_exe, '/');
    std::string f = (slash ? std::string(unix_exe, slash + 1 - unix_exe) : std::string()) + "steam_appid.txt";
    struct stat st;
    return !stat(f.c_str(), &st) && S_ISREG(st.st_mode);
}

void tt_steam_bridge_setup(const char *unix_exe) { steam_bridge_setup_impl(unix_exe, false); }
void tt_steam_bridge_setup_launcher(const char *unix_exe) { steam_bridge_setup_impl(unix_exe, true); }

/* RFC 3986 scheme: ASCII letter followed by >= 1 [A-Za-z0-9+.-] chars before ':'
 * (minimum 2 chars so Windows drive letters like C:\... or Z:/... are never matched). */
static bool is_url_scheme(const char *s)
{
    if (!s) return false;
    if (!((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z'))) return false;
    size_t i = 1;
    for (; s[i] && s[i] != ':'; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'))
            return false;
    }
    return s[i] == ':' && i >= 2;
}

/* Proton-model Windows Steam parent launcher (`titania --builtin steam [--] EXE|URL [ARGS...]`):
 * registers as `C:\Program Files (x86)\Steam\steam.exe`, publishes its own PID in
 * `HKCU\Software\Valve\Steam\ActiveProcess\pid`, spawns the target game via CreateProcessW
 * (or dispatches URL protocol launches via ShellExecuteExW), forwards SIGTERM/SIGINT, and exits with the child's code. */
int tt_steam_launcher_main(int argc, char **argv)
{
    if (argc < 1 || !argv || !argv[0] || !*argv[0]) return 2;
    const DWORD self_pid = tt_win_id(getpid());
    if (HANDLE k = create_key(HKCU_, "Software\\Valve\\Steam\\ActiveProcess")) {
        set_if(k, "pid", 4 /* REG_DWORD */, &self_pid, sizeof self_pid);
        TT_ADV("RegCloseKey", close_t)(k);
    }
    const DWORD appid = parse_steam_appid();
    auto clear_pid = [&]() {
        if (HANDLE k = create_key(HKCU_, "Software\\Valve\\Steam\\ActiveProcess")) {
            tt_reg_system reg_sys_;
            DWORD cur = 0, t = 0, sz = sizeof cur;
            if (!TT_ADV("RegQueryValueExW", query_t)(k, (const WCHAR *)u"pid", NULL, &t, (BYTE *)&cur, &sz) &&
                t == 4 && sz == sizeof cur && cur == self_pid) {
                DWORD zero = 0;
                TT_ADV("RegSetValueExW", set_t)(k, (const WCHAR *)u"pid", 0, 4 /* REG_DWORD */, (const BYTE *)&zero, sizeof zero);
            }
            TT_ADV("RegCloseKey", close_t)(k);
        }
        if (appid) {
            if (HANDLE k = create_key(HKCU_, "Software\\Valve\\Steam")) {
                tt_reg_system reg_sys_;
                DWORD cur = 0, t = 0, sz = sizeof cur;
                if (!TT_ADV("RegQueryValueExW", query_t)(k, (const WCHAR *)u"RunningAppID", NULL, &t, (BYTE *)&cur, &sz) &&
                    t == 4 && sz == sizeof cur && cur == appid) {
                    DWORD zero = 0;
                    TT_ADV("RegSetValueExW", set_t)(k, (const WCHAR *)u"RunningAppID", 0, 4 /* REG_DWORD */, (const BYTE *)&zero, sizeof zero);
                }
                TT_ADV("RegCloseKey", close_t)(k);
            }
            char sub[64];
            snprintf(sub, sizeof sub, "Software\\Valve\\Steam\\Apps\\%u", (unsigned)appid);
            if (HANDLE k = create_key(HKCU_, sub)) {
                DWORD zero = 0;
                set_if(k, "Running", 4 /* REG_DWORD */, &zero, sizeof zero);
                TT_ADV("RegCloseKey", close_t)(k);
            }
        }
    };

    typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
    typedef BOOL (WINAPI *gecp_t)(HANDLE, DWORD *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    typedef DWORD (WINAPI *gle_t)(void);
    auto wfso = TT_API("kernel32", "WaitForSingleObject", wfso_t);
    auto gecp = TT_API("kernel32", "GetExitCodeProcess", gecp_t);
    auto ch = TT_API("kernel32", "CloseHandle", ch_t);
    auto gle = TT_API("kernel32", "GetLastError", gle_t);

    /* Adopt orphaned descendants of multi-stage launchers (e.g. bootstrapper -> game.exe,
     * or URL protocol handler Link2EA.exe -> EADesktop.exe -> game) so steam.exe stays alive
     * and keeps ActiveProcess\pid valid until the whole user-session tree exits. */
    if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) < 0)
        TT_TRACE("steam: PR_SET_CHILD_SUBREAPER failed: %s\n", strerror(errno));

    extern bool tt_log_game_end;   /* spawn.cpp */
    tt_log_game_end = true;

    HANDLE hproc = NULL;
    DWORD child_pid = 0;
    const char *raw_exe = argv[0];
    if (is_url_scheme(raw_exe) && access(raw_exe, F_OK) != 0) {
        WCHAR *url_w = tt_u2w(raw_exe, -1);
        WCHAR *params_w = NULL;
        if (argc > 1) {
            std::string params_u8;
            for (int i = 1; i < argc; i++) append_win_arg(params_u8, argv[i] ? argv[i] : "");
            params_w = tt_u2w(params_u8.c_str(), -1);
        }
        if (!url_w || (argc > 1 && !params_w)) {
            free(url_w); free(params_w);
            clear_pid();
            return 2;
        }
        struct steam_shellexec {
            DWORD cbSize; ULONG fMask; HWND hwnd; LPCWSTR lpVerb, lpFile, lpParameters, lpDirectory; int nShow;
            HINSTANCE hInstApp; void *lpIDList; LPCWSTR lpClass; HANDLE hkeyClass; DWORD dwHotKey; HANDLE hIcon; HANDLE hProcess;
        };
        TT_ASSERT64(sizeof(steam_shellexec) == 112, "SHELLEXECUTEINFOW layout");
        static_assert(TT_64 || sizeof(steam_shellexec) == 60, "SHELLEXECUTEINFOW x86 layout");
        typedef BOOL (WINAPI *seew_t)(void *);
        typedef DWORD (WINAPI *gpid_t)(HANDLE);
        auto seew = TT_API("shell32", "ShellExecuteExW", seew_t);
        auto gpid = TT_API("kernel32", "GetProcessId", gpid_t);
        steam_shellexec se = {};
        se.cbSize = sizeof se;
        se.fMask = 0x40u /* SEE_MASK_NOCLOSEPROCESS */ | 0x400u /* SEE_MASK_FLAG_NO_UI */;
        se.lpVerb = NULL;
        se.lpFile = url_w;
        se.lpParameters = params_w;
        se.nShow = 1 /* SW_SHOWNORMAL */;
        if (!seew || !seew(&se)) {
            DWORD err = (seew && gle) ? gle() : 2;
            tt_log("steam: ShellExecuteExW(%s) failed: error %lu\n", raw_exe, (unsigned long)err);
            free(url_w); free(params_w);
            clear_pid();
            return err ? (int)err : 1;
        }
        free(url_w); free(params_w);
        hproc = se.hProcess;
        child_pid = (hproc && gpid) ? gpid(hproc) : 0;
    } else {
        std::string exe_win;
        if (((raw_exe[0] >= 'A' && raw_exe[0] <= 'Z') || (raw_exe[0] >= 'a' && raw_exe[0] <= 'z')) &&
            raw_exe[1] == ':' && (raw_exe[2] == '\\' || raw_exe[2] == '/')) {
            exe_win = raw_exe;
        } else {
            std::string unix_p = raw_exe;
            if (unix_p[0] != '/') {
                std::string cwd;
                if (tt_getcwd_str(cwd)) unix_p = cwd + "/" + unix_p;
            }
            char *w = tt_unix_to_win(unix_p.c_str());
            if (!w) { clear_pid(); return 2; }
            exe_win = w;
            free(w);
        }

        std::string cmd_u8;
        append_win_arg(cmd_u8, exe_win.c_str());
        for (int i = 1; i < argc; i++) append_win_arg(cmd_u8, argv[i] ? argv[i] : "");
        WCHAR *app_w = tt_u2w(exe_win.c_str(), -1);
        WCHAR *cmd_w = tt_u2w(cmd_u8.c_str(), -1);
        if (!app_w || !cmd_w) { free(app_w); free(cmd_w); clear_pid(); return 2; }

        struct steam_startup {
            DWORD cb; WCHAR *reserved, *desktop, *title;
            DWORD x, y, xs, ys, xcc, ycc, fill, flags;
            WORD show, res2; BYTE *res2p;
            HANDLE in, out, err;
        };
        struct steam_procinfo { HANDLE process, thread; DWORD pid, tid; };
        typedef BOOL (WINAPI *cpw_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
        auto cpw = TT_API("kernel32", "CreateProcessW", cpw_t);

        steam_startup si = {};
        si.cb = sizeof si;
        steam_procinfo pi = {};
        if (!cpw(app_w, cmd_w, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            DWORD err = gle ? gle() : 2;
            tt_log("steam: CreateProcessW(%s) failed: error %u\n", exe_win.c_str(), (unsigned)err);
            free(app_w); free(cmd_w);
            clear_pid();
            return err ? (int)err : 1;
        }
        free(app_w); free(cmd_w);
        ch(pi.thread);
        hproc = pi.process;
        child_pid = pi.pid;
    }

    snprintf(steam_children_path, sizeof steam_children_path, "/proc/self/task/%ld/children", (long)getpid());
    steam_child_pid = child_pid ? (sig_atomic_t)tt_linux_id(child_pid) : 0;
    struct sigaction sa = {}, old_term = {}, old_int = {};
    sa.sa_handler = steam_sig_forward;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, &old_term);
    sigaction(SIGINT, &sa, &old_int);

    DWORD code = 0;
    if (hproc) {
        wfso(hproc, 0xFFFFFFFFu);
        gecp(hproc, &code);
        ch(hproc);
    }
    steam_child_pid = 0;
    TT_TRACE("steam: launcher child pid=%u exited code=0x%x; waiting for descendants\n", (unsigned)child_pid, (unsigned)code);

    signal(SIGCHLD, SIG_DFL);   /* ignored (as whoever started us may leave it), waitpid sleeps until the last child ends, a host too */
    unsigned reaped = 0;
    std::vector<pid_t> pending;
    for (bool until_exit = false;;) {
        siginfo_t end = {};
        const int w = waitid(P_ALL, 0, &end, WEXITED | WNOWAIT | (until_exit ? 0 : WNOHANG));
        until_exit = false;
        if (!w && end.si_pid > 0) {   /* still a zombie: its session is known. The game of a launcher that ended first; not a service host */
            if (getsid(end.si_pid) == end.si_pid) {}
            else if (end.si_code == CLD_EXITED) tt_log("steam: a program it left behind (pid %d) ended: the lowest byte of its exit code is %#x\n", (int)end.si_pid, (unsigned)end.si_status & 0xFF);
            else tt_log("steam: a program it left behind (pid %d) ended: killed by signal %d (%s)\n", (int)end.si_pid, end.si_status, strsignal(end.si_status));
            while (waitpid(end.si_pid, NULL, 0) < 0 && errno == EINTR) {}
            reaped++;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 || only_service_hosts_left(&until_exit, &pending)) break;
        if (!until_exit) wait_pending_runtime(pending);
    }
    TT_TRACE("steam: launcher descendants finished (reaped=%u)\n", reaped);
    wait_session1_prefix_procs();

    sigaction(SIGTERM, &old_term, NULL);
    sigaction(SIGINT, &old_int, NULL);
    steam_children_path[0] = 0;

    clear_pid();
    return (int)code;
}

/* The Linux Steam client as the process list shows it (proclist.cpp): the pid published as Steam's
 * (ActiveProcess "pid") is a process, steam.exe, as long as it is that client (steam_api opens it and asks for its
 * exit code to see that Steam runs; under Proton steam.exe is a process of the prefix). 0: none.
 * only_if: 0 = whichever it is, else only that pid (nothing is read for any other) */
DWORD tt_steam_presented_pid(DWORD only_if)
{
    uint64_t checked = 0, cached_gen = 0, st = 0;
    DWORD p = 0;
    for (;;) {
        const uint32_t s1 = __atomic_load_n(&presented_seq, __ATOMIC_ACQUIRE);
        if (s1 & 1u) { __builtin_ia32_pause(); continue; }
        checked = __atomic_load_n(&presented_checked_100ns, __ATOMIC_RELAXED);
        cached_gen = __atomic_load_n(&presented_reg_gen, __ATOMIC_RELAXED);
        p = __atomic_load_n(&presented_steam, __ATOMIC_RELAXED);
        st = __atomic_load_n(&presented_start, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&presented_seq, __ATOMIC_RELAXED) == s1) break;
    }
    const uint64_t now = tt_monotonic_100ns();
    const uint64_t cur_gen = tt_reg_generation();
    const bool gen_same = cached_gen == cur_gen;
    const bool fresh = checked && gen_same && (now <= checked || (now - checked) < PRESENTED_TTL_100NS);
    if (fresh) {
        if (!p) return 0;
        if (only_if && only_if != p) return 0;
        if (st && tt_proc_alive((pid_t)p, st)) return p;
    } else if (p && st && gen_same && tt_proc_alive((pid_t)p, st)) {
        cache_presented_steam(p, st, now, cur_gen);
        return (!only_if || only_if == p) ? p : 0;
    }
    /* Lazy cross-process validation (at most 1/sec or on registry write / Steam exit):
     * preserves Topic 581 isolation by exposing ONLY the live Linux steam client whose pid
     * is published in HKCU\Software\Valve\Steam\ActiveProcess\pid. */
    const uint64_t probe_gen = tt_reg_generation();
    DWORD sp = steam_pid();
    uint64_t sst = 0;
    if (sp && reg_active_pid() == sp) sst = tt_proc_start((pid_t)sp);
    const bool valid = sp && sst;
    cache_presented_steam(valid ? sp : 0, valid ? sst : 0, now, probe_gen);
    return (valid && (!only_if || only_if == sp)) ? sp : 0;
}
