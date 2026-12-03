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
 * SteamPath), its prefix setup (Steam's legacycompat steamclient(64).dll and
 * GameOverlayRenderer(64).dll copied into C:\Program Files (x86)\Steam) and steam.exe (the game's
 * parent: ActiveProcess "pid" = its own pid). Titania has no steam.exe, so "pid" names the Linux Steam
 * client itself (~/.steam/steam.pid, checked to be a running "steam" process; Titania's process ids
 * are Linux pids and OpenProcess on it works through a pidfd). When Steam is not running, "pid" is 0,
 * which is what Windows Steam leaves there when it exits. The DLLs are symlinks to Steam's copies, so
 * a Steam update is picked up. Loading such a steamclient(64).dll is redirected to Proton's
 * lsteamclient (loader.cpp steam_redirect), whose Linux half loads ~/.steam/sdk64/steamclient.so.
 *
 * When: at process start, before any DLL of the program runs (Steam's DRM wrapper reads the key from
 * the program's entry point), only for a Steam game (SteamAppId, SteamGameId or SteamOverlayGameId
 * set, as Steam does for every game it launches, or a steam_appid.txt beside the program), only with
 * a Steam installation (STEAM_COMPAT_CLIENT_INSTALL_PATH, ~/.steam/root, ~/.local/share/Steam), and not
 * with PROTON_DISABLE_LSTEAMCLIENT=1. Values are written only when they differ.
 * Reused by the Steam package (topic 93): call tt_steam_bridge_setup with the program's unix path.
 */
#include "titania.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>
#include <string>

namespace {
typedef LONG (WINAPI *create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *query_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *close_t)(HANDLE);
template <class F> F api(const char *n) { return (F)tt_builtin_lookup("advapi32", n); }
const HANDLE HKCU_ = (HANDLE)(ULONG_PTR)0x80000001;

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
    char buf[32];
    int fd = open((std::string(h) + "/.steam/steam.pid").c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st;
    ssize_t n = !fstat(fd, &st) && S_ISREG(st.st_mode) ? read(fd, buf, sizeof buf - 1) : -1;
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    char *end; long pid = strtol(buf, &end, 10);
    while (*end == '\n' || *end == ' ') end++;
    if (*end || pid <= 1 || pid > 0x3FFFFFFF) return 0;
    snprintf(buf, sizeof buf, "/proc/%ld/comm", pid);
    fd = open(buf, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    return !strcmp(buf, "steam\n") ? (DWORD)pid : 0;
}

void set_if(HANDLE k, const char *name, DWORD type, const void *data, DWORD size)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    tt::U16 n(name);
    BYTE cur[1024]; DWORD ct = 0, cs = sizeof cur;
    if (!api<query_t>("RegQueryValueExW")(k, n, NULL, &ct, cur, &cs) && ct == type && cs == size && !memcmp(cur, data, size)) return;
    api<set_t>("RegSetValueExW")(k, n, 0, type, (const BYTE *)data, size);
}
void set_sz(HANDLE k, const char *name, const char *v)
{
    tt::U16 w(v);
    set_if(k, name, 1 /* REG_SZ */, (const WCHAR *)w, (DWORD)(tt_wcslen(w) + 1) * 2);
}
HANDLE open_key(const char *path)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    HANDLE k = NULL;
    tt::U16 p(path);
    return api<create_t>("RegCreateKeyExW")(HKCU_, p, 0, NULL, 0, 0xF003F /* KEY_ALL_ACCESS */, NULL, &k, NULL) ? NULL : k;
}
}

bool tt_steam_game(const char *unix_exe)
{
    if (env_set("SteamAppId") || env_set("SteamGameId") || env_set("SteamOverlayGameId")) return true;
    if (!unix_exe) return false;
    const char *slash = strrchr(unix_exe, '/');
    std::string f = (slash ? std::string(unix_exe, slash + 1 - unix_exe) : std::string()) + "steam_appid.txt";
    struct stat st;
    return !stat(f.c_str(), &st) && S_ISREG(st.st_mode);
}

void tt_steam_bridge_setup(const char *unix_exe)
{
    const char *off = getenv("PROTON_DISABLE_LSTEAMCLIENT");
    if ((off && *off && strcmp(off, "0")) || !tt_steam_game(unix_exe)) return;
    std::string root = steam_root();
    if (root.empty() || !tt_prefix) return;
    /* C:\Program Files (x86)\Steam with Steam's Windows client DLLs (Proton copies them; links follow updates). Every
     * component is opened without following links: a prefix whose "Program Files (x86)" or "Steam" is a link to
     * a directory elsewhere gets nothing created or removed there (re-check N1) */
    int dfd = open(tt_prefix, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (const char *c : { "drive_c", "Program Files (x86)", "Steam" }) {
        if (dfd < 0) break;
        mkdirat(dfd, c, 0755);
        int n = openat(dfd, c, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dfd);
        dfd = n;
    }
    for (const char *f : { "steamclient.dll", "steamclient64.dll", "GameOverlayRenderer.dll", "GameOverlayRenderer64.dll" }) {
        if (dfd < 0) break;
        std::string src = root + "/legacycompat/" + f;
        struct stat st;
        if (stat(src.c_str(), &st) || !S_ISREG(st.st_mode)) continue;
        if (!fstatat(dfd, f, &st, 0)) continue;              /* there (a link that resolves, or a copy) */
        if (!fstatat(dfd, f, &st, AT_SYMLINK_NOFOLLOW) && S_ISLNK(st.st_mode)) unlinkat(dfd, f, 0);   /* a link Steam's move left dangling */
        if (symlinkat(src.c_str(), dfd, f)) TT_TRACE("steam: cannot link %s: %s\n", f, strerror(errno));
    }
    if (dfd >= 0) close(dfd);
    const char *wdir = "C:\\Program Files (x86)\\Steam";
    if (HANDLE k = open_key("Software\\Valve\\Steam")) {
        /* a Windows Steam client installed in this prefix (SteamExe names a file that exists) keeps its values
         * (re-check N2) */
        WCHAR exe[MAX_PATH]; DWORD t = 0, n = sizeof exe - 2;
        if (!api<query_t>("RegQueryValueExW")(k, (const WCHAR *)u"SteamExe", NULL, &t, (BYTE *)exe, &n) && t == 1 /* REG_SZ */) {
            exe[n / 2] = 0;
            tt::U8 w(exe);
            char *u = w.c_str() ? tt_win_to_unix(w.c_str()) : NULL;
            struct stat st;
            bool windows_steam = u && !stat(u, &st) && S_ISREG(st.st_mode);
            free(u);
            if (windows_steam) { api<close_t>("RegCloseKey")(k); return; }
        }
        set_sz(k, "SteamPath", wdir);
        set_sz(k, "SteamExe", "C:\\Program Files (x86)\\Steam\\steam.exe");
        api<close_t>("RegCloseKey")(k);
    }
    if (HANDLE k = open_key("Software\\Valve\\Steam\\ActiveProcess")) {
        DWORD pid = steam_pid();
        set_if(k, "pid", 4 /* REG_DWORD */, &pid, sizeof pid);
        set_sz(k, "SteamClientDll", "C:\\Program Files (x86)\\Steam\\steamclient.dll");
        set_sz(k, "SteamClientDll64", "C:\\Program Files (x86)\\Steam\\steamclient64.dll");
        set_sz(k, "SteamPath", wdir);
        api<close_t>("RegCloseKey")(k);
    }
}
