/*
 * Anti-cheat runtimes: Easy Anti-Cheat and BattlEye through the official Proton runtimes.
 * EXPERIMENTAL. Easy Anti-Cheat (both variants) is on unless TITANIA_EAC=0, BattlEye on unless TITANIA_BATTLEYE=0;
 * TITANIA_ANTICHEAT=0|1 sets both (ac_switches). A program without anti-cheat sees no difference: nothing
 * below runs for it except four stat()s per check of a program start (tt_anticheat_launcher).
 *
 * How the vendors designed it for Linux (Steamworks "Proton" documentation; Valve's Wine,
 * dlls/ntdll/unix/loadorder.c and loader.c):
 *   EAC       The game developer opts in by shipping the Linux EAC client library next to the Windows one:
 *             EasyAntiCheat_x64.dll + easyanticheat_x64.so (EasyAntiCheat_x86.dll + easyanticheat_x86.so;
 *             a plain EasyAntiCheat.dll looks for easyanticheat_x64.so). Only then is the Windows DLL
 *             replaced by the bridge of the "Proton EasyAntiCheat Runtime" (Steam app 1826330):
 *             <runtime>/v2/lib64/easyanticheat_x64.dll (lib32: easyanticheat_x86.dll), a PE DLL with a
 *             Linux half of the same name beside it (hosted by src/unixlib.cpp), which loads the game's
 *             .so. Without the game's .so the game's own Windows DLL loads, as on Windows.
 *   BattlEye  Enabled per title on BattlEye's side; locally the bridge of the "Proton BattlEye Runtime"
 *             (Steam app 1161040), <runtime>/v1/lib64/wine/beclient_x64.dll (lib/wine/beclient.dll) with
 *             its Linux half beside it, is preferred over the game's BEClient DLL whenever the runtime
 *             is installed (Proton's "beclient=b,n"). The Linux half loads BattlEye's Linux client,
 *             <runtime>/BEClient_x64.so (BEClient.so), which it finds through PROTON_BATTLEYE_RUNTIME.
 *   Runtime   PROTON_EAC_RUNTIME / PROTON_BATTLEYE_RUNTIME (the variables Steam's Proton sets; a user may
 *             set them), else the user's Steam installation: every library of
 *             steamapps/libraryfolders.vdf, appmanifest_<id>.acf (fully installed), its installdir
 *             under steamapps/common. Titania never ships or downloads a runtime. The search runs
 *             once per process and only when a program loads an anti-cheat client DLL or starts a
 *             BattlEye launcher: a program without anti-cheat pays nothing for the switch.
 *             A game's "BattlEye Launcher" (BEService's front end, by its version resource) is replaced by
 *             the builtin system32\belauncher.exe below, which does what Proton's open-source belauncher
 *             does: read BattlEye\BELauncher.ini, start the game with BEArg appended, report the
 *             status bytes BattlEye's launcher writes (also when the launcher is the program Titania
 *             is started with: process.cpp). The original's path travels in
 *             PROTON_ORIG_LAUNCHER_NAME, the name the runtime's interface gives it.
 *   Launchers Inside the legacy "EasyAntiCheat Launcher" process (the program's version resource says
 *             so, or PROTON_EAC_LAUNCHER_PROCESS is in its environment) the game's own Windows DLL is
 *             used; the game the launcher starts gets the bridge. The EOS bootstrapper
 *             (start_protected_game.exe, "Easy Anti-Cheat Bootstrapper (EOS)") starts the game with Linux
 *             system calls of its own, not CreateProcess: see tt_anticheat_launcher's caller in spawn.cpp.
 *
 * Public Wine APIs (wine_get_version, etc.) and standard Software\Wine registry keys are intentionally
 * exposed so anti-cheats take their official Linux/Proton allow-path; internal __wine_* exports and EOS
 * hooks remain scoped to EOS/Wine/Proton callers. Titania does not modify, hook or inspect anti-cheat
 * code, and does not decide for the developer: without the developer's opt-in nothing is redirected.
 * Whether the anti-cheat services accept a runtime that is not Proton is their decision; online use is
 * at the user's own risk (docs/ANTICHEAT.md).
 */
#include "titania.h"
#include "util/loader_lock.h"
#include "util/fd_io.h"
#include "util/host_name.h"
#include "util/keep_errno.h"
#include "util/open_eintr.h"
#include "util/readlink_str.h"
#include "util/vdf.h"
#include "util/win_id.h"
#include <dirent.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#ifdef __x86_64__
#include "util/pe_image.h"
#include "util/try_alloc.h"
#include <asm/prctl.h>
#include <memory>
#include <new>
#include <sys/mman.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#endif
#include <unistd.h>
#include <errno.h>
#include <string>
#include <vector>

bool tt_pe_version_string(const char *unix_path, const char16_t *key, std::string &out);   /* version.cpp */
void tt_unix_env_set(const char *name, const char *val);   /* proton_ntdll.cpp */
void tt_unix_env_unset(const char *name);                  /* proton_ntdll.cpp */
#define TT_ANTICHEAT_DOC "https://github.com/WhitePeace36/Titania/blob/main/docs/ANTICHEAT.md"

namespace {

enum { AC_EAC, AC_BATTLEYE, AC_COUNT };
const struct runtime_desc { const char *env; const char *appid; const char *what; const char *dirs[6]; const char *probe[2]; } descs[AC_COUNT] = {
    { "PROTON_EAC_RUNTIME", "1826330", "Proton EasyAntiCheat Runtime",
#ifdef __x86_64__
      { "/v2/lib64", "/v2/lib32", "/v1/lib64", "/v1/lib32", nullptr, nullptr },
#else
      { "/v2/lib32", "/v2/lib64", "/v1/lib32", "/v1/lib64", nullptr, nullptr },
#endif
      { "easyanticheat_x86.dll", "easyanticheat_x64.dll" } },
    { "PROTON_BATTLEYE_RUNTIME", "1161040", "Proton BattlEye Runtime",
#ifdef __x86_64__
      { "/v1/lib64/wine", "/v1/lib/wine", "/v2/lib64/wine", "/v2/lib/wine", "/lib64/wine", "/lib/wine" },
#else
      { "/v1/lib/wine", "/v1/lib64/wine", "/v2/lib/wine", "/v2/lib64/wine", "/lib/wine", "/lib64/wine" },
#endif
      { "beclient.dll", "beclient_x64.dll" } },
};
const char *const arch_windows = TT_64 ? "x86_64-windows" : "i386-windows";

bool is_file(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISREG(st.st_mode); }
bool is_dir(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISDIR(st.st_mode); }
/* the entry of dir whose name equals name without regard to case (the names come from Windows programs) */
bool find_ci(const std::string &dir, const std::string &name, std::string &out, bool want_dir = false)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return false;
    bool hit = false;
    while (dirent *e = readdir(d)) if (!strcasecmp(e->d_name, name.c_str())) { out = dir + "/" + e->d_name; hit = true; break; }
    closedir(d);
    return hit && (want_dir ? is_dir(out) : is_file(out));
}
/* Walk a '/'-separated relative path under base_dir case-insensitively to its real host path. */
std::string resolve_rel_ci(const std::string &base_dir, const std::string &rel)
{
    std::string cur = base_dir;
    size_t i = 0, n = rel.size();
    while (i < n) {
        while (i < n && rel[i] == '/') i++;
        if (i >= n) break;
        size_t j = rel.find('/', i);
        if (j == std::string::npos) j = n;
        std::string comp = rel.substr(i, j - i);
        i = j;
        if (comp == ".") continue;
        if (comp == "..") {
            size_t sl = cur.find_last_of('/');
            if (sl != std::string::npos && sl > 0) cur.resize(sl);
            continue;
        }
        bool more = false;
        for (size_t k = i; k < n; k++) if (rel[k] != '/') { more = true; break; }
        std::string next;
        if (!find_ci(cur, comp, next, more)) return std::string();
        cur = std::move(next);
    }
    return cur;
}
/* a PE image for this architecture (the runtimes hold both; a wrong one is not a candidate) */
bool pe_for_this_arch(const std::string &path)
{
    int fd = tt_open_regular_ro(path.c_str());
    if (fd < 0) return false;
    uint8_t h[0x40]; uint8_t pe[6];
    bool ok = tt_pread_all(fd, h, sizeof h, 0) && h[0] == 'M' && h[1] == 'Z';
    uint32_t off = 0;
    if (ok) memcpy(&off, h + 0x3C, 4);
    if (ok && off < (1u << 28))
        ok = tt_pread_all(fd, pe, sizeof pe, off) && !memcmp(pe, "PE\0\0", 4);
    else
        ok = false;
    uint16_t machine = 0;
    if (ok) memcpy(&machine, pe + 4, 2);
    close(fd);
    return ok && machine == (TT_64 ? 0x8664 : 0x014C);
}
/* the bridge DLL `file` in a runtime: Wine's builtin search over the runtime's directories
 * (<dir>/<arch>-windows/<file>, <dir>/<file>) */
bool bridge_in(const std::string &root, int kind, const std::string &file, std::string &out)
{
    for (const char *d : descs[kind].dirs) {
        if (!d) continue;
        for (const std::string &dir : { root + d + "/" + arch_windows, root + d })
            if (find_ci(dir, file, out) && pe_for_this_arch(out)) return true;
    }
    return false;
}
/* a runtime directory is one that holds a bridge for this architecture */
bool valid_runtime(const std::string &root, int kind)
{
    std::string p;
    return !root.empty() && root[0] == '/' && is_dir(root) && bridge_in(root, kind, descs[kind].probe[TT_64 ? 1 : 0], p);
}

/* ---- Valve's text KeyValues (libraryfolders.vdf, appmanifest_*.acf) via util/fd_io.h + util/vdf.h */
bool read_text(const std::string &path, std::string &out)
{
    return tt_read_regular_file(path.c_str(), out, 1u << 20) && !out.empty();
}
/* the install directory of a Steam app in the user's Steam libraries, "" if it is not (fully) installed */
std::string steam_app_dir(const char *appid, int kind)
{
    const char *home = getenv("HOME");
    std::string h = (home && home[0] == '/') ? home : "";
    std::vector<std::string> steam_roots, libs;
    auto add_to = [](std::vector<std::string> &v, std::string l) {
        while (l.size() > 1 && l.back() == '/') l.pop_back();
        if (l.empty() || l[0] != '/') return;
        for (auto &x : v) if (x == l) return;
        v.push_back(std::move(l));
    };
    if (const char *sc = getenv("STEAM_COMPAT_CLIENT_INSTALL_PATH"); sc && *sc) add_to(steam_roots, sc);
    if (!h.empty()) {
        add_to(steam_roots, h + "/.local/share/Steam");
        add_to(steam_roots, h + "/.steam/root");
        add_to(steam_roots, h + "/.steam/steam");
        add_to(steam_roots, h + "/.var/app/com.valvesoftware.Steam/data/Steam");
    }
    for (const std::string &steam : steam_roots) {
        if (is_dir(steam + "/steamapps")) add_to(libs, steam);
        for (const char *vdf : { "/steamapps/libraryfolders.vdf", "/config/libraryfolders.vdf" }) {
            std::string text;
            if (read_text(steam + vdf, text))
                for (const tt_vdf_pair &p : tt_vdf_parse_kv(text))
                    /* current layout: "<n>" { "path" "/lib" ... }; before 2021: "<n>" "/lib" at depth 1 (review 88 L5) */
                    if ((p.depth == 2 && !strcasecmp(p.key.c_str(), "path")) || (p.depth == 1 && !p.key.empty() && p.key.find_first_not_of("0123456789") == std::string::npos))
                        if (!p.value.empty() && p.value[0] == '/') add_to(libs, p.value);
        }
    }
    for (const std::string &lib : libs) {
        std::string text, dir; bool installed = false;
        if (!read_text(lib + "/steamapps/appmanifest_" + appid + ".acf", text)) continue;
        for (const tt_vdf_pair &p : tt_vdf_parse_kv(text)) {
            if (p.depth != 1) continue;
            if (!strcasecmp(p.key.c_str(), "installdir")) dir = p.value;
            else if (!strcasecmp(p.key.c_str(), "StateFlags")) installed = atoi(p.value.c_str()) & 4;   /* k_EAppStateFullyInstalled */
            else if (!strcasecmp(p.key.c_str(), "appid") && p.value != appid) { dir.clear(); break; }
        }
        /* a directory name, not a path: nothing outside steamapps/common */
        if (!installed || dir.empty() || dir == "." || dir == ".." || dir.find('/') != std::string::npos) continue;
        std::string root = lib + "/steamapps/common/" + dir;
        if (valid_runtime(root, kind)) return root;
        tt_log("anticheat: %s has no %s for this architecture\n", root.c_str(), descs[kind].what);
    }
    return "";
}

struct runtime_state { int state; std::string root; };   /* state: 0 not looked for, 1 found, -1 none (loader lock) */
runtime_state runtimes[AC_COUNT];
const std::string &runtime_root(int kind)
{
    runtime_state &r = runtimes[kind];
    if (r.state) return r.root;
    r.state = -1;
    const runtime_desc &d = descs[kind];
    const char *env = getenv(d.env);
    std::string root;
    if (env && *env) {
        root = env;
        while (root.size() > 1 && root.back() == '/') root.pop_back();
        if (!valid_runtime(root, kind)) { tt_log("anticheat: %s=%s is not a %s (no bridge for this architecture there)\n", d.env, env, d.what); root.clear(); }
    } else root = steam_app_dir(d.appid, kind);
    if (!root.empty()) {
        /* canonical, as module paths are (tt_anticheat_is_bridge compares them); the string is final before the state
         * says "found": tt_anticheat_is_bridge reads it without the loader lock (re-check N4) */
        if (char *real = realpath(root.c_str(), nullptr)) { root = real; free(real); }
        r.root = root;
        __atomic_store_n(&r.state, 1, __ATOMIC_RELEASE);
        tt_log("anticheat: %s at %s (experimental)\n", d.what, r.root.c_str());
    }
    return r.root;
}

const char16_t product_name[] = u"ProductName";
/* this process is the legacy EAC launcher: it runs the game's own Windows EAC DLL (loader lock) */
bool eac_launcher_process(void)
{
    static int state;
    if (state) return state > 0;
    state = -1;
    char *v = tt_env_get("PROTON_EAC_LAUNCHER_PROCESS");
    if (v) { free(v); state = 1; return true; }
    std::string name;
    if (tt_main_module && tt_main_module->unix_path && tt_pe_version_string(tt_main_module->unix_path, product_name, name)
        && name == "EasyAntiCheat Launcher") state = 1;
    return state > 0;
}
void once(bool &flag, const char *fmt, const char *a, const char *b)
{
    if (flag) return;
    flag = true;
    tt_log(fmt, a, b);
}

} // namespace

/* The switches (maintainer decision 33), read once: TITANIA_EAC for both Easy Anti-Cheat variants (default on),
 * TITANIA_BATTLEYE (default on: every supported anti-cheat is); TITANIA_ANTICHEAT sets both, the variable of one anti-cheat wins over it. Only the
 * values "0" and "1" count; any other value counts as unset (TITANIA_ANTICHEAT's value applies if that one is valid,
 * else the default). */
namespace {
enum { SW_READ = 1, SW_EAC = 2, SW_BE = 4 };
int switches;   /* benign race: the same value every time */
int switch_value(const char *name)
{
    const char *v = getenv(name);
    return v && (v[0] == '0' || v[0] == '1') && !v[1] ? v[0] - '0' : -1;
}
int ac_switches(void)
{
    int s = __atomic_load_n(&switches, __ATOMIC_RELAXED);
    if (s) return s;
    int all = switch_value("TITANIA_ANTICHEAT"), eac = switch_value("TITANIA_EAC"), be = switch_value("TITANIA_BATTLEYE");
    if (eac < 0) eac = all < 0 ? 1 : all;
    if (be < 0) be = all < 0 ? 1 : all;
    s = SW_READ | (eac ? SW_EAC : 0) | (be ? SW_BE : 0);
    __atomic_store_n(&switches, s, __ATOMIC_RELAXED);
    return s;
}
} // namespace
bool tt_eac_enabled(void) { return ac_switches() & SW_EAC; }
bool tt_battleye_enabled(void) { return ac_switches() & SW_BE; }
bool tt_anticheat_enabled(void) { return ac_switches() & (SW_EAC | SW_BE); }   /* either of them */

/* The first time anti-cheat bridging is active in a prefix the user is told once, on stderr and in TITANIA_LOG
 * (PROTON_LOG=1 in the Steam tool); a file in the prefix records that it was said. A prefix that cannot take the file
 * (read-only) gets the line every time rather than never. */
static void anticheat_notice(const char *what)
{
    tt::KeepErrno ke;
    static int said;
    if (__atomic_exchange_n(&said, 1, __ATOMIC_RELAXED) || !tt_prefix) return;
    std::string flag = std::string(tt_prefix) + "/.titania-anticheat-notice";
    int fd;
    do { fd = open(flag.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644); } while (fd < 0 && errno == EINTR);
    if (fd < 0 && errno == EEXIST) return;
    char msg[640];
    int n = snprintf(msg, sizeof msg, "anticheat: %s bridging is active in this prefix (TITANIA_EAC=0 / TITANIA_BATTLEYE=0 turn it off). "
                     "Titania is not Proton: whether the game's anti-cheat accepts it is the vendor's decision, and online play is "
                     "at your own risk (a kick or ban is possible). Details: " TT_ANTICHEAT_DOC " (said once per prefix)\n", what);
    size_t len = n > 0 ? ((size_t)n < sizeof msg ? (size_t)n : sizeof msg - 1) : 0;
    if (fd >= 0) { if (len) (void)tt_write_all_fd(fd, msg, len); close(fd); }
    fprintf(stderr, "titania: %s", msg);
    const char *log = getenv("TITANIA_LOG");
    if (log && *log) tt_log("%s", msg);   /* an empty TITANIA_LOG is stderr, which already has it */
}

/* loader.cpp (loader lock held): the bridge to load in place of an anti-cheat client DLL.
 * lname: the DLL's lowercase name without .dll; found: the file the search found for it (the game's
 * own DLL) or NULL. True with the bridge's path in out. */
bool tt_anticheat_bridge(const char *lname, const char *found, char *out, size_t n)
{
    tt::KeepErrno ke;
    bool eac = !strcmp(lname, "easyanticheat_x64") || !strcmp(lname, "easyanticheat_x86") || !strcmp(lname, "easyanticheat");
    bool be = !eac && (!strcmp(lname, "beclient") || !strcmp(lname, "beclient_x64"));
    if (!eac && !be) return false;
    if (eac ? !tt_eac_enabled() : !tt_battleye_enabled()) return false;   /* off: nothing is looked at */
    static bool hint_runtime[AC_COUNT];
    std::string bridge;
    if (!found) return false;   /* a bridge stands in for a DLL the game has, never for a missing one */
    if (eac) {
        /* the developer's opt-in: the Linux EAC library next to the Windows one */
        std::string dir = found, so;
        size_t sl = dir.find_last_of('/');
        dir = sl == std::string::npos ? "." : dir.substr(0, sl);
        const char *so_stem = !strcmp(lname, "easyanticheat") ? (TT_64 ? "easyanticheat_x64" : "easyanticheat_x86") : lname;
        if (!find_ci(dir, std::string(so_stem) + ".so", so)) return false;
        if (eac_launcher_process()) return false;
    }
    int kind = eac ? AC_EAC : AC_BATTLEYE;
    const std::string &root = runtime_root(kind);
    if (root.empty()) {
        /* Steam installs a runtime with a game whose store data lists it (appinfo "additional_dependencies"), which a
         * user may have removed, or not for every compatibility tool: name it (docs/ANTICHEAT.md, "The runtimes") */
        once(hint_runtime[kind], "anticheat: %s not found: install it with Steam (Library, Tools; or steam://install/%s) or set "
             "its directory in the runtime's environment variable\n", descs[kind].what, descs[kind].appid);
        return false;
    }
    if (!bridge_in(root, kind, std::string(lname) + ".dll", bridge)) {
        if (!eac || strcmp(lname, "easyanticheat") || !bridge_in(root, kind, descs[kind].probe[TT_64 ? 1 : 0], bridge))
            return false;
    }
    if (bridge.size() >= n) return false;
    memcpy(out, bridge.c_str(), bridge.size() + 1);
    /* the runtime under the name Steam's Proton gives it in the Linux environment: the BattlEye bridge's Linux half
     * reads PROTON_BATTLEYE_RUNTIME to find BattlEye's client library, and child processes skip the search */
    tt_unix_env_set(descs[kind].env, root.c_str());
    tt_log("anticheat: %s.dll is served by the %s (%s)\n", lname, descs[kind].what, bridge.c_str());
    anticheat_notice(eac ? "Easy Anti-Cheat" : "BattlEye");
    extern void tt_note_native_hooks(void);   /* loader.cpp */
    tt_note_native_hooks();
    return true;
}

/* unixlib.cpp: a DLL of a runtime found above: its Linux half is beside it, not in an <arch>-unix directory */
bool tt_anticheat_is_bridge(const char *unix_path)
{
    if (!unix_path || !tt_anticheat_enabled()) return false;
    for (const runtime_state &r : runtimes)
        if (__atomic_load_n(&r.state, __ATOMIC_ACQUIRE) > 0 && !strncmp(unix_path, r.root.c_str(), r.root.size()) && unix_path[r.root.size()] == '/') return true;
    return false;
}

/* spawn.cpp, process.cpp: what kind of anti-cheat launcher a program about to be started is.
 * 0 none (or its switch is off), 1 the legacy EAC launcher, 2 the EOS bootstrapper, 3 a BattlEye launcher
 * (only when a BattlEye runtime is installed: without one the game's own launcher runs, as it always did).
 * Every program start asks (CreateProcess's caller and the started process each ask once), so the answer for an
 * ordinary program costs four stat()s of names beside it, nothing allocated: Easy Anti-Cheat's
 * launchers sit in the game's directory next to the "EasyAntiCheat" directory they read their Settings.json and the
 * service installer from, BattlEye's next to the "BattlEye" directory (BattlEye, Battleye or battleye) with BELauncher.ini and BEService (or
 * are named so: <game>_BE.exe, <game>battleye.exe: then no stat() for it); only then is the version resource read. */
int tt_anticheat_launcher(const char *unix_exe)
{
    tt::KeepErrno ke;
    bool eac = tt_eac_enabled(), be = tt_battleye_enabled();
    if ((!eac && !be) || !unix_exe) return 0;
    const char *base = strrchr(unix_exe, '/');
    base = base ? base + 1 : unix_exe;
    if (eac && !strcasecmp(base, "start_protected_game.exe")) return 2;
    /* a directory beside the program: SBO on stack (< 4 KiB frame) with heap fallback for long paths */
    char p_sbo[512];
    size_t dl = (size_t)(base - unix_exe);
    size_t base_dl = dl ? dl : 2;
    if (base_dl > SIZE_MAX - 24) return 0;
    size_t need = base_dl + 24;
    tt::Malloc<char> p_heap(need > sizeof p_sbo ? (char *)malloc(need) : nullptr);
    if (need > sizeof p_sbo && !p_heap) return 0;
    char *p = p_heap ? p_heap.get() : p_sbo;
    if (!dl) { p[0] = '.'; p[1] = '/'; dl = 2; } else memcpy(p, unix_exe, dl);
    auto beside = [&](const char *name) { struct stat st; strcpy(p + dl, name); return !stat(p, &st) && S_ISDIR(st.st_mode); };
    bool eac_dir = eac && (beside("EasyAntiCheat") || beside("easyanticheat")
                           || beside("EasyAntiCheat_EOS") || beside("easyanticheat_eos"));
    bool be_dir = false;
    if (be) {
        /* the spellings games ship (Windows does not care about case; belauncher's lookup of BattlEye\BELauncher.ini
         * does not either): stat()s of names that are not there are answered from the directory cache, cheaper than
         * reading the directory */
        size_t bl = strlen(base);
        be_dir = strcasestr(base, "battleye") || (bl > 7 && !strcasecmp(base + bl - 7, "_be.exe")) || beside("BattlEye")
                 || beside("Battleye") || beside("battleye");
    }
    if ((eac && !eac_dir) || (be && !be_dir)) {
        p[dl] = '\0';
        if (DIR *d = opendir(p)) {
            int dfd = dirfd(d);
            auto entry_is_dir = [&](const dirent *e) {
                if (e->d_type == DT_DIR) return true;
                if (e->d_type != DT_UNKNOWN && e->d_type != DT_LNK) return false;
                struct stat st;
                return dfd >= 0 && !fstatat(dfd, e->d_name, &st, 0) && S_ISDIR(st.st_mode);
            };
            while (dirent *e = readdir(d)) {
                if (eac && !eac_dir && (!strcasecmp(e->d_name, "easyanticheat") || !strcasecmp(e->d_name, "easyanticheat_eos")) && entry_is_dir(e))
                    eac_dir = true;
                else if (be && !be_dir && !strcasecmp(e->d_name, "battleye") && entry_is_dir(e))
                    be_dir = true;
                if ((!eac || eac_dir) && (!be || be_dir)) break;
            }
            closedir(d);
        }
    }
    if (!eac_dir && !be_dir) return 0;
    std::string name;
    if (!tt_pe_version_string(unix_exe, product_name, name)) return 0;
    if (eac_dir && name == "Easy Anti-Cheat Bootstrapper (EOS)") return 2;
    if (eac_dir && name == "EasyAntiCheat Launcher") return 1;
    if (be_dir && name == "BattlEye Launcher") {
        std::string root;
        {
            tt::LoaderScopedLock l;   /* the runtime cache is the loader's */
            root = runtime_root(AC_BATTLEYE);
        }
        if (root.empty()) return 0;
        tt_unix_env_set(descs[AC_BATTLEYE].env, root.c_str());
        return 3;
    }
    return 0;
}

/* ---- Easy Anti-Cheat for EOS: which processes are its, and the game process's record of its Windows process id
 * The EOS-specific pieces (the reserved page, the run as wine64-preloader / wine-preloader, the pid record) are for the
 * bootstrapper and the processes it starts (EAC_LAUNCHERDIR in their environment) only; public wine_get_version and
 * Software\Wine keys are exposed globally for the Proton allow-path. process.cpp names the program's kind once, before
 * anything is set up for it. */
static int main_launcher;   /* tt_anticheat_launcher of this process's program */
void tt_anticheat_main_program(int kind) { main_launcher = kind; }
int tt_anticheat_main_launcher(void) { return main_launcher; }
bool tt_anticheat_eos_process(void)
{
    static int state;   /* benign race: the same value every time */
    if (!state) state = tt_eac_enabled() && (main_launcher == 2 || getenv("EAC_LAUNCHERDIR")) ? 1 : -1;
    return state > 0;
}

/* The record of the Windows process id
 * The EOS bootstrapper's Linux module starts the game with fork + execve and EAC_LAUNCHERDIR in its environment; it
 * then knows the game by its Linux pid only and asks the game for its Windows pid through a file that Proton's ntdll
 * writes at process start: /tmp/eac_wine_pid_<Linux pid, %X>, holding the Windows pid as a 4-byte DWORD, removed
 * when the process exits (Valve's Wine, dlls/ntdll/unix/server.c create_eac_wine_pid). With the Windows pid the
 * bootstrapper opens the game (OpenProcess) and reads its image path; without the file it ends with "Failed to get
 * the process' path" (launcher code 208).
 * Only with the switch on and only in a process started that way (EAC_LAUNCHERDIR set), as under Proton. */
static char eac_pid_file[40];
void tt_anticheat_process_start(void)
{
    if (tt_anticheat_eos_process()) anticheat_notice("Easy Anti-Cheat (EOS)");
    if (!tt_eac_enabled() || !getenv("EAC_LAUNCHERDIR")) return;
    char path[sizeof eac_pid_file];
    snprintf(path, sizeof path, "/tmp/eac_wine_pid_%X", (unsigned)getpid());
    /* /tmp is shared: whatever is there under this name (a stale record of a reused pid, or something planted: a
     * FIFO would block the open, a hard link would be truncated, a link followed) goes, and the file is made new;
     * another user's file that cannot be removed makes the record fail, not the program (review 102 F4) */
    unlink(path);
    int fd;
    do { fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644); } while (fd < 0 && errno == EINTR);
    if (fd < 0) { tt_log("anticheat: cannot create %s (%s)\n", path, strerror(errno)); return; }
    DWORD pid = tt_win_id(getpid());
    bool ok = tt_write_all_fd(fd, &pid, sizeof pid);
    close(fd);
    if (!ok) { unlink(path); return; }
    memcpy(eac_pid_file, path, sizeof path);
}
bool tt_anticheat_eos_game(void);
void tt_anticheat_process_exit(void)
{
    if (tt_debug && (tt_anticheat_eos_game() || tt_anticheat_eos_process())) {
        extern void tt_eos_log_diag(const char *phase);   /* loader.cpp */
        tt_eos_log_diag("exit");
    }
    if (!eac_pid_file[0]) return;
    unlink(eac_pid_file);
    eac_pid_file[0] = 0;
}

/* The process's name
 * Wine names its process after the program once the image is mapped: prctl(PR_SET_NAME, "game.exe") on the main
 * thread (ntdll/unix/loader.c set_process_name), so ps shows "game.exe". A 32-bit EOS bootstrapper's Linux module waits
 * for exactly that system call in the game it started and traces (traced under Proton 11 with BattleBit Remastered:
 * PTRACE_SYSCALL steps, the registers of each call; at PR_SET_NAME it reads /proc/<pid>/maps and sets the anti-cheat up
 * in the game); it never comes and the module kills the game after a second ("Unexpected error. (#1)", launcher code
 * 210). It traces the thread it started only, Titania's original thread, while the program's main thread is another
 * one: so the original thread waits until the image is mapped (its DLLs too; nothing of the program has run) and
 * names the process, and the main thread goes on after that. Only with the switch on and only in a process the
 * bootstrapper started (EAC_LAUNCHERDIR set), as the pid record: every other process keeps its name. */
static uint32_t game_image;   /* 0 not yet, 1 mapped, 2 the load failed */
static uint32_t game_named;
#ifdef __x86_64__
static void *game_main_teb;   /* main thread's TEB, published before game_image */
#endif
static bool eos_on;   /* set once by the original thread before the main thread starts (review 207 L2) */
static bool eos_game(void) { return eos_on; }
bool tt_anticheat_eos_game(void) { return eos_on; }   /* syscall.cpp, loader_image.cpp: EOS game child */
bool tt_anticheat_game_named(void) { return __atomic_load_n(&game_named, __ATOMIC_ACQUIRE) != 0; }   /* loader_image.cpp */
/* The original thread, before PR_SET_PTRACER: Wine's preloader names the process after the loader it runs first
 * ("wine64", 32-bit "wine": the basename of its argv[1]), so the call after the image is mapped is the third prctl
 * of the traced thread, the one the module acts on (it counts them; one
 * fewer and it never sets up, one more and it reads /proc/<pid>/maps before the image is there: the game loops on
 * /tmp/eac_wine_pid_*). No other prctl on this thread before that one (syscall.cpp probes on a thread of its own;
 * process_thread.cpp's timer slack and kernel32_vm.cpp's region pool do without). */
void tt_anticheat_name_prepare(void)
{
    eos_on = tt_eac_enabled() && getenv("EAC_LAUNCHERDIR");
    if (!eos_on) return;
    /* Static wine*-preloader already emitted PRCTL #1 (PR_SET_NAME "wine64"/"wine") before ld-linux mapped
     * libc.so.6; skip the duplicate here so the traced thread keeps the exact 3-prctl sequence. */
    bool named = false;
    std::string self;
    if (tt_readlink_str("/proc/self/exe", self) && self.size() > 10 &&
        self.compare(self.size() - 10, 10, "-preloader") == 0) {
        int fd = tt_open_eintr("/proc/self/comm", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            char comm[32];
            ssize_t cn;
            do { cn = read(fd, comm, sizeof comm - 1); } while (cn < 0 && errno == EINTR);
            close(fd);
            if (cn > 0) {
                comm[cn] = 0;
                named = !strcmp(comm, TT_64 ? "wine64\n" : "wine\n");
            }
        }
    }
    if (!named) prctl(PR_SET_NAME, TT_64 ? "wine64" : "wine", 0, 0, 0);
#ifdef __x86_64__
    /* Match Wine/Proton loader/main.c: dlopen wine/x86_64-unix/ntdll.so before PRCTL #2 and any PE DLL
     * mmap() (idempotent fallback if process.cpp already preloaded it before tt_address_space_init()). */
    extern void tt_unixlib_preload_shim();
    tt_unixlib_preload_shim();
#endif
}
void tt_anticheat_image_ready(bool mapped)   /* the main thread, the image loaded (or not) */
{
    extern void tt_lazy_dir_plans_end(void);   /* loader.cpp */
    if (!eos_game()) {
#ifdef __x86_64__
        if (mapped) {
            if (tt_anticheat_eos_process()) {
                extern void tt_vm_release_eos_windows(void);   /* kernel32_vm.cpp */
                tt_vm_release_eos_windows();
            }
            extern void tt_builtin_file_back_base_dlls(void);   /* loader.cpp */
            tt_builtin_file_back_base_dlls();
            extern void tt_builtin_log_core_file_back_paths(void);   /* loader.cpp */
            tt_builtin_log_core_file_back_paths();
            if (tt_debug && tt_anticheat_eos_process()) {
                extern void tt_eos_log_diag(const char *phase);   /* loader.cpp */
                tt_eos_log_diag("post-fb");
            }
        }
#endif
        tt_lazy_dir_plans_end();
        return;
    }
#ifdef __x86_64__
    if (mapped) game_main_teb = tt_teb();
#endif
    __atomic_store_n(&game_image, mapped ? 1u : 2u, __ATOMIC_RELEASE);
    tt_futex_wake(&game_image, 1);
    if (!mapped) {
        tt_lazy_dir_plans_end();
        return;
    }
    while (!__atomic_load_n(&game_named, __ATOMIC_ACQUIRE)) tt_futex_wait(&game_named, 0, NULL);
    tt_lazy_dir_plans_end();
}
extern int (*tt_unixlib_ntdll_prctl(void))(int, unsigned long, unsigned long, unsigned long, unsigned long);   /* unixlib.cpp */
#ifdef __x86_64__
#include "ntdll_bridge.h"
extern "C" void *(*tt_unixlib_ntdll_mmap(void))(void *, size_t, int, int, int, off_t);   /* unixlib.cpp */
extern int (*tt_unixlib_ntdll_mprotect(void))(void *, size_t, int);                      /* unixlib.cpp */
extern uint32_t (*tt_unixlib_eos_map_image(void))(struct tt_eos_map_req *);              /* unixlib.cpp */
extern int (*tt_unixlib_ntdll_sigprocmask(void))(int, const sigset_t *, sigset_t *); /* unixlib.cpp */
static void eos_sigprocmask(int how, const sigset_t *set, sigset_t *old)
{
    if (auto nt_sm = tt_unixlib_ntdll_sigprocmask()) {
        nt_sm(how, set, old);
        return;
    }
    pthread_sigmask(how, set, old);
}
extern long (*tt_unixlib_ntdll_arch_prctl(void))(int, unsigned long);                    /* unixlib.cpp */
/* Replay full Proton-style main EXE mapping via ntdll.so on TID==PID before PRCTL #3 while GameThread is
 * parked on game_named: RW|ANON|FIXED_NOREPLACE SizeOfImage reserve -> RW|FIXED header + page-aligned
 * sections from real .exe fd -> restore unaligned sections & diff pages (relocs/IAT/TLS) -> mprotect. */
static void replay_main_exe_via_ntdll(void)
{
    auto nt_mmap = tt_unixlib_ntdll_mmap();
    if (!nt_mmap || !tt_main_module || !tt_main_module->base ||
        tt_main_module->size < 0x1000u || (tt_main_module->size & 0xFFFu) != 0 ||
        !tt_main_module->unix_path)
        return;
    uint8_t *const main_base = tt_main_module->base;
    const size_t img_size = tt_main_module->size;
    const size_t npages = img_size >> 12;

    uint32_t pe_off = 0, sig = 0, sec_align = 0, hdr_size = 0;
    uint16_t nsec = 0, optsz = 0;
    memcpy(&pe_off, main_base + 0x3C, sizeof pe_off);
    if (main_base[0] != 'M' || main_base[1] != 'Z' || pe_off > img_size - 24u) return;
    memcpy(&sig, main_base + pe_off, sizeof sig);
    memcpy(&nsec, main_base + pe_off + 6u, sizeof nsec);
    memcpy(&optsz, main_base + pe_off + 20u, sizeof optsz);
    if (sig != 0x4550u || optsz < 64u || (uint64_t)pe_off + 24u + 64u > img_size) return;
    memcpy(&sec_align, main_base + pe_off + 24u + 32u, sizeof sec_align);
    memcpy(&hdr_size, main_base + pe_off + 24u + 60u, sizeof hdr_size);
    const uint64_t sec_off = (uint64_t)pe_off + 24u + optsz;
    const size_t hdr_bound = std::min<size_t>(hdr_size, img_size);
    if (!hdr_size || sec_off + 40ull * nsec > hdr_bound) return;

    struct sec_desc { uint32_t vsz, va, raw, ptr, chars; };
    std::vector<sec_desc> secs;
    if (nsec && !tt::try_vec_grow(secs, nsec)) return;
    size_t hdr_map_len = (hdr_bound + 0xFFFu) & ~0xFFFul;
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *sh = main_base + sec_off + 40u * i;
        sec_desc s = {};
        memcpy(&s.vsz, sh + 8, 4);
        memcpy(&s.va, sh + 12, 4);
        memcpy(&s.raw, sh + 16, 4);
        memcpy(&s.ptr, sh + 20, 4);
        memcpy(&s.chars, sh + 36, 4);
        if (s.va < 0x1000u) return;
        if (s.va < hdr_map_len) hdr_map_len = std::min<size_t>(hdr_map_len, (size_t)(s.va & ~0xFFFu));
        secs.push_back(s);
    }
    if (hdr_map_len < 0x1000u || hdr_map_len > img_size) return;

    int exe_fd = tt_open_eintr(tt_main_module->unix_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (exe_fd < 0) return;
    struct stat st = {};
    struct statvfs vs = {};
    if (fstat(exe_fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0x40 ||
        (uint64_t)st.st_size > (uint64_t)SIZE_MAX - 0xFFFu ||
        fstatvfs(exe_fd, &vs) != 0 || (vs.f_flag & ST_NOEXEC)) {
        close(exe_fd);
        return;
    }
    const size_t fsize = (size_t)st.st_size;
    const size_t fsize_pg = (fsize + 0xFFFu) & ~0xFFFul;
    if (hdr_map_len > fsize_pg) { close(exe_fd); return; }

    /* Raw-map the .exe read-only (bypassing EAC's libc!mmap hook) so we only snapshot pages that
     * differ from disk (relocs/IAT/TLS/header) instead of copying a large game EXE into RAM. */
    uint8_t *file_ro = (uint8_t *)syscall(SYS_mmap, (void *)nullptr, fsize, PROT_READ, MAP_PRIVATE, exe_fd, (off_t)0);
    if (file_ro == MAP_FAILED) { close(exe_fd); return; }
    struct RoGuard { uint8_t *p; size_t n; int fd; ~RoGuard() { syscall(SYS_munmap, p, n); close(fd); } } guard{ file_ro, fsize, exe_fd };

    std::vector<uint8_t> pp, owner;
    std::vector<int64_t> page_foff;
    if (!tt::try_vec_grow(pp, npages) || !tt::try_vec_grow(owner, npages) || !tt::try_vec_grow(page_foff, npages))
        return;
    pp.assign(npages, 0);
    owner.assign(npages, 0);
    page_foff.assign(npages, -1);

    const size_t hdr_pages = (hdr_bound + 0xFFFu) >> 12;
    for (size_t p = 0; p < hdr_pages; p++) pp[p] |= 0x09u;
    for (size_t p = 0; p < (hdr_map_len >> 12); p++) { owner[p] = 1u; page_foff[p] = (int64_t)(p << 12); }

    struct map_sec { size_t va, len; off_t off; };
    struct copy_sec { size_t va, off, len; };
    std::vector<map_sec> mapped_secs;
    std::vector<copy_sec> copied_secs;
    for (const sec_desc &s : secs) {
        size_t svs = s.vsz ? s.vsz : s.raw;
        if (svs && s.va < img_size) {
            size_t hi = svs > img_size - s.va ? img_size : s.va + svs;
            size_t p0 = s.va >> 12, p1 = std::min<size_t>(npages, (hi + 0xFFFu) >> 12);
            uint8_t mask = 0x08u;
            if (s.chars & 0x40000000u) mask |= 0x01u;
            if (s.chars & 0x80000000u) mask |= 0x02u;
            if (s.chars & 0x20000000u) mask |= 0x04u;
            for (size_t p = p0; p < p1; p++) pp[p] |= mask;
        }
        size_t foff = 0;
        size_t clen = tt_pe_section_bytes(sec_align, s.vsz, s.va, s.raw, s.ptr, img_size, fsize, &foff);
        if (!clen) continue;
        if ((s.va & 0xFFFu) == 0 && (foff & 0xFFFu) == 0 && s.va >= hdr_map_len) {
            size_t mlen = std::min<size_t>((clen + 0xFFFu) & ~0xFFFul, img_size - s.va);
            mlen = std::min<size_t>(mlen, fsize_pg - foff);
            size_t p0 = s.va >> 12, p1 = (s.va + mlen) >> 12;
            bool overlap = false;
            for (size_t p = p0; p < p1; p++) if (owner[p]) { overlap = true; break; }
            if (!overlap && mlen) {
                for (size_t p = p0; p < p1; p++) {
                    owner[p] = 1u;
                    page_foff[p] = (int64_t)(foff + ((p << 12) - s.va));
                }
                if (!tt::try_vec_grow(mapped_secs, mapped_secs.size() + 1)) return;
                mapped_secs.push_back({ s.va, mlen, (off_t)foff });
                continue;
            }
        }
        if (!tt::try_vec_grow(copied_secs, copied_secs.size() + 1)) return;
        copied_secs.push_back({ s.va, foff, clen });
    }
    for (const copy_sec &cs : copied_secs) {
        size_t p0 = cs.va >> 12, p1 = std::min<size_t>(npages, (cs.va + cs.len + 0xFFFu) >> 12);
        for (size_t p = p0; p < p1; p++) {
            size_t rva = p << 12;
            if (page_foff[p] == -1 && rva >= cs.va && rva + 0x1000u <= cs.va + cs.len)
                page_foff[p] = (int64_t)(cs.off + (rva - cs.va));
            else
                page_foff[p] = -2;
        }
    }

    auto page_prot = [](uint8_t mask) -> int {
        if (!(mask & 0x08u)) return PROT_READ;
        if (mask & 0x04u) return PROT_READ | PROT_EXEC | ((mask & 0x02u) ? PROT_WRITE : 0);
        if (mask & 0x02u) return PROT_READ | PROT_WRITE;
        if (mask & 0x01u) return PROT_READ;
        return PROT_NONE;
    };
    auto nt_mprotect = tt_unixlib_ntdll_mprotect();
    auto eos_map = tt_unixlib_eos_map_image();
    auto exe_mmap = [&](void *addr, size_t len, int prot, int flags, int fd, off_t off) -> void * {
        if (eos_map) {
            tt_eos_map_req req{};
            req.op = 1;
            req.op_addr = addr;
            req.op_len = len;
            req.op_prot = prot;
            req.op_flags = flags;
            req.fd = fd;
            req.op_off = off;
            req.mmap_ret = MAP_FAILED;
            eos_map(&req);
            if (!req.ok) errno = req.err_out ? req.err_out : EIO;
            return req.mmap_ret;
        }
        return nt_mmap(addr, len, prot, flags, fd, off);
    };
    auto exe_mprotect = [&](void *addr, size_t len, int prot) -> int {
        if (eos_map) {
            tt_eos_map_req req{};
            req.op = 2;
            req.op_addr = addr;
            req.op_len = len;
            req.op_prot = prot;
            eos_map(&req);
            if (!req.ok) { errno = req.err_out ? req.err_out : EIO; return -1; }
            return 0;
        }
        return nt_mprotect ? nt_mprotect(addr, len, prot) : mprotect(addr, len, prot);
    };
    auto apply_prots = [&]() {
        for (size_t p = 0; p < npages; ) {
            int prot = page_prot(pp[p]);
            size_t q = p + 1;
            while (q < npages && page_prot(pp[q]) == prot) q++;
            uint8_t *start = main_base + (p << 12);
            size_t len = (q - p) << 12;
            if (prot & PROT_EXEC) __builtin___clear_cache((char *)start, (char *)start + len);
            exe_mprotect(start, len, prot);
            p = q;
        }
    };

    /* Snapshot pages that differ from the reconstructed file layout (making any PROT_NONE pages readable first). */
    bool unlocked_none = false;
    for (size_t p = 0; p < npages; ) {
        if (page_prot(pp[p]) != PROT_NONE) { p++; continue; }
        size_t q = p + 1;
        while (q < npages && page_prot(pp[q]) == PROT_NONE) q++;
        if (syscall(SYS_mprotect, main_base + (p << 12), (q - p) << 12, PROT_READ) != 0) {
            if (unlocked_none) apply_prots();
            return;
        }
        unlocked_none = true;
        p = q;
    }

    struct diff_page { size_t rva; uint8_t bytes[0x1000]; };
    std::vector<diff_page> diffs;
    std::unique_ptr<uint8_t[]> exp_pg(new (std::nothrow) uint8_t[0x1000]);
    if (!exp_pg) { if (unlocked_none) apply_prots(); return; }
    for (size_t p = 0; p < npages; p++) {
        size_t rva = p << 12;
        const uint8_t *cur = main_base + rva;
        int64_t fo = page_foff[p];
        bool differs = false;
        if (fo >= 0 && (size_t)fo + 0x1000u <= fsize) {
            differs = memcmp(cur, file_ro + (size_t)fo, 0x1000u) != 0;
        } else if (fo == -1) {
            const uint64_t *w = (const uint64_t *)(const void *)cur;
            uint64_t acc = 0;
            for (size_t k = 0; k < 0x1000u / sizeof(uint64_t); k++) acc |= w[k];
            differs = (acc != 0);
        } else {
            memset(exp_pg.get(), 0, 0x1000u);
            if (owner[p]) {
                size_t moff = 0;
                if (rva < hdr_map_len) moff = rva;
                else {
                    for (const map_sec &ms : mapped_secs) {
                        if (rva >= ms.va && rva < ms.va + ms.len) { moff = (size_t)ms.off + (rva - ms.va); break; }
                    }
                }
                if (moff < fsize) memcpy(exp_pg.get(), file_ro + moff, std::min<size_t>(0x1000u, fsize - moff));
            }
            for (const copy_sec &cs : copied_secs) {
                size_t lo = std::max(rva, cs.va), hi = std::min(rva + 0x1000u, cs.va + cs.len);
                if (lo < hi) memcpy(exp_pg.get() + (lo - rva), file_ro + cs.off + (lo - cs.va), hi - lo);
            }
            differs = memcmp(cur, exp_pg.get(), 0x1000u) != 0;
        }
        if (differs) {
            if (!tt::try_vec_grow(diffs, diffs.size() + 1)) {
                if (unlocked_none) apply_prots();
                return;
            }
            diffs.emplace_back();
            diffs.back().rva = rva;
            memcpy(diffs.back().bytes, cur, 0x1000u);
        }
    }

    auto restore_anon_from_file = [&](size_t dst_rva, size_t len, size_t src_off) -> bool {
        uint8_t *dst = main_base + dst_rva;
        bool rw_ok = syscall(SYS_mprotect, dst, len, PROT_READ | PROT_WRITE) == 0 ||
                     (void *)syscall(SYS_mmap, dst, len, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, (off_t)0) == (void *)dst;
        if (!rw_ok) return false;
        memset(dst, 0, len);
        if (src_off < fsize) memcpy(dst, file_ro + src_off, std::min<size_t>(len, fsize - src_off));
        return true;
    };

    bool unmapped = (syscall(SYS_munmap, main_base, img_size) == 0);
    void *res = exe_mmap(main_base, img_size, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | (unmapped ? MAP_FIXED_NOREPLACE : MAP_FIXED), -1, 0);
    if (res != main_base) {
        int e = (res == MAP_FAILED) ? errno : EEXIST;
        if (res != MAP_FAILED) syscall(SYS_munmap, res, img_size);
        if (unmapped && e == EEXIST) {
            res = exe_mmap(main_base, img_size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (res != main_base && res != MAP_FAILED) syscall(SYS_munmap, res, img_size);
        }
        if (res != main_base) {
            if ((void *)syscall(SYS_mmap, main_base, img_size, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, (off_t)0) == (void *)main_base) {
                memcpy(main_base, file_ro, std::min<size_t>(hdr_map_len, fsize));
                for (const map_sec &ms : mapped_secs)
                    if ((size_t)ms.off < fsize)
                        memcpy(main_base + ms.va, file_ro + (size_t)ms.off, std::min<size_t>(ms.len, fsize - (size_t)ms.off));
                for (const copy_sec &cs : copied_secs) memcpy(main_base + cs.va, file_ro + cs.off, cs.len);
                for (const diff_page &dp : diffs) memcpy(main_base + dp.rva, dp.bytes, 0x1000u);
                apply_prots();
            } else if (!unmapped && unlocked_none) {
                apply_prots();
            }
            return;
        }
    }

    bool any_hole = false;
    auto mark_hole = [&](size_t va, size_t len) {
        any_hole = true;
        for (size_t p = va >> 12, p1 = (va + len) >> 12; p < p1; p++) owner[p] = 2u;
    };
    void *hp = MAP_FAILED;
    extern bool tt_eos_wp_active(void);   /* loader.cpp */
    if (eos_map && tt_eos_wp_active()) {
        extern void *tt_eos_wp_run_mmap(const char *phase, void *teb, void *addr, size_t len,
                                        int prot, int flags, int fd, off_t off, int *err_out);   /* loader.cpp */
        int err = 0;
        hp = tt_eos_wp_run_mmap("exe-hdr", game_main_teb, main_base, hdr_map_len,
                                PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, exe_fd, 0, &err);
        if (hp == MAP_FAILED) errno = err;
    } else {
        hp = exe_mmap(main_base, hdr_map_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, exe_fd, 0);
    }
    if (hp != main_base) {
        if (hp != MAP_FAILED) syscall(SYS_munmap, hp, hdr_map_len);
        if (!restore_anon_from_file(0, hdr_map_len, 0)) mark_hole(0, hdr_map_len);
    }
    for (const map_sec &ms : mapped_secs) {
        void *sp = exe_mmap(main_base + ms.va, ms.len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, exe_fd, ms.off);
        if (sp != main_base + ms.va) {
            if (sp != MAP_FAILED) syscall(SYS_munmap, sp, ms.len);
            if (!restore_anon_from_file(ms.va, ms.len, (size_t)ms.off)) mark_hole(ms.va, ms.len);
        }
    }
    for (const copy_sec &cs : copied_secs) {
        if (!any_hole) {
            memcpy(main_base + cs.va, file_ro + cs.off, cs.len);
        } else {
            for (size_t cur = cs.va, end = cs.va + cs.len; cur < end; ) {
                size_t next_pg = std::min(end, (cur + 0x1000u) & ~0xFFFul);
                if (owner[cur >> 12] != 2u) memcpy(main_base + cur, file_ro + cs.off + (cur - cs.va), next_pg - cur);
                cur = next_pg;
            }
        }
    }
    for (const diff_page &dp : diffs)
        if (!any_hole || owner[dp.rva >> 12] != 2u) memcpy(main_base + dp.rva, dp.bytes, 0x1000u);
    apply_prots();
}
#endif
void tt_anticheat_name_process(const char *exe)   /* the original thread, once the main thread runs */
{
    if (!eos_game()) return;
    uint32_t v;
    while (!(v = __atomic_load_n(&game_image, __ATOMIC_ACQUIRE))) tt_futex_wait(&game_image, 0, NULL);
    if (v == 1) {
        const char *name = exe;
        for (const char *p = exe; *p; p++) if (*p == '/' || *p == '\\') name = p + 1;
        std::string comm_name(name);
        /* Match Wine's rebuild_argv() -> set_process_name() sequence right before PRCTL #3 so EOS/EAC and
         * ananicy-cpp-lunar both see the Windows .exe cmdline even under static wine*-preloader. */
        extern void tt_process_rewrite_cmdline(void);
        tt_process_rewrite_cmdline();
#ifdef __x86_64__
        /* Under Wine/Proton, ntdll.so was already dlopen()ed at main() entry (tt_anticheat_name_prepare) and %gs
         * already points to the thread's TEB (with matching ClientId.UniqueThread) when PRCTL #3 fires; afterwards
         * Wine's loader maps ntdll.dll -> kernel32.dll -> kernelbase.dll via libc!mmap (where EAC v1.9.0 patches
         * ntdll inside kernel32.dll's header mmap and kernel32!GetProcAddress inside kernelbase.dll's header mmap)
         * and attempts to dlopen x86_64-unix/{kernel32,kernelbase}.so on this thread. Borrow the parked main PE
         * thread's TEB in %gs (temporarily aligning its TID fields to this thread's real TID), keep the idempotent
         * tt_unixlib_preload_shim() fallback BEFORE PRCTL #3, then run tt_builtin_file_back_base_dlls() and the two
         * failed dlopens after PRCTL #3, and restore everything before waking the main thread (never call
         * TEB-touching helpers while %gs is borrowed). */
        bool gs_borrowed = false, sigs_unblocked = false;
        std::string udir;
        sigset_t mask;
        ULONG_PTR saved_tid = 0, saved_real_tid = 0;
        uint64_t saved_pthread_id = 0;
        DWORD saved_gdi_tid = 0;
        uint8_t *saved_frame_ptr = nullptr;
        uint8_t saved_frame[0x280] = {};
        struct EosSdt1Guard {
            uint8_t *slot = nullptr;
            void *saved_st = nullptr;
            void *saved_ct = nullptr;
            uintptr_t saved_lim = 0;
            void *saved_at = nullptr;
            void hide(void *sdt) {
                if (!sdt) return;
                uint8_t *s1 = (uint8_t *)sdt + 0x20u;
                uintptr_t lim = __atomic_load_n((uintptr_t *)(s1 + 0x10u), __ATOMIC_ACQUIRE);
                if (!lim) return;
                memcpy(&saved_st, s1 + 0x00u, sizeof saved_st);
                memcpy(&saved_ct, s1 + 0x08u, sizeof saved_ct);
                saved_lim = lim;
                memcpy(&saved_at, s1 + 0x18u, sizeof saved_at);
                /* Zero service_limit first (release) so concurrent readers never see limit != 0 with NULL tables. */
                __atomic_store_n((uintptr_t *)(s1 + 0x10u), (uintptr_t)0, __ATOMIC_RELEASE);
                __atomic_store_n((void **)(s1 + 0x00u), (void *)nullptr, __ATOMIC_RELAXED);
                __atomic_store_n((void **)(s1 + 0x08u), (void *)nullptr, __ATOMIC_RELAXED);
                __atomic_store_n((void **)(s1 + 0x18u), (void *)nullptr, __ATOMIC_RELAXED);
                slot = s1;
            }
            void restore() {
                if (!slot) return;
                __atomic_store_n((void **)(slot + 0x00u), saved_st, __ATOMIC_RELAXED);
                __atomic_store_n((void **)(slot + 0x08u), saved_ct, __ATOMIC_RELAXED);
                __atomic_store_n((void **)(slot + 0x18u), saved_at, __ATOMIC_RELAXED);
                __atomic_store_n((uintptr_t *)(slot + 0x10u), saved_lim, __ATOMIC_RELEASE);
                slot = nullptr;
            }
            ~EosSdt1Guard() { restore(); }
        } eos_sdt1_guard;
        extern void tt_ldr_eos_begin(void);     /* loader.cpp */
        extern void tt_ldr_eos_restore(void);   /* loader.cpp */
        struct EosLdrGuard { ~EosLdrGuard() { tt_ldr_eos_restore(); } } eos_ldr_guard;
        if (game_main_teb) {
            extern std::string tt_runtime_dir();
            /* these must never exist in the runtime: they would load with constructors running on the borrowed TEB */
            std::string rtd = tt_runtime_dir();
            udir = is_dir(rtd + "/lib/wine/x86_64-unix") ? (rtd + "/lib/wine/x86_64-unix")
                 : is_dir(rtd + "/wine/x86_64-unix")     ? (rtd + "/wine/x86_64-unix")
                                                         : (rtd + "/x86_64-unix");
            /* Block Proton's exact async mask (0x10012a07) until right after PRCTL #4 (routed via ntdll.so). */
            sigset_t async;
            sigemptyset(&async);
            for (int s : { SIGHUP, SIGINT, SIGQUIT, SIGUSR1, SIGUSR2, SIGALRM, SIGCHLD, SIGIO }) sigaddset(&async, s);
            eos_sigprocmask(SIG_BLOCK, &async, &mask);
            auto nt_arch = tt_unixlib_ntdll_arch_prctl();
            if ((nt_arch ? nt_arch(ARCH_SET_GS, (unsigned long)game_main_teb)
                         : syscall(SYS_arch_prctl, ARCH_SET_GS, game_main_teb)) == 0) {
                gs_borrowed = true;
                uint8_t *teb = (uint8_t *)game_main_teb;
                DWORD orig_tid = tt_win_id((uint32_t)syscall(SYS_gettid));
                saved_tid = *(ULONG_PTR *)(teb + TEB_ClientId + sizeof(ULONG_PTR));
                saved_real_tid = *(ULONG_PTR *)(teb + 0x7D8 + sizeof(ULONG_PTR));
                saved_gdi_tid = *(DWORD *)(teb + 0x7F4);
                saved_pthread_id = *(uint64_t *)(teb + 0x3A0);
                /* Keep main_thread's real low Windows user stack in TEB.StackBase/StackLimit/DeallocationStack. */
                *(ULONG_PTR *)(teb + TEB_ClientId + sizeof(ULONG_PTR)) = (ULONG_PTR)orig_tid;
                *(ULONG_PTR *)(teb + 0x7D8 + sizeof(ULONG_PTR)) = (ULONG_PTR)orig_tid;
                *(DWORD *)(teb + 0x7F4) = orig_tid;
                *(uint64_t *)(teb + 0x3A0) = (uint64_t)pthread_self();
                extern void tt_unixlib_preload_shim();
                tt_unixlib_preload_shim();
                extern void *tt_wine_syscall_table(void);
                void *sdt = tt_wine_syscall_table();
                *(void **)(teb + 0x370) = sdt;
                eos_sdt1_guard.hide(sdt);
                tt_ldr_eos_begin();
                replay_main_exe_via_ntdll();
            } else {
                eos_sigprocmask(SIG_SETMASK, &mask, NULL);
            }
        }
#endif
        if (auto nt_prctl = tt_unixlib_ntdll_prctl())
            nt_prctl(PR_SET_NAME, (unsigned long)comm_name.c_str(), 0, 0, 0);   /* the kernel keeps 15 characters, as for Wine */
        else
            prctl(PR_SET_NAME, comm_name.c_str(), 0, 0, 0);   /* the kernel keeps 15 characters, as for Wine */
#ifdef __x86_64__
        if (tt_anticheat_eos_process()) {
            extern void tt_vm_release_eos_windows(void);   /* kernel32_vm.cpp */
            tt_vm_release_eos_windows();
        }
        extern void tt_builtin_file_back_dlls_cb(const char *const *dlls, size_t n, void (*after_dll)(const char *, void *), void *ctx);   /* loader.cpp */
        struct after_ctx { const std::string *dir; bool *sigs_unblocked; };
        after_ctx actx = { &udir, &sigs_unblocked };
        auto after_core_dll = [](const char *n, void *ctx) {
            const after_ctx *c = (const after_ctx *)ctx;
            extern bool tt_eos_wp_active(void);   /* loader.cpp */
            extern void tt_eos_wp_run_call(const char *phase, void *teb, const char *self_dll,
                                           uintptr_t skip_lo, uintptr_t skip_hi, void (*fn)(void *), void *ctx);   /* loader.cpp */
            if (!strcmp(n, "ntdll")) {
                /* Match Proton's exact post-ntdll.dll sequence before kernel32.dll (on initial Linux stack, TEB+0x378 unseeded):
                 * 1-page RW mmap(0x7FFE1000, 0x1000) via ntdll.so -> 9+SIGSYS rt_sigaction via ntdll.so ->
                 * arch_prctl(ARCH_SET_GS, teb) via ntdll.so -> SUD prctl via ntdll.so -> sigprocmask(UNBLOCK, 0x10012a07). */
                extern void tt_syscall_replay_eos_dispatcher_page(void);   /* syscall.cpp */
                extern void tt_syscall_eos_register_sigsys(void);          /* syscall.cpp */
                extern void tt_syscall_arm_eos_orig_thread(void *teb);     /* syscall.cpp */
                if (!tt_eos_wp_active()) {
                    tt_syscall_replay_eos_dispatcher_page();
                    tt_syscall_eos_register_sigsys();
                    if (game_main_teb) {
                        if (auto nt_arch = tt_unixlib_ntdll_arch_prctl())
                            nt_arch(ARCH_SET_GS, (unsigned long)game_main_teb);
                        else
                            syscall(SYS_arch_prctl, ARCH_SET_GS, game_main_teb);
                    }
                    tt_syscall_arm_eos_orig_thread(game_main_teb);
                    sigset_t unb;
                    sigemptyset(&unb);
                    for (int s : { SIGHUP, SIGINT, SIGQUIT, SIGUSR1, SIGUSR2, SIGALRM, SIGCHLD, SIGIO }) sigaddset(&unb, s);
                    eos_sigprocmask(SIG_UNBLOCK, &unb, NULL);
                    if (c && c->sigs_unblocked) *c->sigs_unblocked = true;
                    return;
                }
                tt_eos_wp_run_call("ntdll-after-mmap", game_main_teb, nullptr, 0x7FFE1000ull, 0x7FFE2000ull,
                                   [](void *) { tt_syscall_replay_eos_dispatcher_page(); }, nullptr);
                tt_syscall_eos_register_sigsys();
                if (game_main_teb) {
                    tt_eos_wp_run_call("ntdll-after-gs", game_main_teb, nullptr, 0u, 0u, [](void *teb) {
                        if (auto nt_arch = tt_unixlib_ntdll_arch_prctl())
                            nt_arch(ARCH_SET_GS, (unsigned long)teb);
                        else
                            syscall(SYS_arch_prctl, ARCH_SET_GS, teb);
                    }, game_main_teb);
                }
                uintptr_t teb_pg = (uintptr_t)game_main_teb & ~(uintptr_t)0xFFFull;
                tt_eos_wp_run_call("ntdll-after-sud", game_main_teb, nullptr, teb_pg, teb_pg ? teb_pg + 0x1000u : 0u,
                                   [](void *teb) { tt_syscall_arm_eos_orig_thread(teb); }, game_main_teb);
                sigset_t unb;
                sigemptyset(&unb);
                for (int s : { SIGHUP, SIGINT, SIGQUIT, SIGUSR1, SIGUSR2, SIGALRM, SIGCHLD, SIGIO }) sigaddset(&unb, s);
                tt_eos_wp_run_call("ntdll-after-sigmask", game_main_teb, nullptr, 0u, 0u,
                                   [](void *p) { eos_sigprocmask(SIG_UNBLOCK, (const sigset_t *)p, NULL); }, &unb);
                if (c && c->sigs_unblocked) *c->sigs_unblocked = true;
                return;
            }
            const std::string *dir = c ? c->dir : nullptr;
            if (!dir || dir->empty()) return;
            std::string so = *dir + "/" + n + ".so";
            if (!tt_eos_wp_active()) {
                if (void *h = dlopen(so.c_str(), RTLD_NOW)) dlclose(h);
                return;
            }
            const char *ph = !strcmp(n, "kernel32") ? "k32-dlopen" : (!strcmp(n, "kernelbase") ? "kb-dlopen" : "dll-dlopen");
            void *h = nullptr;
            struct dl_arg { const char *path; void **out; } da = { so.c_str(), &h };
            tt_eos_wp_run_call(ph, game_main_teb, n, 0u, 0u, [](void *p) {
                auto *a = (dl_arg *)p;
                *a->out = dlopen(a->path, RTLD_NOW);
            }, &da);
            if (h) dlclose(h);
        };
        /* Phase 1: ntdll.dll file-back + 0x7FFE1000/rt_sigaction/SET_GS/SUD/SIG_UNBLOCK on initial Linux stack with TEB+0x378 unseeded. */
        static const char *const ntdll_only[] = { "ntdll" };
        static const char *const k32_kb[] = { "kernel32", "kernelbase" };
        static const char *const gui_dlls[] = { "win32u", "user32", "gdi32" };
        tt_builtin_file_back_dlls_cb(ntdll_only, 1, gs_borrowed ? +after_core_dll : nullptr, &actx);
        /* Under TITANIA_EOS_DIAG >= 2, run watched dlopen probes with bounded RFLAGS.TF single-step re-arming:
         * 1) dlopen-probe on libanl.so.1 (keep loaded), 2) dlopen-probe2 on libutil.so.1 watching ntdll.so + libanl.so.1 + titania hdr,
         * 3) Probe 2 libc!mmap Hook #2 matrix (anon RW/RX + FD(ntdll.dll) RO/RX from both ntdll.so and titania). */
        extern bool tt_eos_wp_active(void);   /* loader.cpp */
        if (gs_borrowed && tt_eos_wp_active()) {
            extern uint32_t tt_eos_wp_dlprobe_steps(void);   /* loader.cpp */
            extern void tt_eos_wp_run_dlprobe(const char *phase, void *teb, uint32_t step_budget,
                                              void *ctrl_so, const char *ctrl_name, void (*fn)(void *), void *ctx);   /* loader.cpp */
            extern void tt_eos_log_dso_meta(const char *label, void *dl_handle, uintptr_t fallback_base);   /* loader.cpp */
            extern void tt_eos_wp_run_mmap_matrix(void *teb);   /* loader.cpp */
            static const char *const probe_libs[] = { "libanl.so.1", "libutil.so.1", "libdl.so.2", "librt.so.1" };
            uint32_t step_budget = tt_eos_wp_dlprobe_steps();
            void *h1 = nullptr;
            const char *lib1 = nullptr;
            for (const char *cand : probe_libs) {
                if (void *already = dlopen(cand, RTLD_NOLOAD | RTLD_LAZY)) { dlclose(already); continue; }
                struct dl_arg { const char *path; void **out; } da = { cand, &h1 };
                tt_eos_wp_run_dlprobe("dlopen-probe", game_main_teb, step_budget, nullptr, nullptr, [](void *p) {
                    auto *a = (dl_arg *)p;
                    *a->out = dlopen(a->path, RTLD_NOW | RTLD_LOCAL);
                }, &da);
                if (h1) { lib1 = cand; break; }
            }
            if (h1) {
                tt_eos_log_dso_meta(lib1, h1, 0u);
                void *h2 = nullptr;
                for (const char *cand : probe_libs) {
                    if (!strcmp(cand, lib1)) continue;
                    if (void *already = dlopen(cand, RTLD_NOLOAD | RTLD_LAZY)) { dlclose(already); continue; }
                    struct dl_arg { const char *path; void **out; } da = { cand, &h2 };
                    tt_eos_wp_run_dlprobe("dlopen-probe2", game_main_teb, step_budget, h1, lib1, [](void *p) {
                        auto *a = (dl_arg *)p;
                        *a->out = dlopen(a->path, RTLD_NOW | RTLD_LOCAL);
                    }, &da);
                    if (h2) { dlclose(h2); break; }
                }
                dlclose(h1);
            }
            tt_eos_wp_run_mmap_matrix(game_main_teb);
        }
        /* Phase 2: execute real ntdll.dll!NtMapViewOfSection -> 0x7FFE1000 -> ntdll.so!__wine_syscall_dispatcher ->
         * ntdll.so!NtMapViewOfSection -> map_image_into_view -> map_pe_header -> mmap on SYSSTACK for kernel32/kernelbase
         * (saving/restoring pristine syscall_frame around Phase 2 so Phase 3 GUI DLLs see unseeded TEB+0x378). */
        if (gs_borrowed) {
            extern void tt_eos_mapview_begin(void *teb, void (*pre_diag)(void *));   /* loader.cpp */
            extern void tt_eos_mapview_end(void);                                    /* loader.cpp */
            extern void tt_eos_log_pre_k32(void *teb);                               /* loader.cpp */
            uint8_t *teb = (uint8_t *)game_main_teb;
            uint8_t *frame = *(uint8_t **)(teb + 0x378);
            if (frame) {
                memcpy(saved_frame, frame, sizeof saved_frame);
                saved_frame_ptr = frame;
            }
            tt_eos_mapview_begin(game_main_teb, tt_debug ? tt_eos_log_pre_k32 : nullptr);
            tt_builtin_file_back_dlls_cb(k32_kb, 2, +after_core_dll, &actx);
            tt_eos_mapview_end();
            if (saved_frame_ptr) {
                memcpy(saved_frame_ptr, saved_frame, sizeof saved_frame);
                saved_frame_ptr = nullptr;
            }
        } else {
            tt_builtin_file_back_dlls_cb(k32_kb, 2, nullptr, &actx);
        }
        /* Phase 3: restore full LDR + SDT[1] + file-back GUI DLLs on initial Linux stack with TEB+0x378 unseeded. */
        tt_ldr_eos_restore();
        eos_sdt1_guard.restore();
        tt_builtin_file_back_dlls_cb(gui_dlls, 3, nullptr, nullptr);
        if (gs_borrowed) {
            uint8_t *teb = (uint8_t *)game_main_teb;
            *(ULONG_PTR *)(teb + TEB_ClientId + sizeof(ULONG_PTR)) = saved_tid;
            *(ULONG_PTR *)(teb + 0x7D8 + sizeof(ULONG_PTR)) = saved_real_tid;
            *(DWORD *)(teb + 0x7F4) = saved_gdi_tid;
            *(uint64_t *)(teb + 0x3A0) = saved_pthread_id;
            /* Keep GS = game_main_teb on parked host-only TID==PID (Proton never zeroes GS on orig thread;
             * bound_thread == NULL and tt_sud_sp == NULL keep TID==PID host-only). */
            if (!sigs_unblocked) eos_sigprocmask(SIG_SETMASK, &mask, NULL);
        }
        extern void tt_builtin_log_core_file_back_paths(void);   /* loader.cpp */
        tt_builtin_log_core_file_back_paths();
#endif
        extern void tt_note_native_hooks(void);   /* loader.cpp */
        tt_note_native_hooks();
        if (tt_debug) {
            extern void tt_eos_log_diag(const char *phase);   /* loader.cpp */
            tt_eos_log_diag("post-hooks");
        }
    }
#ifdef __x86_64__
    extern void tt_syscall_ensure_eos_dispatcher_page(void);   /* syscall.cpp */
    tt_syscall_ensure_eos_dispatcher_page();
#endif
    __atomic_store_n(&game_named, 1u, __ATOMIC_RELEASE);
    tt_futex_wake(&game_named, 1);
}

/* ---- system32\belauncher.exe (builtin_programs.cpp): stands in for a game's BattlEye launcher */
namespace {
template <class F> F k32(const char *n) { return (F)tt_builtin_lookup("kernel32", n); }
struct be_startup { DWORD cb; void *r[3]; DWORD d[8]; WORD w[2]; void *r2; HANDLE h[3]; };
struct be_procinfo { HANDLE process, thread; DWORD pid, tid; };
typedef BOOL (WINAPI *create_process_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, be_startup *, be_procinfo *);
void be_status(unsigned char code) { (void)tt_write_all_fd(1, &code, 1); }
std::u16string widen(const std::string &s) { tt::U16 w(s.c_str()); return w.c_str() ? std::u16string((const char16_t *)w.c_str()) : std::u16string(); }
/* a value of BELauncher.ini: "Key=value" at the start of a line (case-insensitive, skips UTF-8 BOM) */
bool ini_value(const std::string &text, const char *key, std::string &out)
{
    size_t kl = strlen(key);
    size_t a = (text.size() >= 3 && (unsigned char)text[0] == 0xEF && (unsigned char)text[1] == 0xBB && (unsigned char)text[2] == 0xBF) ? 3 : 0;
    for (; a < text.size();) {
        size_t e = text.find('\n', a);
        if (e == std::string::npos) e = text.size();
        if (e - a >= kl && !strncasecmp(text.c_str() + a, key, kl)) {
            out = text.substr(a + kl, e - a - kl);
            while (!out.empty() && (out.back() == '\r' || out.back() == '\n')) out.pop_back();
            return true;
        }
        a = e + 1;
    }
    return false;
}
}

bool tt_in_belauncher;   /* spawn.cpp: this process is the builtin belauncher (its CreateProcess of the original is not redirected) */
int tt_belauncher_main(void)
{
    tt_in_belauncher = true;
    be_status(0x3);                                             /* starting */
    std::string orig, orig_host, dir, host_dir, text;
    if (char *v = tt_env_get("PROTON_ORIG_LAUNCHER_NAME")) { orig = v; free(v); }
    if (char *v = tt_env_get("TITANIA_ORIG_LAUNCHER_HOST")) { orig_host = v; free(v); }
    else if (const char *hv = getenv("TITANIA_ORIG_LAUNCHER_HOST")) orig_host = hv;
    tt_env_set("TITANIA_ORIG_LAUNCHER_HOST", nullptr);
    tt_unix_env_unset("TITANIA_ORIG_LAUNCHER_HOST");
    size_t sl = orig.find_last_of("\\/");
    if (sl != std::string::npos) dir = orig.substr(0, sl + 1);
    size_t hsl = orig_host.find_last_of('/');
    if (hsl != std::string::npos) host_dir = orig_host.substr(0, hsl);
    /* KL-30: prefer the raw host path directly so paths that do not round-trip through
     * tt_unix_to_win/tt_win_to_unix (trailing dots/spaces, case collisions, symlinks) still resolve. */
    bool have = false, from_host = false;
    if (!host_dir.empty()) {
        std::string be_dir, ini_path;
        if (find_ci(host_dir, "battleye", be_dir, true) && find_ci(be_dir, "belauncher.ini", ini_path))
            have = from_host = read_text(ini_path.c_str(), text);
    }
    for (int pass = 0; pass < 2 && !have; pass++) {
        if (pass) dir.clear();
        char *u = tt_win_to_unix((dir + "Battleye\\BELauncher.ini").c_str());
        have = u && read_text(u, text);
        free(u);
    }
    if (!have) { tt_log("belauncher: BattlEye\\BELauncher.ini not found\n"); be_status(0x4); return 0; }
    std::string exe32, exe64, be_arg, game;
    bool has32 = ini_value(text, "32BitExe=", exe32), has64 = ini_value(text, "64BitExe=", exe64);
    ini_value(text, "BEArg=", be_arg);
    /* the launcher's arguments: "1 ..." installs and "4 ..." uninstalls the BattlEye service (nothing to do
     * here), "-exe NAME" names the game */
    for (int i = 1; i < tt_argc; i++) {
        if (i == 1 && (!strcmp(tt_argv[i], "1") || !strcmp(tt_argv[i], "4"))) return 0;
        if (!strcmp(tt_argv[i], "-exe") && i + 1 < tt_argc) { game = tt_argv[i + 1]; break; }
    }
    if (game.empty()) game = has64 && !exe64.empty() ? exe64 : has32 ? exe32 : "";
    if (game.empty()) { tt_log("belauncher: BELauncher.ini names no game executable\n"); be_status(0x4); return 0; }
    auto create = k32<create_process_t>("CreateProcessW");
    auto terminate = k32<BOOL (WINAPI *)(HANDLE, UINT)>("TerminateProcess");
    auto close_handle = k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle");
    auto last_error = k32<DWORD (WINAPI *)(void)>("GetLastError");
    be_startup si = {}; si.cb = sizeof si;
    be_procinfo pi = {};
    HANDLE orig_process = nullptr;
    std::basic_string<WCHAR> orig_w = !orig_host.empty() ? tt_win_name_of_host(orig_host) : std::basic_string<WCHAR>();
    if (orig_w.empty() && !orig.empty()) { std::u16string tmp = widen(orig); orig_w.assign((const WCHAR *)tmp.data(), tmp.size()); }
    if (!orig_w.empty()) {   /* the original launcher exists as a process while the game runs, suspended: it never runs */
        if (!create(orig_w.c_str(), nullptr, nullptr, nullptr, FALSE, 0x4 /* CREATE_SUSPENDED */, nullptr, nullptr, &si, &pi)) {
            DWORD err = last_error();
            tt::U8 ow(orig_w.c_str());
            tt_log("belauncher: cannot start the original launcher %s: error %u\n", ow.c_str(), (unsigned)err);
            return (int)err;
        }
        close_handle(pi.thread);
        orig_process = pi.process;
    }
    be_status(0x9);                                             /* launching the game */
    /* the game's command line: its path (relative to the launcher's directory), this program's arguments, BEArg */
    bool relative = !(game.size() > 1 && game[1] == ':') && game[0] != '\\' && game[0] != '/';
    std::basic_string<WCHAR> game_w;
    if (relative && from_host && !host_dir.empty()) {
        std::string rel_u = game;
        for (char &ch : rel_u) if (ch == '\\') ch = '/';
        std::string resolved = resolve_rel_ci(host_dir, rel_u);
        game_w = tt_win_name_of_host(!resolved.empty() ? resolved : (host_dir + "/" + rel_u));
    }
    std::u16string cmd = u"\"";
    if (!game_w.empty()) cmd.append((const char16_t *)game_w.data(), game_w.size());
    else cmd += widen((relative ? dir : std::string()) + game);
    cmd += u"\"";
    const char16_t *args = (const char16_t *)k32<const WCHAR *(WINAPI *)(void)>("GetCommandLineW")();
    if (args) {                                                 /* past this program's own name */
        if (*args == u'"') { for (args++; *args && *args != u'"'; args++) {} if (*args) args++; }
        else while (*args && *args != u' ' && *args != u'\t') args++;
        while (*args == u' ' || *args == u'\t') args++;
        if (*args) { cmd += u' '; cmd += args; }
    }
    if (!be_arg.empty()) { cmd += u' '; cmd += widen(be_arg); }
    std::vector<char16_t> buf(cmd.begin(), cmd.end()); buf.push_back(0);
    if (!create(nullptr, (WCHAR *)buf.data(), nullptr, nullptr, FALSE, 0x10 /* CREATE_NEW_CONSOLE */, nullptr, nullptr, &si, &pi)) {
        DWORD err = last_error();
        tt::U8 c((const WCHAR *)cmd.c_str());
        tt_log("belauncher: cannot start %s: error %u\n", c.c_str(), (unsigned)err);
        if (orig_process) { terminate(orig_process, err); close_handle(orig_process); }
        be_status(0xA);                                         /* launch failed */
        return (int)err;
    }
    close_handle(pi.thread);
    k32<DWORD (WINAPI *)(HANDLE, DWORD)>("WaitForSingleObject")(pi.process, 0xFFFFFFFF);
    DWORD code = 0;   /* the launcher ends with the game's exit code (review 88 L6) */
    k32<BOOL (WINAPI *)(HANDLE, DWORD *)>("GetExitCodeProcess")(pi.process, &code);
    close_handle(pi.process);
    if (orig_process) { terminate(orig_process, code); close_handle(orig_process); }
    return (int)code;
}
