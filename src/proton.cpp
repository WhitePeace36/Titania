/*
 * Proton integration: use the components of an installed Proton (Valve's Proton, Proton
 * Experimental, GE-Proton and other forks) the way Proton does, so Direct3D games work without
 * configuring TITANIA_DLL_PATH:
 *   - DXVK (d3d8/9/10core/11, dxgi), VKD3D-Proton (d3d12, d3d12core), dxvk-nvapi (nvapi, nvofapi),
 *     d7vk (ddraw) are taken from <proton>/files/lib/wine/<component>/<arch>-windows;
 *   - Proton's Wine PE DLLs (<proton>/files/lib/wine/<arch>-windows, lib/vkd3d) back the vetted
 *     fallback list of loader.cpp (gdiplus before the builtin, mlang, libvkd3d*: OS components, never a redistributable's DLL); never wined3d;
 *   - its metric-compatible Windows fonts (arial.ttf, times.ttf, ...) are linked into C:\windows\Fonts.
 * Search order for Proton: TITANIA_PROTON (a Proton directory), then Steam's compatibilitytools.d and
 * steamapps/common/Proton* (the most recently updated one wins). TITANIA_PROTON=0 disables the
 * integration.
 *
 * Titania ships its own pinned DXVK (patched, packaging/deps.sh), VKD3D-Proton, dxvk-nvapi and d7vk (32-bit
 * ddraw.dll: Direct3D 3-7 on top of the builtin DirectDraw, src/ddraw.cpp) under
 * <libdir>/titania/{dxvk,vkd3d-proton,dxvk-nvapi,d7vk} (from the build tree: deps/ at the repository root).
 * They come first; an installed Proton's copies are the last fallback, for DLLs Titania does not ship
 * or when it was installed without them. The order for these DLLs: next to the program,
 * SetDllDirectory/AddDllDirectory, TITANIA_DLL_PATH, Titania's own, Proton's. Without a d7vk (64-bit
 * programs, TITANIA_BUNDLED=0 without Proton, PROTON_NO_D7VK=1, no Vulkan device: d7vk's DirectDrawCreate fails without
 * one, also for 2D games) ddraw.dll is the builtin.
 * Titania's own lsteamclient (packaging/deps.sh, <libdir>/titania/lsteamclient/<arch>-{windows,unix}) is the Steam
 * client bridge (loader.cpp steam_redirect); an installed Proton's is the fallback (tt_proton_wine_dirs). Titania's own
 * Liberation fonts (<libdir>/titania/fonts) come before Proton's fonts (gdi_text.cpp).
 * TITANIA_BUNDLED=0 skips Titania's own copies (the test runner sets it).
 *
 * NVIDIA (as Proton does): nvapi.dll/nvapi64.dll/nvofapi64.dll exist only on an NVIDIA GPU (PCI
 * vendor 0x10de; TITANIA_DRM_ROOT is the tests' fake /sys/class/drm) or with PROTON_FORCE_NVAPI;
 * elsewhere they are not found at all, as on Windows without NVIDIA's driver. Then DXVK reports the
 * GPU as NVIDIA (DXVK_ENABLE_NVAPI=1; otherwise it says AMD, dxgi.nvapiHack). DLSS: the driver's
 * nvngx.dll, _nvngx.dll and nvngx_update.exe (<libGLX_nvidia's directory>/nvidia/wine, where NVIDIA's
 * Linux driver puts them; TITANIA_NVNGX_DIR names another one, absolute; 0 = none) are linked into the
 * prefix's system32 (symbolic links, nothing is copied or written outside the prefix), NVIDIA_WINE_DLL_DIR
 * names that directory, and the registry has HKLM\SOFTWARE\NVIDIA Corporation\Global\NGXCore FullPath
 * (registry.cpp). Reflex in D3D11/D3D12 goes through DXVK's and VKD3D-Proton's ID3DLowLatencyDevice
 * (VK_NV_low_latency2, passed through by vulkan.cpp); Vulkan games' Reflex needs dxvk-nvapi's Vulkan
 * layer, a host library: with DXVK_NVAPI_VKREFLEX=1 (its own opt-in) the 64-bit runtime adds Titania's
 * copy to VK_ADD_IMPLICIT_LAYER_PATH.
 *
 * Proton's switches that apply to Titania (same names, same meaning):
 *   PROTON_USE_WINED3D / PROTON_USE_WINED3D11   ignored: Titania never uses wined3d (logged once)
 *   PROTON_NO_D3D11, PROTON_NO_D3D10             do not provide them (games fall back)
 *   PROTON_NO_D8VK                               ignored for the same reason: d3d8 stays on DXVK
 *   PROTON_NO_D7VK                               no d7vk (Titania's or Proton's): ddraw.dll is the builtin DirectDraw
 *                                                (2D only; Proton falls back to wined3d's there)
 *   PROTON_DISABLE_NVAPI, PROTON_FORCE_NVAPI     dxvk-nvapi (default: on NVIDIA GPUs) + DXVK_ENABLE_NVAPI; forced
 *                                                also DXVK_NVAPI_ALLOW_OTHER_DRIVERS=1, DXVK_NVAPI_DRIVER_VERSION=99999
 *                                                and WINE_HIDE_AMD_GPU=1 (Proton's PCI-id hiding: the AMD layer,
 *                                                src/amd_*.cpp, follows it; DXGI keeps the real vendor). FORCE wins
 *                                                over DISABLE, as in Proton
 *   PROTON_HIDE_NVIDIA_GPU / _AMD_ / _INTEL_GPU  DXVK reports another vendor (dxgi.hide*Gpu; NVIDIA: not with
 *                                                PROTON_FORCE_NVAPI)
 *   PROTON_FORCE_LARGE_ADDRESS_AWARE             4 GiB address space for every 32-bit program
 *   PROTON_HEAP_ZERO_MEMORY                      HeapAlloc always returns zeroed memory
 *   PROTON_CPU_TOPOLOGY=N[:c0,c1,...]            the program sees N CPUs (those, or the first N)
 */
#include "titania.h"
#include "amd_gpu.h"
#include "util/boot_id.h"
#include "util/fd_io.h"
#include "util/runtime_exe.h"
#include "util/fd_sync.h"
#include "util/flock_ns.h"
#include "util/fnv1a.h"
#include "util/io_threads.h"
#include "util/keep_errno.h"
#include "util/open_eintr.h"
#include "util/plain_lock.h"
#include "util/readdir.h"
#include "util/readlink_str.h"
#include "util/stale_temp.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/vdf.h"
#include <algorithm>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <string>
#include <vector>

extern bool tt_builtin_stub_file(const char *unix_path);   /* builtin_programs.cpp */
std::vector<std::string> tt_proton_wine_dirs(void);

static std::string proton_root;
static pthread_once_t proton_init_once = PTHREAD_ONCE_INIT;
static std::string bundled_dxvk, bundled_vkd3d, bundled_nvapi, bundled_d7vk;   /* Titania's own DXVK / VKD3D-Proton / dxvk-nvapi / d7vk for this architecture */
static std::string bundled_ls;            /* Titania's own lsteamclient (<arch>-windows; <arch>-unix beside it) */
static std::string bundled_nvapi_layer;   /* dxvk-nvapi's Vulkan Reflex layer (host library + manifest) */
static bool proton_services_env;          /* cached TITANIA_SERVICES_ENV (set at spawn, immutable per process) */
bool tt_proton_heap_zero, tt_proton_force_laa;

static bool env_on(const char *n) { const char *v = getenv(n); return v && *v && strcmp(v, "0"); }
static bool env_on_win(const char *n)
{
    if (char *v = tt_env_get(n)) {
        bool r = *v && strcmp(v, "0");
        free(v);
        return r;
    }
    return env_on(n);
}
static bool is_dir(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISDIR(st.st_mode); }
static bool is_file(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISREG(st.st_mode); }
static time_t mtime(const std::string &p) { struct stat st; return stat(p.c_str(), &st) ? 0 : st.st_mtime; }
/* the directory holding lib/wine (Proton 5+: files/, older: dist/) */
static std::string files_dir(const std::string &root)
{
    for (const char *sub : { "/files", "/dist", "" }) {
        std::string f = root + sub;
        if (is_dir(f + "/lib/wine/dxvk") || is_dir(f + "/lib64/wine/dxvk") ||
            is_dir(f + "/lib/wine/vkd3d-proton") || is_dir(f + "/lib64/wine/vkd3d-proton") ||
            is_file(f + "/lib/wine/x86_64-windows/lsteamclient.dll") ||
            is_file(f + "/lib64/wine/x86_64-windows/lsteamclient.dll") ||
            is_file(f + "/lib/wine/i386-windows/lsteamclient.dll"))
            return f;
    }
    return "";
}
/* both halves of this architecture: a DLL without its own .so (a WoW64-only Proton has no i386-unix one) would
 * pair with another build's Linux half (unixlib.cpp unix_dirs), a version mismatch over the unix-call interface */
static bool has_lsteamclient(const std::string &f)
{
    const char *arch = TT_64 ? "x86_64" : "i386";
    for (const char *lib : { "/lib/wine/", "/lib64/wine/" })
        if (is_file(f + lib + arch + "-windows/lsteamclient.dll") && is_file(f + lib + arch + "-unix/lsteamclient.so"))
            return true;
    return false;
}
static void scan(const std::string &dir, const char *prefix, std::string &best, bool &best_has_ls, time_t &best_t)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return;
    while (dirent *e = tt_readdir(d)) {
        if (e->d_name[0] == '.' || (prefix && strncmp(e->d_name, prefix, strlen(prefix)))) continue;
        std::string f = files_dir(dir + "/" + e->d_name);
        if (f.empty()) continue;
        bool has_ls = has_lsteamclient(f);
        time_t t = mtime(f + "/lib/wine");
        if (!t) t = mtime(f + "/lib64/wine");
        if ((has_ls && !best_has_ls) || (has_ls == best_has_ls && t >= best_t)) {
            best_has_ls = has_ls;
            best_t = t;
            best = f;
        }
    }
    closedir(d);
}
/* Parse Steam's libraryfolders.vdf (KeyValues) and append unique absolute library paths to out.
 * Handles both current format ("<n>" { "path" "/lib" ... }) and legacy pre-2021 ("<n>" "/lib"). */
static void parse_libraryfolders_vdf(const std::string &path, std::vector<std::string> &out)
{
    std::string text;
    if (!tt_read_regular_file(path.c_str(), text, SIZE_MAX) || text.empty()) return;

    auto add_unique = [&](std::string v) {
        while (v.size() > 1 && v.back() == '/') v.pop_back();
        if (v.empty() || v[0] != '/') return;
        for (const auto &e : out) if (e == v) return;
        if (tt::try_vec_grow(out, out.size() + 1u)) out.push_back(std::move(v));
    };

    for (const tt_vdf_pair &p : tt_vdf_parse_kv(text)) {
        bool is_path = (p.depth == 2 && !strcasecmp(p.key.c_str(), "path")) ||
                       (p.depth == 1 && !p.key.empty() && p.key.find_first_not_of("0123456789") == std::string::npos);
        if (is_path && !p.value.empty() && p.value[0] == '/') add_unique(p.value);
    }
}
/* Titania's own copy of <sub> (a file or directory, e.g. "lib/x86_64/libxslt.so.1"): <runtime dir>/../<sub> (installed:
 * <libdir>/titania/<arch>/titania, or the Steam tool's titania/<arch>/titania) or <runtime dir>/../deps/<sub> (build tree,
 * `make deps`); "" when neither exists. For hostlibs, msxml, wic_codecs, d3dcompiler, mfav, gdi_text and the DLLs below.
 * Not switched off by TITANIA_BUNDLED (that is for the Direct3D DLLs and lsteamclient): the libraries fall back to the
 * host's when there is no copy. */
std::string tt_bundled_path(const char *sub)
{
    static const std::string self = [] {   /* the runtime's directory: it does not move */
        const char *bin = tt_runtime_binary_path();
        std::string b;
        if (!strcmp(bin, "/proc/self/exe")) {
            if (!tt_readlink_str("/proc/self/exe", b)) return std::string();
            bin = b.c_str();
        }
        const char *sl = strrchr(bin, '/');
        return sl ? std::string(bin, (size_t)(sl - bin)) : std::string();
    }();
    if (self.empty()) return "";
    for (const char *base : { "/../", "/../deps/" }) {
        std::string p = self + base + sub;
        if (!access(p.c_str(), F_OK)) return p;
    }
    return "";
}
/* Titania's own lib/<arch>/<soname> (packaging/corelibs.sh: the build Titania was compiled and tested against, RUNPATH
 * $ORIGIN), else the host's <soname>; dlerror() describes a failure */
void *tt_bundled_dlopen(const char *soname, int flags)
{
    std::string own = tt_bundled_path((std::string(TT_64 ? "lib/x86_64/" : "lib/i386/") + soname).c_str());
    if (!own.empty()) {
        if (void *h = dlopen(own.c_str(), flags)) return h;
        const char *e = dlerror();
        tt_log("%s: %s; trying the host's %s\n", own.c_str(), e ? e : "?", soname);
    }
    return dlopen(soname, flags);
}
static void bundled_init(void)
{
    const char *b = getenv("TITANIA_BUNDLED");
    if (!b || strcmp(b, "0")) {
        bundled_dxvk = tt_bundled_path(TT_64 ? "dxvk/x64" : "dxvk/x32");
        bundled_vkd3d = tt_bundled_path(TT_64 ? "vkd3d-proton/x64" : "vkd3d-proton/x86");
        bundled_nvapi = tt_bundled_path(TT_64 ? "dxvk-nvapi/x64" : "dxvk-nvapi/x32");
        bundled_d7vk = tt_bundled_path(TT_64 ? "d7vk/x64" : "d7vk/x32");   /* d7vk 2.4 has no 64-bit build */
        bundled_ls = tt_bundled_path(TT_64 ? "lsteamclient/x86_64-windows" : "lsteamclient/i386-windows");
        std::string ly = tt_bundled_path("dxvk-nvapi/layer"), real;
        if (!ly.empty() && tt_realpath_str(ly.c_str(), real)) bundled_nvapi_layer = std::move(real);
        /* once, not for each DLL: the manifest names the files so */
        for (std::string *d : { &bundled_dxvk, &bundled_vkd3d, &bundled_nvapi, &bundled_d7vk }) if (!d->empty() && tt_realpath_str(d->c_str(), real)) *d = std::move(real);
        if (!bundled_dxvk.empty()) TT_TRACE("bundled DXVK: %s\n", bundled_dxvk.c_str());
        if (!bundled_vkd3d.empty()) TT_TRACE("bundled VKD3D-Proton: %s\n", bundled_vkd3d.c_str());
        if (!bundled_nvapi.empty()) TT_TRACE("bundled dxvk-nvapi: %s\n", bundled_nvapi.c_str());
        if (!bundled_d7vk.empty()) TT_TRACE("bundled d7vk: %s\n", bundled_d7vk.c_str());
        if (!bundled_ls.empty()) TT_TRACE("bundled lsteamclient: %s\n", bundled_ls.c_str());
    }
}
static void proton_init_impl(void)
{
    proton_services_env = getenv("TITANIA_SERVICES_ENV") != NULL;
    if (env_on("PROTON_USE_WINED3D") || env_on("PROTON_USE_WINED3D11") || env_on("PROTON_NO_D8VK"))
        tt_log("PROTON_USE_WINED3D/PROTON_NO_D8VK ignored: Titania uses DXVK and VKD3D-Proton, never wined3d\n");
    bundled_init();
    const char *env = getenv("TITANIA_PROTON");
    if (env && !strcmp(env, "0")) return;
    if (env && *env) { proton_root = files_dir(env); if (proton_root.empty()) tt_log("TITANIA_PROTON=%s: no Proton files there\n", env); }
    if (proton_root.empty()) {
        const char *home = getenv("HOME");
        std::string h = (home && home[0] == '/') ? home : "";
        std::string best; bool best_has_ls = false; time_t best_t = 0;
        std::vector<std::string> steam_roots, lib_roots;
        auto add_unique = [](std::vector<std::string> &v, std::string p) {
            while (p.size() > 1 && p.back() == '/') p.pop_back();
            if (p.empty() || p[0] != '/') return;
            for (const auto &e : v) if (e == p) return;
            v.push_back(std::move(p));
        };
        if (const char *sc = getenv("STEAM_COMPAT_CLIENT_INSTALL_PATH"); sc && *sc) add_unique(steam_roots, sc);
        if (!h.empty()) {
            add_unique(steam_roots, h + "/.local/share/Steam");
            add_unique(steam_roots, h + "/.steam/root");
            add_unique(steam_roots, h + "/.steam/steam");
            add_unique(steam_roots, h + "/.var/app/com.valvesoftware.Steam/data/Steam");
        }
        for (const std::string &steam : steam_roots) {
            scan(steam + "/compatibilitytools.d", NULL, best, best_has_ls, best_t);
            add_unique(lib_roots, steam);
            parse_libraryfolders_vdf(steam + "/steamapps/libraryfolders.vdf", lib_roots);
            parse_libraryfolders_vdf(steam + "/config/libraryfolders.vdf", lib_roots);
        }
        for (const std::string &lib : lib_roots)
            scan(lib + "/steamapps/common", "Proton", best, best_has_ls, best_t);
        scan("/usr/share/steam/compatibilitytools.d", NULL, best, best_has_ls, best_t);
        proton_root = best;
    }
    std::string real;
    if (!proton_root.empty() && tt_realpath_str(proton_root.c_str(), real)) proton_root = std::move(real);
    if (!proton_root.empty()) TT_TRACE("proton: using %s\n", proton_root.c_str());
}
static void proton_init(void) { pthread_once(&proton_init_once, proton_init_impl); }
static std::string comp_dir(const char *comp)
{
    const char *arch = TT_64 ? "x86_64-windows" : "i386-windows";
    for (const char *lib : { "/lib/wine/", "/lib64/wine/" }) {
        std::string d = proton_root + lib + comp + "/" + arch;
        if (is_dir(d)) return d;
    }
    if (!strcmp(comp, "dxvk") && !TT_64) {   /* older layout: lib/wine/dxvk (32-bit) and lib64/wine/dxvk (64-bit) */
        std::string d = proton_root + "/lib/wine/dxvk";
        if (is_dir(d)) return d;
    } else if (!strcmp(comp, "dxvk")) {
        std::string d = proton_root + "/lib64/wine/dxvk";
        if (is_dir(d)) return d;
    }
    return "";
}
static bool nvidia_gpu(void)
{
    const char *root = getenv("TITANIA_DRM_ROOT");   /* the tests' fake /sys/class/drm (display.cpp reads it too): only that */
    if (!root || !*root) {
        root = "/sys/class/drm";
        /* Proton's check: an NVIDIA kernel driver is loaded (also without nvidia-drm, so without a DRM card) */
        if (FILE *f = fopen("/proc/modules", "re")) {
            std::string l; bool hit = false;
            while (!hit && tt_getline_str(f, l))
                for (const char *m : { "nvidia ", "nouveau ", "nova " }) if (!strncmp(l.c_str(), m, strlen(m))) hit = true;
            fclose(f);
            if (hit) return true;
        }
    }
    if (DIR *d = opendir(root)) {
        bool hit = false;
        for (dirent *e = tt_readdir(d); !hit && e; e = tt_readdir(d)) {
            if (strncmp(e->d_name, "card", 4) || !e->d_name[4]) continue;
            bool digits = true;
            for (const char *q = e->d_name + 4; *q; q++) if (*q < '0' || *q > '9') { digits = false; break; }
            if (!digits) continue;
            char p[4096]; snprintf(p, sizeof p, "%s/%s/device/vendor", root, e->d_name);
            FILE *f = fopen(p, "re");
            if (!f) continue;
            unsigned v = 0; if (fscanf(f, "%x", &v) != 1) v = 0;
            fclose(f);
            if (v == 0x10de) hit = true;
        }
        closedir(d);
        if (hit) return true;
    }
    return false;
}
/* Proton: use_nvapi = forcenvapi || (!disablenvapi && PROTON_ENABLE_NVAPI!=0 && nvidia_gpu) */
static bool nvapi_enabled(void)
{
    if (env_on("PROTON_FORCE_NVAPI")) return true;
    if (env_on("PROTON_DISABLE_NVAPI")) return false;
    if (const char *en = getenv("PROTON_ENABLE_NVAPI"); en && !strcmp(en, "0")) return false;
    static const bool nvidia = nvidia_gpu();
    return nvidia;
}

bool tt_resolve_comp_in_dir(const char *dir_path, const char *comp, size_t cl, char out[NAME_MAX + 1]);   /* process_env.cpp */
static bool exists_ci(const std::string &dir, const char *name, char *out, size_t n)
{
    char real[NAME_MAX + 1];
    if (dir.empty() || !tt_resolve_comp_in_dir(dir.c_str(), name, strlen(name), real)) return false;
    snprintf(out, n, "%s/%s", dir.c_str(), real);
    return true;
}
static bool in_list(const char *l, const char *const *names) { for (int i = 0; names[i]; i++) if (!strcasecmp(l, names[i])) return true; return false; }

/* ---- reflink/copy staging into drive_c/ with manifest & upgrade hygiene ---- */
struct StageRec {
    std::string name, src;
    uint64_t src_size = 0, dst_size = 0, dst_ino = 0;   /* dst_ino: only for older runtimes, which compare it */
    int64_t src_sec = 0, src_nsec = 0, dst_sec = 0, dst_nsec = 0;
    /* packages can give all their files one date. Behind src_nsec in its field, where an older Titania reads over them; 0 in
     * its records, which so count as outdated once */
    unsigned long long src_ino = 0;
    long long src_csec = 0, src_cnsec = 0;
};
struct StageLock {
    static pthread_mutex_t mu;
    static pthread_cond_t cv;
    static bool busy;
    static void release_gate(void *p) {
        if (!p) return;
        tt::PlainLock l(mu);
        busy = false;
        pthread_cond_broadcast(&cv);
    }
    static void close_fd_undo(void *p) {
        if (!p) return;
        tt::KeepErrno ke;
        int f = (int)(intptr_t)p - 1;
        while (flock(f, LOCK_UN) < 0 && errno == EINTR) {}
        close(f);
    }
    tt::UnwindUndo gate_undo_;
    tt::UnwindUndo fd_undo_;
    int fd = -1;
    bool owns_gate_ = false;
    __attribute__((noinline)) void acquire(const char *prefix) {
        /* Single-flight in-process gate: holds tt_nosuspend across staging (blocking flock nests tt_ns_blocked++). */
        {
            tt::ScopedLock l(mu);
            while (busy && !tt_process_only_exiter()) tt_cond_wait_look(&cv, &mu);
            if (busy) return;   /* ExitProcess froze the owner holding gate+flock; no other thread can resume. */
            busy = true;
            owns_gate_ = true;
            gate_undo_.held((void *)&busy);
            tt_nosuspend_enter();
        }
        if (prefix && *prefix) {
            std::string lp = std::string(prefix) + "/.titania-stage.lock";
            {
                tt::NoStop ns;
                fd = tt_open_eintr(lp.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
                if (fd >= 0) fd_undo_.held((void *)(intptr_t)(fd + 1));
            }
            if (fd >= 0) tt_flock_eintr_blocked(fd, LOCK_EX);
        }
    }
    __attribute__((noinline)) void release() {
        if (fd >= 0) {
            tt::NoStop ns;
            fd_undo_.end();
            while (flock(fd, LOCK_UN) < 0 && errno == EINTR) {}
            close(fd);
            fd = -1;
        }
        if (owns_gate_) {
            tt::ScopedLock l(mu);
            busy = false;
            owns_gate_ = false;
            gate_undo_.end();
            pthread_cond_broadcast(&cv);
            tt_nosuspend_leave();
        }
    }
    __attribute__((always_inline)) explicit StageLock(const char *prefix)
        : gate_undo_((void *)nullptr, release_gate, true),
          fd_undo_((void *)nullptr, close_fd_undo, true) {
        acquire(prefix);
    }
    __attribute__((always_inline)) ~StageLock() { release(); }
    StageLock(const StageLock &) = delete;
    StageLock &operator=(const StageLock &) = delete;
};
pthread_mutex_t StageLock::mu = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t StageLock::cv = PTHREAD_COND_INITIALIZER;
bool StageLock::busy = false;

/* src copied into dirfd under a temporary name, tmp */
static bool stage_copy_at(int dirfd, const char *src, char (&tmp)[128], struct stat *src_st_out, struct stat *dst_st_out)
{
    struct stat sst;
    int sfd = tt_open_regular_ro(src, &sst);
    if (sfd < 0) return false;
    static uint64_t seq;
    snprintf(tmp, sizeof tmp, ".titania-stage.%d-%llu.tmp", (int)getpid(), (unsigned long long)__atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED));
    unlinkat(dirfd, tmp, 0);
    int dfd = tt_openat_eintr(dirfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (dfd < 0) { close(sfd); return false; }
    bool ok = ioctl(dfd, FICLONE, sfd) == 0;
    if (!ok) {
        ok = true;
        std::vector<uint8_t> buf(65536);
        for (;;) {
            ssize_t r;
            do { r = read(sfd, buf.data(), buf.size()); } while (r < 0 && errno == EINTR);
            if (r == 0) break;
            if (r < 0) { ok = false; break; }
            for (ssize_t off = 0; off < r; ) {
                ssize_t w = write(dfd, buf.data() + off, (size_t)(r - off));
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) { ok = false; break; }
                off += w;
            }
            if (!ok) break;
        }
    }
    struct stat dst_st = {};
    if (ok && (fstat(dfd, &dst_st) || tt_fd_sync(dfd, true))) ok = false;   /* its record must not outlive the data: zeros after a power loss */
    if (close(dfd)) ok = false;
    close(sfd);
    if (!ok) { unlinkat(dirfd, tmp, 0); return false; }
    if (src_st_out) *src_st_out = sst;
    if (dst_st_out) *dst_st_out = dst_st;
    return true;
}

static std::vector<StageRec> read_manifest(const std::string &path)
{
    std::vector<StageRec> out;
    int fd = tt_open_regular_ro(path.c_str());
    if (fd < 0) return out;
    FILE *f = fdopen(fd, "r");
    if (!f) { close(fd); return out; }
    std::string line;
    while (tt_getline_str(f, line)) {
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
        std::vector<const char *> flds;
        char *p = &line[0];
        for (;;) {
            flds.push_back(p);
            char *t = strchr(p, '\t');
            if (!t) break;
            *t = 0;
            p = t + 1;
        }
        if (flds.size() != 9) continue;
        StageRec r;
        r.name = flds[0]; r.src = flds[1];
        r.src_size = strtoull(flds[2], NULL, 10);
        r.src_sec = strtoll(flds[3], NULL, 10);
        r.src_nsec = strtoll(flds[4], NULL, 10);
        sscanf(flds[4], "%*d:%llu:%lld:%lld", &r.src_ino, &r.src_csec, &r.src_cnsec);
        r.dst_size = strtoull(flds[5], NULL, 10);
        r.dst_sec = strtoll(flds[6], NULL, 10);
        r.dst_nsec = strtoll(flds[7], NULL, 10);
        r.dst_ino = strtoull(flds[8], NULL, 10);
        if (!r.name.empty()) out.push_back(std::move(r));
    }
    fclose(f);
    return out;
}

static bool write_manifest(const std::string &path, const std::vector<StageRec> &recs)
{
    if (recs.empty()) return !unlink(path.c_str()) || errno == ENOENT;
    std::string body;
    for (const StageRec &r : recs) {
        if (r.name.find_first_of("\t\n\r") != std::string::npos || r.src.find_first_of("\t\n\r") != std::string::npos) continue;
        char nums[256];
        int n = snprintf(nums, sizeof nums, "\t%llu\t%lld\t%lld:%llu:%lld:%lld\t%llu\t%lld\t%lld\t%llu\n",
                         (unsigned long long)r.src_size, (long long)r.src_sec, (long long)r.src_nsec,
                         r.src_ino, r.src_csec, r.src_cnsec, (unsigned long long)r.dst_size,
                         (long long)r.dst_sec, (long long)r.dst_nsec, (unsigned long long)r.dst_ino);
        if (n < 0 || (size_t)n >= sizeof nums) return false;
        body += r.name;
        body += '\t';
        body += r.src;
        body.append(nums, (size_t)n);
    }
    return tt_write_file_atomic(path.c_str(), body.data(), body.size(), 0644, true);
}
/* the end of a round that changed something, under the StageLock */
static void stage_done(int dirfd, const std::string &mp, const std::vector<StageRec> &recs)
{
    tt_stale_temps_remove(dirfd, ".titania-stage.");
    write_manifest(mp, recs);
}

/* the file we wrote, by what a copy of the prefix keeps: size and time, which an archive may round down. Not the inode (bug: in a
 * copied, moved or restored prefix all staged DLLs counted as the user's and stayed at their version for ever) */
static bool rec_matches_dst(const StageRec &r, const struct stat &st)
{
    if (!S_ISREG(st.st_mode) || (uint64_t)st.st_size != r.dst_size || st.st_mtim.tv_sec != r.dst_sec) return false;
    for (int64_t g = 1; g <= 1000000000; g *= 10) if (st.st_mtim.tv_nsec == r.dst_nsec / g * g) return true;   /* 7z, NTFS: 100 ns, exFAT: 10 ms */
    return false;
}
[[gnu::noinline]] static bool files_equal_at(int dirfd, const char *dst_name, const char *src_path, uint64_t size)
{
    int dfd = (int)TEMP_FAILURE_RETRY(openat(dirfd, dst_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    if (dfd < 0) return false;
    struct stat dst_st;
    if (fstat(dfd, &dst_st) != 0 || !S_ISREG(dst_st.st_mode)) { close(dfd); return false; }
    int sfd = tt_open_regular_ro(src_path);
    if (sfd < 0) { close(dfd); return false; }
    uint8_t sbuf[1024];
    uint8_t *hbuf = (uint8_t *)malloc(8192);
    uint8_t *a = hbuf ? hbuf : sbuf;
    size_t csz = hbuf ? 4096u : sizeof(sbuf) / 2u;
    uint8_t *b = a + csz;
    uint64_t left = size;
    bool eq = true;
    while (left > 0) {
        size_t chunk = left < csz ? (size_t)left : csz;
        if (!tt_read_all_fd(dfd, a, chunk) || !tt_read_all_fd(sfd, b, chunk) || memcmp(a, b, chunk) != 0) {
            eq = false;
            break;
        }
        left -= chunk;
    }
    if (eq) {
        uint8_t extra;
        if (tt_read_some_fd(dfd, &extra, 1) != 0 || tt_read_some_fd(sfd, &extra, 1) != 0) eq = false;
    }
    free(hbuf);
    close(sfd);
    close(dfd);
    return eq;
}

static bool rec_matches_src(const StageRec &r, const char *src, const struct stat &st)
{
    return r.src == src && (uint64_t)st.st_size == r.src_size &&
           st.st_mtim.tv_sec == r.src_sec && st.st_mtim.tv_nsec == r.src_nsec && st.st_ino == r.src_ino &&
           st.st_ctim.tv_sec == r.src_csec && st.st_ctim.tv_nsec == r.src_cnsec;
}
static std::string find_entry_ci(int dirfd, const char *name)
{
    struct stat st;
    if (!fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW)) return name;
    char dir[32], real[NAME_MAX + 1];
    snprintf(dir, sizeof dir, "/proc/self/fd/%d", dirfd);
    return tt_resolve_comp_in_dir(dir, name, strlen(name), real) ? real : name;
}

/* Reconcile one staged file inside dirfd; recs: the list in the file mp.
 * Returns true if the file is staged and owned by Titania (actual_out gets filename in dirfd).
 * Never clobbers user-owned files or foreign symlinks. */
static bool stage_reconcile_one(int dirfd, const char *dir_path, const std::string &mp, std::vector<StageRec> &recs, bool &dirty,
                                const char *name, const char *src, bool replace_builtin_stub,
                                bool (*is_legacy_link)(const char *tgt, int dirfd, const char *ename, void *ctx), void *ctx,
                                std::string *actual_out, bool *user_owned, bool *copy_failed = NULL)
{
    if (user_owned) *user_owned = false;
    auto it = recs.end();
    for (auto i = recs.begin(); i != recs.end(); ++i)
        if (!strcasecmp(i->name.c_str(), name)) { it = i; break; }
    if ((!src || !*src) && it == recs.end() && !is_legacy_link) return false;
    std::string actual = find_entry_ci(dirfd, it != recs.end() ? it->name.c_str() : name);
    struct stat dst_st;
    bool exists = !fstatat(dirfd, actual.c_str(), &dst_st, AT_SYMLINK_NOFOLLOW);
    auto named = [&](const StageRec &r) { return !strcasecmp(r.name.c_str(), name); };
    if (exists) {   /* a start killed between listing the new file and renaming it leaves two lines: the one of the file that is there */
        auto i = std::find_if(recs.begin(), recs.end(), [&](const StageRec &r) { return named(r) && rec_matches_dst(r, dst_st); });
        if (i != recs.end()) it = i;
    }

    if (!src || !*src) {
        if (it != recs.end()) {
            if (exists && rec_matches_dst(*it, dst_st)) unlinkat(dirfd, actual.c_str(), 0);
            std::erase_if(recs, named);
            dirty = true;
        } else if (exists && S_ISLNK(dst_st.st_mode) && is_legacy_link) {
            std::string cur;
            if (tt_readlinkat_str(dirfd, actual.c_str(), cur) && is_legacy_link(cur.c_str(), dirfd, actual.c_str(), ctx))
                unlinkat(dirfd, actual.c_str(), 0);
        }
        return false;
    }

    struct stat src_st;
    if (stat(src, &src_st) || !S_ISREG(src_st.st_mode)) return false;
    std::string real_src;
    const char *canon_src = src;

    bool can_write = !exists;
    if (exists) {
        if (it != recs.end() && rec_matches_dst(*it, dst_st)) {
            if (!rec_matches_src(*it, src, src_st) && tt_realpath_str(src, real_src)) canon_src = real_src.c_str();
            if (rec_matches_src(*it, canon_src, src_st)) {
                if (actual_out) *actual_out = actual;
                return true;
            }
            can_write = true;
        } else if (S_ISLNK(dst_st.st_mode) && is_legacy_link) {
            std::string cur;
            if (tt_readlinkat_str(dirfd, actual.c_str(), cur)) can_write = is_legacy_link(cur.c_str(), dirfd, actual.c_str(), ctx);
        } else if (replace_builtin_stub && S_ISREG(dst_st.st_mode) && dir_path && *dir_path) {
            std::string full = std::string(dir_path) + "/" + actual;
            if (tt_builtin_stub_file(full.c_str())) can_write = true;
        }
        /* ENV-20: a copied prefix that lost .titania-proton-dlls-* (or had its entry dropped by an older runtime)
         * still has our exact DLL on disk: re-adopt it into the manifest when byte-for-byte identical to src so
         * future Proton/DXVK updates apply instead of leaving it frozen. */
        if (!can_write && S_ISREG(dst_st.st_mode) && (uint64_t)dst_st.st_size == (uint64_t)src_st.st_size &&
            files_equal_at(dirfd, actual.c_str(), src, (uint64_t)src_st.st_size)) {
            if (canon_src == src && tt_realpath_str(src, real_src)) canon_src = real_src.c_str();
            StageRec nr;
            nr.name = actual; nr.src = canon_src;
            nr.src_size = (uint64_t)src_st.st_size; nr.src_sec = src_st.st_mtim.tv_sec; nr.src_nsec = src_st.st_mtim.tv_nsec;
            nr.src_ino = src_st.st_ino; nr.src_csec = src_st.st_ctim.tv_sec; nr.src_cnsec = src_st.st_ctim.tv_nsec;
            nr.dst_size = (uint64_t)dst_st.st_size; nr.dst_sec = dst_st.st_mtim.tv_sec; nr.dst_nsec = dst_st.st_mtim.tv_nsec;
            nr.dst_ino = (uint64_t)dst_st.st_ino;
            std::erase_if(recs, named);
            recs.push_back(std::move(nr));
            dirty = true;
            if (actual_out) *actual_out = actual;
            return true;
        }
    }
    if (!can_write) {
        if (it != recs.end()) { std::erase_if(recs, named); dirty = true; }
        if (user_owned) *user_owned = true;
        if (actual_out) *actual_out = actual;
        return false;
    }

    struct stat new_src = {}, new_dst = {};
    char tmp[128];
    if (canon_src == src && tt_realpath_str(src, real_src)) canon_src = real_src.c_str();
    if (!stage_copy_at(dirfd, canon_src, tmp, &new_src, &new_dst)) { if (copy_failed) *copy_failed = true; return false; }
    StageRec nr;
    nr.name = actual; nr.src = canon_src;
    nr.src_size = (uint64_t)new_src.st_size; nr.src_sec = new_src.st_mtim.tv_sec; nr.src_nsec = new_src.st_mtim.tv_nsec;
    nr.src_ino = new_src.st_ino; nr.src_csec = new_src.st_ctim.tv_sec; nr.src_cnsec = new_src.st_ctim.tv_nsec;
    nr.dst_size = (uint64_t)new_dst.st_size; nr.dst_sec = new_dst.st_mtim.tv_sec; nr.dst_nsec = new_dst.st_mtim.tv_nsec;
    nr.dst_ino = (uint64_t)new_dst.st_ino;
    /* listed before it gets its name, beside what was listed: whenever this start is killed, the file there is known as ours */
    recs.push_back(nr);
    dirty = true;
    if (!write_manifest(mp, recs) || renameat(dirfd, tmp, dirfd, actual.c_str())) {
        unlinkat(dirfd, tmp, 0);
        recs.pop_back();
        if (copy_failed) *copy_failed = true;
        return false;
    }
    std::erase_if(recs, named);
    recs.push_back(std::move(nr));
    if (int se = tt_fd_sync(dirfd, false); se && se != EROFS) {
        if (copy_failed) *copy_failed = true;
        return false;
    }
    if (actual_out) *actual_out = actual;
    return true;
}

/* Shared helper for steam.cpp & loader.cpp: true if unix_path matches a Titania-staged file in manifest_rel.
 * Lock-free fast path (write_manifest replaces atomically via rename); falls back to StageLock only on concurrent swap. */
bool tt_stage_is_owned(const char *unix_path, const char *dst_name, const char *manifest_rel)
{
    if (!tt_prefix || !*tt_prefix || !unix_path || !dst_name || !manifest_rel) return false;
    struct stat st;
    if (lstat(unix_path, &st) || !S_ISREG(st.st_mode)) return false;
    std::string mp = std::string(tt_prefix) + "/" + manifest_rel;
    auto match = [&](const struct stat &cur) {
        for (const StageRec &r : read_manifest(mp))
            if (!strcasecmp(r.name.c_str(), dst_name) && rec_matches_dst(r, cur)) return true;
        return false;
    };
    if (match(st)) return true;
    struct stat st2;
    if (!lstat(unix_path, &st2) && S_ISREG(st2.st_mode) &&
        st.st_dev == st2.st_dev && st.st_ino == st2.st_ino && st.st_size == st2.st_size &&
        st.st_mtim.tv_sec == st2.st_mtim.tv_sec && st.st_mtim.tv_nsec == st2.st_mtim.tv_nsec &&
        st.st_ctim.tv_sec == st2.st_ctim.tv_sec && st.st_ctim.tv_nsec == st2.st_ctim.tv_nsec)
        return false;
    StageLock lk(tt_prefix);
    if (lstat(unix_path, &st) || !S_ISREG(st.st_mode)) return false;
    return match(st);
}

static const char *proton_manifest_name(void) { return TT_64 ? ".titania-proton-dlls-64" : ".titania-proton-dlls-32"; }
static const char *proton_stamp_name(void) { return TT_64 ? ".titania-stage-stamp-64" : ".titania-stage-stamp-32"; }

/* Lock-free cold-start staging stamps (H9P-1): skip StageLock + flock(LOCK_EX) + NVIDIA probes +
 * system32 readdir whenever boot_id, env/config hash, system32/SysWOW64 dir stat (dev/ino/mtime/ctime),
 * manifest stat, watched source dir stats, and every staged (dst, src) file stat match. */
struct StageStatSig {
    bool ok = false;
    unsigned long long dev = 0, ino = 0, size = 0;
    long long msec = 0, mnsec = 0, csec = 0, cnsec = 0;
};
static const char *stage_boot_id(void)
{
    static char id[37];
    static const bool ok = tt_boot_id(id);
    return ok ? id : "";
}
static StageStatSig stage_stat_sig_from(const struct stat &st)
{
    StageStatSig s;
    s.ok = true;
    s.dev = (unsigned long long)st.st_dev;
    s.ino = (unsigned long long)st.st_ino;
    s.size = (unsigned long long)st.st_size;
    s.msec = (long long)st.st_mtim.tv_sec;
    s.mnsec = (long long)st.st_mtim.tv_nsec;
    s.csec = (long long)st.st_ctim.tv_sec;
    s.cnsec = (long long)st.st_ctim.tv_nsec;
    return s;
}
static StageStatSig stage_stat_sig(const char *p, bool use_lstat)
{
    struct stat st;
    if (!p || !*p || (use_lstat ? lstat(p, &st) : stat(p, &st)) != 0) return {};
    return stage_stat_sig_from(st);
}
static StageStatSig stage_stat_sig_fd(int fd)
{
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) return {};
    return stage_stat_sig_from(st);
}
static StageStatSig stage_stat_sig_at(int dirfd, const char *name, bool use_lstat)
{
    struct stat st;
    if (dirfd < 0 || !name || !*name || fstatat(dirfd, name, &st, use_lstat ? AT_SYMLINK_NOFOLLOW : 0) != 0) return {};
    return stage_stat_sig_from(st);
}
static bool stage_sig_eq(const StageStatSig &a, const StageStatSig &b)
{
    if (a.ok != b.ok) return false;
    if (!a.ok) return true;
    return a.dev == b.dev && a.ino == b.ino && a.size == b.size &&
           a.msec == b.msec && a.mnsec == b.mnsec && a.csec == b.csec && a.cnsec == b.cnsec;
}
static std::string stage_sig_fmt(const StageStatSig &s)
{
    if (!s.ok) return "0";
    char b[160];
    snprintf(b, sizeof b, "1:%llu:%llu:%llu:%lld:%lld:%lld:%lld",
             s.dev, s.ino, s.size, s.msec, s.mnsec, s.csec, s.cnsec);
    return b;
}
static bool stage_sig_parse(const char *t, StageStatSig &s)
{
    s = {};
    if (!t || !*t) return false;
    if (t[0] == '0' && t[1] == 0) { s.ok = false; return true; }
    int ok = 0;
    if (sscanf(t, "%d:%llu:%llu:%llu:%lld:%lld:%lld:%lld",
               &ok, &s.dev, &s.ino, &s.size, &s.msec, &s.mnsec, &s.csec, &s.cnsec) != 8 || ok != 1)
        return false;
    s.ok = true;
    return true;
}
static void stage_stamp_write_file(const std::string &path, const std::string &body)
{
    (void)tt_write_file_atomic(path.c_str(), body.data(), body.size(), 0644, true);
}
static uint64_t stage_hash_str(uint64_t h, const char *s)
{
    if (s && *s) h = tt_fnv1a_64_update(h, s, strlen(s));
    return (h ^ 0xFFu) * TT_FNV1A_64_PRIME;
}
struct tt_stage_item { const char *dst_name; const char *src; };
static uint64_t stage_files_cfg_hash(const tt_stage_item *items, size_t count, const char *manifest_rel, const char *src_dir)
{
    uint64_t h = TT_FNV1A_64_OFFSET;
    h = stage_hash_str(h, manifest_rel);
    h = stage_hash_str(h, src_dir);
    for (size_t i = 0; i < count; i++) {
        h = stage_hash_str(h, items[i].dst_name);
        h = stage_hash_str(h, items[i].src);
    }
    return h;
}
static bool stage_files_stamp_valid(int dirfd, const std::string &mp, const std::string &sp, uint64_t want_cfg)
{
    const char *boot = stage_boot_id();
    if (!*boot) return false;
    std::string text;
    if (!tt_read_regular_file(sp.c_str(), text, 16384) || text.empty()) return false;
    const StageStatSig dir_now = stage_stat_sig_fd(dirfd);
    const StageStatSig mp_now = stage_stat_sig(mp.c_str(), false);
    if (!dir_now.ok) return false;
    char *cur = text.data();
    bool got_hdr = false, got_end = false;
    while (*cur) {
        char *nl = strchr(cur, '\n');
        if (!nl) return false;
        *nl = 0;
        char *line = cur;
        cur = nl + 1;
        if (!strcmp(line, "END")) { got_end = true; break; }
        char *f[6];
        int nf = 0;
        for (char *p = line; ; ) {
            if (nf >= 6) return false;
            f[nf++] = p;
            char *t = strchr(p, '\t');
            if (!t) break;
            *t = 0;
            p = t + 1;
        }
        if (!got_hdr) {
            if (nf != 5 || strcmp(f[0], "v1") || strcmp(f[1], boot)) return false;
            unsigned long long cfg = 0;
            if (sscanf(f[2], "%llx", &cfg) != 1 || cfg != want_cfg) return false;
            StageStatSig s_dir, s_mp;
            if (!stage_sig_parse(f[3], s_dir) || !stage_sig_parse(f[4], s_mp)) return false;
            if (!stage_sig_eq(s_dir, dir_now) || !stage_sig_eq(s_mp, mp_now)) return false;
            got_hdr = true;
        } else if (nf == 3 && !strcmp(f[0], "D")) {
            StageStatSig s_d;
            if (!stage_sig_parse(f[2], s_d) || !stage_sig_eq(s_d, stage_stat_sig(f[1], false))) return false;
        } else if (nf == 5 && !strcmp(f[0], "F")) {
            StageStatSig s_dst, s_src;
            if (!stage_sig_parse(f[2], s_dst) || !stage_sig_parse(f[4], s_src)) return false;
            if (!stage_sig_eq(s_dst, stage_stat_sig_at(dirfd, f[1], true))) return false;
            if (!stage_sig_eq(s_src, stage_stat_sig(f[3], false))) return false;
        } else {
            return false;
        }
    }
    return got_hdr && got_end;
}
static void stage_files_stamp_write(int dirfd, const std::string &mp, const std::string &sp, uint64_t cfg,
                                    const char *src_dir, const tt_stage_item *items,
                                    const std::vector<std::string> &actuals, size_t count)
{
    const char *boot = stage_boot_id();
    if (!*boot) return;
    if (src_dir && strpbrk(src_dir, "\t\n\r")) { unlink(sp.c_str()); return; }
    char hdr[512];
    snprintf(hdr, sizeof hdr, "v1\t%s\t%llx\t%s\t%s\n", boot, (unsigned long long)cfg,
             stage_sig_fmt(stage_stat_sig_fd(dirfd)).c_str(),
             stage_sig_fmt(stage_stat_sig(mp.c_str(), false)).c_str());
    std::string body = hdr;
    if (src_dir && *src_dir)
        body += std::string("D\t") + src_dir + "\t" + stage_sig_fmt(stage_stat_sig(src_dir, false)) + "\n";
    for (size_t i = 0; i < count; i++) {
        if (!items[i].dst_name) continue;
        std::string nm = !actuals[i].empty() ? actuals[i] : find_entry_ci(dirfd, items[i].dst_name);
        const char *src = items[i].src ? items[i].src : "";
        if (nm.find_first_of("\t\n\r") != std::string::npos || strpbrk(src, "\t\n\r")) { unlink(sp.c_str()); return; }
        body += "F\t" + nm + "\t" + stage_sig_fmt(stage_stat_sig_at(dirfd, nm.c_str(), true)) +
                "\t" + src + "\t" + stage_sig_fmt(stage_stat_sig(src, false)) + "\n";
    }
    body += "END\n";
    stage_stamp_write_file(sp, body);
}
/* Shared batched helper for steam.cpp: stage items[] into dirfd under a single StageLock, gated by a lock-free stamp. */
void tt_stage_files_at(int dirfd, const tt_stage_item *items, size_t count,
                       const char *manifest_rel, const char *stamp_rel, const char *src_dir,
                       bool (*is_legacy_link)(const char *tgt, int dirfd, const char *ename, void *ctx))
{
    if (!tt_prefix || !*tt_prefix || dirfd < 0 || !items || !count || !manifest_rel) return;
    std::string mp = std::string(tt_prefix) + "/" + manifest_rel;
    std::string sp = (stamp_rel && *stamp_rel) ? std::string(tt_prefix) + "/" + stamp_rel : "";
    const uint64_t cfg = sp.empty() ? 0 : stage_files_cfg_hash(items, count, manifest_rel, src_dir);
    if (!sp.empty() && stage_files_stamp_valid(dirfd, mp, sp, cfg)) return;
    StageLock lk(tt_prefix);
    if (!sp.empty() && stage_files_stamp_valid(dirfd, mp, sp, cfg)) return;
    std::vector<StageRec> recs = read_manifest(mp);
    bool dirty = false, copy_fail = false;
    std::vector<std::string> actuals(count);
    for (size_t i = 0; i < count; i++) {
        if (!items[i].dst_name) continue;
        stage_reconcile_one(dirfd, NULL, mp, recs, dirty, items[i].dst_name, items[i].src, false,
                            is_legacy_link, NULL, &actuals[i], NULL, &copy_fail);
    }
    if (dirty) stage_done(dirfd, mp, recs);
    if (!sp.empty()) {
        if (!copy_fail) stage_files_stamp_write(dirfd, mp, sp, cfg, src_dir, items, actuals, count);
        else unlink(sp.c_str());
    }
}
static std::string bundled_ls_canon(void)
{
    if (bundled_ls.empty()) return "";
    std::string real;
    return tt_realpath_str(bundled_ls.c_str(), real) ? real : bundled_ls;
}
static uint64_t proton_cfg_hash(void)
{
    static const std::string self_sig = stage_sig_fmt(stage_stat_sig(tt_runtime_binary_path(), false));
    uint64_t h = TT_FNV1A_64_OFFSET;
    h = stage_hash_str(h, TT_64 ? "64" : "32");
    h = stage_hash_str(h, self_sig.c_str());
    h = stage_hash_str(h, proton_root.c_str());
    h = stage_hash_str(h, bundled_dxvk.c_str());
    h = stage_hash_str(h, bundled_vkd3d.c_str());
    h = stage_hash_str(h, bundled_nvapi.c_str());
    h = stage_hash_str(h, bundled_d7vk.c_str());
    h = stage_hash_str(h, bundled_ls_canon().c_str());
    h = stage_hash_str(h, env_on("PROTON_NO_D3D11") ? "1" : "0");
    h = stage_hash_str(h, env_on("PROTON_NO_D3D10") ? "1" : "0");
    h = stage_hash_str(h, env_on("PROTON_NO_D7VK") ? "1" : "0");
    h = stage_hash_str(h, env_on("PROTON_DISABLE_LSTEAMCLIENT") ? "1" : "0");
    h = stage_hash_str(h, nvapi_enabled() ? "1" : "0");
    h = stage_hash_str(h, getenv("TITANIA_WINE_DLLS"));
    h = stage_hash_str(h, getenv("TITANIA_BUNDLED"));
    h = stage_hash_str(h, getenv("TITANIA_PROTON"));
    h = stage_hash_str(h, getenv("TITANIA_NATIVE_DXVK"));
    h = stage_hash_str(h, getenv("TITANIA_NATIVE_DXVK_PATH"));
    h = stage_hash_str(h, getenv("TITANIA_NATIVE_VKD3D"));
    h = stage_hash_str(h, getenv("TITANIA_NATIVE_VKD3D_PATH"));
    return h;
}
static std::vector<std::string> proton_watched_dirs(void)
{
    std::vector<std::string> out;
    auto add = [&](const std::string &d) {
        if (d.empty() || d.find_first_of("\t\n\r") != std::string::npos) return;
        for (const auto &e : out) if (e == d) return;
        out.push_back(d);
    };
    auto add_wine_pair = [&](const std::string &d) {
        add(d);
        size_t pos = d.rfind("-windows");
        if (pos != std::string::npos) add(d.substr(0, pos) + "-unix");
    };
    add(bundled_dxvk); add(bundled_vkd3d); add(bundled_nvapi); add(bundled_d7vk); add_wine_pair(bundled_ls_canon());
    if (!proton_root.empty()) {
        const char *arch = TT_64 ? "x86_64-windows" : "i386-windows";
        for (const char *comp : { "dxvk", "vkd3d-proton", "nvapi", "d7vk" }) {
            std::string d = comp_dir(comp);
            if (!d.empty()) add(d);
            else add(proton_root + "/lib/wine/" + comp + "/" + arch);
        }
        if (TT_64) add(proton_root + "/../contrib");
        for (const std::string &d : tt_proton_wine_dirs()) if (d != bundled_ls) add_wine_pair(d);
    }
    return out;
}
static bool proton_stamp_valid(const std::string &sys, const std::string &mp)
{
    const char *boot = stage_boot_id();
    if (!*boot) return false;
    std::string sp = std::string(tt_prefix) + "/" + proton_stamp_name(), text;
    if (!tt_read_regular_file(sp.c_str(), text, 16384) || text.empty()) return false;
    const uint64_t want_cfg = proton_cfg_hash();
    const StageStatSig sys_now = stage_stat_sig(sys.c_str(), false);
    const StageStatSig mp_now = stage_stat_sig(mp.c_str(), false);
    if (!sys_now.ok) return false;
    char *cur = text.data();
    bool got_hdr = false, got_end = false;
    while (*cur) {
        char *nl = strchr(cur, '\n');
        if (!nl) return false;
        *nl = 0;
        char *line = cur;
        cur = nl + 1;
        if (!strcmp(line, "END")) { got_end = true; break; }
        char *f[6];
        int nf = 0;
        for (char *p = line; ; ) {
            if (nf >= 6) return false;
            f[nf++] = p;
            char *t = strchr(p, '\t');
            if (!t) break;
            *t = 0;
            p = t + 1;
        }
        if (!got_hdr) {
            if (nf != 5 || strcmp(f[0], "v1") || strcmp(f[1], boot)) return false;
            unsigned long long cfg = 0;
            if (sscanf(f[2], "%llx", &cfg) != 1 || cfg != want_cfg) return false;
            StageStatSig s_sys, s_mp;
            if (!stage_sig_parse(f[3], s_sys) || !stage_sig_parse(f[4], s_mp)) return false;
            if (!stage_sig_eq(s_sys, sys_now) || !stage_sig_eq(s_mp, mp_now)) return false;
            got_hdr = true;
        } else if (nf == 3 && !strcmp(f[0], "D")) {
            StageStatSig s_dir;
            if (!stage_sig_parse(f[2], s_dir) || !stage_sig_eq(s_dir, stage_stat_sig(f[1], false))) return false;
        } else if (nf == 5 && !strcmp(f[0], "F")) {
            /* i386 staged ddraw.dll must re-run Vulkan device probe (e.g. VK_ICD_FILENAMES changes). */
            if (!TT_64 && !strcasecmp(f[1], "ddraw.dll")) return false;
            StageStatSig s_dst, s_src;
            if (!stage_sig_parse(f[2], s_dst) || !stage_sig_parse(f[4], s_src)) return false;
            char dp[PATH_MAX];
            snprintf(dp, sizeof dp, "%s/%s", sys.c_str(), f[1]);
            if (!stage_sig_eq(s_dst, stage_stat_sig(dp, true))) return false;
            if (!stage_sig_eq(s_src, stage_stat_sig(f[3], false))) return false;
        } else {
            return false;
        }
    }
    return got_hdr && got_end;
}
static void proton_stamp_write(const std::string &sys, const std::string &mp, const std::vector<StageRec> &recs)
{
    const char *boot = stage_boot_id();
    if (!*boot) return;
    char hdr[512];
    snprintf(hdr, sizeof hdr, "v1\t%s\t%llx\t%s\t%s\n", boot, (unsigned long long)proton_cfg_hash(),
             stage_sig_fmt(stage_stat_sig(sys.c_str(), false)).c_str(),
             stage_sig_fmt(stage_stat_sig(mp.c_str(), false)).c_str());
    std::string body = hdr;
    for (const std::string &d : proton_watched_dirs()) {
        body += "D\t" + d + "\t" + stage_sig_fmt(stage_stat_sig(d.c_str(), false)) + "\n";
    }
    for (const StageRec &r : recs) {
        if (r.name.find_first_of("\t\n\r") != std::string::npos || r.src.find_first_of("\t\n\r") != std::string::npos) continue;
        body += "F\t" + r.name + "\t" + stage_sig_fmt(stage_stat_sig((sys + "/" + r.name).c_str(), true)) +
                "\t" + r.src + "\t" + stage_sig_fmt(stage_stat_sig(r.src.c_str(), false)) + "\n";
    }
    body += "END\n";
    stage_stamp_write_file(std::string(tt_prefix) + "/" + proton_stamp_name(), body);
}
static std::string proton_sys_dir(void)
{
    if (!tt_prefix || !*tt_prefix) return "";
    char sb[PATH_MAX];
    std::string sys = tt_prefix_path(sb, sizeof sb, NULL, TT_64 ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64");
    return is_dir(sys) ? sys : "";
}

/* Resolve the source file for a Proton/Titania PE DLL without staging it.
 * Returns 1 (found, src_out set), -1 (explicitly disabled), 0 (not provided). */
static int proton_resolve_source(const char *fname, std::string &src_out, bool allow_vk_probe, bool log_lsteam_skip)
{
    static const char *const nvapi[] = { "nvapi.dll", "nvapi64.dll", "nvofapi64.dll", NULL };
    /* Proton hides nvapi unless the GPU is NVIDIA (or forced), also a stray copy in the prefix */
    if (in_list(fname, nvapi) && !nvapi_enabled()) return -1;
    static const char *const d3d11[] = { "d3d11.dll", "dxgi.dll", NULL };
    static const char *const d3d10[] = { "d3d10core.dll", "d3d10.dll", "d3d10_1.dll", NULL };
    static const char *const d3d9[] = { "d3d9.dll", NULL };
    static const char *const d3d8[] = { "d3d8.dll", NULL };
    static const char *const d3d12[] = { "d3d12.dll", "d3d12core.dll", NULL };
    static const char *const ddraw[] = { "ddraw.dll", NULL };

    char buf[4096];
    auto two = [&](const std::string &own, const char *comp) -> int {
        if (!own.empty() && exists_ci(own, fname, buf, sizeof buf)) { src_out = buf; return 1; }
        if (!proton_root.empty() && exists_ci(comp_dir(comp), fname, buf, sizeof buf)) { src_out = buf; return 1; }
        return 0;
    };

    if (!strcasecmp(fname, "lsteamclient.dll")) {
        if (env_on("PROTON_DISABLE_LSTEAMCLIENT")) return 0;
        if (const char *w = getenv("TITANIA_WINE_DLLS"); w && *w) return 0;
        for (const std::string &d : tt_proton_wine_dirs()) {
            if (!exists_ci(d, fname, buf, sizeof buf)) continue;
            size_t pos = d.rfind("-windows");
            std::string so = (pos != std::string::npos ? d.substr(0, pos) : d) + "-unix/lsteamclient.so";
            if (access(so.c_str(), F_OK)) {
                if (log_lsteam_skip) TT_TRACE("skipping %s: no %s\n", buf, so.c_str());
                continue;
            }
            src_out = buf;
            return 1;
        }
        return 0;
    }

    if (proton_root.empty() && bundled_dxvk.empty() && bundled_vkd3d.empty() && bundled_nvapi.empty() && bundled_d7vk.empty()) return 0;

    if (in_list(fname, d3d11) || in_list(fname, d3d10) || in_list(fname, d3d9)) {
        if (!strcasecmp(fname, "d3d11.dll") && env_on("PROTON_NO_D3D11")) return -1;
        if (in_list(fname, d3d10) && env_on("PROTON_NO_D3D10")) return -1;
        extern bool tt_d3d_native_configured_for(const char *fname);
        extern bool tt_d3d_native_handles_dll(const char *fname);
        if (allow_vk_probe ? tt_d3d_native_handles_dll(fname) : tt_d3d_native_configured_for(fname))
            return 0;
        return two(bundled_dxvk, "dxvk");
    }
    if (in_list(fname, d3d8)) {
        extern bool tt_d3d_native_configured_for(const char *fname);
        extern bool tt_d3d_native_handles_dll(const char *fname);
        if (allow_vk_probe ? tt_d3d_native_handles_dll(fname) : tt_d3d_native_configured_for(fname))
            return 0;
        return two(bundled_dxvk, "dxvk");
    }
    if (in_list(fname, d3d12)) {
        extern bool tt_d3d_native_configured_for(const char *fname);
        extern bool tt_d3d_native_handles_dll(const char *fname);
        if (allow_vk_probe ? tt_d3d_native_handles_dll(fname) : tt_d3d_native_configured_for(fname))
            return 0;
        return two(bundled_vkd3d, "vkd3d-proton");
    }
    if (in_list(fname, nvapi)) return two(bundled_nvapi, "nvapi");
    /* PROTON_NO_D7VK: not d7vk; the rest of the search (the prefix's copy, then the builtin) as without one. Without a
     * Vulkan device neither: d7vk creates a d3d9 object with every DirectDraw object and fails DirectDrawCreate without */
    if (in_list(fname, ddraw)) {
        if (env_on("PROTON_NO_D7VK")) return 0;
        int r = two(bundled_d7vk, "d7vk");
        if (r == 1) {
            if (!allow_vk_probe) return 0;
            if (!tt_vk_has_device()) {   /* asked only when there is a d7vk (once, in a child process: amd_gpu.cpp) */
                static int logged;
                if (!__atomic_exchange_n(&logged, 1, __ATOMIC_RELAXED)) tt_log("no Vulkan device: ddraw.dll is the builtin DirectDraw (2D only), not d7vk\n");
                src_out.clear();
                return 0;
            }
        }
        return r;
    }
    if (proton_root.empty()) return 0;
    /* AMD's FSR 4 upgrade library, which Proton ships in contrib/ (src/amd_gpu.cpp, FSR4_UPGRADE) */
    if (TT_64 && !strcasecmp(fname, "amdxcffx64.dll") && exists_ci(proton_root + "/../contrib", fname, buf, sizeof buf)) {
        src_out = buf;
        return 1;
    }
    return 0;
}

static bool proton_stage_one(const char *fname, const char *src, char *out, size_t n, bool *user_owned)
{
    if (user_owned) *user_owned = false;
    std::string sys = proton_sys_dir();
    if (sys.empty()) return false;
    std::string mp = std::string(tt_prefix) + "/" + proton_manifest_name();
    if (!src && access(mp.c_str(), F_OK)) return false;
    StageLock lk(tt_prefix);
    int dirfd = tt_open_eintr(sys.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) return false;
    std::vector<StageRec> recs = read_manifest(mp);
    bool dirty = false;
    std::string actual;
    bool ok = stage_reconcile_one(dirfd, sys.c_str(), mp, recs, dirty, fname, src, src != NULL, NULL, NULL, &actual, user_owned);
    if (dirty) {
        stage_done(dirfd, mp, recs);
        unlink((std::string(tt_prefix) + "/" + proton_stamp_name()).c_str());
    }
    close(dirfd);
    if (out && n && (ok || (user_owned && *user_owned)))
        snprintf(out, n, "%s/%s", sys.c_str(), actual.c_str());
    return ok;
}

/* Reconcile staged Proton/Titania PE DLLs in drive_c/windows/{system32,SysWOW64} at process start:
 * removes stale Titania-owned staged copies when disabled (TITANIA_BUNDLED=0, PROTON_NO_*, etc.),
 * refreshes copies on runtime upgrade, and stages active DLLs (leaving ddraw.dll lazy unless already staged). */
static void proton_stage_sync(void)
{
    std::string sys = proton_sys_dir();
    if (sys.empty()) return;
    std::string mp = std::string(tt_prefix) + "/" + proton_manifest_name();
    bool has_any = !proton_root.empty() || !bundled_dxvk.empty() || !bundled_vkd3d.empty() ||
                   !bundled_nvapi.empty() || !bundled_d7vk.empty() || !bundled_ls.empty();
    if (!has_any && access(mp.c_str(), F_OK)) return;
    if (proton_stamp_valid(sys, mp)) return;

    /* Probe Vulkan for a previously staged 32-bit ddraw.dll BEFORE acquiring StageLock (spawns a child). */
    bool ddraw_probed = false, ddraw_ok = false;
    std::string ddraw_src;
    if (!TT_64 && !access(mp.c_str(), F_OK)) {
        for (const StageRec &r : read_manifest(mp))
            if (!strcasecmp(r.name.c_str(), "ddraw.dll")) {
                ddraw_probed = true;
                ddraw_ok = proton_resolve_source("ddraw.dll", ddraw_src, /*allow_vk_probe=*/true, /*log_lsteam_skip=*/false) == 1;
                break;
            }
    }

    StageLock lk(tt_prefix);
    int dirfd = tt_open_eintr(sys.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) return;
    std::vector<StageRec> recs = read_manifest(mp);
    bool dirty = false, copy_fail = false;

    static const char *const dlls64[] = {
        "d3d11.dll", "dxgi.dll", "d3d10core.dll", "d3d10.dll", "d3d10_1.dll", "d3d9.dll", "d3d8.dll",
        "d3d12.dll", "d3d12core.dll", "nvapi64.dll", "nvofapi64.dll", "amdxcffx64.dll", "lsteamclient.dll", NULL
    };
    static const char *const dlls32[] = {
        "d3d11.dll", "dxgi.dll", "d3d10core.dll", "d3d10.dll", "d3d10_1.dll", "d3d9.dll", "d3d8.dll",
        "d3d12.dll", "d3d12core.dll", "nvapi.dll", "lsteamclient.dll", NULL
    };
    const char *const *list = TT_64 ? dlls64 : dlls32;
    for (int i = 0; list[i]; i++) {
        std::string src;
        int r = proton_resolve_source(list[i], src, /*allow_vk_probe=*/false, /*log_lsteam_skip=*/false);
        stage_reconcile_one(dirfd, sys.c_str(), mp, recs, dirty, list[i], r == 1 ? src.c_str() : NULL, r == 1, NULL, NULL, NULL, NULL, &copy_fail);
    }

    std::vector<std::string> extra;
    for (const StageRec &r : recs) {
        if (in_list(r.name.c_str(), list)) continue;
        std::string nm;
        if (!tt::try_str_reserve(nm, r.name.size()) || !tt::try_vec_grow(extra, extra.size() + 1u)) {
            copy_fail = true;
            break;
        }
        nm.assign(r.name);
        extra.push_back(std::move(nm));
    }
    for (const std::string &nm : extra) {
        if (!strcasecmp(nm.c_str(), "ddraw.dll")) {
            if (!TT_64 && ddraw_probed)
                stage_reconcile_one(dirfd, sys.c_str(), mp, recs, dirty, nm.c_str(), ddraw_ok ? ddraw_src.c_str() : NULL, ddraw_ok, NULL, NULL, NULL, NULL, &copy_fail);
            continue;
        }
        std::string src;
        int r = proton_resolve_source(nm.c_str(), src, /*allow_vk_probe=*/false, /*log_lsteam_skip=*/false);
        stage_reconcile_one(dirfd, sys.c_str(), mp, recs, dirty, nm.c_str(), r == 1 ? src.c_str() : NULL, r == 1, NULL, NULL, NULL, NULL, &copy_fail);
    }

    if (dirty) stage_done(dirfd, mp, recs);
    bool has_ddraw32 = false;
    if (!TT_64) {
        for (const StageRec &r : recs)
            if (!strcasecmp(r.name.c_str(), "ddraw.dll")) { has_ddraw32 = true; break; }
    }
    if (!copy_fail && !has_ddraw32) proton_stamp_write(sys, mp, recs);
    else unlink((std::string(tt_prefix) + "/" + proton_stamp_name()).c_str());
    close(dirfd);
}

/* Fast O(1) prefix filter so non-Proton DLL searches in loader.cpp skip proton_init()/getenv() (H9P-6). */
static bool is_proton_managed_dll(const char *fname)
{
    if (!fname || !*fname) return false;
    switch ((unsigned char)fname[0] | 0x20u) {
    case 'd':
        return !strcasecmp(fname, "d3d11.dll") || !strcasecmp(fname, "dxgi.dll") ||
               !strcasecmp(fname, "d3d10core.dll") || !strcasecmp(fname, "d3d10.dll") || !strcasecmp(fname, "d3d10_1.dll") ||
               !strcasecmp(fname, "d3d9.dll") || !strcasecmp(fname, "d3d8.dll") ||
               !strcasecmp(fname, "d3d12.dll") || !strcasecmp(fname, "d3d12core.dll") || !strcasecmp(fname, "ddraw.dll");
    case 'n':
        return !strcasecmp(fname, "nvapi.dll") || !strcasecmp(fname, "nvapi64.dll") || !strcasecmp(fname, "nvofapi64.dll");
    case 'l':
        return !strcasecmp(fname, "lsteamclient.dll");
    case 'a':
        return !strcasecmp(fname, "amdxcffx64.dll");
    default:
        return false;
    }
}

/* loader.cpp: a system DLL from Titania's own DXVK/VKD3D-Proton/lsteamclient, else from Proton's components,
 * staged into drive_c/windows/{system32,SysWOW64} so PEB, /proc/self/maps and CreateFileW all see C:\windows\...
 * Honouring Proton's switches: 1 found, -1 disabled (do not search further), 0 not one of these. */
int tt_proton_search(const char *fname, char *out, size_t n)
{
    if (!is_proton_managed_dll(fname)) return 0;
    proton_init();
    std::string src;
    int r = proton_resolve_source(fname, src, /*allow_vk_probe=*/true, /*log_lsteam_skip=*/true);
    /* a program with the services' environment (tt_proton_process_init) puts nothing into system32 and takes nothing away: it
     * loads what is there, else our copy (bug: d3d11.dll put back into a session with PROTON_NO_D3D11) */
    if (proton_services_env) {
        char there[PATH_MAX];
        if (r != 1) return r;
        if (!exists_ci(proton_sys_dir(), fname, there, sizeof there)) { snprintf(out, n, "%s", src.c_str()); return 1; }
        return 0;
    }
    if (r == -1) {
        proton_stage_one(fname, NULL, NULL, 0, NULL);
        return -1;
    }
    if (r == 0) {
        if (!strcasecmp(fname, "ddraw.dll")) proton_stage_one("ddraw.dll", NULL, NULL, 0, NULL);
        return 0;
    }
    bool user_owned = false;
    if (proton_stage_one(fname, src.c_str(), out, n, &user_owned)) {
        if (!strcasecmp(fname, "lsteamclient.dll"))
            TT_TRACE("using Proton's or Titania's %s (staged as %s)\n", src.c_str(), out);
        else
            TT_TRACE("proton: %s -> %s (staged from %s)\n", fname, out, src.c_str());
        return 1;
    }
    if (user_owned) {
        /* Never clobber a user-dropped custom DLL; only fall back to src if the existing file is a Wine builtin. */
        if (tt_wine_builtin_file(out)) {
            snprintf(out, n, "%s", src.c_str());
            return 1;
        }
        return 0;
    }
    snprintf(out, n, "%s", src.c_str());
    return 1;
}
/* loader.cpp: Titania's own lsteamclient (the build it was tested with; it has only that DLL), then the directories
 * with Proton's Wine PE DLLs for the vetted fallback list (and an installed Proton's lsteamclient when Titania has
 * none); unixlib.cpp finds the Linux halves at <arch>-unix */
std::vector<std::string> tt_proton_wine_dirs(void)
{
    proton_init();
    std::vector<std::string> r;
    const char *arch = TT_64 ? "x86_64-windows" : "i386-windows";
    if (!bundled_ls.empty()) r.push_back(bundled_ls);
    if (!proton_root.empty())
        for (const char *lib : { "/lib/wine/", "/lib64/wine/", "/lib/vkd3d/", "/lib64/vkd3d/" }) {
            std::string d = proton_root + lib + arch;
            if (is_dir(d)) r.push_back(d);
        }
    return r;
}
/* gdi_text.cpp: Proton's Windows-named replacement fonts for C:\windows\Fonts (after Titania's own, tt_bundled_path) */
std::string tt_proton_fonts_dir(void) { proton_init(); return proton_root.empty() ? "" : proton_root + "/share/fonts"; }

/* The NVIDIA driver's Windows DLLs for DLSS (nvngx.dll loads _nvngx.dll; nvngx_update.exe updates DLSS):
 * Proton finds them next to libGLX_nvidia (<its real directory>/nvidia/wine). Searched without loading
 * the library: its usual directories, then the fixed paths of the common distributions. */
static std::string nvidia_wine_dir(void)
{
    auto has = [](const std::string &d) { struct stat st; return !d.empty() && !stat((d + "/nvngx.dll").c_str(), &st) && S_ISREG(st.st_mode); };
    if (const char *o = getenv("TITANIA_NVNGX_DIR"); o && *o) {   /* absolute (the links' targets), resolved */
        std::string real;
        if (!strcmp(o, "0")) return "";
        if (*o != '/' || !tt_realpath_str(o, real)) { tt_log("TITANIA_NVNGX_DIR=%s: not an absolute path to a directory\n", o); return ""; }
        return has(real) ? real : "";
    }
    std::vector<std::string> libs;
    if (const char *lp = getenv("LD_LIBRARY_PATH")) {
        std::string l(lp);
        for (size_t a = 0, b; a <= l.size(); a = b + 1) { b = l.find(':', a); if (b == std::string::npos) b = l.size(); if (b > a) libs.push_back(l.substr(a, b - a)); }
    }
    for (const char *d : { "/usr/lib64", "/usr/lib/x86_64-linux-gnu", "/usr/lib", "/lib64", "/lib/x86_64-linux-gnu", "/run/opengl-driver/lib" }) libs.push_back(d);
    for (const std::string &d : libs) {
        for (const char *so : { "/libGLX_nvidia.so.0", "/libnvidia-ngx.so.1" }) {
            std::string p = d + so, real;
            if (access(p.c_str(), F_OK) || !tt_realpath_str(p.c_str(), real)) continue;
            size_t slash = real.rfind('/');
            if (slash == std::string::npos) continue;
            std::string w = real.substr(0, slash) + "/nvidia/wine";
            if (has(w)) return w;
        }
    }
    for (const char *d : { "/usr/lib/nvidia/wine", "/usr/lib64/nvidia/wine", "/usr/lib/x86_64-linux-gnu/nvidia/wine", "/usr/lib/x86_64-linux-gnu/nvidia/current/nvidia/wine" }) if (has(d)) return d;
    return "";
}
/* Stage the driver's nvngx files into system32 via reflink/copy (never symlinks, so neither realpath()
 * nor /proc/self/maps leaks /usr/lib/...). Migrates legacy symlinks recorded in <prefix>/nvngx-links
 * or pointing into .../nvidia/wine; user-owned files and foreign links stay untouched. */
static bool is_nvngx_legacy_link(const char *t, int, const char *, void *ctx)
{
    const std::string *had = (const std::string *)ctx;
    const char *base = strrchr(t, '/');
    std::string dir = base ? std::string(t, base - t) : "";
    return (dir.size() >= 12 && !dir.compare(dir.size() - 12, 12, "/nvidia/wine")) ||
           (had && ("\n" + *had).find("\n" + std::string(t) + "\n") != std::string::npos);
}
static uint64_t nvngx_cfg_hash(void)
{
    uint64_t h = TT_FNV1A_64_OFFSET;
    h = stage_hash_str(h, getenv("TITANIA_NVNGX_DIR"));
    h = stage_hash_str(h, getenv("LD_LIBRARY_PATH"));
    return h;
}
static bool nvngx_stamp_valid(const std::string &sys, std::string &drv_out)
{
    const char *boot = stage_boot_id();
    if (!*boot) return false;
    std::string sp = std::string(tt_prefix) + "/.titania-nvngx-stamp", text;
    if (!tt_read_regular_file(sp.c_str(), text, 8192) || text.empty()) return false;
    if (!access((std::string(tt_prefix) + "/nvngx-links").c_str(), F_OK)) return false;
    const uint64_t want_cfg = nvngx_cfg_hash();
    const StageStatSig sys_now = stage_stat_sig(sys.c_str(), false);
    const StageStatSig mp_now = stage_stat_sig((std::string(tt_prefix) + "/.titania-nvngx").c_str(), false);
    if (!sys_now.ok) return false;
    char *cur = text.data();
    std::string drv;
    bool got_hdr = false, got_end = false;
    while (*cur) {
        char *nl = strchr(cur, '\n');
        if (!nl) return false;
        *nl = 0;
        char *line = cur;
        cur = nl + 1;
        if (!strcmp(line, "END")) { got_end = true; break; }
        char *f[8];
        int nf = 0;
        for (char *p = line; ; ) {
            if (nf >= 8) return false;
            f[nf++] = p;
            char *t = strchr(p, '\t');
            if (!t) break;
            *t = 0;
            p = t + 1;
        }
        if (!got_hdr) {
            if (nf != 7 || strcmp(f[0], "v1") || strcmp(f[1], boot)) return false;
            unsigned long long cfg = 0;
            if (sscanf(f[2], "%llx", &cfg) != 1 || cfg != want_cfg) return false;
            StageStatSig s_sys, s_mp, s_drv;
            if (!stage_sig_parse(f[3], s_sys) || !stage_sig_parse(f[4], s_mp) || !stage_sig_parse(f[6], s_drv)) return false;
            if (!stage_sig_eq(s_sys, sys_now) || !stage_sig_eq(s_mp, mp_now)) return false;
            drv = f[5];
            if (!drv.empty() && !stage_sig_eq(s_drv, stage_stat_sig(drv.c_str(), false))) return false;
            got_hdr = true;
        } else if (nf == 3 && (!strcmp(f[0], "D") || !strcmp(f[0], "L"))) {
            StageStatSig s_dir;
            if (!stage_sig_parse(f[2], s_dir) || !stage_sig_eq(s_dir, stage_stat_sig(f[1], f[0][0] == 'L'))) return false;
        } else if (nf == 4 && !strcmp(f[0], "F")) {
            StageStatSig s_src, s_dst;
            if (!stage_sig_parse(f[2], s_src) || !stage_sig_parse(f[3], s_dst)) return false;
            char pbuf[PATH_MAX];
            if (!drv.empty()) {
                snprintf(pbuf, sizeof pbuf, "%s/%s", drv.c_str(), f[1]);
                if (!stage_sig_eq(s_src, stage_stat_sig(pbuf, false))) return false;
            }
            snprintf(pbuf, sizeof pbuf, "%s/%s", sys.c_str(), f[1]);
            if (!stage_sig_eq(s_dst, stage_stat_sig(pbuf, true))) return false;
        } else {
            return false;
        }
    }
    if (!got_hdr || !got_end) return false;
    drv_out = drv;
    return true;
}
static void nvngx_stamp_write(const std::string &sys, const std::string &drv)
{
    const char *boot = stage_boot_id();
    if (!*boot || drv.find_first_of("\t\n\r") != std::string::npos) return;
    std::string mp = std::string(tt_prefix) + "/.titania-nvngx";
    char hdr[4608];
    snprintf(hdr, sizeof hdr, "v1\t%s\t%llx\t%s\t%s\t%s\t%s\n", boot, (unsigned long long)nvngx_cfg_hash(),
             stage_sig_fmt(stage_stat_sig(sys.c_str(), false)).c_str(),
             stage_sig_fmt(stage_stat_sig(mp.c_str(), false)).c_str(),
             drv.c_str(),
             stage_sig_fmt(drv.empty() ? StageStatSig{} : stage_stat_sig(drv.c_str(), false)).c_str());
    std::string body = hdr;
    /* Watch TITANIA_NVNGX_DIR (lstat+stat for symlink repoints and empty-dir population) or LD_LIBRARY_PATH dirs. */
    if (const char *o = getenv("TITANIA_NVNGX_DIR"); o && *o && strcmp(o, "0") && !strpbrk(o, "\t\n\r")) {
        body += std::string("L\t") + o + "\t" + stage_sig_fmt(stage_stat_sig(o, true)) + "\n";
        body += std::string("D\t") + o + "\t" + stage_sig_fmt(stage_stat_sig(o, false)) + "\n";
    } else if (!o || !*o) {
        if (const char *lp = getenv("LD_LIBRARY_PATH"); lp && *lp) {
            std::string l(lp);
            for (size_t a = 0, b; a <= l.size(); a = b + 1) {
                b = l.find(':', a);
                if (b == std::string::npos) b = l.size();
                if (b > a) {
                    std::string d = l.substr(a, b - a);
                    if (d.find_first_of("\t\n\r") == std::string::npos)
                        body += "D\t" + d + "\t" + stage_sig_fmt(stage_stat_sig(d.c_str(), false)) + "\n";
                }
            }
        }
    }
    for (const char *name : { "nvngx.dll", "_nvngx.dll", "nvngx_update.exe" }) {
        StageStatSig ss = drv.empty() ? StageStatSig{} : stage_stat_sig((drv + "/" + name).c_str(), false);
        StageStatSig ds = stage_stat_sig((sys + "/" + name).c_str(), true);
        body += std::string("F\t") + name + "\t" + stage_sig_fmt(ss) + "\t" + stage_sig_fmt(ds) + "\n";
    }
    body += "END\n";
    stage_stamp_write_file(std::string(tt_prefix) + "/.titania-nvngx-stamp", body);
}
static void nvngx_stage(const std::string &sys, const std::string &drv, bool write_stamp)
{
    StageLock lk(tt_prefix);
    std::string legacy_rec = std::string(tt_prefix) + "/nvngx-links";
    std::string mp = std::string(tt_prefix) + "/.titania-nvngx";
    std::string stamp = std::string(tt_prefix) + "/.titania-nvngx-stamp";
    if (drv.empty() && access(mp.c_str(), F_OK) && access(legacy_rec.c_str(), F_OK)) {
        struct stat st;
        bool any = false;
        for (const char *name : { "nvngx.dll", "_nvngx.dll", "nvngx_update.exe" })
            if (!lstat((sys + "/" + name).c_str(), &st)) { any = true; break; }
        if (!any) {
            if (write_stamp) nvngx_stamp_write(sys, drv);
            else unlink(stamp.c_str());
            return;
        }
    }
    std::string had;
    if (int fd = tt_open_regular_ro(legacy_rec.c_str()); fd >= 0) {
        char buf[1024];
        for (;;) {
            ssize_t r = tt_read_some_fd(fd, buf, sizeof buf);
            if (r < 0) { had.clear(); break; }
            if (r == 0) break;
            size_t need = 0;
            if (__builtin_add_overflow(had.size(), (size_t)r, &need) || !tt::try_str_reserve(had, need)) {
                had.clear();
                break;
            }
            had.append(buf, (size_t)r);
        }
        close(fd);
    }
    int dirfd = tt_open_eintr(sys.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) return;
    std::vector<StageRec> recs = read_manifest(mp);
    bool dirty = false, copy_fail = false;
    for (const char *name : { "nvngx.dll", "_nvngx.dll", "nvngx_update.exe" }) {
        std::string want;
        struct stat st;
        if (!drv.empty() && !stat((drv + "/" + name).c_str(), &st) && S_ISREG(st.st_mode)) want = drv + "/" + name;
        stage_reconcile_one(dirfd, sys.c_str(), mp, recs, dirty, name, want.empty() ? NULL : want.c_str(),
                            false, is_nvngx_legacy_link, &had, NULL, NULL, &copy_fail);
    }
    if (dirty) stage_done(dirfd, mp, recs);
    close(dirfd);
    if (!had.empty()) unlink(legacy_rec.c_str());
    if (!copy_fail && write_stamp) nvngx_stamp_write(sys, drv);
    else unlink(stamp.c_str());
}
static bool nvngx_init(void)
{
    if (!tt_prefix) return false;
    char sb[PATH_MAX];
    std::string sys = tt_prefix_path(sb, sizeof sb, NULL, "drive_c/windows/system32");
    if (!is_dir(sys)) return false;
    const char *nv_env = getenv("TITANIA_NVNGX_DIR");
    bool bad_nv_env = nv_env && *nv_env && strcmp(nv_env, "0") && nv_env[0] != '/';
    std::string drv;
    bool sys_changed = false;
    if (bad_nv_env || !nvngx_stamp_valid(sys, drv)) {
        StageStatSig sys_before = TT_64 ? stage_stat_sig(sys.c_str(), false) : StageStatSig{};
        drv = nvidia_wine_dir();
        nvngx_stage(sys, drv, !bad_nv_env);
        if (TT_64) sys_changed = !stage_sig_eq(sys_before, stage_stat_sig(sys.c_str(), false));
    }
    if (drv.empty()) return sys_changed;
    TT_TRACE("nvngx: the NVIDIA driver's DLLs from %s\n", drv.c_str());
    char *v = tt_env_get("NVIDIA_WINE_DLL_DIR");   /* NGX's fallback when the registry has no path */
    if (!v) tt_env_set("NVIDIA_WINE_DLL_DIR", drv.c_str());
    free(v);
    return sys_changed;
}
/* dxvk-nvapi's Vulkan Reflex layer: only on request (DXVK_NVAPI_VKREFLEX=1, its manifest's enable
 * switch), only 64-bit (a 64-bit host library), through the loader's extra implicit-layer path */
static void nvapi_vkreflex_layer(void)
{
    if (!TT_64 || bundled_nvapi_layer.empty() || !env_on("DXVK_NVAPI_VKREFLEX")) return;
    if (const char *d = getenv("DISABLE_DXVK_NVAPI_VKREFLEX"); d && *d) return;   /* the layer's own off switch */
    const char *old = getenv("VK_ADD_IMPLICIT_LAYER_PATH");
    if (old && *old) {   /* a nested Titania process inherits it */
        std::string o = std::string(":") + old + ":";
        if (o.find(":" + bundled_nvapi_layer + ":") != std::string::npos) return;
    }
    std::string v = old && *old ? bundled_nvapi_layer + ":" + old : bundled_nvapi_layer;
    setenv("VK_ADD_IMPLICIT_LAYER_PATH", v.c_str(), 1);
    TT_TRACE("dxvk-nvapi: Vulkan Reflex layer %s\n", bundled_nvapi_layer.c_str());
}

/* process start, before the first thread (setenv is not safe next to other threads' getenv on older
 * glibc): the host environment that host libraries read (the Vulkan loader, the AMD layer) */
void tt_proton_host_env_init(void)
{
    /* Native-Wayland gamescope (--expose-wayland): propagate GAMESCOPE_WAYLAND_DISPLAY when
     * WAYLAND_DISPLAY and WAYLAND_SOCKET are both unset so Wayland, Vulkan WSI, and EGL share it. */
    const char *wl_disp = getenv("WAYLAND_DISPLAY");
    const char *wl_sock = getenv("WAYLAND_SOCKET");
    const char *gs_disp = getenv("GAMESCOPE_WAYLAND_DISPLAY");
    if ((!wl_disp || !*wl_disp) && (!wl_sock || !*wl_sock) && gs_disp && *gs_disp)
        setenv("WAYLAND_DISPLAY", gs_disp, 1);
    { extern void tt_vk_host_env_init(void); tt_vk_host_env_init(); }
    proton_init();
    if ((proton_root.empty() && bundled_nvapi.empty()) || !nvapi_enabled()) return;
    nvapi_vkreflex_layer();
    if (env_on("PROTON_FORCE_NVAPI")) setenv("WINE_HIDE_AMD_GPU", "1", 0);   /* Proton's forcenvapi */
}

/* process start: environment the components expect, and the switches that change the runtime */
void tt_proton_process_init(void)
{
    proton_init();
    tt_proton_heap_zero = env_on_win("PROTON_HEAP_ZERO_MEMORY");
    tt_proton_force_laa = env_on("PROTON_FORCE_LARGE_ADDRESS_AWARE");
    bool force_nv = env_on("PROTON_FORCE_NVAPI");
    std::string cfg;
    if ((!proton_root.empty() || !bundled_nvapi.empty()) && nvapi_enabled()) {
        auto setdefault = [](const char *n, const char *v) { char *o = tt_env_get(n); if (!o) tt_env_set(n, v); free(o); };
        setdefault("DXVK_ENABLE_NVAPI", "1");
        if (force_nv) {   /* Proton's forcenvapi: dxvk-nvapi also on another vendor's GPU (WINE_HIDE_AMD_GPU: tt_proton_host_env_init) */
            setdefault("DXVK_NVAPI_ALLOW_OTHER_DRIVERS", "1");
            setdefault("DXVK_NVAPI_DRIVER_VERSION", "99999");
        }
    }
    if (env_on("PROTON_HIDE_NVIDIA_GPU") && !force_nv) cfg += "dxgi.hideNvidiaGpu = True;";
    if (env_on("PROTON_HIDE_AMD_GPU")) cfg += "dxgi.hideAmdGpu = True;";
    if (env_on("PROTON_HIDE_INTEL_GPU")) cfg += "dxgi.hideIntelGpu = True;";
    if (!cfg.empty()) {
        char *old = tt_env_get("DXVK_CONFIG");
        std::string v = old && *old ? std::string(old) + ";" + cfg : cfg;
        free(old);
        tt_env_set("DXVK_CONFIG", v.c_str());
    }
    /* PROTON_CPU_TOPOLOGY=N or N:c0,c1,...: limit the CPUs the program runs on and sees */
    if (const char *t = getenv("PROTON_CPU_TOPOLOGY")) {
        int count = atoi(t);
        const char *list = strchr(t, ':');
        cpu_set_t cur, set;
        CPU_ZERO(&set);
        if (count > 0 && !sched_getaffinity(0, sizeof cur, &cur)) {
            int added = 0;
            if (list) {
                for (const char *p = list + 1; *p && added < count; ) {
                    int c = atoi(p);
                    if (c >= 0 && c < CPU_SETSIZE && CPU_ISSET(c, &cur)) { CPU_SET(c, &set); added++; }
                    while (*p && *p != ',') p++;
                    if (*p == ',') p++;
                }
            }
            for (int c = 0; c < CPU_SETSIZE && added < count; c++) if (CPU_ISSET(c, &cur) && !CPU_ISSET(c, &set)) { CPU_SET(c, &set); added++; }
            if (added) sched_setaffinity(0, sizeof set, &set);
        }
    }
}

/* Stage Proton/bundled DLLs and NVIDIA NGX DLLs after tt_builtin_images_install() so both
 * .titania-stage-stamp-{64,32} and .titania-nvngx-stamp snapshot final system32/SysWOW64 mtimes. */
void tt_proton_stage_init(void)
{
    if (!tt_session_id()) return;   /* session 0 (services) must not alter the user session's staged DLLs */
    proton_init();
    /* Processes in the user session carrying the stripped services environment (explorer.exe, tasks,
     * services) have no PROTON_* or TITANIA_NVNGX_DIR switches and must not alter staged DLLs or stamps. */
    if (proton_services_env) return;
    proton_stage_sync();
    if (nvngx_init() && TT_64)
        proton_stage_sync();
}
