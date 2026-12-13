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
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sched.h>
#include <unistd.h>
#include <sys/stat.h>
#include <string>
#include <vector>

static std::string proton_root;
static bool proton_inited;
static std::string bundled_dxvk, bundled_vkd3d, bundled_nvapi, bundled_d7vk;   /* Titania's own DXVK / VKD3D-Proton / dxvk-nvapi / d7vk for this architecture */
static std::string bundled_ls;            /* Titania's own lsteamclient (<arch>-windows; <arch>-unix beside it) */
static std::string bundled_nvapi_layer;   /* dxvk-nvapi's Vulkan Reflex layer (host library + manifest) */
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
    while (dirent *e = readdir(d)) {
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
    int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    std::string text;
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= (1 << 20);
    if (ok) {
        text.resize((size_t)st.st_size);
        size_t got = 0;
        while (got < text.size()) {
            ssize_t r = read(fd, &text[got], text.size() - got);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) break;
            got += (size_t)r;
        }
        ok = got == text.size();
    }
    close(fd);
    if (!ok) return;

    auto add_unique = [&](std::string v) {
        if (out.size() >= 64) return;
        while (v.size() > 1 && v.back() == '/') v.pop_back();
        if (v.empty() || v[0] != '/') return;
        for (const auto &e : out) if (e == v) return;
        out.push_back(std::move(v));
    };

    int depth = 0;
    std::string pending;
    bool have_key = false;
    for (size_t i = 0; i < text.size();) {
        char c = text[i];
        if (c == '/' && i + 1 < text.size() && text[i + 1] == '/') {
            while (i < text.size() && text[i] != '\n') i++;
            continue;
        }
        if (c == '{') { depth++; have_key = false; i++; continue; }
        if (c == '}') { if (depth) depth--; have_key = false; i++; continue; }
        if (c != '"') { i++; continue; }
        std::string tok;
        for (i++; i < text.size() && text[i] != '"'; i++) {
            if (text[i] == '\\' && i + 1 < text.size()) {
                char n = text[++i];
                tok += n == 'n' ? '\n' : n == 't' ? '\t' : n;
            } else {
                tok += text[i];
            }
        }
        if (i < text.size()) i++;   /* closing quote */
        if (!have_key) {
            pending = std::move(tok);
            have_key = true;
        } else {
            bool is_path = (depth == 2 && !strcasecmp(pending.c_str(), "path")) ||
                           (depth == 1 && !pending.empty() && pending.find_first_not_of("0123456789") == std::string::npos);
            if (is_path && !tok.empty() && tok[0] == '/') add_unique(std::move(tok));
            have_key = false;
        }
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
        static char b[4096];   /* once, under the static's guard: not on a small program thread stack */
        ssize_t n = readlink("/proc/self/exe", b, sizeof b - 1);
        if (n <= 0) return std::string();
        b[n] = 0;
        return std::string(b, strrchr(b, '/') - b);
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
        std::string ly = tt_bundled_path("dxvk-nvapi/layer");
        char real[4096];   /* canonical: it goes into VK_ADD_IMPLICIT_LAYER_PATH and is looked for there again */
        if (!ly.empty() && realpath(ly.c_str(), real)) bundled_nvapi_layer = real;
        if (!bundled_dxvk.empty()) TT_TRACE("bundled DXVK: %s\n", bundled_dxvk.c_str());
        if (!bundled_vkd3d.empty()) TT_TRACE("bundled VKD3D-Proton: %s\n", bundled_vkd3d.c_str());
        if (!bundled_nvapi.empty()) TT_TRACE("bundled dxvk-nvapi: %s\n", bundled_nvapi.c_str());
        if (!bundled_d7vk.empty()) TT_TRACE("bundled d7vk: %s\n", bundled_d7vk.c_str());
        if (!bundled_ls.empty()) TT_TRACE("bundled lsteamclient: %s\n", bundled_ls.c_str());
    }
}
static void proton_init(void)
{
    if (proton_inited) return;
    proton_inited = true;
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
    if (!proton_root.empty()) TT_TRACE("proton: using %s\n", proton_root.c_str());
}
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
            char l[512]; bool hit = false;
            while (!hit && fgets(l, sizeof l, f))
                for (const char *m : { "nvidia ", "nouveau ", "nova " }) if (!strncmp(l, m, strlen(m))) hit = true;
            fclose(f);
            if (hit) return true;
        }
    }
    for (int i = 0; i < 8; i++) {
        char p[4096]; snprintf(p, sizeof p, "%s/card%d/device/vendor", root, i);
        FILE *f = fopen(p, "re");
        if (!f) continue;
        unsigned v = 0; if (fscanf(f, "%x", &v) != 1) v = 0;
        fclose(f);
        if (v == 0x10de) return true;
    }
    return false;
}
/* Proton: use_nvapi = not disablenvapi or forcenvapi */
static bool nvapi_enabled(void) { return env_on("PROTON_FORCE_NVAPI") || (!env_on("PROTON_DISABLE_NVAPI") && nvidia_gpu()); }

static bool exists_ci(const std::string &dir, const char *name, char *out, size_t n)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return false;
    bool hit = false;
    while (dirent *e = readdir(d)) if (!strcasecmp(e->d_name, name)) { snprintf(out, n, "%s/%s", dir.c_str(), e->d_name); hit = true; break; }
    closedir(d);
    return hit;
}
static bool in_list(const char *l, const char *const *names) { for (int i = 0; names[i]; i++) if (!strcasecmp(l, names[i])) return true; return false; }

/* loader.cpp: a system DLL from Titania's own DXVK/VKD3D-Proton, else from Proton's components,
 * honouring Proton's switches. Like Proton's DLL overrides they win over copies in the prefix:
 * 1 found, -1 disabled (do not search further), 0 not one of these. */
int tt_proton_search(const char *fname, char *out, size_t n)
{
    proton_init();
    static const char *const nvapi[] = { "nvapi.dll", "nvapi64.dll", "nvofapi64.dll", NULL };
    /* Proton hides nvapi unless the GPU is NVIDIA (or forced), also a stray copy in the prefix */
    if (in_list(fname, nvapi) && !nvapi_enabled()) return -1;
    if (proton_root.empty() && bundled_dxvk.empty() && bundled_vkd3d.empty() && bundled_nvapi.empty() && bundled_d7vk.empty()) return 0;
    static const char *const d3d11[] = { "d3d11.dll", "dxgi.dll", NULL };
    static const char *const d3d10[] = { "d3d10core.dll", "d3d10.dll", "d3d10_1.dll", NULL };
    static const char *const d3d9[] = { "d3d9.dll", NULL };
    static const char *const d3d8[] = { "d3d8.dll", NULL };
    static const char *const d3d12[] = { "d3d12.dll", "d3d12core.dll", NULL };
    static const char *const ddraw[] = { "ddraw.dll", NULL };
    static bool warned;
    if (!warned && (env_on("PROTON_USE_WINED3D") || env_on("PROTON_USE_WINED3D11") || env_on("PROTON_NO_D8VK"))) {
        warned = true;
        tt_log("PROTON_USE_WINED3D/PROTON_NO_D8VK ignored: Titania uses DXVK and VKD3D-Proton, never wined3d\n");
    }
    auto pick = [&](bool ok) { return ok ? 1 : 0; };
    /* Titania's own copy first, Proton's as the last fallback */
    auto two = [&](const std::string &own, const char *comp) {
        if (!own.empty() && exists_ci(own, fname, out, n)) return 1;
        return proton_root.empty() ? 0 : pick(exists_ci(comp_dir(comp), fname, out, n));
    };
    if (in_list(fname, d3d11) || in_list(fname, d3d10) || in_list(fname, d3d9)) {
        if (!strcasecmp(fname, "d3d11.dll") && env_on("PROTON_NO_D3D11")) return -1;
        if (in_list(fname, d3d10) && env_on("PROTON_NO_D3D10")) return -1;
        return two(bundled_dxvk, "dxvk");
    }
    if (in_list(fname, d3d8)) return two(bundled_dxvk, "dxvk");
    if (in_list(fname, d3d12)) return two(bundled_vkd3d, "vkd3d-proton");
    if (in_list(fname, nvapi)) return two(bundled_nvapi, "nvapi");
    /* PROTON_NO_D7VK: not d7vk; the rest of the search (the prefix's copy, then the builtin) as without one. Without a
     * Vulkan device neither: d7vk creates a d3d9 object with every DirectDraw object and fails DirectDrawCreate without */
    if (in_list(fname, ddraw)) {
        if (env_on("PROTON_NO_D7VK")) return 0;
        int r = two(bundled_d7vk, "d7vk");
        if (r == 1 && !tt_vk_has_device()) {   /* asked only when there is a d7vk (once, in a child process: amd_gpu.cpp) */
            static int logged;
            if (!__atomic_exchange_n(&logged, 1, __ATOMIC_RELAXED)) tt_log("no Vulkan device: ddraw.dll is the builtin DirectDraw (2D only), not d7vk\n");
            *out = 0;
            return 0;
        }
        return r;
    }
    if (proton_root.empty()) return 0;
    /* AMD's FSR 4 upgrade library, which Proton ships in contrib/ (src/amd_gpu.cpp, FSR4_UPGRADE) */
    if (TT_64 && !strcasecmp(fname, "amdxcffx64.dll")) return pick(exists_ci(proton_root + "/../contrib", fname, out, n));
    return 0;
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
        char real[4096];
        if (!strcmp(o, "0")) return "";
        if (*o != '/' || !realpath(o, real)) { tt_log("TITANIA_NVNGX_DIR=%s: not an absolute path to a directory\n", o); return ""; }
        return has(real) ? real : "";
    }
    std::vector<std::string> libs;
    if (const char *lp = getenv("LD_LIBRARY_PATH")) {
        std::string l(lp);
        for (size_t a = 0, b; a <= l.size(); a = b + 1) { b = l.find(':', a); if (b == std::string::npos) b = l.size(); if (b > a) libs.push_back(l.substr(a, b - a)); }
    }
    for (const char *d : { "/usr/lib64", "/usr/lib/x86_64-linux-gnu", "/usr/lib", "/lib64", "/lib/x86_64-linux-gnu", "/run/opengl-driver/lib" }) libs.push_back(d);
    for (const std::string &d : libs) {
        char real[4096];
        if (!realpath((d + "/libGLX_nvidia.so.0").c_str(), real)) continue;
        std::string w = std::string(real, strrchr(real, '/') - real) + "/nvidia/wine";
        if (has(w)) return w;
    }
    for (const char *d : { "/usr/lib/nvidia/wine", "/usr/lib64/nvidia/wine", "/usr/lib/x86_64-linux-gnu/nvidia/wine" }) if (has(d)) return d;
    return "";
}
/* system32\<name> -> the driver's file, for each file the driver has. A link of ours (one this code made,
 * recorded in <prefix>/nvngx-links, or one into a .../nvidia/wine directory) follows a moved driver and
 * goes away when its target is gone; a real file and anybody else's link stay. */
static void nvngx_link(const std::string &sys, const std::string &drv)
{
    std::string rec = std::string(tt_prefix) + "/nvngx-links", had, now;
    if (FILE *f = fopen(rec.c_str(), "re")) { char l[4200]; while (fgets(l, sizeof l, f)) had += l; fclose(f); }
    auto ours = [&](const char *t) {
        const char *base = strrchr(t, '/');
        std::string dir = base ? std::string(t, base - t) : "";
        return (dir.size() >= 12 && !dir.compare(dir.size() - 12, 12, "/nvidia/wine")) || ("\n" + had).find("\n" + std::string(t) + "\n") != std::string::npos;
    };
    for (const char *name : { "nvngx.dll", "_nvngx.dll", "nvngx_update.exe" }) {
        std::string link = sys + "/" + name, want;
        struct stat st;
        if (!drv.empty() && !stat((drv + "/" + name).c_str(), &st) && S_ISREG(st.st_mode)) want = drv + "/" + name;
        if (lstat(link.c_str(), &st)) {
            if (errno == ENOENT && !want.empty()) {
                if (!symlink(want.c_str(), link.c_str()) || errno == EEXIST) now += want + "\n";
                else tt_log("nvngx: cannot link %s: %s\n", link.c_str(), strerror(errno));
            }
            continue;
        }
        if (!S_ISLNK(st.st_mode)) continue;   /* a copy the user or a program put there */
        char cur[4096];
        ssize_t l = readlink(link.c_str(), cur, sizeof cur - 1);
        if (l <= 0) continue;
        cur[l] = 0;
        if (!ours(cur)) continue;   /* somebody else's link */
        if (want == cur) { now += want + "\n"; continue; }
        if (want.empty()) {
            if (stat(cur, &st)) unlink(link.c_str());   /* the driver is gone */
            else now += std::string(cur) + "\n";
            continue;
        }
        static uint64_t link_seq;
        char tmp[4200]; snprintf(tmp, sizeof tmp, "%s.%d-%llu.tmp", link.c_str(), (int)getpid(), (unsigned long long)__atomic_add_fetch(&link_seq, 1, __ATOMIC_RELAXED));
        unlink(tmp);
        if (symlink(want.c_str(), tmp) || rename(tmp, link.c_str())) { int e = errno; unlink(tmp); tt_log("nvngx: cannot update %s: %s\n", link.c_str(), strerror(e)); now += std::string(cur) + "\n"; }
        else now += want + "\n";
    }
    if (now == had) return;
    if (now.empty()) { unlink(rec.c_str()); return; }
    static uint64_t rec_seq;
    char tmp[4200]; snprintf(tmp, sizeof tmp, "%s.%d-%llu.tmp", rec.c_str(), (int)getpid(), (unsigned long long)__atomic_add_fetch(&rec_seq, 1, __ATOMIC_RELAXED));
    if (FILE *f = fopen(tmp, "we")) {
        bool ok = fputs(now.c_str(), f) >= 0;
        if (fclose(f) || !ok || rename(tmp, rec.c_str())) unlink(tmp);
    }
}
static void nvngx_init(void)
{
    if (!tt_prefix) return;
    char sb[PATH_MAX];
    std::string sys = tt_prefix_path(sb, sizeof sb, NULL, "drive_c/windows/system32"), drv = nvidia_wine_dir();
    if (!is_dir(sys)) return;
    nvngx_link(sys, drv);
    if (drv.empty()) return;
    TT_TRACE("nvngx: the NVIDIA driver's DLLs from %s\n", drv.c_str());
    char *v = tt_env_get("NVIDIA_WINE_DLL_DIR");   /* NGX's fallback when the registry has no path */
    if (!v) tt_env_set("NVIDIA_WINE_DLL_DIR", drv.c_str());
    free(v);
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
    nvngx_init();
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
