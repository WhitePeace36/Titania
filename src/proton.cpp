/*
 * Proton integration: use the components of an installed Proton (Valve's Proton, Proton
 * Experimental, GE-Proton and other forks) the way Proton does, so Direct3D games work without
 * configuring TITANIA_DLL_PATH:
 *   - DXVK (d3d8/9/10core/11, dxgi), VKD3D-Proton (d3d12, d3d12core), dxvk-nvapi (nvapi, nvofapi),
 *     d7vk (ddraw) are taken from <proton>/files/lib/wine/<component>/<arch>-windows;
 *   - Proton's Wine PE DLLs (<proton>/files/lib/wine/<arch>-windows, lib/vkd3d) back the vetted
 *     fallback list of loader.cpp (gdiplus, mlang, rtworkq, libvkd3d*: OS components, never a redistributable's DLL); never wined3d;
 *   - its metric-compatible Windows fonts (arial.ttf, times.ttf, ...) are linked into C:\windows\Fonts.
 * Search order for Proton: TITANIA_PROTON (a Proton directory), then Steam's compatibilitytools.d and
 * steamapps/common/Proton* (the most recently updated one wins). TITANIA_PROTON=0 disables the
 * integration.
 *
 * Titania ships its own pinned DXVK (patched, packaging/deps.sh) and VKD3D-Proton under
 * <libdir>/titania/{dxvk,vkd3d-proton} (from the build tree: deps/ at the repository root). They
 * come first; an installed Proton's copies are the last fallback, for DLLs Titania does not ship
 * (dxvk-nvapi, d7vk) or when it was installed without them. The order for these DLLs: next to
 * the program, SetDllDirectory/AddDllDirectory, TITANIA_DLL_PATH, Titania's own, Proton's.
 * TITANIA_BUNDLED=0 skips Titania's own copies (the test runner sets it).
 *
 * Proton's switches that apply to Titania (same names, same meaning):
 *   PROTON_USE_WINED3D / PROTON_USE_WINED3D11   ignored: Titania never uses wined3d (logged once)
 *   PROTON_NO_D3D11, PROTON_NO_D3D10             do not provide them (games fall back)
 *   PROTON_NO_D8VK, PROTON_NO_D7VK               ignored for the same reason: d3d8 stays on DXVK, ddraw on d7vk
 *   PROTON_DISABLE_NVAPI, PROTON_FORCE_NVAPI     dxvk-nvapi (default: on NVIDIA GPUs) + DXVK_ENABLE_NVAPI
 *   PROTON_HIDE_NVIDIA_GPU / _AMD_ / _INTEL_GPU  DXVK reports another vendor (dxgi.hide*Gpu)
 *   PROTON_FORCE_LARGE_ADDRESS_AWARE             4 GiB address space for every 32-bit program
 *   PROTON_HEAP_ZERO_MEMORY                      HeapAlloc always returns zeroed memory
 *   PROTON_CPU_TOPOLOGY=N[:c0,c1,...]            the program sees N CPUs (those, or the first N)
 */
#include "titania.h"
#include <dirent.h>
#include <sched.h>
#include <unistd.h>
#include <sys/stat.h>
#include <string>
#include <vector>

static std::string proton_root;
static bool proton_inited;
static std::string bundled_dxvk, bundled_vkd3d;   /* Titania's own DXVK / VKD3D-Proton for this architecture */
bool tt_proton_heap_zero, tt_proton_force_laa;

static bool env_on(const char *n) { const char *v = getenv(n); return v && *v && strcmp(v, "0"); }
static bool is_dir(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISDIR(st.st_mode); }
static time_t mtime(const std::string &p) { struct stat st; return stat(p.c_str(), &st) ? 0 : st.st_mtime; }
/* the directory holding lib/wine (Proton 5+: files/, older: dist/) */
static std::string files_dir(const std::string &root)
{
    for (const char *sub : { "/files", "/dist", "" }) {
        std::string f = root + sub;
        if (is_dir(f + "/lib/wine/dxvk") || is_dir(f + "/lib64/wine/dxvk") || is_dir(f + "/lib/wine/vkd3d-proton")) return f;
    }
    return "";
}
static void scan(const std::string &dir, const char *prefix, std::string &best, time_t &best_t)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return;
    while (dirent *e = readdir(d)) {
        if (e->d_name[0] == '.' || (prefix && strncmp(e->d_name, prefix, strlen(prefix)))) continue;
        std::string f = files_dir(dir + "/" + e->d_name);
        if (f.empty()) continue;
        time_t t = mtime(f + "/lib/wine");
        if (t >= best_t) { best_t = t; best = f; }
    }
    closedir(d);
}
/* <libdir>/titania/<arch>/titania -> <libdir>/titania/dxvk/x64 (installed); build/titania ->
 * deps/dxvk/x64 (build tree, `make deps`) */
static void bundled_init(void)
{
    const char *b = getenv("TITANIA_BUNDLED");
    if (!b || strcmp(b, "0")) {
        char self[4096];
        ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
        if (n <= 0) return;
        self[n] = 0;
        std::string dir(self, strrchr(self, '/') - self);
        for (const char *base : { "/..", "/../deps" }) {
            std::string d = dir + base + "/dxvk/" + (TT_64 ? "x64" : "x32");
            std::string v = dir + base + "/vkd3d-proton/" + (TT_64 ? "x64" : "x86");
            if (bundled_dxvk.empty() && is_dir(d)) bundled_dxvk = d;
            if (bundled_vkd3d.empty() && is_dir(v)) bundled_vkd3d = v;
        }
        if (!bundled_dxvk.empty()) TT_TRACE("bundled DXVK: %s\n", bundled_dxvk.c_str());
        if (!bundled_vkd3d.empty()) TT_TRACE("bundled VKD3D-Proton: %s\n", bundled_vkd3d.c_str());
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
        std::string h = home ? home : "";
        std::string best; time_t best_t = 0;
        for (const std::string &steam : { h + "/.local/share/Steam", h + "/.steam/root", h + "/.steam/steam", h + "/.var/app/com.valvesoftware.Steam/data/Steam" }) {
            scan(steam + "/compatibilitytools.d", NULL, best, best_t);
            scan(steam + "/steamapps/common", "Proton", best, best_t);
        }
        scan("/usr/share/steam/compatibilitytools.d", NULL, best, best_t);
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
    for (int i = 0; i < 8; i++) {
        char p[96]; snprintf(p, sizeof p, "/sys/class/drm/card%d/device/vendor", i);
        FILE *f = fopen(p, "r");
        if (!f) continue;
        unsigned v = 0; if (fscanf(f, "%x", &v) != 1) v = 0;
        fclose(f);
        if (v == 0x10de) return true;
    }
    return false;
}
static bool nvapi_enabled(void) { return !env_on("PROTON_DISABLE_NVAPI") && (env_on("PROTON_FORCE_NVAPI") || nvidia_gpu()); }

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
    if (proton_root.empty() && bundled_dxvk.empty() && bundled_vkd3d.empty()) return 0;
    static const char *const d3d11[] = { "d3d11.dll", "dxgi.dll", NULL };
    static const char *const d3d10[] = { "d3d10core.dll", "d3d10.dll", "d3d10_1.dll", NULL };
    static const char *const d3d9[] = { "d3d9.dll", NULL };
    static const char *const d3d8[] = { "d3d8.dll", NULL };
    static const char *const d3d12[] = { "d3d12.dll", "d3d12core.dll", NULL };
    static const char *const nvapi[] = { "nvapi.dll", "nvapi64.dll", "nvofapi64.dll", NULL };
    static const char *const ddraw[] = { "ddraw.dll", NULL };
    static bool warned;
    if (!warned && (env_on("PROTON_USE_WINED3D") || env_on("PROTON_USE_WINED3D11") || env_on("PROTON_NO_D8VK") || env_on("PROTON_NO_D7VK"))) {
        warned = true;
        tt_log("PROTON_USE_WINED3D/PROTON_NO_D8VK/PROTON_NO_D7VK ignored: Titania uses DXVK, VKD3D-Proton and d7vk, never wined3d\n");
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
    if (proton_root.empty()) return 0;
    if (in_list(fname, nvapi)) {
        if (!nvapi_enabled()) return -1;   /* Proton hides nvapi unless the GPU is NVIDIA (or forced) */
        return pick(exists_ci(comp_dir("nvapi"), fname, out, n));
    }
    if (in_list(fname, ddraw)) return pick(exists_ci(comp_dir("d7vk"), fname, out, n));
    /* AMD's FSR 4 upgrade library, which Proton ships in contrib/ (src/amd_gpu.cpp, FSR4_UPGRADE) */
    if (TT_64 && !strcasecmp(fname, "amdxcffx64.dll")) return pick(exists_ci(proton_root + "/../contrib", fname, out, n));
    return 0;
}
/* loader.cpp: directories with Proton's Wine PE DLLs for the vetted fallback list */
std::vector<std::string> tt_proton_wine_dirs(void)
{
    proton_init();
    std::vector<std::string> r;
    if (proton_root.empty()) return r;
    const char *arch = TT_64 ? "x86_64-windows" : "i386-windows";
    for (const char *lib : { "/lib/wine/", "/lib64/wine/", "/lib/vkd3d/", "/lib64/vkd3d/" }) {
        std::string d = proton_root + lib + arch;
        if (is_dir(d)) r.push_back(d);
    }
    return r;
}
/* gdi_text.cpp: Proton's Windows-named replacement fonts for C:\windows\Fonts */
std::string tt_proton_fonts_dir(void) { proton_init(); return proton_root.empty() ? "" : proton_root + "/share/fonts"; }

/* process start: environment the components expect, and the switches that change the runtime */
void tt_proton_process_init(void)
{
    proton_init();
    tt_proton_heap_zero = env_on("PROTON_HEAP_ZERO_MEMORY");
    tt_proton_force_laa = env_on("PROTON_FORCE_LARGE_ADDRESS_AWARE");
    if (!proton_root.empty() && nvapi_enabled()) {
        char *v = tt_env_get("DXVK_ENABLE_NVAPI");
        if (!v) tt_env_set("DXVK_ENABLE_NVAPI", "1");
        free(v);
    }
    std::string cfg;
    if (env_on("PROTON_HIDE_NVIDIA_GPU")) cfg += "dxgi.hideNvidiaGpu = True;";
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
