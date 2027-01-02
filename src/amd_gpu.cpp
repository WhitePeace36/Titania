/*
 * What AMD's driver libraries know about the GPUs and monitors, from the host: Vulkan (names, IDs,
 * memory heaps, PCI address), the amdgpu kernel driver (AMDGPU_INFO_DEV_INFO: ASIC family, compute
 * units, render backends, clocks, memory type and bus width) and the monitors user32 reports, with
 * the HDR state DXGI (DXVK) reports. Shared by amd_ags (src/amd_ags.cpp) and ADL (src/amd_adl.cpp).
 *
 * Also amdxc64.dll, the 64-bit D3D12 driver library on Windows. VKD3D-Proton loads it on AMD GPUs
 * when it runs on winevulkan (Titania's vulkan-1 answers to that name), so that AMD's FidelityFX and
 * Anti-Lag code, which looks for amdxc64.dll and calls AmdExtD3DCreateInterface, finds it:
 *   IAmdExtAntiLagApi  VKD3D-Proton's own implementation on the D3D12 device (VK_AMD_anti_lag)
 *   IAmdExtFfxApi      UpdateFfxApiProvider: with FSR4_UPGRADE=1 (or PROTON_FSR4_UPGRADE=1) AMD's
 *                      amdxcffx64.dll replaces the game's FSR 3.1 with FSR 4 (from the prefix's system32
 *                      or an installed Proton's contrib/, src/proton.cpp), when the D3D12 device runs FSR 4:
 *                      VKD3D-Proton reports D3D12_AGS_EXTENSION_WMMA_FP8 (VK_KHR_cooperative_matrix +
 *                      VK_EXT_shader_float8: RDNA4 on RADV; RDNA3 only with an emulating build). Otherwise
 *                      E_NOINTERFACE, as a driver without FSR 4 answers, and the game keeps its own FSR.
 *   IAmdExtD3DFactory  the driver's factory; its IAmdExtD3DShaderIntrinsics answers E_NOTIMPL to every call
 *                      (VKD3D-Proton implements AGS's intrinsics, not the driver's own).
 * Not the real driver's amdxc64.dll: that one assumes AMD's own ID3D12Device and crashes on VKD3D-Proton's.
 */
#include "amd_gpu.h"
#include "util/nested_suspend.h"
#include "com.h"
#include "display.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/drm_ioctl.h"
#include "util/fnv1a.h"
#include "util/gpu_name.h"
#include "util/guid.h"
#include "util/open_eintr.h"
#include "util/poll_eintr.h"
#include "util/runtime_exe.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/unwind_undo.h"
#include <vulkan/vulkan.h>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <drm/drm.h>
#include <drm/amdgpu_drm.h>
#include <new>
/* older kernel/libdrm uapi headers (Ubuntu 24.04) lack the newest ids: values from the kernel's amdgpu_drm.h */
#ifndef AMDGPU_FAMILY_GC_12_0_0
#define AMDGPU_FAMILY_GC_12_0_0 152
#endif
#ifndef AMDGPU_VRAM_TYPE_HBM3E
#define AMDGPU_VRAM_TYPE_HBM3E 13
#endif
#ifndef AMDGPU_VRAM_TYPE_HBM4
#define AMDGPU_VRAM_TYPE_HBM4 14
#endif
#include <algorithm>
#include <vector>

const char tt_amd_driver_version[] = "99.19.02-230831a-396538C-AMD-Software-Adrenalin-Edition";
const char tt_amd_software_version[] = "99.10.2";

/* a switch in the Windows environment (what the program and its parent set), else the host's */
static bool env_on(const char *n)
{
    char *w = tt_env_get(n);
    bool r = w ? *w && strcmp(w, "0") : false;
    if (!w) { const char *v = getenv(n); r = v && *v && strcmp(v, "0"); }
    free(w);
    return r;
}
static bool amd_hidden(void) { return env_on("PROTON_HIDE_AMD_GPU") || env_on("WINE_HIDE_AMD_GPU"); }

bool tt_amd_gpu_installed(void)
{
    static int state;   /* 0 unknown, 1 yes, -1 no (a benign race: every thread computes the same) */
    int s = __atomic_load_n(&state, __ATOMIC_ACQUIRE);
    if (!s) {
        s = -1;
        if (!amd_hidden()) {
            const char *root = getenv("TITANIA_DRM_ROOT");
            if (!root || !*root) root = "/sys/class/drm";
            if (DIR *d = opendir(root)) {
                while (dirent *e = readdir(d)) {
                    if (strncmp(e->d_name, "card", 4) || !e->d_name[4] || strchr(e->d_name, '-')) continue;
                    std::string dev_dir = std::string(root) + "/" + e->d_name + "/device";
                    FILE *f = fopen((dev_dir + "/vendor").c_str(), "re");
                    if (!f) continue;
                    unsigned v = 0; if (fscanf(f, "%x", &v) != 1) v = 0;
                    fclose(f);
                    /* Require an accessible DRM/render node (matches display.cpp & Vulkan in bwrap sandboxes). */
                    if (v == 0x1002 && tt_drm_card_reachable(e->d_name, dev_dir, 0x1002)) { s = 1; break; }
                }
                closedir(d);
            }
        }
        __atomic_store_n(&state, s, __ATOMIC_RELEASE);
    }
    return s > 0;
}

void tt_gpu_sysfs(const tt_gpu &g, char *out, size_t n)
{
    if (!g.pci) { if (n) *out = 0; return; }
    snprintf(out, n, "/sys/bus/pci/devices/%04x:%02x:%02x.%x", g.domain, g.bus, g.dev, g.func);
}
long long tt_gpu_sysfs_int(const tt_gpu &g, const char *rel, long long fallback)
{
    char p[512]; tt_gpu_sysfs(g, p, sizeof p);
    if (!*p) return fallback;
    size_t l = strlen(p); snprintf(p + l, sizeof p - l, "/%s", rel);
    FILE *f = fopen(p, "re");
    if (!f) return fallback;
    long long v;
    if (fscanf(f, "%lli", &v) != 1) v = fallback;
    fclose(f);
    return v;
}

/* the name of the kernel driver behind a DRM node ("amdgpu", "radeon", ...) */
static bool drm_driver_is(int fd, const char *want)
{
    char name[32] = "";
    drm_version v;
    memset(&v, 0, sizeof v);
    v.name = name; v.name_len = sizeof name - 1;
    if (tt_drm_ioctl(fd, DRM_IOCTL_VERSION, &v)) return false;
    name[v.name_len < sizeof name ? v.name_len : sizeof name - 1] = 0;
    return !strcmp(name, want);
}

/* ---- amdgpu: AMDGPU_INFO_DEV_INFO on the GPU's render node */
static int asic_family(uint32_t family, uint32_t erev)
{
    switch (family) {
    case AMDGPU_FAMILY_SI: return TT_ASIC_GCN1;                  /* Tahiti, Pitcairn, Verde, Oland, Hainan */
    case AMDGPU_FAMILY_CI: case AMDGPU_FAMILY_KV: return TT_ASIC_GCN2;   /* Bonaire, Hawaii; Kaveri (AGS: GCN2) */
    case AMDGPU_FAMILY_CZ: return TT_ASIC_GCN2;                  /* AGS counts Carrizo as GCN2 */
    case AMDGPU_FAMILY_VI: return erev >= 0x50 ? TT_ASIC_GCN4 : TT_ASIC_GCN3;   /* Polaris from 0x50; Tonga, Fiji below */
    case AMDGPU_FAMILY_AI: case AMDGPU_FAMILY_RV: return TT_ASIC_VEGA;
    case AMDGPU_FAMILY_NV: return erev >= 0x28 ? TT_ASIC_RDNA2 : TT_ASIC_RDNA;   /* Navi 2x from 0x28 */
    case AMDGPU_FAMILY_VGH: case AMDGPU_FAMILY_YC: case AMDGPU_FAMILY_GC_10_3_6: case AMDGPU_FAMILY_GC_10_3_7: return TT_ASIC_RDNA2;
    case AMDGPU_FAMILY_GC_11_0_0: case AMDGPU_FAMILY_GC_11_0_1: case AMDGPU_FAMILY_GC_11_5_0: case 154: return TT_ASIC_RDNA3;
    case AMDGPU_FAMILY_GC_12_0_0: return TT_ASIC_RDNA4;
    }
    if (family > AMDGPU_FAMILY_GC_12_0_0) return TT_ASIC_RDNA4;   /* newer than this table: the newest we know */
    if (family && family < AMDGPU_FAMILY_SI) return TT_ASIC_PREGCN;
    return TT_ASIC_UNKNOWN;
}
static void amdgpu_info(tt_gpu &g)
{
    char dir[512]; tt_gpu_sysfs(g, dir, sizeof dir);
    if (!*dir) return;
    strncat(dir, "/drm", sizeof dir - strlen(dir) - 1);
    DIR *d = opendir(dir);
    if (!d) return;
    char node[300] = "";
    while (dirent *e = readdir(d)) if (!strncmp(e->d_name, "renderD", 7)) { snprintf(node, sizeof node, "/dev/dri/%s", e->d_name); break; }
    closedir(d);
    if (!*node) return;
    int fd = tt_open_eintr(node, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    /* DRM ioctls are numbered per driver: AMDGPU_INFO only on a node amdgpu drives (radeon, a VM's virtual GPU or a
     * passthrough oddity give the same number another meaning) */
    if (!drm_driver_is(fd, "amdgpu")) { close(fd); return; }
    drm_amdgpu_info_device info;
    memset(&info, 0, sizeof info);
    drm_amdgpu_info q;
    memset(&q, 0, sizeof q);
    q.return_pointer = (uint64_t)(uintptr_t)&info;
    q.return_size = sizeof info;
    q.query = AMDGPU_INFO_DEV_INFO;
    int r = tt_drm_ioctl(fd, DRM_IOCTL_AMDGPU_INFO, &q);
    close(fd);
    if (r) return;
    g.amdgpu = true;
    g.asic_family = asic_family(info.family, info.external_rev);
    g.num_cu = (int)info.cu_active_number;
    g.num_wgp = g.asic_family >= TT_ASIC_RDNA ? g.num_cu / 2 : 0;
    g.num_rops = (int)info.num_rb_pipes * 4;   /* 4 colour ROPs per render backend */
    g.core_mhz = (int)((info.max_engine_clock + 500) / 1000);   /* kHz */
    g.mem_mhz = (int)((info.max_memory_clock + 500) / 1000);
    g.vram_bits = (int)info.vram_bit_width;
    /* transfers per memory clock as the kernel reports the clock */
    int per_clock = 0;
    static const char *const names[] = { "Unknown", "GDDR1", "DDR2", "GDDR3", "GDDR4", "GDDR5", "HBM", "DDR3", "DDR4",
                                         "GDDR6", "DDR5", "LPDDR4", "LPDDR5", "HBM3E", "HBM4" };
    g.vram_type = info.vram_type < sizeof names / sizeof *names ? names[info.vram_type] : "Unknown";
    switch (info.vram_type) {
    case AMDGPU_VRAM_TYPE_DDR2: case AMDGPU_VRAM_TYPE_DDR3: case AMDGPU_VRAM_TYPE_DDR4: case AMDGPU_VRAM_TYPE_LPDDR4:
    case AMDGPU_VRAM_TYPE_HBM: case AMDGPU_VRAM_TYPE_HBM3E: case AMDGPU_VRAM_TYPE_HBM4: case AMDGPU_VRAM_TYPE_GDDR3:
        per_clock = 2; break;
    case AMDGPU_VRAM_TYPE_GDDR5: case AMDGPU_VRAM_TYPE_DDR5: case AMDGPU_VRAM_TYPE_LPDDR5: per_clock = 4; break;
    case AMDGPU_VRAM_TYPE_GDDR6: per_clock = 16; break;
    }
    g.mem_bandwidth = (int)((uint64_t)info.max_memory_clock * per_clock * info.vram_bit_width / 8 / 1000);   /* kHz * bytes -> MB/s */
    g.tflops = (float)((double)info.max_engine_clock * 1e3 * g.num_cu * 64 * 2 / 1e12);   /* 64 lanes, FMA = 2 ops */
    if (info.ids_flags & AMDGPU_IDS_FLAGS_FUSION) g.integrated = true;
}

/* ---- Vulkan */
static pthread_mutex_t gpu_lock = PTHREAD_MUTEX_INITIALIZER;
static tt_gpu *gpus;
static int gpu_count = -1;
static int vk_devices = -1;   /* every Vulkan physical device, CPU rasterisers included (tt_vk_device_count); -1: not known */
/* the errors that say there is no driver or no card; any other one (no memory) may pass */
static bool vk_says_none(int r) { return r == VK_ERROR_INCOMPATIBLE_DRIVER || r == VK_ERROR_INITIALIZATION_FAILED; }

static bool has_ext(const std::vector<VkExtensionProperties> &e, const char *name)
{
    for (auto &x : e) if (!strcmp(x.extensionName, name)) return true;
    return false;
}
static void enumerate(std::vector<tt_gpu> &out)
{
    extern void tt_set_driver_exe_name(void);   /* opengl.cpp */
    tt_set_driver_exe_name();
    void *lib = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!lib) lib = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) { vk_devices = 0; return; }
    auto gipa = (PFN_vkGetInstanceProcAddr)dlsym(lib, "vkGetInstanceProcAddr");
    auto enum_inst_ver = gipa ? (PFN_vkEnumerateInstanceVersion)gipa(NULL, "vkEnumerateInstanceVersion") : nullptr;
    uint32_t inst_ver = VK_API_VERSION_1_0;
    if (enum_inst_ver) enum_inst_ver(&inst_ver);
    auto create = gipa ? (PFN_vkCreateInstance)gipa(NULL, "vkCreateInstance") : nullptr;
    VkInstance inst = VK_NULL_HANDLE;
    uint32_t req_ver = inst_ver >= VK_API_VERSION_1_3 ? VK_API_VERSION_1_3 : VK_API_VERSION_1_1;
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "titania-amd", 1, "titania", 1, req_ver };
    VkInstanceCreateInfo ci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    VkResult r = create ? create(&ci, NULL, &inst) : VK_ERROR_INITIALIZATION_FAILED;
    if (r != VK_SUCCESS) {
        if (vk_says_none(r)) vk_devices = 0;
        dlclose(lib);
        return;
    }
#define VKF(n) auto n = (PFN_##n)gipa(inst, #n)
    VKF(vkDestroyInstance); VKF(vkEnumeratePhysicalDevices); VKF(vkGetPhysicalDeviceProperties2);
    VKF(vkGetPhysicalDeviceMemoryProperties); VKF(vkEnumerateDeviceExtensionProperties);
    VKF(vkGetPhysicalDeviceQueueFamilyProperties); VKF(vkGetPhysicalDeviceFeatures2);
#undef VKF
    uint32_t n = 0;
    std::vector<VkPhysicalDevice> pds;
    r = VK_ERROR_UNKNOWN;
    if (vkEnumeratePhysicalDevices && vkGetPhysicalDeviceProperties2 && (r = vkEnumeratePhysicalDevices(inst, &n, NULL)) == VK_SUCCESS) {
        pds.resize(n);
        if ((r = vkEnumeratePhysicalDevices(inst, &n, pds.data())) < 0) n = 0;
        pds.resize(n);
    }
    int usable = 0;
    for (VkPhysicalDevice pd : pds) {
        uint32_t ne = 0;
        vkEnumerateDeviceExtensionProperties(pd, NULL, &ne, NULL);
        std::vector<VkExtensionProperties> exts(ne);
        vkEnumerateDeviceExtensionProperties(pd, NULL, &ne, exts.data());
        exts.resize(ne);
        VkPhysicalDevicePCIBusInfoPropertiesEXT pci = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PCI_BUS_INFO_PROPERTIES_EXT, NULL, 0, 0, 0, 0 };
        VkPhysicalDeviceProperties2 p2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, NULL, {} };
        bool have_pci = has_ext(exts, VK_EXT_PCI_BUS_INFO_EXTENSION_NAME);
        if (have_pci) p2.pNext = &pci;
        vkGetPhysicalDeviceProperties2(pd, &p2);
        const VkPhysicalDeviceProperties &p = p2.properties;
        /* EGP-1: count only devices that meet DXVK's runtime Vulkan 1.3 + graphics + swapchain + core feature requirements */
        if (inst_ver >= VK_API_VERSION_1_3 && p.apiVersion >= VK_API_VERSION_1_3 &&
            has_ext(exts, VK_KHR_SWAPCHAIN_EXTENSION_NAME) &&
            vkGetPhysicalDeviceQueueFamilyProperties && vkGetPhysicalDeviceFeatures2) {
            uint32_t nq = 0;
            vkGetPhysicalDeviceQueueFamilyProperties(pd, &nq, NULL);
            std::vector<VkQueueFamilyProperties> qf(nq);
            if (nq) vkGetPhysicalDeviceQueueFamilyProperties(pd, &nq, qf.data());
            bool has_gfx = false;
            for (const auto &q : qf) if (q.queueCount && (q.queueFlags & VK_QUEUE_GRAPHICS_BIT)) { has_gfx = true; break; }
            if (has_gfx) {
                VkPhysicalDeviceVulkan13Features f13 = {};
                f13.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES;
                VkPhysicalDeviceVulkan12Features f12 = {};
                f12.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES;
                f12.pNext = &f13;
                VkPhysicalDeviceFeatures2 f2 = {};
                f2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2;
                f2.pNext = &f12;
                vkGetPhysicalDeviceFeatures2(pd, &f2);
                if (f13.synchronization2 && f13.dynamicRendering && f13.maintenance4 &&
                    f12.timelineSemaphore && f2.features.robustBufferAccess &&
                    f2.features.independentBlend && f2.features.geometryShader && f2.features.samplerAnisotropy)
                    usable++;
            }
        }
        /* DXGI's adapters: DXVK lists GPUs, not CPU rasterisers or virtual devices */
        if (p.deviceType != VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU && p.deviceType != VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) continue;
        tt_gpu g;
        memset(&g, 0, sizeof g);
        g.vendor = p.vendorID; g.device = p.deviceID;
        snprintf(g.name, sizeof g.name, "%s", p.deviceName);
        g.integrated = p.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
        VkPhysicalDeviceMemoryProperties mp;
        vkGetPhysicalDeviceMemoryProperties(pd, &mp);
        for (uint32_t i = 0; i < mp.memoryHeapCount; i++) {
            uint64_t s = mp.memoryHeaps[i].size;
            if (mp.memoryHeaps[i].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) g.local_bytes = std::max(g.local_bytes, s);
            else g.shared_bytes = std::max(g.shared_bytes, s);
        }
        g.vram_type = "Unknown";
        if (have_pci) {
            g.pci = true; g.domain = pci.pciDomain; g.bus = pci.pciBus; g.dev = pci.pciDevice; g.func = pci.pciFunction;
            g.revision = (uint32_t)tt_gpu_sysfs_int(g, "revision", 0);
            g.subsys = (uint32_t)(tt_gpu_sysfs_int(g, "subsystem_device", 0) << 16 | tt_gpu_sysfs_int(g, "subsystem_vendor", 0));
        }
        if (g.vendor == 0x1002) amdgpu_info(g);
        out.push_back(g);
    }
    if (r >= 0 || vk_says_none(r)) vk_devices = usable;
    vkDestroyInstance(inst, NULL);
    dlclose(lib);
    /* DXVK's adapter order: discrete GPUs before integrated ones unless an explicit GPU preference overrides it */
    tt_gpu_pref pref = tt_gpu_preference_get();
    if (pref.mode == TT_GPU_PREF_MINIMUM_POWER) {
        std::stable_sort(out.begin(), out.end(), [](const tt_gpu &a, const tt_gpu &b) { return a.integrated && !b.integrated; });
    } else if (pref.mode == TT_GPU_PREF_PCI_BDF) {
        std::stable_sort(out.begin(), out.end(), [&pref](const tt_gpu &a, const tt_gpu &b) {
            bool am = a.pci && a.domain == pref.domain && a.bus == pref.bus && a.dev == pref.dev && a.func == pref.func;
            bool bm = b.pci && b.domain == pref.domain && b.bus == pref.bus && b.dev == pref.dev && b.func == pref.func;
            return am && !bm;
        });
    } else if (pref.mode == TT_GPU_PREF_VEN_DEV) {
        std::stable_sort(out.begin(), out.end(), [&pref](const tt_gpu &a, const tt_gpu &b) {
            bool am = a.vendor == pref.ven && a.device == pref.dev_id;
            bool bm = b.vendor == pref.ven && b.device == pref.dev_id;
            return am && !bm;
        });
    } else {
        std::stable_sort(out.begin(), out.end(), [](const tt_gpu &a, const tt_gpu &b) { return !a.integrated && b.integrated; });
    }
}

int tt_gpu_list(const tt_gpu **out)
{
    tt::ScopedLock l(gpu_lock);
    if (gpu_count < 0) {
        std::vector<tt_gpu> v;
        enumerate(v);
        gpus = (tt_gpu *)calloc(v.size() + 1, sizeof *gpus);
        if (!gpus) { *out = nullptr; return 0; }   /* out of memory: no GPUs now, enumerate again on the next call */
        if (!v.empty()) memcpy(gpus, v.data(), v.size() * sizeof *gpus);
        gpu_count = (int)v.size();
        for (auto &g : v)
            TT_TRACE("amd: GPU %04x:%04x \"%s\" %s, %llu MiB, family %d, %d CUs, %d/%d MHz\n", g.vendor, g.device, g.name,
                     g.integrated ? "integrated" : "discrete", (unsigned long long)(g.local_bytes >> 20), g.asic_family, g.num_cu, g.core_mhz, g.mem_mhz);
    }
    *out = gpus;
    return gpu_count;
}
int tt_vk_device_count(void)
{
    const tt_gpu *g;
    tt_gpu_list(&g);
    return vk_devices;
}
static int vk_present = -1;   /* tt_vk_has_device: 0 no, 1 yes or unknown */
/* A yes counts for all processes of the prefix until the next boot: an empty file in its runtime directory (all that --sandbox lets a program
 * write there), for each architecture and choice of drivers. Never a no: a driver may be installed at any time. */
static std::string vk_yes_file(void)
{
    extern char **environ;
    const char *dir = tt_prefix_run_dir();
    if (!dir || !*dir) return {};
    uint64_t h = TT_FNV1A_64_OFFSET;
    for (char **e = environ; e && *e; e++)
        if (!strncmp(*e, "VK_", 3) || !strncmp(*e, "LD_", 3) || !strncmp(*e, "XDG_DATA_", 9)) h = tt_fnv1a_64_update(h, *e, strlen(*e) + 1);
    char suffix[40];
    snprintf(suffix, sizeof suffix, "/vulkan%d-%016llx", TT_64 ? 64 : 32, (unsigned long long)h);
    return std::string(dir) + suffix;
}
bool tt_vk_seen_device(void)
{
    if (__atomic_load_n(&vk_present, __ATOMIC_ACQUIRE) < 0) {
        std::string p = vk_yes_file();
        struct stat st;
        if (!p.empty() && !lstat(p.c_str(), &st) && S_ISREG(st.st_mode))
            __atomic_store_n(&vk_present, 1, __ATOMIC_RELEASE);
    }
    return __atomic_load_n(&vk_present, __ATOMIC_ACQUIRE) > 0;
}
void tt_vk_failed(int r)
{
    if (vk_says_none(r)) {
        std::string p = vk_yes_file();
        if (!p.empty()) unlink(p.c_str());
    }
}
/* Asked in another process (titania --vk-devices, src/process.cpp): the caller holds the loader lock (src/proton.cpp's
 * DLL search), and a Vulkan instance there hung with Mesa's device-select layer, which connects to the Wayland display.
 * The child has a WAYLAND_DISPLAY with no socket (unset would be wayland-0 in XDG_RUNTIME_DIR, review 246 M2), no
 * WAYLAND_SOCKET and NODEVICE_SELECT=1; it only counts. Unknown (no answer within 10 s, no
 * child): true, as without the check. */
bool tt_vk_has_device(void)
{
    if (tt_vk_seen_device()) return true;
    int c = __atomic_load_n(&vk_present, __ATOMIC_ACQUIRE);
    if (c >= 0) return c;
    extern char **environ;
    std::vector<char *> env;
    for (char **e = environ; e && *e; e++)
        if (strncmp(*e, "WAYLAND_DISPLAY=", 16) && strncmp(*e, "WAYLAND_SOCKET=", 15) &&
            strncmp(*e, "NODEVICE_SELECT=", 16) && strncmp(*e, "LD_PRELOAD=", 11)) env.push_back(*e);
    char nods[] = "NODEVICE_SELECT=1", nowl[] = "WAYLAND_DISPLAY=titania-none";
    env.push_back(nods); env.push_back(nowl); env.push_back(nullptr);
    char a0[] = "titania", a1[] = "--vk-devices";
    char *argv[] = { a0, a1, nullptr };
    int fd[2];
    c = 1;
    if (!pipe2(fd, O_CLOEXEC)) {
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_adddup2(&fa, fd[1], 1);
        pid_t pid;
        if (!posix_spawn(&pid, tt_runtime_binary_path(), &fa, nullptr, argv, env.data())) {
            close(fd[1]); fd[1] = -1;
            char buf[32] = {};
            size_t n = 0;
            bool eof = false;
            struct timespec dl; clock_gettime(CLOCK_MONOTONIC, &dl);
            dl.tv_sec += 10;
            while (n < sizeof buf - 1) {
                struct timespec now; clock_gettime(CLOCK_MONOTONIC, &now);
                int64_t rem = (int64_t)(dl.tv_sec - now.tv_sec) * 1000 + (dl.tv_nsec - now.tv_nsec) / 1000000;
                if (rem <= 0) break;
                tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend();
                int pr = tt_poll_fd_eintr(fd[0], POLLIN, (int)rem);
                __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
                if (pr <= 0) break;
                ssize_t r;
                tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend();
                do { r = read(fd[0], buf + n, sizeof buf - 1 - n); } while (r < 0 && errno == EINTR);
                __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
                if (r <= 0) { eof = true; break; }
                n += (size_t)r;
            }
            if (!eof) kill(pid, SIGKILL);   /* our own child, hung (or more output than a number) */
            tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend();
            while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}   /* ECHILD when a SIGCHLD handler reaped it: the output decides */
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
            if (eof && n && buf[0] >= '0' && buf[0] <= '9') {
                c = atoi(buf) > 0;
                std::string p = c ? vk_yes_file() : std::string();
                int f = !p.empty() ? tt_open_eintr(p.c_str(), O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600) : -1;
                if (f >= 0) {
                    struct stat st;
                    (void)(fstat(f, &st) == 0 && S_ISREG(st.st_mode));
                    close(f);
                }
            }
            TT_TRACE("d7vk: titania --vk-devices said \"%.*s\"%s\n", (int)strcspn(buf, "\n"), buf, eof ? "" : " (no answer in 10 s)");
        }
        posix_spawn_file_actions_destroy(&fa);
        close(fd[0]);
        if (fd[1] >= 0) close(fd[1]);
    }
    TT_TRACE("d7vk: Vulkan device %s\n", c ? "present (or unknown)" : "absent");
    __atomic_store_n(&vk_present, c, __ATOMIC_RELEASE);
    return c;
}
bool tt_gpu_is_amd(const tt_gpu &g) { return g.vendor == 0x1002 && !amd_hidden(); }
int tt_gpu_amd_count(void)
{
    const tt_gpu *g; int n = tt_gpu_list(&g), c = 0;
    for (int i = 0; i < n; i++) c += tt_gpu_is_amd(g[i]);
    return c;
}

/* ---- native DLLs */
void *tt_amd_native_proc(const char *dll, const char *fn)
{
    DWORD err;
    tt_module *m = tt_load_library(dll, &err);
    if (!m) return nullptr;
    tt_process_attach_module(m);   /* DllMain of DXVK / VKD3D-Proton */
    if (m->init_failed) { tt_free_library((HMODULE)m->base); return nullptr; }
    return tt_get_proc_address(m, fn, 0);
}

/* ---- monitors */
RECT tt_user_monitor_rect(int i);   /* user32.cpp */
using namespace amd_ifaces;
typedef HRESULT (WINAPI *create_factory1_t)(const GUID &, void **);

/* the EDID's display range limits (descriptor 0xFD): the vertical rates, false without one */
static bool edid_vrange(const tt_display_mon &mon, float *lo, float *hi)
{
    if (!mon.edid_ok || mon.edid_len < 128) return false;
    for (int o = 54; o <= 108; o += 18) {
        const uint8_t *d = mon.edid + o;
        if (d[0] || d[1] || d[2] || d[3] != 0xFD) continue;
        int min = d[5] + (d[4] & 1 ? 255 : 0), max = d[6] + (d[4] & 2 ? 255 : 0);   /* EDID 1.4 rate offsets */
        if (!min || max < min) return false;
        *lo = (float)min; *hi = (float)max;
        return true;
    }
    return false;
}
/* the DRM connector's vrr_capable property (the kernel's answer from the EDID and the link): 1, 0, -1 unknown */
static int drm_vrr_capable(const char *connector)
{
    const char *dash = strchr(connector, '-');
    if (!*connector || !dash || dash - connector > 16) return -1;
    char p[160];
    snprintf(p, sizeof p, "/sys/class/drm/%s/connector_id", connector);
    FILE *f = fopen(p, "re");
    if (!f) return -1;
    unsigned id = 0;
    if (fscanf(f, "%u", &id) != 1) id = 0;
    fclose(f);
    if (!id) return -1;
    snprintf(p, sizeof p, "/dev/dri/%.*s", (int)(dash - connector), connector);
    int fd = tt_open_eintr(p, O_RDONLY | O_CLOEXEC);   /* property reads need no DRM master */
    if (fd < 0) return -1;
    int r = -1;
    uint32_t ids[64]; uint64_t vals[64];
    drm_mode_obj_get_properties q;
    memset(&q, 0, sizeof q);
    q.obj_id = id; q.obj_type = DRM_MODE_OBJECT_CONNECTOR;
    q.props_ptr = (uint64_t)(uintptr_t)ids; q.prop_values_ptr = (uint64_t)(uintptr_t)vals; q.count_props = 64;
    if (!tt_drm_ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &q))
        for (uint32_t i = 0; i < q.count_props && i < 64 && r < 0; i++) {
            drm_mode_get_property gp;
            memset(&gp, 0, sizeof gp);
            gp.prop_id = ids[i];
            if (!tt_drm_ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, &gp) && !strncmp(gp.name, "vrr_capable", sizeof gp.name)) r = vals[i] ? 1 : 0;
        }
    close(fd);
    return r;
}

static void amd_com_release_undo(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }

using tt::StackGuid;

int tt_gpu_displays(tt_gpu_display *out, int max, bool with_dxgi)
{
    int n = 0;
    for (int i = 0; i < tt_wl_monitor_count() && n < max; i++) {
        tt_monitor *m = tt_wl_monitor(i);
        if (!m) continue;
        tt_gpu_display &d = out[n++];
        memset(&d, 0, sizeof d);
        tt_display_mon mon;
        tt_display_monitor(i, &mon);
        snprintf(d.name, sizeof d.name, "%s", mon.name[0] ? mon.name : mon.hwid);
        for (int k = 0; k < 31 && m->device[k]; k++) d.gdi[k] = (char)m->device[k];
        d.primary = m->primary;
        RECT r = tt_user_monitor_rect(i);
        d.x = r.left; d.y = r.top; d.w = r.right - r.left; d.h = r.bottom - r.top;
        d.max_w = std::max(m->native_w, mon.pref_w); d.max_h = std::max(m->native_h, mon.pref_h);
        d.hz = d.max_hz = m->refresh_mhz / 1000.0f;
        d.mfg = mon.mfg_raw; d.product = mon.product;
        if (mon.edid_ok && mon.edid_len >= 16) d.serial = (uint32_t)mon.edid[12] | mon.edid[13] << 8 | mon.edid[14] << 16 | (uint32_t)mon.edid[15] << 24;
        /* Wayland wp-color-management-v1 / EDID CTA-861 / TITANIA_HDR baseline (overridden by DXGI below when active) */
        tt_display_hdr_info hi;
        tt_display_monitor_hdr(i, &hi);
        d.hdr10 = hi.hdr_enabled;
        d.red[0] = hi.red[0]; d.red[1] = hi.red[1];
        d.green[0] = hi.green[0]; d.green[1] = hi.green[1];
        d.blue[0] = hi.blue[0]; d.blue[1] = hi.blue[1];
        d.white[0] = hi.white[0]; d.white[1] = hi.white[1];
        d.min_lum = hi.min_lum; d.max_lum = hi.max_lum; d.max_full_frame_lum = hi.max_full_frame_lum;
        /* variable refresh: DRM connector vrr_capable (display.cpp respects TITANIA_DRM_ROOT too) + EDID range */
        d.vrr = mon.vrr_capable || (drm_vrr_capable(mon.connector) > 0);
        if (mon.vrr_max_hz > 0.0f) { d.vrr_min_hz = mon.vrr_min_hz; d.vrr_max_hz = mon.vrr_max_hz; }
        else if (!edid_vrange(mon, &d.vrr_min_hz, &d.vrr_max_hz)) d.vrr_min_hz = d.vrr_max_hz = d.max_hz;
    }
    if (!with_dxgi || !n) return n;
    auto cf = (create_factory1_t)tt_amd_native_proc("dxgi.dll", "CreateDXGIFactory1");
    if (!cf) return n;
    struct DxgiDispStage {
        GUID iid;
        IDXGIFactory1 *f;
        IDXGIAdapter1 *a;
        tt::IUnknown *o;
        IDXGIOutput6 *o6;
        DXGI_OUTPUT_DESC1 desc;
    };
    auto *st = (DxgiDispStage *)tt_heap_alloc(sizeof(DxgiDispStage), true);
    if (!st) return n;
    tt::UnwindUndo st_undo(st, tt_heap_free);
    st->iid = IID_IDXGIFactory1_amd;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = cf(st->iid, (void **)&st->f); }
    IDXGIFactory1 *f = st->f;
    if (hr < 0 || !f) { st_undo.end(); tt_heap_free(st); return n; }
    tt::UnwindUndo f_undo(f, amd_com_release_undo);
    if (tt_probe_com_slots(f, { 12 }, false)) {
        for (UINT ai = 0;; ai++) {
            st->a = nullptr;
            { tt::AppCall app; hr = f->EnumAdapters1(ai, &st->a); }
            IDXGIAdapter1 *a = st->a;
            if (hr < 0 || !a) break;
            tt::UnwindUndo a_undo(a, amd_com_release_undo);
            if (tt_probe_com_slots(a, { 7 }, false)) {
                for (UINT oi = 0;; oi++) {
                    st->o = nullptr;
                    { tt::AppCall app; hr = a->EnumOutputs(oi, &st->o); }
                    tt::IUnknown *o = st->o;
                    if (hr < 0 || !o) break;
                    tt::UnwindUndo o_undo(o, amd_com_release_undo);
                    if (tt_probe_com_slots(o, { 0 }, false)) {
                        st->iid = IID_IDXGIOutput6_amd;
                        st->o6 = nullptr;
                        { tt::AppCall app; hr = o->QueryInterface(st->iid, (void **)&st->o6); }
                        IDXGIOutput6 *o6 = st->o6;
                        if (hr >= 0 && o6) {
                            tt::UnwindUndo o6_undo(o6, amd_com_release_undo);
                            memset(&st->desc, 0, sizeof st->desc);
                            HRESULT dhr = E_FAIL;
                            if (tt_probe_com_slots(o6, { 27 }, false)) { tt::AppCall app; dhr = o6->GetDesc1(&st->desc); }
                            if (dhr >= 0) {
                                const DXGI_OUTPUT_DESC1 &desc = st->desc;
                                char dev[32] = "";
                                for (int k = 0; k < 31 && desc.DeviceName[k]; k++) dev[k] = (char)desc.DeviceName[k];
                                for (int k = 0; k < n; k++) {
                                    if (strcasecmp(out[k].gdi, dev)) continue;
                                    tt_gpu_display &d = out[k];
                                    d.hdr10 = desc.ColorSpace == 12 /* DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020 */;
                                    d.red[0] = desc.RedPrimary[0]; d.red[1] = desc.RedPrimary[1];
                                    d.green[0] = desc.GreenPrimary[0]; d.green[1] = desc.GreenPrimary[1];
                                    d.blue[0] = desc.BluePrimary[0]; d.blue[1] = desc.BluePrimary[1];
                                    d.white[0] = desc.WhitePoint[0]; d.white[1] = desc.WhitePoint[1];
                                    d.min_lum = desc.MinLuminance; d.max_lum = desc.MaxLuminance; d.max_full_frame_lum = desc.MaxFullFrameLuminance;
                                }
                            }
                            o6_undo.end();
                            tt::com_release_safe(o6);
                        }
                    }
                    o_undo.end();
                    tt::com_release_safe(o);
                }
            }
            a_undo.end();
            tt::com_release_safe(a);
        }
    }
    f_undo.end();
    tt::com_release_safe(f);
    st_undo.end();
    tt_heap_free(st);
    return n;
}

bool tt_amd_set_hdr(UINT colour_space, const DXGI_HDR_METADATA_HDR10 &md)
{
    auto cf = (create_factory1_t)tt_amd_native_proc("dxgi.dll", "CreateDXGIFactory1");
    if (!cf) return false;
    struct HdrStage {
        GUID iid;
        tt::IUnknown *f;
        IDXGIVkInteropFactory1 *interop;
        DXGI_HDR_METADATA_HDR10 md;
    };
    auto *st = (HdrStage *)tt_heap_alloc(sizeof(HdrStage), true);
    if (!st) return false;
    tt::UnwindUndo st_undo(st, tt_heap_free);
    st->iid = IID_IDXGIFactory1_amd;
    st->md = md;
    bool ok = false;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = cf(st->iid, (void **)&st->f); }
    tt::IUnknown *f = st->f;
    if (hr >= 0 && f) {
        tt::UnwindUndo f_undo(f, amd_com_release_undo);
        if (tt_probe_com_slots(f, { 0 }, false)) {
            st->iid = IID_IDXGIVkInteropFactory1;
            st->interop = nullptr;
            { tt::AppCall app; hr = f->QueryInterface(st->iid, (void **)&st->interop); }
            IDXGIVkInteropFactory1 *interop = st->interop;
            if (hr >= 0 && interop) {
                tt::UnwindUndo i_undo(interop, amd_com_release_undo);
                if (tt_probe_com_slots(interop, { 5 }, false)) {
                    tt::AppCall app;
                    ok = interop->SetGlobalHDRState(colour_space, &st->md) >= 0;
                }
                i_undo.end();
                tt::com_release_safe(interop);
            }
        }
        f_undo.end();
        tt::com_release_safe(f);
    }
    st_undo.end();
    tt_heap_free(st);
    return ok;
}

/* ---- amdxc64.dll (64-bit only, as AMD ships it) */
#ifdef __x86_64__
TT_GUID(IID_IAmdExtFfxApi, 0xb58d6601, 0x7401, 0x4234, 0x81, 0x80, 0x6f, 0xeb, 0xfc, 0x0e, 0x48, 0x4c);
TT_GUID(IID_IAmdExtAntiLagApi, 0x44085fbe, 0xe839, 0x40c5, 0xbf, 0x38, 0x0e, 0xbc, 0x5a, 0xb4, 0xd0, 0xa6);
TT_GUID(IID_IAmdExtD3DFactory, 0x014937ec, 0x9288, 0x446f, 0xa9, 0xac, 0xd7, 0x5a, 0x8e, 0x3a, 0x98, 0x4f);
TT_GUID(IID_IAmdExtD3DShaderIntrinsics, 0xba019d53, 0xccab, 0x4cbd, 0xb5, 0x6a, 0x72, 0x30, 0xed, 0x43, 0x30, 0xad);

namespace amd_ifaces {
/* AMD's interfaces (amdxc_interfaces.idl): every method returns an HRESULT (bug: the shader-intrinsics methods were
 * declared void, compiled to a bare ret, and the caller read a leftover EAX as success) */
struct IAmdExtFfxApi : tt::IUnknown { virtual HRESULT WINAPI UpdateFfxApiProvider(void *data, UINT size) = 0; };
struct IAmdExtD3DShaderIntrinsics : tt::IUnknown {
    virtual HRESULT WINAPI GetInfo(void *info /* AmdExtD3DShaderIntrinsicsInfo */) = 0;
    virtual HRESULT WINAPI CheckSupport(UINT opcode /* AmdExtD3DShaderIntrinsicsSupport */) = 0;
    virtual HRESULT WINAPI Enable() = 0;
};
struct IAmdExtD3DFactory : tt::IUnknown { virtual HRESULT WINAPI CreateInterface(tt::IUnknown *outer, const GUID &iid, void **out) = 0; };

typedef HRESULT (WINAPI *update_ffx_t)(void *, UINT);
struct FfxApi final : tt::Com<FfxApi, IAmdExtFfxApi> {
    bool wmma_fp8 = false;   /* the D3D12 device runs FSR 4's WMMA FP8 shaders (VKD3D-Proton) */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAmdExtFfxApi }); }
    HRESULT WINAPI UpdateFfxApiProvider(void *data, UINT size) override
    {
        if (!env_on("FSR4_UPGRADE") && !env_on("PROTON_FSR4_UPGRADE")) return E_NOINTERFACE;
        static int once_dev, once_ex, once_missing, once_ok;
        if (!wmma_fp8) {   /* FSR 4 would fail on this device (shader compile failure or crash): the game keeps its FSR */
            if (!once_dev++) tt_log("FSR4_UPGRADE: the D3D12 device has no WMMA FP8 (VKD3D-Proton: VK_KHR_cooperative_matrix + VK_EXT_shader_float8); the game keeps its own FSR\n");
            return E_NOINTERFACE;
        }
        if (!data) return E_INVALIDARG;
        auto fn = (update_ffx_t)tt_amd_native_proc("amdxcffx64.dll", "UpdateFfxApiProvider");
        if (!fn) {
            if (tt_amd_native_proc("amdxcffx64.dll", "UpdateFfxApiProviderEx")) {
                if (!once_ex++) TT_FIXME("FSR4_UPGRADE: this amdxcffx64.dll exports only UpdateFfxApiProviderEx (not supported); the game keeps its own FSR\n");
            } else if (!once_missing++) {
                TT_FIXME("FSR4_UPGRADE: amdxcffx64.dll not found (prefix system32 or an installed Proton's contrib/)\n");
            }
            return E_NOINTERFACE;
        }
        if (!once_ok++) tt_log("amdxc64: FidelityFX upscaler provided by amdxcffx64.dll (FSR 4)\n");
        tt::AppCall app;
        return fn(data, size);
    }
};
/* the driver's own shader intrinsics (AMD's IL extensions, enabled per device): VKD3D-Proton implements AGS's
 * intrinsics, not these, so every opcode is unsupported and Enable fails, as on a driver without them */
struct ShaderIntrinsics final : tt::Com<ShaderIntrinsics, IAmdExtD3DShaderIntrinsics> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAmdExtD3DShaderIntrinsics }); }
    HRESULT WINAPI GetInfo(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI CheckSupport(UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI Enable() override { return E_NOTIMPL; }
};
struct Factory final : IAmdExtD3DFactory {   /* one static object, as the driver's own factory interface */
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g;
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IAmdExtD3DFactory) {
            void *self = this;
            return tt_probe_poke_copy(out, &self, sizeof self) ? S_OK : E_POINTER;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI CreateInterface(tt::IUnknown *, const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g;
        if (!piid || !tt_probe_peek_copy(&g, piid, sizeof g)) return E_POINTER;
        if (g == IID_IAmdExtD3DShaderIntrinsics) {
            auto *s = new (std::nothrow) ShaderIntrinsics();
            if (!s) return E_OUTOFMEMORY;
            void *sp = static_cast<IAmdExtD3DShaderIntrinsics *>(s);
            if (!tt_probe_poke_copy(out, &sp, sizeof sp)) { delete s; return E_POINTER; }
            return S_OK;
        }
        if (g == IID_IUnknown || g == IID_IAmdExtD3DFactory) {
            void *self = this;
            return tt_probe_poke_copy(out, &self, sizeof self) ? S_OK : E_POINTER;
        }
        return E_NOINTERFACE;
    }
};
}
static amd_ifaces::Factory amd_factory;

/* VKD3D-Proton's answer to D3D12_AGS_EXTENSION_WMMA_FP8 for the D3D12 device (false: not VKD3D-Proton, or too old) */
static bool device_wmma_fp8(tt::IUnknown *dev)
{
    if (!tt::com_outer_slot_ok(dev, 0)) return false;
    struct WmmaStage { GUID iid; ID3D12DeviceExt3 *ext; };
    auto *st = (WmmaStage *)tt_heap_alloc(sizeof(WmmaStage), true);
    if (!st) return false;
    st->iid = IID_ID3D12DeviceExt3;
    HRESULT hr = E_FAIL;
    {
        tt::UnwindUndo st_undo(st, tt_heap_free);
        tt::AppCall app;
        hr = dev->QueryInterface(st->iid, (void **)&st->ext);
    }
    ID3D12DeviceExt3 *ext = st->ext;
    tt_heap_free(st);
    if (hr < 0 || !ext) return false;
    tt::UnwindUndo ext_undo(ext, amd_com_release_undo);
    bool r = false;
    if (tt::com_outer_slot_ok(ext, 16)) {
        tt::AppCall app;
        r = ext->SupportsAGSExtension(TT_D3D12_AGS_EXTENSION_WMMA_FP8) != 0;
    }
    ext_undo.end();
    tt::com_release_safe(ext);
    return r;
}

static CDECL HRESULT tt_AmdExtD3DCreateInterface(tt::IUnknown *outer, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_POINTER;
    GUID g;
    if (!iid || !tt_peek_copy(&g, iid, sizeof g)) return E_POINTER;
    if (g == IID_IAmdExtFfxApi) {
        const bool wmma_fp8 = device_wmma_fp8(outer);
        auto *f = new (std::nothrow) amd_ifaces::FfxApi();
        if (!f) return E_OUTOFMEMORY;
        f->wmma_fp8 = wmma_fp8;
        void *p = static_cast<amd_ifaces::IAmdExtFfxApi *>(f);
        if (!tt_mem_writable(out, sizeof(*out)) || !tt_poke_copy(out, &p, sizeof(p))) {
            f->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    if (g == IID_IAmdExtAntiLagApi) {
        if (!outer) return E_INVALIDARG;
        if (!tt::com_outer_slot_ok(outer, 0)) return E_FAIL;
        if (StackGuid sg(g); sg) { tt::AppCall app; return outer->QueryInterface(sg, out); }   /* VKD3D-Proton's device */
        return E_OUTOFMEMORY;
    }
    if (g == IID_IAmdExtD3DFactory) {
        void *fp = static_cast<amd_ifaces::IAmdExtD3DFactory *>(&amd_factory);
        return tt_poke_copy(out, &fp, sizeof fp) ? S_OK : E_POINTER;
    }
    {
        static pthread_mutex_t unk_mu = PTHREAD_MUTEX_INITIALIZER;
        static GUID seen[16];
        static unsigned nseen = 0;
        bool log_it = true;
        {
            tt::ScopedLock l(unk_mu);
            unsigned lim = nseen < 16u ? nseen : 16u;
            for (unsigned i = 0; i < lim; i++) {
                if (seen[i] == g) { log_it = false; break; }
            }
            if (log_it) seen[nseen++ & 15u] = g;
        }
        if (log_it)
            tt_log("fixme: AmdExtD3DCreateInterface: unknown interface %s\n", tt_guid_format_a(g, false, false).c_str());
    }
    return E_NOINTERFACE;
}
/* the module the driver compiles shaders with; there is none: the program's own, as Proton answers */
static WINAPI HMODULE tt_AmdGetDxcModuleHandle(void) { return tt_main_module ? (HMODULE)tt_main_module->base : nullptr; }
/* the D3D12 runtime's entry points into a user-mode driver: no AMD driver runs here */
static WINAPI HRESULT tt_amdxc_OpenAdapter12(void *) { return E_NOTIMPL; }
static WINAPI HRESULT tt_amdxc_unsupported(void) { return E_NOTIMPL; }

TT_EXPORTS("amdxc64", amdxc64, TT_X(AmdExtD3DCreateInterface), TT_X(AmdGetDxcModuleHandle),
           { "OpenAdapter12", (void *)tt_amdxc_OpenAdapter12 }, { "GetSettingsBlobsAll", (void *)tt_amdxc_unsupported },
           { "OpenShimInterface", (void *)tt_amdxc_unsupported })
#endif
