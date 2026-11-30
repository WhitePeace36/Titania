/*
 * vulkan-1.dll / winevulkan.dll for PE code (DXVK, VKD3D-Proton, native Vulkan games).
 *
 * - Every command gets a generated ms_abi thunk (build/vk_thunks.c) that forwards to the host
 *   Vulkan loader; struct layouts are identical on x86-64.
 * - VK_KHR_win32_surface is implemented on top of VK_KHR_wayland_surface: the HWND's Vulkan
 *   subsurface is handed to Mesa's WSI, so presentation is zero-copy (no blits, no X11).
 *   Without a compositor, VK_EXT_headless_surface is used (useful for CI and benchmarks).
 * - Linux-only extensions are hidden, VK_KHR_win32_surface is advertised instead, and
 *   currentExtent is reported as the client size like Windows drivers do.
 */
#include "user.h"
#include "xwindow.h"
#include <algorithm>
#include <unistd.h>
#include <vector>
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WAYLAND_KHR
#include <vulkan/vulkan.h>
#include <dlfcn.h>
#include "vulkan32.h"      /* 32-bit: struct conversion declarations */
#include "vk_thunks.inc"
#define VK32_IMPLEMENTATION
#include "vulkan32.h"

static void *libvk;
static PFN_vkGetInstanceProcAddr host_gipa;
static pthread_mutex_t vk_lock = PTHREAD_MUTEX_INITIALIZER;
static VkInstance any_instance;

static bool vk_load(void)
{
    if (host_gipa) return true;
    pthread_mutex_lock(&vk_lock);
    if (!host_gipa) {
        libvk = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
        if (!libvk) libvk = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
        if (libvk) {
            PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)dlsym(libvk, "vkGetInstanceProcAddr");
            for (int i = 0; i < TT_VK_NFUNCS; i++)
                if (tt_vk_funcs[i].level == 0) *tt_vk_funcs[i].real = (void *)gipa(NULL, tt_vk_funcs[i].name);
            tt_real_vkGetInstanceProcAddr = gipa;
            __atomic_store_n(&host_gipa, gipa, __ATOMIC_RELEASE);
        } else tt_log("vulkan: cannot load host libvulkan.so.1: %s\n", dlerror());
    }
    pthread_mutex_unlock(&vk_lock);
    return host_gipa != NULL;
}

static const tt_vk_func *find_func(const char *name)
{
    int lo = 0, hi = TT_VK_NFUNCS - 1;
    static const tt_vk_func *sorted[TT_VK_NFUNCS];
    static int ready;
    if (!ready) {
        for (int i = 0; i < TT_VK_NFUNCS; i++) sorted[i] = &tt_vk_funcs[i];
        for (int i = 1; i < TT_VK_NFUNCS; i++) { const tt_vk_func *k = sorted[i]; int j = i - 1; while (j >= 0 && strcmp(sorted[j]->name, k->name) > 0) { sorted[j + 1] = sorted[j]; j--; } sorted[j + 1] = k; }
        ready = 1;
    }
    while (lo <= hi) { int mid = (lo + hi) / 2, c = strcmp(name, sorted[mid]->name); if (!c) return sorted[mid]; if (c < 0) hi = mid - 1; else lo = mid + 1; }
    return NULL;
}

/* Extensions that make no sense for a Windows application. */
static bool hidden_ext(const char *n)
{
    static const char *const hide[] = {
        "VK_KHR_wayland_surface", "VK_KHR_xlib_surface", "VK_KHR_xcb_surface", "VK_EXT_acquire_xlib_display",
        "VK_EXT_acquire_drm_display", "VK_KHR_external_memory_fd", "VK_KHR_external_semaphore_fd", "VK_KHR_external_fence_fd",
        "VK_EXT_external_memory_dma_buf", "VK_EXT_physical_device_drm", "VK_EXT_queue_family_foreign", "VK_KHR_display",
        "VK_KHR_display_swapchain", "VK_EXT_direct_mode_display", "VK_EXT_display_surface_counter", "VK_EXT_display_control",
        "VK_KHR_get_display_properties2", "VK_EXT_image_drm_format_modifier", "VK_EXT_external_memory_acquire_unmodified", NULL };
    for (int i = 0; hide[i]; i++) if (!strcmp(n, hide[i])) return true;
#ifndef __x86_64__
    /* 32-bit: these extensions pass structures through unions whose active member depends on another
     * field (descriptor data, acceleration structure geometry, indirect execution sets); the layout
     * conversion copies unions verbatim, so they are not offered. DXVK falls back to descriptor sets. */
    static const char *const hide32[] = {
        "VK_EXT_descriptor_heap", "VK_EXT_descriptor_buffer", "VK_ARM_tensors", "VK_EXT_device_generated_commands",
        "VK_NV_cluster_acceleration_structure", "VK_KHR_acceleration_structure", "VK_KHR_ray_tracing_pipeline",
        "VK_KHR_ray_query", "VK_KHR_ray_tracing_maintenance1", "VK_KHR_ray_tracing_position_fetch",
        "VK_NV_ray_tracing_motion_blur", "VK_NV_partitioned_acceleration_structure", "VK_NV_displacement_micromap",
        "VK_EXT_opacity_micromap", "VK_NV_ray_tracing_linear_swept_spheres", NULL };
    for (int i = 0; hide32[i]; i++) if (!strcmp(n, hide32[i])) return true;
#endif
    return false;
}
static bool hidden_func(const char *n)
{
    return strstr(n, "Wayland") || strstr(n, "Xlib") || strstr(n, "Xcb") || strstr(n, "MemoryFd") || strstr(n, "SemaphoreFd") ||
           strstr(n, "FenceFd") || strstr(n, "DrmDisplay") || strstr(n, "XlibDisplay");
}

/* ------------------------------------------------------------------ win32 surface */

typedef struct { VkStructureType sType; const void *pNext; VkFlags flags; void *hinstance; HWND hwnd; } VkWin32SurfaceCreateInfoKHR_;
#define VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR_ ((VkStructureType)1000009000)

static struct { VkSurfaceKHR surface; HWND hwnd; bool wayland, remote; } surfaces[256];
static void surface_map(VkSurfaceKHR s, HWND h, bool wayland, bool remote = false) { pthread_mutex_lock(&vk_lock); for (int i = 0; i < 256; i++) if (!surfaces[i].surface) { surfaces[i].surface = s; surfaces[i].hwnd = h; surfaces[i].wayland = wayland; surfaces[i].remote = remote; break; } pthread_mutex_unlock(&vk_lock); }
/* a surface on another process's window (xwindow.cpp): presented through Titania's own swapchains */
static __attribute__((unused)) bool surface_is_remote(VkSurfaceKHR s) { bool r = false; pthread_mutex_lock(&vk_lock); for (int i = 0; i < 256; i++) if (surfaces[i].surface == s) { r = surfaces[i].remote; break; } pthread_mutex_unlock(&vk_lock); return r; }
static bool surface_is_wayland(VkSurfaceKHR s) { bool r = false; pthread_mutex_lock(&vk_lock); for (int i = 0; i < 256; i++) if (surfaces[i].surface == s) { r = surfaces[i].wayland; break; } pthread_mutex_unlock(&vk_lock); return r; }
static HWND surface_hwnd(VkSurfaceKHR s) { HWND h = NULL; pthread_mutex_lock(&vk_lock); for (int i = 0; i < 256; i++) if (surfaces[i].surface == s) { h = surfaces[i].hwnd; break; } pthread_mutex_unlock(&vk_lock); return h; }
static void surface_unmap(VkSurfaceKHR s) { pthread_mutex_lock(&vk_lock); for (int i = 0; i < 256; i++) if (surfaces[i].surface == s) surfaces[i].surface = 0; pthread_mutex_unlock(&vk_lock); }

static WINAPI VkResult tt_vkCreateWin32SurfaceKHR(VkInstance inst, const VkWin32SurfaceCreateInfoKHR_ *info, const VkAllocationCallbacks *a, VkSurfaceKHR *out)
{
    (void)a;
    tt_window *w = tt_window_get(info->hwnd);
#ifdef __x86_64__
    if (!w && tt_xwin_owner(info->hwnd, NULL)) {   /* another process's window: a headless surface, Titania's swapchains */
        VkHeadlessSurfaceCreateInfoEXT ci = { VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT, NULL, 0 };
        PFN_vkCreateHeadlessSurfaceEXT f = (PFN_vkCreateHeadlessSurfaceEXT)host_gipa(inst, "vkCreateHeadlessSurfaceEXT");
        VkResult r = f ? f(inst, &ci, NULL, out) : VK_ERROR_EXTENSION_NOT_PRESENT;
        if (r == VK_SUCCESS) surface_map(*out, info->hwnd, false, true);
        TT_TRACE("vkCreateWin32SurfaceKHR(hwnd=%p) -> another process's window, result %d\n", info->hwnd, r);
        return r;
    }
#endif
    if (!w) return VK_ERROR_INITIALIZATION_FAILED;
    void *display = NULL;
    void *wls = (w->wl && tt_wl_available()) ? tt_wl_vulkan_surface(w->wl, &display) : NULL;
    VkResult r;
    if (wls) {
        VkWaylandSurfaceCreateInfoKHR ci = { VK_STRUCTURE_TYPE_WAYLAND_SURFACE_CREATE_INFO_KHR, NULL, 0, ((wl_display*)display), ((wl_surface*)wls) };
        PFN_vkCreateWaylandSurfaceKHR f = (PFN_vkCreateWaylandSurfaceKHR)host_gipa(inst, "vkCreateWaylandSurfaceKHR");
        r = f ? f(inst, &ci, NULL, out) : VK_ERROR_EXTENSION_NOT_PRESENT;
    } else {
        VkHeadlessSurfaceCreateInfoEXT ci = { VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT, NULL, 0 };
        PFN_vkCreateHeadlessSurfaceEXT f = (PFN_vkCreateHeadlessSurfaceEXT)host_gipa(inst, "vkCreateHeadlessSurfaceEXT");
        r = f ? f(inst, &ci, NULL, out) : VK_ERROR_EXTENSION_NOT_PRESENT;
    }
    if (r == VK_SUCCESS) surface_map(*out, info->hwnd, wls != NULL);
    TT_TRACE("vkCreateWin32SurfaceKHR(hwnd=%p) -> %s surface, result %d\n", info->hwnd, wls ? "wayland" : "headless", r);
    return r;
}

static WINAPI VkBool32 tt_vkGetPhysicalDeviceWin32PresentationSupportKHR(VkPhysicalDevice pd, uint32_t qf)
{
    if (!tt_wl_available()) return VK_TRUE;
    /* the wl_display is only reachable through a window; any queue that can present to a
     * Wayland surface on this display is fine. Mesa reports graphics queues as capable. */
    extern void *tt_wl_display(void);
    PFN_vkGetPhysicalDeviceWaylandPresentationSupportKHR f = (PFN_vkGetPhysicalDeviceWaylandPresentationSupportKHR)host_gipa(any_instance, "vkGetPhysicalDeviceWaylandPresentationSupportKHR");
    return f ? f(pd, qf, ((wl_display*)tt_wl_display())) : VK_TRUE;
}

/* Mesa's Wayland WSI reports every graphics queue as supporting any wl_surface, then fails
 * vkGetPhysicalDeviceSurfaceCapabilitiesKHR with VK_ERROR_SURFACE_LOST_KHR when it cannot
 * actually present to the compositor (a hardware driver on a compositor without linux-dmabuf,
 * such as Weston's pixman renderer). A Windows driver answers this query truthfully, and apps
 * choose their GPU with it, so fold in the display-level presentation check. */
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceSurfaceSupportKHR(VkPhysicalDevice pd, uint32_t qf, VkSurfaceKHR s, VkBool32 *sup)
{
    VkResult r = tt_real_vkGetPhysicalDeviceSurfaceSupportKHR(pd, qf, s, sup);
    if (r == VK_SUCCESS && *sup && surface_is_wayland(s)) *sup = tt_vkGetPhysicalDeviceWin32PresentationSupportKHR(pd, qf);
    return r;
}

static void fix_extent(VkSurfaceKHR s, VkSurfaceCapabilitiesKHR *c)
{
    if (c->currentExtent.width != 0xFFFFFFFFu) return;
    HWND hwnd = surface_hwnd(s);
    tt_window *w = tt_window_get(hwnd);
    uint32_t cw = 1, ch = 1;
    tt_xwin_info xi;
    if (w) { cw = (uint32_t)(w->client.right - w->client.left); ch = (uint32_t)(w->client.bottom - w->client.top); }
    else if (tt_xwin_query(hwnd, &xi)) { cw = (uint32_t)(xi.client.right - xi.client.left); ch = (uint32_t)(xi.client.bottom - xi.client.top); }
    if (cw < c->minImageExtent.width) cw = c->minImageExtent.width;
    if (ch < c->minImageExtent.height) ch = c->minImageExtent.height;
    if (cw > c->maxImageExtent.width) cw = c->maxImageExtent.width;
    if (ch > c->maxImageExtent.height) ch = c->maxImageExtent.height;
    c->currentExtent.width = cw; c->currentExtent.height = ch;
    /* Windows drivers report the window size as the only valid extent */
    c->minImageExtent = c->maxImageExtent = c->currentExtent;
}
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceSurfaceCapabilitiesKHR(VkPhysicalDevice pd, VkSurfaceKHR s, VkSurfaceCapabilitiesKHR *c)
{
    VkResult r = tt_real_vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, s, c);
    if (r == VK_SUCCESS) fix_extent(s, c);
    return r;
}
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceSurfaceCapabilities2KHR(VkPhysicalDevice pd, const VkPhysicalDeviceSurfaceInfo2KHR *info, VkSurfaceCapabilities2KHR *c)
{
    VkResult r = tt_real_vkGetPhysicalDeviceSurfaceCapabilities2KHR(pd, info, c);
    if (r == VK_SUCCESS) fix_extent(info->surface, &c->surfaceCapabilities);
    return r;
}
static VKT_WINAPI void tt_vk_special_vkDestroySurfaceKHR(VkInstance i, VkSurfaceKHR s, const VkAllocationCallbacks *a)
{
    (void)a; surface_unmap(s);
    tt_real_vkDestroySurfaceKHR(i, s, NULL);
}

/* ------------------------------------------------------------------ debug callbacks (ms_abi -> host) */

typedef VkBool32 (WINAPI *ms_utils_cb)(VkDebugUtilsMessageSeverityFlagBitsEXT, VkDebugUtilsMessageTypeFlagsEXT, const VkDebugUtilsMessengerCallbackDataEXT *, void *);
typedef VkBool32 (WINAPI *ms_report_cb)(VkDebugReportFlagsEXT, VkDebugReportObjectTypeEXT, uint64_t, size_t, int32_t, const char *, const char *, void *);
typedef struct { void *cb; void *user; } cb_wrap;

static VkBool32 VKAPI_PTR utils_tramp(VkDebugUtilsMessageSeverityFlagBitsEXT s, VkDebugUtilsMessageTypeFlagsEXT t, const VkDebugUtilsMessengerCallbackDataEXT *d, void *u)
{
    cb_wrap *w = ((cb_wrap*)u); tt_ensure_thread();
#ifndef __x86_64__   /* the callback data (object names with 64-bit handles) in the Windows layout */
    vk32_arena ar; vk32_arena_init(&ar);
    const VkDebugUtilsMessengerCallbackDataEXT *wd = (const VkDebugUtilsMessengerCallbackDataEXT *)vk32_to_win(&ar, VK32_S_VkDebugUtilsMessengerCallbackDataEXT, d, 1);
    VkBool32 r = ((ms_utils_cb)w->cb)(s, t, wd, w->user);
    vk32_arena_free(&ar);
    return r;
#else
    return ((ms_utils_cb)w->cb)(s, t, d, w->user);
#endif
}
static VkBool32 VKAPI_PTR report_tramp(VkDebugReportFlagsEXT f, VkDebugReportObjectTypeEXT ot, uint64_t o, size_t l, int32_t c, const char *p, const char *m, void *u)
{
    cb_wrap *w = ((cb_wrap*)u); tt_ensure_thread();
    return ((ms_report_cb)w->cb)(f, ot, o, l, c, p, m, w->user);
}
static VKT_WINAPI VkResult tt_vk_special_vkCreateDebugUtilsMessengerEXT(VkInstance i, const VkDebugUtilsMessengerCreateInfoEXT *ci, const VkAllocationCallbacks *a, VkDebugUtilsMessengerEXT *out)
{
    (void)a;
    VkDebugUtilsMessengerCreateInfoEXT c = *ci;
    cb_wrap *w = ((cb_wrap*)malloc(sizeof *w)); w->cb = (void *)ci->pfnUserCallback; w->user = ci->pUserData;
    c.pfnUserCallback = utils_tramp; c.pUserData = w;
    return tt_real_vkCreateDebugUtilsMessengerEXT(i, &c, NULL, out);
}
static VKT_WINAPI void tt_vk_special_vkDestroyDebugUtilsMessengerEXT(VkInstance i, VkDebugUtilsMessengerEXT m, const VkAllocationCallbacks *a) { (void)a; tt_real_vkDestroyDebugUtilsMessengerEXT(i, m, NULL); }
static VKT_WINAPI VkResult tt_vk_special_vkCreateDebugReportCallbackEXT(VkInstance i, const VkDebugReportCallbackCreateInfoEXT *ci, const VkAllocationCallbacks *a, VkDebugReportCallbackEXT *out)
{
    (void)a;
    VkDebugReportCallbackCreateInfoEXT c = *ci;
    cb_wrap *w = ((cb_wrap*)malloc(sizeof *w)); w->cb = (void *)ci->pfnCallback; w->user = ci->pUserData;
    c.pfnCallback = report_tramp; c.pUserData = w;
    return tt_real_vkCreateDebugReportCallbackEXT(i, &c, NULL, out);
}
static VKT_WINAPI void tt_vk_special_vkDestroyDebugReportCallbackEXT(VkInstance i, VkDebugReportCallbackEXT m, const VkAllocationCallbacks *a) { (void)a; tt_real_vkDestroyDebugReportCallbackEXT(i, m, NULL); }

/* ------------------------------------------------------------------ instance / device */

static VKT_WINAPI VkResult tt_vk_special_vkEnumerateInstanceVersion(uint32_t *v)
{
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    if (!tt_real_vkEnumerateInstanceVersion) { *v = VK_API_VERSION_1_0; return VK_SUCCESS; }
    return tt_real_vkEnumerateInstanceVersion(v);
}
static VKT_WINAPI VkResult tt_vk_special_vkEnumerateInstanceLayerProperties(uint32_t *n, VkLayerProperties *p)
{
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    return tt_real_vkEnumerateInstanceLayerProperties(n, p);
}
static VKT_WINAPI VkResult tt_vk_special_vkEnumerateDeviceLayerProperties(VkPhysicalDevice pd, uint32_t *n, VkLayerProperties *p) { return tt_real_vkEnumerateDeviceLayerProperties(pd, n, p); }

static VkResult filter_extensions(VkExtensionProperties *all, uint32_t total, uint32_t *n, VkExtensionProperties *out, bool add_win32)
{
    uint32_t k = 0;
    VkExtensionProperties *res = ((VkExtensionProperties*)malloc(sizeof *res * (total + 1)));
    bool had_wayland = false;
    for (uint32_t i = 0; i < total; i++) {
        if (!strcmp(all[i].extensionName, "VK_KHR_wayland_surface") || !strcmp(all[i].extensionName, "VK_EXT_headless_surface")) had_wayland = true;
        if (!hidden_ext(all[i].extensionName)) res[k++] = all[i];
    }
    if (add_win32 && had_wayland) { memset(&res[k], 0, sizeof res[k]); strcpy(res[k].extensionName, "VK_KHR_win32_surface"); res[k].specVersion = 6; k++; }
    VkResult r = VK_SUCCESS;
    if (!out) *n = k;
    else { uint32_t c = *n < k ? *n : k; memcpy(out, res, sizeof *res * c); if (c < k) r = VK_INCOMPLETE; *n = c; }
    free(res);
    return r;
}

static VKT_WINAPI VkResult tt_vk_special_vkEnumerateInstanceExtensionProperties(const char *layer, uint32_t *n, VkExtensionProperties *p)
{
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    uint32_t total = 0;
    VkResult r = tt_real_vkEnumerateInstanceExtensionProperties(layer, &total, NULL);
    if (r != VK_SUCCESS) return r;
    VkExtensionProperties *all = ((VkExtensionProperties*)calloc(total + 1, sizeof *all));
    tt_real_vkEnumerateInstanceExtensionProperties(layer, &total, all);
    r = filter_extensions(all, total, n, p, layer == NULL);
    free(all);
    return r;
}
static VKT_WINAPI VkResult tt_vk_special_vkEnumerateDeviceExtensionProperties(VkPhysicalDevice pd, const char *layer, uint32_t *n, VkExtensionProperties *p)
{
    uint32_t total = 0;
    VkResult r = tt_real_vkEnumerateDeviceExtensionProperties(pd, layer, &total, NULL);
    if (r != VK_SUCCESS) return r;
    VkExtensionProperties *all = ((VkExtensionProperties*)calloc(total + 1, sizeof *all));
    tt_real_vkEnumerateDeviceExtensionProperties(pd, layer, &total, all);
    r = filter_extensions(all, total, n, p, false);
    free(all);
    return r;
}

static void resolve_instance_functions(VkInstance inst)
{
    for (int i = 0; i < TT_VK_NFUNCS; i++) {
        if (tt_vk_funcs[i].level == 0) continue;
        void *f = (void *)host_gipa(inst, tt_vk_funcs[i].name);
        if (f) *tt_vk_funcs[i].real = f;   /* loader trampolines: valid for every device */
    }
}

static VKT_WINAPI VkResult tt_vk_special_vkCreateInstance(const VkInstanceCreateInfo *ci, const VkAllocationCallbacks *a, VkInstance *out)
{
    (void)a;
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    bool wayland = tt_wl_available();
    VkInstanceCreateInfo c = *ci;
    const char **exts = ((const char**)calloc(ci->enabledExtensionCount + 2, sizeof(char *)));
    uint32_t n = 0;
    bool need_surface = false;
    for (uint32_t i = 0; i < ci->enabledExtensionCount; i++) {
        const char *e = ci->ppEnabledExtensionNames[i];
        if (!strcmp(e, "VK_KHR_win32_surface")) { exts[n++] = wayland ? "VK_KHR_wayland_surface" : "VK_EXT_headless_surface"; need_surface = true; }
        else exts[n++] = e;
    }
    /* windows of other processes get headless surfaces (Titania's own swapchains) */
    if (need_surface && wayland) {
        uint32_t total = 0;
        tt_real_vkEnumerateInstanceExtensionProperties(NULL, &total, NULL);
        std::vector<VkExtensionProperties> all(total);
        tt_real_vkEnumerateInstanceExtensionProperties(NULL, &total, all.data());
        for (auto &e : all) if (!strcmp(e.extensionName, "VK_EXT_headless_surface")) { exts[n++] = "VK_EXT_headless_surface"; break; }
    }
    c.enabledExtensionCount = n; c.ppEnabledExtensionNames = exts;
    /* debug messengers chained at creation carry ms_abi callbacks: wrap them */
    VkDebugUtilsMessengerCreateInfoEXT dbg_copy[4]; int nd = 0;
    const VkBaseInStructure **link = (const VkBaseInStructure **)&c.pNext;
    VkBaseOutStructure chain[16]; int nc = 0;
    for (const VkBaseInStructure *s = ((const VkBaseInStructure*)ci->pNext); s && nc < 16; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT && nd < 4) {
            dbg_copy[nd] = *(const VkDebugUtilsMessengerCreateInfoEXT *)s;
            cb_wrap *w = ((cb_wrap*)malloc(sizeof *w)); w->cb = (void *)dbg_copy[nd].pfnUserCallback; w->user = dbg_copy[nd].pUserData;
            dbg_copy[nd].pfnUserCallback = utils_tramp; dbg_copy[nd].pUserData = w;
            *link = (const VkBaseInStructure *)&dbg_copy[nd];
            link = (const VkBaseInStructure **)&dbg_copy[nd].pNext;
            nd++;
        } else {
            (void)chain; *link = s; link = (const VkBaseInStructure **)&((VkBaseInStructure *)s)->pNext;
            /* other structs are shared read-only with the caller; only re-link when needed */
            break;
        }
    }
    VkResult r = tt_real_vkCreateInstance(&c, NULL, out);
    free(exts);
    if (r == VK_SUCCESS) { any_instance = *out; resolve_instance_functions(*out); }
    TT_TRACE("vkCreateInstance -> %d (surface: %s)\n", r, wayland ? "wayland" : "headless");
    return r;
}
static VKT_WINAPI void tt_vk_special_vkDestroyInstance(VkInstance i, const VkAllocationCallbacks *a) { (void)a; tt_real_vkDestroyInstance(i, NULL); }
#ifdef __x86_64__
static void remote_device_extensions(VkPhysicalDevice pd, const VkDeviceCreateInfo *ci, std::vector<const char *> *exts);
static void remote_device_created(VkDevice dev, VkPhysicalDevice pd, const std::vector<const char *> &exts);
#endif
static VKT_WINAPI VkResult tt_vk_special_vkCreateDevice(VkPhysicalDevice pd, const VkDeviceCreateInfo *ci, const VkAllocationCallbacks *a, VkDevice *out)
{
    (void)a;
#ifdef __x86_64__
    /* every device can present into another process's window (Chromium's GPU process does) */
    std::vector<const char *> exts;
    remote_device_extensions(pd, ci, &exts);
    VkDeviceCreateInfo c = *ci;
    c.enabledExtensionCount = (uint32_t)exts.size(); c.ppEnabledExtensionNames = exts.data();
    VkResult r = tt_real_vkCreateDevice(pd, &c, NULL, out);
    if (r != VK_SUCCESS && c.enabledExtensionCount != ci->enabledExtensionCount) r = tt_real_vkCreateDevice(pd, ci, NULL, out), exts.assign(ci->ppEnabledExtensionNames, ci->ppEnabledExtensionNames + ci->enabledExtensionCount);
    if (r == VK_SUCCESS) remote_device_created(*out, pd, exts);
#else
    VkResult r = tt_real_vkCreateDevice(pd, ci, NULL, out);
#endif
    TT_TRACE("vkCreateDevice -> %d (%u extensions)\n", r, ci->enabledExtensionCount);
    return r;
}

static VKT_WINAPI VkResult tt_vk_special_vkWaitSemaphores(VkDevice d, const VkSemaphoreWaitInfo *wi, uint64_t timeout)
{
    VkResult r = tt_real_vkWaitSemaphores(d, wi, timeout);
    if (tt_debug > 1 || (r == VK_TIMEOUT && tt_debug))
        tt_log("vkWaitSemaphores(count=%u, value0=%llu, timeout=%llu) -> %d\n", wi->semaphoreCount,
               (unsigned long long)(wi->semaphoreCount ? wi->pValues[0] : 0), (unsigned long long)timeout, r);
    return r;
}


/* ------------------------------------------------------------------ calibrated timestamps: the QPC time domain */

/* Windows drivers calibrate against VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR (DXVK and VKD3D-Proton
 * map present timing and GetClockCalibration to QPC with it); Linux drivers offer CLOCK_MONOTONIC(_RAW).
 * Titania's QPC is CLOCK_MONOTONIC in 100 ns ticks (tt_monotonic_100ns), so QPC is offered wherever the
 * driver calibrates CLOCK_MONOTONIC, and its timestamps are the driver's divided by 100. The Linux clock
 * domains are not listed, as on Windows. */
static VkResult calibrateable_domains(VkResult (*real)(VkPhysicalDevice, uint32_t *, VkTimeDomainKHR *), VkPhysicalDevice pd, uint32_t *count, VkTimeDomainKHR *out)
{
    uint32_t n = 0;
    VkResult r = real(pd, &n, NULL);
    if (r < 0) return r;
    std::vector<VkTimeDomainKHR> host(n), mine;
    if (n) { r = real(pd, &n, host.data()); if (r < 0) return r; host.resize(n); }
    for (VkTimeDomainKHR d : host) {
        if (d == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR) continue;
        if (d == VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR) d = VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR;
        if (std::find(mine.begin(), mine.end(), d) == mine.end()) mine.push_back(d);
    }
    if (!out) { *count = (uint32_t)mine.size(); return VK_SUCCESS; }
    uint32_t k = std::min(*count, (uint32_t)mine.size());
    std::copy(mine.begin(), mine.begin() + k, out);
    *count = k;
    return k < mine.size() ? VK_INCOMPLETE : VK_SUCCESS;
}
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceCalibrateableTimeDomainsKHR(VkPhysicalDevice pd, uint32_t *count, VkTimeDomainKHR *out)
{ return calibrateable_domains(tt_real_vkGetPhysicalDeviceCalibrateableTimeDomainsKHR, pd, count, out); }
static VKT_WINAPI VkResult tt_vk_special_vkGetPhysicalDeviceCalibrateableTimeDomainsEXT(VkPhysicalDevice pd, uint32_t *count, VkTimeDomainKHR *out)
{ return calibrateable_domains(tt_real_vkGetPhysicalDeviceCalibrateableTimeDomainsEXT, pd, count, out); }

static VkResult calibrated_timestamps(VkResult (*real)(VkDevice, uint32_t, const VkCalibratedTimestampInfoKHR *, uint64_t *, uint64_t *),
                                      VkDevice dev, uint32_t n, const VkCalibratedTimestampInfoKHR *info, uint64_t *ts, uint64_t *dev_max)
{
    bool qpc = false;
    for (uint32_t i = 0; i < n && !qpc; i++) qpc = info[i].timeDomain == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR;
    if (!qpc) return real(dev, n, info, ts, dev_max);
    std::vector<VkCalibratedTimestampInfoKHR> host(info, info + n);   /* pNext chains (swapchain domains) stay as they are */
    for (auto &h : host) if (h.timeDomain == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR) h.timeDomain = VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR;
    VkResult r = real(dev, n, host.data(), ts, dev_max);
    if (r == VK_SUCCESS)   /* maxDeviation stays in nanoseconds, as the spec defines it */
        for (uint32_t i = 0; i < n; i++) if (info[i].timeDomain == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR) ts[i] /= 100;
    return r;
}
static VKT_WINAPI VkResult tt_vk_special_vkGetCalibratedTimestampsKHR(VkDevice dev, uint32_t n, const VkCalibratedTimestampInfoKHR *info, uint64_t *ts, uint64_t *dev_max)
{ return calibrated_timestamps(tt_real_vkGetCalibratedTimestampsKHR, dev, n, info, ts, dev_max); }
static VKT_WINAPI VkResult tt_vk_special_vkGetCalibratedTimestampsEXT(VkDevice dev, uint32_t n, const VkCalibratedTimestampInfoKHR *info, uint64_t *ts, uint64_t *dev_max)
{ return calibrated_timestamps(tt_real_vkGetCalibratedTimestampsEXT, dev, n, info, ts, dev_max); }

/* ------------------------------------------------------------------ swapchains on another process's window */
/*
 * Windows lets a process present into another process's window (Chromium's GPU process renders
 * into the browser's HWND). The surface of such an HWND is a headless one here, and its
 * swapchains are Titania's own: images in exportable dmabuf memory, created with a DRM format
 * modifier both this device and the owner's compositor take, handed to the owner over a channel
 * (xwindow.cpp), which attaches them to the window's content subsurface; it gives each one back
 * when the compositor releases it. A small host swapchain on the headless surface ("shadow")
 * stands behind the handle, so swapchain commands Titania does not intercept still get a valid
 * object.
 *   acquire  waits until an image is released, then signals the semaphore/fence by importing an
 *            already-signalled sync file (VK_KHR_external_semaphore_fd / _fence_fd);
 *   present  waits for the present's semaphores on the GPU (an empty submission with a fence),
 *            then hands the image to the owner.
 * 64-bit only: the 32-bit thunks would need the swapchain structures converted.
 */
#ifdef __x86_64__
namespace {
struct dev_rec {
    VkDevice dev; VkPhysicalDevice pd; bool ok;
    PFN_vkGetMemoryFdKHR get_memory_fd;
    PFN_vkImportSemaphoreFdKHR import_semaphore_fd;
    PFN_vkImportFenceFdKHR import_fence_fd;
    PFN_vkGetImageDrmFormatModifierPropertiesEXT get_modifier;
};
struct rimage { VkImage image; VkDeviceMemory mem; bool free_; };
struct rswap {
    VkSwapchainKHR shadow; dev_rec *d; int sock; HWND hwnd;
    uint32_t w, h; VkFormat format;
    std::vector<rimage> images;
    VkFence fence;
    uint32_t next;
    bool lost;
    VkPresentModeKHR mode;
};
std::vector<dev_rec *> devs;
std::vector<rswap *> rswaps;
int nremote;   /* rswaps.size(), read without the lock on the present path */
const char *const remote_exts[] = { "VK_KHR_external_memory_fd", "VK_EXT_external_memory_dma_buf", "VK_EXT_image_drm_format_modifier",
                                    "VK_KHR_image_format_list", "VK_KHR_external_semaphore_fd", "VK_KHR_external_fence_fd" };

dev_rec *dev_of(VkDevice d) { tt::ScopedLock l(vk_lock); for (dev_rec *r : devs) if (r->dev == d) return r; return NULL; }
rswap *rswap_of(VkSwapchainKHR s)
{
    if (!__atomic_load_n(&nremote, __ATOMIC_ACQUIRE) || !s) return NULL;
    tt::ScopedLock l(vk_lock);
    for (rswap *r : rswaps) if (r->shadow == s) return r;
    return NULL;
}
uint32_t drm_format(VkFormat f, bool alpha)
{
#define FOURCC(a, b, c, d) ((uint32_t)(a) | ((uint32_t)(b) << 8) | ((uint32_t)(c) << 16) | ((uint32_t)(d) << 24))
    switch (f) {
    case VK_FORMAT_B8G8R8A8_UNORM: case VK_FORMAT_B8G8R8A8_SRGB: return alpha ? FOURCC('A', 'R', '2', '4') : FOURCC('X', 'R', '2', '4');
    case VK_FORMAT_R8G8B8A8_UNORM: case VK_FORMAT_R8G8B8A8_SRGB: return alpha ? FOURCC('A', 'B', '2', '4') : FOURCC('X', 'B', '2', '4');
    case VK_FORMAT_A2R10G10B10_UNORM_PACK32: return alpha ? FOURCC('A', 'R', '3', '0') : FOURCC('X', 'R', '3', '0');
    case VK_FORMAT_A2B10G10R10_UNORM_PACK32: return alpha ? FOURCC('A', 'B', '3', '0') : FOURCC('X', 'B', '3', '0');
    case VK_FORMAT_R16G16B16A16_SFLOAT: return alpha ? FOURCC('A', 'B', '4', 'H') : FOURCC('X', 'B', '4', 'H');
    default: return 0;
    }
#undef FOURCC
}
/* single-plane modifiers this device can render to in this format */
std::vector<uint64_t> device_modifiers(VkPhysicalDevice pd, VkFormat f)
{
    VkDrmFormatModifierPropertiesListEXT ml = { VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT };
    VkFormatProperties2 fp = { VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2, &ml };
    tt_real_vkGetPhysicalDeviceFormatProperties2(pd, f, &fp);
    std::vector<VkDrmFormatModifierPropertiesEXT> p(ml.drmFormatModifierCount);
    ml.pDrmFormatModifierProperties = p.data();
    tt_real_vkGetPhysicalDeviceFormatProperties2(pd, f, &fp);
    std::vector<uint64_t> r;
    for (uint32_t i = 0; i < ml.drmFormatModifierCount; i++)
        if (p[i].drmFormatModifierPlaneCount == 1 && (p[i].drmFormatModifierTilingFeatures & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT)) r.push_back(p[i].drmFormatModifier);
    return r;
}
void rswap_free(rswap *r, VkDevice dev)
{
    if (r->sock >= 0) close(r->sock);   /* the owner drops the buffers */
    for (rimage &i : r->images) { if (i.image) tt_real_vkDestroyImage(dev, i.image, NULL); if (i.mem) tt_real_vkFreeMemory(dev, i.mem, NULL); }
    if (r->fence) tt_real_vkDestroyFence(dev, r->fence, NULL);
    delete r;
}
bool make_images(rswap *r, VkDevice dev, const VkSwapchainCreateInfoKHR *ci, const std::vector<uint64_t> &mods, uint32_t drm, uint32_t count)
{
    VkPhysicalDeviceMemoryProperties mp; tt_real_vkGetPhysicalDeviceMemoryProperties(r->d->pd, &mp);
    const VkImageFormatListCreateInfo *fl = NULL;
    for (const VkBaseInStructure *s = (const VkBaseInStructure *)ci->pNext; s; s = s->pNext)
        if (s->sType == VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO) fl = (const VkImageFormatListCreateInfo *)s;
    for (uint32_t n = 0; n < count; n++) {
        VkImageFormatListCreateInfo flc = fl ? *fl : VkImageFormatListCreateInfo{};
        flc.pNext = NULL;
        VkImageDrmFormatModifierListCreateInfoEXT ml = { VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_LIST_CREATE_INFO_EXT, fl ? &flc : NULL, (uint32_t)mods.size(), mods.data() };
        VkExternalMemoryImageCreateInfo ext = { VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, &ml, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT };
        VkImageCreateInfo ic = { VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, &ext };
        if (ci->flags & VK_SWAPCHAIN_CREATE_MUTABLE_FORMAT_BIT_KHR) ic.flags |= VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
        ic.imageType = VK_IMAGE_TYPE_2D; ic.format = ci->imageFormat; ic.extent = { r->w, r->h, 1 };
        ic.mipLevels = 1; ic.arrayLayers = ci->imageArrayLayers ? ci->imageArrayLayers : 1; ic.samples = VK_SAMPLE_COUNT_1_BIT;
        ic.tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT; ic.usage = ci->imageUsage;
        ic.sharingMode = ci->imageSharingMode; ic.queueFamilyIndexCount = ci->queueFamilyIndexCount; ic.pQueueFamilyIndices = ci->pQueueFamilyIndices;
        ic.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
        rimage im = { VK_NULL_HANDLE, VK_NULL_HANDLE, true };
        VkResult res = tt_real_vkCreateImage(dev, &ic, NULL, &im.image);
        if (res != VK_SUCCESS) { TT_TRACE("remote swapchain: vkCreateImage(format %d, %zu modifiers) -> %d\n", ci->imageFormat, mods.size(), res); return false; }
        r->images.push_back(im);
        rimage &i = r->images.back();
        VkMemoryRequirements req; tt_real_vkGetImageMemoryRequirements(dev, i.image, &req);
        uint32_t type = UINT32_MAX;
        for (uint32_t t = 0; t < mp.memoryTypeCount && type == UINT32_MAX; t++) if ((req.memoryTypeBits & (1u << t)) && (mp.memoryTypes[t].propertyFlags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT)) type = t;
        for (uint32_t t = 0; t < mp.memoryTypeCount && type == UINT32_MAX; t++) if (req.memoryTypeBits & (1u << t)) type = t;
        VkMemoryDedicatedAllocateInfo ded = { VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO, NULL, i.image, VK_NULL_HANDLE };
        VkExportMemoryAllocateInfo exp = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, &ded, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT };
        VkMemoryAllocateInfo ai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &exp, req.size, type };
        if (type == UINT32_MAX || tt_real_vkAllocateMemory(dev, &ai, NULL, &i.mem) != VK_SUCCESS || tt_real_vkBindImageMemory(dev, i.image, i.mem, 0) != VK_SUCCESS) return false;
        VkMemoryGetFdInfoKHR gi = { VK_STRUCTURE_TYPE_MEMORY_GET_FD_INFO_KHR, NULL, i.mem, VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT };
        int fd = -1;
        if (r->d->get_memory_fd(dev, &gi, &fd) != VK_SUCCESS) return false;
        VkImageDrmFormatModifierPropertiesEXT mprop = { VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_PROPERTIES_EXT };
        r->d->get_modifier(dev, i.image, &mprop);
        VkImageSubresource sub = { VK_IMAGE_ASPECT_MEMORY_PLANE_0_BIT_EXT, 0, 0 };
        VkSubresourceLayout lay; tt_real_vkGetImageSubresourceLayout(dev, i.image, &sub, &lay);
        tt_xp_msg m = {}; m.op = XP_BUFFER; m.id = n; m.w = r->w; m.h = r->h; m.format = drm;
        m.offset = (uint32_t)lay.offset; m.stride = (uint32_t)lay.rowPitch; m.modifier = mprop.drmFormatModifier;
        bool sent = tt_xp_send(r->sock, &m, sizeof m, fd);
        close(fd);
        if (!sent) return false;
        if (n == 0) TT_TRACE("remote swapchain %ux%u: dmabuf format %.4s modifier %#llx stride %u\n", r->w, r->h, (const char *)&drm, (unsigned long long)m.modifier, m.stride);
    }
    return true;
}
/* RELEASE messages from the owner; timeout_ms < 0: block; false when the channel is gone */
bool drain(rswap *r, int timeout_ms)
{
    for (;;) {
        tt_xp_msg m; int fd;
        ssize_t n = tt_xp_recv(r->sock, &m, sizeof m, &fd, timeout_ms);
        if (fd >= 0) close(fd);
        if (n == 0) return true;
        if (n < 0) { r->lost = true; return false; }
        if (n == (ssize_t)sizeof m && m.op == XP_RELEASE && m.id < r->images.size()) r->images[m.id].free_ = true;
        timeout_ms = 0;
    }
}
}

static VKT_WINAPI VkResult tt_vk_special_vkCreateSwapchainKHR(VkDevice dev, const VkSwapchainCreateInfoKHR *ci, const VkAllocationCallbacks *a, VkSwapchainKHR *out)
{
    (void)a;
    if (!surface_is_remote(ci->surface)) {
        if (rswap *old = rswap_of(ci->oldSwapchain)) { VkSwapchainCreateInfoKHR c = *ci; c.oldSwapchain = old->shadow; return tt_real_vkCreateSwapchainKHR(dev, &c, NULL, out); }
        return tt_real_vkCreateSwapchainKHR(dev, ci, NULL, out);
    }
    dev_rec *d = dev_of(dev);
    if (!d || !d->ok) { tt_log("vulkan: presenting into another process's window needs dmabuf export and sync-fd import (missing on this device)\n"); return VK_ERROR_INITIALIZATION_FAILED; }
    HWND hwnd = surface_hwnd(ci->surface);
    uint32_t drm = drm_format(ci->imageFormat, ci->compositeAlpha != VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR);
    if (!drm) { TT_TRACE("remote swapchain: format %d has no dmabuf equivalent\n", ci->imageFormat); return VK_ERROR_FORMAT_NOT_SUPPORTED; }
    tt_xwin_info info;
    int sock = tt_xwin_channel(hwnd, &info);
    if (sock < 0) return VK_ERROR_SURFACE_LOST_KHR;
    rswap *r = new rswap{ VK_NULL_HANDLE, d, sock, hwnd, ci->imageExtent.width, ci->imageExtent.height, ci->imageFormat, {}, VK_NULL_HANDLE, 0, false, ci->presentMode };
    /* the owner's compositor formats come first */
    static tt_xp_formats f;
    static pthread_mutex_t fl = PTHREAD_MUTEX_INITIALIZER;
    std::vector<uint64_t> theirs;
    bool have_dmabuf;
    {
        tt::ScopedLock l(fl);
        int fd;
        ssize_t n = tt_xp_recv(sock, &f, sizeof f, &fd, 5000);
        if (fd >= 0) close(fd);
        if (n < (ssize_t)offsetof(tt_xp_formats, f) || f.op != XP_FORMATS) { rswap_free(r, dev); return VK_ERROR_SURFACE_LOST_KHR; }
        for (uint32_t i = 0; i < f.count && i < TT_XP_MAX_FORMATS; i++) if (f.f[i].format == drm) theirs.push_back(f.f[i].modifier);
        have_dmabuf = f.count > 0;
    }
    std::vector<uint64_t> mods, ours = device_modifiers(d->pd, ci->imageFormat);
    for (uint64_t m : ours) if (!have_dmabuf || std::find(theirs.begin(), theirs.end(), m) != theirs.end()) mods.push_back(m);
    if (mods.empty()) { tt_log("vulkan: no dmabuf modifier for format %d that both the GPU and the compositor take\n", ci->imageFormat); rswap_free(r, dev); return VK_ERROR_FORMAT_NOT_SUPPORTED; }
    uint32_t count = ci->minImageCount < 3 ? 3 : ci->minImageCount;
    bool ok = make_images(r, dev, ci, mods, drm, count);
    if (!ok && (mods.size() > 1 || mods[0] != 0) && std::find(mods.begin(), mods.end(), (uint64_t)0) != mods.end()) {   /* retry linear */
        for (rimage &i : r->images) { if (i.image) tt_real_vkDestroyImage(dev, i.image, NULL); if (i.mem) tt_real_vkFreeMemory(dev, i.mem, NULL); }
        r->images.clear();
        tt_xp_msg m = {}; m.op = XP_FREE;
        for (uint32_t i = 0; i < count; i++) { m.id = i; tt_xp_send(sock, &m, sizeof m, -1); }
        ok = make_images(r, dev, ci, std::vector<uint64_t>{ 0 }, drm, count);
    }
    VkFenceCreateInfo fc = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
    if (ok) ok = tt_real_vkCreateFence(dev, &fc, NULL, &r->fence) == VK_SUCCESS;
    /* the shadow: a minimal host swapchain on the headless surface */
    VkSwapchainCreateInfoKHR sc = *ci;
    sc.imageExtent = { 1, 1 };
    if (rswap *old = rswap_of(ci->oldSwapchain)) sc.oldSwapchain = old->shadow;
    if (ok) ok = tt_real_vkCreateSwapchainKHR(dev, &sc, NULL, &r->shadow) == VK_SUCCESS;
    if (!ok) { rswap_free(r, dev); return VK_ERROR_OUT_OF_DEVICE_MEMORY; }
    { tt::ScopedLock l(vk_lock); rswaps.push_back(r); __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE); }
    TT_TRACE("vkCreateSwapchainKHR: %ux%u, %u images into window %p of another process\n", r->w, r->h, count, hwnd);
    *out = r->shadow;
    return VK_SUCCESS;
}
static VKT_WINAPI void tt_vk_special_vkDestroySwapchainKHR(VkDevice dev, VkSwapchainKHR s, const VkAllocationCallbacks *a)
{
    (void)a;
    rswap *r = rswap_of(s);
    if (r) {
        tt::ScopedLock l(vk_lock);
        rswaps.erase(std::find(rswaps.begin(), rswaps.end(), r));
        __atomic_store_n(&nremote, (int)rswaps.size(), __ATOMIC_RELEASE);
    }
    tt_real_vkDestroySwapchainKHR(dev, s, NULL);
    if (r) rswap_free(r, dev);
}
static VKT_WINAPI VkResult tt_vk_special_vkGetSwapchainImagesKHR(VkDevice dev, VkSwapchainKHR s, uint32_t *n, VkImage *out)
{
    rswap *r = rswap_of(s);
    if (!r) return tt_real_vkGetSwapchainImagesKHR(dev, s, n, out);
    uint32_t k = (uint32_t)r->images.size();
    if (!out) { *n = k; return VK_SUCCESS; }
    uint32_t c = *n < k ? *n : k;
    for (uint32_t i = 0; i < c; i++) out[i] = r->images[i].image;
    *n = c;
    return c < k ? VK_INCOMPLETE : VK_SUCCESS;
}
static VkResult remote_acquire(rswap *r, VkDevice dev, uint64_t timeout, VkSemaphore sem, VkFence fence, uint32_t *idx)
{
    if (r->lost || !drain(r, 0)) return VK_ERROR_SURFACE_LOST_KHR;
    uint64_t start = (tt_monotonic_100ns() * 100);
    for (;;) {
        uint32_t k = (uint32_t)r->images.size();
        for (uint32_t j = 0; j < k; j++) {
            uint32_t i = (r->next + j) % k;
            if (!r->images[i].free_) continue;
            r->images[i].free_ = false; r->next = (i + 1) % k;
            if (sem) { VkImportSemaphoreFdInfoKHR si = { VK_STRUCTURE_TYPE_IMPORT_SEMAPHORE_FD_INFO_KHR, NULL, sem, VK_SEMAPHORE_IMPORT_TEMPORARY_BIT, VK_EXTERNAL_SEMAPHORE_HANDLE_TYPE_SYNC_FD_BIT, -1 }; VkResult ir = r->d->import_semaphore_fd(dev, &si); if (ir || tt_debug > 1) TT_TRACE("remote swapchain: acquire %u, semaphore import %d\n", i, ir); }
            if (fence) { VkImportFenceFdInfoKHR fi = { VK_STRUCTURE_TYPE_IMPORT_FENCE_FD_INFO_KHR, NULL, fence, VK_FENCE_IMPORT_TEMPORARY_BIT, VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT, -1 }; VkResult ir = r->d->import_fence_fd(dev, &fi); if (ir || tt_debug > 1) TT_TRACE("remote swapchain: acquire %u, fence import %d\n", i, ir); }
            *idx = i;
            return VK_SUCCESS;
        }
        if (!timeout) return VK_NOT_READY;
        uint64_t spent = (tt_monotonic_100ns() * 100) - start;
        if (timeout != UINT64_MAX && spent >= timeout) return VK_TIMEOUT;
        int ms = timeout == UINT64_MAX ? 1000 : (int)((timeout - spent + 999999) / 1000000);
        if (ms > 1000) ms = 1000;
        if (tt_debug > 1) TT_TRACE("remote swapchain: acquire waits for a released image (%zu images)\n", r->images.size());
        if (!drain(r, ms)) return VK_ERROR_SURFACE_LOST_KHR;
        if (!tt_window_get(r->hwnd) && !tt_xwin_owner(r->hwnd, NULL)) { r->lost = true; return VK_ERROR_SURFACE_LOST_KHR; }
    }
}
static VKT_WINAPI VkResult tt_vk_special_vkAcquireNextImageKHR(VkDevice dev, VkSwapchainKHR s, uint64_t timeout, VkSemaphore sem, VkFence fence, uint32_t *idx)
{
    rswap *r = rswap_of(s);
    if (!r) return tt_real_vkAcquireNextImageKHR(dev, s, timeout, sem, fence, idx);
    return remote_acquire(r, dev, timeout, sem, fence, idx);
}
static VKT_WINAPI VkResult tt_vk_special_vkAcquireNextImage2KHR(VkDevice dev, const VkAcquireNextImageInfoKHR *ai, uint32_t *idx)
{
    rswap *r = rswap_of(ai->swapchain);
    if (!r) return tt_real_vkAcquireNextImage2KHR(dev, ai, idx);
    return remote_acquire(r, dev, ai->timeout, ai->semaphore, ai->fence, idx);
}
static VKT_WINAPI VkResult tt_vk_special_vkQueuePresentKHR(VkQueue q, const VkPresentInfoKHR *pi)
{
    if (!__atomic_load_n(&nremote, __ATOMIC_ACQUIRE)) return tt_real_vkQueuePresentKHR(q, pi);
    rswap *first = NULL;
    for (uint32_t i = 0; i < pi->swapchainCount && !first; i++) first = rswap_of(pi->pSwapchains[i]);
    if (!first) return tt_real_vkQueuePresentKHR(q, pi);
    /* the rendering this present waits for: done on the GPU before the owner gets the images */
    VkDevice dev = first->d->dev;
    std::vector<VkPipelineStageFlags> stages(pi->waitSemaphoreCount, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT);
    VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, pi->waitSemaphoreCount, pi->pWaitSemaphores, stages.data() };
    VkResult res = tt_real_vkQueueSubmit(q, 1, &si, first->fence);
    if (res != VK_SUCCESS) return res;
    tt_real_vkWaitForFences(dev, 1, &first->fence, VK_TRUE, 10000000000ull);
    tt_real_vkResetFences(dev, 1, &first->fence);
    VkResult worst = VK_SUCCESS;
    /* VK_KHR_swapchain_maintenance1 present fences: the presents' resources are free again once the
     * GPU work is done and the owner has the images (DXVK waits for them before reusing a frame) */
    const VkSwapchainPresentFenceInfoKHR *pf = NULL;
    const VkSwapchainPresentModeInfoKHR *pm = NULL;   /* maintenance1: a present mode per present */
    for (const VkBaseInStructure *x = (const VkBaseInStructure *)pi->pNext; x; x = x->pNext)
        if (x->sType == VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_FENCE_INFO_KHR) pf = (const VkSwapchainPresentFenceInfoKHR *)x;
        else if (x->sType == VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODE_INFO_KHR) pm = (const VkSwapchainPresentModeInfoKHR *)x;
    std::vector<VkSwapchainKHR> local_sc; std::vector<uint32_t> local_idx; std::vector<uint32_t> local_pos; std::vector<VkFence> local_fences;
    for (uint32_t i = 0; i < pi->swapchainCount; i++) {
        rswap *r = rswap_of(pi->pSwapchains[i]);
        VkResult one = VK_SUCCESS;
        if (r) {
            tt_xp_msg m = {}; m.op = XP_PRESENT; m.id = pi->pImageIndices[i]; m.flags = (pm && i < pm->swapchainCount) ? (uint32_t)pm->pPresentModes[i] : (uint32_t)r->mode;
            if (tt_debug > 1) TT_TRACE("remote swapchain: present image %u\n", m.id);
            if (r->lost || !tt_xp_send(r->sock, &m, sizeof m, -1)) { r->lost = true; one = VK_ERROR_SURFACE_LOST_KHR; }
            if (pf && i < pf->swapchainCount && pf->pFences[i]) {
                VkImportFenceFdInfoKHR fi = { VK_STRUCTURE_TYPE_IMPORT_FENCE_FD_INFO_KHR, NULL, pf->pFences[i], VK_FENCE_IMPORT_TEMPORARY_BIT, VK_EXTERNAL_FENCE_HANDLE_TYPE_SYNC_FD_BIT, -1 };
                r->d->import_fence_fd(dev, &fi);
            }
        } else {
            local_sc.push_back(pi->pSwapchains[i]); local_idx.push_back(pi->pImageIndices[i]); local_pos.push_back(i);
            local_fences.push_back(pf && i < pf->swapchainCount ? pf->pFences[i] : VK_NULL_HANDLE);
            continue;
        }
        if (pi->pResults) pi->pResults[i] = one;
        if (one < 0 && worst >= 0) worst = one;
    }
    if (!local_sc.empty()) {   /* the semaphores were waited for above */
        std::vector<VkResult> lr(local_sc.size());
        VkSwapchainPresentFenceInfoKHR lpf = { VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_FENCE_INFO_KHR, NULL, (uint32_t)local_fences.size(), local_fences.data() };
        VkPresentInfoKHR p = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, pf ? &lpf : NULL, 0, NULL, (uint32_t)local_sc.size(), local_sc.data(), local_idx.data(), lr.data() };
        VkResult r2 = tt_real_vkQueuePresentKHR(q, &p);
        for (size_t k = 0; k < lr.size(); k++) if (pi->pResults) pi->pResults[local_pos[k]] = lr[k];
        if (r2 < 0 || (worst == VK_SUCCESS && r2 != VK_SUCCESS)) worst = r2;
    }
    return worst;
}
/* VK_KHR_swapchain_maintenance1: acquired images given back unpresented */
static VkResult remote_release(VkDevice dev, const VkReleaseSwapchainImagesInfoKHR *ri, PFN_vkReleaseSwapchainImagesKHR real)
{
    rswap *r = rswap_of(ri->swapchain);
    if (!r) return real(dev, ri);
    for (uint32_t i = 0; i < ri->imageIndexCount; i++) if (ri->pImageIndices[i] < r->images.size()) r->images[ri->pImageIndices[i]].free_ = true;
    return VK_SUCCESS;
}
static VKT_WINAPI VkResult tt_vk_special_vkReleaseSwapchainImagesKHR(VkDevice dev, const VkReleaseSwapchainImagesInfoKHR *ri) { return remote_release(dev, ri, tt_real_vkReleaseSwapchainImagesKHR); }
static VKT_WINAPI VkResult tt_vk_special_vkReleaseSwapchainImagesEXT(VkDevice dev, const VkReleaseSwapchainImagesInfoKHR *ri) { return remote_release(dev, ri, tt_real_vkReleaseSwapchainImagesEXT); }
/* frames reach the owner when presented */
static VKT_WINAPI VkResult tt_vk_special_vkWaitForPresentKHR(VkDevice dev, VkSwapchainKHR s, uint64_t id, uint64_t timeout)
{
    rswap *r = rswap_of(s);
    if (!r) return tt_real_vkWaitForPresentKHR(dev, s, id, timeout);
    return r->lost ? VK_ERROR_SURFACE_LOST_KHR : VK_SUCCESS;
}
static VKT_WINAPI VkResult tt_vk_special_vkWaitForPresent2KHR(VkDevice dev, VkSwapchainKHR s, const VkPresentWait2InfoKHR *wi)
{
    rswap *r = rswap_of(s);
    if (!r) return tt_real_vkWaitForPresent2KHR(dev, s, wi);
    return r->lost ? VK_ERROR_SURFACE_LOST_KHR : VK_SUCCESS;
}
/* a device that may present into another process's window: dmabuf export and sync-fd import */
static void remote_device_extensions(VkPhysicalDevice pd, const VkDeviceCreateInfo *ci, std::vector<const char *> *exts)
{
    exts->assign(ci->ppEnabledExtensionNames, ci->ppEnabledExtensionNames + ci->enabledExtensionCount);
    uint32_t n = 0;
    if (tt_real_vkEnumerateDeviceExtensionProperties(pd, NULL, &n, NULL) != VK_SUCCESS) return;
    std::vector<VkExtensionProperties> have(n);
    tt_real_vkEnumerateDeviceExtensionProperties(pd, NULL, &n, have.data());
    for (const char *want : remote_exts) {
        bool supported = false, enabled = false;
        for (auto &e : have) if (!strcmp(e.extensionName, want)) supported = true;
        for (const char *e : *exts) if (!strcmp(e, want)) enabled = true;
        if (supported && !enabled) exts->push_back(want);
    }
}
static void remote_device_created(VkDevice dev, VkPhysicalDevice pd, const std::vector<const char *> &exts)
{
    dev_rec *d = new dev_rec{ dev, pd, false, NULL, NULL, NULL, NULL };
    bool all = true;   /* VK_KHR_image_format_list is core in 1.2: not needed by name */
    for (const char *want : remote_exts) {
        if (!strcmp(want, "VK_KHR_image_format_list")) continue;
        bool on = false;
        for (const char *e : exts) if (!strcmp(e, want)) on = true;
        all = all && on;
    }
    d->get_memory_fd = (PFN_vkGetMemoryFdKHR)tt_real_vkGetDeviceProcAddr(dev, "vkGetMemoryFdKHR");
    d->import_semaphore_fd = (PFN_vkImportSemaphoreFdKHR)tt_real_vkGetDeviceProcAddr(dev, "vkImportSemaphoreFdKHR");
    d->import_fence_fd = (PFN_vkImportFenceFdKHR)tt_real_vkGetDeviceProcAddr(dev, "vkImportFenceFdKHR");
    d->get_modifier = (PFN_vkGetImageDrmFormatModifierPropertiesEXT)tt_real_vkGetDeviceProcAddr(dev, "vkGetImageDrmFormatModifierPropertiesEXT");
    d->ok = all && d->get_memory_fd && d->import_semaphore_fd && d->import_fence_fd && d->get_modifier;
    tt::ScopedLock l(vk_lock);
    devs.push_back(d);
}
static void remote_device_destroyed(VkDevice dev)
{
    tt::ScopedLock l(vk_lock);
    for (size_t i = 0; i < devs.size(); i++) if (devs[i]->dev == dev) { delete devs[i]; devs.erase(devs.begin() + (long)i); break; }
}
static VKT_WINAPI void tt_vk_special_vkDestroyDevice(VkDevice dev, const VkAllocationCallbacks *a)
{
    (void)a;
    remote_device_destroyed(dev);
    tt_real_vkDestroyDevice(dev, NULL);
}
#endif

/* ------------------------------------------------------------------ proc addr */

static PFN_vkVoidFunction win32_func(const char *name)
{
    if (!strcmp(name, "vkCreateWin32SurfaceKHR")) return (PFN_vkVoidFunction)(void *)tt_vkCreateWin32SurfaceKHR;
    if (!strcmp(name, "vkGetPhysicalDeviceWin32PresentationSupportKHR")) return (PFN_vkVoidFunction)(void *)tt_vkGetPhysicalDeviceWin32PresentationSupportKHR;
    return NULL;
}

static VKT_WINAPI PFN_vkVoidFunction tt_vk_special_vkGetInstanceProcAddr(VkInstance inst, const char *name)
{
    if (!name || !vk_load()) return NULL;
    if (!strcmp(name, "vkGetInstanceProcAddr")) return (PFN_vkVoidFunction)(void *)tt_vk_special_vkGetInstanceProcAddr;
    PFN_vkVoidFunction w = win32_func(name);
    if (w) return inst ? w : NULL;
    if (hidden_func(name)) return NULL;
    const tt_vk_func *f = find_func(name);
    if (!f) { TT_TRACE("vkGetInstanceProcAddr: unknown command %s\n", name); return NULL; }
    if (!inst) return f->level == 0 ? (PFN_vkVoidFunction)f->thunk : NULL;
    void *host = (void *)host_gipa(inst, name);
    if (!host) return NULL;
    if (!*f->real) *f->real = host;
    return (PFN_vkVoidFunction)f->thunk;
}

static VKT_WINAPI PFN_vkVoidFunction tt_vk_special_vkGetDeviceProcAddr(VkDevice dev, const char *name)
{
    if (!name) return NULL;
    if (!strcmp(name, "vkGetDeviceProcAddr")) return (PFN_vkVoidFunction)(void *)tt_vk_special_vkGetDeviceProcAddr;
    if (hidden_func(name)) return NULL;
    const tt_vk_func *f = find_func(name);
    if (!f || f->level != 2) return NULL;
    void *host = (void *)tt_real_vkGetDeviceProcAddr(dev, name);   /* respects enabled extensions */
    if (!host) return NULL;
    if (!*f->real) *f->real = host;
    return (PFN_vkVoidFunction)f->thunk;
}

/* ------------------------------------------------------------------ export table */

static tt_export vk_exports[TT_VK_NFUNCS + 4];
static tt_export_table vk_table = { "vulkan-1", vk_exports, 0, NULL };
__attribute__((constructor)) static void vk_register(void)
{
    size_t n = 0;
    for (int i = 0; i < TT_VK_NFUNCS; i++) if (!hidden_func(tt_vk_funcs[i].name)) vk_exports[n++] = (tt_export){ tt_vk_funcs[i].name, tt_vk_funcs[i].thunk };
    vk_exports[n++] = (tt_export){ "vkCreateWin32SurfaceKHR", (void *)tt_vkCreateWin32SurfaceKHR };
    vk_exports[n++] = (tt_export){ "vkGetPhysicalDeviceWin32PresentationSupportKHR", (void *)tt_vkGetPhysicalDeviceWin32PresentationSupportKHR };
    vk_table.count = n;
    tt_register_exports(&vk_table);
}
