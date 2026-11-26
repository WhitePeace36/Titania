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
#include "hc_user.h"
#define VK_NO_PROTOTYPES
#define VK_USE_PLATFORM_WAYLAND_KHR
#include <vulkan/vulkan.h>
#include <dlfcn.h>
#include "vk_thunks.c"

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
            for (int i = 0; i < HC_VK_NFUNCS; i++)
                if (hc_vk_funcs[i].level == 0) *hc_vk_funcs[i].real = (void *)gipa(NULL, hc_vk_funcs[i].name);
            hc_real_vkGetInstanceProcAddr = gipa;
            __atomic_store_n(&host_gipa, gipa, __ATOMIC_RELEASE);
        } else hc_log("vulkan: cannot load host libvulkan.so.1: %s\n", dlerror());
    }
    pthread_mutex_unlock(&vk_lock);
    return host_gipa != NULL;
}

static const hc_vk_func *find_func(const char *name)
{
    int lo = 0, hi = HC_VK_NFUNCS - 1;
    static const hc_vk_func *sorted[HC_VK_NFUNCS];
    static int ready;
    if (!ready) {
        for (int i = 0; i < HC_VK_NFUNCS; i++) sorted[i] = &hc_vk_funcs[i];
        for (int i = 1; i < HC_VK_NFUNCS; i++) { const hc_vk_func *k = sorted[i]; int j = i - 1; while (j >= 0 && strcmp(sorted[j]->name, k->name) > 0) { sorted[j + 1] = sorted[j]; j--; } sorted[j + 1] = k; }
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

static struct { VkSurfaceKHR surface; HWND hwnd; } surfaces[256];
static void surface_map(VkSurfaceKHR s, HWND h) { pthread_mutex_lock(&vk_lock); for (int i = 0; i < 256; i++) if (!surfaces[i].surface) { surfaces[i].surface = s; surfaces[i].hwnd = h; break; } pthread_mutex_unlock(&vk_lock); }
static HWND surface_hwnd(VkSurfaceKHR s) { HWND h = NULL; pthread_mutex_lock(&vk_lock); for (int i = 0; i < 256; i++) if (surfaces[i].surface == s) { h = surfaces[i].hwnd; break; } pthread_mutex_unlock(&vk_lock); return h; }
static void surface_unmap(VkSurfaceKHR s) { pthread_mutex_lock(&vk_lock); for (int i = 0; i < 256; i++) if (surfaces[i].surface == s) surfaces[i].surface = 0; pthread_mutex_unlock(&vk_lock); }

static WINAPI VkResult hc_vkCreateWin32SurfaceKHR(VkInstance inst, const VkWin32SurfaceCreateInfoKHR_ *info, const VkAllocationCallbacks *a, VkSurfaceKHR *out)
{
    (void)a;
    hc_window *w = hc_window_get(info->hwnd);
    if (!w) return VK_ERROR_INITIALIZATION_FAILED;
    void *display = NULL;
    void *wls = (w->wl && hc_wl_available()) ? hc_wl_vulkan_surface(w->wl, &display) : NULL;
    VkResult r;
    if (wls) {
        VkWaylandSurfaceCreateInfoKHR ci = { VK_STRUCTURE_TYPE_WAYLAND_SURFACE_CREATE_INFO_KHR, NULL, 0, display, wls };
        PFN_vkCreateWaylandSurfaceKHR f = (PFN_vkCreateWaylandSurfaceKHR)host_gipa(inst, "vkCreateWaylandSurfaceKHR");
        r = f ? f(inst, &ci, NULL, out) : VK_ERROR_EXTENSION_NOT_PRESENT;
    } else {
        VkHeadlessSurfaceCreateInfoEXT ci = { VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT, NULL, 0 };
        PFN_vkCreateHeadlessSurfaceEXT f = (PFN_vkCreateHeadlessSurfaceEXT)host_gipa(inst, "vkCreateHeadlessSurfaceEXT");
        r = f ? f(inst, &ci, NULL, out) : VK_ERROR_EXTENSION_NOT_PRESENT;
    }
    if (r == VK_SUCCESS) surface_map(*out, info->hwnd);
    HC_TRACE("vkCreateWin32SurfaceKHR(hwnd=%p) -> %s surface, result %d\n", info->hwnd, wls ? "wayland" : "headless", r);
    return r;
}

static WINAPI VkBool32 hc_vkGetPhysicalDeviceWin32PresentationSupportKHR(VkPhysicalDevice pd, uint32_t qf)
{
    if (!hc_wl_available()) return VK_TRUE;
    /* the wl_display is only reachable through a window; any queue that can present to a
     * Wayland surface on this display is fine. Mesa reports graphics queues as capable. */
    extern void *hc_wl_display(void);
    PFN_vkGetPhysicalDeviceWaylandPresentationSupportKHR f = (PFN_vkGetPhysicalDeviceWaylandPresentationSupportKHR)host_gipa(any_instance, "vkGetPhysicalDeviceWaylandPresentationSupportKHR");
    return f ? f(pd, qf, hc_wl_display()) : VK_TRUE;
}

static void fix_extent(VkSurfaceKHR s, VkSurfaceCapabilitiesKHR *c)
{
    if (c->currentExtent.width != 0xFFFFFFFFu) return;
    hc_window *w = hc_window_get(surface_hwnd(s));
    uint32_t cw = 1, ch = 1;
    if (w) { cw = (uint32_t)(w->client.right - w->client.left); ch = (uint32_t)(w->client.bottom - w->client.top); }
    if (cw < c->minImageExtent.width) cw = c->minImageExtent.width;
    if (ch < c->minImageExtent.height) ch = c->minImageExtent.height;
    if (cw > c->maxImageExtent.width) cw = c->maxImageExtent.width;
    if (ch > c->maxImageExtent.height) ch = c->maxImageExtent.height;
    c->currentExtent.width = cw; c->currentExtent.height = ch;
    /* Windows drivers report the window size as the only valid extent */
    c->minImageExtent = c->maxImageExtent = c->currentExtent;
}
static VKT_WINAPI VkResult hc_vk_special_vkGetPhysicalDeviceSurfaceCapabilitiesKHR(VkPhysicalDevice pd, VkSurfaceKHR s, VkSurfaceCapabilitiesKHR *c)
{
    VkResult r = hc_real_vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, s, c);
    if (r == VK_SUCCESS) fix_extent(s, c);
    return r;
}
static VKT_WINAPI VkResult hc_vk_special_vkGetPhysicalDeviceSurfaceCapabilities2KHR(VkPhysicalDevice pd, const VkPhysicalDeviceSurfaceInfo2KHR *info, VkSurfaceCapabilities2KHR *c)
{
    VkResult r = hc_real_vkGetPhysicalDeviceSurfaceCapabilities2KHR(pd, info, c);
    if (r == VK_SUCCESS) fix_extent(info->surface, &c->surfaceCapabilities);
    return r;
}
static VKT_WINAPI void hc_vk_special_vkDestroySurfaceKHR(VkInstance i, VkSurfaceKHR s, const VkAllocationCallbacks *a)
{
    (void)a; surface_unmap(s);
    hc_real_vkDestroySurfaceKHR(i, s, NULL);
}

/* ------------------------------------------------------------------ debug callbacks (ms_abi -> host) */

typedef VkBool32 (WINAPI *ms_utils_cb)(VkDebugUtilsMessageSeverityFlagBitsEXT, VkDebugUtilsMessageTypeFlagsEXT, const VkDebugUtilsMessengerCallbackDataEXT *, void *);
typedef VkBool32 (WINAPI *ms_report_cb)(VkDebugReportFlagsEXT, VkDebugReportObjectTypeEXT, uint64_t, size_t, int32_t, const char *, const char *, void *);
typedef struct { void *cb; void *user; } cb_wrap;

static VkBool32 VKAPI_PTR utils_tramp(VkDebugUtilsMessageSeverityFlagBitsEXT s, VkDebugUtilsMessageTypeFlagsEXT t, const VkDebugUtilsMessengerCallbackDataEXT *d, void *u)
{
    cb_wrap *w = u; hc_ensure_thread();
    return ((ms_utils_cb)w->cb)(s, t, d, w->user);
}
static VkBool32 VKAPI_PTR report_tramp(VkDebugReportFlagsEXT f, VkDebugReportObjectTypeEXT ot, uint64_t o, size_t l, int32_t c, const char *p, const char *m, void *u)
{
    cb_wrap *w = u; hc_ensure_thread();
    return ((ms_report_cb)w->cb)(f, ot, o, l, c, p, m, w->user);
}
static VKT_WINAPI VkResult hc_vk_special_vkCreateDebugUtilsMessengerEXT(VkInstance i, const VkDebugUtilsMessengerCreateInfoEXT *ci, const VkAllocationCallbacks *a, VkDebugUtilsMessengerEXT *out)
{
    (void)a;
    VkDebugUtilsMessengerCreateInfoEXT c = *ci;
    cb_wrap *w = malloc(sizeof *w); w->cb = (void *)ci->pfnUserCallback; w->user = ci->pUserData;
    c.pfnUserCallback = utils_tramp; c.pUserData = w;
    return hc_real_vkCreateDebugUtilsMessengerEXT(i, &c, NULL, out);
}
static VKT_WINAPI void hc_vk_special_vkDestroyDebugUtilsMessengerEXT(VkInstance i, VkDebugUtilsMessengerEXT m, const VkAllocationCallbacks *a) { (void)a; hc_real_vkDestroyDebugUtilsMessengerEXT(i, m, NULL); }
static VKT_WINAPI VkResult hc_vk_special_vkCreateDebugReportCallbackEXT(VkInstance i, const VkDebugReportCallbackCreateInfoEXT *ci, const VkAllocationCallbacks *a, VkDebugReportCallbackEXT *out)
{
    (void)a;
    VkDebugReportCallbackCreateInfoEXT c = *ci;
    cb_wrap *w = malloc(sizeof *w); w->cb = (void *)ci->pfnCallback; w->user = ci->pUserData;
    c.pfnCallback = report_tramp; c.pUserData = w;
    return hc_real_vkCreateDebugReportCallbackEXT(i, &c, NULL, out);
}
static VKT_WINAPI void hc_vk_special_vkDestroyDebugReportCallbackEXT(VkInstance i, VkDebugReportCallbackEXT m, const VkAllocationCallbacks *a) { (void)a; hc_real_vkDestroyDebugReportCallbackEXT(i, m, NULL); }

/* ------------------------------------------------------------------ instance / device */

static VKT_WINAPI VkResult hc_vk_special_vkEnumerateInstanceVersion(uint32_t *v)
{
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    if (!hc_real_vkEnumerateInstanceVersion) { *v = VK_API_VERSION_1_0; return VK_SUCCESS; }
    return hc_real_vkEnumerateInstanceVersion(v);
}
static VKT_WINAPI VkResult hc_vk_special_vkEnumerateInstanceLayerProperties(uint32_t *n, VkLayerProperties *p)
{
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    return hc_real_vkEnumerateInstanceLayerProperties(n, p);
}
static VKT_WINAPI VkResult hc_vk_special_vkEnumerateDeviceLayerProperties(VkPhysicalDevice pd, uint32_t *n, VkLayerProperties *p) { return hc_real_vkEnumerateDeviceLayerProperties(pd, n, p); }

static VkResult filter_extensions(VkExtensionProperties *all, uint32_t total, uint32_t *n, VkExtensionProperties *out, bool add_win32)
{
    uint32_t k = 0;
    VkExtensionProperties *res = malloc(sizeof *res * (total + 1));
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

static VKT_WINAPI VkResult hc_vk_special_vkEnumerateInstanceExtensionProperties(const char *layer, uint32_t *n, VkExtensionProperties *p)
{
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    uint32_t total = 0;
    VkResult r = hc_real_vkEnumerateInstanceExtensionProperties(layer, &total, NULL);
    if (r != VK_SUCCESS) return r;
    VkExtensionProperties *all = calloc(total + 1, sizeof *all);
    hc_real_vkEnumerateInstanceExtensionProperties(layer, &total, all);
    r = filter_extensions(all, total, n, p, layer == NULL);
    free(all);
    return r;
}
static VKT_WINAPI VkResult hc_vk_special_vkEnumerateDeviceExtensionProperties(VkPhysicalDevice pd, const char *layer, uint32_t *n, VkExtensionProperties *p)
{
    uint32_t total = 0;
    VkResult r = hc_real_vkEnumerateDeviceExtensionProperties(pd, layer, &total, NULL);
    if (r != VK_SUCCESS) return r;
    VkExtensionProperties *all = calloc(total + 1, sizeof *all);
    hc_real_vkEnumerateDeviceExtensionProperties(pd, layer, &total, all);
    r = filter_extensions(all, total, n, p, false);
    free(all);
    return r;
}

static void resolve_instance_functions(VkInstance inst)
{
    for (int i = 0; i < HC_VK_NFUNCS; i++) {
        if (hc_vk_funcs[i].level == 0) continue;
        void *f = (void *)host_gipa(inst, hc_vk_funcs[i].name);
        if (f) *hc_vk_funcs[i].real = f;   /* loader trampolines: valid for every device */
    }
}

static VKT_WINAPI VkResult hc_vk_special_vkCreateInstance(const VkInstanceCreateInfo *ci, const VkAllocationCallbacks *a, VkInstance *out)
{
    (void)a;
    if (!vk_load()) return VK_ERROR_INITIALIZATION_FAILED;
    bool wayland = hc_wl_available();
    VkInstanceCreateInfo c = *ci;
    const char **exts = calloc(ci->enabledExtensionCount + 2, sizeof(char *));
    uint32_t n = 0;
    bool need_surface = false;
    for (uint32_t i = 0; i < ci->enabledExtensionCount; i++) {
        const char *e = ci->ppEnabledExtensionNames[i];
        if (!strcmp(e, "VK_KHR_win32_surface")) { exts[n++] = wayland ? "VK_KHR_wayland_surface" : "VK_EXT_headless_surface"; need_surface = true; }
        else exts[n++] = e;
    }
    (void)need_surface;
    c.enabledExtensionCount = n; c.ppEnabledExtensionNames = exts;
    /* debug messengers chained at creation carry ms_abi callbacks: wrap them */
    VkDebugUtilsMessengerCreateInfoEXT dbg_copy[4]; int nd = 0;
    const VkBaseInStructure **link = (const VkBaseInStructure **)&c.pNext;
    VkBaseOutStructure chain[16]; int nc = 0;
    for (const VkBaseInStructure *s = ci->pNext; s && nc < 16; s = s->pNext) {
        if (s->sType == VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT && nd < 4) {
            dbg_copy[nd] = *(const VkDebugUtilsMessengerCreateInfoEXT *)s;
            cb_wrap *w = malloc(sizeof *w); w->cb = (void *)dbg_copy[nd].pfnUserCallback; w->user = dbg_copy[nd].pUserData;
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
    VkResult r = hc_real_vkCreateInstance(&c, NULL, out);
    free(exts);
    if (r == VK_SUCCESS) { any_instance = *out; resolve_instance_functions(*out); }
    HC_TRACE("vkCreateInstance -> %d (surface: %s)\n", r, wayland ? "wayland" : "headless");
    return r;
}
static VKT_WINAPI void hc_vk_special_vkDestroyInstance(VkInstance i, const VkAllocationCallbacks *a) { (void)a; hc_real_vkDestroyInstance(i, NULL); }
static VKT_WINAPI VkResult hc_vk_special_vkCreateDevice(VkPhysicalDevice pd, const VkDeviceCreateInfo *ci, const VkAllocationCallbacks *a, VkDevice *out)
{
    (void)a;
    VkResult r = hc_real_vkCreateDevice(pd, ci, NULL, out);
    HC_TRACE("vkCreateDevice -> %d (%u extensions)\n", r, ci->enabledExtensionCount);
    return r;
}

static VKT_WINAPI VkResult hc_vk_special_vkWaitSemaphores(VkDevice d, const VkSemaphoreWaitInfo *wi, uint64_t timeout)
{
    VkResult r = hc_real_vkWaitSemaphores(d, wi, timeout);
    if (hc_debug > 1 || (r == VK_TIMEOUT && hc_debug))
        hc_log("vkWaitSemaphores(count=%u, value0=%llu, timeout=%llu) -> %d\n", wi->semaphoreCount,
               (unsigned long long)(wi->semaphoreCount ? wi->pValues[0] : 0), (unsigned long long)timeout, r);
    return r;
}

/* ------------------------------------------------------------------ proc addr */

static PFN_vkVoidFunction win32_func(const char *name)
{
    if (!strcmp(name, "vkCreateWin32SurfaceKHR")) return (PFN_vkVoidFunction)(void *)hc_vkCreateWin32SurfaceKHR;
    if (!strcmp(name, "vkGetPhysicalDeviceWin32PresentationSupportKHR")) return (PFN_vkVoidFunction)(void *)hc_vkGetPhysicalDeviceWin32PresentationSupportKHR;
    return NULL;
}

static VKT_WINAPI PFN_vkVoidFunction hc_vk_special_vkGetInstanceProcAddr(VkInstance inst, const char *name)
{
    if (!name || !vk_load()) return NULL;
    if (!strcmp(name, "vkGetInstanceProcAddr")) return (PFN_vkVoidFunction)(void *)hc_vk_special_vkGetInstanceProcAddr;
    PFN_vkVoidFunction w = win32_func(name);
    if (w) return inst ? w : NULL;
    if (hidden_func(name)) return NULL;
    const hc_vk_func *f = find_func(name);
    if (!f) { HC_TRACE("vkGetInstanceProcAddr: unknown command %s\n", name); return NULL; }
    if (!inst) return f->level == 0 ? (PFN_vkVoidFunction)f->thunk : NULL;
    void *host = (void *)host_gipa(inst, name);
    if (!host) return NULL;
    if (!*f->real) *f->real = host;
    return (PFN_vkVoidFunction)f->thunk;
}

static VKT_WINAPI PFN_vkVoidFunction hc_vk_special_vkGetDeviceProcAddr(VkDevice dev, const char *name)
{
    if (!name) return NULL;
    if (!strcmp(name, "vkGetDeviceProcAddr")) return (PFN_vkVoidFunction)(void *)hc_vk_special_vkGetDeviceProcAddr;
    if (hidden_func(name)) return NULL;
    const hc_vk_func *f = find_func(name);
    if (!f || f->level != 2) return NULL;
    void *host = (void *)hc_real_vkGetDeviceProcAddr(dev, name);   /* respects enabled extensions */
    if (!host) return NULL;
    if (!*f->real) *f->real = host;
    return (PFN_vkVoidFunction)f->thunk;
}

/* ------------------------------------------------------------------ export table */

static hc_export vk_exports[HC_VK_NFUNCS + 4];
static hc_export_table vk_table = { "vulkan-1", vk_exports, 0, NULL };
__attribute__((constructor)) static void vk_register(void)
{
    size_t n = 0;
    for (int i = 0; i < HC_VK_NFUNCS; i++) if (!hidden_func(hc_vk_funcs[i].name)) vk_exports[n++] = (hc_export){ hc_vk_funcs[i].name, hc_vk_funcs[i].thunk };
    vk_exports[n++] = (hc_export){ "vkCreateWin32SurfaceKHR", (void *)hc_vkCreateWin32SurfaceKHR };
    vk_exports[n++] = (hc_export){ "vkGetPhysicalDeviceWin32PresentationSupportKHR", (void *)hc_vkGetPhysicalDeviceWin32PresentationSupportKHR };
    vk_table.count = n;
    hc_register_exports(&vk_table);
}
