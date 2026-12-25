/* LD_PRELOAD between Titania and the Vulkan loader (tests/test_gamma_1440.c): what reaches the driver for a swapchain. Prints
 * "VKWATCH usage U mode M format F submits S presents P" (since the last line) when a swapchain is destroyed. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <vulkan/vulkan.h>

static PFN_vkGetInstanceProcAddr gipa;
static PFN_vkGetDeviceProcAddr gdpa;
static PFN_vkCreateSwapchainKHR create;
static PFN_vkDestroySwapchainKHR destroy;
static PFN_vkQueueSubmit submit;
static PFN_vkQueuePresentKHR present;
static unsigned usage, mode, format, submits, presents;

static VkResult w_create(VkDevice d, const VkSwapchainCreateInfoKHR *ci, const VkAllocationCallbacks *a, VkSwapchainKHR *out)
{
    usage = ci->imageUsage; mode = ci->presentMode; format = ci->imageFormat;
    return create(d, ci, a, out);
}
static void w_destroy(VkDevice d, VkSwapchainKHR s, const VkAllocationCallbacks *a)
{
    printf("VKWATCH usage %#x mode %u format %u submits %u presents %u\n", usage, mode, format, submits, presents);
    fflush(stdout);
    submits = presents = 0;
    destroy(d, s, a);
}
static VkResult w_submit(VkQueue q, uint32_t n, const VkSubmitInfo *s, VkFence f) { submits++; return submit(q, n, s, f); }
static VkResult w_present(VkQueue q, const VkPresentInfoKHR *p) { presents++; return present(q, p); }

static PFN_vkVoidFunction swap(const char *name, PFN_vkVoidFunction p)
{
    static const struct { const char *name; void **next; void *own; } f[] = {
        { "vkCreateSwapchainKHR", (void **)&create, (void *)w_create }, { "vkDestroySwapchainKHR", (void **)&destroy, (void *)w_destroy },
        { "vkQueueSubmit", (void **)&submit, (void *)w_submit }, { "vkQueuePresentKHR", (void **)&present, (void *)w_present } };
    for (int i = 0; p && i < 4; i++) if (!strcmp(name, f[i].name)) { *f[i].next = (void *)p; return (PFN_vkVoidFunction)f[i].own; }
    return p;
}
static PFN_vkVoidFunction w_gdpa(VkDevice d, const char *name) { return swap(name, gdpa(d, name)); }
static PFN_vkVoidFunction w_gipa(VkInstance i, const char *name)
{
    PFN_vkGetInstanceProcAddr g = __atomic_load_n(&gipa, __ATOMIC_ACQUIRE);
    PFN_vkVoidFunction p = g(i, name);
    if (p && !strcmp(name, "vkGetDeviceProcAddr")) { gdpa = (PFN_vkGetDeviceProcAddr)p; return (PFN_vkVoidFunction)w_gdpa; }
    return swap(name, p);
}
void *dlsym(void *lib, const char *name)
{
    static void *(*real)(void *, const char *);
    if (!real) real = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.34");
    if (!real) real = (void *(*)(void *, const char *))dlvsym(RTLD_NEXT, "dlsym", sizeof(void *) == 8 ? "GLIBC_2.2.5" : "GLIBC_2.0");
    void *p = real(lib, name);
    /* Refresh gipa whenever libvulkan.so* is reopened (cold-prefix GPU probe dlcloses it before vulkan-1 loads). */
    if (p && p != (void *)w_gipa && !strcmp(name, "vkGetInstanceProcAddr")) {
        Dl_info di;
        if (dladdr(p, &di) && di.dli_fname && strstr(di.dli_fname, "libvulkan.so")) {
            __atomic_store_n(&gipa, (PFN_vkGetInstanceProcAddr)p, __ATOMIC_RELEASE);
            return (void *)w_gipa;
        }
    }
    return p;
}
