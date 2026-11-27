#include <stdio.h>
#include <string.h>
#include "vk_common.h"
int main(void) {
    if (!vk_init()) return 1;
    LOAD(NULL, vkEnumerateInstanceVersion); LOAD(NULL, vkEnumerateInstanceExtensionProperties); LOAD(NULL, vkCreateInstance);
    uint32_t v = 0; vkEnumerateInstanceVersion(&v);
    printf("instance version %u.%u.%u\n", VK_VERSION_MAJOR(v), VK_VERSION_MINOR(v), VK_VERSION_PATCH(v));
    uint32_t n = 0; vkEnumerateInstanceExtensionProperties(NULL, &n, NULL);
    VkExtensionProperties ext[256]; if (n > 256) n = 256; vkEnumerateInstanceExtensionProperties(NULL, &n, ext);
    int win32 = 0, wl = 0; for (uint32_t i = 0; i < n; i++) { if (!strcmp(ext[i].extensionName, "VK_KHR_win32_surface")) win32 = 1; if (strstr(ext[i].extensionName, "wayland")) wl = 1; }
    printf("%u instance extensions, VK_KHR_win32_surface=%d, wayland visible=%d\n", n, win32, wl);
    const char *exts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vkinfo", 1, "titania-test", 1, VK_API_VERSION_1_3 };
    VkInstanceCreateInfo ci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, exts };
    VkInstance inst; VkResult r = vkCreateInstance(&ci, NULL, &inst); printf("vkCreateInstance = %d\n", r); if (r) return 1;
    LOAD(inst, vkEnumeratePhysicalDevices); LOAD(inst, vkGetPhysicalDeviceProperties); LOAD(inst, vkEnumerateDeviceExtensionProperties); LOAD(inst, vkDestroyInstance);
    uint32_t nd = 4; VkPhysicalDevice pds[4]; vkEnumeratePhysicalDevices(inst, &nd, pds);
    for (uint32_t i = 0; i < nd; i++) {
        VkPhysicalDeviceProperties p; vkGetPhysicalDeviceProperties(pds[i], &p);
        uint32_t de = 0; vkEnumerateDeviceExtensionProperties(pds[i], NULL, &de, NULL);
        printf("device %u: %s (Vulkan %u.%u.%u), %u device extensions\n", i, p.deviceName, VK_VERSION_MAJOR(p.apiVersion), VK_VERSION_MINOR(p.apiVersion), VK_VERSION_PATCH(p.apiVersion), de);
    }
    printf("vkGetInstanceProcAddr(vkCreateXlibSurfaceKHR) = %p (hidden)\n", (void *)gipa(inst, "vkCreateXlibSurfaceKHR"));
    vkDestroyInstance(inst, NULL);
    printf("%s\n", win32 && !wl && nd > 0 ? "VKINFO OK" : "VKINFO FAIL");
    return 0;
}
