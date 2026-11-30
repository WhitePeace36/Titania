#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "vk_common.h"
static int fails;
#define CHECKT(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

/* VK_KHR/EXT_calibrated_timestamps: Windows drivers calibrate against QueryPerformanceCounter
 * (VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR); DXVK's present timing and VKD3D-Proton's
 * GetClockCalibration depend on it. Bug: the host's Linux domains were passed through, so neither
 * found a QPC domain (vkd3d-proton: "Failed to calibrate"). */
static void test_calibration(VkInstance inst, VkPhysicalDevice pd, const char *name)
{
    LOAD(inst, vkEnumerateDeviceExtensionProperties); LOAD(inst, vkCreateDevice); LOAD(inst, vkGetDeviceProcAddr);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkGetPhysicalDeviceCalibrateableTimeDomainsKHR); LOAD(inst, vkGetPhysicalDeviceCalibrateableTimeDomainsEXT);
    uint32_t de = 0; vkEnumerateDeviceExtensionProperties(pd, NULL, &de, NULL);
    VkExtensionProperties *ext = calloc(de, sizeof *ext); vkEnumerateDeviceExtensionProperties(pd, NULL, &de, ext);
    int khr = 0, timing = 0;
    for (uint32_t i = 0; i < de; i++) { if (!strcmp(ext[i].extensionName, "VK_KHR_calibrated_timestamps")) khr = 1; if (!strcmp(ext[i].extensionName, "VK_EXT_present_timing")) timing = 1; }
    free(ext);
    printf("%s: VK_KHR_calibrated_timestamps=%d VK_EXT_present_timing=%d\n", name, khr, timing);
    if (!khr || !vkGetPhysicalDeviceCalibrateableTimeDomainsKHR) { printf("%s: no calibrated timestamps, skipped\n", name); return; }

    /* vkGetPhysicalDeviceCalibrateableTimeDomainsKHR: count query, full query, short buffer */
    uint32_t n = 0; VkTimeDomainKHR d[16];
    CHECKT(vkGetPhysicalDeviceCalibrateableTimeDomainsKHR(pd, &n, NULL) == VK_SUCCESS && n > 0 && n <= 16);
    uint32_t m = 16; for (int i = 0; i < 16; i++) d[i] = (VkTimeDomainKHR)0x7777;
    CHECKT(vkGetPhysicalDeviceCalibrateableTimeDomainsKHR(pd, &m, d) == VK_SUCCESS && m == n);
    int qpc = 0, dev = 0, linux_clock = 0;
    for (uint32_t i = 0; i < m; i++) {
        printf("  time domain %d\n", d[i]);
        if (d[i] == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR) qpc++;
        if (d[i] == VK_TIME_DOMAIN_DEVICE_KHR) dev++;
        if (d[i] == VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR || d[i] == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR) linux_clock++;
    }
    CHECKT(qpc == 1);              /* once, as a Windows driver lists it */
    CHECKT(linux_clock == 0);      /* the host's clocks mean nothing to a Windows program */
    CHECKT(d[m] == (VkTimeDomainKHR)0x7777);   /* nothing written past the count */
    if (n > 1) {
        VkTimeDomainKHR s[16]; uint32_t k = 1; s[1] = (VkTimeDomainKHR)0x7777;
        CHECKT(vkGetPhysicalDeviceCalibrateableTimeDomainsKHR(pd, &k, s) == VK_INCOMPLETE && k == 1 && s[0] == d[0] && s[1] == (VkTimeDomainKHR)0x7777);
    }
    uint32_t z = 0;
    CHECKT(vkGetPhysicalDeviceCalibrateableTimeDomainsKHR(pd, &z, d) == VK_INCOMPLETE && z == 0);
    if (vkGetPhysicalDeviceCalibrateableTimeDomainsEXT) {   /* the EXT alias answers the same */
        VkTimeDomainKHR e[16]; uint32_t k = 16;
        CHECKT(vkGetPhysicalDeviceCalibrateableTimeDomainsEXT(pd, &k, e) == VK_SUCCESS && k == n && !memcmp(e, d, n * sizeof *d));
    }

    /* vkGetCalibratedTimestampsKHR: QPC timestamps are QueryPerformanceCounter values */
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qi = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    const char *dexts[] = { "VK_KHR_calibrated_timestamps" };
    VkDeviceCreateInfo ci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qi, 0, NULL, 1, dexts, NULL };
    VkDevice device; VkResult r = vkCreateDevice(pd, &ci, NULL, &device);
    CHECKT(r == VK_SUCCESS); if (r) return;
    PFN_vkGetCalibratedTimestampsKHR gct = (PFN_vkGetCalibratedTimestampsKHR)vkGetDeviceProcAddr(device, "vkGetCalibratedTimestampsKHR");
    PFN_vkDestroyDevice destroy = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(device, "vkDestroyDevice");
    CHECKT(gct != NULL);
    if (gct) {
        VkCalibratedTimestampInfoKHR ti[2] = { { VK_STRUCTURE_TYPE_CALIBRATED_TIMESTAMP_INFO_KHR, NULL, VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR },
                                               { VK_STRUCTURE_TYPE_CALIBRATED_TIMESTAMP_INFO_KHR, NULL, dev ? VK_TIME_DOMAIN_DEVICE_KHR : VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR } };
        uint64_t ts[2] = { 0, 0 }, dev_max = 0; LARGE_INTEGER a, b, f; QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&a); r = gct(device, 2, ti, ts, &dev_max); QueryPerformanceCounter(&b);
        printf("  QPC %lld <= %llu <= %lld, deviation %llu ns\n", a.QuadPart, (unsigned long long)ts[0], b.QuadPart, (unsigned long long)dev_max);
        CHECKT(r == VK_SUCCESS);
        CHECKT(ts[0] >= (uint64_t)a.QuadPart - 1 && ts[0] <= (uint64_t)b.QuadPart + 1);   /* +-1: the 100 ns tick rounding */
        CHECKT(dev_max > 0 && dev_max < 1000000000ull);   /* nanoseconds, not QPC ticks or garbage */
        CHECKT(ti[0].timeDomain == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR);   /* the caller's array is untouched */
        if (!dev) CHECKT(ts[1] >= ts[0] && ts[1] <= (uint64_t)b.QuadPart + 1);
        /* a single QPC entry, and the EXT alias */
        uint64_t one = 0; QueryPerformanceCounter(&a);
        CHECKT(gct(device, 1, ti, &one, &dev_max) == VK_SUCCESS); QueryPerformanceCounter(&b);
        CHECKT(one >= (uint64_t)a.QuadPart - 1 && one <= (uint64_t)b.QuadPart + 1);
        PFN_vkGetCalibratedTimestampsEXT gcte = (PFN_vkGetCalibratedTimestampsEXT)vkGetDeviceProcAddr(device, "vkGetCalibratedTimestampsEXT");
        if (gcte) { QueryPerformanceCounter(&a); CHECKT(gcte(device, 1, ti, &one, &dev_max) == VK_SUCCESS); QueryPerformanceCounter(&b);
                    CHECKT(one >= (uint64_t)a.QuadPart - 1 && one <= (uint64_t)b.QuadPart + 1); }
    }
    destroy(device, NULL);
}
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
        test_calibration(inst, pds[i], p.deviceName);
    }
    printf("vkGetInstanceProcAddr(vkCreateXlibSurfaceKHR) = %p (hidden)\n", (void *)gipa(inst, "vkCreateXlibSurfaceKHR"));
    vkDestroyInstance(inst, NULL);
    printf("%s\n", win32 && !wl && nd > 0 && !fails ? "VKINFO OK" : "VKINFO FAIL");
    return 0;
}
