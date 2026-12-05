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
static int resume_mode, resume_ran;
static void test_calibration(VkInstance inst, VkPhysicalDevice pd, const char *name)
{
    LOAD(inst, vkEnumerateDeviceExtensionProperties); LOAD(inst, vkCreateDevice); LOAD(inst, vkGetDeviceProcAddr);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkGetPhysicalDeviceCalibrateableTimeDomainsKHR); LOAD(inst, vkGetPhysicalDeviceCalibrateableTimeDomainsEXT);
    uint32_t de = 0; vkEnumerateDeviceExtensionProperties(pd, NULL, &de, NULL);
    VkExtensionProperties *ext = calloc(de, sizeof *ext); vkEnumerateDeviceExtensionProperties(pd, NULL, &de, ext);
    int khr = 0, timing = 0, bad_ext = 0;
    for (uint32_t i = 0; i < de; i++) {
        if (!strcmp(ext[i].extensionName, "VK_KHR_calibrated_timestamps")) khr = 1;
        if (!strcmp(ext[i].extensionName, "VK_EXT_present_timing")) timing = 1;
        if (!strcmp(ext[i].extensionName, "VK_GOOGLE_display_timing") ||
            !strcmp(ext[i].extensionName, "VK_KHR_shared_presentable_image") ||
            !strcmp(ext[i].extensionName, "VK_EXT_full_screen_exclusive") ||
            !strcmp(ext[i].extensionName, "VK_AMD_display_native_hdr") ||
            !strcmp(ext[i].extensionName, "VK_KHR_maintenance7")) bad_ext++;
    }
    free(ext);
    CHECKT(bad_ext == 0);   /* incompatible host extensions stay hidden (Wine parity); VK_EXT_present_timing stays exposed */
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
        CHECKT(ts[0] + 2 >= (uint64_t)a.QuadPart && ts[0] <= (uint64_t)b.QuadPart);   /* never ahead of QPC; behind by the tick rounding and at most a tick of the suspended time's */
        CHECKT(dev_max > 0 && dev_max < 1000000000ull);   /* nanoseconds, not QPC ticks or garbage */
        CHECKT(ti[0].timeDomain == VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR);   /* the caller's array is untouched */
        if (!dev) CHECKT(ts[1] >= ts[0] && ts[1] <= (uint64_t)b.QuadPart);
        /* a single QPC entry, and the EXT alias */
        uint64_t one = 0; QueryPerformanceCounter(&a);
        CHECKT(gct(device, 1, ti, &one, &dev_max) == VK_SUCCESS); QueryPerformanceCounter(&b);
        CHECKT(one + 2 >= (uint64_t)a.QuadPart && one <= (uint64_t)b.QuadPart);
        PFN_vkGetCalibratedTimestampsEXT gcte = (PFN_vkGetCalibratedTimestampsEXT)vkGetDeviceProcAddr(device, "vkGetCalibratedTimestampsEXT");
        if (gcte) { QueryPerformanceCounter(&a); CHECKT(gcte(device, 1, ti, &one, &dev_max) == VK_SUCCESS); QueryPerformanceCounter(&b);
                    CHECKT(one + 2 >= (uint64_t)a.QuadPart && one <= (uint64_t)b.QuadPart); }
    }
    /* "vkinfo.exe resume" under TITANIA_TEST_SUSPEND_OFFSET_MS=N@T: calibrations across a host resume. QPC
     * jumps by the suspended time, the driver's CLOCK_MONOTONIC does not: every QPC timestamp still lies
     * between the two QueryPerformanceCounter readings around its call, in the first call after the resume
     * too (DXVK recalibrates in the first frame after a resume and keeps that pair for a second), never ahead
     * of QPC and never backwards.
     * Bug (an earlier version of the conversion): the suspended time came from the tick updater, and
     * calibrations until its next tick lay the whole suspend behind QPC. */
    if (resume_mode && gct) {
        HMODULE kb = LoadLibraryA("kernelbase.dll");
        void (WINAPI *quitp)(ULONGLONG *) = (void *)GetProcAddress(kb, "QueryUnbiasedInterruptTimePrecise");
        CHECKT(quitp != NULL);
        VkCalibratedTimestampInfoKHR ti = { VK_STRUCTURE_TYPE_CALIBRATED_TIMESTAMP_INFO_KHR, NULL, VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR };
        ULONGLONG u0 = 0, u = 0, u_jump = 0; LARGE_INTEGER a, b;
        if (quitp) quitp(&u0);
        QueryPerformanceCounter(&a);
        LONGLONG off0 = a.QuadPart - (LONGLONG)u0;
        char slow[16]; uint64_t slack = 2;   /* TITANIA_TEST_SLOW_CLOCK_US: the suspended time is known to about a clock read */
        if (GetEnvironmentVariableA("TITANIA_TEST_SLOW_CLOCK_US", slow, sizeof slow)) slack += (uint64_t)atoi(slow) * 20;
        uint64_t prev = 0, ts = 0, dm = 0; int jumped = 0, behind = 0, ahead = 0, back = 0, failed = 0; long calls = 0, after = 0;
        while (quitp) {
            QueryPerformanceCounter(&a); VkResult rr = gct(device, 1, &ti, &ts, &dm); QueryPerformanceCounter(&b);
            quitp(&u);
            calls++;
            if (rr != VK_SUCCESS) { failed++; break; }
            if (ts + slack < (uint64_t)a.QuadPart) behind++;   /* at most a tick behind (the bias is rounded down), and the tick rounding */
            if (ts > (uint64_t)b.QuadPart) ahead++;
            if (ts < prev) back++;
            prev = ts;
            if (!jumped && (b.QuadPart - (LONGLONG)u) - off0 >= 3000000000LL) { jumped = 1; u_jump = u; }
            if (jumped) after++;
            if (jumped && u - u_jump > 3000000) break;   /* 300 ms after the resume */
            if (u - u0 > 150000000) break;               /* 15 s: it never came */
        }
        printf("  resume: %ld calibrations (%ld after the resume): %d behind QPC, %d ahead, %d backwards\n", calls, after, behind, ahead, back);
        CHECKT(jumped && after > 100);
        CHECKT(!failed && behind == 0 && ahead == 0 && back == 0);
        resume_ran = 1;
    }
    destroy(device, NULL);
}
/* Many threads look up commands at the same moment, the process's first lookups: every thread finds every one
 * (bug C2: the name table was sorted in place on first use behind a plain flag, so threads that came together
 * sorted it at once and lost entries, or searched it half sorted) */
#define GIPA_THREADS 16
static HANDLE gipa_go; static volatile LONG gipa_missing;
static const char *const gipa_names[] = { "vkCreateInstance", "vkEnumerateInstanceVersion", "vkEnumerateInstanceExtensionProperties", "vkEnumerateInstanceLayerProperties" };
static DWORD WINAPI gipa_thread(void *arg)
{
    (void)arg;
    WaitForSingleObject(gipa_go, INFINITE);
    for (int r = 0; r < 50; r++)
        for (unsigned i = 0; i < sizeof gipa_names / sizeof *gipa_names; i++)
            if (!gipa(NULL, gipa_names[i])) InterlockedIncrement(&gipa_missing);
    return 0;
}
static void test_gipa_race(void)
{
    gipa_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    gipa(NULL, "vkGetInstanceProcAddr");   /* loads the host loader (no table lookup) */
    HANDLE th[GIPA_THREADS];
    for (int t = 0; t < GIPA_THREADS; t++) th[t] = CreateThread(NULL, 0, gipa_thread, NULL, 0, NULL);
    Sleep(50); SetEvent(gipa_go);
    WaitForMultipleObjects(GIPA_THREADS, th, TRUE, INFINITE);
    for (int t = 0; t < GIPA_THREADS; t++) CloseHandle(th[t]);
    CloseHandle(gipa_go);
    printf("concurrent first lookups: %ld missing\n", (long)gipa_missing);
    CHECKT(gipa_missing == 0);
}

/* vkinfo.exe suspend-init: SuspendThread stops a thread while it runs a static's first initialisation (the
 * process's first command lookup sorts the thunk table), then the suspender needs the same static. It must get
 * it (bug C2 review M1: the initialising thread held the static's guard while parked, the suspender waited for
 * it forever; a garbage collector or profiler does exactly this) */
static volatile LONG si_started, si_first;
static DWORD WINAPI si_init_thread(void *arg) { (void)arg; InterlockedExchange(&si_started, 1); si_first = gipa(NULL, "vkCreateInstance") != NULL; return 0; }
static DWORD WINAPI si_user_thread(void *arg) { (void)arg; return gipa(NULL, "vkEnumerateInstanceVersion") != NULL; }
static int test_suspend_in_init(void)
{
    gipa(NULL, "vkGetInstanceProcAddr");   /* the host loader is loaded; the table is not sorted yet */
    HANDLE t = CreateThread(NULL, 0, si_init_thread, NULL, 0, NULL);
    while (!si_started) YieldProcessor();
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&a);
    do QueryPerformanceCounter(&b); while ((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart < 100);   /* into the sort (~1 ms) */
    DWORD prev = SuspendThread(t);
    CHECKT(prev == 0);
    HANDLE u = CreateThread(NULL, 0, si_user_thread, NULL, 0, NULL);   /* the suspender's own lookup */
    DWORD w = WaitForSingleObject(u, 5000);
    printf("lookup while the initialising thread is suspended: %s\n", w == WAIT_OBJECT_0 ? "done" : "blocked");
    CHECKT(w == WAIT_OBJECT_0);
    DWORD ok = 0; GetExitCodeThread(u, &ok); if (w == WAIT_OBJECT_0) CHECKT(ok == 1);
    ResumeThread(t);
    CHECKT(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0 && si_first == 1);
    CHECKT(WaitForSingleObject(u, 5000) == WAIT_OBJECT_0);
    printf("%s\n", !fails ? "VKINFO SUSPEND OK" : "VKINFO SUSPEND FAIL");
    return fails;
}

static uint64_t seen_luids[16];
static int n_seen_luids;
static void test_luid_and_layers(VkInstance inst, VkPhysicalDevice pd, const VkPhysicalDeviceProperties *props, int have_hw_gpu)
{
    LOAD(inst, vkEnumerateDeviceLayerProperties);
    LOAD(inst, vkGetPhysicalDeviceProperties2);
    LOAD(inst, vkGetPhysicalDeviceProperties2KHR);
    uint32_t dl = 99;
    CHECKT(vkEnumerateDeviceLayerProperties(pd, &dl, NULL) == VK_SUCCESS && dl == 0);
    typedef LONG (WINAPI *open_luid_t)(void *);
    typedef LONG (WINAPI *close_t)(void *);
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    open_luid_t open_luid = gdi ? (open_luid_t)GetProcAddress(gdi, "D3DKMTOpenAdapterFromLuid") : NULL;
    close_t close_ad = gdi ? (close_t)GetProcAddress(gdi, "D3DKMTCloseAdapter") : NULL;
    int expect_valid = props->deviceType != VK_PHYSICAL_DEVICE_TYPE_CPU || !have_hw_gpu;
    if (vkGetPhysicalDeviceProperties2) {
        VkPhysicalDeviceIDProperties id = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES };
        VkPhysicalDeviceVulkan11Properties v11 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_PROPERTIES, &id };
        VkPhysicalDeviceProperties2 p2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, &v11 };
        vkGetPhysicalDeviceProperties2(pd, &p2);
        uint32_t lo = 0, hi = 0;
        memcpy(&lo, id.deviceLUID, 4); memcpy(&hi, id.deviceLUID + 4, 4);
        printf("%s (type=%d): LUID valid=%u/%u node=%u/%u luid=%08x:%08x\n",
               props->deviceName, (int)props->deviceType, id.deviceLUIDValid, v11.deviceLUIDValid, id.deviceNodeMask, v11.deviceNodeMask, hi, lo);
        if (expect_valid) {
            CHECKT(id.deviceLUIDValid == VK_TRUE && id.deviceNodeMask == 1 && (lo || hi));
            CHECKT(v11.deviceLUIDValid == VK_TRUE && v11.deviceNodeMask == 1 && !memcmp(v11.deviceLUID, id.deviceLUID, VK_LUID_SIZE));
            uint64_t key = ((uint64_t)hi << 32) | lo;
            for (int k = 0; k < n_seen_luids; k++) CHECKT(seen_luids[k] != key);   /* M1: no two physical devices share a LUID */
            if (n_seen_luids < 16) seen_luids[n_seen_luids++] = key;
            if (open_luid && close_ad) {
                struct { DWORD lo; LONG hi; UINT hAdapter; } d = { lo, (LONG)hi, 0 };
                CHECKT(open_luid(&d) == 0 && d.hAdapter != 0);
                if (d.hAdapter) CHECKT(close_ad(&d.hAdapter) == 0);
            }
        } else {
            /* M1: software ICD (lavapipe) alongside a real PCI GPU must not steal adapter 0's LUID */
            CHECKT(id.deviceLUIDValid == VK_FALSE && v11.deviceLUIDValid == VK_FALSE);
        }
    }
    if (vkGetPhysicalDeviceProperties2KHR) {
        VkPhysicalDeviceIDProperties id = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES };
        VkPhysicalDeviceProperties2 p2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, &id };
        vkGetPhysicalDeviceProperties2KHR(pd, &p2);
        uint32_t lo = 0, hi = 0;
        memcpy(&lo, id.deviceLUID, 4); memcpy(&hi, id.deviceLUID + 4, 4);
        if (expect_valid) CHECKT(id.deviceLUIDValid == VK_TRUE && id.deviceNodeMask == 1 && (lo || hi));
        else CHECKT(id.deviceLUIDValid == VK_FALSE);
    }
}

int main(int argc, char **argv) {
    resume_mode = argc > 1 && !strcmp(argv[1], "resume");
    if (!vk_init()) return 1;
    if (argc > 1 && !strcmp(argv[1], "suspend-init")) return test_suspend_in_init();
    test_gipa_race();
    /* L4: vkGetDeviceProcAddr(NULL, ...) before or after vkCreateInstance must return NULL without crashing */
    {
        PFN_vkGetDeviceProcAddr gdpa_raw = (PFN_vkGetDeviceProcAddr)GetProcAddress(GetModuleHandleA("vulkan-1.dll"), "vkGetDeviceProcAddr");
        if (gdpa_raw) CHECKT(gdpa_raw(VK_NULL_HANDLE, "vkCmdDraw") == NULL);
    }
    LOAD(NULL, vkEnumerateInstanceVersion); LOAD(NULL, vkEnumerateInstanceExtensionProperties);
    LOAD(NULL, vkEnumerateInstanceLayerProperties); LOAD(NULL, vkCreateInstance);
    uint32_t v = 0; vkEnumerateInstanceVersion(&v);
    printf("instance version %u.%u.%u\n", VK_VERSION_MAJOR(v), VK_VERSION_MINOR(v), VK_VERSION_PATCH(v));
    /* host Linux layers must not leak into Windows programs; explicit layers are rejected */
    uint32_t nl = 99;
    CHECKT(vkEnumerateInstanceLayerProperties(&nl, NULL) == VK_SUCCESS && nl == 0);
    {
        const char *bad_layer = "VK_LAYER_NONEXISTENT_WINDOWS_TEST";
        VkApplicationInfo lai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vkinfo", 1, "titania-test", 1, VK_API_VERSION_1_1 };
        VkInstanceCreateInfo lci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &lai, 1, &bad_layer, 0, NULL };
        VkInstance linst = VK_NULL_HANDLE;
        CHECKT(vkCreateInstance(&lci, NULL, &linst) == VK_ERROR_LAYER_NOT_PRESENT);
        uint32_t le = 0;
        CHECKT(vkEnumerateInstanceExtensionProperties(bad_layer, &le, NULL) == VK_ERROR_LAYER_NOT_PRESENT);
    }
    uint32_t n = 0; vkEnumerateInstanceExtensionProperties(NULL, &n, NULL);
    VkExtensionProperties ext[256]; if (n > 256) n = 256; vkEnumerateInstanceExtensionProperties(NULL, &n, ext);
    int win32 = 0, wl = 0, prot = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (!strcmp(ext[i].extensionName, "VK_KHR_win32_surface")) win32 = 1;
        if (strstr(ext[i].extensionName, "wayland")) wl = 1;
        if (!strcmp(ext[i].extensionName, "VK_KHR_surface_protected_capabilities")) prot = 1;
    }
    CHECKT(!prot);
    printf("%u instance extensions, VK_KHR_win32_surface=%d, wayland visible=%d\n", n, win32, wl);
    const char *exts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vkinfo", 1, "titania-test", 1, VK_API_VERSION_1_3 };
    VkInstanceCreateInfo ci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, exts };
    VkInstance inst; VkResult r = vkCreateInstance(&ci, NULL, &inst); printf("vkCreateInstance = %d\n", r); if (r) return 1;
    LOAD(inst, vkEnumeratePhysicalDevices); LOAD(inst, vkGetPhysicalDeviceProperties); LOAD(inst, vkEnumerateDeviceExtensionProperties); LOAD(inst, vkDestroyInstance);
    uint32_t nd = 4; VkPhysicalDevice pds[4]; vkEnumeratePhysicalDevices(inst, &nd, pds);
    VkPhysicalDeviceProperties props[4];
    int have_hw_gpu = 0;
    for (uint32_t i = 0; i < nd; i++) {
        vkGetPhysicalDeviceProperties(pds[i], &props[i]);
        if (props[i].deviceType != VK_PHYSICAL_DEVICE_TYPE_CPU) have_hw_gpu = 1;
    }
    for (uint32_t i = 0; i < nd; i++) {
        uint32_t de = 0; vkEnumerateDeviceExtensionProperties(pds[i], NULL, &de, NULL);
        printf("device %u: %s (Vulkan %u.%u.%u), %u device extensions\n", i, props[i].deviceName, VK_VERSION_MAJOR(props[i].apiVersion), VK_VERSION_MINOR(props[i].apiVersion), VK_VERSION_PATCH(props[i].apiVersion), de);
        test_luid_and_layers(inst, pds[i], &props[i], have_hw_gpu);
        test_calibration(inst, pds[i], props[i].deviceName);
    }
    printf("vkGetInstanceProcAddr(vkCreateXlibSurfaceKHR) = %p (hidden)\n", (void *)gipa(inst, "vkCreateXlibSurfaceKHR"));
    vkDestroyInstance(inst, NULL);
    if (resume_mode) {
        if (!resume_ran) printf("resume: no device with calibrated timestamps, nothing tested\n");
        printf("%s\n", !fails ? "VKINFO RESUME OK" : "VKINFO RESUME FAIL");
        return 0;
    }
    printf("%s\n", win32 && !wl && nd > 0 && !fails ? "VKINFO OK" : "VKINFO FAIL");
    return 0;
}
