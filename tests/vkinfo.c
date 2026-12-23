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

static VKAPI_ATTR VkBool32 VKAPI_CALL test_dbg_cb(
    VkDebugUtilsMessageSeverityFlagBitsEXT sev, VkDebugUtilsMessageTypeFlagsEXT type,
    const VkDebugUtilsMessengerCallbackDataEXT *data, void *ud)
{
    (void)sev; (void)type; (void)data; (void)ud;
    return VK_FALSE;
}
/* Audit 1.3 (chained pNext debug messenger in vkCreateInstance) + Audit 1.4 (i386 discriminant guards
 * in vkUpdateDescriptorSets and vkCreateGraphicsPipelines with garbage pointers in ignored fields). */
static void test_pnext_and_discriminants(VkInstance inst, VkPhysicalDevice pd, int have_dbg_utils)
{
    if (have_dbg_utils) {
        LOAD(NULL, vkCreateInstance);
        VkDebugUtilsMessengerCreateInfoEXT dm2 = {
            VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT, NULL, 0,
            VK_DEBUG_UTILS_MESSAGE_SEVERITY_ERROR_BIT_EXT,
            VK_DEBUG_UTILS_MESSAGE_TYPE_GENERAL_BIT_EXT,
            test_dbg_cb, (void *)(uintptr_t)0x1234
        };
        VkDebugUtilsMessengerCreateInfoEXT dm1 = {
            VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT, &dm2, 0,
            VK_DEBUG_UTILS_MESSAGE_SEVERITY_WARNING_BIT_EXT,
            VK_DEBUG_UTILS_MESSAGE_TYPE_VALIDATION_BIT_EXT,
            test_dbg_cb, (void *)(uintptr_t)0x5678
        };
        const char *dexts[] = { "VK_EXT_debug_utils" };
        VkApplicationInfo dai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vkinfo-dbg", 1, "titania-test", 1, VK_API_VERSION_1_1 };
        VkInstanceCreateInfo dci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, &dm1, 0, &dai, 0, NULL, 1, dexts };
        VkInstance dinst = VK_NULL_HANDLE;
        VkResult dr = vkCreateInstance(&dci, NULL, &dinst);
        CHECKT(dr == VK_SUCCESS && dinst != VK_NULL_HANDLE);
        if (dr == VK_SUCCESS && dinst != VK_NULL_HANDLE) {
            LOAD(dinst, vkDestroyInstance);
            vkDestroyInstance(dinst, NULL);
        }
    }

    LOAD(inst, vkCreateDevice); LOAD(inst, vkGetDeviceProcAddr); LOAD(inst, vkGetPhysicalDeviceMemoryProperties);
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qi = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qi, 0, NULL, 0, NULL, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    VkResult r = vkCreateDevice(pd, &dci, NULL, &dev);
    CHECKT(r == VK_SUCCESS && dev != VK_NULL_HANDLE);
    if (r != VK_SUCCESS || !dev) return;

#define DLOAD(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
    DLOAD(vkDestroyDevice);
    DLOAD(vkCreateBuffer); DLOAD(vkDestroyBuffer); DLOAD(vkGetBufferMemoryRequirements);
    DLOAD(vkAllocateMemory); DLOAD(vkFreeMemory); DLOAD(vkBindBufferMemory);
    DLOAD(vkCreateDescriptorSetLayout); DLOAD(vkDestroyDescriptorSetLayout);
    DLOAD(vkCreateDescriptorPool); DLOAD(vkDestroyDescriptorPool);
    DLOAD(vkAllocateDescriptorSets); DLOAD(vkUpdateDescriptorSets);
    DLOAD(vkCreateShaderModule); DLOAD(vkDestroyShaderModule);
    DLOAD(vkCreatePipelineLayout); DLOAD(vkDestroyPipelineLayout);
    DLOAD(vkCreateRenderPass); DLOAD(vkDestroyRenderPass);
    DLOAD(vkCreateGraphicsPipelines); DLOAD(vkDestroyPipeline);
#undef DLOAD

    /* 1. vkUpdateDescriptorSets with UNIFORM_BUFFER and garbage pointers in pImageInfo / pTexelBufferView */
    VkBufferCreateInfo bci = { VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, NULL, 0, 256, VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL };
    VkBuffer buf = VK_NULL_HANDLE;
    CHECKT(vkCreateBuffer(dev, &bci, NULL, &buf) == VK_SUCCESS);
    VkMemoryRequirements req; memset(&req, 0, sizeof req);
    vkGetBufferMemoryRequirements(dev, buf, &req);
    VkPhysicalDeviceMemoryProperties mp; memset(&mp, 0, sizeof mp);
    vkGetPhysicalDeviceMemoryProperties(pd, &mp);
    uint32_t mtype = 0;
    for (uint32_t i = 0; i < mp.memoryTypeCount; i++) { if (req.memoryTypeBits & (1u << i)) { mtype = i; break; } }
    VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, req.size, mtype };
    VkDeviceMemory mem = VK_NULL_HANDLE;
    CHECKT(vkAllocateMemory(dev, &mai, NULL, &mem) == VK_SUCCESS);
    CHECKT(vkBindBufferMemory(dev, buf, mem, 0) == VK_SUCCESS);

    VkDescriptorSetLayoutBinding bind = { 0, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 1, VK_SHADER_STAGE_VERTEX_BIT, NULL };
    VkDescriptorSetLayoutCreateInfo dslci = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, NULL, 0, 1, &bind };
    VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
    CHECKT(vkCreateDescriptorSetLayout(dev, &dslci, NULL, &dsl) == VK_SUCCESS);
    VkDescriptorPoolSize psz = { VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 1 };
    VkDescriptorPoolCreateInfo dpci = { VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, NULL, 0, 1, 1, &psz };
    VkDescriptorPool dp = VK_NULL_HANDLE;
    CHECKT(vkCreateDescriptorPool(dev, &dpci, NULL, &dp) == VK_SUCCESS);
    VkDescriptorSetAllocateInfo dsai = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, NULL, dp, 1, &dsl };
    VkDescriptorSet ds = VK_NULL_HANDLE;
    CHECKT(vkAllocateDescriptorSets(dev, &dsai, &ds) == VK_SUCCESS);

    VkDescriptorBufferInfo dbi = { buf, 0, 256 };
    VkWriteDescriptorSet wds = {
        VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, ds, 0, 0, 1, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,
        (const VkDescriptorImageInfo *)(uintptr_t)0xdeadbeefu,
        &dbi,
        (const VkBufferView *)(uintptr_t)0xdeadbeefu
    };
    vkUpdateDescriptorSets(dev, 1, &wds, 0, NULL);

    vkDestroyDescriptorPool(dev, dp, NULL);
    vkDestroyDescriptorSetLayout(dev, dsl, NULL);
    vkDestroyBuffer(dev, buf, NULL);
    vkFreeMemory(dev, mem, NULL);

    /* 2. vkCreateGraphicsPipelines with rasterizerDiscardEnable=TRUE, vertex-only stage, and garbage
     * pointers in pTessellationState / pViewportState / pMultisampleState / pDepthStencilState / pColorBlendState */
    static const uint32_t vs_spv[] = {
        0x07230203u, 0x00010000u, 0x0008000bu, 0x00000014u, 0x00000000u, 0x00020011u, 0x00000001u, 0x0006000bu,
        0x00000001u, 0x4c534c47u, 0x6474732eu, 0x3035342eu, 0x00000000u, 0x0003000eu, 0x00000000u, 0x00000001u,
        0x0006000fu, 0x00000000u, 0x00000004u, 0x6e69616du, 0x00000000u, 0x0000000du, 0x00030003u, 0x00000002u,
        0x000001c2u, 0x00040005u, 0x00000004u, 0x6e69616du, 0x00000000u, 0x00060005u, 0x0000000bu, 0x505f6c67u,
        0x65567265u, 0x78657472u, 0x00000000u, 0x00060006u, 0x0000000bu, 0x00000000u, 0x505f6c67u, 0x7469736fu,
        0x006e6f69u, 0x00070006u, 0x0000000bu, 0x00000001u, 0x505f6c67u, 0x746e696fu, 0x657a6953u, 0x00000000u,
        0x00070006u, 0x0000000bu, 0x00000002u, 0x435f6c67u, 0x4470696cu, 0x61747369u, 0x0065636eu, 0x00070006u,
        0x0000000bu, 0x00000003u, 0x435f6c67u, 0x446c6c75u, 0x61747369u, 0x0065636eu, 0x00030005u, 0x0000000du,
        0x00000000u, 0x00030047u, 0x0000000bu, 0x00000002u, 0x00050048u, 0x0000000bu, 0x00000000u, 0x0000000bu,
        0x00000000u, 0x00050048u, 0x0000000bu, 0x00000001u, 0x0000000bu, 0x00000001u, 0x00050048u, 0x0000000bu,
        0x00000002u, 0x0000000bu, 0x00000003u, 0x00050048u, 0x0000000bu, 0x00000003u, 0x0000000bu, 0x00000004u,
        0x00020013u, 0x00000002u, 0x00030021u, 0x00000003u, 0x00000002u, 0x00030016u, 0x00000006u, 0x00000020u,
        0x00040017u, 0x00000007u, 0x00000006u, 0x00000004u, 0x00040015u, 0x00000008u, 0x00000020u, 0x00000000u,
        0x0004002bu, 0x00000008u, 0x00000009u, 0x00000001u, 0x0004001cu, 0x0000000au, 0x00000006u, 0x00000009u,
        0x0006001eu, 0x0000000bu, 0x00000007u, 0x00000006u, 0x0000000au, 0x0000000au, 0x00040020u, 0x0000000cu,
        0x00000003u, 0x0000000bu, 0x0004003bu, 0x0000000cu, 0x0000000du, 0x00000003u, 0x00040015u, 0x0000000eu,
        0x00000020u, 0x00000001u, 0x0004002bu, 0x0000000eu, 0x0000000fu, 0x00000000u, 0x0004002bu, 0x00000006u,
        0x00000010u, 0x00000000u, 0x0007002cu, 0x00000007u, 0x00000011u, 0x00000010u, 0x00000010u, 0x00000010u,
        0x00000010u, 0x00040020u, 0x00000012u, 0x00000003u, 0x00000007u, 0x00050036u, 0x00000002u, 0x00000004u,
        0x00000000u, 0x00000003u, 0x000200f8u, 0x00000005u, 0x00050041u, 0x00000012u, 0x00000013u, 0x0000000du,
        0x0000000fu, 0x0003003eu, 0x00000013u, 0x00000011u, 0x000100fdu, 0x00010038u,
    };
    VkShaderModuleCreateInfo smci = { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0, sizeof vs_spv, vs_spv };
    VkShaderModule sm = VK_NULL_HANDLE;
    CHECKT(vkCreateShaderModule(dev, &smci, NULL, &sm) == VK_SUCCESS);
    VkPipelineLayoutCreateInfo plci = { VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, NULL, 0, 0, NULL, 0, NULL };
    VkPipelineLayout pl = VK_NULL_HANDLE;
    CHECKT(vkCreatePipelineLayout(dev, &plci, NULL, &pl) == VK_SUCCESS);
    VkSubpassDescription subpass = { 0, VK_PIPELINE_BIND_POINT_GRAPHICS, 0, NULL, 0, NULL, NULL, NULL, 0, NULL };
    VkRenderPassCreateInfo rpci = { VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO, NULL, 0, 0, NULL, 1, &subpass, 0, NULL };
    VkRenderPass rp = VK_NULL_HANDLE;
    CHECKT(vkCreateRenderPass(dev, &rpci, NULL, &rp) == VK_SUCCESS);

    VkPipelineShaderStageCreateInfo st = { VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, NULL, 0, VK_SHADER_STAGE_VERTEX_BIT, sm, "main", NULL };
    VkPipelineVertexInputStateCreateInfo vis = { VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO, NULL, 0, 0, NULL, 0, NULL };
    VkPipelineInputAssemblyStateCreateInfo ias = { VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO, NULL, 0, VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST, VK_FALSE };
    VkPipelineRasterizationStateCreateInfo rs = {
        VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO, NULL, 0,
        VK_FALSE, VK_TRUE /* rasterizerDiscardEnable */, VK_POLYGON_MODE_FILL, VK_CULL_MODE_NONE,
        VK_FRONT_FACE_COUNTER_CLOCKWISE, VK_FALSE, 0.0f, 0.0f, 0.0f, 1.0f
    };
    VkGraphicsPipelineCreateInfo gpci = {
        VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO, NULL, 0,
        1, &st, &vis, &ias,
        (const VkPipelineTessellationStateCreateInfo *)(uintptr_t)0xdeadbeefu,
        (const VkPipelineViewportStateCreateInfo *)(uintptr_t)0xdeadbeefu,
        &rs,
        (const VkPipelineMultisampleStateCreateInfo *)(uintptr_t)0xdeadbeefu,
        (const VkPipelineDepthStencilStateCreateInfo *)(uintptr_t)0xdeadbeefu,
        (const VkPipelineColorBlendStateCreateInfo *)(uintptr_t)0xdeadbeefu,
        NULL, pl, rp, 0, VK_NULL_HANDLE, -1
    };
    VkPipeline pipe = VK_NULL_HANDLE;
    CHECKT(vkCreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gpci, NULL, &pipe) == VK_SUCCESS && pipe != VK_NULL_HANDLE);
    if (pipe) vkDestroyPipeline(dev, pipe, NULL);
    vkDestroyRenderPass(dev, rp, NULL);
    vkDestroyPipelineLayout(dev, pl, NULL);
    vkDestroyShaderModule(dev, sm, NULL);
    vkDestroyDevice(dev, NULL);

    /* 3. Review A-H4 (i386 GPL masks): vertex-input-only graphics pipeline library with
     * VkPipelineCreateFlags2CreateInfo (or flags), garbage stageCount/pStages, and composite link
     * via VkPipelineLibraryCreateInfoKHR with garbage vertex-input/stages pointers. */
    LOAD(inst, vkEnumerateDeviceExtensionProperties);
    uint32_t nde = 0; vkEnumerateDeviceExtensionProperties(pd, NULL, &nde, NULL);
    VkExtensionProperties *dexts = nde ? calloc(nde, sizeof *dexts) : NULL;
    if (dexts) vkEnumerateDeviceExtensionProperties(pd, NULL, &nde, dexts);
    int have_gpl = 0, have_pl = 0, have_m5 = 0;
    for (uint32_t i = 0; i < nde; i++) {
        if (!strcmp(dexts[i].extensionName, "VK_EXT_graphics_pipeline_library")) have_gpl = 1;
        if (!strcmp(dexts[i].extensionName, "VK_KHR_pipeline_library")) have_pl = 1;
        if (!strcmp(dexts[i].extensionName, "VK_KHR_maintenance5")) have_m5 = 1;
    }
    free(dexts);
    if (have_gpl && have_pl) {
        const char *gexts[3]; uint32_t ngexts = 0;
        gexts[ngexts++] = "VK_KHR_pipeline_library";
        gexts[ngexts++] = "VK_EXT_graphics_pipeline_library";
        if (have_m5) gexts[ngexts++] = "VK_KHR_maintenance5";
        VkPhysicalDeviceMaintenance5Features m5f = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_5_FEATURES, NULL, VK_TRUE };
        VkPhysicalDeviceGraphicsPipelineLibraryFeaturesEXT gplf = {
            VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_GRAPHICS_PIPELINE_LIBRARY_FEATURES_EXT, have_m5 ? (void *)&m5f : NULL, VK_TRUE
        };
        VkDeviceCreateInfo gdci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &gplf, 0, 1, &qi, 0, NULL, ngexts, gexts, NULL };
        VkDevice gdev = VK_NULL_HANDLE;
        if (vkCreateDevice(pd, &gdci, NULL, &gdev) == VK_SUCCESS && gdev) {
            PFN_vkCreateGraphicsPipelines cgp = (PFN_vkCreateGraphicsPipelines)vkGetDeviceProcAddr(gdev, "vkCreateGraphicsPipelines");
            PFN_vkDestroyPipeline dp_fn = (PFN_vkDestroyPipeline)vkGetDeviceProcAddr(gdev, "vkDestroyPipeline");
            PFN_vkDestroyDevice dd_fn = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(gdev, "vkDestroyDevice");
            VkPipelineCreateFlags2CreateInfo f2 = { VK_STRUCTURE_TYPE_PIPELINE_CREATE_FLAGS_2_CREATE_INFO, NULL, VK_PIPELINE_CREATE_2_LIBRARY_BIT_KHR };
            VkGraphicsPipelineLibraryCreateInfoEXT vi_gpl = {
                VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_LIBRARY_CREATE_INFO_EXT,
                have_m5 ? (const void *)&f2 : NULL,
                VK_GRAPHICS_PIPELINE_LIBRARY_VERTEX_INPUT_INTERFACE_BIT_EXT
            };
            VkGraphicsPipelineCreateInfo vi_ci = {
                VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO, &vi_gpl,
                have_m5 ? 0u : (VkPipelineCreateFlags)VK_PIPELINE_CREATE_LIBRARY_BIT_KHR,
                sizeof(void *) == 4 ? 99u : 0u, (const VkPipelineShaderStageCreateInfo *)(uintptr_t)0xdeadbeefu,
                &vis, &ias,
                (const VkPipelineTessellationStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                (const VkPipelineViewportStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                (const VkPipelineRasterizationStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                (const VkPipelineMultisampleStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                (const VkPipelineDepthStencilStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                (const VkPipelineColorBlendStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                NULL, VK_NULL_HANDLE, VK_NULL_HANDLE, 0, VK_NULL_HANDLE, -1
            };
            VkPipeline vi_lib = VK_NULL_HANDLE;
            VkResult vr = cgp(gdev, VK_NULL_HANDLE, 1, &vi_ci, NULL, &vi_lib);
            CHECKT(vr == VK_SUCCESS && vi_lib != VK_NULL_HANDLE);
            if (vi_lib != VK_NULL_HANDLE) {
                /* Composite library linking vi_lib with garbage VI/IA/stages pointers */
                VkPipelineLibraryCreateInfoKHR link_info = {
                    VK_STRUCTURE_TYPE_PIPELINE_LIBRARY_CREATE_INFO_KHR,
                    have_m5 ? (const void *)&f2 : NULL,
                    1, &vi_lib
                };
                VkGraphicsPipelineCreateInfo link_ci = {
                    VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO, &link_info,
                    have_m5 ? 0u : (VkPipelineCreateFlags)VK_PIPELINE_CREATE_LIBRARY_BIT_KHR,
                    sizeof(void *) == 4 ? 77u : 0u, (const VkPipelineShaderStageCreateInfo *)(uintptr_t)0xdeadbeefu,
                    (const VkPipelineVertexInputStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                    (const VkPipelineInputAssemblyStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                    (const VkPipelineTessellationStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                    (const VkPipelineViewportStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                    (const VkPipelineRasterizationStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                    (const VkPipelineMultisampleStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                    (const VkPipelineDepthStencilStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                    (const VkPipelineColorBlendStateCreateInfo *)(uintptr_t)0xdeadbeefu,
                    NULL,
                    VK_NULL_HANDLE, VK_NULL_HANDLE, 0, VK_NULL_HANDLE, -1
                };
                VkPipeline comp_lib = VK_NULL_HANDLE;
                VkResult lr = cgp(gdev, VK_NULL_HANDLE, 1, &link_ci, NULL, &comp_lib);
                CHECKT(lr == VK_SUCCESS && comp_lib != VK_NULL_HANDLE);
                if (comp_lib) dp_fn(gdev, comp_lib, NULL);
                dp_fn(gdev, vi_lib, NULL);
            }
            dd_fn(gdev, NULL);
        }
    }
}

/* Exercise both single-ICD multi-device direct dispatch (two devices on the same GPU) and
 * multi-ICD downgrade (when multiple physical devices/ICDs are present) across hot commands
 * such as vkAllocateDescriptorSets, plus surviving vkDestroyDevice of the first device. */
static void test_multi_device_dispatch_pair(VkInstance inst, VkPhysicalDevice pd0, VkPhysicalDevice pd1)
{
    LOAD(inst, vkCreateDevice); LOAD(inst, vkGetDeviceProcAddr);
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 0, NULL, NULL };
    VkDevice d0 = VK_NULL_HANDLE, d1 = VK_NULL_HANDLE;
    if (vkCreateDevice(pd0, &dci, NULL, &d0) != VK_SUCCESS) return;
    /* Pin vkDeviceWaitIdle to d0's direct ICD pointer BEFORE creating d1, then invoke it on d1
     * via vkGetInstanceProcAddr without calling vkGetDeviceProcAddr(d1, "vkDeviceWaitIdle") first
     * (H1 regression: vkCreateDevice must detect a second ICD and downgrade DEV_DIRECT pointers). */
    PFN_vkDeviceWaitIdle dwi0 = (PFN_vkDeviceWaitIdle)vkGetDeviceProcAddr(d0, "vkDeviceWaitIdle");
    CHECKT(dwi0 != NULL && dwi0(d0) == VK_SUCCESS);
    if (vkCreateDevice(pd1, &dci, NULL, &d1) != VK_SUCCESS) {
        PFN_vkDestroyDevice dd0 = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(d0, "vkDestroyDevice");
        if (dd0) dd0(d0, NULL);
        return;
    }
    PFN_vkDeviceWaitIdle dwi_inst = (PFN_vkDeviceWaitIdle)gipa(inst, "vkDeviceWaitIdle");
    CHECKT(dwi_inst != NULL && dwi_inst(d1) == VK_SUCCESS);
    PFN_vkCreateDescriptorPool cdp0 = (PFN_vkCreateDescriptorPool)vkGetDeviceProcAddr(d0, "vkCreateDescriptorPool");
    PFN_vkCreateDescriptorPool cdp1 = (PFN_vkCreateDescriptorPool)vkGetDeviceProcAddr(d1, "vkCreateDescriptorPool");
    PFN_vkCreateDescriptorSetLayout cdsl0 = (PFN_vkCreateDescriptorSetLayout)vkGetDeviceProcAddr(d0, "vkCreateDescriptorSetLayout");
    PFN_vkCreateDescriptorSetLayout cdsl1 = (PFN_vkCreateDescriptorSetLayout)vkGetDeviceProcAddr(d1, "vkCreateDescriptorSetLayout");
    PFN_vkAllocateDescriptorSets ads0 = (PFN_vkAllocateDescriptorSets)vkGetDeviceProcAddr(d0, "vkAllocateDescriptorSets");
    PFN_vkAllocateDescriptorSets ads1 = (PFN_vkAllocateDescriptorSets)vkGetDeviceProcAddr(d1, "vkAllocateDescriptorSets");
    PFN_vkDestroyDescriptorPool ddp0 = (PFN_vkDestroyDescriptorPool)vkGetDeviceProcAddr(d0, "vkDestroyDescriptorPool");
    PFN_vkDestroyDescriptorPool ddp1 = (PFN_vkDestroyDescriptorPool)vkGetDeviceProcAddr(d1, "vkDestroyDescriptorPool");
    PFN_vkDestroyDescriptorSetLayout ddsl0 = (PFN_vkDestroyDescriptorSetLayout)vkGetDeviceProcAddr(d0, "vkDestroyDescriptorSetLayout");
    PFN_vkDestroyDescriptorSetLayout ddsl1 = (PFN_vkDestroyDescriptorSetLayout)vkGetDeviceProcAddr(d1, "vkDestroyDescriptorSetLayout");
    PFN_vkDestroyDevice dd0 = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(d0, "vkDestroyDevice");
    PFN_vkDestroyDevice dd1 = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(d1, "vkDestroyDevice");
    CHECKT(cdp0 && cdp1 && cdsl0 && cdsl1 && ads0 && ads1 && ddp0 && ddp1 && ddsl0 && ddsl1 && dd0 && dd1);
    if (cdp0 && cdp1 && cdsl0 && cdsl1 && ads0 && ads1 && ddp0 && ddp1 && ddsl0 && ddsl1 && dd0 && dd1) {
        VkDescriptorPoolSize ps = { VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 4 };
        VkDescriptorPoolCreateInfo dpci = { VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, NULL, 0, 4, 1, &ps };
        VkDescriptorSetLayoutBinding lb = { 0, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 1, VK_SHADER_STAGE_VERTEX_BIT, NULL };
        VkDescriptorSetLayoutCreateInfo dlci = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, NULL, 0, 1, &lb };
        VkDescriptorPool p0 = VK_NULL_HANDLE, p1 = VK_NULL_HANDLE;
        VkDescriptorSetLayout l0 = VK_NULL_HANDLE, l1 = VK_NULL_HANDLE;
        CHECKT(cdp0(d0, &dpci, NULL, &p0) == VK_SUCCESS);
        CHECKT(cdp1(d1, &dpci, NULL, &p1) == VK_SUCCESS);
        CHECKT(cdsl0(d0, &dlci, NULL, &l0) == VK_SUCCESS);
        CHECKT(cdsl1(d1, &dlci, NULL, &l1) == VK_SUCCESS);
        VkDescriptorSet s0 = VK_NULL_HANDLE, s1 = VK_NULL_HANDLE, s1b = VK_NULL_HANDLE;
        VkDescriptorSetAllocateInfo ai0 = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, NULL, p0, 1, &l0 };
        VkDescriptorSetAllocateInfo ai1 = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, NULL, p1, 1, &l1 };
        CHECKT(ads0(d0, &ai0, &s0) == VK_SUCCESS && s0 != VK_NULL_HANDLE);
        CHECKT(ads1(d1, &ai1, &s1) == VK_SUCCESS && s1 != VK_NULL_HANDLE);
        /* Destroy device 0 and verify device 1 keeps dispatching cleanly */
        ddsl0(d0, l0, NULL); ddp0(d0, p0, NULL); dd0(d0, NULL); d0 = VK_NULL_HANDLE;
        CHECKT(ads1(d1, &ai1, &s1b) == VK_SUCCESS && s1b != VK_NULL_HANDLE);
        ddsl1(d1, l1, NULL); ddp1(d1, p1, NULL); dd1(d1, NULL); d1 = VK_NULL_HANDLE;
    }
    if (d0 && dd0) dd0(d0, NULL);
    if (d1 && dd1) dd1(d1, NULL);
}

/* Topic 403: Multi-instance lifecycle & probe-instance teardown safety:
 * creating/destroying probe VkInstances (with different or no extensions, including concurrently
 * on background threads) must never break vkGetPhysicalDeviceWin32PresentationSupportKHR,
 * vkGetInstanceProcAddr, or device creation on surviving instances, and passing a destroyed
 * instance to vkGetInstanceProcAddr must return NULL cleanly without UAF. */
typedef VkBool32 (VKAPI_PTR *PFN_vkGetPhysicalDeviceWin32PresentationSupportKHR_)(VkPhysicalDevice, uint32_t);
static volatile LONG probe_stop;
static LONG probe_fails;
static DWORD WINAPI probe_inst_churn_thread(void *arg)
{
    (void)arg;
    PFN_vkCreateInstance ci_fn = (PFN_vkCreateInstance)gipa(NULL, "vkCreateInstance");
    if (!ci_fn) return 0;
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vkinfo-probe", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    for (int iter = 0; iter < 12 && !InterlockedCompareExchange(&probe_stop, 0, 0); iter++) {
        VkInstance p = VK_NULL_HANDLE;
        if (ci_fn(&ci, NULL, &p) != VK_SUCCESS || !p) {
            InterlockedIncrement(&probe_fails);
            break;
        }
        PFN_vkEnumeratePhysicalDevices epd = (PFN_vkEnumeratePhysicalDevices)gipa(p, "vkEnumeratePhysicalDevices");
        PFN_vkDestroyInstance di = (PFN_vkDestroyInstance)gipa(p, "vkDestroyInstance");
        uint32_t n = 4; VkPhysicalDevice pds[4];
        if (epd) epd(p, &n, pds);
        if (di) di(p, NULL);
    }
    return 0;
}

static void test_multi_instance_probe_teardown(VkInstance main_inst, VkPhysicalDevice main_pd)
{
    LOAD(NULL, vkCreateInstance);
    LOAD(main_inst, vkDestroyInstance);
    LOAD(main_inst, vkGetPhysicalDeviceProperties);
    LOAD(main_inst, vkEnumeratePhysicalDevices);
    LOAD(main_inst, vkEnumeratePhysicalDeviceGroups);
    LOAD(main_inst, vkCreateDevice);
    LOAD(main_inst, vkGetDeviceProcAddr);
    PFN_vkGetPhysicalDeviceWin32PresentationSupportKHR_ win32_pres =
        (PFN_vkGetPhysicalDeviceWin32PresentationSupportKHR_)gipa(main_inst, "vkGetPhysicalDeviceWin32PresentationSupportKHR");
    CHECKT(win32_pres != NULL);

    /* VK_EXT_headless_surface is Titania's own (other processes' windows): neither listed nor enableable, as winevulkan */
    {
        LOAD(NULL, vkEnumerateInstanceExtensionProperties);
        uint32_t ie = 0;
        vkEnumerateInstanceExtensionProperties(NULL, &ie, NULL);
        VkExtensionProperties *iext = calloc(ie ? ie : 1, sizeof *iext);
        CHECKT(iext && vkEnumerateInstanceExtensionProperties(NULL, &ie, iext) == VK_SUCCESS);
        int headless = 0, win32 = 0;
        for (uint32_t i = 0; iext && i < ie; i++) {
            if (!strcmp(iext[i].extensionName, "VK_EXT_headless_surface")) headless = 1;
            if (!strcmp(iext[i].extensionName, "VK_KHR_win32_surface")) win32 = 1;
        }
        free(iext);
        CHECKT(!headless && win32);
        const char *hn = "VK_EXT_headless_surface";
        VkInstanceCreateInfo hci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, NULL, 0, NULL, 1, &hn };
        VkInstance hinst = VK_NULL_HANDLE;
        CHECKT(vkCreateInstance(&hci, NULL, &hinst) == VK_ERROR_EXTENSION_NOT_PRESENT);
    }

    /* Exercise vkEnumeratePhysicalDeviceGroups mapping path if available (Vulkan 1.1+) */
    if (vkEnumeratePhysicalDeviceGroups) {
        uint32_t gc = 0;
        VkResult gr = vkEnumeratePhysicalDeviceGroups(main_inst, &gc, NULL);
        if (gr == VK_SUCCESS && gc > 0) {
            if (gc > 8) gc = 8;
            VkPhysicalDeviceGroupProperties gps[8];
            for (uint32_t i = 0; i < gc; i++) { memset(&gps[i], 0, sizeof gps[i]); gps[i].sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_GROUP_PROPERTIES; }
            CHECKT(vkEnumeratePhysicalDeviceGroups(main_inst, &gc, gps) == VK_SUCCESS || gc > 0);
        }
    }

    /* Create a 0-extension probe instance (no VK_KHR_win32_surface) alongside main_inst */
    VkApplicationInfo pai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "probe", 1, "titania-test", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo pci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &pai, 0, NULL, 0, NULL };
    VkInstance probe1 = VK_NULL_HANDLE, probe2 = VK_NULL_HANDLE;
    CHECKT(vkCreateInstance(&pci, NULL, &probe1) == VK_SUCCESS && probe1 != VK_NULL_HANDLE);
    CHECKT(vkCreateInstance(&pci, NULL, &probe2) == VK_SUCCESS && probe2 != VK_NULL_HANDLE);

    if (probe1) {
        uint32_t pn = 4; VkPhysicalDevice ppds[4];
        CHECKT(vkEnumeratePhysicalDevices(probe1, &pn, ppds) == VK_SUCCESS && pn > 0);
        /* M2: querying win32 presentation support on a 0-extension probe instance's VkPhysicalDevice
         * must NOT invoke main_inst's Wayland trampoline with probe1's VkPhysicalDevice. */
        if (pn > 0 && win32_pres) CHECKT(win32_pres(ppds[0], 0) == VK_TRUE);
    }
    /* Query main_pd presentation support while 0-extension probe instances are the newest instances */
    if (win32_pres) (void)win32_pres(main_pd, 0);

    /* Destroy probe1 then probe2, then verify stale instance lookup returns NULL safely (including win32_func, L1) */
    if (probe1) {
        vkDestroyInstance(probe1, NULL);
        CHECKT(gipa(probe1, "vkEnumeratePhysicalDevices") == NULL);
        CHECKT(gipa(probe1, "vkCreateWin32SurfaceKHR") == NULL);
        CHECKT(gipa(probe1, "vkGetPhysicalDeviceWin32PresentationSupportKHR") == NULL);
    }
    if (probe2) {
        vkDestroyInstance(probe2, NULL);
        CHECKT(gipa(probe2, "vkEnumeratePhysicalDevices") == NULL);
    }

    /* Concurrent probe-instance churn thread racing against main_inst queries */
    probe_stop = 0; probe_fails = 0;
    HANDLE th = CreateThread(NULL, 0, probe_inst_churn_thread, NULL, 0, NULL);
    CHECKT(th != NULL);
    for (int i = 0; i < 64; i++) {
        VkPhysicalDeviceProperties p;
        vkGetPhysicalDeviceProperties(main_pd, &p);
        CHECKT(p.deviceName[0] != 0);
        CHECKT(gipa(main_inst, "vkGetPhysicalDeviceProperties") != NULL);
        if (win32_pres) (void)win32_pres(main_pd, 0);
    }
    InterlockedExchange(&probe_stop, 1);
    if (th) { WaitForSingleObject(th, 30000); CloseHandle(th); }
    CHECKT(probe_fails == 0);

    /* Surviving main_inst can still create and destroy a logical device cleanly */
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 0, NULL, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    CHECKT(vkCreateDevice(main_pd, &dci, NULL, &dev) == VK_SUCCESS && dev != VK_NULL_HANDLE);
    if (dev) {
        PFN_vkDeviceWaitIdle dwi = (PFN_vkDeviceWaitIdle)vkGetDeviceProcAddr(dev, "vkDeviceWaitIdle");
        PFN_vkDestroyDevice dd = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(dev, "vkDestroyDevice");
        CHECKT(dwi && dwi(dev) == VK_SUCCESS);
        if (dd) {
            dd(VK_NULL_HANDLE, NULL);   /* spec no-op */
            dd(dev, NULL);
        }
    }
    vkDestroyInstance(VK_NULL_HANDLE, NULL);   /* spec no-op */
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
    int win32 = 0, wl = 0, prot = 0, dbg_utils = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (!strcmp(ext[i].extensionName, "VK_KHR_win32_surface")) win32 = 1;
        if (strstr(ext[i].extensionName, "wayland")) wl = 1;
        if (!strcmp(ext[i].extensionName, "VK_KHR_surface_protected_capabilities")) prot = 1;
        if (!strcmp(ext[i].extensionName, "VK_EXT_debug_utils")) dbg_utils = 1;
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
    if (nd > 0 && !resume_mode) {
        test_pnext_and_discriminants(inst, pds[0], dbg_utils);
        test_multi_device_dispatch_pair(inst, pds[0], pds[0]);
        if (nd > 1) test_multi_device_dispatch_pair(inst, pds[0], pds[1]);
        test_multi_instance_probe_teardown(inst, pds[0]);
    }
    printf("vkGetInstanceProcAddr(vkCreateXlibSurfaceKHR) = %p (hidden)\n", (void *)gipa(inst, "vkCreateXlibSurfaceKHR"));
    vkDestroyInstance(inst, NULL);
    if (resume_mode) {
        if (!resume_ran) printf("resume: no device with calibrated timestamps, nothing tested\n");
        printf("%s\n", !fails ? "VKINFO RESUME OK" : "VKINFO RESUME FAIL");
        return fails != 0;
    }
    int ok = win32 && !wl && nd > 0 && !fails;
    printf("%s\n", ok ? "VKINFO OK" : "VKINFO FAIL");
    return !ok;
}
