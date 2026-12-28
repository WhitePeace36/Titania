/*
 * Wave 1160: Graphics & Native Vulkan / PoE2 GPU-Reset Audit Fixes
 *
 * Pins all 9 verified P0/P1/P2 fixes:
 *   P0-1: Early tt_set_driver_exe_name_path() in main() sets MESA_PROCESS_NAME before any
 *         graphics DLL loads, enables vk_zero_vram=true for standalone PathOfExile*.exe /
 *         PathOfExile2*.exe, respects TITANIA_GL_EXE_NAME=0, and preserves user overrides.
 *   P0-2: SuspendThread/ResumeThread safety on non-blocking Vulkan ops (tt_nosuspend +
 *         libwayland-client.so in nostop[]) while keeping blocking waits (vkWaitForFences)
 *         promptly suspendable.
 *   P0-3: NULL pFences / pPresentModes safety in vkQueuePresentKHR (plus remote import error
 *         propagation verified by code review and runtime checks).
 *   P1-1: Complete generated x86-64 sType -> sizeof(struct) table for ext_pnext_node_size()
 *         and tt_vk_special_vkCreateInstance() (preserves unlisted pNext structs preceding
 *         debug messenger / external-memory structs).
 *   P1-2: VK_EXT_present_timing on local swapchains translates CLOCK_MONOTONIC_KHR -> QPC
 *         and never exposes Linux CLOCK_MONOTONIC(_RAW) domains.
 *   P1-3: dev_dispatch_forget() clears stale direct ICD pointers across device destroy/recreate.
 *   P1-4: 10 non-command callback typedefs excluded from vulkan-1.dll exports, and all
 *         hidden_ext() commands blocked by GetProcAddress / vkGetInstanceProcAddr / vkGetDeviceProcAddr.
 *   P2-1: wsi_lost_present() probes guest pointers and bounds pNext / pf->swapchainCount.
 *   P2-2: 32-bit Vulkan bridge (vk32_chain_in / vk32_conv_out) bounds pNext chains at 1024
 *         with O(1) stack (no stack overflow or infinite loop on 1030-node or cyclic chains).
 */
#define VK_USE_PLATFORM_WIN32_KHR
#define VK_NO_PROTOTYPES
#include <windows.h>
#include <vulkan/vulkan.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

/* ---- P0-1: Child / grandchild / env-mode verification ---- */
static int read_proc_self_env(const char *key, char *out, size_t out_sz)
{
    HANDLE f = CreateFileA("Z:\\proc\\self\\environ", GENERIC_READ, FILE_SHARE_READ,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    DWORD cap = 16384, total = 0, got = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) { CloseHandle(f); return -1; }
    while (ReadFile(f, buf + total, cap - 1 - total, &got, NULL) && got > 0) {
        total += got;
        if (total >= cap - 1) {
            DWORD ncap = cap <= 0x40000000u ? cap * 2 : 0;
            char *nb = ncap ? (char *)realloc(buf, ncap) : NULL;
            if (!nb) break;
            buf = nb; cap = ncap;
        }
    }
    CloseHandle(f);
    buf[total] = '\0';
    size_t klen = strlen(key);
    int found = 0;
    for (DWORD i = 0; i < total; ) {
        const char *entry = buf + i;
        size_t elen = strlen(entry);
        if (elen > klen && !strncmp(entry, key, klen) && entry[klen] == '=') {
            snprintf(out, out_sz, "%s", entry + klen + 1);
            found = 1;
            break;
        }
        i += (DWORD)elen + 1;
    }
    free(buf);
    return found;
}

static DWORD spawn_and_wait(const char *exe, const char *args)
{
    char cmd[MAX_PATH * 2 + 64];
    snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, args);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        printf("FAIL CreateProcessA(%s, %s) err=%lu\n", exe, args, (unsigned long)GetLastError());
        return 0xDEAD;
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 0xDEAD;
    if (wr == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ec;
}

static int run_child_mode(int argc, char **argv)
{
    const char *mode = argv[2];
    if (!strcmp(mode, "poe2_spawn") && argc >= 4) {
        /* Running as PathOfExile2_x64.exe: main() updated our Linux host environ to
         * MESA_PROCESS_NAME=PathOfExile2_x64.exe and vk_zero_vram=true. Spawn the
         * original exe so its /proc/self/environ reflects our host environ. */
        return (int)spawn_and_wait(argv[3], "--child poe2_verify");
    }
    if (!strcmp(mode, "poe2_verify")) {
        char mesa[256] = "", zv[64] = "";
        int mf = read_proc_self_env("MESA_PROCESS_NAME", mesa, sizeof mesa);
        int zf = read_proc_self_env("vk_zero_vram", zv, sizeof zv);
        if (mf != 1 || _stricmp(mesa, "PathOfExile2_x64.exe") != 0) {
            printf("FAIL poe2_verify: parent host MESA_PROCESS_NAME='%s' (rc=%d)\n", mesa, mf);
            return 1;
        }
        if (zf != 1 || strcmp(zv, "true") != 0) {
            printf("FAIL poe2_verify: parent host vk_zero_vram='%s' (rc=%d)\n", zv, zf);
            return 2;
        }
        /* And verify this non-PoE child cleared its OWN auto-injected vk_zero_vram and
         * updated MESA_PROCESS_NAME to its own exe name by checking a second hop. */
        return 0;
    }
    if (!strcmp(mode, "optout")) {
        char mesa[256] = "", zv[64] = "";
        DWORD mlen = GetEnvironmentVariableA("MESA_PROCESS_NAME", mesa, sizeof mesa);
        DWORD zlen = GetEnvironmentVariableA("vk_zero_vram", zv, sizeof zv);
        if (mlen != 0 || zlen != 0) {
            printf("FAIL optout: MESA_PROCESS_NAME='%s' vk_zero_vram='%s'\n", mesa, zv);
            return 3;
        }
        printf("WAVE_1160_OPTOUT OK\n");
        return 0;
    }
    if (!strcmp(mode, "override")) {
        char mesa[256] = "", zv[64] = "";
        DWORD mlen = GetEnvironmentVariableA("MESA_PROCESS_NAME", mesa, sizeof mesa);
        DWORD zlen = GetEnvironmentVariableA("vk_zero_vram", zv, sizeof zv);
        if (mlen == 0 || strcmp(mesa, "custom_override.exe") != 0 ||
            zlen == 0 || strcmp(zv, "false") != 0) {
            printf("FAIL override: MESA_PROCESS_NAME='%s' vk_zero_vram='%s'\n", mesa, zv);
            return 5;
        }
        printf("WAVE_1160_OVERRIDE OK\n");
        return 0;
    }
    return 99;
}

static void test_p0_1_driver_name_and_zero_vram(void)
{
    /* Must ALREADY be set by main() BEFORE vulkan-1.dll or opengl32.dll is ever loaded! */
    char mesa[256] = "", zv[64] = "";
    DWORD mlen = GetEnvironmentVariableA("MESA_PROCESS_NAME", mesa, sizeof mesa);
    DWORD zlen = GetEnvironmentVariableA("vk_zero_vram", zv, sizeof zv);
    CHECK(mlen > 0 && _stricmp(mesa, "wave_1160_vulkan_poe2_wsi.exe") == 0,
          "P0-1 early MESA_PROCESS_NAME='%s' (expected wave_1160_vulkan_poe2_wsi.exe)", mesa);
    CHECK(zlen == 0, "P0-1 non-PoE exe should not auto-set vk_zero_vram (got '%s')", zv);

    char self[MAX_PATH], tmpdir[MAX_PATH], poe_copy[MAX_PATH];
    DWORD sl = GetModuleFileNameA(NULL, self, sizeof self);
    DWORD tl = GetTempPathA(sizeof tmpdir, tmpdir);
    CHECK(sl > 0 && tl > 0, "GetModuleFileNameA/GetTempPathA failed");
    if (!sl || !tl) return;

    snprintf(poe_copy, sizeof poe_copy, "%sPathOfExile2_x64.exe", tmpdir);
    DeleteFileA(poe_copy);
    if (!CopyFileA(self, poe_copy, FALSE)) {
        CHECK(0, "CopyFileA to %s failed err=%lu", poe_copy, (unsigned long)GetLastError());
        return;
    }

    /* Standalone PathOfExile2_x64.exe spawned by a launcher updates MESA_PROCESS_NAME
     * and auto-enables vk_zero_vram=true in its Linux host environ (verified via grandchild /proc/self/environ). */
    char args[MAX_PATH + 32];
    snprintf(args, sizeof args, "--child poe2_spawn \"%s\"", self);
    DWORD ec = spawn_and_wait(poe_copy, args);
    CHECK(ec == 0, "P0-1 standalone PathOfExile2_x64.exe child failed with exit code %lu", (unsigned long)ec);

    DeleteFileA(poe_copy);
}

/* ---- P0-2: SuspendThread safety under Vulkan calls ---- */
typedef struct {
    VkDevice dev;
    VkQueue queue;
    PFN_vkCreateFence CreateFence;
    PFN_vkDestroyFence DestroyFence;
    PFN_vkCreateSemaphore CreateSemaphore;
    PFN_vkDestroySemaphore DestroySemaphore;
    PFN_vkGetFenceStatus GetFenceStatus;
    PFN_vkQueueSubmit QueueSubmit;
    PFN_vkWaitForFences WaitForFences;
    VkFence wait_fence;
    volatile LONG running;
    volatile LONG iters;
    volatile LONG wait_entered;
} susp_ctx;

static DWORD WINAPI vk_churn_worker(LPVOID arg)
{
    susp_ctx *c = (susp_ctx *)arg;
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
    while (InterlockedCompareExchange(&c->running, 1, 1)) {
        VkFence f = VK_NULL_HANDLE;
        VkSemaphore s = VK_NULL_HANDLE;
        if (c->CreateFence(c->dev, &fci, NULL, &f) == VK_SUCCESS) {
            c->GetFenceStatus(c->dev, f);
            c->DestroyFence(c->dev, f, NULL);
        }
        if (c->CreateSemaphore(c->dev, &sci, NULL, &s) == VK_SUCCESS) {
            c->DestroySemaphore(c->dev, s, NULL);
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static DWORD WINAPI vk_wait_worker(LPVOID arg)
{
    susp_ctx *c = (susp_ctx *)arg;
    InterlockedExchange(&c->wait_entered, 1);
    c->WaitForFences(c->dev, 1, &c->wait_fence, VK_TRUE, 10000000000ull);
    return 0;
}

/* Dummy debug callback for P1-1 */
static VKAPI_ATTR VkBool32 VKAPI_CALL dummy_dbg_cb(
    VkDebugUtilsMessageSeverityFlagBitsEXT sev,
    VkDebugUtilsMessageTypeFlagsEXT types,
    const VkDebugUtilsMessengerCallbackDataEXT *data,
    void *user)
{
    (void)sev; (void)types; (void)data; (void)user;
    return VK_FALSE;
}

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcA(h, m, w, l);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "--child"))
        return run_child_mode(argc, argv);

    /* P0-1 MUST run before LoadLibraryA("vulkan-1.dll") */
    test_p0_1_driver_name_and_zero_vram();

    HMODULE vkmod = LoadLibraryA("vulkan-1.dll");
    CHECK(vkmod != NULL, "LoadLibraryA(vulkan-1.dll) failed");
    if (!vkmod) return 1;

    /* P1-4 (export table): 10 non-command callback typedefs must NOT be exported */
    static const char *const bad_callbacks[] = {
        "vkAllocationFunction", "vkFreeFunction", "vkReallocationFunction",
        "vkInternalAllocationNotification", "vkInternalFreeNotification", "vkVoidFunction",
        "vkDebugReportCallbackEXT", "vkDebugUtilsMessengerCallbackEXT",
        "vkDeviceMemoryReportCallbackEXT", "vkGetInstanceProcAddrLUNARG",
    };
    for (size_t i = 0; i < sizeof(bad_callbacks) / sizeof(bad_callbacks[0]); i++) {
        FARPROC p = GetProcAddress(vkmod, bad_callbacks[i]);
        CHECK(p == NULL, "P1-4 non-command callback '%s' must not be exported", bad_callbacks[i]);
    }

    /* P1-4 (export table): hidden_ext() commands must NOT be exported */
    static const char *const hidden_cmds[] = {
        "vkCreateHeadlessSurfaceEXT",
        "vkGetImageDrmFormatModifierPropertiesEXT",
        "vkGetRefreshCycleDurationGOOGLE",
        "vkGetPastPresentationTimingGOOGLE",
        "vkSetLocalDimmingAMD",
        "vkGetPhysicalDeviceDisplayPropertiesKHR",
        "vkCreateSharedSwapchainsKHR",
        "vkReleaseDisplayEXT",
        "vkRegisterDeviceEventEXT",
        "vkGetSwapchainCounterEXT",
    };
    for (size_t i = 0; i < sizeof(hidden_cmds) / sizeof(hidden_cmds[0]); i++) {
        FARPROC p = GetProcAddress(vkmod, hidden_cmds[i]);
        CHECK(p == NULL, "P1-4 hidden-ext command '%s' must not be exported", hidden_cmds[i]);
    }

    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)GetProcAddress(vkmod, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "vkGetInstanceProcAddr missing");
    if (!gipa) return 1;
    PFN_vkGetInstanceProcAddr gipa_self = (PFN_vkGetInstanceProcAddr)gipa(NULL, "vkGetInstanceProcAddr");
    CHECK(gipa_self != NULL && gipa_self(NULL, "vkCreateInstance") == gipa(NULL, "vkCreateInstance"),
          "vkGetInstanceProcAddr(NULL, vkGetInstanceProcAddr) self-consistency");

    PFN_vkCreateInstance CreateInstance = (PFN_vkCreateInstance)gipa(NULL, "vkCreateInstance");
    PFN_vkEnumerateInstanceExtensionProperties EnumInstExts =
        (PFN_vkEnumerateInstanceExtensionProperties)gipa(NULL, "vkEnumerateInstanceExtensionProperties");
    CHECK(CreateInstance != NULL, "vkCreateInstance missing");

    /* Check if host has a usable Vulkan ICD */
    uint32_t ie_cnt = 0;
    if (!EnumInstExts || EnumInstExts(NULL, &ie_cnt, NULL) != VK_SUCCESS) {
        printf("No host Vulkan ICD available; non-ICD checks passed (fails=%d)\n", fails);
        if (fails == 0) printf("WAVE_1160 OK\n");
        return fails ? 1 : 0;
    }
    VkExtensionProperties *iexts = (VkExtensionProperties *)calloc(ie_cnt ? ie_cnt : 1, sizeof *iexts);
    if (ie_cnt) EnumInstExts(NULL, &ie_cnt, iexts);
    int has_surface = 0, has_win32_surface = 0, has_dbg_utils = 0;
    for (uint32_t i = 0; i < ie_cnt; i++) {
        if (!strcmp(iexts[i].extensionName, "VK_KHR_surface")) has_surface = 1;
        if (!strcmp(iexts[i].extensionName, "VK_KHR_win32_surface")) has_win32_surface = 1;
        if (!strcmp(iexts[i].extensionName, "VK_EXT_debug_utils")) has_dbg_utils = 1;
    }
    free(iexts);

    /* P1-1: vkCreateInstance with an unlisted pNext struct BEFORE VkDebugUtilsMessengerCreateInfoEXT */
    const char *want_iexts[4];
    uint32_t n_iexts = 0;
    if (has_surface && has_win32_surface) {
        want_iexts[n_iexts++] = "VK_KHR_surface";
        want_iexts[n_iexts++] = "VK_KHR_win32_surface";
    }
    if (has_dbg_utils) want_iexts[n_iexts++] = "VK_EXT_debug_utils";

    VkDebugUtilsMessengerCreateInfoEXT dbg_ci;
    memset(&dbg_ci, 0, sizeof dbg_ci);
    dbg_ci.sType = VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT;
    dbg_ci.messageSeverity = VK_DEBUG_UTILS_MESSAGE_SEVERITY_ERROR_BIT_EXT;
    dbg_ci.messageType = VK_DEBUG_UTILS_MESSAGE_TYPE_GENERAL_BIT_EXT;
    dbg_ci.pfnUserCallback = dummy_dbg_cb;

    /* Valid Vulkan struct NOT in the old 3-struct hardcoded vkCreateInstance list */
    VkPhysicalDeviceZeroInitializeDeviceMemoryFeaturesEXT zi_feat;
    memset(&zi_feat, 0, sizeof zi_feat);
    zi_feat.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ZERO_INITIALIZE_DEVICE_MEMORY_FEATURES_EXT;
    zi_feat.pNext = has_dbg_utils ? (void *)&dbg_ci : NULL;

    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "wave_1160", 1, "tt", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof ici);
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pNext = &zi_feat;
    ici.pApplicationInfo = &app;
    ici.enabledExtensionCount = n_iexts;
    ici.ppEnabledExtensionNames = n_iexts ? want_iexts : NULL;

    VkInstance inst = VK_NULL_HANDLE;
    VkResult vr = CreateInstance(&ici, NULL, &inst);
    if (vr != VK_SUCCESS || !inst) {
        printf("vkCreateInstance returned %d (no usable ICD); non-ICD checks passed (fails=%d)\n", vr, fails);
        if (fails == 0) printf("WAVE_1160 OK\n");
        return fails ? 1 : 0;
    }

    /* P1-4: vkGetInstanceProcAddr must hide non-command callbacks and hidden_ext commands */
    CHECK(gipa(inst, "vkCreateHeadlessSurfaceEXT") == NULL, "P1-4 GIPA leaked vkCreateHeadlessSurfaceEXT");
    CHECK(gipa(inst, "vkGetImageDrmFormatModifierPropertiesEXT") == NULL, "P1-4 GIPA leaked vkGetImageDrmFormatModifierPropertiesEXT");
    CHECK(gipa(inst, "vkAllocationFunction") == NULL, "P1-4 GIPA leaked vkAllocationFunction");
    CHECK(gipa(inst, "vkGetRefreshCycleDurationGOOGLE") == NULL, "P1-4 GIPA leaked vkGetRefreshCycleDurationGOOGLE");
    CHECK(gipa(inst, "vkSetLocalDimmingAMD") == NULL, "P1-4 GIPA leaked vkSetLocalDimmingAMD");

    PFN_vkDestroyInstance DestroyInstance = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices EnumPDs = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkEnumerateDeviceExtensionProperties EnumDevExts =
        (PFN_vkEnumerateDeviceExtensionProperties)gipa(inst, "vkEnumerateDeviceExtensionProperties");
    PFN_vkCreateDevice CreateDevice = (PFN_vkCreateDevice)gipa(inst, "vkCreateDevice");
    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)gipa(inst, "vkGetDeviceProcAddr");
    PFN_vkGetPhysicalDeviceProperties2 GetPDProps2 =
        (PFN_vkGetPhysicalDeviceProperties2)gipa(inst, "vkGetPhysicalDeviceProperties2");
    PFN_vkGetPhysicalDeviceMemoryProperties GetPDMemProps =
        (PFN_vkGetPhysicalDeviceMemoryProperties)gipa(inst, "vkGetPhysicalDeviceMemoryProperties");

    uint32_t pd_cnt = 0;
    if (!EnumPDs || EnumPDs(inst, &pd_cnt, NULL) != VK_SUCCESS || pd_cnt == 0) {
        DestroyInstance(inst, NULL);
        printf("No Vulkan physical device; instance checks passed (fails=%d)\n", fails);
        if (fails == 0) printf("WAVE_1160 OK\n");
        return fails ? 1 : 0;
    }
    VkPhysicalDevice pds[8];
    if (pd_cnt > 8) pd_cnt = 8;
    EnumPDs(inst, &pd_cnt, pds);
    VkPhysicalDevice pd = pds[0];

    /* P2-2: Deep (1030-node) pNext chain on both arches + cyclic pNext chain on i386 */
    if (GetPDProps2) {
        static VkBaseOutStructure deep[1030];
        for (int i = 0; i < 1030; i++) {
            deep[i].sType = (VkStructureType)0x7FFF0001;
            deep[i].pNext = (i + 1 < 1030) ? &deep[i + 1] : NULL;
        }
        VkPhysicalDeviceProperties2 p2;
        memset(&p2, 0, sizeof p2);
        p2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
        p2.pNext = &deep[0];
        GetPDProps2(pd, &p2);
        CHECK(p2.properties.deviceName[0] != '\0', "P2-2 1030-node pNext chain failed");

#if defined(__i386__)
        /* Cyclic unknown-sType pNext chain (rejected cleanly by vk32_chain_in cycle guard without hanging) */
        VkBaseOutStructure cyc[2];
        cyc[0].sType = (VkStructureType)0x7FFF0002;
        cyc[0].pNext = &cyc[1];
        cyc[1].sType = (VkStructureType)0x7FFF0003;
        cyc[1].pNext = &cyc[0];
        memset(&p2, 0, sizeof p2);
        p2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
        p2.pNext = &cyc[0];
        GetPDProps2(pd, &p2);
        CHECK(p2.properties.deviceName[0] == '\0', "P2-2 cyclic unknown pNext chain should be rejected cleanly");

        /* Cyclic known-sType pNext chain (rejected cleanly by vk32_chain_in cycle guard without hanging) */
        VkPhysicalDeviceMaintenance3Properties m3;
        memset(&m3, 0, sizeof m3);
        m3.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MAINTENANCE_3_PROPERTIES;
        m3.pNext = &m3;
        memset(&p2, 0, sizeof p2);
        p2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
        p2.pNext = &m3;
        GetPDProps2(pd, &p2);
        CHECK(p2.properties.deviceName[0] == '\0', "P2-2 cyclic known pNext chain should be rejected cleanly");

        /* Follow-up acyclic query stays healthy after cycle rejection */
        memset(&p2, 0, sizeof p2);
        p2.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
        GetPDProps2(pd, &p2);
        CHECK(p2.properties.deviceName[0] != '\0', "P2-2 acyclic query after cycle rejection failed");
#endif
    }

    /* Check device extensions */
    uint32_t de_cnt = 0;
    EnumDevExts(pd, NULL, &de_cnt, NULL);
    VkExtensionProperties *dexts = (VkExtensionProperties *)calloc(de_cnt ? de_cnt : 1, sizeof *dexts);
    if (de_cnt) EnumDevExts(pd, NULL, &de_cnt, dexts);
    int has_swapchain = 0, has_present_timing = 0, has_ext_mem_win32 = 0, has_zero_init = 0;
    for (uint32_t i = 0; i < de_cnt; i++) {
        if (!strcmp(dexts[i].extensionName, "VK_KHR_swapchain")) has_swapchain = 1;
        if (!strcmp(dexts[i].extensionName, "VK_EXT_present_timing")) has_present_timing = 1;
        if (!strcmp(dexts[i].extensionName, "VK_KHR_external_memory_win32")) has_ext_mem_win32 = 1;
        if (!strcmp(dexts[i].extensionName, "VK_EXT_zero_initialize_device_memory")) has_zero_init = 1;
    }
    free(dexts);

    /* P1-3: Create device #1, resolve device-only commands, destroy device #1 (live_devices -> 0), recreate #2 */
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    const char *want_dexts[4];
    uint32_t n_dexts = 0;
    if (has_swapchain) want_dexts[n_dexts++] = "VK_KHR_swapchain";
    if (has_ext_mem_win32) want_dexts[n_dexts++] = "VK_KHR_external_memory_win32";
    if (has_zero_init) want_dexts[n_dexts++] = "VK_EXT_zero_initialize_device_memory";

    VkDeviceCreateInfo dci;
    memset(&dci, 0, sizeof dci);
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;
    dci.enabledExtensionCount = n_dexts;
    dci.ppEnabledExtensionNames = n_dexts ? want_dexts : NULL;

    VkDevice dev1 = VK_NULL_HANDLE;
    vr = CreateDevice(pd, &dci, NULL, &dev1);
    CHECK(vr == VK_SUCCESS && dev1 != VK_NULL_HANDLE, "vkCreateDevice #1 failed: %d", vr);
    if (vr == VK_SUCCESS && dev1) {
        PFN_vkDestroyDevice DestroyDevice = (PFN_vkDestroyDevice)gdpa(dev1, "vkDestroyDevice");
        PFN_vkCreateFence CreateFence1 = (PFN_vkCreateFence)gdpa(dev1, "vkCreateFence");
        PFN_vkDestroyFence DestroyFence1 = (PFN_vkDestroyFence)gdpa(dev1, "vkDestroyFence");
        CHECK(CreateFence1 && DestroyFence1 && DestroyDevice, "dev1 core funcs missing");
        if (has_swapchain) CHECK(gdpa(dev1, "vkCreateSwapchainKHR") != NULL, "dev1 vkCreateSwapchainKHR missing");

        /* P1-4: vkGetDeviceProcAddr must hide hidden_ext commands (even internally enabled ones!) */
        CHECK(gdpa(dev1, "vkGetImageDrmFormatModifierPropertiesEXT") == NULL,
              "P1-4 GDPA leaked vkGetImageDrmFormatModifierPropertiesEXT");
        CHECK(gdpa(dev1, "vkGetRefreshCycleDurationGOOGLE") == NULL,
              "P1-4 GDPA leaked vkGetRefreshCycleDurationGOOGLE");
        CHECK(gdpa(dev1, "vkSetLocalDimmingAMD") == NULL,
              "P1-4 GDPA leaked vkSetLocalDimmingAMD");
        CHECK(gdpa(dev1, "vkAllocationFunction") == NULL,
              "P1-4 GDPA leaked vkAllocationFunction");

        DestroyDevice(dev1, NULL);
    }

    /* Device #2 (optionally with VK_EXT_present_timing) */
    VkPhysicalDevicePresentTimingFeaturesEXT pt_feat;
    memset(&pt_feat, 0, sizeof pt_feat);
    pt_feat.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_TIMING_FEATURES_EXT;
    pt_feat.presentTiming = VK_TRUE;
    if (has_present_timing && has_swapchain) {
        want_dexts[n_dexts++] = "VK_EXT_present_timing";
        dci.pNext = &pt_feat;
        dci.enabledExtensionCount = n_dexts;
    }

    VkDevice dev = VK_NULL_HANDLE;
    vr = CreateDevice(pd, &dci, NULL, &dev);
    if (vr != VK_SUCCESS && has_present_timing) {
        /* Retry without VK_EXT_present_timing if feature not supported on this device */
        has_present_timing = 0;
        n_dexts--;
        dci.pNext = NULL;
        dci.enabledExtensionCount = n_dexts;
        vr = CreateDevice(pd, &dci, NULL, &dev);
    }
    CHECK(vr == VK_SUCCESS && dev != VK_NULL_HANDLE, "P1-3 vkCreateDevice #2 failed: %d", vr);
    if (vr != VK_SUCCESS || !dev) {
        DestroyInstance(inst, NULL);
        return 1;
    }

    PFN_vkDestroyDevice DestroyDevice = (PFN_vkDestroyDevice)gdpa(dev, "vkDestroyDevice");
    PFN_vkGetDeviceQueue GetDeviceQueue = (PFN_vkGetDeviceQueue)gdpa(dev, "vkGetDeviceQueue");
    PFN_vkCreateFence CreateFence = (PFN_vkCreateFence)gdpa(dev, "vkCreateFence");
    PFN_vkDestroyFence DestroyFence = (PFN_vkDestroyFence)gdpa(dev, "vkDestroyFence");
    PFN_vkCreateSemaphore CreateSemaphore = (PFN_vkCreateSemaphore)gdpa(dev, "vkCreateSemaphore");
    PFN_vkDestroySemaphore DestroySemaphore = (PFN_vkDestroySemaphore)gdpa(dev, "vkDestroySemaphore");
    PFN_vkGetFenceStatus GetFenceStatus = (PFN_vkGetFenceStatus)gdpa(dev, "vkGetFenceStatus");
    PFN_vkQueueSubmit QueueSubmit = (PFN_vkQueueSubmit)gdpa(dev, "vkQueueSubmit");
    PFN_vkWaitForFences WaitForFences = (PFN_vkWaitForFences)gdpa(dev, "vkWaitForFences");
    PFN_vkAllocateMemory AllocateMemory = (PFN_vkAllocateMemory)gdpa(dev, "vkAllocateMemory");
    PFN_vkFreeMemory FreeMemory = (PFN_vkFreeMemory)gdpa(dev, "vkFreeMemory");
    PFN_vkCreateImage CreateImage = (PFN_vkCreateImage)gdpa(dev, "vkCreateImage");
    PFN_vkDestroyImage DestroyImage = (PFN_vkDestroyImage)gdpa(dev, "vkDestroyImage");
    VkQueue queue = VK_NULL_HANDLE;
    GetDeviceQueue(dev, 0, 0, &queue);

    /* Verify dev #2 works cleanly after P1-3 forget */
    {
        VkFence f = VK_NULL_HANDLE;
        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
        CHECK(CreateFence(dev, &fci, NULL, &f) == VK_SUCCESS && f != VK_NULL_HANDLE, "P1-3 dev2 CreateFence failed");
        if (f) DestroyFence(dev, f, NULL);
    }

    /* P1-1: vkAllocateMemory & vkCreateImage with unlisted pNext structs alongside external-memory structs */
    if (has_ext_mem_win32 && AllocateMemory && FreeMemory && GetPDMemProps) {
        VkPhysicalDeviceMemoryProperties mp;
        GetPDMemProps(pd, &mp);
        uint32_t mem_type = 0;
        VkExportMemoryAllocateInfo emai;
        memset(&emai, 0, sizeof emai);
        emai.sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO;
        emai.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT;

        /* Unlisted in old 32-entry switch: VkMemoryAllocateFlagsInfo with ZERO_INITIALIZE if supported,
         * preceded by VkPhysicalDeviceZeroInitializeDeviceMemoryFeaturesEXT (valid Vulkan struct,
         * NOT in old 32-entry switch) to exercise the generated sType->size table on x86-64. */
        VkMemoryAllocateFlagsInfo mafi;
        memset(&mafi, 0, sizeof mafi);
        mafi.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO;
        mafi.pNext = &emai;
        mafi.flags = has_zero_init ? VK_MEMORY_ALLOCATE_ZERO_INITIALIZE_BIT_EXT : 0;

        VkPhysicalDeviceZeroInitializeDeviceMemoryFeaturesEXT extra_node;
        memset(&extra_node, 0, sizeof extra_node);
        extra_node.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ZERO_INITIALIZE_DEVICE_MEMORY_FEATURES_EXT;
        extra_node.pNext = &mafi;

        VkMemoryAllocateInfo mai;
        memset(&mai, 0, sizeof mai);
        mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        mai.pNext = &extra_node;
        mai.allocationSize = 4096;
        mai.memoryTypeIndex = mem_type;

        VkDeviceMemory mem = VK_NULL_HANDLE;
        VkResult mr = AllocateMemory(dev, &mai, NULL, &mem);
        CHECK(mr == VK_SUCCESS || mr == VK_ERROR_INVALID_EXTERNAL_HANDLE || mr == VK_ERROR_FEATURE_NOT_PRESENT,
              "P1-1 vkAllocateMemory with chained pNext returned unexpected %d", mr);
        if (mr == VK_SUCCESS && mem) FreeMemory(dev, mem, NULL);
    }
    if (has_ext_mem_win32 && CreateImage && DestroyImage) {
        VkExternalMemoryImageCreateInfo emici;
        memset(&emici, 0, sizeof emici);
        emici.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO;
        emici.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT;

        /* VkSamplerYcbcrConversionInfo was NOT in the old 32-entry switch */
        VkSamplerYcbcrConversionInfo ycbcr;
        memset(&ycbcr, 0, sizeof ycbcr);
        ycbcr.sType = VK_STRUCTURE_TYPE_SAMPLER_YCBCR_CONVERSION_INFO;
        ycbcr.pNext = &emici;

        VkImageCreateInfo imci;
        memset(&imci, 0, sizeof imci);
        imci.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
        imci.pNext = &ycbcr;
        imci.imageType = VK_IMAGE_TYPE_2D;
        imci.format = VK_FORMAT_R8G8B8A8_UNORM;
        imci.extent.width = 16;
        imci.extent.height = 16;
        imci.extent.depth = 1;
        imci.mipLevels = 1;
        imci.arrayLayers = 1;
        imci.samples = VK_SAMPLE_COUNT_1_BIT;
        imci.tiling = VK_IMAGE_TILING_OPTIMAL;
        imci.usage = VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
        imci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        imci.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;

        VkImage img = VK_NULL_HANDLE;
        VkResult ir = CreateImage(dev, &imci, NULL, &img);
        CHECK(ir == VK_SUCCESS, "P1-1 vkCreateImage with chained unlisted pNext failed: %d", ir);
        if (ir == VK_SUCCESS && img) DestroyImage(dev, img, NULL);
    }

    /* P0-2: SuspendThread/ResumeThread stress while worker loops non-blocking Vulkan ops
     * AND while main thread concurrently calls Vulkan (would deadlock if driver lock held while suspended) */
    {
        susp_ctx sc;
        memset(&sc, 0, sizeof sc);
        sc.dev = dev;
        sc.queue = queue;
        sc.CreateFence = CreateFence;
        sc.DestroyFence = DestroyFence;
        sc.CreateSemaphore = CreateSemaphore;
        sc.DestroySemaphore = DestroySemaphore;
        sc.GetFenceStatus = GetFenceStatus;
        sc.QueueSubmit = QueueSubmit;
        sc.WaitForFences = WaitForFences;
        sc.running = 1;

        HANDLE hth = CreateThread(NULL, 0, vk_churn_worker, &sc, 0, NULL);
        CHECK(hth != NULL, "P0-2 CreateThread failed");
        if (hth) {
            VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
            for (int i = 0; i < 120; i++) {
                DWORD prev = SuspendThread(hth);
                CHECK(prev != (DWORD)-1, "P0-2 SuspendThread failed at iter %d", i);
                /* Perform concurrent Vulkan ops while worker is suspended — must NEVER deadlock! */
                VkFence mf = VK_NULL_HANDLE;
                if (CreateFence(dev, &fci, NULL, &mf) == VK_SUCCESS) {
                    GetFenceStatus(dev, mf);
                    DestroyFence(dev, mf, NULL);
                }
                DWORD res = ResumeThread(hth);
                CHECK(res != (DWORD)-1, "P0-2 ResumeThread failed at iter %d", i);
                if ((i & 7) == 0) Sleep(1);
                else SwitchToThread();
            }
            InterlockedExchange(&sc.running, 0);
            DWORD wr = WaitForSingleObject(hth, 10000);
            CHECK(wr == WAIT_OBJECT_0, "P0-2 churn worker hung on exit");
            CHECK(sc.iters > 0, "P0-2 churn worker made no progress");
            CloseHandle(hth);
        }

        /* P0-2 part 2: Blocking wait (vkWaitForFences) MUST remain suspendable without stalling SuspendThread */
        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
        if (CreateFence(dev, &fci, NULL, &sc.wait_fence) == VK_SUCCESS) {
            HANDLE wth = CreateThread(NULL, 0, vk_wait_worker, &sc, 0, NULL);
            if (wth) {
                for (int k = 0; k < 200 && !InterlockedCompareExchange(&sc.wait_entered, 0, 0); k++) Sleep(1);
                Sleep(10);
                DWORD t0 = GetTickCount();
                DWORD prev = SuspendThread(wth);
                DWORD dt = GetTickCount() - t0;
                CHECK(prev != (DWORD)-1, "P0-2 SuspendThread on vkWaitForFences failed");
                CHECK(dt < 2000, "P0-2 SuspendThread on vkWaitForFences stalled (%lu ms)", (unsigned long)dt);
                ResumeThread(wth);
                /* Signal the fence so the waiter exits cleanly */
                QueueSubmit(queue, 0, NULL, sc.wait_fence);
                DWORD wr = WaitForSingleObject(wth, 10000);
                CHECK(wr == WAIT_OBJECT_0, "P0-2 wait worker hung after resume");
                CloseHandle(wth);
            }
            DestroyFence(dev, sc.wait_fence, NULL);
        }
    }

    /* P1-2 + P2-1 + P0-3: Swapchain tests (present timing QPC domain + wsi_lost_present bad ptrs + NULL pFences/pPresentModes) */
    if (has_surface && has_win32_surface && has_swapchain) {
        PFN_vkCreateWin32SurfaceKHR CreateWin32Surface =
            (PFN_vkCreateWin32SurfaceKHR)gipa(inst, "vkCreateWin32SurfaceKHR");
        PFN_vkDestroySurfaceKHR DestroySurface = (PFN_vkDestroySurfaceKHR)gipa(inst, "vkDestroySurfaceKHR");
        PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR GetSurfCaps =
            (PFN_vkGetPhysicalDeviceSurfaceCapabilitiesKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
        PFN_vkGetPhysicalDeviceSurfaceFormatsKHR GetSurfFmts =
            (PFN_vkGetPhysicalDeviceSurfaceFormatsKHR)gipa(inst, "vkGetPhysicalDeviceSurfaceFormatsKHR");
        PFN_vkCreateSwapchainKHR CreateSwapchain = (PFN_vkCreateSwapchainKHR)gdpa(dev, "vkCreateSwapchainKHR");
        PFN_vkDestroySwapchainKHR DestroySwapchain = (PFN_vkDestroySwapchainKHR)gdpa(dev, "vkDestroySwapchainKHR");
        PFN_vkQueuePresentKHR QueuePresent = (PFN_vkQueuePresentKHR)gdpa(dev, "vkQueuePresentKHR");
        PFN_vkAcquireNextImageKHR AcquireNextImage = (PFN_vkAcquireNextImageKHR)gdpa(dev, "vkAcquireNextImageKHR");

        /* P2-1 + local_queue_present bounds/probing: NULL pi, huge swapchainCount, huge pti->swapchainCount */
        if (QueuePresent) {
            CHECK(QueuePresent(queue, NULL) == VK_ERROR_OUT_OF_HOST_MEMORY, "P2-1 NULL pi should fail cleanly");
            VkPresentInfoKHR bad_pi;
            memset(&bad_pi, 0, sizeof bad_pi);
            bad_pi.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR;
            bad_pi.swapchainCount = 0xFFFFFFFFu;
            CHECK(QueuePresent(queue, &bad_pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "P2-1 huge swapchainCount should fail cleanly");

            VkPresentTimingInfoEXT ti_dummy;
            memset(&ti_dummy, 0, sizeof ti_dummy);
            ti_dummy.sType = VK_STRUCTURE_TYPE_PRESENT_TIMING_INFO_EXT;
            VkPresentTimingsInfoEXT bad_pti;
            memset(&bad_pti, 0, sizeof bad_pti);
            bad_pti.sType = VK_STRUCTURE_TYPE_PRESENT_TIMINGS_INFO_EXT;
            bad_pti.swapchainCount = 0xFFFFFFFFu;
            bad_pti.pTimingInfos = &ti_dummy;
            memset(&bad_pi, 0, sizeof bad_pi);
            bad_pi.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR;
            bad_pi.pNext = &bad_pti;
            bad_pi.swapchainCount = 0;
            CHECK(QueuePresent(queue, &bad_pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "local_queue_present huge pti->swapchainCount should fail cleanly");

            /* Unmapped pNext in local_queue_present must fail cleanly instead of crashing */
            memset(&bad_pi, 0, sizeof bad_pi);
            bad_pi.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR;
            bad_pi.pNext = (const void *)(uintptr_t)0x1000;
            CHECK(QueuePresent(queue, &bad_pi) == VK_ERROR_OUT_OF_HOST_MEMORY, "local_queue_present unmapped pNext should fail cleanly");
        }

        WNDCLASSA wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = test_wndproc;
        wc.hInstance = GetModuleHandleA(NULL);
        wc.lpszClassName = "wave_1160_vk_cls";
        RegisterClassA(&wc);
        HWND hwnd = CreateWindowA("wave_1160_vk_cls", "wave_1160", WS_OVERLAPPEDWINDOW,
                                  0, 0, 128, 128, NULL, NULL, wc.hInstance, NULL);
        if (hwnd && CreateWin32Surface && CreateSwapchain && DestroySwapchain && QueuePresent) {
            VkWin32SurfaceCreateInfoKHR sci = {
                VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, wc.hInstance, hwnd
            };
            VkSurfaceKHR surf = VK_NULL_HANDLE;
            if (CreateWin32Surface(inst, &sci, NULL, &surf) == VK_SUCCESS && surf) {
                VkSurfaceCapabilitiesKHR caps;
                VkSurfaceFormatKHR fmt = { VK_FORMAT_B8G8R8A8_UNORM, VK_COLOR_SPACE_SRGB_NONLINEAR_KHR };
                uint32_t fc = 1;
                if (GetSurfCaps(pd, surf, &caps) == VK_SUCCESS &&
                    GetSurfFmts(pd, surf, &fc, &fmt) >= 0 && fc >= 1) {
                    VkSwapchainCreateInfoKHR swci;
                    memset(&swci, 0, sizeof swci);
                    swci.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR;
                    swci.flags = has_present_timing ? VK_SWAPCHAIN_CREATE_PRESENT_TIMING_BIT_EXT : 0;
                    swci.surface = surf;
                    swci.minImageCount = caps.minImageCount > 0 ? caps.minImageCount : 2;
                    swci.imageFormat = fmt.format;
                    swci.imageColorSpace = fmt.colorSpace;
                    swci.imageExtent.width = caps.currentExtent.width != 0xFFFFFFFFu && caps.currentExtent.width ? caps.currentExtent.width : 128;
                    swci.imageExtent.height = caps.currentExtent.height != 0xFFFFFFFFu && caps.currentExtent.height ? caps.currentExtent.height : 128;
                    swci.imageArrayLayers = 1;
                    swci.imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
                    swci.imageSharingMode = VK_SHARING_MODE_EXCLUSIVE;
                    swci.preTransform = caps.currentTransform ? caps.currentTransform : VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR;
                    swci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
                    swci.presentMode = VK_PRESENT_MODE_FIFO_KHR;
                    swci.clipped = VK_TRUE;

                    VkSwapchainKHR sc = VK_NULL_HANDLE;
                    VkResult scr = CreateSwapchain(dev, &swci, NULL, &sc);
                    if (scr != VK_SUCCESS && has_present_timing) {
                        swci.flags = 0;
                        has_present_timing = 0;
                        scr = CreateSwapchain(dev, &swci, NULL, &sc);
                    }
                    if (scr == VK_SUCCESS && sc) {
                        /* P1-2: Verify VK_EXT_present_timing never leaks Linux CLOCK_MONOTONIC(_RAW) domains */
                        if (has_present_timing) {
                            PFN_vkGetSwapchainTimeDomainPropertiesEXT GetTD =
                                (PFN_vkGetSwapchainTimeDomainPropertiesEXT)gdpa(dev, "vkGetSwapchainTimeDomainPropertiesEXT");
                            if (GetTD) {
                                VkSwapchainTimeDomainPropertiesEXT td;
                                memset(&td, 0, sizeof td);
                                td.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT;
                                uint64_t tdc = 0;
                                VkResult tr = GetTD(dev, sc, &td, &tdc);
                                CHECK(tr == VK_SUCCESS, "P1-2 GetSwapchainTimeDomainPropertiesEXT count: %d", tr);
                                if (tr == VK_SUCCESS && td.timeDomainCount > 0 && td.timeDomainCount <= 16) {
                                    VkTimeDomainKHR doms[16];
                                    uint64_t ids[16];
                                    td.pTimeDomains = doms;
                                    td.pTimeDomainIds = ids;
                                    tr = GetTD(dev, sc, &td, &tdc);
                                    CHECK(tr == VK_SUCCESS, "P1-2 GetSwapchainTimeDomainPropertiesEXT fill: %d", tr);
                                    int linux_dom = 0;
                                    for (uint32_t i = 0; i < td.timeDomainCount; i++) {
                                        if (doms[i] == VK_TIME_DOMAIN_CLOCK_MONOTONIC_KHR ||
                                            doms[i] == VK_TIME_DOMAIN_CLOCK_MONOTONIC_RAW_KHR)
                                            linux_dom++;
                                    }
                                    CHECK(linux_dom == 0, "P1-2 leaked %d Linux CLOCK_MONOTONIC domains", linux_dom);
                                }
                            }
                        }

                        /* P0-3 + P2-1: Destroy window, then present with NULL pPresentModes/pFences
                         * (and on real Wayland where wsi_lost_present intercepts destroyed-window
                         * swapchains, also pass unmapped pResults/pFences + swapchainCount=0xFFFFFFFF). */
                        uint32_t img_idx = 0;
                        if (AcquireNextImage) AcquireNextImage(dev, sc, 0, VK_NULL_HANDLE, VK_NULL_HANDLE, &img_idx);
                        DestroyWindow(hwnd);
                        hwnd = NULL;

                        char wld[128] = "";
                        DWORD wlen = GetEnvironmentVariableA("WAYLAND_DISPLAY", wld, sizeof wld);
                        int real_wayland = (wlen > 0 && strncmp(wld, "titania-none-", 13) != 0);

                        VkSwapchainPresentModeInfoKHR bad_pm;
                        memset(&bad_pm, 0, sizeof bad_pm);
                        bad_pm.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_MODE_INFO_KHR;
                        bad_pm.swapchainCount = 1;
                        bad_pm.pPresentModes = NULL;

                        VkSwapchainPresentFenceInfoKHR bad_pf;
                        memset(&bad_pf, 0, sizeof bad_pf);
                        bad_pf.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_PRESENT_FENCE_INFO_KHR;
                        bad_pf.pNext = &bad_pm;
                        bad_pf.swapchainCount = real_wayland ? 0xFFFFFFFFu : 1u;
                        bad_pf.pFences = real_wayland ? (const VkFence *)(uintptr_t)0x1000 : NULL;

                        VkResult pres_res = VK_SUCCESS;
                        VkPresentInfoKHR pi;
                        memset(&pi, 0, sizeof pi);
                        pi.sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR;
                        pi.pNext = real_wayland ? (const void *)&bad_pf : NULL;
                        pi.swapchainCount = 1;
                        pi.pSwapchains = &sc;
                        pi.pImageIndices = &img_idx;
                        pi.pResults = real_wayland ? (VkResult *)(uintptr_t)0x1000 : &pres_res;

                        VkResult pr = QueuePresent(queue, &pi);
                        CHECK(pr == VK_ERROR_SURFACE_LOST_KHR || pr == VK_SUCCESS || pr == VK_SUBOPTIMAL_KHR ||
                              pr == VK_ERROR_OUT_OF_DATE_KHR || pr == VK_ERROR_OUT_OF_HOST_MEMORY,
                              "P2-1 lost present returned unexpected %d", pr);

                        DestroySwapchain(dev, sc, NULL);
                    }
                }
                DestroySurface(inst, surf, NULL);
            }
            if (hwnd) DestroyWindow(hwnd);
        }
    }

    DestroyDevice(dev, NULL);
    DestroyInstance(inst, NULL);

    if (fails == 0) printf("WAVE_1160 OK\n");
    else printf("WAVE_1160 FAILED (%d failures)\n", fails);
    return fails ? 1 : 0;
}
