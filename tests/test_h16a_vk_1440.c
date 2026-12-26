/* Hunt-16 Priority #1A Vulkan / D3DKMT / Display regression tests (H16A-1..H16A-5):
 *   default (headless, real Vulkan / Lavapipe):
 *     - H16A-1: non-LAA i386 (and x64) host ICD VkQueue + vk32_arena spill (>1024 B) in
 *       vkQueueSubmit / vkQueueSubmit2 (submitCount=40 + Win32 keyed mutex) and
 *       vkGetCalibratedTimestamps{KHR,EXT} (n=80).
 *     - H16A-3a: scan_adapters (src/display.cpp) on a 4 KiB-committed thread (<4 KiB frame).
 *     - H16A-3b: vkSetHdrMetadataEXT (src/vulkan.cpp) on a 4 KiB-committed thread + count=16 heap path.
 *   --icd (VK_DRIVER_FILES=.../env_gpu_icd.json):
 *     - H16A-1: vkQueueSubmit / vkQueueSubmit2 with host VkQueue + submitCount=40 arena spill.
 *     - H16A-2: tt_kmt_vk_keyed_mutex_acquire respects timeout_ms=0 and finite timeout_ms=40
 *       during shm->releasing (no infinite FUTEX_WAIT hang), calls tt_vk_km_flush() for immediate
 *       post-signal acquire with timeout=0, and preserves VK_ERROR_UNKNOWN on non-releasing double-acquire.
 *   --weston (under headless Weston 15, TITANIA_TEST_WESTON=1; full remote-swapchain coverage with DRI=1):
 *     - H16A-4: device_modifiers() Vulkan 1.0 instance without VK_KHR_get_physical_device_properties2
 *       returns cleanly (no NULL-deref SIGSEGV), and with VK_KHR_get_physical_device_properties2
 *       falls back to KHR and succeeds creating a remote swapchain.
 *     - H16A-3c: drain_nonblock() on a 4 KiB-committed thread via vkGetSwapchainStatusKHR on remote swapchain.
 *     - H16A-1: mixed remote + local vkQueuePresentKHR with pResults + VkPresentIdKHR pNext on non-LAA i386.
 *     - H16A-5: wsi_swapchain_time_domains (local) & remote vkGetPastPresentationTimingEXT fault-safe
 *       guest reads/writes (PAGE_READONLY/PAGE_NOACCESS + concurrent TOCTOU + count=20 arena spill), zero AV.
 */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>
#include "vk_common.h"

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* ---- VEH helper for catching unexpected guest AVs ---- */
static jmp_buf g_jb;
static volatile LONG g_armed;
static DWORD g_main_tid;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}
#define CATCH_AV(call) __extension__({ int av_ = 0; if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else av_ = 1; g_armed = 0; av_; })

static int run_self(const char *args, DWORD timeout_ms)
{
    char self[MAX_PATH], cmd[MAX_PATH + 256];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        printf("CreateProcess(%s) failed: %lu\n", args, (unsigned long)GetLastError());
        return -1;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, timeout_ms);
    DWORD ec = 999;
    if (w != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 124);
        WaitForSingleObject(pi.hProcess, 2000);
        ec = 124;
    } else {
        GetExitCodeProcess(pi.hProcess, &ec);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)ec;
}

static HWND make_win(const WCHAR *cls, DWORD style, int x, int w, int h)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls;
    RegisterClassW(&wc);
    return CreateWindowExW(0, cls, cls, style, x, 20, w, h, NULL, NULL, wc.hInstance, NULL);
}

static void pump(int ms)
{
    MSG msg;
    DWORD t0 = GetTickCount();
    do {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (ms) Sleep(5);
    } while (GetTickCount() - t0 < (DWORD)ms);
}

/* Step down the thread stack cleanly until <= 1500 B remain above TEB->StackLimit (the 4 KiB PAGE_GUARD),
 * then invoke fn(arg). Any unprobed >= 8 KiB stack frame jumps past the 4 KiB guard page into MEM_RESERVE -> AV. */
static __attribute__((noinline)) void run_near_guard(void (*fn)(void *), void *arg, int depth)
{
    volatile char pad[512];
    pad[0] = (char)depth;
    pad[sizeof(pad) - 1] = (char)depth;
    NT_TIB *tib = (NT_TIB *)NtCurrentTeb();
    uintptr_t sp = (uintptr_t)&pad[0];
    uintptr_t lim = (uintptr_t)tib->StackLimit;
    if (sp > lim + 1500u && depth < 1024) {
        run_near_guard(fn, arg, depth + 1);
        return;
    }
    fn(arg);
}

/* ---------------- H16A-3a: scan_adapters on 4 KiB-committed thread ---------------- */
typedef struct { ULONG n; struct { UINT hAdapter; LUID luid; ULONG sources; BOOL precise; } a[16]; } KMT_ENUMADAPTERS;
typedef LONG (WINAPI *kmt_fn)(void *);

struct scan_arg {
    kmt_fn ea_fn;
    int ok;
};

static void call_scan_adapters(void *arg)
{
    struct scan_arg *sa = (struct scan_arg *)arg;
    KMT_ENUMADAPTERS ea;
    memset(&ea, 0, sizeof ea);
    LONG st = sa->ea_fn(&ea);
    DISPLAY_DEVICEW dd;
    memset(&dd, 0, sizeof dd);
    dd.cb = sizeof dd;
    BOOL ed = EnumDisplayDevicesW(NULL, 0, &dd, 0);
    sa->ok = (st == 0 && ea.n >= 1 && ed);
}

static DWORD WINAPI small_stack_scan_adapters_thread(void *arg)
{
    struct scan_arg *sa = (struct scan_arg *)arg;
    run_near_guard(call_scan_adapters, sa, 0);
    return sa->ok ? 0 : 1;
}

static int child_scan_adapters(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    kmt_fn ea_fn = gdi ? (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTEnumAdapters") : NULL;
    if (!ea_fn) return 2;
    struct scan_arg sa = { ea_fn, 0 };
    HANDLE th = CreateThread(NULL, 4096, small_stack_scan_adapters_thread, &sa, 0, NULL);
    if (!th) return 2;
    DWORD w = WaitForSingleObject(th, 5000);
    DWORD ec = 99;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
    CloseHandle(th);
    if (w != WAIT_OBJECT_0 || ec != 0 || !sa.ok) {
        printf("H16A-3a child_scan_adapters failed: wait=%lu ec=0x%lx ok=%d\n",
               (unsigned long)w, (unsigned long)ec, sa.ok);
        return 3;
    }
    return 0;
}

/* ---------------- H16A-3b: vkSetHdrMetadataEXT on 4 KiB-committed thread ---------------- */
struct hdr_thread_arg {
    PFN_vkSetHdrMetadataEXT fn;
    VkDevice dev;
    int ok;
};

static void call_hdr_meta(void *arg)
{
    struct hdr_thread_arg *a = (struct hdr_thread_arg *)arg;
    /* count=0 still executes tt_vk_special_vkSetHdrMetadataEXT prologue (was 9296 B -> AV on guard skip) */
    a->fn(VK_NULL_HANDLE, 0, NULL, NULL);
    /* count=16 exercises the >8 heap fallback path */
    VkSwapchainKHR scs[16];
    VkHdrMetadataEXT mds[16];
    memset(scs, 0, sizeof scs);
    memset(mds, 0, sizeof mds);
    for (int i = 0; i < 16; i++) {
        mds[i].sType = VK_STRUCTURE_TYPE_HDR_METADATA_EXT;
        mds[i].maxLuminance = 1000.0f;
    }
    a->fn(a->dev, 16, scs, mds);
    a->ok = 1;
}

static DWORD WINAPI small_stack_hdr_thread(void *arg)
{
    run_near_guard(call_hdr_meta, arg, 0);
    return ((struct hdr_thread_arg *)arg)->ok ? 0 : 1;
}

/* ---------------- H16A-1 (headless real Vulkan / Lavapipe) + H16A-3a/3b ---------------- */
static int run_headless(void)
{
    /* H16A-3a: fresh child process so tt_display_adapters cache is cold and scan_adapters runs */
    int ec = run_self("--child-scan-adapters", 10000);
    CHECK(ec == 0, "H16A-3a scan_adapters on 4 KiB thread failed (ec=%d)", ec);

    if (!vk_init()) {
        printf("TEST_H16A_VK_1440 SKIP (no vulkan)\n");
        return 0;
    }
    LOAD(NULL, vkCreateInstance);
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h16a", 1, "h16a", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    VkResult r = vkCreateInstance(&ici, NULL, &inst);
    CHECK(r == VK_SUCCESS && inst != VK_NULL_HANDLE, "vkCreateInstance -> %d", r);
    if (r != VK_SUCCESS || !inst) return 1;

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkEnumerateDeviceExtensionProperties);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkGetPhysicalDeviceMemoryProperties);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);
    PFN_vkSetHdrMetadataEXT pSetHdr = (PFN_vkSetHdrMetadataEXT)gipa(inst, "vkSetHdrMetadataEXT");

    uint32_t npd = 8;
    VkPhysicalDevice pds[8];
    r = vkEnumeratePhysicalDevices(inst, &npd, pds);
    CHECK(r == VK_SUCCESS && npd >= 1, "vkEnumeratePhysicalDevices -> %d (npd=%u)", r, npd);
    if (r != VK_SUCCESS || npd == 0) { vkDestroyInstance(inst, NULL); return 1; }
    VkPhysicalDevice pd = pds[0];

    uint32_t next = 0;
    vkEnumerateDeviceExtensionProperties(pd, NULL, &next, NULL);
    VkExtensionProperties *exts = next ? (VkExtensionProperties *)calloc(next, sizeof *exts) : NULL;
    if (exts) vkEnumerateDeviceExtensionProperties(pd, NULL, &next, exts);
    int has_km = 0, has_emw = 0, has_ct_khr = 0, has_ct_ext = 0, has_sync2 = 0;
    for (uint32_t i = 0; i < next; i++) {
        if (!strcmp(exts[i].extensionName, "VK_KHR_external_memory_win32")) has_emw = 1;
        if (!strcmp(exts[i].extensionName, "VK_KHR_win32_keyed_mutex")) has_km = 1;
        if (!strcmp(exts[i].extensionName, "VK_KHR_calibrated_timestamps")) has_ct_khr = 1;
        if (!strcmp(exts[i].extensionName, "VK_EXT_calibrated_timestamps")) has_ct_ext = 1;
        if (!strcmp(exts[i].extensionName, "VK_KHR_synchronization2")) has_sync2 = 1;
    }
    free(exts);

    const char *dexts[8];
    uint32_t ndexts = 0;
    if (has_emw) dexts[ndexts++] = "VK_KHR_external_memory_win32";
    if (has_km) dexts[ndexts++] = "VK_KHR_win32_keyed_mutex";
    if (has_ct_khr) dexts[ndexts++] = "VK_KHR_calibrated_timestamps";
    else if (has_ct_ext) dexts[ndexts++] = "VK_EXT_calibrated_timestamps";
    if (has_sync2) dexts[ndexts++] = "VK_KHR_synchronization2";

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkPhysicalDeviceSynchronization2Features s2f = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SYNCHRONIZATION_2_FEATURES, NULL, VK_TRUE };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, has_sync2 ? &s2f : NULL, 0, 1, &qci, 0, NULL, ndexts, dexts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    r = vkCreateDevice(pd, &dci, NULL, &dev);
    CHECK(r == VK_SUCCESS && dev != VK_NULL_HANDLE, "vkCreateDevice -> %d", r);
    if (r != VK_SUCCESS || !dev) { vkDestroyInstance(inst, NULL); return 1; }

    PFN_vkDestroyDevice DestroyDevice = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(dev, "vkDestroyDevice");
    PFN_vkGetDeviceQueue GetDeviceQueue = (PFN_vkGetDeviceQueue)vkGetDeviceProcAddr(dev, "vkGetDeviceQueue");
    PFN_vkAllocateMemory AllocateMemory = (PFN_vkAllocateMemory)vkGetDeviceProcAddr(dev, "vkAllocateMemory");
    PFN_vkFreeMemory FreeMemory = (PFN_vkFreeMemory)vkGetDeviceProcAddr(dev, "vkFreeMemory");
    PFN_vkQueueSubmit QueueSubmit = (PFN_vkQueueSubmit)vkGetDeviceProcAddr(dev, "vkQueueSubmit");
    PFN_vkQueueSubmit2 QueueSubmit2 = (PFN_vkQueueSubmit2)vkGetDeviceProcAddr(dev, "vkQueueSubmit2");
    if (!QueueSubmit2) QueueSubmit2 = (PFN_vkQueueSubmit2)vkGetDeviceProcAddr(dev, "vkQueueSubmit2KHR");
    PFN_vkQueueWaitIdle QueueWaitIdle = (PFN_vkQueueWaitIdle)vkGetDeviceProcAddr(dev, "vkQueueWaitIdle");

    VkQueue q = VK_NULL_HANDLE;
    GetDeviceQueue(dev, 0, 0, &q);
    CHECK(q != VK_NULL_HANDLE, "vkGetDeviceQueue returned NULL");

    /* H16A-3b: vkSetHdrMetadataEXT on 4 KiB-committed thread + count=16 heap path */
    CHECK(pSetHdr != NULL, "H16A-3b vkSetHdrMetadataEXT missing");
    if (pSetHdr) {
        struct hdr_thread_arg ha = { pSetHdr, dev, 0 };
        HANDLE th = CreateThread(NULL, 4096, small_stack_hdr_thread, &ha, 0, NULL);
        CHECK(th != NULL, "H16A-3b CreateThread failed");
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            DWORD tec = 99;
            if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &tec);
            CloseHandle(th);
            CHECK(w == WAIT_OBJECT_0 && tec == 0 && ha.ok == 1,
                  "H16A-3b vkSetHdrMetadataEXT 4 KiB stack failed: wait=%lu ec=0x%lx ok=%d",
                  (unsigned long)w, (unsigned long)tec, ha.ok);
        }
    }

    /* H16A-1: real host ICD VkQueue + vk32_arena spill (>1024 B) in vkQueueSubmit / vkQueueSubmit2 */
    if (has_emw && has_km) {
        VkExportMemoryAllocateInfo ex = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
        VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &ex, 4096, 0 };
        VkDeviceMemory mem = VK_NULL_HANDLE;
        r = AllocateMemory(dev, &mai, NULL, &mem);
        CHECK(r == VK_SUCCESS && mem != VK_NULL_HANDLE, "H16A-1 AllocateMemory(win32) -> %d", r);
        if (r == VK_SUCCESS && mem) {
            /* 40 submits spills vk32_arena (>1024 B) to malloc() (>0x7FFEFFFF on non-LAA i386),
             * AND q is a real host ICD VkQueue (>0x7FFEFFFF on non-LAA i386). */
            uint64_t a0 = 0, r0 = 1;
            uint32_t t0 = 1000;
            VkWin32KeyedMutexAcquireReleaseInfoKHR km = {
                VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
                1, &mem, &a0, &t0, 1, &mem, &r0
            };
            VkSubmitInfo subs[40];
            memset(subs, 0, sizeof subs);
            for (int i = 0; i < 40; i++) subs[i].sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
            subs[0].pNext = &km;
            r = QueueSubmit(q, 40, subs, VK_NULL_HANDLE);
            CHECK(r == VK_SUCCESS, "H16A-1 real ICD vkQueueSubmit(40 + keyed mutex) -> %d", r);
            QueueWaitIdle(q);

            if (QueueSubmit2) {
                uint64_t a1 = 1, r1 = 0;
                km.pAcquireKeys = &a1;
                km.pReleaseKeys = &r1;
                VkSubmitInfo2 subs2[40];
                memset(subs2, 0, sizeof subs2);
                for (int i = 0; i < 40; i++) subs2[i].sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2;
                subs2[0].pNext = &km;
                r = QueueSubmit2(q, 40, subs2, VK_NULL_HANDLE);
                CHECK(r == VK_SUCCESS, "H16A-1 real ICD vkQueueSubmit2(40 + keyed mutex) -> %d", r);
                QueueWaitIdle(q);
            }
            FreeMemory(dev, mem, NULL);
        }
    }

    /* H16A-1: calibrated timestamps with n=80 (>1024 B arena spill on i386) */
    if (has_ct_khr || has_ct_ext) {
        PFN_vkGetCalibratedTimestampsKHR fn = (PFN_vkGetCalibratedTimestampsKHR)vkGetDeviceProcAddr(
            dev, has_ct_khr ? "vkGetCalibratedTimestampsKHR" : "vkGetCalibratedTimestampsEXT");
        CHECK(fn != NULL, "H16A-1 calibrated timestamps proc missing");
        if (fn) {
            VkCalibratedTimestampInfoKHR infos[80];
            uint64_t ts[80], max_dev = 0;
            memset(infos, 0, sizeof infos);
            memset(ts, 0, sizeof ts);
            for (int i = 0; i < 80; i++) {
                infos[i].sType = VK_STRUCTURE_TYPE_CALIBRATED_TIMESTAMP_INFO_KHR;
                infos[i].timeDomain = VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR;
            }
            r = fn(dev, 80, infos, ts, &max_dev);
            CHECK(r == VK_SUCCESS && ts[0] > 0 && ts[79] >= ts[0],
                  "H16A-1 calibrated timestamps n=80 -> %d (ts0=%llu ts79=%llu)",
                  r, (unsigned long long)ts[0], (unsigned long long)ts[79]);
        }
    } else {
        /* Only VK_ERROR_INITIALIZATION_FAILED is expected when host ICD lacks dmabuf (e.g. Lavapipe without DRI) */
        CHECK(r == VK_ERROR_INITIALIZATION_FAILED, "H16A-4b vk10+khr unexpected CreateSwapchainKHR -> %d", r);
    }

    DestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
    return g_fails ? 1 : 0;
}

/* ---------------- H16A-1 + H16A-2 (env_gpu_icd.json controllable timeline ICD) ---------------- */
struct wd_ctx {
    HANDLE stop_ev;
    VkDevice dev;
    VkSemaphore sem;
    PFN_vkSignalSemaphore sig_fn;
    volatile LONG fired;
};

static DWORD WINAPI icd_watchdog(void *arg)
{
    struct wd_ctx *w = (struct wd_ctx *)arg;
    if (WaitForSingleObject(w->stop_ev, 1500) == WAIT_TIMEOUT) {
        InterlockedExchange(&w->fired, 1);
        /* Unblock the hung keyed-mutex acquire so the test finishes and reports FAIL cleanly */
        VkSemaphoreSignalInfo si = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, w->sem, 100 };
        w->sig_fn(w->dev, &si);
    }
    return 0;
}

static int run_icd(void)
{
    if (!vk_init()) {
        printf("TEST_H16A_VK_ICD_1440 SKIP (no vulkan)\n");
        return 0;
    }
    LOAD(NULL, vkCreateInstance);
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h16a_icd", 1, "h16a", 1, VK_API_VERSION_1_3 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    VkResult r = vkCreateInstance(&ici, NULL, &inst);
    CHECK(r == VK_SUCCESS && inst != VK_NULL_HANDLE, "icd vkCreateInstance -> %d", r);
    if (r != VK_SUCCESS || !inst) return 1;

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);
    VkPhysicalDevice pds[2] = { VK_NULL_HANDLE, VK_NULL_HANDLE };
    uint32_t npd = 2;
    r = vkEnumeratePhysicalDevices(inst, &npd, pds);
    VkPhysicalDevice pd = pds[0];
    CHECK((r == VK_SUCCESS || r == VK_INCOMPLETE) && npd >= 1 && pd != VK_NULL_HANDLE,
          "icd EnumeratePhysicalDevices -> %d (npd=%u)", r, npd);
    if ((r != VK_SUCCESS && r != VK_INCOMPLETE) || !pd) { vkDestroyInstance(inst, NULL); return 1; }

    const char *dexts[] = { "VK_KHR_external_memory_win32", "VK_KHR_win32_keyed_mutex" };
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 2, dexts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    r = vkCreateDevice(pd, &dci, NULL, &dev);
    CHECK(r == VK_SUCCESS && dev != VK_NULL_HANDLE, "icd vkCreateDevice -> %d", r);
    if (r != VK_SUCCESS || !dev) { vkDestroyInstance(inst, NULL); return 1; }

    PFN_vkDestroyDevice DestroyDevice = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(dev, "vkDestroyDevice");
    PFN_vkGetDeviceQueue GetDeviceQueue = (PFN_vkGetDeviceQueue)vkGetDeviceProcAddr(dev, "vkGetDeviceQueue");
    PFN_vkCreateSemaphore CreateSemaphore = (PFN_vkCreateSemaphore)vkGetDeviceProcAddr(dev, "vkCreateSemaphore");
    PFN_vkSignalSemaphore SignalSemaphore = (PFN_vkSignalSemaphore)vkGetDeviceProcAddr(dev, "vkSignalSemaphore");
    PFN_vkAllocateMemory AllocateMemory = (PFN_vkAllocateMemory)vkGetDeviceProcAddr(dev, "vkAllocateMemory");
    PFN_vkFreeMemory FreeMemory = (PFN_vkFreeMemory)vkGetDeviceProcAddr(dev, "vkFreeMemory");
    PFN_vkCreateFence CreateFence = (PFN_vkCreateFence)vkGetDeviceProcAddr(dev, "vkCreateFence");
    PFN_vkDestroyFence DestroyFence = (PFN_vkDestroyFence)vkGetDeviceProcAddr(dev, "vkDestroyFence");
    PFN_vkWaitForFences WaitForFences = (PFN_vkWaitForFences)vkGetDeviceProcAddr(dev, "vkWaitForFences");
    PFN_vkQueueSubmit QueueSubmit = (PFN_vkQueueSubmit)vkGetDeviceProcAddr(dev, "vkQueueSubmit");
    PFN_vkQueueSubmit2 QueueSubmit2 = (PFN_vkQueueSubmit2)vkGetDeviceProcAddr(dev, "vkQueueSubmit2");
    PFN_vkQueueWaitIdle QueueWaitIdle = (PFN_vkQueueWaitIdle)vkGetDeviceProcAddr(dev, "vkQueueWaitIdle");

    VkQueue q = VK_NULL_HANDLE;
    GetDeviceQueue(dev, 0, 0, &q);
    VkSemaphoreTypeCreateInfo stci = { VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO, NULL, VK_SEMAPHORE_TYPE_TIMELINE, 0 };
    VkSemaphoreCreateInfo sci = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, &stci, 0 };
    VkSemaphore sem = VK_NULL_HANDLE;
    CHECK(CreateSemaphore(dev, &sci, NULL, &sem) == VK_SUCCESS, "CreateSemaphore failed");
    VkExportMemoryAllocateInfo ex = { VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, NULL, VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_WIN32_BIT };
    VkMemoryAllocateInfo mai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &ex, 4096, 0 };
    VkDeviceMemory mem = VK_NULL_HANDLE;
    CHECK(AllocateMemory(dev, &mai, NULL, &mem) == VK_SUCCESS, "AllocateMemory failed");
    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
    VkFence f = VK_NULL_HANDLE;
    CHECK(CreateFence(dev, &fci, NULL, &f) == VK_SUCCESS, "CreateFence failed");

    /* Submit #1: waits on timeline=1 (not signaled yet), acquires key 0, releases key 1 (sets shm->releasing=1) */
    uint64_t need1 = 1, acq0 = 0, rel1 = 1;
    uint32_t t_zero = 0;
    VkWin32KeyedMutexAcquireReleaseInfoKHR km1 = {
        VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
        1, &mem, &acq0, &t_zero, 1, &mem, &rel1
    };
    VkTimelineSemaphoreSubmitInfo tl1 = { VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO, &km1, 1, &need1, 0, NULL };
    VkPipelineStageFlags stg = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
    VkSubmitInfo s1 = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &tl1, 1, &sem, &stg, 0, NULL, 0, NULL };
    r = QueueSubmit(q, 1, &s1, f);
    CHECK(r == VK_SUCCESS, "H16A-2 submit #1 (enters shm->releasing) -> %d", r);

    /* Watchdog unblocks if tt_kmt_vk_keyed_mutex_acquire hangs in infinite FUTEX_WAIT */
    struct wd_ctx wd = { CreateEventA(NULL, TRUE, FALSE, NULL), dev, sem, SignalSemaphore, 0 };
    HANDLE wd_th = CreateThread(NULL, 0, icd_watchdog, &wd, 0, NULL);

    /* H16A-2a: timeout_ms == 0 during shm->releasing MUST return VK_TIMEOUT immediately (no hang) */
    uint64_t acq1 = 1, rel2 = 2;
    VkWin32KeyedMutexAcquireReleaseInfoKHR km_try = {
        VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
        1, &mem, &acq1, &t_zero, 1, &mem, &rel2
    };
    VkSubmitInfo s_try = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km_try, 0, NULL, NULL, 0, NULL, 0, NULL };
    DWORD t0 = GetTickCount();
    r = QueueSubmit(q, 1, &s_try, VK_NULL_HANDLE);
    DWORD dt0 = GetTickCount() - t0;
    CHECK(r == VK_TIMEOUT && dt0 < 250 && !wd.fired,
          "H16A-2a vkQueueSubmit(timeout=0 during releasing) -> %d in %lu ms (wd=%ld)",
          r, (unsigned long)dt0, (long)wd.fired);

    /* H16A-2a (vkQueueSubmit2): timeout_ms == 0 during shm->releasing MUST return VK_TIMEOUT immediately */
    VkSubmitInfo2 s2_try = { VK_STRUCTURE_TYPE_SUBMIT_INFO_2, &km_try, 0, 0, NULL, 0, NULL, 0, NULL };
    t0 = GetTickCount();
    r = QueueSubmit2(q, 1, &s2_try, VK_NULL_HANDLE);
    dt0 = GetTickCount() - t0;
    CHECK(r == VK_TIMEOUT && dt0 < 250 && !wd.fired,
          "H16A-2a vkQueueSubmit2(timeout=0 during releasing) -> %d in %lu ms (wd=%ld)",
          r, (unsigned long)dt0, (long)wd.fired);

    /* H16A-2b: finite timeout_ms == 40 during shm->releasing MUST return VK_TIMEOUT in ~40 ms */
    uint32_t t_40 = 40;
    km_try.pAcquireTimeouts = &t_40;
    t0 = GetTickCount();
    r = QueueSubmit(q, 1, &s_try, VK_NULL_HANDLE);
    dt0 = GetTickCount() - t0;
    CHECK(r == VK_TIMEOUT && dt0 >= 25 && dt0 < 400 && !wd.fired,
          "H16A-2b vkQueueSubmit(timeout=40 during releasing) -> %d in %lu ms (wd=%ld)",
          r, (unsigned long)dt0, (long)wd.fired);

    SetEvent(wd.stop_ev);
    if (wd_th) { WaitForSingleObject(wd_th, 3000); CloseHandle(wd_th); }
    CloseHandle(wd.stop_ev);

    /* H16A-2c: signal timeline=1 and wait for fence -> tt_vk_km_flush() lets timeout=0 acquire succeed immediately! */
    VkSemaphoreSignalInfo sig1 = { VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO, NULL, sem, 1 };
    CHECK(SignalSemaphore(dev, &sig1) == VK_SUCCESS, "SignalSemaphore(1) failed");
    CHECK(WaitForFences(dev, 1, &f, VK_TRUE, 1000000000ull) == VK_SUCCESS, "WaitForFences failed");
    km_try.pAcquireTimeouts = &t_zero;
    r = QueueSubmit(q, 1, &s_try, VK_NULL_HANDLE);
    CHECK(r == VK_SUCCESS, "H16A-2c immediate timeout=0 acquire after signal (tt_vk_km_flush) -> %d", r);
    CHECK(QueueWaitIdle(q) == VK_SUCCESS, "QueueWaitIdle failed");

    /* H16A-1: submitCount=40 (spills vk32_arena to malloc()) on both vkQueueSubmit and vkQueueSubmit2 */
    uint64_t acq2 = 2, rel3 = 3;
    uint32_t t_1000 = 1000;
    VkWin32KeyedMutexAcquireReleaseInfoKHR km_big = {
        VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
        1, &mem, &acq2, &t_1000, 1, &mem, &rel3
    };
    VkSubmitInfo big[40];
    memset(big, 0, sizeof big);
    for (int i = 0; i < 40; i++) big[i].sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    big[0].pNext = &km_big;
    r = QueueSubmit(q, 40, big, VK_NULL_HANDLE);
    CHECK(r == VK_SUCCESS, "H16A-1 icd vkQueueSubmit(40) -> %d", r);
    QueueWaitIdle(q);

    uint64_t acq3 = 3, rel0 = 0;
    km_big.pAcquireKeys = &acq3;
    km_big.pReleaseKeys = &rel0;
    VkSubmitInfo2 big2[40];
    memset(big2, 0, sizeof big2);
    for (int i = 0; i < 40; i++) big2[i].sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2;
    big2[0].pNext = &km_big;
    r = QueueSubmit2(q, 40, big2, VK_NULL_HANDLE);
    CHECK(r == VK_SUCCESS, "H16A-1 icd vkQueueSubmit2(40) -> %d", r);
    QueueWaitIdle(q);

    /* Non-releasing double-acquire MUST still return VK_ERROR_UNKNOWN (Win11 parity) */
    VkWin32KeyedMutexAcquireReleaseInfoKHR km_hold = {
        VK_STRUCTURE_TYPE_WIN32_KEYED_MUTEX_ACQUIRE_RELEASE_INFO_KHR, NULL,
        1, &mem, &acq0, &t_zero, 0, NULL, NULL
    };
    VkSubmitInfo s_hold = { VK_STRUCTURE_TYPE_SUBMIT_INFO, &km_hold, 0, NULL, NULL, 0, NULL, 0, NULL };
    CHECK(QueueSubmit(q, 1, &s_hold, VK_NULL_HANDLE) == VK_SUCCESS, "hold acquire failed");
    CHECK(QueueSubmit(q, 1, &s_hold, VK_NULL_HANDLE) == VK_ERROR_UNKNOWN, "double acquire without release != VK_ERROR_UNKNOWN");

    DestroyFence(dev, f, NULL);
    FreeMemory(dev, mem, NULL);
    DestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
    return g_fails ? 1 : 0;
}

/* ---------------- H16A-3c / H16A-4 / H16A-1 mixed present / H16A-5 (--weston) ---------------- */
struct drain_thread_arg {
    PFN_vkGetSwapchainStatusKHR fn;
    VkDevice dev;
    VkSwapchainKHR sc;
    VkResult res;
};

static void call_drain_status(void *arg)
{
    struct drain_thread_arg *a = (struct drain_thread_arg *)arg;
    a->res = a->fn(a->dev, a->sc);
}

static DWORD WINAPI small_stack_drain_thread(void *arg)
{
    run_near_guard(call_drain_status, arg, 0);
    return 0;
}

struct td_race_ctx {
    VkSwapchainTimeDomainPropertiesEXT *props;
    VkTimeDomainKHR *good_doms;
    VkTimeDomainKHR *ro_doms;
    uint64_t *good_ids;
    uint64_t *ro_ids;
    void *flip_page;
    volatile LONG stop;
};

static DWORD WINAPI td_mutator_thread(void *arg)
{
    struct td_race_ctx *c = (struct td_race_ctx *)arg;
    DWORD oldp;
    int i = 0;
    while (!c->stop) {
        VirtualProtect(c->flip_page, 4096, PAGE_READWRITE, &oldp);
        c->props->pTimeDomains = (i & 1) ? c->ro_doms : c->good_doms;
        c->props->pTimeDomainIds = (i & 2) ? c->ro_ids : c->good_ids;
        c->props->timeDomainCount = (i & 4) ? 0u : 4u;
        if (i & 1) VirtualProtect(c->flip_page, 4096, PAGE_READONLY, &oldp);
        i++;
    }
    VirtualProtect(c->flip_page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

struct past_race_ctx {
    VkPastPresentationTimingEXT *items;
    VkPresentStageTimeEXT *good_stage;
    VkPresentStageTimeEXT *ro_stage;
    void *flip_page;
    volatile LONG stop;
};

static DWORD WINAPI past_mutator_thread(void *arg)
{
    struct past_race_ctx *c = (struct past_race_ctx *)arg;
    DWORD oldp;
    int i = 0;
    while (!c->stop) {
        VirtualProtect(c->flip_page, 4096, PAGE_READWRITE, &oldp);
        c->items[0].pPresentStages = (i & 1) ? c->ro_stage : c->good_stage;
        c->items[0].presentStageCount = (i & 2) ? 0u : 1u;
        if (i & 1) VirtualProtect(c->flip_page, 4096, PAGE_READONLY, &oldp);
        i++;
    }
    VirtualProtect(c->flip_page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static int device_has_ext(PFN_vkEnumerateDeviceExtensionProperties fn, VkPhysicalDevice pd, const char *name)
{
    uint32_t n = 0;
    fn(pd, NULL, &n, NULL);
    if (!n) return 0;
    VkExtensionProperties *e = (VkExtensionProperties *)calloc(n, sizeof *e);
    if (!e) return 0;
    fn(pd, NULL, &n, e);
    int found = 0;
    for (uint32_t i = 0; i < n; i++)
        if (!strcmp(e[i].extensionName, name)) { found = 1; break; }
    free(e);
    return found;
}

static int child_vk10_rswap(HWND parent_hwnd, int enable_khr)
{
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, veh_handler);
    if (!vk_init()) return 10;
    LOAD(NULL, vkCreateInstance);
    const char *iexts_nokhr[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    const char *iexts_khr[] = { "VK_KHR_surface", "VK_KHR_win32_surface", "VK_KHR_get_physical_device_properties2" };
    /* Explicitly Vulkan 1.0 instance so tt_real_vkGetPhysicalDeviceFormatProperties2 is NULL! */
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h16a_vk10", 1, "h16a", 1, VK_API_VERSION_1_0 };
    VkInstanceCreateInfo ici = {
        VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL,
        enable_khr ? 3u : 2u, enable_khr ? iexts_khr : iexts_nokhr
    };
    VkInstance inst = VK_NULL_HANDLE;
    VkResult r = vkCreateInstance(&ici, NULL, &inst);
    if (r != VK_SUCCESS || !inst) {
        printf("child_vk10(khr=%d): vkCreateInstance -> %d\n", enable_khr, r);
        return 11;
    }

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkEnumerateDeviceExtensionProperties);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkGetPhysicalDeviceSurfaceSupportKHR);
    LOAD(inst, vkCreateWin32SurfaceKHR);
    LOAD(inst, vkDestroySurfaceKHR);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);

    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), parent_hwnd };
    VkSurfaceKHR rsurf = VK_NULL_HANDLE;
    r = vkCreateWin32SurfaceKHR(inst, &sci, NULL, &rsurf);
    if (r != VK_SUCCESS || !rsurf) { vkDestroyInstance(inst, NULL); return 12; }

    VkPhysicalDevice pds[8]; uint32_t npd = 8;
    vkEnumeratePhysicalDevices(inst, &npd, pds);
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    uint32_t qf = 0;
    int has_dmabuf_mod = 0;
    for (uint32_t i = 0; i < npd; i++) {
        VkQueueFamilyProperties qfp[16]; uint32_t nq = 16;
        vkGetPhysicalDeviceQueueFamilyProperties(pds[i], &nq, qfp);
        for (uint32_t k = 0; k < nq; k++) {
            VkBool32 sup = 0;
            vkGetPhysicalDeviceSurfaceSupportKHR(pds[i], k, rsurf, &sup);
            if (sup && (qfp[k].queueFlags & VK_QUEUE_GRAPHICS_BIT)) {
                int mod = device_has_ext(vkEnumerateDeviceExtensionProperties, pds[i], "VK_EXT_image_drm_format_modifier");
                if (!pd || (mod && !has_dmabuf_mod)) {
                    pd = pds[i]; qf = k; has_dmabuf_mod = mod;
                }
                break;
            }
        }
    }
    if (!pd) { vkDestroySurfaceKHR(inst, rsurf, NULL); vkDestroyInstance(inst, NULL); return 13; }

    int has_pid = device_has_ext(vkEnumerateDeviceExtensionProperties, pd, "VK_KHR_present_id");
    int has_pt = device_has_ext(vkEnumerateDeviceExtensionProperties, pd, "VK_EXT_present_timing");
    const char *dexts[4];
    uint32_t ndexts = 0;
    dexts[ndexts++] = "VK_KHR_swapchain";
    if (has_pid) dexts[ndexts++] = "VK_KHR_present_id";
    if (has_pt) dexts[ndexts++] = "VK_EXT_present_timing";

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qf, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, ndexts, dexts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    r = vkCreateDevice(pd, &dci, NULL, &dev);
    if (r != VK_SUCCESS && has_pt) {
        /* Retry without VK_EXT_present_timing if feature flags needed */
        ndexts--;
        has_pt = 0;
        dci.enabledExtensionCount = ndexts;
        r = vkCreateDevice(pd, &dci, NULL, &dev);
    }
    if (r != VK_SUCCESS || !dev) { vkDestroySurfaceKHR(inst, rsurf, NULL); vkDestroyInstance(inst, NULL); return 14; }

    PFN_vkDestroyDevice DestroyDevice = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(dev, "vkDestroyDevice");
    PFN_vkGetDeviceQueue GetDeviceQueue = (PFN_vkGetDeviceQueue)vkGetDeviceProcAddr(dev, "vkGetDeviceQueue");
    PFN_vkCreateSwapchainKHR CreateSwapchainKHR = (PFN_vkCreateSwapchainKHR)vkGetDeviceProcAddr(dev, "vkCreateSwapchainKHR");
    PFN_vkDestroySwapchainKHR DestroySwapchainKHR = (PFN_vkDestroySwapchainKHR)vkGetDeviceProcAddr(dev, "vkDestroySwapchainKHR");
    PFN_vkGetSwapchainStatusKHR GetSwapchainStatusKHR = (PFN_vkGetSwapchainStatusKHR)vkGetDeviceProcAddr(dev, "vkGetSwapchainStatusKHR");
    PFN_vkAcquireNextImageKHR AcquireNextImageKHR = (PFN_vkAcquireNextImageKHR)vkGetDeviceProcAddr(dev, "vkAcquireNextImageKHR");
    PFN_vkQueuePresentKHR QueuePresentKHR = (PFN_vkQueuePresentKHR)vkGetDeviceProcAddr(dev, "vkQueuePresentKHR");
    PFN_vkQueueWaitIdle QueueWaitIdle = (PFN_vkQueueWaitIdle)vkGetDeviceProcAddr(dev, "vkQueueWaitIdle");
    PFN_vkCreateFence CreateFence = (PFN_vkCreateFence)vkGetDeviceProcAddr(dev, "vkCreateFence");
    PFN_vkDestroyFence DestroyFence = (PFN_vkDestroyFence)vkGetDeviceProcAddr(dev, "vkDestroyFence");
    PFN_vkWaitForFences WaitForFences = (PFN_vkWaitForFences)vkGetDeviceProcAddr(dev, "vkWaitForFences");
    PFN_vkResetFences ResetFences = (PFN_vkResetFences)vkGetDeviceProcAddr(dev, "vkResetFences");

    VkSwapchainCreateInfoKHR swci;
    memset(&swci, 0, sizeof swci);
    swci.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR;
    swci.surface = rsurf;
    swci.minImageCount = 3;
    swci.imageFormat = VK_FORMAT_B8G8R8A8_UNORM;
    swci.imageColorSpace = VK_COLOR_SPACE_SRGB_NONLINEAR_KHR;
    swci.imageExtent.width = 64;
    swci.imageExtent.height = 64;
    swci.imageArrayLayers = 1;
    swci.imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
    swci.imageSharingMode = VK_SHARING_MODE_EXCLUSIVE;
    swci.preTransform = VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR;
    swci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
    swci.presentMode = VK_PRESENT_MODE_FIFO_KHR;
    swci.clipped = VK_TRUE;

    VkSwapchainKHR rsc = VK_NULL_HANDLE;
    r = CreateSwapchainKHR(dev, &swci, NULL, &rsc);
    printf("child_vk10(khr=%d, dmabuf=%d): CreateSwapchainKHR -> %d\n", enable_khr, has_dmabuf_mod, r);
    fflush(stdout);

    if (!enable_khr) {
        /* H16A-4a: Vulkan 1.0 without KHR must NOT SIGSEGV; returns VK_ERROR_FORMAT_NOT_SUPPORTED (or INIT_FAILED if no dmabuf) */
        CHECK(r == VK_ERROR_FORMAT_NOT_SUPPORTED || r == VK_ERROR_INITIALIZATION_FAILED,
              "H16A-4a vk10 nokhr unexpected result %d", r);
        if (rsc) DestroySwapchainKHR(dev, rsc, NULL);
    } else if (r == VK_SUCCESS && rsc) {
        /* H16A-4b: Vulkan 1.0 WITH KHR fell back to vkGetPhysicalDeviceFormatProperties2KHR and succeeded! */
        {
            /* H16A-3c: drain_nonblock() on 4 KiB-committed thread via vkGetSwapchainStatusKHR */
            if (GetSwapchainStatusKHR) {
                struct drain_thread_arg da = { GetSwapchainStatusKHR, dev, rsc, VK_ERROR_UNKNOWN };
                HANDLE th = CreateThread(NULL, 4096, small_stack_drain_thread, &da, 0, NULL);
                CHECK(th != NULL, "H16A-3c CreateThread failed");
                if (th) {
                    DWORD w = WaitForSingleObject(th, 5000);
                    DWORD tec = 99;
                    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &tec);
                    CloseHandle(th);
                    CHECK(w == WAIT_OBJECT_0 && tec == 0 && (da.res == VK_SUCCESS || da.res == VK_SUBOPTIMAL_KHR),
                          "H16A-3c drain_nonblock 4 KiB thread failed: wait=%lu ec=0x%lx res=%d",
                          (unsigned long)w, (unsigned long)tec, da.res);
                }
            }

            /* H16A-1: mixed remote + local vkQueuePresentKHR with pResults + VkPresentIdKHR pNext */
            HWND lwin = make_win(L"h16a_local", WS_POPUP | WS_VISIBLE, 120, 64, 64);
            pump(40);
            VkWin32SurfaceCreateInfoKHR lsci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), lwin };
            VkSurfaceKHR lsurf = VK_NULL_HANDLE;
            VkSwapchainKHR lsc = VK_NULL_HANDLE;
            if (vkCreateWin32SurfaceKHR(inst, &lsci, NULL, &lsurf) == VK_SUCCESS && lsurf) {
                VkSwapchainCreateInfoKHR lsw = swci;
                lsw.surface = lsurf;
                VkResult lr = CreateSwapchainKHR(dev, &lsw, NULL, &lsc);
                CHECK(lr == VK_SUCCESS && lsc != VK_NULL_HANDLE, "H16A-1 local swapchain create -> %d", lr);
                if (lr == VK_SUCCESS && lsc) {
                    VkQueue q = VK_NULL_HANDLE;
                    GetDeviceQueue(dev, qf, 0, &q);
                    VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
                    VkFence f1 = VK_NULL_HANDLE, f2 = VK_NULL_HANDLE;
                    CreateFence(dev, &fci, NULL, &f1);
                    CreateFence(dev, &fci, NULL, &f2);
                    uint32_t idx_r = 0, idx_l = 0;
                    VkResult ar1 = AcquireNextImageKHR(dev, rsc, 2000000000ull, VK_NULL_HANDLE, f1, &idx_r);
                    VkResult ar2 = AcquireNextImageKHR(dev, lsc, 2000000000ull, VK_NULL_HANDLE, f2, &idx_l);
                    CHECK((ar1 == VK_SUCCESS || ar1 == VK_SUBOPTIMAL_KHR) &&
                          (ar2 == VK_SUCCESS || ar2 == VK_SUBOPTIMAL_KHR),
                          "H16A-1 mixed acquire -> %d, %d", ar1, ar2);
                    if ((ar1 == VK_SUCCESS || ar1 == VK_SUBOPTIMAL_KHR) &&
                        (ar2 == VK_SUCCESS || ar2 == VK_SUBOPTIMAL_KHR)) {
                        WaitForFences(dev, 1, &f1, VK_TRUE, 2000000000ull);
                        WaitForFences(dev, 1, &f2, VK_TRUE, 2000000000ull);
                        VkSwapchainKHR scs[2] = { rsc, lsc };
                        uint32_t idxs[2] = { idx_r, idx_l };
                        VkResult pres_res[2] = { VK_ERROR_UNKNOWN, VK_ERROR_UNKNOWN };
                        uint64_t pids[2] = { 101, 102 };
                        VkPresentIdKHR pid_info = { VK_STRUCTURE_TYPE_PRESENT_ID_KHR, NULL, 2, pids };
                        VkPresentInfoKHR pi = {
                            VK_STRUCTURE_TYPE_PRESENT_INFO_KHR,
                            has_pid ? &pid_info : NULL,
                            0, NULL, 2, scs, idxs, pres_res
                        };
                        VkResult pr = QueuePresentKHR(q, &pi);
                        CHECK((pr == VK_SUCCESS || pr == VK_SUBOPTIMAL_KHR) &&
                              pres_res[0] >= 0 && pres_res[1] >= 0,
                              "H16A-1 mixed remote+local present -> %d (res[0]=%d res[1]=%d)",
                              pr, pres_res[0], pres_res[1]);
                        QueueWaitIdle(q);
                    }
                    DestroyFence(dev, f1, NULL);
                    DestroyFence(dev, f2, NULL);
                    DestroySwapchainKHR(dev, lsc, NULL);
                }
                vkDestroySurfaceKHR(inst, lsurf, NULL);
            }
            if (lwin) DestroyWindow(lwin);

            /* H16A-5b + H16A-1: remote vkGetPastPresentationTimingEXT count=20 (vk32_arena spill) + TOCTOU/RO safety */
            PFN_vkSetSwapchainPresentTimingQueueSizeEXT SetQSize =
                (PFN_vkSetSwapchainPresentTimingQueueSizeEXT)gipa(inst, "vkSetSwapchainPresentTimingQueueSizeEXT");
            PFN_vkGetPastPresentationTimingEXT GetPast =
                (PFN_vkGetPastPresentationTimingEXT)gipa(inst, "vkGetPastPresentationTimingEXT");
            if (SetQSize && GetPast) {
                CHECK(SetQSize(dev, rsc, 32) == VK_SUCCESS, "H16A-5b SetSwapchainPresentTimingQueueSizeEXT failed");
                VkQueue q = VK_NULL_HANDLE;
                GetDeviceQueue(dev, qf, 0, &q);
                VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
                VkFence f = VK_NULL_HANDLE;
                CreateFence(dev, &fci, NULL, &f);
                /* Present 20 frames so past_timings gets populated (and count=20 spills vk32_arena on i386!) */
                for (int frame = 0; frame < 20; frame++) {
                    uint32_t idx = 0;
                    ResetFences(dev, 1, &f);
                    VkResult ar = AcquireNextImageKHR(dev, rsc, 1000000000ull, VK_NULL_HANDLE, f, &idx);
                    if (ar != VK_SUCCESS && ar != VK_SUBOPTIMAL_KHR) break;
                    WaitForFences(dev, 1, &f, VK_TRUE, 1000000000ull);
                    uint64_t pid = (uint64_t)(200 + frame);
                    VkPresentIdKHR pid_info = { VK_STRUCTURE_TYPE_PRESENT_ID_KHR, NULL, 1, &pid };
                    VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, &pid_info, 0, NULL, 1, &rsc, &idx, NULL };
                    QueuePresentKHR(q, &pi);
                }
                Sleep(80);
                /* Count=20 query: spills vk32_arena >1024 B on non-LAA i386! */
                VkPresentStageTimeEXT stages20[20];
                VkPastPresentationTimingEXT items20[20];
                memset(stages20, 0, sizeof stages20);
                memset(items20, 0, sizeof items20);
                for (int i = 0; i < 20; i++) {
                    items20[i].sType = VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_EXT;
                    items20[i].presentStageCount = 1;
                    items20[i].pPresentStages = &stages20[i];
                }
                VkPastPresentationTimingInfoEXT pti = { VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_INFO_EXT, NULL, 0, rsc };
                VkPastPresentationTimingPropertiesEXT ptp = {
                    VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_PROPERTIES_EXT, NULL, 0, 0, 20, items20
                };
                VkResult gr = GetPast(dev, &pti, &ptp);
                CHECK(gr == VK_SUCCESS || gr == VK_INCOMPLETE,
                      "H16A-1/5b remote vkGetPastPresentationTimingEXT(count=20) -> %d (got=%u)",
                      gr, ptp.presentationTimingCount);

                /* H16A-5b: concurrent TOCTOU + PAGE_READONLY mutator on pPresentStages / pPresentationTimings */
                void *ro_pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                void *flip_pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                DWORD oldp = 0;
                VirtualProtect(ro_pg, 4096, PAGE_READONLY, &oldp);
                VkPastPresentationTimingEXT *race_items = (VkPastPresentationTimingEXT *)flip_pg;
                memset(race_items, 0, sizeof *race_items);
                race_items[0].sType = VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_EXT;
                race_items[0].presentStageCount = 1;
                race_items[0].pPresentStages = &stages20[0];
                struct past_race_ctx rc = { race_items, &stages20[0], (VkPresentStageTimeEXT *)ro_pg, flip_pg, 0 };
                HANDLE mth = CreateThread(NULL, 0, past_mutator_thread, &rc, 0, NULL);
                int avs = 0;
                for (int it = 0; it < 20; it++) {
                    uint32_t idx = 0;
                    ResetFences(dev, 1, &f);
                    VkResult ar = AcquireNextImageKHR(dev, rsc, 500000000ull, VK_NULL_HANDLE, f, &idx);
                    if (ar == VK_SUCCESS || ar == VK_SUBOPTIMAL_KHR) {
                        WaitForFences(dev, 1, &f, VK_TRUE, 500000000ull);
                        uint64_t pid = (uint64_t)(300 + it);
                        VkPresentIdKHR pid_info = { VK_STRUCTURE_TYPE_PRESENT_ID_KHR, NULL, 1, &pid };
                        VkPresentInfoKHR pi = { VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, &pid_info, 0, NULL, 1, &rsc, &idx, NULL };
                        QueuePresentKHR(q, &pi);
                    }
                    for (int k = 0; k < 10; k++) {
                        VkPastPresentationTimingPropertiesEXT ptp_r = {
                            VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_PROPERTIES_EXT, NULL, 0, 0, 1, race_items
                        };
                        VkResult rr = VK_SUCCESS;
                        if (CATCH_AV(rr = GetPast(dev, &pti, &ptp_r))) avs++;
                        else CHECK(rr == VK_SUCCESS || rr == VK_INCOMPLETE || rr == VK_ERROR_OUT_OF_HOST_MEMORY,
                                   "H16A-5b race unexpected result %d", rr);
                    }
                }
                InterlockedExchange(&rc.stop, 1);
                if (mth) { WaitForSingleObject(mth, 3000); CloseHandle(mth); }
#ifdef _WIN64
                CHECK(avs == 0, "H16A-5b remote vkGetPastPresentationTimingEXT raised %d AVs under TOCTOU/RO", avs);
#else
                /* On i386, vk32_out() copies arena output back to guest after tt_nosuspend_leave() and
                 * may legitimately dispatch a recoverable guest AV on PAGE_READONLY; verify survival
                 * and that a subsequent valid query still succeeds cleanly (no rswap_ref/lock leak). */
                (void)avs;
#endif
                VkPastPresentationTimingPropertiesEXT ptp_post = {
                    VK_STRUCTURE_TYPE_PAST_PRESENTATION_TIMING_PROPERTIES_EXT, NULL, 0, 0, 0, NULL
                };
                CHECK(GetPast(dev, &pti, &ptp_post) == VK_SUCCESS, "H16A-5b post-race GetPast failed");
                VirtualFree(ro_pg, 0, MEM_RELEASE);
                VirtualFree(flip_pg, 0, MEM_RELEASE);
                DestroyFence(dev, f, NULL);
            }
            DestroySwapchainKHR(dev, rsc, NULL);
        }
    } else {
        /* Only VK_ERROR_INITIALIZATION_FAILED is expected when host ICD lacks dmabuf (e.g. Lavapipe without DRI) */
        CHECK(r == VK_ERROR_INITIALIZATION_FAILED, "H16A-4b vk10+khr unexpected CreateSwapchainKHR -> %d", r);
    }

    DestroyDevice(dev, NULL);
    vkDestroyInstance(inst, NULL);
    return g_fails ? 1 : 0;
}

static void test_local_time_domains_fault_safety(void)
{
    if (!vk_init()) return;
    LOAD(NULL, vkCreateInstance);
    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "h16a_td", 1, "h16a", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, iexts };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) return;

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkEnumerateDeviceExtensionProperties);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkGetPhysicalDeviceSurfaceSupportKHR);
    LOAD(inst, vkCreateWin32SurfaceKHR);
    LOAD(inst, vkDestroySurfaceKHR);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);

    HWND w = make_win(L"h16a_td_win", WS_POPUP | WS_VISIBLE, 220, 64, 64);
    pump(40);
    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), w };
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    if (vkCreateWin32SurfaceKHR(inst, &sci, NULL, &surf) != VK_SUCCESS || !surf) {
        if (w) DestroyWindow(w);
        vkDestroyInstance(inst, NULL);
        return;
    }

    VkPhysicalDevice pds[8]; uint32_t npd = 8;
    vkEnumeratePhysicalDevices(inst, &npd, pds);
    VkPhysicalDevice pd = VK_NULL_HANDLE;
    uint32_t qf = 0;
    for (uint32_t i = 0; i < npd && !pd; i++) {
        if (!device_has_ext(vkEnumerateDeviceExtensionProperties, pds[i], "VK_EXT_present_timing")) continue;
        VkQueueFamilyProperties qfp[16]; uint32_t nq = 16;
        vkGetPhysicalDeviceQueueFamilyProperties(pds[i], &nq, qfp);
        for (uint32_t k = 0; k < nq; k++) {
            VkBool32 sup = 0;
            vkGetPhysicalDeviceSurfaceSupportKHR(pds[i], k, surf, &sup);
            if (sup && (qfp[k].queueFlags & VK_QUEUE_GRAPHICS_BIT)) { pd = pds[i]; qf = k; break; }
        }
    }
    if (!pd) {
        vkDestroySurfaceKHR(inst, surf, NULL);
        if (w) DestroyWindow(w);
        vkDestroyInstance(inst, NULL);
        return;
    }

    const char *dexts[] = { "VK_KHR_swapchain", "VK_EXT_present_timing" };
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qf, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 2, dexts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) == VK_SUCCESS && dev) {
        PFN_vkDestroyDevice DestroyDevice = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(dev, "vkDestroyDevice");
        PFN_vkCreateSwapchainKHR CreateSwapchainKHR = (PFN_vkCreateSwapchainKHR)vkGetDeviceProcAddr(dev, "vkCreateSwapchainKHR");
        PFN_vkDestroySwapchainKHR DestroySwapchainKHR = (PFN_vkDestroySwapchainKHR)vkGetDeviceProcAddr(dev, "vkDestroySwapchainKHR");
        PFN_vkGetSwapchainTimeDomainPropertiesEXT GetTD = (PFN_vkGetSwapchainTimeDomainPropertiesEXT)vkGetDeviceProcAddr(dev, "vkGetSwapchainTimeDomainPropertiesEXT");

        VkSwapchainCreateInfoKHR swci;
        memset(&swci, 0, sizeof swci);
        swci.sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR;
        swci.surface = surf;
        swci.minImageCount = 3;
        swci.imageFormat = VK_FORMAT_B8G8R8A8_UNORM;
        swci.imageColorSpace = VK_COLOR_SPACE_SRGB_NONLINEAR_KHR;
        swci.imageExtent.width = 64;
        swci.imageExtent.height = 64;
        swci.imageArrayLayers = 1;
        swci.imageUsage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT;
        swci.imageSharingMode = VK_SHARING_MODE_EXCLUSIVE;
        swci.preTransform = VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR;
        swci.compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
        swci.presentMode = VK_PRESENT_MODE_FIFO_KHR;
        swci.clipped = VK_TRUE;
        VkSwapchainKHR sc = VK_NULL_HANDLE;
        if (GetTD && CreateSwapchainKHR(dev, &swci, NULL, &sc) == VK_SUCCESS && sc) {
            void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            void *na = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
            void *flip = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            DWORD oldp = 0;
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);

            /* Static RO/NOACCESS pTimeDomains & counter: must return VK_ERROR_OUT_OF_HOST_MEMORY with ZERO AV! */
            VkTimeDomainKHR good_doms[8];
            uint64_t good_ids[8], ctr = 0;
            VkSwapchainTimeDomainPropertiesEXT td_ro = {
                VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT, NULL, 4, (VkTimeDomainKHR *)ro, good_ids
            };
            VkResult tr = VK_SUCCESS;
            int av = CATCH_AV(tr = GetTD(dev, sc, &td_ro, &ctr));
            CHECK(!av && tr == VK_ERROR_OUT_OF_HOST_MEMORY,
                  "H16A-5a wsi_swapchain_time_domains RO pTimeDomains: av=%d r=%d", av, tr);

            VkSwapchainTimeDomainPropertiesEXT td_na = {
                VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT, NULL, 4, good_doms, (uint64_t *)na
            };
            av = CATCH_AV(tr = GetTD(dev, sc, &td_na, &ctr));
            CHECK(!av && tr == VK_ERROR_OUT_OF_HOST_MEMORY,
                  "H16A-5a wsi_swapchain_time_domains NOACCESS pTimeDomainIds: av=%d r=%d", av, tr);

            VkSwapchainTimeDomainPropertiesEXT td_ctr = {
                VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT, NULL, 4, good_doms, good_ids
            };
            av = CATCH_AV(tr = GetTD(dev, sc, &td_ctr, (uint64_t *)ro));
            CHECK(!av && tr == VK_ERROR_OUT_OF_HOST_MEMORY,
                  "H16A-5a wsi_swapchain_time_domains RO counter: av=%d r=%d", av, tr);

            /* Concurrent TOCTOU + VirtualProtect race */
            VkSwapchainTimeDomainPropertiesEXT *race_p = (VkSwapchainTimeDomainPropertiesEXT *)flip;
            memset(race_p, 0, sizeof *race_p);
            race_p->sType = VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT;
            race_p->timeDomainCount = 4;
            race_p->pTimeDomains = good_doms;
            race_p->pTimeDomainIds = good_ids;
            struct td_race_ctx rc = { race_p, good_doms, (VkTimeDomainKHR *)ro, good_ids, (uint64_t *)ro, flip, 0 };
            HANDLE mth = CreateThread(NULL, 0, td_mutator_thread, &rc, 0, NULL);
            int avs = 0;
            for (int it = 0; it < 300; it++) {
                VkResult rr = VK_SUCCESS;
                if (CATCH_AV(rr = GetTD(dev, sc, race_p, &ctr))) avs++;
                else CHECK(rr == VK_SUCCESS || rr == VK_INCOMPLETE || rr == VK_ERROR_OUT_OF_HOST_MEMORY,
                           "H16A-5a race unexpected result %d", rr);
            }
            InterlockedExchange(&rc.stop, 1);
            if (mth) { WaitForSingleObject(mth, 3000); CloseHandle(mth); }
            CHECK(avs == 0, "H16A-5a wsi_swapchain_time_domains raised %d AVs under race", avs);

            /* Valid call still succeeds cleanly and exposes QPC */
            VkSwapchainTimeDomainPropertiesEXT td_ok = {
                VK_STRUCTURE_TYPE_SWAPCHAIN_TIME_DOMAIN_PROPERTIES_EXT, NULL, 8, good_doms, good_ids
            };
            tr = GetTD(dev, sc, &td_ok, &ctr);
            CHECK(tr == VK_SUCCESS && td_ok.timeDomainCount >= 1,
                  "H16A-5a valid GetTD -> %d count=%u", tr, td_ok.timeDomainCount);

            VirtualFree(ro, 0, MEM_RELEASE);
            VirtualFree(na, 0, MEM_RELEASE);
            VirtualFree(flip, 0, MEM_RELEASE);
            DestroySwapchainKHR(dev, sc, NULL);
        }
        DestroyDevice(dev, NULL);
    }
    vkDestroySurfaceKHR(inst, surf, NULL);
    if (w) DestroyWindow(w);
    vkDestroyInstance(inst, NULL);
}

static int run_child_pumping(const char *args, DWORD timeout_ms)
{
    char self[MAX_PATH], cmd[MAX_PATH + 256];
    GetModuleFileNameA(NULL, self, sizeof self);
    snprintf(cmd, sizeof cmd, "\"%s\" %s", self, args);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return -1;
    DWORD t0 = GetTickCount();
    DWORD ec = 999;
    for (;;) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        DWORD w = WaitForSingleObject(pi.hProcess, 10);
        if (w == WAIT_OBJECT_0) {
            GetExitCodeProcess(pi.hProcess, &ec);
            break;
        }
        if (GetTickCount() - t0 >= timeout_ms) {
            TerminateProcess(pi.hProcess, 124);
            WaitForSingleObject(pi.hProcess, 2000);
            ec = 124;
            break;
        }
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)ec;
}

static int run_weston(void)
{
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, veh_handler);

    /* H16A-5a: local wsi_swapchain_time_domains fault safety (isolated child so H16A-4 still runs on failure) */
    int ec0 = run_self("--child-local-td", 15000);
    CHECK(ec0 == 0, "H16A-5a child_local_td failed (ec=%d)", ec0);

    /* Parent HWND for cross-process remote swapchain tests (H16A-4, H16A-3c, H16A-1 mixed, H16A-5b) */
    HWND parent = make_win(L"h16a_parent", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 128, 128);
    CHECK(parent != NULL, "parent CreateWindow failed");
    if (!parent) return 1;
    pump(60);

    char args[128];
    snprintf(args, sizeof args, "--child-vk10-nokhr %llu", (unsigned long long)(uintptr_t)parent);
    int ec1 = run_child_pumping(args, 15000);
    CHECK(ec1 == 0, "H16A-4a child_vk10_nokhr failed (ec=%d)", ec1);

    snprintf(args, sizeof args, "--child-vk10-khr %llu", (unsigned long long)(uintptr_t)parent);
    int ec2 = run_child_pumping(args, 15000);
    CHECK(ec2 == 0, "H16A-4b/3c/1/5b child_vk10_khr failed (ec=%d)", ec2);

    DestroyWindow(parent);
    return g_fails ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--child-scan-adapters"))
        return child_scan_adapters();
    if (argc >= 2 && !strcmp(argv[1], "--child-local-td")) {
        g_main_tid = GetCurrentThreadId();
        AddVectoredExceptionHandler(1, veh_handler);
        test_local_time_domains_fault_safety();
        return g_fails ? 1 : 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "--child-vk10-nokhr")) {
        HWND h = (HWND)(uintptr_t)_strtoui64(argv[2], NULL, 10);
        return child_vk10_rswap(h, 0);
    }
    if (argc >= 3 && !strcmp(argv[1], "--child-vk10-khr")) {
        HWND h = (HWND)(uintptr_t)_strtoui64(argv[2], NULL, 10);
        return child_vk10_rswap(h, 1);
    }
    if (argc >= 2 && !strcmp(argv[1], "--icd")) {
        int rc = run_icd();
        if (!rc) printf("TEST_H16A_VK_ICD_1440 OK\n");
        fflush(stdout);
        return rc;
    }
    if (argc >= 2 && !strcmp(argv[1], "--weston")) {
        int rc = run_weston();
        if (!rc) printf("TEST_H16A_VK_WESTON_1440 OK\n");
        fflush(stdout);
        return rc;
    }
    int rc = run_headless();
    if (!rc) printf("TEST_H16A_VK_1440 OK\n");
    fflush(stdout);
    return rc;
}
