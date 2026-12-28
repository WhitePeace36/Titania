/* Wave 1438 (Hunt-6): Vulkan acquire timeout/surface-lost, CRT fopen/freopen/localtime/getenv/putenv
 * concurrency, _sleep(0/15), and 0-XMM6-15 callee-saved preservation on crt_locale hot getters. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <ctype.h>
#include <wchar.h>
#include "vk_common.h"

static int g_fails;
static CRITICAL_SECTION g_log_cs;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        EnterCriticalSection(&g_log_cs); \
        printf("FAIL(%d): ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fails++; \
        LeaveCriticalSection(&g_log_cs); \
    } \
} while (0)

/* ---- 1. Multi-threaded fopen / _wfopen / freopen stress ---- */
struct io_arg {
    int id;
    char dir[MAX_PATH];
};

static DWORD WINAPI io_stress_worker(void *arg)
{
    struct io_arg *a = (struct io_arg *)arg;
    char p1[MAX_PATH], p2[MAX_PATH];
    wchar_t wp1[MAX_PATH];
    snprintf(p1, sizeof p1, "%s\\t%d_a.txt", a->dir, a->id);
    snprintf(p2, sizeof p2, "%s\\t%d_b.txt", a->dir, a->id);
    MultiByteToWideChar(CP_ACP, 0, p1, -1, wp1, MAX_PATH);

    for (int i = 0; i < 60; i++) {
        FILE *f = fopen(p1, "wb");
        CHECK(f != NULL, "tid %d iter %d fopen(wb) failed errno=%d", a->id, i, errno);
        if (!f) continue;
        fprintf(f, "iter=%d:%d", a->id, i);
        FILE *f2 = freopen(p2, "wb", f);
        CHECK(f2 == f, "tid %d iter %d freopen(wb) returned %p != %p (errno=%d)", a->id, i, (void *)f2, (void *)f, errno);
        if (f2) {
            fprintf(f2, "reopen=%d:%d", a->id, i);
            fclose(f2);
        }

        FILE *wf = _wfopen(wp1, L"rb");
        CHECK(wf != NULL, "tid %d iter %d _wfopen(rb) failed errno=%d", a->id, i, errno);
        if (wf) {
            char buf[64] = { 0 };
            size_t n = fread(buf, 1, sizeof buf - 1, wf);
            char exp[64];
            snprintf(exp, sizeof exp, "iter=%d:%d", a->id, i);
            CHECK(n == strlen(exp) && strcmp(buf, exp) == 0,
                  "tid %d iter %d _wfopen content mismatch: got '%s' exp '%s'", a->id, i, buf, exp);
            fclose(wf);
        }

        FILE *rf = fopen(p2, "rb");
        CHECK(rf != NULL, "tid %d iter %d fopen(p2, rb) failed", a->id, i);
        if (rf) {
            char buf[64] = { 0 };
            size_t n = fread(buf, 1, sizeof buf - 1, rf);
            char exp[64];
            snprintf(exp, sizeof exp, "reopen=%d:%d", a->id, i);
            CHECK(n == strlen(exp) && strcmp(buf, exp) == 0,
                  "tid %d iter %d freopen content mismatch: got '%s' exp '%s'", a->id, i, buf, exp);
            fclose(rf);
        }
    }
    DeleteFileA(p1);
    DeleteFileA(p2);
    return 0;
}

static void test_stdio_mt(void)
{
    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof tmp, tmp);
    CHECK(n > 0 && n < sizeof tmp - 32, "GetTempPathA failed");
    char dir[MAX_PATH];
    snprintf(dir, sizeof dir, "%s\\hunt6_1438_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);

    /* Verify freopen failure closes the stream cleanly and returns NULL */
    char p[MAX_PATH];
    snprintf(p, sizeof p, "%s\\bad_reopen.txt", dir);
    FILE *f = fopen(p, "wb");
    CHECK(f != NULL, "fopen bad_reopen.txt failed");
    if (f) {
        char missing[MAX_PATH];
        snprintf(missing, sizeof missing, "%s\\no_such_dir_1438\\missing.txt", dir);
        FILE *r = freopen(missing, "rb", f);
        CHECK(r == NULL, "freopen on nonexistent path should fail");
    }
    DeleteFileA(p);

    HANDLE th[4];
    struct io_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].id = i;
        snprintf(args[i].dir, sizeof args[i].dir, "%s", dir);
        th[i] = CreateThread(NULL, 0, io_stress_worker, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread io %d failed", i);
    }
    DWORD w = WaitForMultipleObjects(4, th, TRUE, 30000);
    CHECK(w == WAIT_OBJECT_0, "io stress threads timed out: %lu", (unsigned long)w);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    RemoveDirectoryA(dir);
}

/* ---- 2. _sleep(0) and _sleep(15) ---- */
static void test_crt_sleep(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibraryA(msvcrt.dll) failed");
    if (!crt) return;
    void (__cdecl *p_sleep)(unsigned long) = (void (__cdecl *)(unsigned long))GetProcAddress(crt, "_sleep");
    CHECK(p_sleep != NULL, "GetProcAddress(_sleep) failed");
    if (!p_sleep) return;

    ULONGLONG t0 = GetTickCount64();
    p_sleep(0);
    ULONGLONG dt0 = GetTickCount64() - t0;
    CHECK(dt0 < 500, "_sleep(0) took too long: %llu ms", (unsigned long long)dt0);

    ULONGLONG t1 = GetTickCount64();
    p_sleep(15);
    ULONGLONG dt1 = GetTickCount64() - t1;
    CHECK(dt1 >= 10 && dt1 < 2000, "_sleep(15) elapsed out of range: %llu ms", (unsigned long long)dt1);
}

/* ---- 3. Concurrent localtime_s / _tzset / getenv / _putenv stress ---- */
static volatile LONG g_env_done;

static DWORD WINAPI tz_env_reader(void *arg)
{
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 400; i++) {
        __time64_t ts = 1700000000LL + (i * 3600LL) + id;
        struct tm out;
        memset(&out, 0, sizeof out);
        errno_t rc = _localtime64_s(&out, &ts);
        CHECK(rc == 0, "reader %d iter %d _localtime64_s failed: %d", id, i, rc);
        CHECK(out.tm_year >= 120 && out.tm_mon >= 0 && out.tm_mon <= 11 &&
              out.tm_mday >= 1 && out.tm_mday <= 31 &&
              out.tm_hour >= 0 && out.tm_hour <= 23,
              "reader %d iter %d invalid tm: y=%d m=%d d=%d h=%d",
              id, i, out.tm_year, out.tm_mon, out.tm_mday, out.tm_hour);

        const char *v = getenv("HUNT6_CONST_VAR");
        CHECK(v != NULL && strcmp(v, "alive_1438") == 0,
              "reader %d iter %d getenv(HUNT6_CONST_VAR)='%s'", id, i, v ? v : "(null)");

        /* Also exercise getenv on a variable being concurrently updated */
        const char *m = getenv("HUNT6_MUT_VAR");
        if (m) {
            CHECK(strncmp(m, "val_", 4) == 0, "reader %d iter %d corrupt HUNT6_MUT_VAR='%s'", id, i, m);
        }
    }
    return 0;
}

static DWORD WINAPI tz_env_writer(void *arg)
{
    (void)arg;
    for (int i = 0; i < 80 && !InterlockedCompareExchange(&g_env_done, 0, 0); i++) {
        char buf[64];
        snprintf(buf, sizeof buf, "HUNT6_MUT_VAR=val_%d", i);
        CHECK(_putenv(buf) == 0, "_putenv(%s) failed", buf);
        if ((i & 7) == 0) _tzset();
        if ((i & 15) == 0) Sleep(1);
    }
    return 0;
}

static void test_tz_env_mt(void)
{
    CHECK(_putenv("HUNT6_CONST_VAR=alive_1438") == 0, "_putenv const var failed");
    CHECK(_putenv("HUNT6_MUT_VAR=val_init") == 0, "_putenv mut var failed");
    g_env_done = 0;

    HANDLE readers[3], writer;
    for (int i = 0; i < 3; i++) {
        readers[i] = CreateThread(NULL, 0, tz_env_reader, (void *)(intptr_t)i, 0, NULL);
        CHECK(readers[i] != NULL, "CreateThread reader %d failed", i);
    }
    writer = CreateThread(NULL, 0, tz_env_writer, NULL, 0, NULL);
    CHECK(writer != NULL, "CreateThread writer failed");

    DWORD w = WaitForMultipleObjects(3, readers, TRUE, 30000);
    CHECK(w == WAIT_OBJECT_0, "tz/env readers timed out: %lu", (unsigned long)w);
    InterlockedExchange(&g_env_done, 1);
    w = WaitForSingleObject(writer, 10000);
    CHECK(w == WAIT_OBJECT_0, "tz/env writer timed out: %lu", (unsigned long)w);
    for (int i = 0; i < 3; i++) CloseHandle(readers[i]);
    CloseHandle(writer);

    CHECK(_putenv("HUNT6_CONST_VAR=") == 0, "cleanup HUNT6_CONST_VAR failed");
    CHECK(_putenv("HUNT6_MUT_VAR=") == 0, "cleanup HUNT6_MUT_VAR failed");
}

/* ---- 4. crt_locale hot getters & x64 XMM6-15 callee-saved preservation ---- */
#ifdef __x86_64__
struct xmm128 { uint64_t lo, hi; };

__attribute__((noinline))
static uintptr_t call_check_xmm6_15(void *fn, int *clobbered_idx)
{
    struct xmm128 before[10], after[10];
    for (int i = 0; i < 10; i++) {
        before[i].lo = 0x1122334455667700ull | (uint64_t)(i + 6);
        before[i].hi = 0x8899AABBCCDDEE00ull | (uint64_t)((i + 6) * 17);
    }
    uintptr_t ret = 0;
    __asm__ __volatile__ (
        "sub $40, %%rsp\n\t"
        "movdqu 0x00(%[b]), %%xmm6\n\t"
        "movdqu 0x10(%[b]), %%xmm7\n\t"
        "movdqu 0x20(%[b]), %%xmm8\n\t"
        "movdqu 0x30(%[b]), %%xmm9\n\t"
        "movdqu 0x40(%[b]), %%xmm10\n\t"
        "movdqu 0x50(%[b]), %%xmm11\n\t"
        "movdqu 0x60(%[b]), %%xmm12\n\t"
        "movdqu 0x70(%[b]), %%xmm13\n\t"
        "movdqu 0x80(%[b]), %%xmm14\n\t"
        "movdqu 0x90(%[b]), %%xmm15\n\t"
        "call *%[fn]\n\t"
        "movdqu %%xmm6,  0x00(%[a])\n\t"
        "movdqu %%xmm7,  0x10(%[a])\n\t"
        "movdqu %%xmm8,  0x20(%[a])\n\t"
        "movdqu %%xmm9,  0x30(%[a])\n\t"
        "movdqu %%xmm10, 0x40(%[a])\n\t"
        "movdqu %%xmm11, 0x50(%[a])\n\t"
        "movdqu %%xmm12, 0x60(%[a])\n\t"
        "movdqu %%xmm13, 0x70(%[a])\n\t"
        "movdqu %%xmm14, 0x80(%[a])\n\t"
        "movdqu %%xmm15, 0x90(%[a])\n\t"
        "add $40, %%rsp\n\t"
        : "=a"(ret)
        : [fn]"r"(fn), [b]"r"(before), [a]"r"(after)
        : "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc"
    );
    *clobbered_idx = -1;
    for (int i = 0; i < 10; i++) {
        if (after[i].lo != before[i].lo || after[i].hi != before[i].hi) {
            *clobbered_idx = i + 6;
            break;
        }
    }
    return ret;
}
#endif

static void test_locale_getters_xmm(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(crt != NULL, "LoadLibraryA(msvcrt.dll) failed");
    if (!crt) return;

    const char *names[] = {
        "__pctype_func",
        "___mb_cur_max_func",
        "___lc_codepage_func",
        "___lc_collate_cp_func",
        "___lc_handle_func",
        NULL
    };
    for (int i = 0; names[i]; i++) {
        void *fn = (void *)GetProcAddress(crt, names[i]);
        CHECK(fn != NULL, "GetProcAddress(msvcrt, %s) failed", names[i]);
        if (!fn) continue;
        /* Warm up (first call populates crt_locinfo_fast), then test fast path */
        for (int pass = 0; pass < 2; pass++) {
#ifdef __x86_64__
            int clob = -1;
            uintptr_t rv = call_check_xmm6_15(fn, &clob);
            CHECK(clob == -1, "%s pass %d clobbered XMM%d", names[i], pass, clob);
#else
            uintptr_t rv = ((uintptr_t (__cdecl *)(void))fn)();
#endif
            if (strcmp(names[i], "__pctype_func") == 0) {
                const unsigned short *pt = (const unsigned short *)rv;
                CHECK(pt != NULL && (pt['A'] & _UPPER) && (pt['0'] & _DIGIT),
                      "__pctype_func invalid table %p", (const void *)pt);
            } else if (strcmp(names[i], "___mb_cur_max_func") == 0) {
                CHECK((int)rv >= 1 && (int)rv <= 4, "___mb_cur_max_func=%d", (int)rv);
            } else if (strcmp(names[i], "___lc_handle_func") == 0) {
                CHECK(rv != 0, "___lc_handle_func returned NULL");
            }
        }
    }

    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    if (ucrt) {
        void *fn = (void *)GetProcAddress(ucrt, "___lc_locale_name_func");
        CHECK(fn != NULL, "GetProcAddress(ucrtbase, ___lc_locale_name_func) failed");
        if (fn) {
#ifdef __x86_64__
            int clob = -1;
            uintptr_t rv = call_check_xmm6_15(fn, &clob);
            CHECK(clob == -1, "___lc_locale_name_func clobbered XMM%d", clob);
#else
            uintptr_t rv = ((uintptr_t (__cdecl *)(void))fn)();
#endif
            CHECK(rv != 0, "___lc_locale_name_func returned NULL");
        }
    }
}

/* ---- 5. Vulkan vkAcquireNextImage(2)KHR large-timeout & destroy-window safety ---- */
static LRESULT CALLBACK vk_wproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void test_vk_acquire_safety(void)
{
    if (!vk_init()) { printf("vk acquire test: skipped (no vulkan dll)\n"); return; }

    LOAD(NULL, vkCreateInstance);
    if (!vkCreateInstance) { printf("vk acquire test: skipped (no vkCreateInstance)\n"); return; }

    /* vkCreateInstance TOCTOU / bounds validation sanity */
    {
        const char *bad_layer = "VK_LAYER_NONEXISTENT_1438";
        VkInstanceCreateInfo lci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, NULL, 1, &bad_layer, 0, NULL };
        VkInstance tmp_inst = VK_NULL_HANDLE;
        VkResult lr = vkCreateInstance(&lci, NULL, &tmp_inst);
        CHECK(lr == VK_ERROR_LAYER_NOT_PRESENT && tmp_inst == VK_NULL_HANDLE,
              "vkCreateInstance explicit layer expected VK_ERROR_LAYER_NOT_PRESENT, got %d", lr);

        /* Unreadable/NULL & overflowing ppEnabledExtensionNames rejected cleanly (1f3cecdad removed artificial 1<<20 cap) */
        VkInstanceCreateInfo bci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, NULL, 0, NULL, (1u << 20) + 1u, NULL };
        VkResult br = vkCreateInstance(&bci, NULL, &tmp_inst);
        CHECK(br == VK_ERROR_INITIALIZATION_FAILED && tmp_inst == VK_NULL_HANDLE,
              "vkCreateInstance NULL exts with huge count expected VK_ERROR_INITIALIZATION_FAILED, got %d", br);

        VkInstanceCreateInfo oci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, NULL, 0, NULL, 0x40000001u, &bad_layer };
        VkResult or_ = vkCreateInstance(&oci, NULL, &tmp_inst);
        CHECK(or_ == VK_ERROR_INITIALIZATION_FAILED && tmp_inst == VK_NULL_HANDLE,
              "vkCreateInstance overflow enabledExtensionCount expected VK_ERROR_INITIALIZATION_FAILED, got %d", or_);
    }

    const char *exts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "hunt6", 1, "t", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, exts };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
        printf("vk acquire test: skipped (vkCreateInstance failed)\n");
        return;
    }

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkGetPhysicalDeviceSurfaceSupportKHR);
    LOAD(inst, vkGetPhysicalDeviceSurfaceCapabilitiesKHR);
    LOAD(inst, vkCreateWin32SurfaceKHR);
    LOAD(inst, vkDestroySurfaceKHR);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);

    uint32_t ndev = 0;
    vkEnumeratePhysicalDevices(inst, &ndev, NULL);
    if (!ndev) {
        vkDestroyInstance(inst, NULL);
        printf("vk acquire test: skipped (no physical device)\n");
        return;
    }
    VkPhysicalDevice pds[16];
    if (ndev > 16) ndev = 16;
    vkEnumeratePhysicalDevices(inst, &ndev, pds);
    VkPhysicalDevice pd = pds[0];

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = vk_wproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"hunt6_vk_1438";
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowW(L"hunt6_vk_1438", L"hunt6", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              40, 40, 256, 256, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowW failed");
    if (!hwnd) { vkDestroyInstance(inst, NULL); return; }

    VkWin32SurfaceCreateInfoKHR sci = {
        VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, GetModuleHandleW(NULL), hwnd
    };
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    VkResult r = vkCreateWin32SurfaceKHR(inst, &sci, NULL, &surf);
    if (r != VK_SUCCESS || !surf) {
        DestroyWindow(hwnd);
        vkDestroyInstance(inst, NULL);
        printf("vk acquire test: skipped (CreateWin32SurfaceKHR=%d)\n", r);
        return;
    }

    uint32_t nqf = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(pd, &nqf, NULL);
    uint32_t qfi = UINT32_MAX;
    for (uint32_t i = 0; i < nqf; i++) {
        VkBool32 sup = VK_FALSE;
        if (vkGetPhysicalDeviceSurfaceSupportKHR(pd, i, surf, &sup) == VK_SUCCESS && sup) {
            qfi = i;
            break;
        }
    }
    if (qfi == UINT32_MAX) {
        vkDestroySurfaceKHR(inst, surf, NULL);
        DestroyWindow(hwnd);
        vkDestroyInstance(inst, NULL);
        printf("vk acquire test: skipped (no present queue)\n");
        return;
    }

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qfi, 1, &prio };
    const char *dexts[] = { "VK_KHR_swapchain" };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, dexts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS || !dev) {
        vkDestroySurfaceKHR(inst, surf, NULL);
        DestroyWindow(hwnd);
        vkDestroyInstance(inst, NULL);
        printf("vk acquire test: skipped (vkCreateDevice failed)\n");
        return;
    }

#define DLOAD(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
    DLOAD(vkDestroyDevice);
    DLOAD(vkCreateSwapchainKHR);
    DLOAD(vkDestroySwapchainKHR);
    DLOAD(vkAcquireNextImageKHR);
    DLOAD(vkAcquireNextImage2KHR);
    DLOAD(vkCreateFence);
    DLOAD(vkDestroyFence);
    DLOAD(vkWaitForFences);
    DLOAD(vkResetFences);
    DLOAD(vkDeviceWaitIdle);

    VkSurfaceCapabilitiesKHR caps;
    memset(&caps, 0, sizeof caps);
    r = vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf, &caps);
    CHECK(r == VK_SUCCESS, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR=%d", r);

    VkExtent2D ext = caps.currentExtent;
    if (ext.width == 0xFFFFFFFFu || ext.width == 0) { ext.width = 256; ext.height = 256; }
    uint32_t min_imgs = caps.minImageCount > 2 ? caps.minImageCount : 2;
    if (caps.maxImageCount && min_imgs > caps.maxImageCount) min_imgs = caps.maxImageCount;

    VkSwapchainCreateInfoKHR swci = {
        VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, NULL, 0, surf, min_imgs,
        VK_FORMAT_B8G8R8A8_UNORM, VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
        ext, 1, VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL,
        VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR, VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
        VK_PRESENT_MODE_FIFO_KHR, VK_TRUE, VK_NULL_HANDLE
    };
    VkSwapchainKHR sc = VK_NULL_HANDLE;
    r = vkCreateSwapchainKHR(dev, &swci, NULL, &sc);
    CHECK(r == VK_SUCCESS && sc != VK_NULL_HANDLE, "vkCreateSwapchainKHR=%d", r);
    if (r == VK_SUCCESS && sc) {
        VkFenceCreateInfo fci = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 0 };
        VkFence fence = VK_NULL_HANDLE;
        CHECK(vkCreateFence(dev, &fci, NULL, &fence) == VK_SUCCESS, "vkCreateFence failed");

        /* Huge finite timeout (UINT64_MAX - 100) must not overflow 64->32-bit ms or hang */
        uint32_t idx = 0xDEADBEEFu;
        r = vkAcquireNextImageKHR(dev, sc, UINT64_MAX - 100ull, VK_NULL_HANDLE, fence, &idx);
        CHECK(r == VK_SUCCESS || r == VK_SUBOPTIMAL_KHR, "vkAcquireNextImageKHR(UINT64_MAX-100)=%d", r);
        if (r == VK_SUCCESS || r == VK_SUBOPTIMAL_KHR) {
            CHECK(vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull) == VK_SUCCESS, "WaitForFences 1 failed");
            vkResetFences(dev, 1, &fence);
        }

        /* Acquire2 with UINT64_MAX must also succeed cleanly */
        if (vkAcquireNextImage2KHR) {
            VkAcquireNextImageInfoKHR a2 = {
                VK_STRUCTURE_TYPE_ACQUIRE_NEXT_IMAGE_INFO_KHR, NULL, sc, UINT64_MAX, VK_NULL_HANDLE, fence, 1
            };
            uint32_t idx2 = 0xDEADBEEFu;
            r = vkAcquireNextImage2KHR(dev, &a2, &idx2);
            CHECK(r == VK_SUCCESS || r == VK_SUBOPTIMAL_KHR, "vkAcquireNextImage2KHR(UINT64_MAX)=%d", r);
            if (r == VK_SUCCESS || r == VK_SUBOPTIMAL_KHR) {
                CHECK(vkWaitForFences(dev, 1, &fence, VK_TRUE, 5000000000ull) == VK_SUCCESS, "WaitForFences 2 failed");
                vkResetFences(dev, 1, &fence);
            }
        }

        /* Destroy window: subsequent acquire with finite timeout must never hang */
        DestroyWindow(hwnd);
        hwnd = NULL;
        ULONGLONG t0 = GetTickCount64();
        r = vkAcquireNextImageKHR(dev, sc, 150000000ull /* 150 ms */, VK_NULL_HANDLE, fence, &idx);
        ULONGLONG dt = GetTickCount64() - t0;
        CHECK(dt < 3000, "vkAcquireNextImageKHR after DestroyWindow hung (%llu ms, r=%d)", (unsigned long long)dt, r);
        CHECK(r == VK_SUCCESS || r == VK_SUBOPTIMAL_KHR || r == VK_TIMEOUT || r == VK_ERROR_SURFACE_LOST_KHR || r == VK_NOT_READY,
              "unexpected vkAcquireNextImageKHR after DestroyWindow: %d", r);

        if (vkDeviceWaitIdle) vkDeviceWaitIdle(dev);
        if (fence) vkDestroyFence(dev, fence, NULL);
        vkDestroySwapchainKHR(dev, sc, NULL);
    }

    vkDestroyDevice(dev, NULL);
    vkDestroySurfaceKHR(inst, surf, NULL);
    if (hwnd) DestroyWindow(hwnd);
    vkDestroyInstance(inst, NULL);
}

/* ---- 6. Concurrent vblank query/wait (DwmFlush / D3DKMTWaitForVerticalBlankEvent) & DPI-aware sizing ---- */
typedef struct {
    UINT hAdapter;
    UINT hDevice;
    UINT VidPnSourceId;
} D3DKMT_WAITFORVERTICALBLANKEVENT_T;

typedef struct {
    UINT hAdapter;
    UINT VidPnSourceId;
    BOOL InVerticalBlank;
    UINT ScanLine;
} D3DKMT_GETSCANLINE_T;

typedef struct {
    LUID AdapterLuid;
    UINT hAdapter;
} D3DKMT_OPENADAPTERFROMLUID_T;

typedef struct {
    UINT hAdapter;
} D3DKMT_CLOSEADAPTER_T;

static DWORD WINAPI vblank_worker(void *arg)
{
    HRESULT (WINAPI *pDwmFlush)(void) = (HRESULT (WINAPI *)(void))arg;
    for (int i = 0; i < 4; i++) {
        HRESULT hr = pDwmFlush();
        CHECK(SUCCEEDED(hr), "DwmFlush iter %d failed: 0x%08lx", i, (unsigned long)hr);
    }
    return 0;
}

static void test_vblank_and_dpi(void)
{
    /* Concurrent DwmFlush + D3DKMTWaitForVerticalBlankEvent / GetScanLine: no SIGFPE or hang */
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    if (dwm) {
        HRESULT (WINAPI *pDwmFlush)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(dwm, "DwmFlush");
        CHECK(pDwmFlush != NULL, "GetProcAddress(dwmapi, DwmFlush) failed");
        if (pDwmFlush) {
            HANDLE th[2];
            for (int i = 0; i < 2; i++) {
                th[i] = CreateThread(NULL, 0, vblank_worker, (void *)pDwmFlush, 0, NULL);
                CHECK(th[i] != NULL, "CreateThread vblank %d failed", i);
            }
            DWORD w = WaitForMultipleObjects(2, th, TRUE, 5000);
            CHECK(w == WAIT_OBJECT_0, "vblank DwmFlush threads hung/failed: %lu", (unsigned long)w);
            for (int i = 0; i < 2; i++) CloseHandle(th[i]);
        }
    }

    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (gdi) {
        LONG (WINAPI *pOpen)(D3DKMT_OPENADAPTERFROMLUID_T *) =
            (LONG (WINAPI *)(D3DKMT_OPENADAPTERFROMLUID_T *))GetProcAddress(gdi, "D3DKMTOpenAdapterFromLuid");
        LONG (WINAPI *pClose)(const D3DKMT_CLOSEADAPTER_T *) =
            (LONG (WINAPI *)(const D3DKMT_CLOSEADAPTER_T *))GetProcAddress(gdi, "D3DKMTCloseAdapter");
        LONG (WINAPI *pWait)(const D3DKMT_WAITFORVERTICALBLANKEVENT_T *) =
            (LONG (WINAPI *)(const D3DKMT_WAITFORVERTICALBLANKEVENT_T *))GetProcAddress(gdi, "D3DKMTWaitForVerticalBlankEvent");
        LONG (WINAPI *pScan)(D3DKMT_GETSCANLINE_T *) =
            (LONG (WINAPI *)(D3DKMT_GETSCANLINE_T *))GetProcAddress(gdi, "D3DKMTGetScanLine");
        if (pOpen && pClose && pWait && pScan) {
            D3DKMT_OPENADAPTERFROMLUID_T oa;
            memset(&oa, 0, sizeof oa);
            oa.AdapterLuid.LowPart = 1;
            if (pOpen(&oa) == 0 && oa.hAdapter) {
                D3DKMT_GETSCANLINE_T sl = { oa.hAdapter, 0, FALSE, 0 };
                CHECK(pScan(&sl) == 0, "D3DKMTGetScanLine failed");
                D3DKMT_WAITFORVERTICALBLANKEVENT_T we = { oa.hAdapter, 0, 0 };
                ULONGLONG t0 = GetTickCount64();
                CHECK(pWait(&we) == 0, "D3DKMTWaitForVerticalBlankEvent failed");
                CHECK(GetTickCount64() - t0 < 2000, "D3DKMTWaitForVerticalBlankEvent hung");
                D3DKMT_CLOSEADAPTER_T ca = { oa.hAdapter };
                pClose(&ca);
            }
        }
    }

    /* DPI-aware floating window creation & resize keeps exact requested client size */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (u32) {
        BOOL (WINAPI *pSetDpiCtx)(HANDLE) =
            (BOOL (WINAPI *)(HANDLE))GetProcAddress(u32, "SetProcessDpiAwarenessContext");
        if (pSetDpiCtx) {
            /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4 */
            pSetDpiCtx((HANDLE)(intptr_t)-4);
        }
    }
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = vk_wproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"hunt6_dpi_1438";
    RegisterClassW(&wc);

    RECT r = { 0, 0, 320, 240 };
    AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
    HWND h = CreateWindowW(L"hunt6_dpi_1438", L"dpi", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                           50, 50, r.right - r.left, r.bottom - r.top, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "DPI-aware CreateWindowW failed");
    if (h) {
        RECT cr = { 0 };
        CHECK(GetClientRect(h, &cr), "GetClientRect failed");
        CHECK(cr.right - cr.left == 320 && cr.bottom - cr.top == 240,
              "DPI-aware initial client rect expected 320x240, got %ldx%ld",
              (long)(cr.right - cr.left), (long)(cr.bottom - cr.top));

        RECT r2 = { 0, 0, 480, 300 };
        AdjustWindowRect(&r2, WS_OVERLAPPEDWINDOW, FALSE);
        CHECK(SetWindowPos(h, NULL, 0, 0, r2.right - r2.left, r2.bottom - r2.top, SWP_NOMOVE | SWP_NOZORDER),
              "SetWindowPos resize failed");
        CHECK(GetClientRect(h, &cr), "GetClientRect after resize failed");
        CHECK(cr.right - cr.left == 480 && cr.bottom - cr.top == 300,
              "DPI-aware resized client rect expected 480x300, got %ldx%ld",
              (long)(cr.right - cr.left), (long)(cr.bottom - cr.top));
        DestroyWindow(h);
    }
}

int main(void)
{
    InitializeCriticalSection(&g_log_cs);
    test_stdio_mt();
    test_crt_sleep();
    test_tz_env_mt();
    test_locale_getters_xmm();
    test_vk_acquire_safety();
    test_vblank_and_dpi();
    DeleteCriticalSection(&g_log_cs);

    if (g_fails) {
        printf("HUNT6_WSI_CRT_1438 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("HUNT6_WSI_CRT_1438 OK\n");
    return 0;
}
