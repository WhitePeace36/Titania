/* Wave 1283: Win11 26100 wininet + vulkan-1 WSI conformance fixes:
 *  1. FormatMessageA/W(FROM_HMODULE) and RtlFindMessage on wininet.dll / winhttp.dll (12000-range IDs;
 *     never exposed via FROM_SYSTEM).
 *  2. InternetGetCookieA/W ignores lpszCookieName (returns all cookies), while InternetGetCookieExA/W
 *     filters by lpszCookieName.
 *  3. Vulkan WSI: supportedCompositeAlpha == VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, surface format ordering
 *     [0] = B8G8R8A8_UNORM, [1] = B8G8R8A8_SRGB (full & truncated queries, KHR & 2KHR), and
 *     vkGetPhysicalDevicePresentRectanglesKHR returns HWND client rect (or 0x0 for destroyed/NULL HWND),
 *     never Mesa's 0xFFFFFFFF sentinel. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "vk_common.h"
#include <wininet.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { printf("FAIL(%d): ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *PFN_RtlFindMessage)(HMODULE, ULONG, ULONG, ULONG, const void **);

static void test_inet_format_message(void)
{
    HMODULE hWininet = LoadLibraryA("wininet.dll");
    HMODULE hWinhttp = LoadLibraryA("winhttp.dll");
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    CHECK(hWininet != NULL, "LoadLibraryA(wininet.dll)");
    CHECK(hWinhttp != NULL, "LoadLibraryA(winhttp.dll)");
    if (!hWininet || !hWinhttp) return;

    char bufa[512];
    WCHAR bufw[512];
    SetLastError(0);
    DWORD r = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM, NULL, ERROR_INTERNET_TIMEOUT,
                             MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), bufa, sizeof bufa, NULL);
    CHECK(r == 0, "FROM_SYSTEM for ERROR_INTERNET_TIMEOUT must fail, got %lu", r);

    static const DWORD ids[] = {
        ERROR_INTERNET_OUT_OF_HANDLES,
        ERROR_INTERNET_TIMEOUT,
        ERROR_INTERNET_INTERNAL_ERROR,
        ERROR_INTERNET_INVALID_URL,
        ERROR_INTERNET_UNRECOGNIZED_SCHEME,
        ERROR_INTERNET_NAME_NOT_RESOLVED,
        ERROR_INTERNET_INVALID_OPERATION,
        ERROR_INTERNET_OPERATION_CANCELLED,
        ERROR_INTERNET_ITEM_NOT_FOUND,
        ERROR_INTERNET_CANNOT_CONNECT,
        ERROR_INTERNET_CONNECTION_ABORTED,
        ERROR_INTERNET_SEC_CERT_DATE_INVALID,
        ERROR_INTERNET_SEC_CERT_CN_INVALID,
        ERROR_HTTP_HEADER_NOT_FOUND,
        12175, /* ERROR_INTERNET_DECODING_FAILED */
        12188, /* ERROR_INTERNET_SECURE_FAILURE_PROXY */
    };
    for (size_t i = 0; i < sizeof ids / sizeof *ids; i++) {
        bufa[0] = 0;
        r = FormatMessageA(FORMAT_MESSAGE_FROM_HMODULE, hWininet, ids[i],
                           MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), bufa, sizeof bufa, NULL);
        CHECK(r > 0 && bufa[0] != 0, "FormatMessageA(wininet, %lu) -> %lu gle=%lu", ids[i], r, GetLastError());
        bufw[0] = 0;
        r = FormatMessageW(FORMAT_MESSAGE_FROM_HMODULE, hWininet, ids[i],
                           MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), bufw, sizeof bufw / sizeof *bufw, NULL);
        CHECK(r > 0 && bufw[0] != 0, "FormatMessageW(wininet, %lu) -> %lu gle=%lu", ids[i], r, GetLastError());
    }

    static const DWORD http_ids[] = { 12002, 12150, 12172, 12188 };
    for (size_t i = 0; i < sizeof http_ids / sizeof *http_ids; i++) {
        bufa[0] = 0;
        r = FormatMessageA(FORMAT_MESSAGE_FROM_HMODULE, hWinhttp, http_ids[i],
                           MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), bufa, sizeof bufa, NULL);
        CHECK(r > 0 && bufa[0] != 0, "FormatMessageA(winhttp, %lu) -> %lu gle=%lu", http_ids[i], r, GetLastError());
    }

    SetLastError(0);
    r = FormatMessageA(FORMAT_MESSAGE_FROM_HMODULE, hWininet, 12999,
                       MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), bufa, sizeof bufa, NULL);
    CHECK(r == 0 && GetLastError() == ERROR_MR_MID_NOT_FOUND,
          "unknown id -> r=%lu gle=%lu", r, GetLastError());

    SetLastError(0);
    r = FormatMessageA(FORMAT_MESSAGE_FROM_HMODULE, hWininet, ERROR_INTERNET_TIMEOUT,
                       MAKELANGID(LANG_GERMAN, SUBLANG_GERMAN), bufa, sizeof bufa, NULL);
    CHECK(r == 0 && GetLastError() == ERROR_RESOURCE_LANG_NOT_FOUND,
          "non-English lang -> r=%lu gle=%lu", r, GetLastError());

    PFN_RtlFindMessage pRtlFindMessage = (PFN_RtlFindMessage)GetProcAddress(hNtdll, "RtlFindMessage");
    CHECK(pRtlFindMessage != NULL, "GetProcAddress(RtlFindMessage)");
    if (pRtlFindMessage) {
        const void *ent = NULL;
        NTSTATUS st = pRtlFindMessage(hWininet, 11 /* RT_MESSAGETABLE */, 0, ERROR_INTERNET_TIMEOUT, &ent);
        CHECK(st == 0 && ent != NULL, "RtlFindMessage(wininet, 12002) -> 0x%08lx ent=%p", st, ent);
        ent = NULL;
        st = pRtlFindMessage(hWinhttp, 11, 0, 12172, &ent);
        CHECK(st == 0 && ent != NULL, "RtlFindMessage(winhttp, 12172) -> 0x%08lx ent=%p", st, ent);
        ent = NULL;
        st = pRtlFindMessage(hWininet, 11, 0, 12999, &ent);
        CHECK(st == (NTSTATUS)0xC0000109L /* STATUS_MESSAGE_NOT_FOUND */, "RtlFindMessage unknown -> 0x%08lx", st);
    }
}

static void test_inet_cookies(void)
{
    const char *ua = "http://w1283.example/sub/path";
    const WCHAR *uw = L"http://w1283.example/sub/path";
    CHECK(InternetSetCookieA(ua, NULL, "A=1"), "set A=1");
    CHECK(InternetSetCookieA(ua, NULL, "B=2"), "set B=2");
    CHECK(InternetSetCookieA(ua, NULL, "C=3"), "set C=3");

    char bufa[256];
    DWORD len = sizeof bufa;
    CHECK(InternetGetCookieA(ua, NULL, bufa, &len), "GetCookieA NULL");
    DWORD all_len = len;
    CHECK(strstr(bufa, "A=1") && strstr(bufa, "B=2") && strstr(bufa, "C=3"), "all cookies '%s'", bufa);

    len = sizeof bufa;
    CHECK(InternetGetCookieA(ua, "A", bufa, &len) && len == all_len,
          "GetCookieA('A') ignores name: len=%lu want=%lu '%s'", len, all_len, bufa);
    len = sizeof bufa;
    CHECK(InternetGetCookieA(ua, "NO_SUCH", bufa, &len) && len == all_len,
          "GetCookieA('NO_SUCH') ignores name: len=%lu want=%lu '%s'", len, all_len, bufa);

    WCHAR bufw[256];
    len = sizeof bufw / sizeof *bufw;
    /* Win11 26100: InternetGetCookieW filters by lpszCookieName, unlike A (wave_1283:128) */
    CHECK(InternetGetCookieW(uw, L"A", bufw, &len) && len == 4 && !wcscmp(bufw, L"A=1"),
          "GetCookieW('A') filters by name: len=%lu", len);

    /* InternetGetCookieExA/W still filters by lpszCookieName */
    len = sizeof bufa;
    CHECK(InternetGetCookieExA(ua, "B", bufa, &len, 0, NULL) && !strcmp(bufa, "B=2") && len == 4,
          "GetCookieExA('B') -> '%s' len=%lu", bufa, len);
    len = sizeof bufa;
    SetLastError(0);
    CHECK(!InternetGetCookieExA(ua, "NO_SUCH", bufa, &len, 0, NULL) && GetLastError() == ERROR_NO_MORE_ITEMS && len == 0,
          "GetCookieExA('NO_SUCH') gle=%lu len=%lu", GetLastError(), len);

    len = sizeof bufw / sizeof *bufw;
    CHECK(InternetGetCookieExW(uw, L"C", bufw, &len, 0, NULL) && !wcscmp(bufw, L"C=3") && len == 4,
          "GetCookieExW('C') len=%lu", len);
    len = sizeof bufw / sizeof *bufw;
    SetLastError(0);
    CHECK(!InternetGetCookieExW(uw, L"NO_SUCH", bufw, &len, 0, NULL) && GetLastError() == ERROR_NO_MORE_ITEMS && len == 0,
          "GetCookieExW('NO_SUCH') gle=%lu len=%lu", GetLastError(), len);
}

static LRESULT CALLBACK wproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void test_vulkan_wsi(void)
{
    if (!vk_init()) {
        printf("vulkan skipped (no dll)\n");
        return;
    }
    LOAD(NULL, vkEnumerateInstanceExtensionProperties);
    LOAD(NULL, vkCreateInstance);
    if (!vkEnumerateInstanceExtensionProperties || !vkCreateInstance) return;

    uint32_t next = 0;
    if (vkEnumerateInstanceExtensionProperties(NULL, &next, NULL) != VK_SUCCESS || !next) {
        printf("vulkan skipped (no extensions)\n");
        return;
    }
    VkExtensionProperties *exts = (VkExtensionProperties *)calloc(next, sizeof *exts);
    vkEnumerateInstanceExtensionProperties(NULL, &next, exts);
    int has_surf = 0, has_win32 = 0, has_caps2 = 0;
    for (uint32_t i = 0; i < next; i++) {
        if (!strcmp(exts[i].extensionName, VK_KHR_SURFACE_EXTENSION_NAME)) has_surf = 1;
        if (!strcmp(exts[i].extensionName, VK_KHR_WIN32_SURFACE_EXTENSION_NAME)) has_win32 = 1;
        if (!strcmp(exts[i].extensionName, VK_KHR_GET_SURFACE_CAPABILITIES_2_EXTENSION_NAME)) has_caps2 = 1;
    }
    free(exts);
    if (!has_surf || !has_win32) {
        printf("vulkan skipped (no win32 surface ext)\n");
        return;
    }

    const char *inst_exts[3];
    uint32_t ninst_exts = 0;
    inst_exts[ninst_exts++] = VK_KHR_SURFACE_EXTENSION_NAME;
    inst_exts[ninst_exts++] = VK_KHR_WIN32_SURFACE_EXTENSION_NAME;
    if (has_caps2) inst_exts[ninst_exts++] = VK_KHR_GET_SURFACE_CAPABILITIES_2_EXTENSION_NAME;

    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "w1283", 1, "t", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, ninst_exts, inst_exts };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
        printf("vulkan skipped (vkCreateInstance failed)\n");
        return;
    }

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkEnumerateDeviceExtensionProperties);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkDestroyDevice);
    LOAD(inst, vkGetDeviceProcAddr);
    LOAD(inst, vkCreateWin32SurfaceKHR);
    LOAD(inst, vkDestroySurfaceKHR);
    LOAD(inst, vkGetPhysicalDeviceSurfaceSupportKHR);
    LOAD(inst, vkGetPhysicalDeviceSurfaceCapabilitiesKHR);
    LOAD(inst, vkGetPhysicalDeviceSurfaceFormatsKHR);
    LOAD(inst, vkGetPhysicalDeviceSurfaceCapabilities2KHR);
    LOAD(inst, vkGetPhysicalDeviceSurfaceFormats2KHR);

    uint32_t npd = 0;
    VkPhysicalDevice pds[16];
    if (vkEnumeratePhysicalDevices(inst, &npd, NULL) != VK_SUCCESS || !npd) {
        vkDestroyInstance(inst, NULL);
        printf("vulkan skipped (no physical device)\n");
        return;
    }
    if (npd > 16) npd = 16;
    vkEnumeratePhysicalDevices(inst, &npd, pds);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave1283VkCls";
    RegisterClassW(&wc);

    RECT rc = { 0, 0, 320, 240 };
    AdjustWindowRectEx(&rc, WS_OVERLAPPEDWINDOW, FALSE, 0);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"w1283", WS_OVERLAPPEDWINDOW,
                                10, 10, rc.right - rc.left, rc.bottom - rc.top,
                                NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");
    RECT crect = { 0 };
    GetClientRect(hwnd, &crect);
    CHECK(crect.right - crect.left == 320 && crect.bottom - crect.top == 240,
          "client rect %ldx%ld", crect.right - crect.left, crect.bottom - crect.top);

    VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, wc.hInstance, hwnd };
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    VkResult vr = vkCreateWin32SurfaceKHR(inst, &sci, NULL, &surf);
    CHECK(vr == VK_SUCCESS && surf != VK_NULL_HANDLE, "vkCreateWin32SurfaceKHR -> %d", vr);

    VkPhysicalDevice pd = VK_NULL_HANDLE;
    uint32_t qf = 0;
    for (uint32_t i = 0; i < npd && !pd; i++) {
        uint32_t ndext = 0;
        if (vkEnumerateDeviceExtensionProperties(pds[i], NULL, &ndext, NULL) != VK_SUCCESS || !ndext) continue;
        VkExtensionProperties *dexts = (VkExtensionProperties *)calloc(ndext, sizeof *dexts);
        vkEnumerateDeviceExtensionProperties(pds[i], NULL, &ndext, dexts);
        int has_swap = 0;
        for (uint32_t j = 0; j < ndext; j++)
            if (!strcmp(dexts[j].extensionName, VK_KHR_SWAPCHAIN_EXTENSION_NAME)) { has_swap = 1; break; }
        free(dexts);
        if (!has_swap) continue;
        uint32_t nq = 0;
        vkGetPhysicalDeviceQueueFamilyProperties(pds[i], &nq, NULL);
        for (uint32_t q = 0; q < nq; q++) {
            VkBool32 sup = VK_FALSE;
            if (vkGetPhysicalDeviceSurfaceSupportKHR(pds[i], q, surf, &sup) == VK_SUCCESS && sup) {
                pd = pds[i];
                qf = q;
                break;
            }
        }
    }
    if (!pd) {
        vkDestroySurfaceKHR(inst, surf, NULL);
        DestroyWindow(hwnd);
        vkDestroyInstance(inst, NULL);
        printf("vulkan skipped (no presentable device)\n");
        return;
    }

    /* 1. supportedCompositeAlpha == VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR (KHR & 2KHR) */
    VkSurfaceCapabilitiesKHR caps = { 0 };
    vr = vkGetPhysicalDeviceSurfaceCapabilitiesKHR(pd, surf, &caps);
    CHECK(vr == VK_SUCCESS, "SurfaceCapabilitiesKHR -> %d", vr);
    CHECK(caps.supportedCompositeAlpha == VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
          "supportedCompositeAlpha=0x%x want 0x1", caps.supportedCompositeAlpha);

    if (has_caps2 && vkGetPhysicalDeviceSurfaceCapabilities2KHR) {
        VkPhysicalDeviceSurfaceInfo2KHR sinfo = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SURFACE_INFO_2_KHR, NULL, surf };
        VkSurfaceCapabilities2KHR caps2 = { VK_STRUCTURE_TYPE_SURFACE_CAPABILITIES_2_KHR, NULL };
        vr = vkGetPhysicalDeviceSurfaceCapabilities2KHR(pd, &sinfo, &caps2);
        CHECK(vr == VK_SUCCESS, "SurfaceCapabilities2KHR -> %d", vr);
        CHECK(caps2.surfaceCapabilities.supportedCompositeAlpha == VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,
              "caps2 supportedCompositeAlpha=0x%x want 0x1", caps2.surfaceCapabilities.supportedCompositeAlpha);
    }

    /* 2. Surface formats ordering: [0]=B8G8R8A8_UNORM, [1]=B8G8R8A8_SRGB (full & truncated, KHR & 2KHR) */
    uint32_t nf = 0;
    vr = vkGetPhysicalDeviceSurfaceFormatsKHR(pd, surf, &nf, NULL);
    CHECK(vr == VK_SUCCESS && nf >= 1, "SurfaceFormatsKHR count -> %d nf=%u", vr, nf);
    VkSurfaceFormatKHR *fmts = (VkSurfaceFormatKHR *)calloc(nf ? nf : 1, sizeof *fmts);
    vr = vkGetPhysicalDeviceSurfaceFormatsKHR(pd, surf, &nf, fmts);
    CHECK(vr == VK_SUCCESS, "SurfaceFormatsKHR -> %d", vr);
    int has_unorm = 0, has_srgb = 0;
    for (uint32_t i = 0; i < nf; i++) {
        if (fmts[i].format == VK_FORMAT_B8G8R8A8_UNORM && fmts[i].colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR) has_unorm = 1;
        if (fmts[i].format == VK_FORMAT_B8G8R8A8_SRGB  && fmts[i].colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR) has_srgb = 1;
    }
    if (has_unorm)
        CHECK(fmts[0].format == VK_FORMAT_B8G8R8A8_UNORM && fmts[0].colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
              "formats[0]=0x%x cs=%d", fmts[0].format, fmts[0].colorSpace);
    if (has_unorm && has_srgb && nf >= 2) {
        CHECK(fmts[1].format == VK_FORMAT_B8G8R8A8_SRGB && fmts[1].colorSpace == VK_COLOR_SPACE_SRGB_NONLINEAR_KHR,
              "formats[1]=0x%x cs=%d", fmts[1].format, fmts[1].colorSpace);
        /* Truncated query with count=2 must also place UNORM at [0] and SRGB at [1] */
        VkSurfaceFormatKHR top2[2] = { { 0 } };
        uint32_t n2 = 2;
        vr = vkGetPhysicalDeviceSurfaceFormatsKHR(pd, surf, &n2, top2);
        CHECK((vr == VK_SUCCESS || vr == VK_INCOMPLETE) && n2 == 2, "truncated SurfaceFormatsKHR -> %d n=%u", vr, n2);
        CHECK(top2[0].format == VK_FORMAT_B8G8R8A8_UNORM && top2[1].format == VK_FORMAT_B8G8R8A8_SRGB,
              "truncated top2=[0x%x, 0x%x]", top2[0].format, top2[1].format);
    }
    free(fmts);

    if (has_caps2 && vkGetPhysicalDeviceSurfaceFormats2KHR) {
        VkPhysicalDeviceSurfaceInfo2KHR sinfo = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SURFACE_INFO_2_KHR, NULL, surf };
        uint32_t nf2 = 0;
        vr = vkGetPhysicalDeviceSurfaceFormats2KHR(pd, &sinfo, &nf2, NULL);
        CHECK(vr == VK_SUCCESS && nf2 >= 1, "SurfaceFormats2KHR count -> %d nf2=%u", vr, nf2);
        VkSurfaceFormat2KHR *fmts2 = (VkSurfaceFormat2KHR *)calloc(nf2 ? nf2 : 1, sizeof *fmts2);
        for (uint32_t i = 0; i < nf2; i++) fmts2[i].sType = VK_STRUCTURE_TYPE_SURFACE_FORMAT_2_KHR;
        vr = vkGetPhysicalDeviceSurfaceFormats2KHR(pd, &sinfo, &nf2, fmts2);
        CHECK(vr == VK_SUCCESS, "SurfaceFormats2KHR -> %d", vr);
        if (has_unorm)
            CHECK(fmts2[0].surfaceFormat.format == VK_FORMAT_B8G8R8A8_UNORM, "formats2[0]=0x%x", fmts2[0].surfaceFormat.format);
        if (has_unorm && has_srgb && nf2 >= 2) {
            CHECK(fmts2[1].surfaceFormat.format == VK_FORMAT_B8G8R8A8_SRGB, "formats2[1]=0x%x", fmts2[1].surfaceFormat.format);
            VkSurfaceFormat2KHR top2[2] = { { VK_STRUCTURE_TYPE_SURFACE_FORMAT_2_KHR, NULL }, { VK_STRUCTURE_TYPE_SURFACE_FORMAT_2_KHR, NULL } };
            uint32_t n2 = 2;
            vr = vkGetPhysicalDeviceSurfaceFormats2KHR(pd, &sinfo, &n2, top2);
            CHECK((vr == VK_SUCCESS || vr == VK_INCOMPLETE) && n2 == 2, "truncated SurfaceFormats2KHR -> %d n=%u", vr, n2);
            CHECK(top2[0].surfaceFormat.format == VK_FORMAT_B8G8R8A8_UNORM && top2[1].surfaceFormat.format == VK_FORMAT_B8G8R8A8_SRGB,
                  "truncated top2_2=[0x%x, 0x%x]", top2[0].surfaceFormat.format, top2[1].surfaceFormat.format);
        }
        free(fmts2);
    }

    /* 3. vkGetPhysicalDevicePresentRectanglesKHR: live HWND -> client rect, destroyed/NULL HWND -> 0x0 */
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qf, 1, &prio };
    const char *dev_exts[1] = { VK_KHR_SWAPCHAIN_EXTENSION_NAME };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, 1, dev_exts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    vr = vkCreateDevice(pd, &dci, NULL, &dev);
    CHECK(vr == VK_SUCCESS && dev != VK_NULL_HANDLE, "vkCreateDevice -> %d", vr);
    if (dev) {
        PFN_vkGetPhysicalDevicePresentRectanglesKHR pPresentRects =
            (PFN_vkGetPhysicalDevicePresentRectanglesKHR)vkGetDeviceProcAddr(dev, "vkGetPhysicalDevicePresentRectanglesKHR");
        if (!pPresentRects)
            pPresentRects = (PFN_vkGetPhysicalDevicePresentRectanglesKHR)gipa(inst, "vkGetPhysicalDevicePresentRectanglesKHR");
        CHECK(pPresentRects != NULL, "vkGetPhysicalDevicePresentRectanglesKHR proc");
        if (pPresentRects) {
            uint32_t rc_cnt = 0;
            vr = pPresentRects(pd, surf, &rc_cnt, NULL);
            CHECK(vr == VK_SUCCESS && rc_cnt == 1, "PresentRectangles count -> %d cnt=%u", vr, rc_cnt);
            VkRect2D rect = { { -9, -9 }, { 99, 99 } };
            vr = pPresentRects(pd, surf, &rc_cnt, &rect);
            CHECK(vr == VK_SUCCESS && rc_cnt == 1, "PresentRectangles live -> %d cnt=%u", vr, rc_cnt);
            CHECK(rect.offset.x == 0 && rect.offset.y == 0 && rect.extent.width == 320 && rect.extent.height == 240,
                  "PresentRectangles live=(%d,%d)-(%ux%u) want (0,0)-(320x240)",
                  rect.offset.x, rect.offset.y, rect.extent.width, rect.extent.height);

            /* Destroy HWND: rect must become 0x0 (never 0xFFFFFFFF) */
            DestroyWindow(hwnd);
            hwnd = NULL;
            rc_cnt = 1;
            rect.offset.x = -9; rect.offset.y = -9; rect.extent.width = 99; rect.extent.height = 99;
            vr = pPresentRects(pd, surf, &rc_cnt, &rect);
            if (vr == VK_SUCCESS) {
                CHECK(rect.offset.x == 0 && rect.offset.y == 0 && rect.extent.width == 0 && rect.extent.height == 0,
                      "PresentRectangles destroyed=(%d,%d)-(%ux%u) want (0,0)-(0x0)",
                      rect.offset.x, rect.offset.y, rect.extent.width, rect.extent.height);
            }

            /* NULL HWND surface */
            VkWin32SurfaceCreateInfoKHR nsci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, wc.hInstance, NULL };
            VkSurfaceKHR nsurf = VK_NULL_HANDLE;
            if (vkCreateWin32SurfaceKHR(inst, &nsci, NULL, &nsurf) == VK_SUCCESS && nsurf) {
                rc_cnt = 1;
                rect.extent.width = 99; rect.extent.height = 99;
                vr = pPresentRects(pd, nsurf, &rc_cnt, &rect);
                if (vr == VK_SUCCESS) {
                    CHECK(rect.offset.x == 0 && rect.offset.y == 0 && rect.extent.width == 0 && rect.extent.height == 0,
                          "PresentRectangles NULL=(%d,%d)-(%ux%u) want (0,0)-(0x0)",
                          rect.offset.x, rect.offset.y, rect.extent.width, rect.extent.height);
                }
                vkDestroySurfaceKHR(inst, nsurf, NULL);
            }
        }
        vkDestroyDevice(dev, NULL);
    }

    vkDestroySurfaceKHR(inst, surf, NULL);
    if (hwnd) DestroyWindow(hwnd);
    vkDestroyInstance(inst, NULL);
}

int main(void)
{
    test_inet_format_message();
    test_inet_cookies();
    test_vulkan_wsi();
    if (fails) {
        printf("WAVE_1283 FAIL (%d)\n", fails);
        return 1;
    }
    printf("WAVE_1283 OK\n");
    return 0;
}
