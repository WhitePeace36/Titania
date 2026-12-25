/*
 * Regression tests for Tier 3 VA/Vulkan/User32 fixes:
 *   reparent: WS_CHILD window reparented to desktop (SetParent NULL / GetDesktopWindow)
 *             must report parent_shown() == true so ShowWindow(SW_HIDE/SW_SHOW) delivers
 *             WM_WINDOWPOSCHANGING/WM_WINDOWPOSCHANGED and unmaps any Wayland surface,
 *             while HWND_MESSAGE children stay message_only (parent_shown() == false).
 *   cold_va:  Cold XDG_RUNTIME_DIR startup + EnumDisplayDevicesA must probe Vulkan GPU
 *             names out-of-process (--vk-gpu-names), leaving zero libLLVM/libvulkan
 *             mappings in a non-GPU process and preserving 32-bit <2 GiB VA headroom.
 *   vk_pin:   Under TITANIA_PRELOAD_GPU=1 on i386, preloaded Vulkan ICDs stay pinned
 *             above 2 GiB across cold startup AND vkCreateInstance + vkDestroyInstance +
 *             VirtualAlloc + vkCreateInstance (no ICD unmap and re-dlopen below 2 GiB).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

static int g_wp_changing = 0;
static int g_wp_changed = 0;
static UINT g_last_changing_flags = 0;
static UINT g_last_changed_flags = 0;

static LRESULT CALLBACK reparent_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_WINDOWPOSCHANGING && lp) {
        g_wp_changing++;
        g_last_changing_flags = ((const WINDOWPOS *)lp)->flags;
    } else if (msg == WM_WINDOWPOSCHANGED && lp) {
        g_wp_changed++;
        g_last_changed_flags = ((const WINDOWPOS *)lp)->flags;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void pump_msgs(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static int test_reparent(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = reparent_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"FixT3ReparentCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW failed (%lu)", GetLastError());

    int (WINAPI *wl_shown)(HWND, int, int, DWORD *, RECT *, int) =
        (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaWlTestFrames");

    /* 1. Top-level window converted to WS_CHILD and reparented to NULL (desktop) */
    HWND t = CreateWindowExW(0, L"FixT3ReparentCls", L"reparent-test",
                             WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             20, 20, 160, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(t != NULL, "CreateWindowExW failed (%lu)", GetLastError());
    if (!t) return 1;

    SetWindowLongW(t, GWL_STYLE, WS_CHILD | WS_CLIPSIBLINGS | WS_VISIBLE);
    SetParent(t, NULL);
    pump_msgs();
    CHECK(IsWindowVisible(t) == TRUE, "desktop-reparented WS_CHILD should be visible");

    int s_before = wl_shown ? wl_shown(t, 0, 0, NULL, NULL, -1) : -2;

    g_wp_changing = g_wp_changed = 0;
    g_last_changing_flags = g_last_changed_flags = 0;
    ShowWindow(t, SW_HIDE);
    pump_msgs();
    CHECK(g_wp_changing > 0, "SW_HIDE on desktop WS_CHILD did not send WM_WINDOWPOSCHANGING");
    CHECK(g_wp_changed > 0, "SW_HIDE on desktop WS_CHILD did not send WM_WINDOWPOSCHANGED");
    CHECK((g_last_changed_flags & SWP_HIDEWINDOW) != 0,
          "SW_HIDE WM_WINDOWPOSCHANGED missing SWP_HIDEWINDOW (flags=0x%x)", g_last_changed_flags);
    CHECK((g_last_changed_flags & SWP_NOREDRAW) == 0,
          "SW_HIDE WM_WINDOWPOSCHANGED unexpectedly set SWP_NOREDRAW (flags=0x%x)", g_last_changed_flags);
    CHECK(IsWindowVisible(t) == FALSE, "window still visible after SW_HIDE");
    if (s_before == 1) {
        int s_after = wl_shown(t, 0, 0, NULL, NULL, -1);
        CHECK(s_after == 0, "Wayland surface still mapped after SW_HIDE (%d)", s_after);
    }

    /* 2. Show again after hiding */
    g_wp_changing = g_wp_changed = 0;
    g_last_changing_flags = g_last_changed_flags = 0;
    ShowWindow(t, SW_SHOW);
    pump_msgs();
    CHECK(g_wp_changed > 0, "SW_SHOW on desktop WS_CHILD did not send WM_WINDOWPOSCHANGED");
    CHECK((g_last_changed_flags & SWP_SHOWWINDOW) != 0,
          "SW_SHOW WM_WINDOWPOSCHANGED missing SWP_SHOWWINDOW (flags=0x%x)", g_last_changed_flags);
    CHECK((g_last_changed_flags & SWP_NOREDRAW) == 0,
          "SW_SHOW WM_WINDOWPOSCHANGED unexpectedly set SWP_NOREDRAW (flags=0x%x)", g_last_changed_flags);
    CHECK(IsWindowVisible(t) == TRUE, "window not visible after SW_SHOW");
    if (s_before == 1) {
        int s_shown = wl_shown(t, 0, 0, NULL, NULL, -1);
        CHECK(s_shown == 1, "Wayland surface not mapped after SW_SHOW (%d)", s_shown);
    }

    /* 3. Explicit GetDesktopWindow() parent + SW_HIDE */
    SetParent(t, GetDesktopWindow());
    pump_msgs();
    g_wp_changing = g_wp_changed = 0;
    g_last_changed_flags = 0;
    ShowWindow(t, SW_HIDE);
    pump_msgs();
    CHECK(g_wp_changed > 0 && (g_last_changed_flags & SWP_HIDEWINDOW) != 0,
          "SW_HIDE with GetDesktopWindow() parent failed (changed=%d flags=0x%x)",
          g_wp_changed, g_last_changed_flags);
    DestroyWindow(t);

    /* 4. Negative case: HWND_MESSAGE child must keep parent_shown() == false */
    HWND m = CreateWindowExW(0, L"FixT3ReparentCls", L"msg-child",
                             WS_CHILD, 0, 0, 10, 10, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(m != NULL, "CreateWindowExW(HWND_MESSAGE) failed (%lu)", GetLastError());
    if (m) {
        g_wp_changed = 0;
        g_last_changed_flags = 0;
        ShowWindow(m, SW_SHOW);
        CHECK(IsWindowVisible(m) == FALSE, "HWND_MESSAGE child must never be IsWindowVisible");
        CHECK(g_wp_changed == 0, "SW_SHOW on HWND_MESSAGE child should not send WM_WINDOWPOSCHANGED");
        g_wp_changed = 0;
        ShowWindow(m, SW_HIDE);
        CHECK(IsWindowVisible(m) == FALSE, "HWND_MESSAGE child visible after SW_HIDE");
        CHECK(g_wp_changed == 0, "SW_HIDE on HWND_MESSAGE child should not send WM_WINDOWPOSCHANGED");
        DestroyWindow(m);
    }

    printf(fails ? "TEST_FIX_T3_VA_VK_1440 REPARENT FAIL (%d)\n" : "TEST_FIX_T3_VA_VK_1440 REPARENT OK\n", fails);
    return fails != 0;
}

static void scan_maps(unsigned long long *low_so, unsigned long long *high_so, int *has_llvm, int *has_vk)
{
    *low_so = 0;
    *high_so = 0;
    *has_llvm = 0;
    *has_vk = 0;
    FILE *f = fopen("Z:\\proc\\self\\maps", "r");
    CHECK(f != NULL, "fopen Z:\\proc\\self\\maps failed");
    if (!f) return;
    char line[600];
    while (fgets(line, sizeof line, f)) {
        unsigned long long a = 0, b = 0;
        if (sscanf(line, "%llx-%llx", &a, &b) != 2 || !strstr(line, ".so") || !strchr(line, '/'))
            continue;
        if (strstr(line, "libLLVM")) (*has_llvm)++;
        if (strstr(line, "libvulkan")) (*has_vk)++;
        if (a < 0x7FFF0000ull) *low_so += (b - a);
        else *high_so += (b - a);
    }
    fclose(f);
}

static int test_cold_va(void)
{
    DISPLAY_DEVICEA dd;
    memset(&dd, 0, sizeof dd);
    dd.cb = sizeof dd;
    BOOL ok = EnumDisplayDevicesA(NULL, 0, &dd, 0);
    CHECK(ok != FALSE && dd.DeviceString[0] != '\0',
          "EnumDisplayDevicesA failed (ok=%d name='%s')", (int)ok, dd.DeviceString);

    unsigned long long low = 0, high = 0;
    int has_llvm = 0, has_vk = 0;
    scan_maps(&low, &high, &has_llvm, &has_vk);
    printf("cold_va: device='%s' low_so=%llu MiB high_so=%llu MiB llvm=%d vk=%d\n",
           dd.DeviceString, low >> 20, high >> 20, has_llvm, has_vk);

    CHECK(has_llvm == 0, "libLLVM mapped into non-GPU console process (%d maps)", has_llvm);
    CHECK(has_vk == 0, "libvulkan mapped into non-GPU console process (%d maps)", has_vk);
    if (sizeof(void *) == 4) {
        CHECK(low < (8u << 20), "i386 non-GPU console process has %llu MiB of .so below 2 GiB", low >> 20);
        void *big = VirtualAlloc(NULL, 64u << 20, MEM_RESERVE, PAGE_NOACCESS);
        CHECK(big != NULL && (uintptr_t)big < 0x80000000u,
              "i386 64 MiB reserve failed (p=%p gle=%lu)", big, GetLastError());
        if (big) VirtualFree(big, 0, MEM_RELEASE);
    }

    printf(fails ? "TEST_FIX_T3_VA_VK_1440 COLD_VA FAIL (%d)\n" : "TEST_FIX_T3_VA_VK_1440 COLD_VA OK\n", fails);
    return fails != 0;
}

static int test_vk_pin(void)
{
    DISPLAY_DEVICEA dd;
    memset(&dd, 0, sizeof dd);
    dd.cb = sizeof dd;
    EnumDisplayDevicesA(NULL, 0, &dd, 0);

    HMODULE v = LoadLibraryA("vulkan-1.dll");
    CHECK(v != NULL, "LoadLibraryA(vulkan-1.dll) failed (%lu)", GetLastError());
    if (!v) return 1;

    typedef int (WINAPI *ci_t)(const void *, const void *, void **);
    typedef void (WINAPI *di_t)(void *, const void *);
    typedef int (WINAPI *ep_t)(void *, unsigned *, void **);
    ci_t pCreate = (ci_t)GetProcAddress(v, "vkCreateInstance");
    di_t pDestroy = (di_t)GetProcAddress(v, "vkDestroyInstance");
    ep_t pEnum = (ep_t)GetProcAddress(v, "vkEnumeratePhysicalDevices");
    CHECK(pCreate && pDestroy && pEnum, "missing Vulkan entry points");
    if (!pCreate || !pDestroy || !pEnum) return 1;

    struct { int sType; const void *pNext; unsigned flags; const void *app; unsigned nl; const void *l; unsigned ne; const void *e; } ci;
    memset(&ci, 0, sizeof ci);
    ci.sType = 1;

    /* Probe cycle: create + enumerate + destroy (previously unmapped preloaded ICDs from >2 GiB) */
    void *inst1 = NULL;
    int r1 = pCreate(&ci, NULL, &inst1);
    if (r1 != 0 || !inst1) {
        printf("TEST_FIX_T3_VA_VK_1440 VK_PIN SKIP (vkCreateInstance=%d)\n", r1);
        return 0;
    }
    unsigned nd1 = 0;
    pEnum(inst1, &nd1, NULL);
    pDestroy(inst1, NULL);

    /* Trigger VM allocation so any freed high holes would get re-sealed PROT_NONE */
    void *probe_va = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (probe_va) VirtualFree(probe_va, 0, MEM_RELEASE);

    /* Second Vulkan instance: must reuse ICDs still pinned above 2 GiB */
    void *inst2 = NULL;
    int r2 = pCreate(&ci, NULL, &inst2);
    CHECK(r2 == 0 && inst2 != NULL, "second vkCreateInstance failed (%d)", r2);
    unsigned nd2 = 0;
    if (r2 == 0 && inst2) pEnum(inst2, &nd2, NULL);

    unsigned long long low = 0, high = 0;
    int has_llvm = 0, has_vk = 0;
    scan_maps(&low, &high, &has_llvm, &has_vk);
    printf("vk_pin: nd1=%u nd2=%u low_so=%llu MiB high_so=%llu MiB\n",
           nd1, nd2, low >> 20, high >> 20);

    CHECK(high > 0, "expected host Vulkan libs above 2 GiB");
    if (sizeof(void *) == 4) {
        CHECK(low < (16u << 20),
              "i386 Vulkan ICDs leaked %llu MiB below 2 GiB after probe vkDestroyInstance", low >> 20);
    }

    if (inst2) pDestroy(inst2, NULL);
    printf(fails ? "TEST_FIX_T3_VA_VK_1440 VK_PIN FAIL (%d)\n" : "TEST_FIX_T3_VA_VK_1440 VK_PIN OK\n", fails);
    return fails != 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "reparent")) return test_reparent();
    if (argc > 1 && !strcmp(argv[1], "cold_va")) return test_cold_va();
    if (argc > 1 && !strcmp(argv[1], "vk_pin")) return test_vk_pin();
    printf("usage: %s reparent|cold_va|vk_pin\n", argv[0]);
    return 2;
}
