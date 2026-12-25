/* Wave 970: Deep Audit #7 P1 Wayland / Vulkan WSI concurrency, deadlock & leak regression tests:
 *  1. Atomic tt_wl_vulkan_surface_release (concurrent DestroyWindow + vkDestroySurfaceKHR race).
 *  2. Local-only owner lookup in popup_positioner (never blocks on cross-process hbroker IPC under tt_wl_lock).
 *  3. Dedicated cb_queue for cross-thread Wayland callback proxies (sync / presentation / frame / activation). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vk_common.h"

static int fails;
#define EXPECT(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static LRESULT CALLBACK wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        RECT rc;
        GetClientRect(h, &rc);
        FillRect(dc, &rc, (HBRUSH)(COLOR_WINDOW + 1));
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void pump(void)
{
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

/* ---- Test 1: concurrent DestroyWindow vs vkDestroySurfaceKHR ---- */
struct vk_race_ctx {
    VkInstance inst;
    PFN_vkDestroySurfaceKHR destroy_surf;
    VkSurfaceKHR s1, s2;
    volatile LONG go;
    volatile LONG ready;
};

static DWORD WINAPI vk_destroy_worker(LPVOID arg)
{
    struct vk_race_ctx *ctx = (struct vk_race_ctx *)arg;
    InterlockedExchange(&ctx->ready, 1);
    while (!InterlockedCompareExchange(&ctx->go, 0, 0)) Sleep(0);
    if (ctx->s2) ctx->destroy_surf(ctx->inst, ctx->s2, NULL);
    if (ctx->s1) ctx->destroy_surf(ctx->inst, ctx->s1, NULL);
    return 0;
}

static void test_vk_surface_teardown_race(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    EXPECT(vk != NULL, "LoadLibraryA(vulkan-1.dll) gle=%lu", (unsigned long)GetLastError());
    if (!vk) {
        printf("wave_970: vulkan-1.dll unavailable, skipping Vulkan race subtest\n");
        return;
    }
    PFN_vkGetInstanceProcAddr p_gipa = (PFN_vkGetInstanceProcAddr)GetProcAddress(vk, "vkGetInstanceProcAddr");
    EXPECT(p_gipa != NULL, "GetProcAddress(vkGetInstanceProcAddr)");
    if (!p_gipa) { FreeLibrary(vk); return; }
    PFN_vkCreateInstance p_ci = (PFN_vkCreateInstance)p_gipa(NULL, "vkCreateInstance");
    EXPECT(p_ci != NULL, "vkGetInstanceProcAddr(vkCreateInstance)");
    if (!p_ci) { FreeLibrary(vk); return; }

    const char *exts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "wave_970", 1, "titania", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 2, exts };
    VkInstance inst = VK_NULL_HANDLE;
    if (p_ci(&ici, NULL, &inst) != VK_SUCCESS || !inst) {
        printf("wave_970: vkCreateInstance unavailable, skipping Vulkan race subtest\n");
        FreeLibrary(vk);
        return;
    }
    PFN_vkCreateWin32SurfaceKHR p_create = (PFN_vkCreateWin32SurfaceKHR)p_gipa(inst, "vkCreateWin32SurfaceKHR");
    PFN_vkDestroySurfaceKHR p_destroy = (PFN_vkDestroySurfaceKHR)p_gipa(inst, "vkDestroySurfaceKHR");
    PFN_vkDestroyInstance p_di = (PFN_vkDestroyInstance)p_gipa(inst, "vkDestroyInstance");
    EXPECT(p_create && p_destroy && p_di, "missing Vulkan surface entry points");
    if (!p_create || !p_destroy || !p_di) { FreeLibrary(vk); return; }

    HINSTANCE hinst = GetModuleHandleW(NULL);
    for (int iter = 0; iter < 32; iter++) {
        HWND h = CreateWindowExW(0, L"wave970_cls", L"vk_race", WS_OVERLAPPEDWINDOW,
                                 40, 40, 200, 160, NULL, NULL, hinst, NULL);
        EXPECT(h != NULL, "CreateWindowExW failed at iter %d", iter);
        if (!h) break;
        ShowWindow(h, SW_SHOW);
        pump();

        VkWin32SurfaceCreateInfoKHR sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR, NULL, 0, hinst, h };
        VkSurfaceKHR s1 = VK_NULL_HANDLE, s2 = VK_NULL_HANDLE;
        VkResult r1 = p_create(inst, &sci, NULL, &s1);
        VkResult r2 = p_create(inst, &sci, NULL, &s2);
        EXPECT(r1 == VK_SUCCESS && s1 != VK_NULL_HANDLE, "surface 1 create failed: %d", r1);
        EXPECT(r2 == VK_SUCCESS && s2 != VK_NULL_HANDLE, "surface 2 create failed: %d", r2);

        if (iter % 4 == 0) {
            /* Ordered: DestroyWindow first, then vkDestroySurfaceKHR */
            DestroyWindow(h);
            pump();
            if (s1) p_destroy(inst, s1, NULL);
            if (s2) p_destroy(inst, s2, NULL);
        } else if (iter % 4 == 1) {
            /* Ordered: vkDestroySurfaceKHR first, then DestroyWindow */
            if (s2) p_destroy(inst, s2, NULL);
            if (s1) p_destroy(inst, s1, NULL);
            DestroyWindow(h);
            pump();
        } else {
            /* Concurrent race: DestroyWindow vs vkDestroySurfaceKHR */
            struct vk_race_ctx ctx = { inst, p_destroy, s1, s2, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, vk_destroy_worker, &ctx, 0, NULL);
            EXPECT(th != NULL, "CreateThread failed");
            if (th) {
                while (!InterlockedCompareExchange(&ctx.ready, 0, 0)) Sleep(0);
                InterlockedExchange(&ctx.go, 1);
                DestroyWindow(h);
                EXPECT(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "vk_destroy_worker timed out");
                CloseHandle(th);
            } else {
                if (s2) p_destroy(inst, s2, NULL);
                if (s1) p_destroy(inst, s1, NULL);
                DestroyWindow(h);
            }
            pump();
        }
    }

    p_di(inst, NULL);
    FreeLibrary(vk);
}

/* ---- Test 2: popup positioning with local & bogus/foreign owner HWNDs ---- */
static void test_popup_owner_positioning(void)
{
    HINSTANCE hinst = GetModuleHandleW(NULL);
    HWND parent = CreateWindowExW(0, L"wave970_cls", L"popup_parent", WS_OVERLAPPEDWINDOW,
                                  80, 80, 400, 300, NULL, NULL, hinst, NULL);
    EXPECT(parent != NULL, "parent CreateWindowExW failed");
    if (!parent) return;
    HWND child = CreateWindowExW(0, L"wave970_cls", L"combo_box", WS_CHILD | WS_VISIBLE,
                                 20, 20, 120, 24, parent, NULL, hinst, NULL);
    EXPECT(child != NULL, "child CreateWindowExW failed");
    ShowWindow(parent, SW_SHOW);
    UpdateWindow(parent);
    pump();

    RECT cr = { 0, 0, 0, 0 };
    GetWindowRect(child, &cr);

    /* Drop-down popup owned by local child control right below it */
    DWORD t0 = GetTickCount();
    HWND pop = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"wave970_cls", L"",
                               WS_POPUP | WS_BORDER,
                               cr.left, cr.bottom, 120, 90, child, NULL, hinst, NULL);
    EXPECT(pop != NULL, "local-owner popup CreateWindowExW failed");
    if (pop) {
        ShowWindow(pop, SW_SHOWNOACTIVATE);
        pump();
        SetWindowPos(pop, NULL, cr.left + 2, cr.bottom + 1, 130, 100, SWP_NOZORDER | SWP_NOACTIVATE);
        pump();
        ShowWindow(pop, SW_HIDE);
        DestroyWindow(pop);
    }

    /* Popup whose owner is a non-local/bogus HWND (must never block on hbroker IPC under tt_wl_lock) */
    HWND bogus_owner = (HWND)(uintptr_t)0x00123450;
    HWND fpop = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"wave970_cls", L"",
                                WS_POPUP | WS_BORDER,
                                cr.left, cr.bottom, 100, 80, parent, NULL, hinst, NULL);
    EXPECT(fpop != NULL, "foreign-owner popup CreateWindowExW failed");
    if (fpop) {
        SetWindowLongPtrW(fpop, GWLP_HWNDPARENT, (LONG_PTR)bogus_owner);
        ShowWindow(fpop, SW_SHOWNOACTIVATE);
        pump();
        SetWindowPos(fpop, NULL, cr.left + 10, cr.bottom + 10, 110, 85, SWP_NOZORDER | SWP_NOACTIVATE);
        pump();
        DestroyWindow(fpop);
    }
    DWORD elapsed = GetTickCount() - t0;
    EXPECT(elapsed < 2000, "popup owner positioning took %lu ms (possible hbroker IPC stall)", (unsigned long)elapsed);

    DestroyWindow(child);
    DestroyWindow(parent);
    pump();
}

/* ---- Test 3: cross-thread Wayland callback proxy stress ---- */
struct cb_stress_ctx {
    HWND hwnd;
    volatile LONG stop;
};

static DWORD WINAPI cb_stress_worker(LPVOID arg)
{
    struct cb_stress_ctx *ctx = (struct cb_stress_ctx *)arg;
    for (int i = 0; i < 40 && !InterlockedCompareExchange(&ctx->stop, 0, 0); i++) {
        FlashWindow(ctx->hwnd, TRUE);
        if ((i & 3) == 0) {
            InvalidateRect(ctx->hwnd, NULL, FALSE);
            UpdateWindow(ctx->hwnd);
        }
        if ((i & 7) == 0 && OpenClipboard(ctx->hwnd)) {
            EmptyClipboard();
            HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 8);
            if (g) {
                char *p = (char *)GlobalLock(g);
                if (p) { memcpy(p, "w970", 5); GlobalUnlock(g); }
                if (!SetClipboardData(CF_TEXT, g)) GlobalFree(g);
            }
            CloseClipboard();
        }
        Sleep(1);
    }
    return 0;
}

static void test_cross_thread_callbacks(void)
{
    HINSTANCE hinst = GetModuleHandleW(NULL);
    HWND h = CreateWindowExW(0, L"wave970_cls", L"cb_stress", WS_OVERLAPPEDWINDOW,
                             60, 60, 260, 180, NULL, NULL, hinst, NULL);
    EXPECT(h != NULL, "cb_stress CreateWindowExW failed");
    if (!h) return;
    ShowWindow(h, SW_SHOW);
    UpdateWindow(h);
    pump();

    struct cb_stress_ctx ctx = { h, 0 };
    HANDLE th[2];
    for (int i = 0; i < 2; i++) {
        th[i] = CreateThread(NULL, 0, cb_stress_worker, &ctx, 0, NULL);
        EXPECT(th[i] != NULL, "cb_stress_worker %d failed", i);
    }

    for (int i = 0; i < 24; i++) {
        if ((i % 4) == 0) ShowWindow(h, SW_MAXIMIZE);
        else if ((i % 4) == 1) ShowWindow(h, SW_RESTORE);
        else if ((i % 4) == 2) ShowWindow(h, SW_HIDE);
        else ShowWindow(h, SW_SHOW);
        InvalidateRect(h, NULL, FALSE);
        UpdateWindow(h);
        pump();
        Sleep(2);
    }

    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 2; i++) {
        if (th[i]) {
            EXPECT(WaitForSingleObject(th[i], 5000) == WAIT_OBJECT_0, "cb_stress_worker %d timed out", i);
            CloseHandle(th[i]);
        }
    }
    DestroyWindow(h);
    pump();
}

int main(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"wave970_cls";
    RegisterClassW(&wc);

    test_vk_surface_teardown_race();
    test_popup_owner_positioning();
    test_cross_thread_callbacks();

    if (fails) {
        printf("WAVE_970 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_970 OK\n");
    return 0;
}
