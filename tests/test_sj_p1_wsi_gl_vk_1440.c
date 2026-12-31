/*
 * Regression test for Wayland/OpenGL/Vulkan WSI strafe-judder fixes:
 *   - SJ-WSI-02: OpenGL calls tt_wl_vulkan_set_opaque() on surface creation and
 *     tt_wl_vulkan_set_presented() on first swap so fullscreen OpenGL gets H66-WSI-02
 *     parent GDI commit suppression & direct scanout while preserving pre-present GDI paints.
 *   - SJ-WSI-03: OpenGL stops forcing eglSwapInterval(0) during VSync on wp_fifo_v1 hardware
 *     GPUs (falling back to 0 when unconfigured, paused/minimized, swrast, or interval != 1)
 *     and synchronizes wp_tearing_control_v1 (VSYNC during VSync, ASYNC only for interval 0 /
 *     late adaptive tear) without colliding with Vulkan WSI-owned tearing controls.
 *   - SJ-WSI-05: tt_wl_shown_state() and tt_wl_can_egl_vsync() are lock-free atomic reads
 *     that never contend on global tt_wl_lock().
 *   - SJ-WSI-06: vkGetSwapchainTimingPropertiesEXT (both special and host paths) does NOT
 *     overwrite refreshDuration == 0 with vb.period_ns when refreshInterval == 0 && !vb.anchored.
 *   - SJ-WSI-07: compute_placement() snaps native physical fullscreen resolutions 1:1 on
 *     fractional-scaled outputs (e.g. 1920x1080@115%, 2560x1440@145%) even when !proc_dpi_aware(),
 *     while keeping 4:3 aspect-fit letterboxing intact.
 *   - SJ-WSI-09: tt_wl_present_buffer() sets wl_surface_set_opaque_region + vk_opaque_state = 1
 *     for opaque cross-process dmabufs (suppressing parent GDI commits) and clears + flushes
 *     deferred GDI on alpha frames.
 *   - T-6 (vulkan.cpp): vk_boottime_minus_mono_raw_ns() rejects preempted >20us brackets and
 *     keeps the previous valid cached offset without poisoning cold cache.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <GL/gl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

typedef int (WINAPI *pfn_TitaniaWlTestHints)(HWND, int);

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
}

static void test_live_wayland_gl(pfn_TitaniaWlTestHints pHints)
{
    WNDCLASSW wc = { 0 };
    wc.style = CS_OWNDC;
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"sj_wsi_gl_live";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"sj_wsi_gl_live", WS_POPUP | WS_VISIBLE,
                             0, 0, 256, 256, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW(live GL) failed");
    if (!h) return;
    pump();

    HDC dc = GetDC(h);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int fmt = ChoosePixelFormat(dc, &pfd);
    CHECK(fmt > 0 && SetPixelFormat(dc, fmt, &pfd), "SetPixelFormat(live GL) failed");
    HGLRC rc = wglCreateContext(dc);
    CHECK(rc != NULL && wglMakeCurrent(dc, rc), "wglMakeCurrent(live GL) failed");

    /* Before first SwapBuffers: vk_opaque_state == 1 (bit 0) AND vk_presented == false (!bit 1) */
    int st_pre = pHints(h, 0x70);
    CHECK(st_pre >= 0 && (st_pre & 1) != 0 && (st_pre & 2) == 0,
          "SJ-WSI-02 live pre-swap state=0x%x (want bit0=1 opaque, bit1=0 !presented)", st_pre);

    glClearColor(0.1f, 0.4f, 0.8f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    CHECK(SwapBuffers(dc), "SwapBuffers(live GL) failed");
    pump();

    /* After first SwapBuffers: vk_opaque_state == 1 (bit 0) AND vk_presented == true (bit 1) */
    int st_post = pHints(h, 0x70);
    CHECK(st_post >= 0 && (st_post & 3) == 3,
          "SJ-WSI-02 live post-swap state=0x%x (want bit0=1 opaque, bit1=1 presented)", st_post);

    /* Child OpenGL window: opaque_state == 1 (bit 2) */
    HWND ch = CreateWindowExW(0, wc.lpszClassName, L"", WS_CHILD | WS_VISIBLE,
                              8, 8, 64, 64, h, NULL, wc.hInstance, NULL);
    CHECK(ch != NULL, "CreateWindowExW(child GL) failed");
    if (ch) {
        HDC cdc = GetDC(ch);
        int cfmt = ChoosePixelFormat(cdc, &pfd);
        CHECK(cfmt > 0 && SetPixelFormat(cdc, cfmt, &pfd), "SetPixelFormat(child GL) failed");
        HGLRC crc = wglCreateContext(cdc);
        CHECK(crc != NULL && wglMakeCurrent(cdc, crc), "wglMakeCurrent(child GL) failed");
        int st_ch = pHints(h, 0x70);
        CHECK(st_ch >= 0 && (st_ch & 4) != 0,
              "SJ-WSI-02 live child GL state=0x%x (want bit2=1 child opaque)", st_ch);
        wglMakeCurrent(NULL, NULL);
        wglDeleteContext(crc);
        ReleaseDC(ch, cdc);
        DestroyWindow(ch);
    }

    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(rc);
    ReleaseDC(h, dc);
    DestroyWindow(h);
}

int main(int argc, char **argv)
{
    int wayland_mode = (argc > 1 && strcmp(argv[1], "--wayland") == 0);
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "GetModuleHandleA(user32.dll) failed");
    pfn_TitaniaWlTestHints pHints = u32 ? (pfn_TitaniaWlTestHints)(void *)GetProcAddress(u32, "TitaniaWlTestHints") : NULL;
    CHECK(pHints != NULL, "TitaniaWlTestHints export missing");
    if (!pHints) return 1;

    if (wayland_mode) {
        test_live_wayland_gl(pHints);
        if (g_fails) {
            fprintf(stderr, "TEST_SJ_P1_WSI_GL_VK_WAYLAND_1440 FAILED (%d failures)\n", g_fails);
            return 1;
        }
        printf("TEST_SJ_P1_WSI_GL_VK_WAYLAND_1440 OK\n");
        return 0;
    }

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"sj_wsi_gl_vk_1440";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"sj_wsi_gl_vk", WS_POPUP | WS_VISIBLE,
                             0, 0, 256, 256, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW failed");
    HDC dc = h ? GetDC(h) : NULL;
    CHECK(dc != NULL, "GetDC failed");

    /* 1. Wayland WSI wire + concurrency + placement + foreign dmabuf checks (0x6D) */
    if (h) {
        int wl_bits = pHints(h, 0x6D);
        CHECK(wl_bits >= 0, "TitaniaWlTestHints(0x6D) returned %d (need TITANIA_TEST_HOOKS=1)", wl_bits);
        if (wl_bits >= 0) {
            CHECK((wl_bits & 0x001) != 0, "SJ-WSI-02/03a: GL content_surface VSYNC revert + pre/post-present GDI suppression failed (bits=0x%x)", wl_bits);
            CHECK((wl_bits & 0x002) != 0, "SJ-WSI-03b: tt_wl_content_set_tearing ASYNC<->VSYNC or wsi_surfaces guard failed (bits=0x%x)", wl_bits);
            CHECK((wl_bits & 0x004) != 0, "SJ-WSI-03c: tt_wl_can_egl_vsync fifo/shown/minimized/suspended gating failed (bits=0x%x)", wl_bits);
            CHECK((wl_bits & 0x008) != 0, "SJ-WSI-05: tt_wl_shown_state/can_egl_vsync blocked on held tt_wl_lock() (bits=0x%x)", wl_bits);
            CHECK((wl_bits & 0x010) != 0, "SJ-WSI-07: compute_placement fractional-scale 1:1 snap (!proc_dpi_aware) or 4:3 letterbox failed (bits=0x%x)", wl_bits);
            CHECK((wl_bits & 0x020) != 0, "SJ-WSI-02 detach: content_surface detach failed to reset opaque/presented or flush GDI (bits=0x%x)", wl_bits);
            CHECK((wl_bits & 0x040) != 0, "SJ-WSI-09: tt_wl_present_buffer opaque region / parent GDI suppression / alpha flush failed (bits=0x%x)", wl_bits);
        }
    }

    /* 2. OpenGL swap_buffers interval & fallback checks (0x6E) */
    if (dc) {
        int gl_bits = pHints((HWND)dc, 0x6E);
        CHECK(gl_bits >= 0, "TitaniaWlTestHints(0x6E) returned %d", gl_bits);
        if (gl_bits >= 0) {
            CHECK((gl_bits & 0x01) != 0, "SJ-WSI-03 GL: interval=1 did not select eglSwapInterval(1) without frame_pending (bits=0x%x)", gl_bits);
            CHECK((gl_bits & 0x02) != 0, "SJ-WSI-03 GL: steady-state interval=1 emitted redundant eglSwapInterval calls (bits=0x%x)", gl_bits);
            CHECK((gl_bits & 0x04) != 0, "SJ-WSI-03 GL: interval=0 did not switch to eglSwapInterval(0) (bits=0x%x)", gl_bits);
            CHECK((gl_bits & 0x08) != 0, "SJ-WSI-03 GL: switching back to interval=1 did not restore eglSwapInterval(1) (bits=0x%x)", gl_bits);
            CHECK((gl_bits & 0x10) != 0, "SJ-WSI-03 GL: paused/non-fifo did not fall back to eglSwapInterval(0) (bits=0x%x)", gl_bits);
            CHECK((gl_bits & 0x20) != 0, "SJ-WSI-03 GL: swrast did not fall back to eglSwapInterval(0) (bits=0x%x)", gl_bits);
            CHECK((gl_bits & 0x40) != 0, "SJ-WSI-03 GL: shown_st==1 unconfigured swap did not use eglSwapInterval(0) (bits=0x%x)", gl_bits);
        }
    }

    /* 3. Vulkan SJ-WSI-06 & T-6 checks (0x6F) */
    {
        int vk_bits = pHints(h, 0x6F);
        CHECK(vk_bits >= 0, "TitaniaWlTestHints(0x6F) returned %d", vk_bits);
        if (vk_bits >= 0) {
            CHECK((vk_bits & 0x01) != 0, "SJ-WSI-06a: 0/0 + !vb.anchored overwrote refreshDuration (VRR misclassification, bits=0x%x)", vk_bits);
            CHECK((vk_bits & 0x02) != 0, "SJ-WSI-06b: 0/UINT64_MAX + !vb.anchored failed to populate refreshDuration (bits=0x%x)", vk_bits);
            CHECK((vk_bits & 0x04) != 0, "SJ-WSI-06c: non-zero driver refreshDuration was clobbered (bits=0x%x)", vk_bits);
            CHECK((vk_bits & 0x08) != 0, "SJ-WSI-06d: 0/0 + vb.anchored failed to populate refreshDuration (bits=0x%x)", vk_bits);
            CHECK((vk_bits & 0x10) != 0, "T-6a: cold cache + preempted >20us bracket poisoned cache (bits=0x%x)", vk_bits);
            CHECK((vk_bits & 0x20) != 0, "T-6b: clean <=20us bracket failed to populate cache (bits=0x%x)", vk_bits);
            CHECK((vk_bits & 0x40) != 0, "T-6c: preempted >50us bracket overwrote previous valid cached offset (bits=0x%x)", vk_bits);
            CHECK((vk_bits & 0x80) != 0, "T-6d: clean bracket after rejected preemption failed to update cache (bits=0x%x)", vk_bits);
        }
    }

    if (dc) ReleaseDC(h, dc);
    if (h) DestroyWindow(h);

    if (g_fails) {
        fprintf(stderr, "TEST_SJ_P1_WSI_GL_VK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SJ_P1_WSI_GL_VK_1440 OK\n");
    return 0;
}
