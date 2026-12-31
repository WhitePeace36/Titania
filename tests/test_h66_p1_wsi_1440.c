/*
 * Regression test for Hunt 66 Wayland WSI / Direct-Scanout / VRR Cadence fixes:
 *   - H66-WSI-01: Covered parent gdi_commit() emits zero parent attach/damage/pace/commit
 *     while an opaque fullscreen subsurface covers ww->surface, resumes cleanly on detach/
 *     non-opaque/shrink with full damage, and content_surface() clears ww->vk_stale on reuse.
 *   - H66-WSI-02: attach_background_buf() skips re-attach/damage when 1x1 SHM bg buffer is
 *     already released (busy == 0) and for unchanged GDI buffers; no-op tt_wl_set_app_size()
 *     emits zero parent attach/damage/commit while real resizes still commit.
 *   - H66-WSI-03: Releasing primary vk_surface while a sibling vk_extras swapchain is active
 *     immediately unmaps vk_surface, updates top_content() to the live extra, and migrates
 *     pointer lock/confinement from dead vk_surface to live ww->surface.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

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

int main(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "GetModuleHandleA(user32.dll) failed");
    pfn_TitaniaWlTestHints pHints = u32 ? (pfn_TitaniaWlTestHints)(void *)GetProcAddress(u32, "TitaniaWlTestHints") : NULL;
    CHECK(pHints != NULL, "TitaniaWlTestHints export missing");

    /* Real Win32 window exercise: GDI paint + repeated no-op SetWindowPos */
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h66_wsi_1440";
    RegisterClassW(&wc);
    HWND h = CreateWindowExW(0, wc.lpszClassName, L"h66_wsi", WS_POPUP | WS_VISIBLE,
                             0, 0, 640, 480, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW failed");
    if (h) {
        for (int i = 0; i < 4; i++)
            CHECK(SetWindowPos(h, NULL, 0, 0, 640, 480, SWP_NOZORDER | SWP_NOACTIVATE), "no-op SetWindowPos %d", i);
        HDC dc = GetDC(h);
        if (dc) {
            RECT r = { 0, 0, 640, 480 };
            FillRect(dc, &r, (HBRUSH)GetStockObject(BLACK_BRUSH));
            ReleaseDC(h, dc);
        }
        DestroyWindow(h);
    }

    if (pHints) {
        int bits = pHints(NULL, 0x68);
        CHECK(bits >= 0, "TitaniaWlTestHints(0x68) returned %d (need TITANIA_TEST_HOOKS=1)", bits);
        if (bits >= 0) {
            CHECK((bits & 0x001) != 0, "H66-WSI-01a: covered gdi_commit emitted parent attach/damage/pace/commit (bits=0x%x)", bits);
            CHECK((bits & 0x002) != 0, "H66-WSI-01b: post-release gdi_commit failed to detach vk_surface or flush full damage (bits=0x%x)", bits);
            CHECK((bits & 0x004) != 0, "H66-WSI-01c: content_surface sequential reuse failed to clear vk_stale (bits=0x%x)", bits);
            CHECK((bits & 0x008) != 0, "H66-WSI-01d: non-opaque flush or shrunk vk_w gdi_commit failed (bits=0x%x)", bits);
            CHECK((bits & 0x010) != 0, "H66-WSI-02a: attach_background_buf with bg->busy==0 emitted attach/damage/vp (bits=0x%x)", bits);
            CHECK((bits & 0x020) != 0, "H66-WSI-02b: bg viewport resize or unchanged GDI reuse emitted attach/damage (bits=0x%x)", bits);
            CHECK((bits & 0x040) != 0, "H66-WSI-02c: repeated no-op tt_wl_set_app_size emitted commit or real resize failed (bits=0x%x)", bits);
            CHECK((bits & 0x080) != 0, "H66-WSI-03a: primary vk_surface release with active extra failed to unmap/update top_content/migrate lock (bits=0x%x)", bits);
            CHECK((bits & 0x100) != 0, "H66-WSI-03b: confinement mis-targeted or covered gdi_commit not suppressed by active extra (bits=0x%x)", bits);
            CHECK((bits & 0x200) != 0, "H66-WSI-03c: releasing final extra failed to flush deferred GDI or preserve confinement (bits=0x%x)", bits);
            CHECK((bits & 0x400) != 0, "H66-WSI-03d: releasing opaque primary vk_surface under non-opaque vk_extra failed to flush deferred GDI (bits=0x%x)", bits);
            CHECK((bits & 0x800) != 0, "H66-WSI-03e: detaching already-released primary vk_surface undercounted local_presenters or left vk_stale (bits=0x%x)", bits);
        }
    }

    if (g_fails) {
        fprintf(stderr, "TEST_H66_P1_WSI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H66_P1_WSI_1440 OK\n");
    return 0;
}
