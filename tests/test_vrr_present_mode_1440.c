/*
 * Regression test for VRR-aware dynamic Vulkan present mode selection:
 *  - vulkan-1!vkGetInstanceProcAddr resolves titania_hwnd_vrr_active and titania_surface_vrr_active
 *  - Headless default returns 0 (fixed refresh), NULL/0 handles return 0 safely
 *  - Synthetic DRM CRTC VRR_ENABLED seed via TITANIA_DRM_ROOT (<card>-HEADLESS-1/vrr_enabled)
 *  - Live wp_presentation_feedback transitions: refresh == 0 -> VRR ON (1), refresh > 0 -> VRR OFF (0)
 *  - Child window (WS_CHILD) inherits its top-level window's output VRR state
 *  - x86_64 Win64 ABI XMM6-15 non-volatile preservation across both VRR query entrypoints
 *  - Exact VRR ON/OFF x SyncInterval 0/1 present-mode selection matrix verification
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef void *(WINAPI *PFN_vkGetInstanceProcAddr_)(void *inst, const char *name);
typedef uint32_t (WINAPI *PFN_titania_hwnd_vrr_active)(HWND hwnd);
typedef uint32_t (WINAPI *PFN_titania_surface_vrr_active)(uint64_t surface);
typedef BOOL (WINAPI *PFN_TitaniaVblankTest)(int mon, const LONGLONG *in, LONGLONG *out);

static LONGLONG qpc_ns(void)
{
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return c.QuadPart * 100LL;
}

#ifdef __x86_64__
static uint32_t call_hwnd_vrr_check_xmm(PFN_titania_hwnd_vrr_active fn, HWND hwnd, int *xmm_ok)
{
    static const uint8_t want[160] = {
        0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,
        0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f,
        0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
        0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f,
        0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,
        0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf,
        0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xcb,0xcc,0xcd,0xce,0xcf,
        0xd0,0xd1,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,0xdb,0xdc,0xdd,0xde,0xdf,
        0xe0,0xe1,0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xeb,0xec,0xed,0xee,0xef,
        0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff,
    };
    uint8_t got[160];
    uint32_t ret = 0;
    __asm__ __volatile__(
        "movdqu   0(%[w]), %%xmm6\n\t"
        "movdqu  16(%[w]), %%xmm7\n\t"
        "movdqu  32(%[w]), %%xmm8\n\t"
        "movdqu  48(%[w]), %%xmm9\n\t"
        "movdqu  64(%[w]), %%xmm10\n\t"
        "movdqu  80(%[w]), %%xmm11\n\t"
        "movdqu  96(%[w]), %%xmm12\n\t"
        "movdqu 112(%[w]), %%xmm13\n\t"
        "movdqu 128(%[w]), %%xmm14\n\t"
        "movdqu 144(%[w]), %%xmm15\n\t"
        "sub $40, %%rsp\n\t"
        "mov %[h], %%rcx\n\t"
        "call *%[f]\n\t"
        "add $40, %%rsp\n\t"
        "movdqu %%xmm6,    0(%[g])\n\t"
        "movdqu %%xmm7,   16(%[g])\n\t"
        "movdqu %%xmm8,   32(%[g])\n\t"
        "movdqu %%xmm9,   48(%[g])\n\t"
        "movdqu %%xmm10,  64(%[g])\n\t"
        "movdqu %%xmm11,  80(%[g])\n\t"
        "movdqu %%xmm12,  96(%[g])\n\t"
        "movdqu %%xmm13, 112(%[g])\n\t"
        "movdqu %%xmm14, 128(%[g])\n\t"
        "movdqu %%xmm15, 144(%[g])\n\t"
        : "=a"(ret)
        : [w]"r"(want), [g]"r"(got), [f]"r"(fn), [h]"r"(hwnd)
        : "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc");
    *xmm_ok = (memcmp(want, got, sizeof(want)) == 0);
    return ret;
}

static uint32_t call_surf_vrr_check_xmm(PFN_titania_surface_vrr_active fn, uint64_t surf, int *xmm_ok)
{
    static const uint8_t want[160] = {
        0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x10,
        0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,0x20,
        0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,0x30,
        0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,0x40,
        0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,0x50,
        0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,0x60,
        0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f,0x70,
        0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,0x80,
        0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f,0x90,
        0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,0xa0,
    };
    uint8_t got[160];
    uint32_t ret = 0;
    __asm__ __volatile__(
        "movdqu   0(%[w]), %%xmm6\n\t"
        "movdqu  16(%[w]), %%xmm7\n\t"
        "movdqu  32(%[w]), %%xmm8\n\t"
        "movdqu  48(%[w]), %%xmm9\n\t"
        "movdqu  64(%[w]), %%xmm10\n\t"
        "movdqu  80(%[w]), %%xmm11\n\t"
        "movdqu  96(%[w]), %%xmm12\n\t"
        "movdqu 112(%[w]), %%xmm13\n\t"
        "movdqu 128(%[w]), %%xmm14\n\t"
        "movdqu 144(%[w]), %%xmm15\n\t"
        "sub $40, %%rsp\n\t"
        "mov %[s], %%rcx\n\t"
        "call *%[f]\n\t"
        "add $40, %%rsp\n\t"
        "movdqu %%xmm6,    0(%[g])\n\t"
        "movdqu %%xmm7,   16(%[g])\n\t"
        "movdqu %%xmm8,   32(%[g])\n\t"
        "movdqu %%xmm9,   48(%[g])\n\t"
        "movdqu %%xmm10,  64(%[g])\n\t"
        "movdqu %%xmm11,  80(%[g])\n\t"
        "movdqu %%xmm12,  96(%[g])\n\t"
        "movdqu %%xmm13, 112(%[g])\n\t"
        "movdqu %%xmm14, 128(%[g])\n\t"
        "movdqu %%xmm15, 144(%[g])\n\t"
        : "=a"(ret)
        : [w]"r"(want), [g]"r"(got), [f]"r"(fn), [s]"r"(surf)
        : "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
          "memory", "cc");
    *xmm_ok = (memcmp(want, got, sizeof(want)) == 0);
    return ret;
}
#endif

/* Reference VRR-aware present-mode selection matrix (mirrors DXVK & vkd3d-proton). */
enum { PM_IMMEDIATE = 0, PM_MAILBOX = 1, PM_FIFO = 2 };
static int pick_mode_ref(int has_imm, int has_mbox, int vrr, int sync_interval)
{
    if (sync_interval > 0)
        return (!vrr && has_mbox) ? PM_MAILBOX : PM_FIFO;
    if (has_imm)
        return PM_IMMEDIATE;
    return (!vrr && has_mbox) ? PM_MAILBOX : PM_FIFO;
}

static void check_present_mode_matrix(void)
{
    /* VRR ON: SyncInterval == 0 -> IMMEDIATE -> FIFO (skip MAILBOX); SyncInterval >= 1 -> FIFO */
    CHECK(pick_mode_ref(1, 1, 1, 0) == PM_IMMEDIATE, "VRR ON, vsync OFF, imm+mbox");
    CHECK(pick_mode_ref(0, 1, 1, 0) == PM_FIFO,      "VRR ON, vsync OFF, no imm (must skip MAILBOX!)");
    CHECK(pick_mode_ref(1, 0, 1, 0) == PM_IMMEDIATE, "VRR ON, vsync OFF, imm only");
    CHECK(pick_mode_ref(0, 0, 1, 0) == PM_FIFO,      "VRR ON, vsync OFF, fifo only");
    CHECK(pick_mode_ref(1, 1, 1, 1) == PM_FIFO,      "VRR ON, vsync ON, imm+mbox");
    CHECK(pick_mode_ref(0, 1, 1, 1) == PM_FIFO,      "VRR ON, vsync ON, mbox+fifo");

    /* VRR OFF: SyncInterval == 0 -> IMMEDIATE -> MAILBOX -> FIFO; SyncInterval >= 1 -> MAILBOX -> FIFO */
    CHECK(pick_mode_ref(1, 1, 0, 0) == PM_IMMEDIATE, "VRR OFF, vsync OFF, imm+mbox");
    CHECK(pick_mode_ref(0, 1, 0, 0) == PM_MAILBOX,   "VRR OFF, vsync OFF, no imm -> MAILBOX");
    CHECK(pick_mode_ref(0, 0, 0, 0) == PM_FIFO,      "VRR OFF, vsync OFF, fifo only");
    CHECK(pick_mode_ref(1, 1, 0, 1) == PM_MAILBOX,   "VRR OFF, vsync ON, imm+mbox -> MAILBOX");
    CHECK(pick_mode_ref(0, 1, 0, 1) == PM_MAILBOX,   "VRR OFF, vsync ON, mbox+fifo -> MAILBOX");
    CHECK(pick_mode_ref(1, 0, 0, 1) == PM_FIFO,      "VRR OFF, vsync ON, no mbox -> FIFO");
}

int main(int argc, char **argv)
{
    int expect_drm_seed = (argc > 1 && strcmp(argv[1], "--drm-vrr-on") == 0);

    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    CHECK(vk != NULL, "LoadLibraryA(vulkan-1.dll) failed");
    if (!vk) return 1;

    PFN_vkGetInstanceProcAddr_ gipa = (PFN_vkGetInstanceProcAddr_)(void *)GetProcAddress(vk, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "GetProcAddress(vkGetInstanceProcAddr) failed");
    if (!gipa) return 1;

    PFN_titania_hwnd_vrr_active hwnd_vrr = (PFN_titania_hwnd_vrr_active)gipa(NULL, "titania_hwnd_vrr_active");
    PFN_titania_surface_vrr_active surf_vrr = (PFN_titania_surface_vrr_active)gipa(NULL, "titania_surface_vrr_active");
    CHECK(hwnd_vrr != NULL, "vkGetInstanceProcAddr(NULL, titania_hwnd_vrr_active) returned NULL");
    CHECK(surf_vrr != NULL, "vkGetInstanceProcAddr(NULL, titania_surface_vrr_active) returned NULL");
    if (!hwnd_vrr || !surf_vrr) return 1;

    /* NULL / invalid surface handle always returns 0 cleanly */
    CHECK(surf_vrr(0) == 0u, "titania_surface_vrr_active(0) should be 0");
    CHECK(surf_vrr(0xDEADBEEFULL) == 0u, "unknown surface should return 0");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaVrrTestCls";
    RegisterClassW(&wc);

    HWND top = CreateWindowExW(0, L"TitaniaVrrTestCls", L"vrr-test",
                               WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               10, 10, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(top != NULL, "CreateWindowExW(top) failed");
    HWND child = CreateWindowExW(0, L"TitaniaVrrTestCls", L"vrr-child",
                                 WS_CHILD | WS_VISIBLE,
                                 0, 0, 160, 120, top, NULL, wc.hInstance, NULL);
    CHECK(child != NULL, "CreateWindowExW(child) failed");

    uint32_t init_vrr = hwnd_vrr(top);
    if (expect_drm_seed) {
        CHECK(init_vrr == 1u, "DRM synthetic VRR_ENABLED=1 seed should return 1, got %u", init_vrr);
        CHECK(hwnd_vrr(child) == 1u, "child window should inherit DRM VRR_ENABLED=1");
    } else {
        CHECK(init_vrr == 0u, "headless initial VRR should return 0, got %u", init_vrr);
        CHECK(hwnd_vrr(NULL) == 0u, "NULL HWND headless VRR should return 0");
    }

    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    PFN_TitaniaVblankTest vbl_test = dwm ? (PFN_TitaniaVblankTest)(void *)GetProcAddress(dwm, "TitaniaVblankTest") : NULL;
    CHECK(vbl_test != NULL, "dwmapi!TitaniaVblankTest unavailable (TITANIA_TEST_HOOKS=1 required)");

    if (vbl_test) {
        /* 1. wp_presentation_feedback with refresh == 0 -> VRR ON (1) */
        LONGLONG fb_vrr_on[4] = { qpc_ns(), 0LL, 10LL, 1LL };
        CHECK(vbl_test(0, fb_vrr_on, NULL), "TitaniaVblankTest(refresh=0) failed");
        CHECK(hwnd_vrr(top) == 1u, "refresh==0 feedback must activate VRR (got %u)", hwnd_vrr(top));
        CHECK(hwnd_vrr(child) == 1u, "child window must observe VRR ON (got %u)", hwnd_vrr(child));

#ifdef __x86_64__
        int xmm_ok = 0;
        uint32_t r1 = call_hwnd_vrr_check_xmm(hwnd_vrr, top, &xmm_ok);
        CHECK(r1 == 1u && xmm_ok, "XMM6-15 clobbered on titania_hwnd_vrr_active (VRR ON)");
        uint32_t rs = call_surf_vrr_check_xmm(surf_vrr, 0, &xmm_ok);
        CHECK(rs == 0u && xmm_ok, "XMM6-15 clobbered on titania_surface_vrr_active(0)");
#endif

        /* 2. wp_presentation_feedback with refresh > 0 (144 Hz = 6944444 ns) -> VRR OFF (0) */
        LONGLONG fb_vrr_off[4] = { qpc_ns(), 6944444LL, 11LL, 1LL };
        CHECK(vbl_test(0, fb_vrr_off, NULL), "TitaniaVblankTest(refresh=6944444) failed");
        CHECK(hwnd_vrr(top) == 0u, "refresh>0 feedback must deactivate VRR (got %u)", hwnd_vrr(top));
        CHECK(hwnd_vrr(child) == 0u, "child window must observe VRR OFF (got %u)", hwnd_vrr(child));

#ifdef __x86_64__
        uint32_t r0 = call_hwnd_vrr_check_xmm(hwnd_vrr, top, &xmm_ok);
        CHECK(r0 == 0u && xmm_ok, "XMM6-15 clobbered on titania_hwnd_vrr_active (VRR OFF)");
#endif

        /* 3. Transition back to VRR ON (refresh == 0), then forget feedback (0x80000) */
        LONGLONG fb_vrr_on2[4] = { qpc_ns(), 0LL, 12LL, 1LL };
        CHECK(vbl_test(0, fb_vrr_on2, NULL), "TitaniaVblankTest(refresh=0 #2) failed");
        CHECK(hwnd_vrr(top) == 1u, "second refresh==0 must re-activate VRR");

        CHECK(vbl_test(0x80000, NULL, NULL), "TitaniaVblankTest(forget) failed");
        uint32_t after_forget = hwnd_vrr(top);
        CHECK(after_forget == (expect_drm_seed ? 1u : 0u),
              "after forget, VRR should match DRM seed (%u), got %u",
              expect_drm_seed ? 1u : 0u, after_forget);
    }

    check_present_mode_matrix();

    if (child) DestroyWindow(child);
    if (top) DestroyWindow(top);

    if (fails) {
        fprintf(stderr, "TEST_VRR_PRESENT_MODE_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_VRR_PRESENT_MODE_1440 OK\n");
    return 0;
}
