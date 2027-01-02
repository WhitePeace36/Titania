/*
 * Regression test for Bug Hunt 91 P1/P2 VRR & Wayland WSI fixes (H91-WSI-01..04):
 *  - H91-WSI-01: DRM_CLIENT_CAP_ATOMIC + drmModeGetConnectorCurrent non-probing fallback
 *  - H91-WSI-02: vblank slot remove ordering, seqlock validation, cold DRM probe serialization
 *                and no slot resurrection/ABA under concurrent queries + forget/feedback
 *  - H91-WSI-03/04: top-level and WS_CHILD HWND VRR queries across normal, destroy/recreate,
 *                   reparent, and multi-threaded concurrent calls + XMM6-15 preservation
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
        0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,0x30,
        0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,0x40,
        0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x5b,0x5c,0x5d,0x5e,0x5f,0x50,
        0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,0x60,
        0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f,0x70,
        0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,0x80,
        0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f,0x90,
        0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,0xa0,
        0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf,0xb0,
        0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xcb,0xcc,0xcd,0xce,0xcf,0xc0,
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
#endif

typedef struct {
    PFN_titania_hwnd_vrr_active hwnd_vrr;
    PFN_titania_surface_vrr_active surf_vrr;
    HWND top;
    HWND child;
    HWND grandchild;
    volatile LONG *stop;
    volatile LONG bad_values;
    volatile LONG calls;
} storm_ctx;

static DWORD WINAPI vrr_reader_thread(void *arg)
{
    storm_ctx *c = (storm_ctx *)arg;
    LONG n = 0;
    while (!InterlockedCompareExchange((LONG *)c->stop, 0, 0)) {
        uint32_t r0 = c->hwnd_vrr(c->top);
        uint32_t r1 = c->hwnd_vrr(c->child);
        uint32_t r2 = c->hwnd_vrr(c->grandchild);
        uint32_t r3 = c->hwnd_vrr(NULL);
        uint32_t r4 = c->surf_vrr(0);
        if (r0 > 1u || r1 > 1u || r2 > 1u || r3 > 1u || r4 != 0u)
            InterlockedIncrement((LONG *)&c->bad_values);
        n += 5;
        if ((n & 0xFF) == 0) SwitchToThread();
    }
    InterlockedExchangeAdd((LONG *)&c->calls, n);
    return 0;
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
    CHECK(hwnd_vrr != NULL && surf_vrr != NULL, "VRR query entrypoints missing");
    if (!hwnd_vrr || !surf_vrr) return 1;

    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    PFN_TitaniaVblankTest vbl_test = dwm ? (PFN_TitaniaVblankTest)(void *)GetProcAddress(dwm, "TitaniaVblankTest") : NULL;
    CHECK(vbl_test != NULL, "dwmapi!TitaniaVblankTest missing (TITANIA_TEST_HOOKS=1 required)");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaH91Wsi1Cls";
    RegisterClassW(&wc);

    /* 1. Normal top-level, WS_CHILD, and nested grandchild WS_CHILD queries */
    HWND top = CreateWindowExW(0, L"TitaniaH91Wsi1Cls", L"h91-top",
                               WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               16, 16, 400, 300, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, L"TitaniaH91Wsi1Cls", L"h91-child",
                                 WS_CHILD | WS_VISIBLE,
                                 4, 4, 200, 150, top, NULL, wc.hInstance, NULL);
    HWND grand = CreateWindowExW(0, L"TitaniaH91Wsi1Cls", L"h91-grand",
                                 WS_CHILD | WS_VISIBLE,
                                 2, 2, 100, 80, child, NULL, wc.hInstance, NULL);
    CHECK(top && child && grand, "window hierarchy creation failed");

    uint32_t expected_seed = expect_drm_seed ? 1u : 0u;
    CHECK(hwnd_vrr(top) == expected_seed, "top initial VRR=%u expected %u", hwnd_vrr(top), expected_seed);
    CHECK(hwnd_vrr(child) == expected_seed, "child initial VRR=%u expected %u", hwnd_vrr(child), expected_seed);
    CHECK(hwnd_vrr(grand) == expected_seed, "grandchild initial VRR=%u expected %u", hwnd_vrr(grand), expected_seed);

    /* 2. Live VRR transitions observed consistently by top-level and WS_CHILD hierarchy */
    if (vbl_test) {
        LONGLONG fb_on[4] = { qpc_ns(), 0LL, 100LL, 1LL };
        CHECK(vbl_test(0, fb_on, NULL), "vbl_test VRR ON failed");
        CHECK(hwnd_vrr(top) == 1u && hwnd_vrr(child) == 1u && hwnd_vrr(grand) == 1u,
              "hierarchy did not see VRR ON (%u/%u/%u)", hwnd_vrr(top), hwnd_vrr(child), hwnd_vrr(grand));

        LONGLONG fb_off[4] = { qpc_ns(), 6944444LL, 101LL, 1LL };
        CHECK(vbl_test(0, fb_off, NULL), "vbl_test VRR OFF failed");
        CHECK(hwnd_vrr(top) == 0u && hwnd_vrr(child) == 0u && hwnd_vrr(grand) == 0u,
              "hierarchy did not see VRR OFF (%u/%u/%u)", hwnd_vrr(top), hwnd_vrr(child), hwnd_vrr(grand));
    }

    /* 3. Reparent WS_CHILD between top-level windows and destroy/recreate cycles */
    HWND top2 = CreateWindowExW(0, L"TitaniaH91Wsi1Cls", L"h91-top2",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                60, 60, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(top2 != NULL, "CreateWindowExW(top2) failed");
    SetParent(child, top2);
    if (vbl_test) {
        LONGLONG fb_on2[4] = { qpc_ns(), 0LL, 102LL, 1LL };
        CHECK(vbl_test(0, fb_on2, NULL), "vbl_test VRR ON #2 failed");
        CHECK(hwnd_vrr(top2) == 1u && hwnd_vrr(child) == 1u && hwnd_vrr(grand) == 1u,
              "reparented child did not observe VRR ON");
    }

    for (int i = 0; i < 8; i++) {
        HWND t = CreateWindowExW(0, L"TitaniaH91Wsi1Cls", L"h91-cycle-top",
                                 WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 20 + i * 4, 20 + i * 4, 240, 180, NULL, NULL, wc.hInstance, NULL);
        HWND c = CreateWindowExW(0, L"TitaniaH91Wsi1Cls", L"h91-cycle-child",
                                 WS_CHILD | WS_VISIBLE,
                                 0, 0, 120, 90, t, NULL, wc.hInstance, NULL);
        CHECK(t && c, "cycle %d create failed", i);
        uint32_t vt = hwnd_vrr(t), vc = hwnd_vrr(c);
        CHECK(vt <= 1u && vc == vt, "cycle %d mismatch vt=%u vc=%u", i, vt, vc);
        DestroyWindow(c);
        CHECK(hwnd_vrr(c) <= 1u, "destroyed child query returned invalid value");
        DestroyWindow(t);
        CHECK(hwnd_vrr(t) <= 1u, "destroyed top query returned invalid value");
    }

    /* 4. Concurrent multi-thread queries racing cold DRM re-probes (forget 0x80000) & feedback */
    volatile LONG stop_flag = 0;
    storm_ctx ctx = { hwnd_vrr, surf_vrr, top2, child, grand, &stop_flag, 0, 0 };
    HANDLE threads[4] = { 0 };
    for (int i = 0; i < 4; i++) {
        threads[i] = CreateThread(NULL, 0, vrr_reader_thread, &ctx, 0, NULL);
        CHECK(threads[i] != NULL, "CreateThread %d failed", i);
    }

    for (int iter = 0; iter < 40; iter++) {
        if (vbl_test) {
            if ((iter % 4) == 0) {
                vbl_test(0x80000, NULL, NULL);   /* reset vrr_fb_seen + vrr_drm_probed -> triggers concurrent cold probes */
            } else {
                LONGLONG fb[4] = { qpc_ns(), (iter & 1) ? 0LL : 6944444LL, 200LL + iter, 1LL };
                vbl_test(0, fb, NULL);
            }
        }
        HWND tmp_t = CreateWindowExW(0, L"TitaniaH91Wsi1Cls", L"h91-race",
                                     WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
        HWND tmp_c = tmp_t ? CreateWindowExW(0, L"TitaniaH91Wsi1Cls", L"h91-race-c",
                                             WS_CHILD | WS_VISIBLE, 0, 0, 50, 50, tmp_t, NULL, wc.hInstance, NULL) : NULL;
        if (tmp_c) {
            uint32_t vr = hwnd_vrr(tmp_c);
            CHECK(vr <= 1u, "race child query returned %u", vr);
            DestroyWindow(tmp_c);
        }
        if (tmp_t) DestroyWindow(tmp_t);
        Sleep(1);
    }

    InterlockedExchange((LONG *)&stop_flag, 1);
    for (int i = 0; i < 4; i++) {
        if (threads[i]) {
            WaitForSingleObject(threads[i], 5000);
            CloseHandle(threads[i]);
        }
    }
    CHECK(ctx.bad_values == 0, "concurrent VRR readers observed %ld invalid values", ctx.bad_values);
    CHECK(ctx.calls > 0, "concurrent VRR readers ran 0 calls");

    /* 5. Cold probe (post-forget) + hot path XMM6-15 preservation on x86_64 */
#ifdef __x86_64__
    if (vbl_test) {
        CHECK(vbl_test(0x80000, NULL, NULL), "forget before XMM cold-probe check failed");
        int xmm_ok = 0;
        uint32_t rc = call_hwnd_vrr_check_xmm(hwnd_vrr, child, &xmm_ok);
        CHECK(rc == expected_seed && xmm_ok, "XMM6-15 clobbered on cold probe (rc=%u ok=%d)", rc, xmm_ok);
        LONGLONG fb_on3[4] = { qpc_ns(), 0LL, 300LL, 1LL };
        CHECK(vbl_test(0, fb_on3, NULL), "vbl_test VRR ON #3 failed");
        uint32_t rh = call_hwnd_vrr_check_xmm(hwnd_vrr, grand, &xmm_ok);
        CHECK(rh == 1u && xmm_ok, "XMM6-15 clobbered on hot WS_CHILD query (rh=%u ok=%d)", rh, xmm_ok);
    }
#endif

    if (grand) DestroyWindow(grand);
    if (child) DestroyWindow(child);
    if (top2) DestroyWindow(top2);
    if (top) DestroyWindow(top);

    if (fails) {
        fprintf(stderr, "TEST_H91_P1_WSI1_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H91_P1_WSI1_1440 OK\n");
    return 0;
}
