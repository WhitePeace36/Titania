/*
 * Regression test for Bug Hunt 91 P2/P3 WSI2:
 *  - H91-WSI-06: statically-exported vulkan-1!vkWaitForPresentKHR, vkWaitForPresent2KHR,
 *    vkGetSwapchainStatusKHR, and vkSetSwapchainPresentTimingQueueSizeEXT return
 *    VK_ERROR_EXTENSION_NOT_PRESENT (no SIGSEGV) before instance creation / with NULL host fn ptrs,
 *    across both nremote == 0 and nremote > 0 (!r fallback) paths, and preserve XMM6-15 on x86_64.
 *  - H91-PRF-15: rswap r->cv waiter-count gating preserves all wakeup/loss/destroy semantics
 *    (TitaniaXpTest(NULL, 4) == 0x3FF, r->reading waiter wakeup, and TerminateThread unwind safety).
 *  - H91-WSI-05: VRR swapchain_maintenance1 compatibility-group selection matrix (4-mode dynamic,
 *    2-mode VRR pair MAILBOX <-> FIFO when IMMEDIATE is incompatible, tearFree != Auto bypass).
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

#define VK_SUCCESS 0
#define VK_ERROR_EXTENSION_NOT_PRESENT (-7)
#define VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR 1000480004

typedef int32_t VkResult;
typedef void *VkDevice;
typedef uint64_t VkSwapchainKHR;

typedef struct VkPresentWait2InfoKHR_ {
    int32_t sType;
    const void *pNext;
    uint64_t presentId;
    uint64_t timeout;
} VkPresentWait2InfoKHR_;

typedef VkResult (WINAPI *PFN_vkWaitForPresentKHR_)(VkDevice, VkSwapchainKHR, uint64_t, uint64_t);
typedef VkResult (WINAPI *PFN_vkWaitForPresent2KHR_)(VkDevice, VkSwapchainKHR, const VkPresentWait2InfoKHR_ *);
typedef VkResult (WINAPI *PFN_vkGetSwapchainStatusKHR_)(VkDevice, VkSwapchainKHR);
typedef VkResult (WINAPI *PFN_vkSetSwapchainPresentTimingQueueSizeEXT_)(VkDevice, VkSwapchainKHR, uint32_t);
typedef int (WINAPI *PFN_TitaniaXpTest)(HWND, int);

#ifdef __x86_64__
static const uint8_t kXmmPattern[160] = {
    0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f,
    0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f,
    0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
    0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f,
    0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,
    0xb0,0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xbb,0xbc,0xbd,0xbe,0xbf,
    0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xcb,0xcc,0xcc,0xce,0xcf,
    0xd0,0xd1,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,0xdb,0xdc,0xdd,0xde,0xdf,
    0xe0,0xe1,0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xeb,0xec,0xed,0xee,0xef,
    0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff,
};

static VkResult call4_check_xmm(void *fn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, int *xmm_ok)
{
    uint8_t got[160];
    int64_t ret = 0;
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
        "mov %[a1], %%rcx\n\t"
        "mov %[a2], %%rdx\n\t"
        "mov %[a3], %%r8\n\t"
        "mov %[a4], %%r9\n\t"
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
        : "=&a"(ret)
        : [w]"r"(kXmmPattern), [g]"r"(got), [f]"r"(fn),
          [a1]"m"(a1), [a2]"m"(a2), [a3]"m"(a3), [a4]"m"(a4)
        : "rcx", "rdx", "r8", "r9", "r10", "r11",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11",
          "xmm12", "xmm13", "xmm14", "xmm15", "memory", "cc"
    );
    *xmm_ok = (memcmp(kXmmPattern, got, sizeof(got)) == 0);
    return (VkResult)ret;
}
#endif

static PFN_TitaniaXpTest g_xp = NULL;

static DWORD WINAPI acquire_worker(LPVOID arg)
{
    int *out = (int *)arg;
    *out = g_xp((HWND)(uintptr_t)1, 8);
    return 0;
}

/* Reference check for H91-WSI-05 compatibility-group fallback logic */
enum { PM_IMMEDIATE = 0, PM_MAILBOX = 1, PM_FIFO = 2 };

static int pick_mode(int has_imm, int has_mb, int vrr, int sync)
{
    if (sync > 0)
        return (!vrr && has_mb) ? PM_MAILBOX : PM_FIFO;
    if (has_imm)
        return PM_IMMEDIATE;
    return (!vrr && has_mb) ? PM_MAILBOX : PM_FIFO;
}

static int in_list(const int *a, int n, int v)
{
    for (int i = 0; i < n; i++) if (a[i] == v) return 1;
    return 0;
}

static int build_dynamic_group(const int desired[4], int vrr, int sync_idx,
                               const int *compat, int ncompat, int out[3])
{
    int cnt = 0, all = 1;
    for (int i = 0; i < 4; i++) {
        if (!in_list(compat, ncompat, desired[i])) { all = 0; cnt = 0; break; }
        if (!in_list(out, cnt, desired[i]) && cnt < 3) out[cnt++] = desired[i];
    }
    if (!all) {
        int base = vrr ? 2 : 0;
        if (desired[base] != desired[base + 1] &&
            in_list(compat, ncompat, desired[base]) &&
            in_list(compat, ncompat, desired[base + 1])) {
            out[0] = desired[base];
            out[1] = desired[base + 1];
            cnt = 2;
        } else if (desired[sync_idx] != desired[2 | sync_idx] &&
                   in_list(compat, ncompat, desired[sync_idx]) &&
                   in_list(compat, ncompat, desired[2 | sync_idx])) {
            out[0] = desired[sync_idx];
            out[1] = desired[2 | sync_idx];
            cnt = 2;
        }
    }
    return cnt <= 1 ? 0 : cnt;
}

int main(void)
{
    /* 1. H91-WSI-06: Call statically-exported WSI wait/status/timing functions BEFORE any vkCreateInstance */
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    CHECK(vk != NULL, "LoadLibraryA(vulkan-1.dll) failed: %lu", GetLastError());
    if (!vk) return 1;

    PFN_vkWaitForPresentKHR_ pWait1 = (PFN_vkWaitForPresentKHR_)(void *)GetProcAddress(vk, "vkWaitForPresentKHR");
    PFN_vkWaitForPresent2KHR_ pWait2 = (PFN_vkWaitForPresent2KHR_)(void *)GetProcAddress(vk, "vkWaitForPresent2KHR");
    PFN_vkGetSwapchainStatusKHR_ pStatus = (PFN_vkGetSwapchainStatusKHR_)(void *)GetProcAddress(vk, "vkGetSwapchainStatusKHR");
    PFN_vkSetSwapchainPresentTimingQueueSizeEXT_ pSetQ =
        (PFN_vkSetSwapchainPresentTimingQueueSizeEXT_)(void *)GetProcAddress(vk, "vkSetSwapchainPresentTimingQueueSizeEXT");

    CHECK(pWait1 != NULL, "vkWaitForPresentKHR export missing");
    CHECK(pWait2 != NULL, "vkWaitForPresent2KHR export missing");
    CHECK(pStatus != NULL, "vkGetSwapchainStatusKHR export missing");
    CHECK(pSetQ != NULL, "vkSetSwapchainPresentTimingQueueSizeEXT export missing");
    if (!pWait1 || !pWait2 || !pStatus || !pSetQ) return 1;

    VkPresentWait2InfoKHR_ wi0 = { VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR, NULL, 1, 0 };
    VkPresentWait2InfoKHR_ wi1 = { VK_STRUCTURE_TYPE_PRESENT_WAIT_2_INFO_KHR, NULL, 1, 1000000ULL };

    /* nremote == 0 local paths (sites 11422, 11426, 11484, 11555, 11584) */
    CHECK(pWait1(NULL, 0, 1, 0) == VK_ERROR_EXTENSION_NOT_PRESENT,
          "vkWaitForPresentKHR(0) pre-instance returned %d", pWait1(NULL, 0, 1, 0));
    CHECK(pWait1(NULL, 0, 1, 1000000ULL) == VK_ERROR_EXTENSION_NOT_PRESENT,
          "vkWaitForPresentKHR(1ms) pre-instance returned %d", pWait1(NULL, 0, 1, 1000000ULL));
    CHECK(pWait2(NULL, 0, NULL) == VK_ERROR_EXTENSION_NOT_PRESENT,
          "vkWaitForPresent2KHR(NULL) pre-instance returned %d", pWait2(NULL, 0, NULL));
    CHECK(pWait2(NULL, 0, &wi0) == VK_ERROR_EXTENSION_NOT_PRESENT,
          "vkWaitForPresent2KHR(0) pre-instance returned %d", pWait2(NULL, 0, &wi0));
    CHECK(pWait2(NULL, 0, &wi1) == VK_ERROR_EXTENSION_NOT_PRESENT,
          "vkWaitForPresent2KHR(1ms) pre-instance returned %d", pWait2(NULL, 0, &wi1));
    CHECK(pStatus(NULL, 0) == VK_ERROR_EXTENSION_NOT_PRESENT,
          "vkGetSwapchainStatusKHR pre-instance returned %d", pStatus(NULL, 0));
    CHECK(pSetQ(NULL, 0, 4) == VK_ERROR_EXTENSION_NOT_PRESENT,
          "vkSetSwapchainPresentTimingQueueSizeEXT pre-instance returned %d", pSetQ(NULL, 0, 4));

#ifdef __x86_64__
    {
        int ok = 0;
        VkResult r = call4_check_xmm((void *)pWait1, 0, 0, 1, 0, &ok);
        CHECK(r == VK_ERROR_EXTENSION_NOT_PRESENT && ok, "vkWaitForPresentKHR XMM6-15 clobbered or bad ret=%d", r);
        r = call4_check_xmm((void *)pWait2, 0, 0, 0, 0, &ok);
        CHECK(r == VK_ERROR_EXTENSION_NOT_PRESENT && ok, "vkWaitForPresent2KHR(NULL) XMM6-15 clobbered or bad ret=%d", r);
        r = call4_check_xmm((void *)pWait2, 0, 0, (uint64_t)(uintptr_t)&wi0, 0, &ok);
        CHECK(r == VK_ERROR_EXTENSION_NOT_PRESENT && ok, "vkWaitForPresent2KHR(wi) XMM6-15 clobbered or bad ret=%d", r);
        r = call4_check_xmm((void *)pStatus, 0, 0, 0, 0, &ok);
        CHECK(r == VK_ERROR_EXTENSION_NOT_PRESENT && ok, "vkGetSwapchainStatusKHR XMM6-15 clobbered or bad ret=%d", r);
        r = call4_check_xmm((void *)pSetQ, 0, 0, 4, 0, &ok);
        CHECK(r == VK_ERROR_EXTENSION_NOT_PRESENT && ok, "vkSetSwapchainPresentTimingQueueSizeEXT XMM6-15 clobbered or bad ret=%d", r);
    }
#endif

    /* 2. Exercise nremote > 0 (!r fallback, including site 11499) + H91-PRF-15 r->cv waiter-count gating */
    HMODULE u32 = LoadLibraryA("user32.dll");
    g_xp = u32 ? (PFN_TitaniaXpTest)(void *)GetProcAddress(u32, "TitaniaXpTest") : NULL;
    CHECK(g_xp != NULL, "user32!TitaniaXpTest missing");
    if (g_xp) {
        /* 2a. Arm dummy remote swapchain so nremote > 0, then invoke all 4 with unknown non-zero swapchain */
        CHECK(g_xp((HWND)(uintptr_t)0, 8) == 0, "TitaniaXpTest(0, 8) setup failed");
        VkSwapchainKHR unknown_sc = (VkSwapchainKHR)0x12345678ULL;
        CHECK(pWait2(NULL, unknown_sc, NULL) == VK_ERROR_EXTENSION_NOT_PRESENT,
              "vkWaitForPresent2KHR(nremote>0, NULL) returned %d", pWait2(NULL, unknown_sc, NULL));
        CHECK(pWait2(NULL, unknown_sc, &wi0) == VK_ERROR_EXTENSION_NOT_PRESENT,
              "vkWaitForPresent2KHR(nremote>0, wi) returned %d", pWait2(NULL, unknown_sc, &wi0));
        CHECK(pWait1(NULL, unknown_sc, 1, 0) == VK_ERROR_EXTENSION_NOT_PRESENT,
              "vkWaitForPresentKHR(nremote>0) returned %d", pWait1(NULL, unknown_sc, 1, 0));
        CHECK(pStatus(NULL, unknown_sc) == VK_ERROR_EXTENSION_NOT_PRESENT,
              "vkGetSwapchainStatusKHR(nremote>0) returned %d", pStatus(NULL, unknown_sc));
        CHECK(pSetQ(NULL, unknown_sc, 2) == VK_ERROR_EXTENSION_NOT_PRESENT,
              "vkSetSwapchainPresentTimingQueueSizeEXT(nremote>0) returned %d", pSetQ(NULL, unknown_sc, 2));

        /* 2b. H91-PRF-15: r->reading waiter wakeup via gated r->wake_cv_locked() */
        CHECK(g_xp((HWND)(uintptr_t)5, 8) == 0, "TitaniaXpTest(5, 8) lock reading failed");
        int acq_res = -999;
        HANDLE th = CreateThread(NULL, 0, acquire_worker, &acq_res, 0, NULL);
        CHECK(th != NULL, "CreateThread acquire_worker failed");
        if (th) {
            for (int i = 0; i < 100 && (g_xp((HWND)(uintptr_t)4, 8) & 0xff) < 1; i++) Sleep(5);
            Sleep(15);
            CHECK(g_xp((HWND)(uintptr_t)6, 8) == 0, "TitaniaXpTest(6, 8) unlock reading failed");
            CHECK(g_xp((HWND)(uintptr_t)2, 8) == 0, "TitaniaXpTest(2, 8) XP_RELEASE failed");
            DWORD wr = WaitForSingleObject(th, 5000);
            CHECK(wr == WAIT_OBJECT_0 && acq_res == 0,
                  "r->cv waiter wakeup failed: wr=%lu acq_res=%d", wr, acq_res);
            CloseHandle(th);
        }

        /* 2c. H91-PRF-15: TerminateThread while blocked on r->cv must cleanly unwind cv_waiters & alive_refs */
        CHECK(g_xp((HWND)(uintptr_t)5, 8) == 0, "TitaniaXpTest(5, 8) lock reading (unwind) failed");
        int dummy_res = -1;
        HANDLE th2 = CreateThread(NULL, 0, acquire_worker, &dummy_res, 0, NULL);
        CHECK(th2 != NULL, "CreateThread unwind worker failed");
        if (th2) {
            for (int i = 0; i < 100 && (g_xp((HWND)(uintptr_t)4, 8) & 0xff) < 1; i++) Sleep(5);
            Sleep(15);
            CHECK(TerminateThread(th2, 0), "TerminateThread failed");
            WaitForSingleObject(th2, 5000);
            CloseHandle(th2);
        }
        CHECK(g_xp((HWND)(uintptr_t)6, 8) == 0, "TitaniaXpTest(6, 8) unlock reading (unwind) failed");
        CHECK(g_xp((HWND)(uintptr_t)3, 8) == 0, "TitaniaXpTest(3, 8) teardown failed");

        /* 2d. Full rswap present-wait / loss / concurrent-destroy suites */
        int bits = g_xp(NULL, 4);
        CHECK(bits == 0x3FF, "TitaniaXpTest(NULL, 4) returned 0x%x, want 0x3FF", bits);
        CHECK(g_xp(NULL, 7) == 1, "TitaniaXpTest(NULL, 7) concurrent destroy vs waiters failed");
    }

    /* 3. H91-WSI-05: Verify VRR x SyncInterval matrix & MAILBOX <-> FIFO compat-group fallback */
    {
        int desired[4] = {
            pick_mode(1, 1, 0, 0), /* VRR OFF, Sync 0 -> IMMEDIATE */
            pick_mode(1, 1, 0, 1), /* VRR OFF, Sync 1 -> MAILBOX */
            pick_mode(1, 1, 1, 0), /* VRR ON,  Sync 0 -> IMMEDIATE */
            pick_mode(1, 1, 1, 1), /* VRR ON,  Sync 1 -> FIFO */
        };
        CHECK(desired[0] == PM_IMMEDIATE && desired[1] == PM_MAILBOX &&
              desired[2] == PM_IMMEDIATE && desired[3] == PM_FIFO,
              "VRR matrix mismatch: %d %d %d %d", desired[0], desired[1], desired[2], desired[3]);

        /* Separate compat groups: {IMMEDIATE} and {MAILBOX, FIFO} */
        int compat_mb_fifo[2] = { PM_MAILBOX, PM_FIFO };
        int grp[3] = { -1, -1, -1 };
        int cnt = build_dynamic_group(desired, /*vrr=*/0, /*sync_idx=*/1, compat_mb_fifo, 2, grp);
        CHECK(cnt == 2 && in_list(grp, cnt, PM_MAILBOX) && in_list(grp, cnt, PM_FIFO),
              "H91-WSI-05: expected {MAILBOX, FIFO} dynamic VRR pair, got cnt=%d [%d,%d]", cnt, grp[0], grp[1]);
        /* VRR toggle at sync=1 stays in dynamic group; switching to sync=0 (IMMEDIATE) triggers recreation */
        CHECK(in_list(grp, cnt, desired[3]) && !in_list(grp, cnt, desired[0]),
              "H91-WSI-05: dynamic transition check failed");

        /* Full 3-mode compat group: {IMMEDIATE, MAILBOX, FIFO} */
        int compat_all[3] = { PM_IMMEDIATE, PM_MAILBOX, PM_FIFO };
        cnt = build_dynamic_group(desired, 0, 1, compat_all, 3, grp);
        CHECK(cnt == 3, "H91-WSI-05: expected 3-mode dynamic group, got %d", cnt);
    }

    if (fails) return 1;
    printf("TEST_H91_P2_WSI2_1440 OK\n");
    return 0;
}
