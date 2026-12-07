/* Topic 504 regression tests: Real Wayland wp_presentation feedback for cross-process / embedded
 * Vulkan swapchains (rswap): vkWaitForPresentKHR / vkWaitForPresent2KHR + VK_EXT_present_timing.
 *
 * Tests BOTH x86-64 and i386:
 *  1. Presenter-side rswap unit suite (TitaniaXpTest(NULL, 6) == 0x7FF):
 *     - presentId == 0 immediate VK_SUCCESS
 *     - vkWaitForPresentKHR / vkWaitForPresent2KHR non-blocking & timed VK_TIMEOUT
 *     - Async XP_PRESENTED wake + completed_present_id monotonicity (out-of-order lower id ignored)
 *     - Discarded-frame wake (flags=0, point=0 -> vkWaitForPresent2KHR returns VK_SUCCESS, never hangs)
 *     - vkGetSwapchainTimingPropertiesEXT fallback refreshDuration > 0 + live refresh_ns update & counter bump
 *     - vkGetSwapchainTimeDomainPropertiesEXT QPC-only domain (no Linux CLOCK_MONOTONIC) + VK_INCOMPLETE
 *     - vkSetSwapchainPresentTimingQueueSizeEXT + vkGetPastPresentationTimingEXT: count query, VK_INCOMPLETE,
 *       targetTime matching, QPC timestamp conversion, discarded-frame 0-stage complete report, eviction & clear
 *     - Concurrent multi-thread vkWaitForPresentKHR + vkWaitForPresent2KHR + drain safety
 *     - Channel-loss wake (VK_ERROR_SURFACE_LOST_KHR on wait, VK_ERROR_OUT_OF_DATE_KHR on timing APIs)
 *  2. Existing TitaniaXpTest(NULL, 4) == 0x3FF regression check & invalid-op (-1) checks.
 *  3. Live cross-process owner wire test (TitaniaXpTest(owner_hwnd, 6) == 0x1):
 *     - Spawns a child process owning a Win32 window, connects a real xpresent channel to it,
 *       sends XP_PRESENT with XPP_FEEDBACK + present_id, verifies owner replies with both
 *       XP_RELEASE and XP_PRESENTED carrying the exact present_id.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)
#define CHECK_EQ(a, b) do { \
    unsigned long long _a = (unsigned long long)(a), _b = (unsigned long long)(b); \
    if (_a != _b) { \
        fprintf(stderr, "FAIL line %d: %s == 0x%llx, want 0x%llx\n", __LINE__, #a, _a, _b); \
        g_fail++; \
    } \
} while (0)

static LRESULT CALLBACK owner_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcA(h, m, w, l);
}

static int run_owner_child(const char *ev_ready_name, const char *ev_done_name)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = owner_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "rswap_owner_504";
    if (!RegisterClassA(&wc)) return 2;

    HWND hwnd = CreateWindowExA(0, wc.lpszClassName, "rswap_owner_504",
                                WS_OVERLAPPEDWINDOW, 0, 0, 320, 240,
                                NULL, NULL, wc.hInstance, NULL);
    if (!hwnd) return 3;

    printf("OWNER_HWND=%llu\n", (unsigned long long)(uintptr_t)hwnd);
    fflush(stdout);

    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_ready_name);
    if (ev_ready) { SetEvent(ev_ready); CloseHandle(ev_ready); }

    HANDLE ev_done = OpenEventA(SYNCHRONIZE, FALSE, ev_done_name);
    if (ev_done) {
        for (int i = 0; i < 200; i++) {
            MSG msg;
            while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageA(&msg);
            }
            if (WaitForSingleObject(ev_done, 50) == WAIT_OBJECT_0) break;
        }
        CloseHandle(ev_done);
    }
    DestroyWindow(hwnd);
    return 0;
}

static void test_cross_process_owner(int (WINAPI *xp)(HWND, int))
{
    char self[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, self, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA failed");
    if (!n || n >= MAX_PATH) return;

    DWORD pid = GetCurrentProcessId();
    char ev_ready_name[64], ev_done_name[64];
    snprintf(ev_ready_name, sizeof ev_ready_name, "rswap504-ready-%lu", (unsigned long)pid);
    snprintf(ev_done_name, sizeof ev_done_name, "rswap504-done-%lu", (unsigned long)pid);

    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_done = CreateEventA(NULL, TRUE, FALSE, ev_done_name);
    CHECK(ev_ready && ev_done, "CreateEventA failed");
    if (!ev_ready || !ev_done) return;

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    CHECK(CreatePipe(&rd, &wr, &sa, 0), "CreatePipe failed");
    if (!rd || !wr) { CloseHandle(ev_ready); CloseHandle(ev_done); return; }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    char cmd[MAX_PATH + 160];
    snprintf(cmd, sizeof cmd, "\"%s\" --owner %s %s", self, ev_ready_name, ev_done_name);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    BOOL ok = CreateProcessA(self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wr);
    CHECK(ok, "CreateProcessA(--owner) failed (err=%lu)", (unsigned long)GetLastError());
    if (ok) {
        DWORD w = WaitForSingleObject(ev_ready, 10000);
        CHECK_EQ(w, WAIT_OBJECT_0);
        char buf[256];
        memset(buf, 0, sizeof buf);
        DWORD got = 0;
        if (w == WAIT_OBJECT_0) ReadFile(rd, buf, sizeof buf - 1, &got, NULL);
        unsigned long long hv = 0;
        const char *p = strstr(buf, "OWNER_HWND=");
        if (p) hv = strtoull(p + 11, NULL, 10);
        CHECK(hv != 0, "failed to parse OWNER_HWND from child output: '%s'", buf);
        if (hv != 0) {
            HWND foreign = (HWND)(uintptr_t)hv;
            int wire = xp(foreign, 6);
            CHECK_EQ(wire, 1);
        }
        SetEvent(ev_done);
        CHECK_EQ(WaitForSingleObject(pi.hProcess, 10000), WAIT_OBJECT_0);
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK_EQ(ec, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(rd);
    CloseHandle(ev_ready);
    CloseHandle(ev_done);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "--owner"))
        return run_owner_child(argv[2], argv[3]);

    typedef int (WINAPI *xp_fn)(HWND, int);
    HMODULE u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "LoadLibraryA(user32.dll) failed");
    xp_fn xp = u32 ? (xp_fn)(void *)GetProcAddress(u32, "TitaniaXpTest") : NULL;
    CHECK(xp != NULL, "user32!TitaniaXpTest export missing");
    if (xp) {
        /* 1. New Topic 504 presenter-side rswap wait & timing suite */
        CHECK_EQ(xp(NULL, 6), 0x7FF);

        /* 2. Existing drain regression & invalid op checks */
        CHECK_EQ(xp(NULL, 4), 0x3FF);
        CHECK_EQ(xp(NULL, 9), -1);
        CHECK_EQ(xp(NULL, 5), -1);

        /* 3. Live cross-process owner-side XP_PRESENT(XPP_FEEDBACK) -> XP_PRESENTED wire check */
        test_cross_process_owner(xp);
    }

    if (g_fail) {
        fprintf(stderr, "VK_RSWAP_TIMING_504 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("VK_RSWAP_TIMING_504 OK\n");
    return 0;
}
