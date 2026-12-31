/*
 * Regression tests for smooth-strafe judder Wayland/vblank/timer-bracket fixes:
 *  - SJ-INP-2 / SJ-SCHED-1: event_thread flush before prepare_read, no double cb_queue lock pair,
 *                           and single-lock batched repeat_fd dispatch via key_event_win.
 *  - SJ-SCHED-5: pres_rearm_due backoff (4 s when anchored & !tt_vblank_has_waiters, 250 ms when
 *                active, 50 ms when unanchored) + lock-free tt_wl_pres_rearm_now gating.
 *  - T-6: CLOCK_MONOTONIC_RAW offset cache max-span bracket rejection (> 50 us keeps previous
 *         valid offset and avoids poisoning cache on noisy first sample).
 *  - DECISIONS.md: Windows priority/MMCSS APIs stay record-only (zero host prio/slice mutation).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <avrt.h>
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

typedef DWORD (WINAPI *wl_hotplug_t)(int op, int x, int y);
typedef HRESULT (WINAPI *dwm_flush_t)(void);
typedef BOOL (WINAPI *vblank_test_t)(int, const LONGLONG *, LONGLONG *);

static int read_file_buf(const char *path, char *buf, size_t cap)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD total = 0, got = 0;
    while (total + 1 < cap && ReadFile(h, buf + total, (DWORD)(cap - 1 - total), &got, NULL) && got > 0)
        total += got;
    CloseHandle(h);
    buf[total] = '\0';
    return (int)total;
}

static int parse_sched_file(const char *path, long long *slice_out, int *prio_out)
{
    char buf[8192];
    int n = read_file_buf(path, buf, sizeof buf);
    if (n <= 0) return 0;
    int got_prio = 0, got_slice = 0;
    *slice_out = -1;
    *prio_out = -1;
    char *p = buf;
    while (*p) {
        char *eol = strchr(p, '\n');
        if (eol) *eol = '\0';
        if (strncmp(p, "prio", 4) == 0 && (p[4] == ' ' || p[4] == '\t' || p[4] == ':')) {
            char *c = strchr(p, ':');
            if (c) { *prio_out = atoi(c + 1); got_prio = 1; }
        } else if (strncmp(p, "se.slice", 8) == 0 && (p[8] == ' ' || p[8] == '\t' || p[8] == ':')) {
            char *c = strchr(p, ':');
            if (c) { *slice_out = _atoi64(c + 1); got_slice = 1; }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return got_prio ? (got_slice ? 2 : 1) : 0;
}

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

int main(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(u32 != NULL && dwm != NULL, "load user32/dwmapi failed");
    if (!u32 || !dwm) return 1;

    wl_hotplug_t pHotplug = (wl_hotplug_t)(void *)GetProcAddress(u32, "TitaniaWlTestHotplug");
    dwm_flush_t pFlush = (dwm_flush_t)(void *)GetProcAddress(dwm, "DwmFlush");
    vblank_test_t pVblank = (vblank_test_t)(void *)GetProcAddress(dwm, "TitaniaVblankTest");
    CHECK(pHotplug != NULL, "GetProcAddress(TitaniaWlTestHotplug)");
    CHECK(pFlush != NULL, "GetProcAddress(DwmFlush)");

    /* 1. Before any DwmFlush: tt_vblank_has_waiters() == false, T-6 bracket rejection,
     *    tt_wl_pres_rearm_now gating, and key_event_win batching. */
    if (pHotplug) {
        DWORD bits0 = pHotplug(90, 0, 0);
        CHECK(bits0 == 0x7Fu, "idle self-test bits=%#lx want 0x7f", (unsigned long)bits0);
    }

    /* 2. Create & pump a window, call DwmFlush(), then verify tt_vblank_has_waiters() == true
     *    and exercise tt_vblank_test_forget() -> tt_wl_pres_rearm_now(true). */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"sj_p0_sched_wl_1440";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"sj_p0_sched_wl_1440",
                             WS_OVERLAPPEDWINDOW, 0, 0, 160, 120,
                             NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW failed");
    if (h) {
        ShowWindow(h, SW_SHOW);
        UpdateWindow(h);
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (pFlush) {
        for (int i = 0; i < 3; i++) {
            HRESULT hr = pFlush();
            CHECK(hr == S_OK, "DwmFlush iter %d hr=%#lx", i, (unsigned long)hr);
        }
    }
    if (pHotplug) {
        DWORD bits1 = pHotplug(90, 1, 0);
        CHECK(bits1 == 0x7Fu, "active-waiter self-test bits=%#lx want 0x7f", (unsigned long)bits1);
    }
    if (pVblank) {
        LONGLONG out[6] = { 0 };
        pVblank(0 | 0x80000, NULL, NULL);
        if (pVblank(0, NULL, out)) {
            CHECK(out[0] >= 500000LL && out[0] <= 1000000000LL,
                  "vblank period out of range: %lld", (long long)out[0]);
        }
        if (pFlush) CHECK(pFlush() == S_OK, "DwmFlush after forget");
    }

    /* 3. DECISIONS.md guard: Windows priority/MMCSS APIs stay record-only (no host sched mutation). */
    long long base_slice = -1, after_slice = -1;
    int base_prio = -1, after_prio = -1;
    int base_st = parse_sched_file("Z:\\proc\\thread-self\\sched", &base_slice, &base_prio);
    if (base_st > 0) {
        int orig_tp = GetThreadPriority(GetCurrentThread());
        DWORD orig_pc = GetPriorityClass(GetCurrentProcess());
        DWORD task_idx = 0;
        CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL), "SetThreadPriority");
        CHECK(SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS), "SetPriorityClass");
        HANDLE av = AvSetMmThreadCharacteristicsW(L"Games", &task_idx);
        CHECK(av != NULL, "AvSetMmThreadCharacteristicsW");
        int after_st = parse_sched_file("Z:\\proc\\thread-self\\sched", &after_slice, &after_prio);
        CHECK(after_st == base_st && after_prio == base_prio && after_slice == base_slice,
              "host sched mutated: prio %d->%d slice %lld->%lld",
              base_prio, after_prio, base_slice, after_slice);
        if (av) AvRevertMmThreadCharacteristics(av);
        SetThreadPriority(GetCurrentThread(), orig_tp);
        SetPriorityClass(GetCurrentProcess(), orig_pc);
    }

    if (h) DestroyWindow(h);

    if (g_fail) {
        printf("TEST_SJ_P0_SCHED_WL_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_SJ_P0_SCHED_WL_1440 OK\n");
    return 0;
}
