/* Regression test for Bug Hunt 35 RawInput & Wayland/XWindow batch (w1440-h35-p1-rawinput-wl):
 * 1. H35-SC-08 (xwindow.cpp / xwindow.h): unbounded XE_SUBCLIENT storage (>64), O(1) nested_geometry, update & erase.
 * 2. H35-CIO-09 (wayland_foreign.cpp): atomic wl.pres_clock load + clock_gettime failure guard & errno preservation.
 * 3. user32_rawinput.cpp: lock-free reap_retired() fast-path on worker thread exit, GUI queue retire/reap, & RawInput sanity. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef int64_t (WINAPI *xembed_test_fn)(HWND, int, int, uint64_t *);
typedef int (WINAPI *test_queues_fn)(void);

static DWORD WINAPI worker_no_queue_proc(LPVOID arg)
{
    (void)arg;
    return 0;
}

static DWORD WINAPI worker_with_queue_proc(LPVOID arg)
{
    (void)arg;
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    return 0;
}

static void test_xwindow_unbounded_subs(xembed_test_fn xt, HWND hwnd)
{
    uint64_t out[4] = { 0, 0, 0, 0 };
    int64_t mask = xt(hwnd, -14, 100, out);
    CHECK(mask == 31, "xwindow H35-SC-08 (100 subs) mask=%lld (want 31)", (long long)mask);
    CHECK(out[0] == 100 && out[1] == 99 && out[2] == 0,
          "xwindow H35-SC-08 (100 subs) counts=(%llu,%llu,%llu)",
          (unsigned long long)out[0], (unsigned long long)out[1], (unsigned long long)out[2]);

    memset(out, 0, sizeof(out));
    mask = xt(hwnd, -14, 256, out);
    CHECK(mask == 31, "xwindow H35-SC-08 (256 subs) mask=%lld (want 31)", (long long)mask);
    CHECK(out[0] == 256 && out[1] == 255 && out[2] == 0,
          "xwindow H35-SC-08 (256 subs) counts=(%llu,%llu,%llu)",
          (unsigned long long)out[0], (unsigned long long)out[1], (unsigned long long)out[2]);
}

static void test_wayland_foreign_pres_clock(xembed_test_fn xt)
{
    uint64_t out[4] = { 0, 0, 0, 0 };
    int64_t bits = xt(NULL, -12, 7, out);
    CHECK(bits == 15, "wayland_foreign H35-CIO-09 pres_clock bits=%lld (want 15, raw_diff=%llu)",
          (long long)bits, (unsigned long long)out[0]);
}

static void test_rawinput_and_thread_exit(HWND hwnd, test_queues_fn tq)
{
    /* Ensure our main thread already has a queue before snapshotting live queue count. */
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    int q_base = tq ? tq() : -1;

    /* Worker threads without message queues hit the lock-free reap_retired() fast path. */
    HANDLE ths[16];
    for (int i = 0; i < 16; i++) {
        ths[i] = CreateThread(NULL, 0, worker_no_queue_proc, NULL, 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread worker_no_queue %d", i);
    }
    for (int i = 0; i < 16; i++) {
        if (ths[i]) {
            CHECK(WaitForSingleObject(ths[i], 5000) == WAIT_OBJECT_0, "join no_queue %d", i);
            CloseHandle(ths[i]);
        }
    }

    /* GUI threads create & retire message queues; retired queues must be reaped cleanly. */
    for (int i = 0; i < 16; i++) {
        ths[i] = CreateThread(NULL, 0, worker_with_queue_proc, NULL, 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread worker_with_queue %d", i);
    }
    for (int i = 0; i < 16; i++) {
        if (ths[i]) {
            CHECK(WaitForSingleObject(ths[i], 5000) == WAIT_OBJECT_0, "join with_queue %d", i);
            CloseHandle(ths[i]);
        }
    }
    /* One trailing thread exit ensures any queue still in-flight during a sibling exit is reaped. */
    HANDLE last = CreateThread(NULL, 0, worker_no_queue_proc, NULL, 0, NULL);
    if (last) { WaitForSingleObject(last, 5000); CloseHandle(last); }

    if (tq && q_base >= 0) {
        int q_after = tq();
        CHECK(q_after == q_base, "retired queue count leaked: base=%d after=%d", q_base, q_after);
    }

    /* Basic RawInput registration + WM_INPUT delivery + GetRawInputData sanity. */
    RAWINPUTDEVICE rid;
    rid.usUsagePage = 1;
    rid.usUsage = 2; /* mouse */
    rid.dwFlags = RIDEV_INPUTSINK;
    rid.hwndTarget = hwnd;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)) == TRUE, "RegisterRawInputDevices mouse");

    UINT nreg = 0;
    CHECK(GetRegisteredRawInputDevices(NULL, &nreg, sizeof(rid)) == 0 && nreg >= 1,
          "GetRegisteredRawInputDevices count=%u", nreg);

    INPUT inp[2];
    memset(inp, 0, sizeof(inp));
    inp[0].type = INPUT_MOUSE;
    inp[0].mi.dx = 5;
    inp[0].mi.dy = -3;
    inp[0].mi.dwFlags = MOUSEEVENTF_MOVE;
    inp[1].type = INPUT_MOUSE;
    inp[1].mi.dx = -2;
    inp[1].mi.dy = 4;
    inp[1].mi.dwFlags = MOUSEEVENTF_MOVE;
    CHECK(SendInput(2, inp, sizeof(INPUT)) == 2, "SendInput 2 mouse moves");

    int saw_raw = 0;
    LONG sum_x = 0, sum_y = 0;
    while (PeekMessageW(&msg, hwnd, WM_INPUT, WM_INPUT, PM_REMOVE)) {
        UINT sz = 0;
        CHECK(GetRawInputData((HRAWINPUT)msg.lParam, RID_INPUT, NULL, &sz, sizeof(RAWINPUTHEADER)) == 0 && sz >= sizeof(RAWINPUTHEADER),
              "GetRawInputData size query sz=%u", sz);
        RAWINPUT ri;
        memset(&ri, 0, sizeof(ri));
        UINT got = GetRawInputData((HRAWINPUT)msg.lParam, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER));
        CHECK(got != (UINT)-1 && ri.header.dwType == RIM_TYPEMOUSE, "GetRawInputData got=%u type=%u",
              got, (unsigned)ri.header.dwType);
        sum_x += ri.data.mouse.lLastX;
        sum_y += ri.data.mouse.lLastY;
        saw_raw++;
    }
    CHECK(saw_raw == 2 && sum_x == 3 && sum_y == 1,
          "WM_INPUT saw=%d sum=(%ld,%ld) want=(2,3,1)", saw_raw, (long)sum_x, (long)sum_y);

    rid.dwFlags = RIDEV_REMOVE;
    rid.hwndTarget = NULL;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof(rid)) == TRUE, "RegisterRawInputDevices remove");
}

int main(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H35P1RawInputWlWnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H35P1RawInputWlWnd", L"h35", WS_OVERLAPPEDWINDOW,
                                0, 0, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");

    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    xembed_test_fn xt = u32 ? (xembed_test_fn)(void *)GetProcAddress(u32, "TitaniaXembedTest") : NULL;
    test_queues_fn tq = u32 ? (test_queues_fn)(void *)GetProcAddress(u32, "TitaniaTestQueues") : NULL;
    CHECK(xt != NULL, "TitaniaXembedTest exported (TITANIA_TEST_HOOKS=1)");
    CHECK(tq != NULL, "TitaniaTestQueues exported (TITANIA_TEST_HOOKS=1)");

    if (hwnd && xt) {
        test_xwindow_unbounded_subs(xt, hwnd);
        test_wayland_foreign_pres_clock(xt);
        test_rawinput_and_thread_exit(hwnd, tq);
    }

    if (hwnd) DestroyWindow(hwnd);

    if (g_fails) {
        fprintf(stderr, "TEST_H35_P1_RAWINPUT_WL_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H35_P1_RAWINPUT_WL_1440 OK\n");
    return 0;
}
