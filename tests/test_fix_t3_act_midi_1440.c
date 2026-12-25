/*
 * Regression tests for Post-Push-79 Tier 3 batch (fix-t3-act-midi):
 *   1. act (Tier 3 #5, src/user32_events.cpp):
 *      Concurrent wlfocus(win[1], TRUE) racing SetActiveWindow(win[0])/SetActiveWindow(win[1])
 *      must not clobber active_hwnd/focus_hwnd via non-atomic had==true -> set_active().
 *   2. midi (Tier 3 #13, src/winmm_midi.cpp):
 *      Active side-stick playback must not have zero-RMS silence gaps spliced into its
 *      first 32 vs next 96 frames by dump_track during continuous playback.
 *   3. devenum_oom (src/devenum.cpp):
 *      On i386 under VA exhaustion, SetupDiCreateDeviceInfoList must return INVALID_HANDLE_VALUE
 *      with ERROR_NOT_ENOUGH_MEMORY rather than aborting with std::bad_alloc.
 *   4. devenum_restart (src/devenum.cpp):
 *      After a CM_Register_Notification callback exits via ExitThread(0), the watcher must clean up
 *      and restart on subsequent CM_Register_Notification so later device events still fire.
 *   5. frame_trace_retry (Tier 3 #15, src/frame_trace.cpp):
 *      Verified via run_tests.sh with TITANIA_FRAME_TEST=fail_start + frame_trace_check.sh driver.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

/* =========================================================================
 * 1. act: concurrent wlfocus(win[1], TRUE) vs SetActiveWindow race (Tier 3 #5)
 * ========================================================================= */
static BOOL (WINAPI *p_wlfocus)(HWND, BOOL);
static volatile LONG g_act_stop = 0;

static LRESULT CALLBACK act_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(h, m, wp, lp);
}

static void pump_msgs(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
}

static DWORD WINAPI act_race_thread(void *p)
{
    HWND h = (HWND)p;
    while (!InterlockedCompareExchange(&g_act_stop, 0, 0)) {
        p_wlfocus(h, TRUE);
        SwitchToThread();
    }
    return 0;
}

static void test_act(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    p_wlfocus = (BOOL (WINAPI *)(HWND, BOOL))(void *)GetProcAddress(u32, "TitaniaWlTestFocus");
    CHECK(p_wlfocus != NULL, "TitaniaWlTestFocus missing (run with TITANIA_TEST_HOOKS=1)");
    if (!p_wlfocus) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = act_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"fix_t3_act_1440";
    RegisterClassW(&wc);

    HWND w0 = CreateWindowExW(0, L"fix_t3_act_1440", L"w0", WS_POPUP, 0, 0, 80, 80, NULL, NULL, wc.hInstance, NULL);
    HWND w1 = CreateWindowExW(0, L"fix_t3_act_1440", L"w1", WS_POPUP, 100, 0, 80, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(w0 && w1, "create windows");
    if (!w0 || !w1) return;

    ShowWindow(w0, SW_SHOW);
    pump_msgs();
    ShowWindow(w1, SW_SHOW);
    pump_msgs();
    CHECK(GetForegroundWindow() == w1 && GetFocus() == w1, "initial focus on w1");

    InterlockedExchange(&g_act_stop, 0);
    HANDLE rth = CreateThread(NULL, 0, act_race_thread, w1, 0, NULL);
    CHECK(rth != NULL, "race thread");
    int clobbered = 0;
    for (int i = 0; i < 600; i++) {
        SetActiveWindow(w0);
        SetActiveWindow(w1);
        pump_msgs();
        if (GetForegroundWindow() != w1 || GetFocus() != w1) clobbered++;
    }
    InterlockedExchange(&g_act_stop, 1);
    if (rth) {
        WaitForSingleObject(rth, 5000);
        CloseHandle(rth);
    }
    SetActiveWindow(w1);
    pump_msgs();
    CHECK(clobbered == 0, "concurrent wlfocus(had==true) clobbered focus/active %d/600 times", clobbered);
    CHECK(GetForegroundWindow() == w1 && GetFocus() == w1, "post-race focus lost");

    DestroyWindow(w1);
    DestroyWindow(w0);
}

/* =========================================================================
 * 2. midi: side-stick attack gain continuity (Tier 3 #13)
 * ========================================================================= */
static void test_midi(void)
{
    char dump_path[MAX_PATH] = "";
    DWORD env_n = GetEnvironmentVariableA("TITANIA_MIDI_DUMP", dump_path, sizeof dump_path);
    CHECK(env_n > 0 && env_n < sizeof dump_path, "TITANIA_MIDI_DUMP must be set");
    if (env_n == 0 || env_n >= sizeof dump_path) return;

    HMIDIOUT h = NULL;
    CHECK(midiOutOpen(&h, 0, 0, 0, 0) == MMSYSERR_NOERROR && h != NULL, "midiOutOpen");
    if (!h) return;
    Sleep(80);
    for (int i = 0; i < 4; i++) {
        midiOutShortMsg(h, 0x7F2599); /* side stick */
        Sleep(400);
    }
    midiOutClose(h);

    HANDLE f = CreateFileA(dump_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "open midi dump");
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD sz = GetFileSize(f, NULL), got = 0;
    BYTE *buf = (BYTE *)malloc(sz > 44 ? sz : 44);
    CHECK(buf != NULL && sz > 44 && ReadFile(f, buf, sz, &got, NULL) && got == sz, "read midi dump (%lu bytes)", (unsigned long)sz);
    CloseHandle(f);
    if (!buf || got <= 44) { free(buf); return; }

    DWORD rate = 0;
    memcpy(&rate, buf + 24, 4);
    float *pcm = (float *)(buf + 44);
    int frames = (int)((got - 44) / 8);
    int hits = 0, bad = 0, from = 0, B = 32, W = (int)(rate / 1000);
    while (hits < 4) {
        int on = -1;
        for (int i = from; i < frames; i++) {
            if (pcm[2 * i] != 0.0f) { on = i; break; }
        }
        if (on < 0 || on + B + 2 * W > frames) break;
        double a = 0.0, b = 0.0;
        for (int i = on; i < on + B; i++) a += (double)pcm[2 * i] * pcm[2 * i];
        for (int i = on + B; i < on + B + 2 * W; i++) b += (double)pcm[2 * i] * pcm[2 * i];
        double r = b > 0.0 ? sqrt(a / B) / sqrt(b / (2 * W)) : 99.0;
        if (b <= 0.0 || r > 1.8) bad++;
        hits++;
        from = on + (int)(rate * 3 / 10);
    }
    CHECK(hits == 4, "midi side-stick hits=%d (expected 4)", hits);
    CHECK(bad == 0, "midi side-stick attack/gap bad=%d", bad);
    free(buf);
}

/* =========================================================================
 * 3. devenum_oom: SetupDiCreateDeviceInfoList must not throw std::bad_alloc
 * ========================================================================= */
static int run_devenum_oom_child(void)
{
    /* Warm up devenum DLL and sets vector before exhausting VA on i386. */
    HDEVINFO warm = SetupDiCreateDeviceInfoList(NULL, NULL);
    if (warm == INVALID_HANDLE_VALUE) return 2;
    SetupDiDestroyDeviceInfoList(warm);

    /* Exhaust remaining 32-bit virtual address space so new DevSet{} fails. */
    static void *slabs[4096];
    int nslabs = 0;
    SIZE_T sz = 64u << 20;
    while (sz >= 4096 && nslabs < 4096) {
        void *p = VirtualAlloc(NULL, sz, MEM_RESERVE, PAGE_NOACCESS);
        if (p) slabs[nslabs++] = p;
        else sz >>= 1;
    }
    /* Allocate DevSets until glibc's pre-mapped arena is exhausted and allocation fails;
     * must return INVALID_HANDLE_VALUE with ERROR_NOT_ENOUGH_MEMORY (no std::bad_alloc abort). */
    static HDEVINFO handles[65536];
    int nh = 0;
    int got_oom = 0;
    DWORD oom_err = 0;
    while (nh < 65536) {
        SetLastError(0);
        HDEVINFO h = SetupDiCreateDeviceInfoList(NULL, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            oom_err = GetLastError();
            if (oom_err == ERROR_NOT_ENOUGH_MEMORY) got_oom = 1;
            break;
        }
        handles[nh++] = h;
    }
    for (int i = 0; i < nslabs; i++) VirtualFree(slabs[i], 0, MEM_RELEASE);
    for (int i = nh - 1; i >= 0; i--) SetupDiDestroyDeviceInfoList(handles[i]);
    if (!got_oom) {
        fprintf(stderr, "devenum-oom-child: expected ERROR_NOT_ENOUGH_MEMORY after %d handles, got err=%lu\n",
                nh, (unsigned long)oom_err);
        return 3;
    }
    return 0;
}

static void test_devenum_oom(void)
{
    if (sizeof(void *) != 4) return; /* 32-bit VA exhaustion only */
    char exe[MAX_PATH] = "";
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    char cmd[512];
    snprintf(cmd, sizeof cmd, "\"%s\" devenum-oom-child", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "spawn devenum-oom-child");
    if (!ok) return;
    DWORD w = WaitForSingleObject(pi.hProcess, 4000);
    DWORD code = 99;
    if (w == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    else TerminateProcess(pi.hProcess, 99);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CHECK(w == WAIT_OBJECT_0 && code == 0, "devenum-oom-child exit=%lu (wait=%lu)", (unsigned long)code, (unsigned long)w);
}

/* =========================================================================
 * 4. devenum_restart: CM_Register_Notification watcher restarts after callback ExitThread(0)
 * ========================================================================= */
static const GUID g_hid_guid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };
static HANDLE g_ev1 = NULL, g_ev2 = NULL;

static DWORD CALLBACK cm_cb_exit(HCMNOTIFICATION h, PVOID ctx, CM_NOTIFY_ACTION action, PCM_NOTIFY_EVENT_DATA data, DWORD size)
{
    (void)h; (void)ctx; (void)data; (void)size;
    if (action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL) {
        SetEvent(g_ev1);
        ExitThread(0);
    }
    return ERROR_SUCCESS;
}

static DWORD CALLBACK cm_cb_removal(HCMNOTIFICATION h, PVOID ctx, CM_NOTIFY_ACTION action, PCM_NOTIFY_EVENT_DATA data, DWORD size)
{
    (void)h; (void)ctx; (void)data; (void)size;
    if (action == CM_NOTIFY_ACTION_DEVICEINTERFACEREMOVAL) {
        SetEvent(g_ev2);
    }
    return ERROR_SUCCESS;
}

static void send_pad_cmd(HANDLE pad, BYTE cmd)
{
    BYTE out[2] = { 0, cmd };
    DWORD n = 0;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    WriteFile(pad, out, 2, &n, &ov);
    WaitForSingleObject(ov.hEvent, 1000);
    CloseHandle(ov.hEvent);
}

static void test_devenum_restart(void)
{
    WCHAR pad_path[512] = { 0 };
    BYTE buf[2048];
    for (int tries = 0; tries < 60 && !pad_path[0]; tries++) {
        HDEVINFO set = SetupDiGetClassDevsW(&g_hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        SP_DEVICE_INTERFACE_DATA ifd;
        memset(&ifd, 0, sizeof ifd);
        ifd.cbSize = sizeof ifd;
        for (DWORD i = 0; SetupDiEnumDeviceInterfaces(set, NULL, &g_hid_guid, i, &ifd); i++) {
            SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
            det->cbSize = sizeof *det;
            if (SetupDiGetDeviceInterfaceDetailW(set, &ifd, det, sizeof buf, NULL, NULL) &&
                (wcsstr(det->DevicePath, L"vid_054c&pid_0ce6") || wcsstr(det->DevicePath, L"VID_054C&PID_0CE6"))) {
                wcsncpy(pad_path, det->DevicePath, 511);
                break;
            }
        }
        SetupDiDestroyDeviceInfoList(set);
        if (!pad_path[0]) Sleep(40);
    }
    CHECK(pad_path[0] != 0, "found fake_hid pad_path");
    if (!pad_path[0]) return;

    HANDLE pad = CreateFileW(pad_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(pad != INVALID_HANDLE_VALUE, "open fake_hid pad");
    if (pad == INVALID_HANDLE_VALUE) return;

    g_ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    CM_NOTIFY_FILTER f;
    memset(&f, 0, sizeof f);
    f.cbSize = sizeof f;
    f.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
    f.u.DeviceInterface.ClassGuid = g_hid_guid;

    /* Register both nh1 (calls ExitThread(0) on arrival) and pre-existing sibling nh2 (listens for
     * removal) BEFORE arrival, with zero post-ExitThread CM_Register_Notification calls.
     * Watcher unwind must auto-restart so nh2 still receives the subsequent removal event. */
    HCMNOTIFICATION nh1 = NULL, nh2 = NULL;
    CHECK(CM_Register_Notification(&f, NULL, cm_cb_exit, &nh1) == CR_SUCCESS && nh1, "CM_Register_Notification #1");
    CHECK(CM_Register_Notification(&f, NULL, cm_cb_removal, &nh2) == CR_SUCCESS && nh2, "CM_Register_Notification #2");
    if (nh1 && nh2) {
        send_pad_cmd(pad, 0xAA); /* plug hidraw2 -> nh1 callback calls ExitThread(0) */
        CHECK(WaitForSingleObject(g_ev1, 2500) == WAIT_OBJECT_0, "callback #1 fired on arrival");
        CHECK(CM_Unregister_Notification(nh1) == CR_SUCCESS, "CM_Unregister_Notification #1 after ExitThread");
        Sleep(80); /* let auto-restarted watcher establish inotify watch */
        send_pad_cmd(pad, 0xBB); /* unplug hidraw2 -> pre-existing nh2 must still fire */
        CHECK(WaitForSingleObject(g_ev2, 2500) == WAIT_OBJECT_0, "pre-existing callback #2 fired on removal after auto-restart");
        CHECK(CM_Unregister_Notification(nh2) == CR_SUCCESS, "CM_Unregister_Notification #2");
    } else {
        if (nh1) CM_Unregister_Notification(nh1);
        if (nh2) CM_Unregister_Notification(nh2);
    }

    CloseHandle(g_ev1);
    CloseHandle(g_ev2);
    CloseHandle(pad);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "core";
    if (!strcmp(mode, "devenum-oom-child")) return run_devenum_oom_child();
    if (!strcmp(mode, "core")) {
        test_act();
        test_midi();
        test_devenum_oom();
        if (!g_fails) printf("TEST_FIX_T3_ACT_MIDI_1440 CORE OK\n");
        return g_fails ? 1 : 0;
    }
    if (!strcmp(mode, "devenum-restart")) {
        test_devenum_restart();
        if (!g_fails) printf("TEST_FIX_T3_ACT_MIDI_1440 DEVENUM_RESTART OK\n");
        return g_fails ? 1 : 0;
    }
    printf("FAIL: unknown mode '%s'\n", mode);
    return 2;
}
