/*
 * Hunt-13 Post-Push-104 Sibling Pack 3 regression test:
 *   - H13X-12-SIB: kernelbase WilFailureWatcherSubscribe (16B, 4 args) and
 *                  WilFailureNotifyWatchers (12B, 3 args) i386 __stdcall @N arity
 *                  + functional dispatch/suspend/resume/unsubscribe/SEH-unwind
 *   - H13U-16-SIB1 (user32_rawinput.cpp slice):
 *                  SendInput restores in_send_input and injected_extra via
 *                  tt::UnwindUndo on longjmp, SEH exception unwind, and nested
 *                  SendInput unwind; cross-process remote SendInput path stays
 *                  TEB-less safe on both x64 and i386.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- VEH helper ---- */
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_expect = 0;
static volatile DWORD g_veh_caught = 0;
static volatile DWORD g_veh_tid = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK pack3_veh(PEXCEPTION_POINTERS ep)
{
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid) {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        if (g_veh_expect == 0 || code == g_veh_expect || code == EXCEPTION_ACCESS_VIOLATION) {
            g_veh_caught = code;
            InterlockedExchange(&g_veh_armed, 0);
            longjmp(g_veh_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#if defined(__i386__)
__attribute__((noinline))
static int measure_stdcall_pop(void *fn, const uint32_t args[4])
{
    int popped = -1;
    __asm__ volatile(
        "movl %%esp, %%esi\n\t"
        "pushl 12(%2)\n\t"
        "pushl 8(%2)\n\t"
        "pushl 4(%2)\n\t"
        "pushl 0(%2)\n\t"
        "call *%1\n\t"
        "movl %%esp, %0\n\t"
        "movl %%esi, %%esp\n\t"
        "subl %%esi, %0\n\t"
        "addl $16, %0\n\t"
        : "=&a"(popped)
        : "r"(fn), "r"(args)
        : "ecx", "edx", "esi", "cc", "memory"
    );
    return popped;
}

static void check_pop(HMODULE mod, const char *name, int expect, const uint32_t args[4])
{
    void *fn = (void *)GetProcAddress(mod, name);
    CHECK(fn != NULL, "kernelbase!%s missing", name);
    if (!fn) return;
    g_veh_tid = GetCurrentThreadId();
    g_veh_expect = 0;
    g_veh_caught = 0;
    int got = -1;
    if (setjmp(g_veh_jb) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        got = measure_stdcall_pop(fn, args);
        InterlockedExchange(&g_veh_armed, 0);
    } else {
        CHECK(0, "kernelbase!%s raised 0x%08lx during i386 pop probe", name, (unsigned long)g_veh_caught);
        return;
    }
    CHECK(got == expect, "kernelbase!%s popped %d bytes, expected %d", name, got, expect);
}
#endif

/* ============================================================================
 * 1. H13X-12-SIB: kernelbase WilFailure* i386 __stdcall arity + functional checks
 * ============================================================================ */
typedef void    (WINAPI *WilCb_t)(void *, const void *);
typedef HRESULT (WINAPI *WilSub_t)(WilCb_t, void *, DWORD, void **);
typedef void    (WINAPI *WilUnsub_t)(void *);
typedef void    (WINAPI *WilSusp_t)(void *);
typedef void    (WINAPI *WilRes_t)(void *);
typedef void    (WINAPI *WilNotify_t)(UINT32, const void *, void *);

static volatile LONG g_wil_calls = 0;
static void *g_wil_ctx = NULL;
static const void *g_wil_info = NULL;

static void WINAPI wil_cb(void *ctx, const void *info)
{
    InterlockedIncrement(&g_wil_calls);
    g_wil_ctx = ctx;
    g_wil_info = info;
}

static void WINAPI wil_throw_cb(void *ctx, const void *info)
{
    (void)ctx; (void)info;
    InterlockedIncrement(&g_wil_calls);
    RaiseException(0xE0001441u, 0, 0, NULL);
}

static void test_h13x12_sib_wil_arity(void)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(kb != NULL, "GetModuleHandleA(kernelbase.dll)");
    if (!kb) return;

#if defined(__i386__)
    {
        uint32_t z[4] = { 0, 0, 0, 0 };
        check_pop(kb, "WilFailureWatcherSubscribe",   16, z);
        check_pop(kb, "WilFailureNotifyWatchers",     12, z);
        check_pop(kb, "WilFailureWatcherUnsubscribe",  4, z);
        check_pop(kb, "WilFailureWatcherSuspend",      4, z);
        check_pop(kb, "WilFailureWatcherResume",       4, z);
    }
#endif

    WilSub_t    pSub    = (WilSub_t)(void *)GetProcAddress(kb, "WilFailureWatcherSubscribe");
    WilUnsub_t  pUnsub  = (WilUnsub_t)(void *)GetProcAddress(kb, "WilFailureWatcherUnsubscribe");
    WilSusp_t   pSusp   = (WilSusp_t)(void *)GetProcAddress(kb, "WilFailureWatcherSuspend");
    WilRes_t    pRes    = (WilRes_t)(void *)GetProcAddress(kb, "WilFailureWatcherResume");
    WilNotify_t pNotify = (WilNotify_t)(void *)GetProcAddress(kb, "WilFailureNotifyWatchers");
    CHECK(pSub && pUnsub && pSusp && pRes && pNotify, "missing WilFailure* exports");
    if (!pSub || !pUnsub || !pSusp || !pRes || !pNotify) return;

    void *sub = NULL;
    CHECK(pSub((WilCb_t)(uintptr_t)0x1000, NULL, 0, &sub) == E_INVALIDARG,
          "WilFailureWatcherSubscribe unmapped cb should fail E_INVALIDARG");
    CHECK(pSub(wil_cb, NULL, 0, (void **)(uintptr_t)0x1000) == E_INVALIDARG,
          "WilFailureWatcherSubscribe bad out ptr should fail E_INVALIDARG");

    int tag_ctx = 0x1111, tag_rep = 0x2222, tag_info = 0x3333;
    HRESULT hr = pSub(wil_cb, &tag_ctx, 0x7u, &sub);
    CHECK(hr == S_OK && sub != NULL, "WilFailureWatcherSubscribe 4-arg failed: 0x%08lx sub=%p",
          (unsigned long)hr, sub);
    if (hr == S_OK && sub) {
        g_wil_calls = 0; g_wil_ctx = NULL; g_wil_info = NULL;
        pNotify(1u, &tag_rep, &tag_info);
        CHECK(g_wil_calls == 1 && g_wil_ctx == &tag_ctx && g_wil_info == &tag_rep,
              "WilFailureNotifyWatchers(1, &rep, &info): calls=%ld ctx=%p info=%p",
              g_wil_calls, g_wil_ctx, g_wil_info);

        /* Fallback to failureInfo when failureReport is NULL */
        g_wil_ctx = NULL; g_wil_info = NULL;
        pNotify(0u, NULL, &tag_info);
        CHECK(g_wil_calls == 2 && g_wil_ctx == &tag_ctx && g_wil_info == &tag_info,
              "WilFailureNotifyWatchers(0, NULL, &info): calls=%ld info=%p", g_wil_calls, g_wil_info);

        /* Both NULL -> no dispatch */
        pNotify(0u, NULL, NULL);
        CHECK(g_wil_calls == 2, "WilFailureNotifyWatchers(0, NULL, NULL) should not fire");

        /* Suspend / Resume / Unsubscribe */
        pSusp(sub);
        pNotify(1u, &tag_rep, NULL);
        CHECK(g_wil_calls == 2, "suspended watcher fired");
        pRes(sub);
        pNotify(1u, &tag_rep, NULL);
        CHECK(g_wil_calls == 3, "resumed watcher did not fire");
        pUnsub(sub);
        pNotify(1u, &tag_rep, NULL);
        CHECK(g_wil_calls == 3, "unsubscribed watcher fired");
    }

    /* SEH unwind out of 3-arg WilFailureNotifyWatchers */
    void *sub_throw = NULL;
    hr = pSub(wil_throw_cb, NULL, 0, &sub_throw);
    CHECK(hr == S_OK && sub_throw != NULL, "throw watcher subscribe failed");
    if (hr == S_OK && sub_throw) {
        g_wil_calls = 0;
        int unwound = 0;
        for (int i = 0; i < 4; i++) {
            g_veh_tid = GetCurrentThreadId();
            g_veh_expect = 0xE0001441u;
            if (setjmp(g_veh_jb) == 0) {
                InterlockedExchange(&g_veh_armed, 1);
                pNotify(2u, &tag_rep, NULL);
                InterlockedExchange(&g_veh_armed, 0);
            } else {
                unwound++;
            }
        }
        CHECK(unwound == 4 && g_wil_calls == 4,
              "WilFailureNotifyWatchers SEH unwind: unwound=%d calls=%ld", unwound, g_wil_calls);
        pUnsub(sub_throw);
    }
}

/* ============================================================================
 * 2. H13U-16-SIB1: user32_rawinput SendInput UnwindUndo + remote SendInput
 * ============================================================================ */
typedef struct {
    int deviceType;
    int originId;
} INPUT_MSG_SRC_;

typedef BOOL (WINAPI *GetCurInpSrc_t)(INPUT_MSG_SRC_ *);
static GetCurInpSrc_t pGetCurInpSrc = NULL;

enum { IMO_INJECTED_ = 2, IMO_SYSTEM_ = 4 };

static int g_mm_count = 0;
static LPARAM g_mm_last_extra = 0;
static int g_mm_last_origin = -1;

static int g_arm_mode = 0; /* 1=longjmp, 2=RaiseException, 3=nested outer, 4=nested inner */
static int g_hit_count = 0;
static jmp_buf g_si_jb;
static jmp_buf g_nested_jb;

static void send_rel_mouse(LONG dx, LONG dy, ULONG_PTR extra)
{
    INPUT mi;
    memset(&mi, 0, sizeof mi);
    mi.type = INPUT_MOUSE;
    mi.mi.dx = dx;
    mi.mi.dy = dy;
    mi.mi.dwFlags = MOUSEEVENTF_MOVE;
    mi.mi.dwExtraInfo = extra;
    SendInput(1, &mi, sizeof mi);
}

static void pump_messages(void)
{
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        DispatchMessageW(&msg);
    }
}

static HWND g_child_hw = NULL;

static LRESULT CALLBACK si_wnd_proc(HWND hw, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCHITTEST && hw == g_child_hw) {
        if (g_arm_mode == 1) {
            g_arm_mode = 0;
            g_hit_count++;
            longjmp(g_si_jb, 1);
        } else if (g_arm_mode == 2) {
            g_arm_mode = 0;
            g_hit_count++;
            RaiseException(0xE0001442u, 0, 0, NULL);
        } else if (g_arm_mode == 3) {
            g_arm_mode = 4;
            g_hit_count++;
            if (setjmp(g_nested_jb) == 0) {
                send_rel_mouse(4, 4, (ULONG_PTR)0x55667788u);
            }
            return HTCLIENT;
        } else if (g_arm_mode == 4) {
            g_arm_mode = 0;
            g_hit_count++;
            longjmp(g_nested_jb, 1);
        }
        return HTCLIENT;
    }
    if (m == WM_MOUSEMOVE) {
        g_mm_count++;
        g_mm_last_extra = GetMessageExtraInfo();
        INPUT_MSG_SRC_ src = { -1, -1 };
        if (pGetCurInpSrc && pGetCurInpSrc(&src))
            g_mm_last_origin = src.originId;
        return 0;
    }
    return DefWindowProcW(hw, m, wp, lp);
}

static void test_h13u16_sib1_sendinput_unwind(void)
{
    pGetCurInpSrc = (GetCurInpSrc_t)(void *)GetProcAddress(
        GetModuleHandleA("user32.dll"), "GetCurrentInputMessageSource");
    CHECK(pGetCurInpSrc != NULL, "GetCurrentInputMessageSource missing");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = si_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H13SibPack3SendInputWnd";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"si", WS_POPUP | WS_VISIBLE,
                              0, 0, 240, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW failed");
    if (!hw) return;
    g_child_hw = CreateWindowExW(0, wc.lpszClassName, L"c", WS_CHILD | WS_VISIBLE,
                                 0, 0, 240, 240, hw, NULL, wc.hInstance, NULL);
    CHECK(g_child_hw != NULL, "CreateWindowExW child failed");
    if (!g_child_hw) { DestroyWindow(hw); return; }

    /* Establish cursor inside window and drain initial messages */
    SetCursorPos(40, 40);
    pump_messages();

    /* Case A: longjmp unwind out of SendInput via child WM_NCHITTEST */
    g_hit_count = 0;
    g_arm_mode = 1;
    if (setjmp(g_si_jb) == 0) {
        send_rel_mouse(10, 10, (ULONG_PTR)0x13572468u);
    }
    CHECK(g_arm_mode == 0 && g_hit_count == 1,
          "Case A: expected longjmp unwind from SendInput WM_NCHITTEST (arm=%d hit=%d)", g_arm_mode, g_hit_count);

    pump_messages();
    g_mm_count = 0; g_mm_last_extra = (LPARAM)-1; g_mm_last_origin = -1;
    SetCursorPos(70, 70);
    pump_messages();
    CHECK(g_mm_count >= 1, "Case A: expected WM_MOUSEMOVE after SetCursorPos");
    CHECK(g_mm_last_extra == 0,
          "Case A: stale injected_extra leaked after longjmp unwind (got 0x%llx, want 0)",
          (unsigned long long)(uintptr_t)g_mm_last_extra);
    CHECK(g_mm_last_origin != IMO_INJECTED_,
          "Case A: stale in_send_input leaked after longjmp unwind (originId=%d)", g_mm_last_origin);

    /* Case B: SEH exception unwind out of SendInput via child WM_NCHITTEST */
    g_hit_count = 0;
    g_arm_mode = 2;
    g_veh_tid = GetCurrentThreadId();
    g_veh_expect = 0xE0001442u;
    int seh_unwound = 0;
    if (setjmp(g_veh_jb) == 0) {
        InterlockedExchange(&g_veh_armed, 1);
        send_rel_mouse(10, 10, (ULONG_PTR)0x2468ACE1u);
        InterlockedExchange(&g_veh_armed, 0);
    } else {
        seh_unwound = 1;
    }
    CHECK(seh_unwound == 1 && g_hit_count == 1,
          "Case B: expected SEH unwind from SendInput WM_NCHITTEST (unwound=%d hit=%d)", seh_unwound, g_hit_count);

    pump_messages();
    g_mm_count = 0; g_mm_last_extra = (LPARAM)-1; g_mm_last_origin = -1;
    SetCursorPos(90, 90);
    pump_messages();
    CHECK(g_mm_count >= 1, "Case B: expected WM_MOUSEMOVE after SetCursorPos");
    CHECK(g_mm_last_extra == 0,
          "Case B: stale injected_extra leaked after SEH unwind (got 0x%llx, want 0)",
          (unsigned long long)(uintptr_t)g_mm_last_extra);
    CHECK(g_mm_last_origin != IMO_INJECTED_,
          "Case B: stale in_send_input leaked after SEH unwind (originId=%d)", g_mm_last_origin);

    /* Case C: nested SendInput unwind restores outer SendInput extra & flag, then outer return restores 0/false */
    g_mm_count = 0; g_mm_last_extra = (LPARAM)-1; g_mm_last_origin = -1;
    g_hit_count = 0;
    g_arm_mode = 3;
    send_rel_mouse(12, 12, (ULONG_PTR)0x11223344u);
    pump_messages();
    CHECK(g_hit_count == 2 && g_arm_mode == 0,
          "Case C: expected outer+inner WM_NCHITTEST hits (hit=%d arm=%d)", g_hit_count, g_arm_mode);
    CHECK(g_mm_count >= 1, "Case C: expected outer WM_MOUSEMOVE");
    CHECK((uintptr_t)g_mm_last_extra == (uintptr_t)0x11223344u,
          "Case C: outer SendInput lost dwExtraInfo after nested unwind (got 0x%llx, want 0x11223344)",
          (unsigned long long)(uintptr_t)g_mm_last_extra);
    CHECK(g_mm_last_origin == IMO_INJECTED_,
          "Case C: outer SendInput lost IMO_INJECTED after nested unwind (originId=%d)", g_mm_last_origin);

    /* After outer SendInput returns, SetCursorPos must again be non-injected / extra==0 */
    g_mm_count = 0; g_mm_last_extra = (LPARAM)-1; g_mm_last_origin = -1;
    SetCursorPos(120, 120);
    pump_messages();
    CHECK(g_mm_count >= 1 && g_mm_last_extra == 0 && g_mm_last_origin != IMO_INJECTED_,
          "Case C post-outer: expected non-injected extra=0 (cnt=%d extra=0x%llx origin=%d)",
          g_mm_count, (unsigned long long)(uintptr_t)g_mm_last_extra, g_mm_last_origin);

    g_child_hw = NULL;
    DestroyWindow(hw);
}

/* ---- Case D: cross-process remote SendInput (exercises TEB-less xproc thread) ---- */
static LRESULT CALLBACK peer_wnd_proc(HWND hw, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KEYDOWN && wp == 'K') {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hw, m, wp, lp);
}

static int run_peer(const WCHAR *ev_name)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = peer_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H13SibPack3PeerWnd";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"peer", WS_POPUP | WS_VISIBLE,
                              0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    if (!hw) return 2;
    SetForegroundWindow(hw);
    SetFocus(hw);

    HANDLE ev = OpenEventW(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }

    DWORD t0 = GetTickCount();
    MSG msg;
    int got_quit = 0;
    while (GetTickCount() - t0 < 3000) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) { got_quit = 1; break; }
            DispatchMessageW(&msg);
        }
        if (got_quit) break;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT);
    }
    DestroyWindow(hw);
    return got_quit ? 0 : 3;
}

static void test_h13u16_sib1_remote_sendinput(void)
{
    WCHAR ev_name[64];
    _snwprintf(ev_name, 64, L"Local\\H13SibP3Peer_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, ev_name);
    CHECK(ev != NULL, "CreateEventW peer");
    if (!ev) return;

    WCHAR self[MAX_PATH], cmd[1024];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    _snwprintf(cmd, 1024, L"\"%ls\" --peer %ls", self, ev_name);
    STARTUPINFOW si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    BOOL ok = CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessW peer");
    if (!ok) { CloseHandle(ev); return; }

    DWORD wr = WaitForSingleObject(ev, 3000);
    CHECK(wr == WAIT_OBJECT_0, "peer ready event");
    if (wr == WAIT_OBJECT_0) {
        /* Send mouse move + key 'K' across process boundary to peer's TEB-less xproc handler */
        INPUT inp[2];
        memset(inp, 0, sizeof inp);
        inp[0].type = INPUT_MOUSE;
        inp[0].mi.dx = 5;
        inp[0].mi.dy = 5;
        inp[0].mi.dwFlags = MOUSEEVENTF_MOVE;
        inp[0].mi.dwExtraInfo = 0x4242u;
        inp[1].type = INPUT_KEYBOARD;
        inp[1].ki.wVk = 'K';
        inp[1].ki.dwExtraInfo = 0x4343u;
        CHECK(SendInput(2, inp, sizeof inp[0]) == 2, "remote SendInput returned 2");
    }

    DWORD pw = WaitForSingleObject(pi.hProcess, 3000);
    DWORD exit_code = 99;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CHECK(pw == WAIT_OBJECT_0 && exit_code == 0,
          "peer exited cleanly after remote SendInput (wait=%lu rc=%lu)",
          (unsigned long)pw, (unsigned long)exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev);
}

int main(void)
{
    const WCHAR *cmd = GetCommandLineW();
    const WCHAR *pm = cmd ? wcsstr(cmd, L"--peer ") : NULL;
    if (pm) {
        return run_peer(pm + 7);
    }

    PVOID veh = AddVectoredExceptionHandler(1, pack3_veh);
    test_h13x12_sib_wil_arity();
    test_h13u16_sib1_sendinput_unwind();
    test_h13u16_sib1_remote_sendinput();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H13_SIB_PACK3_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_SIB_PACK3_1440 OK\n");
    return 0;
}
