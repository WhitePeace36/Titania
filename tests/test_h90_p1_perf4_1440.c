/*
 * Focused dual-arch regression test for Bug Hunt 90 P1+P2 Perf Batch 4:
 *   - H90-PRF-03 (src/xinput.cpp): XInputGetBatteryInformation lock-free 0-spill seqlock
 *     (disconnected, headset, wired, invalid idx/NULL/RO pointer precedence)
 *   - H90-PRF-03 (src/wgi.cpp): Gamepad::put_Vibration cached (strong, weak, hotplug_gen)
 *     dedup + clamping + get_Vibration readback + rumble delivery on change
 *   - H90-PRF-04 (src/ntdll_proc_rtl.cpp): RtlRcuReadLock / RtlRcuReadUnlock 0-spill fast path
 *     + nested locks + RtlRcuSynchronize + concurrent reader/sync stress
 *   - H90-PRF-11 (src/ntdll_proc_rtl.cpp): RtlGetSystemGlobalData 0-spill fast path
 *     across all supported IDs 1..19 + bad ID/size/NULL/RO buffer checks
 *   - x64 XMM6-15 callee-saved register preservation across all tested paths.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Foundation_Collections
#define WIDL_using_Windows_Gaming_Input
#include <windows.h>
#include <initguid.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.gaming.input.h>
#include <xinput.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

typedef DWORD (WINAPI *pfn_XInputGetBatteryInformation)(DWORD, BYTE, XINPUT_BATTERY_INFORMATION *);
typedef DWORD (WINAPI *pfn_XInputGetState)(DWORD, XINPUT_STATE *);
typedef DWORD (WINAPI *pfn_XInputSetState)(DWORD, XINPUT_VIBRATION *);

typedef void *(WINAPI *pfn_RtlRcuAllocate)(SIZE_T);
typedef void  (WINAPI *pfn_RtlRcuFree)(void *);
typedef void *(WINAPI *pfn_RtlRcuReadLock)(void *);
typedef void  (WINAPI *pfn_RtlRcuReadUnlock)(void *, void *);
typedef void  (WINAPI *pfn_RtlRcuSynchronize)(void *);
typedef LONG  (WINAPI *pfn_RtlGetSystemGlobalData)(ULONG, void *, ULONG);

static int ff_last_line_is(const char *ctrl_dir, const char *want, int wait_ms)
{
    char p[MAX_PATH], buf[4096];
    snprintf(p, sizeof(p), "Z:%s/in/event1.ff", ctrl_dir);
    for (int i = 0; i < wait_ms / 10; i++) {
        HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD n = 0;
            BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &n, NULL);
            CloseHandle(h);
            if (ok && n > 0) {
                buf[n] = '\0';
                while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
                char *last = strrchr(buf, '\n');
                last = last ? last + 1 : buf;
                if (strcmp(last, want) == 0) return 1;
            }
        }
        Sleep(10);
    }
    return 0;
}

static void test_xinput_battery_and_wgi_vibration(const char *ctrl_dir)
{
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    CHECK(xi != NULL, "LoadLibrary(xinput1_4.dll)");
    if (!xi) return;
    pfn_XInputGetBatteryInformation pGetBat =
        (pfn_XInputGetBatteryInformation)(void *)GetProcAddress(xi, "XInputGetBatteryInformation");
    pfn_XInputGetState pGetState =
        (pfn_XInputGetState)(void *)GetProcAddress(xi, "XInputGetState");
    pfn_XInputSetState pSetState =
        (pfn_XInputSetState)(void *)GetProcAddress(xi, "XInputSetState");
    CHECK(pGetBat != NULL && pGetState != NULL && pSetState != NULL, "xinput1_4 exports");
    if (!pGetBat || !pGetState || !pSetState) return;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO xinput");

    XINPUT_BATTERY_INFORMATION bi;
    DWORD r;

    /* Bad index / NULL / RO pointer precedence (must return ERROR_BAD_ARGUMENTS even on empty slot) */
    XMM_GUARD_BEGIN();
    r = pGetBat(4, BATTERY_DEVTYPE_GAMEPAD, &bi);
    XMM_GUARD_END("XInputGetBatteryInformation idx=4");
    CHECK(r == ERROR_BAD_ARGUMENTS, "idx=4 -> ERROR_BAD_ARGUMENTS (got %lu)", (unsigned long)r);

    XMM_GUARD_BEGIN();
    r = pGetBat(0, BATTERY_DEVTYPE_GAMEPAD, NULL);
    XMM_GUARD_END("XInputGetBatteryInformation NULL");
    CHECK(r == ERROR_BAD_ARGUMENTS, "NULL ptr -> ERROR_BAD_ARGUMENTS (got %lu)", (unsigned long)r);

    if (ro_page) {
        XMM_GUARD_BEGIN();
        r = pGetBat(3, BATTERY_DEVTYPE_GAMEPAD, (XINPUT_BATTERY_INFORMATION *)ro_page);
        XMM_GUARD_END("XInputGetBatteryInformation RO disconnected");
        CHECK(r == ERROR_BAD_ARGUMENTS, "RO ptr on disconnected slot -> ERROR_BAD_ARGUMENTS (got %lu)", (unsigned long)r);

        XMM_GUARD_BEGIN();
        r = pGetBat(0, BATTERY_DEVTYPE_HEADSET, (XINPUT_BATTERY_INFORMATION *)ro_page);
        XMM_GUARD_END("XInputGetBatteryInformation RO headset");
        CHECK(r == ERROR_BAD_ARGUMENTS, "RO ptr headset -> ERROR_BAD_ARGUMENTS (got %lu)", (unsigned long)r);
    }

    /* Disconnected slot 3: returns ERROR_DEVICE_NOT_CONNECTED and leaves *b untouched */
    bi.BatteryType = 0x5A;
    bi.BatteryLevel = 0xA5;
    XMM_GUARD_BEGIN();
    r = pGetBat(3, BATTERY_DEVTYPE_GAMEPAD, &bi);
    XMM_GUARD_END("XInputGetBatteryInformation disconnected");
    CHECK(r == ERROR_DEVICE_NOT_CONNECTED && bi.BatteryType == 0x5A && bi.BatteryLevel == 0xA5,
          "disconnected slot 3 r=%lu type=%u level=%u", (unsigned long)r, bi.BatteryType, bi.BatteryLevel);

    XMM_GUARD_BEGIN();
    r = pGetBat(3, BATTERY_DEVTYPE_HEADSET, &bi);
    XMM_GUARD_END("XInputGetBatteryInformation disconnected headset");
    CHECK(r == ERROR_DEVICE_NOT_CONNECTED, "disconnected slot 3 headset r=%lu", (unsigned long)r);

    if (ctrl_dir && ctrl_dir[0]) {
        /* Wait for synthetic wired gamepad on slot 0 */
        XINPUT_STATE st;
        int connected = 0;
        for (int tries = 0; tries < 200; tries++) {
            if (pGetState(0, &st) == 0) { connected = 1; break; }
            Sleep(10);
        }
        CHECK(connected, "synthetic pad discovered on slot 0");
        if (connected) {
            for (int iter = 0; iter < 64; iter++) {
                bi.BatteryType = 0xFF;
                bi.BatteryLevel = 0xFF;
                XMM_GUARD_BEGIN();
                r = pGetBat(0, BATTERY_DEVTYPE_GAMEPAD, &bi);
                XMM_GUARD_END("XInputGetBatteryInformation wired fast");
                CHECK(r == 0 && bi.BatteryType == BATTERY_TYPE_WIRED && bi.BatteryLevel == BATTERY_LEVEL_FULL,
                      "wired slot 0 iter=%d r=%lu type=%u lvl=%u", iter, (unsigned long)r, bi.BatteryType, bi.BatteryLevel);
            }

            bi.BatteryType = 0xFF;
            bi.BatteryLevel = 0xFF;
            XMM_GUARD_BEGIN();
            r = pGetBat(0, BATTERY_DEVTYPE_HEADSET, &bi);
            XMM_GUARD_END("XInputGetBatteryInformation headset fast");
            CHECK(r == 0 && bi.BatteryType == BATTERY_TYPE_DISCONNECTED && bi.BatteryLevel == BATTERY_LEVEL_EMPTY,
                  "headset slot 0 r=%lu type=%u lvl=%u", (unsigned long)r, bi.BatteryType, bi.BatteryLevel);
        }

        /* WGI Gamepad::put_Vibration dedup + clamping + XMM6-15 preservation */
        HMODULE combase = LoadLibraryA("combase.dll");
        CHECK(combase != NULL, "LoadLibrary(combase.dll)");
        if (combase) {
            HRESULT (WINAPI *pRoInit)(int) = (void *)GetProcAddress(combase, "RoInitialize");
            HRESULT (WINAPI *pRoGetAF)(HSTRING, REFIID, void **) = (void *)GetProcAddress(combase, "RoGetActivationFactory");
            HRESULT (WINAPI *pWinCreateStr)(LPCWSTR, UINT32, HSTRING *) = (void *)GetProcAddress(combase, "WindowsCreateString");
            HRESULT (WINAPI *pWinDelStr)(HSTRING) = (void *)GetProcAddress(combase, "WindowsDeleteString");
            CHECK(pRoInit && pRoGetAF && pWinCreateStr && pWinDelStr, "WinRT exports");
            if (pRoInit && pRoGetAF && pWinCreateStr && pWinDelStr) {
                pRoInit(1 /* RO_INIT_MULTITHREADED */);
                IGamepad *gp = NULL;
                for (int tries = 0; tries < 200 && !gp; tries++) {
                    HSTRING hs = NULL;
                    pWinCreateStr(L"Windows.Gaming.Input.Gamepad", 28, &hs);
                    IGamepadStatics *gs = NULL;
                    if (SUCCEEDED(pRoGetAF(hs, &IID_IGamepadStatics, (void **)&gs)) && gs) {
                        IVectorView_Gamepad *vv = NULL;
                        if (SUCCEEDED(IGamepadStatics_get_Gamepads(gs, &vv)) && vv) {
                            UINT32 sz = 0;
                            if (SUCCEEDED(IVectorView_Gamepad_get_Size(vv, &sz)) && sz > 0)
                                IVectorView_Gamepad_GetAt(vv, 0, &gp);
                            IVectorView_Gamepad_Release(vv);
                        }
                        IGamepadStatics_Release(gs);
                    }
                    pWinDelStr(hs);
                    if (!gp) Sleep(10);
                }
                CHECK(gp != NULL, "WGI Gamepad discovered");
                if (gp) {
                    GamepadVibration v1 = { 0.5, 0.25, 0.75, 1.5 };
                    GamepadVibration got = { 0 };
                    HRESULT hr;
                    XMM_GUARD_BEGIN();
                    hr = IGamepad_put_Vibration(gp, v1);
                    XMM_GUARD_END("Gamepad::put_Vibration initial");
                    CHECK(hr == S_OK, "put_Vibration initial hr=0x%lx", (unsigned long)hr);
                    CHECK(IGamepad_get_Vibration(gp, &got) == S_OK &&
                          got.LeftMotor == 0.5 && got.RightMotor == 0.25 &&
                          got.LeftTrigger == 0.75 && got.RightTrigger == 1.0,
                          "get_Vibration initial clamped");
                    CHECK(ff_last_line_is(ctrl_dir, "rumble 32768 16384", 1000), "ff logged initial rumble");

                    /* Repeated unchanged (LeftMotor, RightMotor) calls: must stay 0-spill & update triggers */
                    GamepadVibration v_same = { 0.5, 0.25, 0.1, 0.2 };
                    for (int k = 0; k < 64; k++) {
                        XMM_GUARD_BEGIN();
                        hr = IGamepad_put_Vibration(gp, v_same);
                        XMM_GUARD_END("Gamepad::put_Vibration unchanged");
                        CHECK(hr == S_OK, "put_Vibration unchanged k=%d", k);
                    }
                    CHECK(IGamepad_get_Vibration(gp, &got) == S_OK &&
                          got.LeftMotor == 0.5 && got.RightMotor == 0.25 &&
                          got.LeftTrigger == 0.1 && got.RightTrigger == 0.2,
                          "get_Vibration triggers updated on cached motor path");

                    /* Change motors to zero -> must deliver stop rumble */
                    GamepadVibration v_zero = { -0.5, 0.0, -1.0, 0.0 };
                    XMM_GUARD_BEGIN();
                    hr = IGamepad_put_Vibration(gp, v_zero);
                    XMM_GUARD_END("Gamepad::put_Vibration stop");
                    CHECK(hr == S_OK, "put_Vibration stop hr=0x%lx", (unsigned long)hr);
                    CHECK(IGamepad_get_Vibration(gp, &got) == S_OK &&
                          got.LeftMotor == 0.0 && got.RightMotor == 0.0 &&
                          got.LeftTrigger == 0.0 && got.RightTrigger == 0.0,
                          "get_Vibration zero clamped");
                    CHECK(ff_last_line_is(ctrl_dir, "rumble 0 0", 1000), "ff logged stop rumble");

                    /* Repeated zero calls (common per-frame pattern) */
                    for (int k = 0; k < 64; k++) {
                        XMM_GUARD_BEGIN();
                        hr = IGamepad_put_Vibration(gp, v_zero);
                        XMM_GUARD_END("Gamepad::put_Vibration zero cached");
                        CHECK(hr == S_OK, "put_Vibration zero cached k=%d", k);
                    }

                    /* External XInputSetState invalidation: put_Vibration(0,0) -> XInputSetState(65535,65535) -> put_Vibration(0,0) must stop motors */
                    XINPUT_VIBRATION xv_full = { 65535, 65535 };
                    CHECK(pSetState(0, &xv_full) == 0, "XInputSetState full blast");
                    CHECK(ff_last_line_is(ctrl_dir, "rumble 65535 65535", 1000), "ff logged XInputSetState full blast");
                    XMM_GUARD_BEGIN();
                    hr = IGamepad_put_Vibration(gp, v_zero);
                    XMM_GUARD_END("Gamepad::put_Vibration stop after XInputSetState");
                    CHECK(hr == S_OK, "put_Vibration stop after XInputSetState");
                    CHECK(ff_last_line_is(ctrl_dir, "rumble 0 0", 1000), "ff logged stop rumble after external XInputSetState");

                    /* Symmetric check: put_Vibration(0.5,0.25) -> XInputSetState(0,0) -> put_Vibration(0.5,0.25) must restart motors */
                    CHECK(IGamepad_put_Vibration(gp, v1) == S_OK, "put_Vibration v1");
                    CHECK(ff_last_line_is(ctrl_dir, "rumble 32768 16384", 1000), "ff logged v1");
                    XINPUT_VIBRATION xv_zero = { 0, 0 };
                    CHECK(pSetState(0, &xv_zero) == 0, "XInputSetState zero");
                    CHECK(ff_last_line_is(ctrl_dir, "rumble 0 0", 1000), "ff logged XInputSetState zero");
                    XMM_GUARD_BEGIN();
                    hr = IGamepad_put_Vibration(gp, v1);
                    XMM_GUARD_END("Gamepad::put_Vibration restart after XInputSetState zero");
                    CHECK(hr == S_OK, "put_Vibration restart after XInputSetState zero");
                    CHECK(ff_last_line_is(ctrl_dir, "rumble 32768 16384", 1000), "ff logged v1 restart");
                    CHECK(IGamepad_put_Vibration(gp, v_zero) == S_OK, "put_Vibration final zero");
                    CHECK(ff_last_line_is(ctrl_dir, "rumble 0 0", 1000), "ff logged final zero");
                    IGamepad_Release(gp);
                }
            }
            FreeLibrary(combase);
        }
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    FreeLibrary(xi);
}

typedef struct {
    void *dom;
    pfn_RtlRcuReadLock pLock;
    pfn_RtlRcuReadUnlock pUnlock;
    volatile LONG stop;
    volatile LONG iters;
} RcuWorkerCtx;

static DWORD WINAPI rcu_reader_thread(void *arg)
{
    RcuWorkerCtx *c = (RcuWorkerCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *tok;
        XMM_GUARD_BEGIN();
        tok = c->pLock(c->dom);
        XMM_GUARD_END("RtlRcuReadLock worker");
        CHECK(tok != NULL, "worker RtlRcuReadLock non-null");
        XMM_GUARD_BEGIN();
        c->pUnlock(c->dom, tok);
        XMM_GUARD_END("RtlRcuReadUnlock worker");
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_rcu(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlRcuAllocate pAlloc = (pfn_RtlRcuAllocate)(void *)GetProcAddress(nt, "RtlRcuAllocate");
    pfn_RtlRcuFree pFree = (pfn_RtlRcuFree)(void *)GetProcAddress(nt, "RtlRcuFree");
    pfn_RtlRcuReadLock pLock = (pfn_RtlRcuReadLock)(void *)GetProcAddress(nt, "RtlRcuReadLock");
    pfn_RtlRcuReadUnlock pUnlock = (pfn_RtlRcuReadUnlock)(void *)GetProcAddress(nt, "RtlRcuReadUnlock");
    pfn_RtlRcuSynchronize pSync = (pfn_RtlRcuSynchronize)(void *)GetProcAddress(nt, "RtlRcuSynchronize");
    CHECK(pAlloc && pFree && pLock && pUnlock && pSync, "RtlRcu* exports");
    if (!pAlloc || !pFree || !pLock || !pUnlock || !pSync) return;

    void *dom = pAlloc(64);
    CHECK(dom != NULL, "RtlRcuAllocate");
    if (!dom) return;

    /* Invalid / NULL tokens must be safe no-ops and preserve XMM6-15 */
    XMM_GUARD_BEGIN();
    pUnlock(dom, NULL);
    XMM_GUARD_END("RtlRcuReadUnlock NULL");
    XMM_GUARD_BEGIN();
    pUnlock(dom, (void *)(uintptr_t)0xFFFF);
    XMM_GUARD_END("RtlRcuReadUnlock out-of-range");

    /* Cold first-use (stripe init + domain cache fill) + nested + steady-state fast path */
    void *t1, *t2;
    XMM_GUARD_BEGIN();
    t1 = pLock(dom);
    XMM_GUARD_END("RtlRcuReadLock cold");
    CHECK(t1 != NULL, "RtlRcuReadLock cold non-null");

    XMM_GUARD_BEGIN();
    t2 = pLock(dom);
    XMM_GUARD_END("RtlRcuReadLock nested fast");
    CHECK(t2 != NULL, "RtlRcuReadLock nested non-null");

    XMM_GUARD_BEGIN();
    pUnlock(dom, t2);
    XMM_GUARD_END("RtlRcuReadUnlock nested");
    XMM_GUARD_BEGIN();
    pUnlock(dom, t1);
    XMM_GUARD_END("RtlRcuReadUnlock outer");

    for (int i = 0; i < 256; i++) {
        void *tok;
        XMM_GUARD_BEGIN();
        tok = pLock(dom);
        XMM_GUARD_END("RtlRcuReadLock fast loop");
        CHECK(tok != NULL, "fast loop tok != NULL");
        XMM_GUARD_BEGIN();
        pUnlock(dom, tok);
        XMM_GUARD_END("RtlRcuReadUnlock fast loop");
    }

    /* Concurrent reader + RtlRcuSynchronize stress (exercises epoch flip + drain wake slow path) */
    RcuWorkerCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.dom = dom;
    ctx.pLock = pLock;
    ctx.pUnlock = pUnlock;
    HANDLE th = CreateThread(NULL, 0, rcu_reader_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread RCU reader");
    if (th) {
        /* Wait until reader thread starts so RtlRcuSynchronize actually overlaps active readers */
        for (int w = 0; w < 200 && InterlockedCompareExchange(&ctx.iters, 0, 0) < 16; w++)
            Sleep(5);
        for (int s = 0; s < 32; s++) {
            pSync(dom);
        }
        InterlockedExchange(&ctx.stop, 1);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "RCU reader join");
        CloseHandle(th);
        CHECK(ctx.iters >= 16, "RCU reader made progress (%ld)", (long)ctx.iters);
    }

    pFree(dom);
}

static void test_rtl_get_system_global_data(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlGetSystemGlobalData pGSGD =
        (pfn_RtlGetSystemGlobalData)(void *)GetProcAddress(nt, "RtlGetSystemGlobalData");
    CHECK(pGSGD != NULL, "GetProcAddress(RtlGetSystemGlobalData)");
    if (!pGSGD) return;

    const LONG ST_INV_PARAM = (LONG)0xC000000DL;
    const LONG ST_INV_BUFSZ = (LONG)0xC0000206L;
    const LONG ST_ACC_VIOL  = (LONG)0xC0000005L;

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO gsgd");

    /* Supported IDs and exact Win11 buffer sizes */
    static const struct { ULONG id; ULONG sz; } cases[] = {
        { 1, 8 }, { 2, 8 }, { 3, 8 }, { 4, 2 }, { 5, 2 },
        { 6, 4 }, { 7, 4 }, { 8, 4 }, { 9, 8 }, { 10, 1 },
        { 11, 2 }, { 12, 1 }, { 12, 4 }, { 13, 4 }, { 14, 4 },
        { 15, 2 }, { 15, 520 }, { 16, 1 }, { 17, 2 }, { 18, 8 }, { 19, 4 },
    };

    BYTE buf[520];
    LONG st;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        memset(buf, 0xCC, sizeof(buf));
        XMM_GUARD_BEGIN();
        st = pGSGD(cases[i].id, buf, cases[i].sz);
        XMM_GUARD_END("RtlGetSystemGlobalData valid");
        CHECK(st == 0, "id=%lu sz=%lu st=0x%lx", (unsigned long)cases[i].id, (unsigned long)cases[i].sz, (unsigned long)st);

        /* Verify exact spot checks */
        if (cases[i].id == 1) {
            UINT64 seed = 0;
            memcpy(&seed, buf, 8);
            CHECK(seed >= 1, "id=1 RngSeedVersion=%llu", (unsigned long long)seed);
        } else if (cases[i].id == 7) {
            ULONG major = 0;
            memcpy(&major, buf, 4);
            CHECK(major >= 10, "id=7 NtMajorVersion=%lu", (unsigned long)major);
        } else if (cases[i].id == 15 && cases[i].sz == 520) {
            WCHAR drive = 0;
            memcpy(&drive, buf, 2);
            CHECK(drive >= L'A' && drive <= L'Z', "id=15 NtSystemRoot starts with drive letter (0x%x)", (unsigned)drive);
        }
    }

    /* InterruptTime monotonicity check */
    UINT64 it1 = 0, it2 = 0;
    XMM_GUARD_BEGIN();
    st = pGSGD(2, &it1, 8);
    XMM_GUARD_END("RtlGetSystemGlobalData InterruptTime 1");
    CHECK(st == 0 && it1 > 0, "InterruptTime 1");
    XMM_GUARD_BEGIN();
    st = pGSGD(2, &it2, 8);
    XMM_GUARD_END("RtlGetSystemGlobalData InterruptTime 2");
    CHECK(st == 0 && it2 >= it1, "InterruptTime monotonic");

    /* Invalid IDs, wrong sizes, NULL buffer, RO buffer */
    XMM_GUARD_BEGIN();
    st = pGSGD(0, buf, 8);
    XMM_GUARD_END("RtlGetSystemGlobalData id=0");
    CHECK(st == ST_INV_PARAM, "id=0 -> INVALID_PARAMETER (0x%lx)", (unsigned long)st);

    XMM_GUARD_BEGIN();
    st = pGSGD(20, buf, 8);
    XMM_GUARD_END("RtlGetSystemGlobalData id=20");
    CHECK(st == ST_INV_PARAM, "id=20 -> INVALID_PARAMETER (0x%lx)", (unsigned long)st);

    XMM_GUARD_BEGIN();
    st = pGSGD(2, buf, 4);
    XMM_GUARD_END("RtlGetSystemGlobalData id=2 bad sz");
    CHECK(st == ST_INV_BUFSZ, "id=2 sz=4 -> INVALID_BUFFER_SIZE (0x%lx)", (unsigned long)st);

    XMM_GUARD_BEGIN();
    st = pGSGD(15, buf, 4);
    XMM_GUARD_END("RtlGetSystemGlobalData id=15 bad sz");
    CHECK(st == ST_INV_BUFSZ, "id=15 sz=4 -> INVALID_BUFFER_SIZE (0x%lx)", (unsigned long)st);

    XMM_GUARD_BEGIN();
    st = pGSGD(7, NULL, 4);
    XMM_GUARD_END("RtlGetSystemGlobalData NULL buf");
    CHECK(st == ST_INV_PARAM, "NULL buf -> INVALID_PARAMETER (0x%lx)", (unsigned long)st);

    if (ro_page) {
        XMM_GUARD_BEGIN();
        st = pGSGD(7, ro_page, 4);
        XMM_GUARD_END("RtlGetSystemGlobalData RO buf id=7");
        CHECK(st == ST_ACC_VIOL, "RO buf id=7 -> ACCESS_VIOLATION (0x%lx)", (unsigned long)st);

        XMM_GUARD_BEGIN();
        st = pGSGD(15, ro_page, 520);
        XMM_GUARD_END("RtlGetSystemGlobalData RO buf id=15");
        CHECK(st == ST_ACC_VIOL, "RO buf id=15 -> ACCESS_VIOLATION (0x%lx)", (unsigned long)st);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }
}

int main(int argc, char **argv)
{
    const char *ctrl_dir = (argc >= 2) ? argv[1] : NULL;
    test_xinput_battery_and_wgi_vibration(ctrl_dir);
    test_rcu();
    test_rtl_get_system_global_data();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H90_P1_PERF4_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H90_P1_PERF4_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
