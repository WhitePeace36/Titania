/*
 * Hunt-9 Wave 1D regression test:
 *  - H9A-1 & H9A-2: winmm joyGet*, DirectInput8 EnumDevices / IDirectInputJoyConfig8,
 *                   GetRawInputDeviceList, and HID open on a tight 64 KiB fiber stack
 *                   (previously overflowed 64 KiB stack with 32.2-65.8 KiB frames).
 *  - H9A-4: i386/x64 hot clocks (timeGetTime, timeGetSystemTime, msg.time,
 *           GetLastInputInfo, QueryUnbiasedInterruptTimePrecise).
 *  - H9P-4: 0-spill fast paths parity for DirectInputDevice8::Poll, SetCursorPos /
 *           GetPhysicalCursorPos, MsgWaitForMultipleObjectsEx, NtQueryIoCompletion,
 *           IXAudio2SourceVoice::GetState, and WASAPI GetCurrentPadding / GetBuffer /
 *           ReleaseBuffer.
 *  - H9P-5: XInput / DirectInput / HID input_thread sanity.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- Minimal GUIDs & COM vtables (no extra link libs required) ---- */
static const GUID kIID_IDirectInput8W = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID kIID_IDirectInputJoyConfig8 = { 0xEB0D7DFA, 0x1990, 0x4F27, { 0xB4, 0xD6, 0xED, 0xF2, 0xEE, 0xC4, 0xA4, 0x4C } };
static const GUID kGUID_SysKeyboard = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID kGUID_Key = { 0x55728220, 0xD33C, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID kCLSID_MMDeviceEnumerator = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
static const GUID kIID_IMMDeviceEnumerator = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
static const GUID kIID_IAudioClient = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 } };
static const GUID kIID_IAudioRenderClient = { 0xF294ACFC, 0x3146, 0x4483, { 0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2 } };

typedef struct { const GUID *pguid; DWORD dwOfs, dwType, dwFlags; } DIOBJFMT_;
typedef struct { DWORD dwSize, dwObjSize, dwFlags, dwDataSize, dwNumObjs; DIOBJFMT_ *rgodf; } DIDATAFMT_;

typedef struct DI8W_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateDevice)(void *, const GUID *, void **, void *);
    HRESULT (WINAPI *EnumDevices)(void *, DWORD, BOOL (WINAPI *)(const void *, void *), void *, DWORD);
} DI8W_Vtbl;
typedef struct { DI8W_Vtbl *lpVtbl; } DI8W_;

typedef struct DIJC8_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Acquire)(void *);
    HRESULT (WINAPI *Unacquire)(void *);
    HRESULT (WINAPI *SetCooperativeLevel)(void *, HWND, DWORD);
    HRESULT (WINAPI *SendNotify)(void *);
    HRESULT (WINAPI *EnumTypes)(void *, BOOL (WINAPI *)(const WCHAR *, void *), void *);
    HRESULT (WINAPI *GetTypeInfo)(void *, const WCHAR *, void *, DWORD);
} DIJC8_Vtbl;
typedef struct { DIJC8_Vtbl *lpVtbl; } DIJC8_;

typedef struct DIDev8W_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *GetCapabilities;
    void   *EnumObjects;
    void   *GetProperty;
    void   *SetProperty;
    HRESULT (WINAPI *Acquire)(void *);
    HRESULT (WINAPI *Unacquire)(void *);
    HRESULT (WINAPI *GetDeviceState)(void *, DWORD, void *);
    void   *GetDeviceData;
    HRESULT (WINAPI *SetDataFormat)(void *, const DIDATAFMT_ *);
    void   *SetEventNotification;
    HRESULT (WINAPI *SetCooperativeLevel)(void *, HWND, DWORD);
    void   *GetObjectInfo;
    void   *GetDeviceInfo;
    void   *RunControlPanel;
    void   *Initialize;
    void   *CreateEffect;
    void   *EnumEffects;
    void   *GetEffectInfo;
    void   *GetForceFeedbackState;
    void   *SendForceFeedbackCommand;
    void   *EnumCreatedEffectObjects;
    void   *Escape;
    HRESULT (WINAPI *Poll)(void *);
} DIDev8W_Vtbl;
typedef struct { DIDev8W_Vtbl *lpVtbl; } DIDev8W_;

static BOOL WINAPI enum_dev_cb(const void *inst, void *ctx)
{
    (void)inst;
    (*(int *)ctx)++;
    return TRUE;
}
static BOOL WINAPI enum_type_cb(const WCHAR *name, void *ctx)
{
    (void)name;
    (*(int *)ctx)++;
    return TRUE;
}

/* ---- 1. H9A-1 & H9A-2: Tight 64 KiB fiber stack safety & stack-growth bound ---- */
typedef UINT (WINAPI *joyGetNumDevs_t)(void);
typedef MMRESULT (WINAPI *joyGetDevCapsW_t)(UINT_PTR, LPJOYCAPSW, UINT);
typedef MMRESULT (WINAPI *joyGetPosEx_t)(UINT, LPJOYINFOEX);
typedef HRESULT (WINAPI *DirectInput8Create_t)(HINSTANCE, DWORD, const GUID *, void **, void *);

typedef struct {
    void *main_fiber;
    int which;
    int completed;
    int enum_devs;
    int enum_types;
    SIZE_T stack_used;
    joyGetNumDevs_t pNum;
    joyGetDevCapsW_t pCaps;
    joyGetPosEx_t pPos;
    DI8W_ *di;
    DIJC8_ *jc8;
} FiberCtx;

static uintptr_t cur_stack_limit(void)
{
    return (uintptr_t)((NT_TIB *)NtCurrentTeb())->StackLimit;
}

static void WINAPI tight_stack_fiber(void *param)
{
    FiberCtx *ctx = (FiberCtx *)param;
    uintptr_t lim0 = cur_stack_limit();

    if (ctx->which == 0) {
        /* H9A-1: winmm_joy refresh() previously allocated 65.8 KiB on the guest stack */
        if (ctx->pNum) {
            UINT nd = ctx->pNum();
            CHECK(nd >= 16, "joyGetNumDevs=%u", nd);
        }
        if (ctx->pCaps) {
            JOYCAPSW jc;
            memset(&jc, 0, sizeof jc);
            MMRESULT r1 = ctx->pCaps((UINT_PTR)-1, &jc, sizeof jc);
            CHECK(r1 == JOYERR_NOERROR, "joyGetDevCapsW(-1) -> %u", (unsigned)r1);
            (void)ctx->pCaps(0, &jc, sizeof jc);
        }
        if (ctx->pPos) {
            JOYINFOEX ji;
            memset(&ji, 0, sizeof ji);
            ji.dwSize = sizeof ji;
            ji.dwFlags = JOY_RETURNALL;
            (void)ctx->pPos(0, &ji);
        }
    } else if (ctx->which == 1) {
        /* H9A-2: user32_rawinput.cpp raw_joysticks() previously allocated 32.9 KiB on stack */
        UINT nraw = 0;
        UINT rr = GetRawInputDeviceList(NULL, &nraw, sizeof(RAWINPUTDEVICELIST));
        CHECK(rr == 0 && nraw >= 2, "GetRawInputDeviceList count=%u rr=%u", nraw, rr);
        if (nraw > 0 && nraw <= 32) {
            RAWINPUTDEVICELIST list[32];
            UINT got = GetRawInputDeviceList(list, &nraw, sizeof(RAWINPUTDEVICELIST));
            CHECK(got != (UINT)-1 && got >= 2, "GetRawInputDeviceList list got=%u", got);
        }
    } else if (ctx->which == 2) {
        /* H9A-2: dinput.cpp all_devices(), JoyConfig8::EnumTypes(), JoyConfig8::GetTypeInfo() (33-68 KiB) */
        if (ctx->di) {
            HRESULT hr = ctx->di->lpVtbl->EnumDevices(ctx->di, 0 /* DI8DEVCLASS_ALL */, enum_dev_cb, &ctx->enum_devs, 0);
            CHECK(SUCCEEDED(hr) && ctx->enum_devs >= 2, "DI8 EnumDevices hr=0x%lx n=%d", (unsigned long)hr, ctx->enum_devs);
        }
        if (ctx->jc8) {
            HRESULT ehr = ctx->jc8->lpVtbl->EnumTypes(ctx->jc8, enum_type_cb, &ctx->enum_types);
            CHECK(SUCCEEDED(ehr), "JoyConfig8::EnumTypes hr=0x%lx", (unsigned long)ehr);
            BYTE ti[1088];
            memset(ti, 0, sizeof ti);
            *(DWORD *)ti = 1088;
            (void)ctx->jc8->lpVtbl->GetTypeInfo(ctx->jc8, L"VID_0000&PID_0000", ti, 0x1);
        }
    } else {
        /* H9A-2: hid.cpp tt_hid_open() previously allocated 32.9 KiB on stack */
        HANDLE hf = CreateFileW(L"\\\\?\\hid#vid_0000&pid_0000#nonexistent#{4d1e55b2-f16f-11cf-88cb-001111000030}",
                                GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
    }

    uintptr_t lim1 = cur_stack_limit();
    ctx->stack_used = lim0 > lim1 ? (SIZE_T)(lim0 - lim1) : 0;
    ctx->completed = 1;
    SwitchToFiber(ctx->main_fiber);
}

static void run_stack_probe_fiber(FiberCtx *ctx, int which, const char *label, SIZE_T max_stack)
{
    ctx->which = which;
    ctx->completed = 0;
    ctx->stack_used = 0;
    void *fib = CreateFiberEx(4096, 65536, 0, tight_stack_fiber, ctx);
    CHECK(fib != NULL, "CreateFiberEx(%s)", label);
    if (fib) {
        SwitchToFiber(fib);
        DeleteFiber(fib);
    }
    CHECK(ctx->completed == 1, "%s completed on 64 KiB fiber", label);
    CHECK(ctx->stack_used < max_stack, "%s committed %lu B of stack (must be < %lu B)",
          label, (unsigned long)ctx->stack_used, (unsigned long)max_stack);
}

static void test_tight_fiber_stack(void)
{
    void *main_fib = ConvertThreadToFiber(NULL);
    CHECK(main_fib != NULL, "ConvertThreadToFiber");
    if (!main_fib) return;

    /* Pre-load DLLs and warm one-time runtime init on the main fiber so each probe fiber
     * measures only the target API's own stack consumption. */
    FiberCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.main_fiber = main_fib;

    HMODULE hWinmm = LoadLibraryA("winmm.dll");
    if (hWinmm) {
        ctx.pNum  = (joyGetNumDevs_t)(void *)GetProcAddress(hWinmm, "joyGetNumDevs");
        ctx.pCaps = (joyGetDevCapsW_t)(void *)GetProcAddress(hWinmm, "joyGetDevCapsW");
        ctx.pPos  = (joyGetPosEx_t)(void *)GetProcAddress(hWinmm, "joyGetPosEx");
    }
    HMODULE hDi = LoadLibraryA("dinput8.dll");
    if (hDi) {
        DirectInput8Create_t pCreate = (DirectInput8Create_t)(void *)GetProcAddress(hDi, "DirectInput8Create");
        if (pCreate && SUCCEEDED(pCreate(GetModuleHandleW(NULL), 0x0800, &kIID_IDirectInput8W, (void **)&ctx.di, NULL)) && ctx.di)
            (void)ctx.di->lpVtbl->QueryInterface(ctx.di, &kIID_IDirectInputJoyConfig8, (void **)&ctx.jc8);
    }
    /* Warm one-time user32/xinput/hid/CreateFileW init on main fiber */
    {
        UINT n = 0;
        (void)GetRawInputDeviceList(NULL, &n, sizeof(RAWINPUTDEVICELIST));
        HANDLE hnul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (hnul != INVALID_HANDLE_VALUE) CloseHandle(hnul);
    }

    run_stack_probe_fiber(&ctx, 0, "winmm_joy", 24576);
    run_stack_probe_fiber(&ctx, 1, "rawinput_list", 24576);
    run_stack_probe_fiber(&ctx, 2, "dinput_enum_joycfg", 24576);
    run_stack_probe_fiber(&ctx, 3, "hid_open", 36864);

    if (ctx.jc8) ctx.jc8->lpVtbl->Release(ctx.jc8);
    if (ctx.di) ctx.di->lpVtbl->Release(ctx.di);
    ConvertFiberToThread();
}

/* ---- 2. H9A-4: Hot clock parity ---- */
static void test_hot_clocks(void)
{
    HMODULE hWinmm = LoadLibraryA("winmm.dll");
    CHECK(hWinmm != NULL, "load winmm.dll");
    if (hWinmm) {
        typedef DWORD (WINAPI *timeGetTime_t)(void);
        typedef MMRESULT (WINAPI *timeGetSystemTime_t)(LPMMTIME, UINT);
        timeGetTime_t pTgt = (timeGetTime_t)(void *)GetProcAddress(hWinmm, "timeGetTime");
        timeGetSystemTime_t pTgst = (timeGetSystemTime_t)(void *)GetProcAddress(hWinmm, "timeGetSystemTime");
        CHECK(pTgt && pTgst, "resolve timeGetTime & timeGetSystemTime");
        if (pTgt && pTgst) {
            DWORD prev = pTgt();
            for (int i = 0; i < 200; i++) {
                DWORD cur = pTgt();
                CHECK((int32_t)(cur - prev) >= 0, "timeGetTime monotonic: prev=%lu cur=%lu", (unsigned long)prev, (unsigned long)cur);
                prev = cur;
            }
            DWORD gtc = GetTickCount();
            CHECK(abs((int32_t)(prev - gtc)) < 500, "timeGetTime matches GetTickCount (%lu vs %lu)", (unsigned long)prev, (unsigned long)gtc);

            MMTIME mmt;
            memset(&mmt, 0xCC, sizeof mmt);
            CHECK(pTgst(NULL, sizeof mmt) == MMSYSERR_INVALPARAM, "timeGetSystemTime(NULL) -> INVALPARAM");
            CHECK(pTgst(&mmt, 4) == 0 && mmt.wType == 0xCCCCCCCCu, "timeGetSystemTime short size leaves buffer untouched");
            CHECK(pTgst(&mmt, sizeof mmt) == 0 && mmt.wType == TIME_MS, "timeGetSystemTime TIME_MS");
            CHECK(abs((int32_t)(mmt.u.ms - GetTickCount())) < 500, "timeGetSystemTime ms matches GetTickCount");
        }
    }

    LASTINPUTINFO lii;
    memset(&lii, 0, sizeof lii);
    lii.cbSize = 4;
    CHECK(!GetLastInputInfo(&lii), "GetLastInputInfo bad cbSize");
    lii.cbSize = sizeof lii;
    CHECK(GetLastInputInfo(&lii), "GetLastInputInfo valid");

    /* msg.time parity via PostThreadMessageW -> PeekMessageW */
    MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    DWORD t0 = GetTickCount();
    CHECK(PostThreadMessageW(GetCurrentThreadId(), WM_APP + 0x44, 1, 2), "PostThreadMessageW");
    memset(&m, 0, sizeof m);
    CHECK(PeekMessageW(&m, NULL, WM_APP + 0x44, WM_APP + 0x44, PM_REMOVE), "PeekMessageW msg.time");
    CHECK(abs((int32_t)(m.time - t0)) < 500, "msg.time matches GetTickCount (%lu vs %lu)", (unsigned long)m.time, (unsigned long)t0);

    HMODULE hKb = LoadLibraryA("kernelbase.dll");
    if (hKb) {
        typedef void (WINAPI *qit_t)(PULONGLONG);
        qit_t pIntr = (qit_t)(void *)GetProcAddress(hKb, "QueryInterruptTimePrecise");
        qit_t pUnb  = (qit_t)(void *)GetProcAddress(hKb, "QueryUnbiasedInterruptTimePrecise");
        if (pIntr && pUnb) {
            ULONGLONG u1 = 0, u2 = 0, i2 = 0;
            pUnb(&u1);
            pUnb(&u2);
            pIntr(&i2);
            CHECK(u2 >= u1, "QueryUnbiasedInterruptTimePrecise monotonic");
            CHECK(i2 + 10000000ull >= u2, "QueryInterruptTimePrecise coherent with unbiased");
        }
    }
}

/* ---- 3. H9P-4: Fast-path parity ---- */
static void test_dinput_poll_parity(void)
{
    HMODULE hDi = LoadLibraryA("dinput8.dll");
    CHECK(hDi != NULL, "load dinput8.dll");
    if (!hDi) return;
    typedef HRESULT (WINAPI *DirectInput8Create_t)(HINSTANCE, DWORD, const GUID *, void **, void *);
    DirectInput8Create_t pCreate = (DirectInput8Create_t)(void *)GetProcAddress(hDi, "DirectInput8Create");
    DI8W_ *di = NULL;
    CHECK(pCreate && SUCCEEDED(pCreate(GetModuleHandleW(NULL), 0x0800, &kIID_IDirectInput8W, (void **)&di, NULL)) && di, "DirectInput8Create");
    if (!di) return;
    DIDev8W_ *dev = NULL;
    CHECK(SUCCEEDED(di->lpVtbl->CreateDevice(di, &kGUID_SysKeyboard, (void **)&dev, NULL)) && dev, "CreateDevice(SysKeyboard)");
    if (dev) {
        DIOBJFMT_ objs[4];
        for (int i = 0; i < 4; i++) {
            objs[i].pguid = &kGUID_Key;
            objs[i].dwOfs = (DWORD)i;
            objs[i].dwType = 0x00000004u | 0x80000000u | ((DWORD)(i + 1) << 8); /* DIDFT_BUTTON | OPTIONAL | inst */
            objs[i].dwFlags = 0;
        }
        DIDATAFMT_ df = { sizeof(DIDATAFMT_), sizeof(DIOBJFMT_), 0x1, 4, 4, objs };
        CHECK(SUCCEEDED(dev->lpVtbl->SetDataFormat(dev, &df)), "SetDataFormat");
        CHECK(SUCCEEDED(dev->lpVtbl->SetCooperativeLevel(dev, NULL, 0x2 | 0x8 /* NONEXCLUSIVE | BACKGROUND */)), "SetCooperativeLevel");
        CHECK(dev->lpVtbl->Poll(dev) == (HRESULT)0x8007000Cu /* DIERR_NOTACQUIRED */, "Poll before Acquire");
        CHECK(SUCCEEDED(dev->lpVtbl->Acquire(dev)), "Acquire");
        for (int i = 0; i < 32; i++)
            CHECK(dev->lpVtbl->Poll(dev) == 1 /* DI_NOEFFECT */, "Poll acquired #%d", i);
        CHECK(SUCCEEDED(dev->lpVtbl->Unacquire(dev)), "Unacquire");
        CHECK(dev->lpVtbl->Poll(dev) == (HRESULT)0x8007000Cu /* DIERR_NOTACQUIRED */, "Poll after Unacquire");
        dev->lpVtbl->Release(dev);
    }
    di->lpVtbl->Release(di);
}

static void test_cursor_and_msgwait_parity(void)
{
    CHECK(SetCursorPos(123, 234), "SetCursorPos(123,234)");
    POINT p1 = { -1, -1 }, p2 = { -1, -1 };
    CHECK(GetCursorPos(&p1) && p1.x == 123 && p1.y == 234, "GetCursorPos=(%ld,%ld)", (long)p1.x, (long)p1.y);
    CHECK(GetPhysicalCursorPos(&p2) && p2.x == 123 && p2.y == 234, "GetPhysicalCursorPos=(%ld,%ld)", (long)p2.x, (long)p2.y);
    CHECK(SetCursorPos(321, 111), "SetCursorPos(321,111)");
    CHECK(GetPhysicalCursorPos(&p2) && p2.x == 321 && p2.y == 111, "GetPhysicalCursorPos #2=(%ld,%ld)", (long)p2.x, (long)p2.y);
    SetLastError(0);
    CHECK(!GetPhysicalCursorPos(NULL) && GetLastError() == ERROR_NOACCESS, "GetPhysicalCursorPos(NULL)");

    /* Exercise PMv2 g_phys_eq_pm 0-spill fast path in GetPhysicalCursorPos */
    {
        typedef BOOL (WINAPI *SetProcDpiCtx_t)(HANDLE);
        SetProcDpiCtx_t pSetDpi = (SetProcDpiCtx_t)(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "SetProcessDpiAwarenessContext");
        if (pSetDpi) {
            pSetDpi((HANDLE)(intptr_t)-4 /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */);
            /* First call populates g_phys_eq_pm = true; subsequent calls take the 0-spill fast path. */
            CHECK(GetPhysicalCursorPos(&p2) && p2.x == 321 && p2.y == 111, "PMv2 GetPhysicalCursorPos prime=(%ld,%ld)", (long)p2.x, (long)p2.y);
            for (int i = 0; i < 64; i++)
                CHECK(GetPhysicalCursorPos(&p2) && p2.x == 321 && p2.y == 111, "PMv2 GetPhysicalCursorPos fast #%d=(%ld,%ld)", i, (long)p2.x, (long)p2.y);
            CHECK(SetCursorPos(200, 150), "PMv2 SetCursorPos(200,150)");
            CHECK(GetPhysicalCursorPos(&p2) && p2.x == 200 && p2.y == 150, "PMv2 GetPhysicalCursorPos after move=(%ld,%ld)", (long)p2.x, (long)p2.y);
        }
    }

    /* MsgWaitForMultipleObjectsEx fast path */
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}
    SetLastError(0);
    CHECK(MsgWaitForMultipleObjectsEx(64, NULL, 0, QS_ALLINPUT, 0) == WAIT_FAILED &&
          GetLastError() == ERROR_INVALID_PARAMETER, "MsgWait bad count");
    CHECK(MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, 0) == WAIT_TIMEOUT, "MsgWait empty ms=0 -> TIMEOUT");
    CHECK(MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, MWMO_INPUTAVAILABLE) == WAIT_TIMEOUT, "MsgWait empty avail -> TIMEOUT");
    CHECK(PostThreadMessageW(GetCurrentThreadId(), WM_APP + 0x55, 0, 0), "PostThreadMessageW for MsgWait");
    CHECK(MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, 0) == WAIT_OBJECT_0, "MsgWait ready ms=0 -> OBJECT_0");
    /* PeekMessageW PM_NOREMOVE clears q->changed, leaving msg queued for MWMO_INPUTAVAILABLE only */
    CHECK(PeekMessageW(&m, NULL, WM_APP + 0x55, WM_APP + 0x55, PM_NOREMOVE), "PeekMessageW NOREMOVE");
    CHECK(MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, 0) == WAIT_TIMEOUT, "MsgWait after NOREMOVE -> TIMEOUT");
    CHECK(MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, MWMO_INPUTAVAILABLE) == WAIT_OBJECT_0, "MsgWait after NOREMOVE + INPUTAVAILABLE -> OBJECT_0");
    CHECK(PeekMessageW(&m, NULL, WM_APP + 0x55, WM_APP + 0x55, PM_REMOVE), "drain MsgWait msg");
    CHECK(MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, MWMO_INPUTAVAILABLE) == WAIT_TIMEOUT, "MsgWait drained -> TIMEOUT");
}

static void test_nt_query_iocp_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *NtQueryIoCompletion_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    NtQueryIoCompletion_t pQ = (NtQueryIoCompletion_t)(void *)GetProcAddress(nt, "NtQueryIoCompletion");
    CHECK(pQ != NULL, "resolve NtQueryIoCompletion");
    if (!pQ) return;

    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(port != NULL, "CreateIoCompletionPort");
    if (!port) return;

    ULONG depth = 0x55AAu, rl = 0xDEADu;
    CHECK(pQ(port, 1, &depth, sizeof depth, &rl) == (LONG)0xC0000003u, "NtQueryIoCompletion bad class");
    CHECK(pQ(port, 0, &depth, 2, &rl) == (LONG)0xC0000004u && rl == 0xDEADu, "NtQueryIoCompletion short len preserves rl");
    CHECK(pQ((HANDLE)(LONG_PTR)-1, 0, &depth, sizeof depth, &rl) == (LONG)0xC0000024u, "NtQueryIoCompletion(-1) -> OBJECT_TYPE_MISMATCH");
    CHECK(pQ((HANDLE)(ULONG_PTR)0xDEAD, 0, &depth, sizeof depth, &rl) == (LONG)0xC0000008u, "NtQueryIoCompletion(bad) -> INVALID_HANDLE");
    CHECK(pQ(port, 0, NULL, sizeof depth, &rl) == (LONG)0xC0000005u, "NtQueryIoCompletion(NULL buf) -> AV");

    CHECK(pQ(port, 0, &depth, sizeof depth, &rl) == 0 && depth == 0 && rl == 4, "NtQueryIoCompletion depth=0");
    for (int i = 0; i < 3; i++) CHECK(PostQueuedCompletionStatus(port, (DWORD)i, (ULONG_PTR)i, NULL), "PQCS #%d", i);
    rl = 0;
    CHECK(pQ(port, 0, &depth, sizeof depth, &rl) == 0 && depth == 3 && rl == 4, "NtQueryIoCompletion depth=3 (got %lu)", (unsigned long)depth);
    for (int i = 0; i < 3; i++) {
        DWORD nb = 0; ULONG_PTR k = 0; LPOVERLAPPED ov = NULL;
        CHECK(GetQueuedCompletionStatus(port, &nb, &k, &ov, 1000), "GQCS #%d", i);
    }
    CHECK(pQ(port, 0, &depth, sizeof depth, NULL) == 0 && depth == 0, "NtQueryIoCompletion depth=0 retlen=NULL");
    CloseHandle(port);
}

/* ---- Minimal XAudio2 & WASAPI vtables ---- */
#pragma pack(push, 1)
typedef struct {
    UINT32 Flags, AudioBytes; const BYTE *pAudioData;
    UINT32 PlayBegin, PlayLength, LoopBegin, LoopLength, LoopCount;
    void *pContext;
} XA2_BUF_;
typedef struct { void *pCurrentBufferContext; UINT32 BuffersQueued; UINT64 SamplesPlayed; } XA2_STATE_;
#pragma pack(pop)

typedef struct XA2_Src_Vtbl {
    void *GetVoiceDetails; void *SetOutputVoices; void *SetEffectChain; void *EnableEffect; void *DisableEffect;
    void *GetEffectState; void *SetEffectParameters; void *GetEffectParameters; void *SetFilterParameters;
    void *GetFilterParameters; void *SetOutputFilterParameters; void *GetOutputFilterParameters; void *SetVolume;
    void *GetVolume; void *SetChannelVolumes; void *GetChannelVolumes; void *SetOutputMatrix; void *GetOutputMatrix;
    void (WINAPI *DestroyVoice)(void *);
    HRESULT (WINAPI *Start)(void *, UINT32, UINT32);
    HRESULT (WINAPI *Stop)(void *, UINT32, UINT32);
    HRESULT (WINAPI *SubmitSourceBuffer)(void *, const XA2_BUF_ *, const void *);
    HRESULT (WINAPI *FlushSourceBuffers)(void *);
    HRESULT (WINAPI *Discontinuity)(void *);
    HRESULT (WINAPI *ExitLoop)(void *, UINT32);
    void (WINAPI *GetState)(void *, XA2_STATE_ *, UINT32);
} XA2_Src_Vtbl;
typedef struct { XA2_Src_Vtbl *lpVtbl; } XA2_Src_;

typedef struct XA2_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *RegisterForCallbacks; void *UnregisterForCallbacks;
    HRESULT (WINAPI *CreateSourceVoice)(void *, XA2_Src_ **, const WAVEFORMATEX *, UINT32, float, void *, const void *, const void *);
    void *CreateSubmixVoice;
    HRESULT (WINAPI *CreateMasteringVoice)(void *, void **, UINT32, UINT32, UINT32, const WCHAR *, const void *, int);
} XA2_Vtbl;
typedef struct { XA2_Vtbl *lpVtbl; } XA2_;

static void test_xaudio2_getstate_parity(void)
{
    HMODULE hx = LoadLibraryA("xaudio2_9.dll");
    CHECK(hx != NULL, "load xaudio2_9.dll");
    if (!hx) return;
    typedef HRESULT (WINAPI *XAudio2Create_t)(XA2_ **, UINT32, UINT32);
    XAudio2Create_t pCreate = (XAudio2Create_t)(void *)GetProcAddress(hx, "XAudio2Create");
    XA2_ *xa = NULL;
    CHECK(pCreate && SUCCEEDED(pCreate(&xa, 0, 1)) && xa, "XAudio2Create");
    if (!xa) return;
    void *mv = NULL;
    CHECK(SUCCEEDED(xa->lpVtbl->CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, 0)) && mv, "CreateMasteringVoice");
    if (mv) {
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
        XA2_Src_ *sv = NULL;
        CHECK(SUCCEEDED(xa->lpVtbl->CreateSourceVoice(xa, &sv, &wf, 0, 2.0f, NULL, NULL, NULL)) && sv, "CreateSourceVoice");
        if (sv) {
            XA2_STATE_ st;
            memset(&st, 0xAA, sizeof st);
            sv->lpVtbl->GetState(sv, &st, 0);
            CHECK(st.pCurrentBufferContext == NULL && st.BuffersQueued == 0 && st.SamplesPlayed == 0,
                  "SourceVoice::GetState empty (q=%u)", st.BuffersQueued);
            sv->lpVtbl->GetState(sv, NULL, 0); /* NULL safe */

            static BYTE pcm[256];
            XA2_BUF_ b;
            memset(&b, 0, sizeof b);
            b.AudioBytes = sizeof pcm;
            b.pAudioData = pcm;
            b.pContext = (void *)(uintptr_t)0x1234u;
            CHECK(SUCCEEDED(sv->lpVtbl->SubmitSourceBuffer(sv, &b, NULL)), "SubmitSourceBuffer");
            st.SamplesPlayed = 0xCAFEBABE12345678ULL;
            sv->lpVtbl->GetState(sv, &st, 0x0100 /* XAUDIO2_VOICE_NOSAMPLESPLAYED */);
            CHECK(st.pCurrentBufferContext == (void *)(uintptr_t)0x1234u &&
                  st.BuffersQueued == 1 &&
                  st.SamplesPlayed == 0xCAFEBABE12345678ULL,
                  "SourceVoice::GetState NOSAMPLESPLAYED");
            sv->lpVtbl->GetState(sv, &st, 0);
            CHECK(st.SamplesPlayed == 0 && st.BuffersQueued == 1, "SourceVoice::GetState full");
            /* Submit a second buffer, verify BuffersQueued == 2, then FlushSourceBuffers -> 0 */
            b.pContext = (void *)(uintptr_t)0x5678u;
            CHECK(SUCCEEDED(sv->lpVtbl->SubmitSourceBuffer(sv, &b, NULL)), "SubmitSourceBuffer #2");
            sv->lpVtbl->GetState(sv, &st, 0);
            CHECK(st.pCurrentBufferContext == (void *)(uintptr_t)0x1234u && st.BuffersQueued == 2,
                  "SourceVoice::GetState 2 queued (ctx=%p q=%u)", st.pCurrentBufferContext, st.BuffersQueued);
            CHECK(SUCCEEDED(sv->lpVtbl->FlushSourceBuffers(sv)), "FlushSourceBuffers");
            sv->lpVtbl->GetState(sv, &st, 0);
            CHECK(st.pCurrentBufferContext == NULL && st.BuffersQueued == 0,
                  "SourceVoice::GetState after Flush (ctx=%p q=%u)", st.pCurrentBufferContext, st.BuffersQueued);
            sv->lpVtbl->DestroyVoice(sv);
        }
        ((XA2_Src_ *)mv)->lpVtbl->DestroyVoice(mv);
    }
    xa->lpVtbl->Release(xa);
}

typedef struct MMDevEnum_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *EnumAudioEndpoints;
    HRESULT (WINAPI *GetDefaultAudioEndpoint)(void *, int, int, void **);
} MMDevEnum_Vtbl;
typedef struct { MMDevEnum_Vtbl *lpVtbl; } MMDevEnum_;

typedef struct MMDev_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Activate)(void *, const GUID *, DWORD, void *, void **);
} MMDev_Vtbl;
typedef struct { MMDev_Vtbl *lpVtbl; } MMDev_;

typedef struct AudioClient_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, int, DWORD, LONGLONG, LONGLONG, const WAVEFORMATEX *, const GUID *);
    HRESULT (WINAPI *GetBufferSize)(void *, UINT32 *);
    HRESULT (WINAPI *GetStreamLatency)(void *, LONGLONG *);
    HRESULT (WINAPI *GetCurrentPadding)(void *, UINT32 *);
    void *IsFormatSupported;
    HRESULT (WINAPI *GetMixFormat)(void *, WAVEFORMATEX **);
    void *GetDevicePeriod;
    HRESULT (WINAPI *Start)(void *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Reset)(void *);
    void *SetEventHandle;
    HRESULT (WINAPI *GetService)(void *, const GUID *, void **);
} AudioClient_Vtbl;
typedef struct { AudioClient_Vtbl *lpVtbl; } AudioClient_;

typedef struct RenderClient_Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, UINT32, BYTE **);
    HRESULT (WINAPI *ReleaseBuffer)(void *, UINT32, DWORD);
} RenderClient_Vtbl;
typedef struct { RenderClient_Vtbl *lpVtbl; } RenderClient_;

static void test_wasapi_render_parity(void)
{
    HMODULE hOle = LoadLibraryA("ole32.dll");
    CHECK(hOle != NULL, "load ole32.dll");
    if (!hOle) return;
    typedef HRESULT (WINAPI *CoInitEx_t)(void *, DWORD);
    typedef void    (WINAPI *CoUninit_t)(void);
    typedef HRESULT (WINAPI *CoCreateInst_t)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef void    (WINAPI *CoFree_t)(void *);
    CoInitEx_t pInit = (CoInitEx_t)(void *)GetProcAddress(hOle, "CoInitializeEx");
    CoUninit_t pUninit = (CoUninit_t)(void *)GetProcAddress(hOle, "CoUninitialize");
    CoCreateInst_t pCci = (CoCreateInst_t)(void *)GetProcAddress(hOle, "CoCreateInstance");
    CoFree_t pFree = (CoFree_t)(void *)GetProcAddress(hOle, "CoTaskMemFree");
    if (!pInit || !pUninit || !pCci || !pFree) return;

    HRESULT hr = pInit(NULL, 0 /* COINIT_MULTITHREADED */);
    CHECK(SUCCEEDED(hr) || hr == (HRESULT)0x80010106u, "CoInitializeEx hr=0x%lx", (unsigned long)hr);
    MMDevEnum_ *en = NULL;
    CHECK(SUCCEEDED(pCci(&kCLSID_MMDeviceEnumerator, NULL, 23, &kIID_IMMDeviceEnumerator, (void **)&en)) && en, "CoCreateInstance MMDeviceEnumerator");
    if (en) {
        MMDev_ *dev = NULL;
        CHECK(SUCCEEDED(en->lpVtbl->GetDefaultAudioEndpoint(en, 0 /* eRender */, 0 /* eConsole */, (void **)&dev)) && dev, "GetDefaultAudioEndpoint");
        if (dev) {
            AudioClient_ *ac = NULL;
            CHECK(SUCCEEDED(dev->lpVtbl->Activate(dev, &kIID_IAudioClient, 23, NULL, (void **)&ac)) && ac, "Activate IAudioClient");
            if (ac) {
                UINT32 pad = 99;
                CHECK(ac->lpVtbl->GetCurrentPadding(ac, NULL) == E_POINTER, "GetCurrentPadding(NULL)");
                CHECK(ac->lpVtbl->GetCurrentPadding(ac, &pad) == (HRESULT)0x88890001u /* AUDCLNT_E_NOT_INITIALIZED */, "GetCurrentPadding before init");

                WAVEFORMATEX *mix = NULL;
                CHECK(SUCCEEDED(ac->lpVtbl->GetMixFormat(ac, &mix)) && mix, "GetMixFormat");
                if (mix) {
                    CHECK(SUCCEEDED(ac->lpVtbl->Initialize(ac, 0 /* SHARED */, 0, 500000, 0, mix, NULL)), "AudioClient::Initialize");
                    UINT32 bsz = 0;
                    CHECK(SUCCEEDED(ac->lpVtbl->GetBufferSize(ac, &bsz)) && bsz >= 128, "GetBufferSize=%u", bsz);
                    CHECK(SUCCEEDED(ac->lpVtbl->GetCurrentPadding(ac, &pad)) && pad == 0, "GetCurrentPadding=0");
                    RenderClient_ *rc = NULL;
                    CHECK(SUCCEEDED(ac->lpVtbl->GetService(ac, &kIID_IAudioRenderClient, (void **)&rc)) && rc, "GetService IAudioRenderClient");
                    if (rc) {
                        BYTE *buf = NULL;
                        CHECK(rc->lpVtbl->GetBuffer(rc, 64, NULL) == E_POINTER, "GetBuffer(NULL)");
                        CHECK(SUCCEEDED(rc->lpVtbl->GetBuffer(rc, 64, &buf)) && buf != NULL, "GetBuffer(64)");
                        CHECK(rc->lpVtbl->GetBuffer(rc, 64, &buf) == (HRESULT)0x88890007u /* OUT_OF_ORDER */, "double GetBuffer");
                        CHECK(rc->lpVtbl->ReleaseBuffer(rc, 65, 0) == (HRESULT)0x88890009u /* INVALID_SIZE */, "ReleaseBuffer too large");
                        CHECK(SUCCEEDED(rc->lpVtbl->ReleaseBuffer(rc, 64, 2 /* SILENT */)), "ReleaseBuffer(64, SILENT)");
                        CHECK(SUCCEEDED(ac->lpVtbl->GetCurrentPadding(ac, &pad)) && pad == 64, "GetCurrentPadding=64 got=%u", pad);
                        /* Release with 0 frames */
                        CHECK(SUCCEEDED(rc->lpVtbl->GetBuffer(rc, 32, &buf)) && buf != NULL, "GetBuffer(32)");
                        CHECK(SUCCEEDED(rc->lpVtbl->ReleaseBuffer(rc, 0, 0)), "ReleaseBuffer(0)");
                        CHECK(SUCCEEDED(ac->lpVtbl->GetCurrentPadding(ac, &pad)) && pad == 64, "padding unchanged after ReleaseBuffer(0)");
                        /* Reset & verify wrap-around path */
                        CHECK(SUCCEEDED(ac->lpVtbl->Reset(ac)), "AudioClient::Reset");
                        CHECK(SUCCEEDED(ac->lpVtbl->GetCurrentPadding(ac, &pad)) && pad == 0, "padding=0 after Reset");
                        UINT32 chunk = bsz / 2;
                        CHECK(SUCCEEDED(rc->lpVtbl->GetBuffer(rc, chunk, &buf)) && buf != NULL, "GetBuffer(chunk)");
                        CHECK(SUCCEEDED(rc->lpVtbl->ReleaseBuffer(rc, chunk, 0)), "ReleaseBuffer(chunk)");
                        CHECK(SUCCEEDED(ac->lpVtbl->GetCurrentPadding(ac, &pad)) && pad == chunk, "padding=chunk");
                        rc->lpVtbl->Release(rc);
                    }
                    pFree(mix);
                }
                ac->lpVtbl->Release(ac);
            }
            dev->lpVtbl->Release(dev);
        }
        en->lpVtbl->Release(en);
    }
    if (SUCCEEDED(hr)) pUninit();
}

/* ---- 4. H9P-5: Synthetic pad batched evdev dispatch + disconnect (-1) race guard ---- */
static const GUID kGUID_XAxis = { 0xA36D02E0, 0xC9F3, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID kGUID_Button = { 0xA36D02F0, 0xC9F3, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
typedef struct { DWORD dwSize; GUID guidInstance, guidProduct; DWORD dwDevType; WCHAR tszInstanceName[260], tszProductName[260]; GUID guidFFDriver; WORD wUsagePage, wUsage; } DIDEVINSTW_;
typedef struct { GUID inst; int found; } PadFindCtx;
static BOOL WINAPI find_pad_cb(const void *p, void *ctx)
{
    const DIDEVINSTW_ *di = (const DIDEVINSTW_ *)p;
    PadFindCtx *fc = (PadFindCtx *)ctx;
    if ((di->dwDevType & 0xFFu) >= 0x14u) {
        fc->inst = di->guidInstance;
        fc->found = 1;
        return FALSE;
    }
    return TRUE;
}
static int run_pad_batch_mode(const char *sig_file)
{
    HMODULE hDi = LoadLibraryA("dinput8.dll");
    CHECK(hDi != NULL, "pad: load dinput8.dll");
    if (!hDi) return 1;
    DirectInput8Create_t pCreate = (DirectInput8Create_t)(void *)GetProcAddress(hDi, "DirectInput8Create");
    DI8W_ *di = NULL;
    CHECK(pCreate && SUCCEEDED(pCreate(GetModuleHandleW(NULL), 0x0800, &kIID_IDirectInput8W, (void **)&di, NULL)) && di, "pad: DirectInput8Create");
    if (!di) return 1;

    PadFindCtx fc = {};
    for (int t = 0; t < 200 && !fc.found; t++) {
        di->lpVtbl->EnumDevices(di, 4 /* DI8DEVCLASS_GAMECTRL */, find_pad_cb, &fc, 1 /* DIEDFL_ATTACHEDONLY */);
        if (!fc.found) Sleep(10);
    }
    CHECK(fc.found == 1, "pad: discovered synthetic joystick");
    if (fc.found) {
        DIDev8W_ *dev = NULL;
        CHECK(SUCCEEDED(di->lpVtbl->CreateDevice(di, &fc.inst, (void **)&dev, NULL)) && dev, "pad: CreateDevice");
        if (dev) {
            DIOBJFMT_ objs[2] = {
                { &kGUID_XAxis,  0, 0x00000002u | 0x00FFFF00u /* ABSAXIS | ANYINSTANCE */, 0 },
                { &kGUID_Button, 4, 0x00000004u | 0x00FFFF00u /* BUTTON  | ANYINSTANCE */, 0 },
            };
            DIDATAFMT_ df = { sizeof(DIDATAFMT_), sizeof(DIOBJFMT_), 0x1, 8, 2, objs };
            CHECK(SUCCEEDED(dev->lpVtbl->SetDataFormat(dev, &df)), "pad: SetDataFormat");
            CHECK(SUCCEEDED(dev->lpVtbl->SetCooperativeLevel(dev, NULL, 0x2 | 0x8)), "pad: SetCooperativeLevel");
            CHECK(SUCCEEDED(dev->lpVtbl->Acquire(dev)), "pad: Acquire");

            /* Signal producer to burst batched EV_ABS/EV_KEY/EV_SYN then unplug */
            HANDLE sf = CreateFileA(sig_file, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, 0, NULL);
            if (sf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(sf, "GO\n", 3, &w, NULL); CloseHandle(sf); }

            /* Wait for batched button + axis state to arrive, then for disconnect -> DIERR_INPUTLOST */
            int saw_btn = 0, saw_lost = 0;
            for (int t = 0; t < 400; t++) {
                struct { LONG x; BYTE b; BYTE pad[3]; } st = { 0, 0, {0,0,0} };
                HRESULT hr = dev->lpVtbl->GetDeviceState(dev, sizeof st, &st);
                if (hr == (HRESULT)0x8007001Eu /* DIERR_INPUTLOST */) { saw_lost = 1; break; }
                if (SUCCEEDED(hr) && (st.b & 0x80)) saw_btn = 1;
                Sleep(5);
            }
            CHECK(saw_btn == 1, "pad: observed batched EV_KEY/EV_ABS before disconnect");
            CHECK(saw_lost == 1, "pad: observed DIERR_INPUTLOST on disconnect");
            /* Subsequent polls/GetDeviceState must remain lost (no stale post-disconnect mutation) */
            for (int i = 0; i < 10; i++) {
                struct { LONG x; BYTE b; BYTE pad[3]; } st = { 0, 0, {0,0,0} };
                HRESULT hr = dev->lpVtbl->GetDeviceState(dev, sizeof st, &st);
                CHECK(hr == (HRESULT)0x8007001Eu || hr == (HRESULT)0x8007000Cu, "pad: post-disconnect hr=0x%lx", (unsigned long)hr);
            }
            dev->lpVtbl->Release(dev);
        }
    }
    di->lpVtbl->Release(di);
    if (g_fails) {
        fprintf(stderr, "TEST_H9_W1D_INPUT_ABI_CLK_1440 PAD FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H9_W1D_INPUT_ABI_CLK_1440 PAD OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--pad-batch") == 0)
        return run_pad_batch_mode(argv[2]);
    test_tight_fiber_stack();
    test_hot_clocks();
    test_dinput_poll_parity();
    test_cursor_and_msgwait_parity();
    test_nt_query_iocp_parity();
    test_xaudio2_getstate_parity();
    test_wasapi_render_parity();
    if (g_fails) {
        fprintf(stderr, "TEST_H9_W1D_INPUT_ABI_CLK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H9_W1D_INPUT_ABI_CLK_1440 OK\n");
    return 0;
}
