/* Regression test for Hunt 64B H64-WSI-03 + H64-WSI-05:
 * fault-safe guest memory copies & RO<->RW TOCTOU stress across:
 *   - user32 RawInput (GetRegisteredRawInputDevices, GetRawInputData,
 *     GetRawInputBuffer, GetRawInputDeviceList, GetRawInputDeviceInfoA/W)
 *   - DirectInput8 (IDirectInputDevice8::GetDeviceState + delta preservation,
 *     IDirectInputDevice8::GetDeviceData + queue preservation)
 *   - WinMM joystick (joyGetDevCapsA/W, joyGetPos, joyGetPosEx, joyGetThreshold)
 *   - hid.dll bad-pointer / RO/NOACCESS paths (HidD_GetHidGuid, HidD_Hello,
 *     HidD_GetAttributes, HidD_GetPreparsedData, HidD_GetConfiguration,
 *     HidD_SetConfiguration, HidD_GetFeature, HidD_SetFeature, HidD_GetNumInputBuffers)
 */
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#include <windows.h>
#include <mmsystem.h>
#include <dinput.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, GetLastError()); \
        fails++; \
    } \
} while (0)

typedef struct {
    void *page;
    volatile LONG stop;
    DWORD prot_a;
    DWORD prot_b;
} FlipCtx;

static DWORD WINAPI flip_thread(void *arg)
{
    FlipCtx *c = (FlipCtx *)arg;
    DWORD old = 0;
    int toggle = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, toggle ? c->prot_a : c->prot_b, &old);
        toggle ^= 1;
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void *alloc_page(DWORD prot)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, prot);
}

static void free_page(void *p)
{
    if (p) VirtualFree(p, 0, MEM_RELEASE);
}

static LRESULT CALLBACK raw_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return DefWindowProcW(h, m, wp, lp);
}

static void send_rel_mouse(LONG dx, LONG dy)
{
    INPUT in;
    memset(&in, 0, sizeof in);
    in.type = INPUT_MOUSE;
    in.mi.dx = dx;
    in.mi.dy = dy;
    in.mi.dwFlags = MOUSEEVENTF_MOVE;
    SendInput(1, &in, sizeof in);
}

static void test_rawinput(void)
{
    void *ro = alloc_page(PAGE_READONLY);
    void *na = alloc_page(PAGE_NOACCESS);
    void *fl = alloc_page(PAGE_READWRITE);
    CHECK(ro && na && fl);
    if (!ro || !na || !fl) { free_page(ro); free_page(na); free_page(fl); return; }

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = raw_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H64RawTestWnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"H64", WS_OVERLAPPEDWINDOW,
                                0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL);

    /* Register mouse + keyboard raw input so GetRegisteredRawInputDevices has >=2 entries */
    RAWINPUTDEVICE rids[2];
    rids[0].usUsagePage = 1; rids[0].usUsage = 2; rids[0].dwFlags = RIDEV_INPUTSINK; rids[0].hwndTarget = hwnd;
    rids[1].usUsagePage = 1; rids[1].usUsage = 6; rids[1].dwFlags = RIDEV_INPUTSINK; rids[1].hwndTarget = hwnd;
    CHECK(RegisterRawInputDevices(rids, 2, sizeof rids[0]));

    /* 1. GetRegisteredRawInputDevices: RO/NOACCESS n & d */
    UINT n = 8;
    SetLastError(0);
    CHECK(GetRegisteredRawInputDevices(NULL, (UINT *)ro, sizeof(RAWINPUTDEVICE)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRegisteredRawInputDevices(NULL, (UINT *)na, sizeof(RAWINPUTDEVICE)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRegisteredRawInputDevices((RAWINPUTDEVICE *)ro, &n, sizeof(RAWINPUTDEVICE)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRegisteredRawInputDevices((RAWINPUTDEVICE *)na, &n, sizeof(RAWINPUTDEVICE)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);

    /* 2. GetRawInputDeviceList: RO/NOACCESS n & l */
    n = 32;
    SetLastError(0);
    CHECK(GetRawInputDeviceList(NULL, (UINT *)ro, sizeof(RAWINPUTDEVICELIST)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRawInputDeviceList(NULL, (UINT *)na, sizeof(RAWINPUTDEVICELIST)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRawInputDeviceList((RAWINPUTDEVICELIST *)ro, &n, sizeof(RAWINPUTDEVICELIST)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRawInputDeviceList((RAWINPUTDEVICELIST *)na, &n, sizeof(RAWINPUTDEVICELIST)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);

    RAWINPUTDEVICELIST devs[16];
    UINT ndevs = 16;
    UINT got_devs = GetRawInputDeviceList(devs, &ndevs, sizeof(RAWINPUTDEVICELIST));
    CHECK(got_devs != (UINT)-1 && got_devs >= 2);
    HANDLE mouse_h = devs[0].hDevice;

    /* 3. GetRawInputDeviceInfoA/W: RO/NOACCESS size & data */
    UINT sz = 256;
    SetLastError(0);
    CHECK(GetRawInputDeviceInfoW(mouse_h, RIDI_DEVICENAME, NULL, (UINT *)ro) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRawInputDeviceInfoA(mouse_h, RIDI_DEVICENAME, NULL, (UINT *)na) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRawInputDeviceInfoW(mouse_h, RIDI_DEVICENAME, ro, &sz) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRawInputDeviceInfoA(mouse_h, RIDI_DEVICENAME, na, &sz) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    sz = sizeof(RID_DEVICE_INFO);
    SetLastError(0);
    CHECK(GetRawInputDeviceInfoW(mouse_h, RIDI_DEVICEINFO, ro, &sz) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRawInputDeviceInfoA(mouse_h, RIDI_DEVICEINFO, na, &sz) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);

    /* 4. GetRawInputData: generate a real WM_INPUT handle via SendInput */
    send_rel_mouse(5, -3);
    MSG msg;
    HRAWINPUT hri = NULL;
    for (int i = 0; i < 50 && !hri; i++) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_INPUT) { hri = (HRAWINPUT)msg.lParam; break; }
            DispatchMessageW(&msg);
        }
        if (!hri) Sleep(2);
    }
    CHECK(hri != NULL);
    if (hri) {
        sz = sizeof(RAWINPUT);
        SetLastError(0);
        CHECK(GetRawInputData(hri, RID_INPUT, NULL, (UINT *)ro, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(GetRawInputData(hri, RID_INPUT, NULL, (UINT *)na, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(GetRawInputData(hri, RID_INPUT, ro, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(GetRawInputData(hri, RID_HEADER, na, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
        RAWINPUT ri;
        sz = sizeof ri;
        UINT got = GetRawInputData(hri, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER));
        CHECK(got != (UINT)-1 && ri.header.dwType == RIM_TYPEMOUSE);
    }

    /* 5. GetRawInputBuffer: empty fast-path + populated slow-path RO/NOACCESS */
    while (PeekMessageW(&msg, NULL, WM_INPUT, WM_INPUT, PM_REMOVE)) {}
    SetLastError(0);
    CHECK(GetRawInputBuffer(NULL, (UINT *)ro, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRawInputBuffer(NULL, (UINT *)na, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    send_rel_mouse(3, 4);
    Sleep(5);
    sz = 512;
    SetLastError(0);
    CHECK(GetRawInputBuffer((PRAWINPUT)ro, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0);
    CHECK(GetRawInputBuffer((PRAWINPUT)na, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);

    /* 6. Concurrent RO<->RW flip TOCTOU stress across RawInput exports */
    FlipCtx fctx = { fl, 0, PAGE_READONLY, PAGE_READWRITE };
    HANDLE th = CreateThread(NULL, 0, flip_thread, &fctx, 0, NULL);
    CHECK(th != NULL);
    for (int i = 0; i < 400; i++) {
        UINT cnt = 8;
        UINT r1 = GetRegisteredRawInputDevices((RAWINPUTDEVICE *)fl, &cnt, sizeof(RAWINPUTDEVICE));
        if (r1 == (UINT)-1) CHECK(GetLastError() == ERROR_NOACCESS);
        cnt = 16;
        UINT r2 = GetRawInputDeviceList((RAWINPUTDEVICELIST *)fl, &cnt, sizeof(RAWINPUTDEVICELIST));
        if (r2 == (UINT)-1) CHECK(GetLastError() == ERROR_NOACCESS);
        UINT isz = 256;
        UINT r3 = GetRawInputDeviceInfoW(mouse_h, RIDI_DEVICENAME, fl, &isz);
        if (r3 == (UINT)-1) CHECK(GetLastError() == ERROR_NOACCESS);
        isz = sizeof(RID_DEVICE_INFO);
        UINT r4 = GetRawInputDeviceInfoA(mouse_h, RIDI_DEVICEINFO, fl, &isz);
        if (r4 == (UINT)-1) CHECK(GetLastError() == ERROR_NOACCESS);
        if (hri) {
            UINT dsz = sizeof(RAWINPUT);
            UINT r5 = GetRawInputData(hri, RID_INPUT, fl, &dsz, sizeof(RAWINPUTHEADER));
            if (r5 == (UINT)-1) CHECK(GetLastError() == ERROR_NOACCESS);
        }
        if ((i & 7) == 0) send_rel_mouse(1, 0);
        UINT bsz = 512;
        UINT r6 = GetRawInputBuffer((PRAWINPUT)fl, &bsz, sizeof(RAWINPUTHEADER));
        if (r6 == (UINT)-1) CHECK(GetLastError() == ERROR_NOACCESS || GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        UINT r7 = GetRawInputBuffer(NULL, (UINT *)fl, sizeof(RAWINPUTHEADER));
        if (r7 == (UINT)-1) CHECK(GetLastError() == ERROR_NOACCESS);
    }
    InterlockedExchange(&fctx.stop, 1);
    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }

    rids[0].dwFlags = RIDEV_REMOVE; rids[0].hwndTarget = NULL;
    rids[1].dwFlags = RIDEV_REMOVE; rids[1].hwndTarget = NULL;
    RegisterRawInputDevices(rids, 2, sizeof rids[0]);
    if (hwnd) DestroyWindow(hwnd);
    free_page(fl);
    free_page(na);
    free_page(ro);
}

static void test_dinput(void)
{
    void *ro = alloc_page(PAGE_READONLY);
    void *na = alloc_page(PAGE_NOACCESS);
    void *fl = alloc_page(PAGE_READWRITE);
    CHECK(ro && na && fl);
    if (!ro || !na || !fl) { free_page(ro); free_page(na); free_page(fl); return; }

    IDirectInput8A *di = NULL;
    HRESULT hr = DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL);
    CHECK(hr == DI_OK && di != NULL);
    if (!di) { free_page(fl); free_page(na); free_page(ro); return; }

    IDirectInputDevice8A *mouse = NULL;
    hr = IDirectInput8_CreateDevice(di, &GUID_SysMouse, &mouse, NULL);
    CHECK(hr == DI_OK && mouse != NULL);
    if (mouse) {
        CHECK(IDirectInputDevice8_SetDataFormat(mouse, &c_dfDIMouse) == DI_OK);
        DIPROPDWORD dp;
        dp.diph.dwSize = sizeof dp;
        dp.diph.dwHeaderSize = sizeof dp.diph;
        dp.diph.dwObj = 0;
        dp.diph.dwHow = DIPH_DEVICE;
        dp.dwData = 32;
        CHECK(IDirectInputDevice8_SetProperty(mouse, DIPROP_BUFFERSIZE, &dp.diph) == DI_OK);
        CHECK(IDirectInputDevice8_SetCooperativeLevel(mouse, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK);
        CHECK(IDirectInputDevice8_Acquire(mouse) == DI_OK);

        /* Drain any initial state */
        DIMOUSESTATE ms;
        CHECK(IDirectInputDevice8_GetDeviceState(mouse, sizeof ms, &ms) == DI_OK);
        DWORD drain = INFINITE;
        IDirectInputDevice8_GetDeviceData(mouse, sizeof(DIDEVICEOBJECTDATA), NULL, &drain, 0);

        /* Inject relative delta, verify RO/NOACCESS GetDeviceState returns E_POINTER AND preserves delta */
        send_rel_mouse(17, -9);
        Sleep(5);
        CHECK(IDirectInputDevice8_GetDeviceState(mouse, sizeof(DIMOUSESTATE), ro) == E_POINTER);
        CHECK(IDirectInputDevice8_GetDeviceState(mouse, sizeof(DIMOUSESTATE), na) == E_POINTER);
        memset(&ms, 0, sizeof ms);
        CHECK(IDirectInputDevice8_GetDeviceState(mouse, sizeof ms, &ms) == DI_OK);
        CHECK(ms.lX == 17 && ms.lY == -9);

        /* Buffered GetDeviceData: RO/NOACCESS out & inout must return E_POINTER and preserve queued events */
        DWORD cnt = 16;
        CHECK(IDirectInputDevice8_GetDeviceData(mouse, sizeof(DIDEVICEOBJECTDATA), (DIDEVICEOBJECTDATA *)ro, &cnt, 0) == E_POINTER);
        CHECK(IDirectInputDevice8_GetDeviceData(mouse, sizeof(DIDEVICEOBJECTDATA), (DIDEVICEOBJECTDATA *)na, &cnt, 0) == E_POINTER);
        CHECK(IDirectInputDevice8_GetDeviceData(mouse, sizeof(DIDEVICEOBJECTDATA), NULL, (DWORD *)ro, 0) == E_POINTER);
        CHECK(IDirectInputDevice8_GetDeviceData(mouse, sizeof(DIDEVICEOBJECTDATA), NULL, (DWORD *)na, 0) == E_POINTER);
        DIDEVICEOBJECTDATA evs[16];
        cnt = 16;
        hr = IDirectInputDevice8_GetDeviceData(mouse, sizeof(DIDEVICEOBJECTDATA), evs, &cnt, 0);
        CHECK((hr == DI_OK || hr == DI_BUFFEROVERFLOW) && cnt >= 2);

        /* Concurrent RO<->RW flip stress on GetDeviceState and GetDeviceData */
        FlipCtx fctx = { fl, 0, PAGE_READONLY, PAGE_READWRITE };
        HANDLE th = CreateThread(NULL, 0, flip_thread, &fctx, 0, NULL);
        CHECK(th != NULL);
        for (int i = 0; i < 400; i++) {
            if ((i & 3) == 0) send_rel_mouse(1, 1);
            HRESULT r1 = IDirectInputDevice8_GetDeviceState(mouse, sizeof(DIMOUSESTATE), fl);
            CHECK(r1 == DI_OK || r1 == E_POINTER);
            DWORD dc = 8;
            HRESULT r2 = IDirectInputDevice8_GetDeviceData(mouse, sizeof(DIDEVICEOBJECTDATA), (DIDEVICEOBJECTDATA *)fl, &dc, 0);
            CHECK(r2 == DI_OK || r2 == DI_BUFFEROVERFLOW || r2 == E_POINTER);
            /* Empty fast-path inout flip */
            HRESULT r3 = IDirectInputDevice8_GetDeviceData(mouse, sizeof(DIDEVICEOBJECTDATA), NULL, (DWORD *)fl, 0);
            CHECK(r3 == DI_OK || r3 == DI_BUFFEROVERFLOW || r3 == E_POINTER);
        }
        InterlockedExchange(&fctx.stop, 1);
        if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }

        IDirectInputDevice8_Unacquire(mouse);
        IDirectInputDevice8_Release(mouse);
    }
    IDirectInput8_Release(di);
    free_page(fl);
    free_page(na);
    free_page(ro);
}

static void test_winmm_joy(void)
{
    void *ro = alloc_page(PAGE_READONLY);
    void *na = alloc_page(PAGE_NOACCESS);
    void *fl = alloc_page(PAGE_READWRITE);
    CHECK(ro && na && fl);
    if (!ro || !na || !fl) { free_page(ro); free_page(na); free_page(fl); return; }

    /* RO/NOACCESS checks */
    CHECK(joyGetDevCapsW((UINT_PTR)-1, (LPJOYCAPSW)ro, sizeof(JOYCAPSW)) == MMSYSERR_INVALPARAM);
    CHECK(joyGetDevCapsW((UINT_PTR)-1, (LPJOYCAPSW)na, sizeof(JOYCAPSW)) == MMSYSERR_INVALPARAM);
    CHECK(joyGetDevCapsA((UINT_PTR)-1, (LPJOYCAPSA)ro, sizeof(JOYCAPSA)) == MMSYSERR_INVALPARAM);
    CHECK(joyGetDevCapsA((UINT_PTR)-1, (LPJOYCAPSA)na, sizeof(JOYCAPSA)) == MMSYSERR_INVALPARAM);
    CHECK(joyGetPos(0, (LPJOYINFO)ro) == MMSYSERR_INVALPARAM);
    CHECK(joyGetPos(0, (LPJOYINFO)na) == MMSYSERR_INVALPARAM);
    CHECK(joyGetPosEx(0, (LPJOYINFOEX)ro) == JOYERR_PARMS);
    CHECK(joyGetPosEx(0, (LPJOYINFOEX)na) == JOYERR_PARMS);
    CHECK(joyGetThreshold(0, (LPUINT)ro) == MMSYSERR_INVALPARAM);
    CHECK(joyGetThreshold(0, (LPUINT)na) == MMSYSERR_INVALPARAM);

    /* Valid baseline */
    JOYCAPSW cw;
    memset(&cw, 0xcc, sizeof cw);
    CHECK(joyGetDevCapsW((UINT_PTR)-1, &cw, sizeof cw) == JOYERR_NOERROR);
    CHECK(wcscmp(cw.szRegKey, L"DINPUT.DLL") == 0);
    JOYCAPSA ca;
    memset(&ca, 0xcc, sizeof ca);
    CHECK(joyGetDevCapsA((UINT_PTR)-1, &ca, sizeof ca) == JOYERR_NOERROR);
    CHECK(strcmp(ca.szRegKey, "DINPUT.DLL") == 0);
    UINT thr = 0xdeadbeef;
    CHECK(joyGetThreshold(0, &thr) == JOYERR_NOERROR);

    /* Concurrent RO<->RW flip stress */
    JOYINFOEX *jex = (JOYINFOEX *)fl;
    jex->dwSize = sizeof(JOYINFOEX);
    jex->dwFlags = JOY_RETURNALL;
    FlipCtx fctx = { fl, 0, PAGE_READONLY, PAGE_READWRITE };
    HANDLE th = CreateThread(NULL, 0, flip_thread, &fctx, 0, NULL);
    CHECK(th != NULL);
    for (int i = 0; i < 400; i++) {
        MMRESULT r1 = joyGetDevCapsW((UINT_PTR)-1, (LPJOYCAPSW)fl, sizeof(JOYCAPSW));
        CHECK(r1 == JOYERR_NOERROR || r1 == MMSYSERR_INVALPARAM);
        MMRESULT r2 = joyGetDevCapsA((UINT_PTR)-1, (LPJOYCAPSA)fl, sizeof(JOYCAPSA));
        CHECK(r2 == JOYERR_NOERROR || r2 == MMSYSERR_INVALPARAM);
        MMRESULT r3 = joyGetThreshold(0, (LPUINT)fl);
        CHECK(r3 == JOYERR_NOERROR || r3 == MMSYSERR_INVALPARAM);
        MMRESULT r4 = joyGetPosEx(0, (LPJOYINFOEX)fl);
        CHECK(r4 == JOYERR_NOERROR || r4 == JOYERR_PARMS || r4 == JOYERR_UNPLUGGED);
        MMRESULT r5 = joyGetPos(0, (LPJOYINFO)fl);
        CHECK(r5 == JOYERR_NOERROR || r5 == MMSYSERR_INVALPARAM || r5 == JOYERR_PARMS || r5 == JOYERR_UNPLUGGED);
    }
    InterlockedExchange(&fctx.stop, 1);
    if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }

    free_page(fl);
    free_page(na);
    free_page(ro);
}

static void test_hid_badptrs(void)
{
    void *ro = alloc_page(PAGE_READONLY);
    void *na = alloc_page(PAGE_NOACCESS);
    CHECK(ro && na);
    if (!ro || !na) { free_page(ro); free_page(na); return; }

    HMODULE hhid = LoadLibraryA("hid.dll");
    CHECK(hhid != NULL);
    if (hhid) {
        typedef void (WINAPI *get_guid_t)(GUID *);
        typedef ULONG (WINAPI *hello_t)(char *, ULONG);
        typedef BOOLEAN (WINAPI *get_attr_t)(HANDLE, void *);
        typedef BOOLEAN (WINAPI *get_pp_t)(HANDLE, void **);
        typedef BOOLEAN (WINAPI *cfg_t)(HANDLE, void *, ULONG);
        typedef BOOLEAN (WINAPI *buf_t)(HANDLE, void *, ULONG);

        get_guid_t pGetHidGuid = (get_guid_t)GetProcAddress(hhid, "HidD_GetHidGuid");
        hello_t pHello = (hello_t)GetProcAddress(hhid, "HidD_Hello");
        get_attr_t pGetAttr = (get_attr_t)GetProcAddress(hhid, "HidD_GetAttributes");
        get_pp_t pGetPP = (get_pp_t)GetProcAddress(hhid, "HidD_GetPreparsedData");
        cfg_t pGetCfg = (cfg_t)GetProcAddress(hhid, "HidD_GetConfiguration");
        cfg_t pSetCfg = (cfg_t)GetProcAddress(hhid, "HidD_SetConfiguration");
        buf_t pGetFeat = (buf_t)GetProcAddress(hhid, "HidD_GetFeature");
        buf_t pSetFeat = (buf_t)GetProcAddress(hhid, "HidD_SetFeature");
        CHECK(pGetHidGuid && pHello && pGetAttr && pGetPP && pGetCfg && pSetCfg && pGetFeat && pSetFeat);

        if (pGetHidGuid) {
            GUID g;
            memset(&g, 0, sizeof g);
            pGetHidGuid(&g);
            CHECK(g.Data1 == 0x4D1E55B2u);
            pGetHidGuid((GUID *)ro);
            pGetHidGuid((GUID *)na);
        }
        if (pHello) {
            char buf[16] = { 0 };
            CHECK(pHello(buf, sizeof buf) == 7 && strcmp(buf, "Hello\n") == 0);
            CHECK(pHello((char *)ro, 16) == 7);
            CHECK(pHello((char *)na, 16) == 7);
        }
        /* Test HidD_GetConfiguration / HidD_SetConfiguration bad-pointer fault safety before handle lookup */
        struct { void *cookie; ULONG Size; ULONG Ring; } cfg_sz;
        if (pGetCfg) {
            SetLastError(0);
            CHECK(!pGetCfg(INVALID_HANDLE_VALUE, ro, sizeof cfg_sz) && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            CHECK(!pGetCfg(INVALID_HANDLE_VALUE, na, sizeof cfg_sz) && GetLastError() == ERROR_NOACCESS);
        }
        if (pSetCfg) {
            SetLastError(0);
            CHECK(!pSetCfg(INVALID_HANDLE_VALUE, na, sizeof cfg_sz) && GetLastError() == ERROR_NOACCESS);
            SetLastError(0);
            CHECK(!pSetCfg(INVALID_HANDLE_VALUE, ro, sizeof cfg_sz) && GetLastError() == ERROR_INVALID_PARAMETER);
        }
        if (pGetAttr) {
            SetLastError(0);
            CHECK(!pGetAttr(INVALID_HANDLE_VALUE, na) && GetLastError() == ERROR_INVALID_HANDLE);
        }
        if (pGetPP) {
            SetLastError(0);
            CHECK(!pGetPP(INVALID_HANDLE_VALUE, (void **)na) && GetLastError() == ERROR_INVALID_HANDLE);
        }
        if (pGetFeat) {
            SetLastError(0);
            CHECK(!pGetFeat(INVALID_HANDLE_VALUE, na, 64) && GetLastError() == ERROR_INVALID_HANDLE);
        }
        if (pSetFeat) {
            SetLastError(0);
            CHECK(!pSetFeat(INVALID_HANDLE_VALUE, na, 64) && GetLastError() == ERROR_INVALID_HANDLE);
        }
        FreeLibrary(hhid);
    }

    free_page(na);
    free_page(ro);
}

int main(void)
{
    test_rawinput();
    test_dinput();
    test_winmm_joy();
    test_hid_badptrs();
    if (fails) {
        printf("TEST_H64_WSI_INPUT_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H64_WSI_INPUT_1440 OK\n");
    return 0;
}
