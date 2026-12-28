/* Wave 909 regression test: Win11 10.0.26100 DirectInput + DirectDraw conformance & Matrix OK->EXC zero-kill. */
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <windows.h>
#include <ddraw.h>
#include <dinput.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_DirectDrawCreate)(GUID *, IDirectDraw **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectDrawCreateEx)(GUID *, void **, REFIID, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectDrawCreateClipper)(DWORD, IDirectDrawClipper **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectDrawEnumerateA)(LPDDENUMCALLBACKA, void *);
typedef HRESULT (WINAPI *pfn_DirectDrawEnumerateExA)(LPDDENUMCALLBACKEXA, void *, DWORD);
typedef HRESULT (WINAPI *pfn_GetSurfaceFromDC)(HDC, void **, HDC *);

typedef HRESULT (WINAPI *pfn_DirectInputCreateA)(HINSTANCE, DWORD, void **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectInputCreateW)(HINSTANCE, DWORD, void **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectInputCreateEx)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectInput8Create)(HINSTANCE, DWORD, REFIID, void **, IUnknown *);

static HRESULT WINAPI dummy_qi(IUnknown *self, REFIID riid, void **out) { (void)self; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dummy_addref(IUnknown *self) { (void)self; return 2; }
static ULONG WINAPI dummy_release(IUnknown *self) { (void)self; return 1; }
static IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };
static IUnknown g_dummy_unk = { &g_dummy_vtbl };

static const GUID g_priv_tag = { 0x90909090, 0x1234, 0x5678, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
static const GUID g_priv_tag2 = { 0x90909091, 0x1234, 0x5678, { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
static const GUID g_action_guid = { 0x90909092, 0x1234, 0x5678, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11 } };

static void test_matrix_entrypoints(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    HMODULE hdi = LoadLibraryA("dinput.dll");
    HMODULE hdi8 = LoadLibraryA("dinput8.dll");
    CHECK(hdd && hdi && hdi8, "LoadLibrary ddraw/dinput/dinput8");
    if (!hdd || !hdi || !hdi8) return;

    pfn_DirectDrawCreate pDDC = (pfn_DirectDrawCreate)GetProcAddress(hdd, "DirectDrawCreate");
    pfn_DirectDrawCreateEx pDDCEx = (pfn_DirectDrawCreateEx)GetProcAddress(hdd, "DirectDrawCreateEx");
    pfn_DirectDrawCreateClipper pDDClip = (pfn_DirectDrawCreateClipper)GetProcAddress(hdd, "DirectDrawCreateClipper");
    pfn_DirectDrawEnumerateA pDDEnumA = (pfn_DirectDrawEnumerateA)GetProcAddress(hdd, "DirectDrawEnumerateA");
    pfn_DirectDrawEnumerateExA pDDEnumExA = (pfn_DirectDrawEnumerateExA)GetProcAddress(hdd, "DirectDrawEnumerateExA");
    pfn_GetSurfaceFromDC pGSFDC = (pfn_GetSurfaceFromDC)GetProcAddress(hdd, "GetSurfaceFromDC");

    void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(unmapped != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!unmapped) return;
    BYTE rw_buf[64] = { 0 };

    /* ddraw: outer checked before out; unmapped out -> DDERR_INVALIDPARAMS; non-code callback -> DDERR_INVALIDPARAMS */
    CHECK(pDDC(NULL, (IDirectDraw **)unmapped, (IUnknown *)(uintptr_t)1) == CLASS_E_NOAGGREGATION, "DDC outer before out");
    CHECK(pDDC(NULL, (IDirectDraw **)unmapped, NULL) == DDERR_INVALIDPARAMS, "DDC unmapped out");
    CHECK(pDDCEx(NULL, (void **)unmapped, &IID_IDirectDraw7, (IUnknown *)(uintptr_t)1) == CLASS_E_NOAGGREGATION, "DDCEx outer before out");
    CHECK(pDDCEx(NULL, (void **)unmapped, &IID_IDirectDraw7, NULL) == DDERR_INVALIDPARAMS, "DDCEx unmapped out");
    CHECK(pDDClip(0, (IDirectDrawClipper **)unmapped, (IUnknown *)(uintptr_t)1) == CLASS_E_NOAGGREGATION, "DDClip outer before out");
    CHECK(pDDClip(0, (IDirectDrawClipper **)unmapped, NULL) == DDERR_INVALIDPARAMS, "DDClip unmapped out");
    CHECK(pDDEnumA((LPDDENUMCALLBACKA)rw_buf, NULL) == DDERR_INVALIDPARAMS, "DDEnumA non-code cb");
    CHECK(pDDEnumA((LPDDENUMCALLBACKA)unmapped, NULL) == DDERR_INVALIDPARAMS, "DDEnumA unmapped cb");
    CHECK(pDDEnumExA((LPDDENUMCALLBACKEXA)rw_buf, NULL, 0) == DDERR_INVALIDPARAMS, "DDEnumExA non-code cb");
    CHECK(pDDEnumExA((LPDDENUMCALLBACKEXA)unmapped, NULL, 0) == DDERR_INVALIDPARAMS, "DDEnumExA unmapped cb");

    void *s_out = (void *)(uintptr_t)0xdead;
    HDC dc_out = (HDC)(uintptr_t)0xbeef;
    CHECK(pGSFDC(NULL, (void **)unmapped, &dc_out) == DDERR_INVALIDPARAMS, "GSFDC unmapped out");
    CHECK(pGSFDC(NULL, &s_out, (HDC *)unmapped) == DDERR_INVALIDPARAMS, "GSFDC unmapped hdc");
    s_out = (void *)(uintptr_t)0xdead; dc_out = (HDC)(uintptr_t)0xbeef;
    CHECK(pGSFDC(NULL, &s_out, &dc_out) == DDERR_NOTFOUND && s_out == NULL && dc_out == NULL, "GSFDC NULL dc");

    /* dinput / dinput8 Win11 26100 outer & QI semantics */
    pfn_DirectInputCreateA pDIA = (pfn_DirectInputCreateA)GetProcAddress(hdi, "DirectInputCreateA");
    pfn_DirectInputCreateW pDIW = (pfn_DirectInputCreateW)GetProcAddress(hdi, "DirectInputCreateW");
    pfn_DirectInputCreateEx pDIEx = (pfn_DirectInputCreateEx)GetProcAddress(hdi, "DirectInputCreateEx");
    pfn_DirectInput8Create pDI8 = (pfn_DirectInput8Create)GetProcAddress(hdi8, "DirectInput8Create");
    HINSTANCE hi = GetModuleHandleA(NULL);
    void *p = (void *)(uintptr_t)0x1234;

    CHECK(pDIA(hi, 0x0700, &p, &g_dummy_unk) == DI_OK && p == NULL, "DirectInputCreateA valid outer -> DI_OK, NULL");
    CHECK(pDIA(hi, 0x0700, &p, (IUnknown *)(uintptr_t)0x10) == DIERR_INVALIDPARAM, "DirectInputCreateA bad outer");
    p = (void *)(uintptr_t)0x1234;
    CHECK(pDIW(hi, 0x0700, &p, &g_dummy_unk) == DI_OK && p == NULL, "DirectInputCreateW valid outer -> DI_OK, NULL");
    CHECK(pDIW(hi, 0x0700, &p, (IUnknown *)(uintptr_t)0x10) == DIERR_INVALIDPARAM, "DirectInputCreateW bad outer");
    p = (void *)(uintptr_t)0x1234;
    CHECK(pDIEx(hi, 0x0700, &IID_IDirectInput7A, &p, &g_dummy_unk) == DI_OK && p == NULL, "DirectInputCreateEx valid outer");
    CHECK(pDIEx(hi, 0x0700, &g_priv_tag, &p, (IUnknown *)(uintptr_t)0x10) == DIERR_NOINTERFACE, "DirectInputCreateEx riid before outer");
    p = (void *)(uintptr_t)0x1234;
    CHECK(pDI8(hi, DIRECTINPUT_VERSION, &IID_IDirectInput8W, &p, &g_dummy_unk) == DI_OK && p == NULL, "DirectInput8Create valid outer");
    CHECK(pDI8(hi, DIRECTINPUT_VERSION, &IID_IDirectInput8W, &p, (IUnknown *)(uintptr_t)0x10) == DIERR_INVALIDPARAM, "DirectInput8Create bad outer");

    IDirectInput7W *di7w = NULL;
    CHECK(pDIEx(hi, 0x0700, &IID_IDirectInput7W, (void **)&di7w, NULL) == DI_OK && di7w, "create DI7W");
    if (di7w) {
        void *keep = (void *)(uintptr_t)0x5555;
        CHECK(di7w->lpVtbl->QueryInterface(di7w, NULL, &keep) == E_POINTER && keep == (void *)(uintptr_t)0x5555, "QI(NULL) leaves *out");
        IUnknown *u = NULL;
        CHECK(di7w->lpVtbl->QueryInterface(di7w, &IID_IUnknown, (void **)&u) == S_OK && u == (IUnknown *)di7w, "QI(IUnknown) == DI7W");
        if (u) IUnknown_Release(u);
        di7w->lpVtbl->Release(di7w);
    }
    VirtualFree(unmapped, 0, MEM_RELEASE);
}

static int g_enum_sem_count;
static BOOL CALLBACK enum_sem_cb(const DIDEVICEINSTANCEW *inst, IDirectInputDevice8W *dev, DWORD flags, DWORD rem, void *ctx)
{
    (void)inst; (void)dev; (void)flags; (void)rem; (void)ctx;
    g_enum_sem_count++;
    return DIENUM_CONTINUE;
}

static void test_dinput_conformance(void)
{
    HINSTANCE hi = GetModuleHandleA(NULL);
    IDirectInput8W *di8 = NULL;
    CHECK(DirectInput8Create(hi, DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di8, NULL) == DI_OK && di8, "DirectInput8Create");
    if (!di8) return;

    IDirectInputDevice8W *mouse = NULL, *kbd = NULL;
    CHECK(IDirectInput8_CreateDevice(di8, &GUID_SysMouse, &mouse, NULL) == DI_OK && mouse, "create mouse");
    CHECK(IDirectInput8_CreateDevice(di8, &GUID_SysKeyboard, &kbd, NULL) == DI_OK && kbd, "create kbd");
    if (mouse && kbd) {
        DIDEVICEINSTANCEW info = { sizeof info };
        CHECK(IDirectInputDevice8_GetDeviceInfo(mouse, &info) == DI_OK, "mouse GetDeviceInfo");
        CHECK(GET_DIDEVICE_SUBTYPE(info.dwDevType) == DI8DEVTYPEMOUSE_UNKNOWN && info.wUsagePage == 0 && info.wUsage == 0,
              "mouse subtype/usage %#lx %u/%u", info.dwDevType, info.wUsagePage, info.wUsage);

        DIDEVCAPS caps = { sizeof caps };
        CHECK(IDirectInputDevice8_GetCapabilities(mouse, &caps) == DI_OK && (caps.dwFlags & DIDC_EMULATED), "mouse DIDC_EMULATED");
        CHECK(IDirectInputDevice8_GetCapabilities(kbd, &caps) == DI_OK && (caps.dwFlags & DIDC_EMULATED), "kbd DIDC_EMULATED");

        /* DIPH_BYUSAGE unsupported on non-HID */
        DIDEVICEOBJECTINSTANCEW oi = { sizeof oi };
        CHECK(IDirectInputDevice8_GetObjectInfo(mouse, &oi, DIMAKEUSAGEDWORD(1, 0x30), DIPH_BYUSAGE) == DIERR_UNSUPPORTED, "mouse BYUSAGE");

        /* DIPROP_USERNAME unset -> DI_NOEFFECT on DI8 */
        DIPROPSTRING ps = { { sizeof ps, sizeof(DIPROPHEADER), 0, DIPH_DEVICE } };
        CHECK(IDirectInputDevice8_GetProperty(mouse, DIPROP_USERNAME, &ps.diph) == DI_NOEFFECT, "DIPROP_USERNAME unset");

        /* DIPROP_RANGE on mouse axis -> NOMIN..NOMAX */
        DIPROPRANGE pr = { { sizeof pr, sizeof(DIPROPHEADER), 0, DIPH_BYOFFSET } };
        CHECK(IDirectInputDevice8_SetDataFormat(mouse, &c_dfDIMouse) == DI_OK, "mouse SetDataFormat");
        CHECK(IDirectInputDevice8_GetProperty(mouse, DIPROP_RANGE, &pr.diph) == DI_OK && pr.lMin == DIPROPRANGE_NOMIN && pr.lMax == DIPROPRANGE_NOMAX,
              "mouse RANGE %ld..%ld", pr.lMin, pr.lMax);

        /* DIPROP_APPDATA default ~(UINT_PTR)0 and reset on SetDataFormat */
        DIPROPPOINTER pp = { { sizeof pp, sizeof(DIPROPHEADER), 0, DIPH_BYOFFSET } };
        CHECK(IDirectInputDevice8_GetProperty(mouse, DIPROP_APPDATA, &pp.diph) == DI_OK && pp.uData == ~(UINT_PTR)0, "default APPDATA");
        pp.uData = 0x1234;
        CHECK(IDirectInputDevice8_SetProperty(mouse, DIPROP_APPDATA, &pp.diph) == DI_OK, "set APPDATA");
        CHECK(IDirectInputDevice8_SetDataFormat(mouse, &c_dfDIMouse) == DI_OK, "reset SetDataFormat");
        CHECK(IDirectInputDevice8_GetProperty(mouse, DIPROP_APPDATA, &pp.diph) == DI_OK && pp.uData == ~(UINT_PTR)0, "reset APPDATA");

        /* DIPROP_SCANCODE on keyboard */
        CHECK(IDirectInputDevice8_SetDataFormat(kbd, &c_dfDIKeyboard) == DI_OK, "kbd SetDataFormat");
        DIPROPDWORD pd = { { sizeof pd, sizeof(DIPROPHEADER), DIK_NUMLOCK, DIPH_BYOFFSET } };
        CHECK(IDirectInputDevice8_GetProperty(kbd, DIPROP_SCANCODE, &pd.diph) == DI_OK && pd.dwData == 0x451DE1, "DIK_NUMLOCK scancode %#lx", pd.dwData);
        pd.diph.dwObj = DIK_PAUSE;
        CHECK(IDirectInputDevice8_GetProperty(kbd, DIPROP_SCANCODE, &pd.diph) == DI_OK && pd.dwData == 0x45, "DIK_PAUSE scancode %#lx", pd.dwData);
        pd.diph.dwObj = DIK_RCONTROL;
        CHECK(IDirectInputDevice8_GetProperty(kbd, DIPROP_SCANCODE, &pd.diph) == DI_OK && pd.dwData == 0x1DE0, "DIK_RCONTROL scancode %#lx", pd.dwData);
        pd.diph.dwObj = 0x70; /* DIK_KANA */
        CHECK(IDirectInputDevice8_GetProperty(kbd, DIPROP_SCANCODE, &pd.diph) == DIERR_NOTFOUND, "DIK_KANA scancode notfound");

        /* DIEmWin RawInput registration on Acquire/Unacquire */
        CHECK(IDirectInputDevice8_SetCooperativeLevel(mouse, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK, "mouse coop");
        CHECK(IDirectInputDevice8_Acquire(mouse) == DI_OK, "mouse acquire");
        RAWINPUTDEVICE rids[8];
        UINT nrid = 8;
        UINT got = GetRegisteredRawInputDevices(rids, &nrid, sizeof(RAWINPUTDEVICE));
        int found_mouse = 0;
        for (UINT i = 0; i < got && got != (UINT)-1; i++)
            if (rids[i].usUsagePage == 1 && rids[i].usUsage == 2) found_mouse = 1;
        CHECK(found_mouse, "DI8 mouse registered raw input");
        CHECK(IDirectInputDevice8_Unacquire(mouse) == DI_OK, "mouse unacquire");

        /* #5: Releasing an unacquired DI8 device must NOT clobber the app's own RawInput registration */
        {
            HWND rw = CreateWindowExA(0, "STATIC", "raw909", WS_OVERLAPPEDWINDOW, 0, 0, 32, 32, NULL, NULL, hi, NULL);
            RAWINPUTDEVICE app_rid = { 1, 2, 0, rw };
            CHECK(RegisterRawInputDevices(&app_rid, 1, sizeof app_rid), "app RegisterRawInputDevices");
            IDirectInputDevice8W *m2 = NULL;
            CHECK(IDirectInput8_CreateDevice(di8, &GUID_SysMouse, &m2, NULL) == DI_OK && m2, "create unacquired mouse2");
            if (m2) IDirectInputDevice8_Release(m2);
            RAWINPUTDEVICE after[8];
            UINT nafter = 8;
            UINT g2 = GetRegisteredRawInputDevices(after, &nafter, sizeof(RAWINPUTDEVICE));
            int still_app = 0;
            for (UINT i = 0; i < g2 && g2 != (UINT)-1; i++)
                if (after[i].usUsagePage == 1 && after[i].usUsage == 2 && after[i].hwndTarget == rw) still_app = 1;
            CHECK(still_app, "unacquired DI8 release preserved app RawInput");
            app_rid.dwFlags = RIDEV_REMOVE; app_rid.hwndTarget = NULL;
            RegisterRawInputDevices(&app_rid, 1, sizeof app_rid);
            DestroyWindow(rw);
        }

        /* Action map + EnumDevicesBySemantics + #10 DIDSAM_FORCESAVE updates owner */
        DIACTIONW act;
        memset(&act, 0, sizeof act);
        act.uAppData = 1; act.dwSemantic = DIMOUSE_BUTTON0; act.lptszActionName = L"Fire";
        DIACTIONFORMATW af;
        memset(&af, 0, sizeof af);
        af.dwSize = sizeof af; af.dwActionSize = sizeof act;
        af.dwDataSize = 4; af.dwNumActions = 1; af.rgoAction = &act;
        af.guidActionMap = g_action_guid; af.dwGenre = 0x01000000;
        lstrcpyW(af.tszActionMap, L"Wave909");
        CHECK(IDirectInputDevice8_BuildActionMap(mouse, &af, L"User909", DIDBAM_DEFAULT) == DI_OK, "BuildActionMap");
        CHECK(IDirectInputDevice8_SetActionMap(mouse, &af, L"User909", DIDSAM_DEFAULT) == DI_OK, "SetActionMap");
        CHECK(IDirectInputDevice8_SetActionMap(mouse, &af, L"ForceUser909", DIDSAM_FORCESAVE) == DI_SETTINGSNOTSAVED, "SetActionMap FORCESAVE");
        DIPROPSTRING uns = { { sizeof uns, sizeof(DIPROPHEADER), 0, DIPH_DEVICE } };
        CHECK(IDirectInputDevice8_GetProperty(mouse, DIPROP_USERNAME, &uns.diph) == DI_OK && lstrcmpW(uns.wsz, L"ForceUser909") == 0,
              "SetActionMap FORCESAVE updated username");
        g_enum_sem_count = 0;
        CHECK(IDirectInput8_EnumDevicesBySemantics(di8, L"ForceUser909", &af, enum_sem_cb, NULL, DIEDBSFL_ATTACHEDONLY) == DI_OK && g_enum_sem_count >= 1,
              "EnumDevicesBySemantics count=%d", g_enum_sem_count);
    }
    if (mouse) IDirectInputDevice8_Release(mouse);
    if (kbd) IDirectInputDevice8_Release(kbd);
    IDirectInput8_Release(di8);

    /* DI5 (0x500): keyboard rejects DISCL_EXCLUSIVE; mouse allows GetDeviceData when unacquired */
    HMODULE hdi = LoadLibraryA("dinput.dll");
    pfn_DirectInputCreateW pDIW = (pfn_DirectInputCreateW)GetProcAddress(hdi, "DirectInputCreateW");
    IDirectInputW *di5 = NULL;
    if (pDIW && pDIW(hi, 0x0500, (void **)&di5, NULL) == DI_OK && di5) {
        IDirectInputDeviceW *dk = NULL, *dm = NULL;
        HWND w = CreateWindowExA(0, "STATIC", "w909", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, hi, NULL);
        if (di5->lpVtbl->CreateDevice(di5, &GUID_SysKeyboard, &dk, NULL) == DI_OK && dk) {
            CHECK(dk->lpVtbl->SetCooperativeLevel(dk, w, DISCL_EXCLUSIVE | DISCL_FOREGROUND) == DIERR_INVALIDPARAM, "DI5 kbd DISCL_EXCLUSIVE");
            dk->lpVtbl->Release(dk);
        }
        if (di5->lpVtbl->CreateDevice(di5, &GUID_SysMouse, &dm, NULL) == DI_OK && dm) {
            CHECK(dm->lpVtbl->SetDataFormat(dm, &c_dfDIMouse) == DI_OK, "DI5 mouse fmt");
            DIPROPDWORD bs = { { sizeof bs, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 16 };
            CHECK(dm->lpVtbl->SetProperty(dm, DIPROP_BUFFERSIZE, &bs.diph) == DI_OK, "DI5 mouse buf");
            DIDEVICEOBJECTDATA od[4]; DWORD cnt = 4;
            CHECK(dm->lpVtbl->GetDeviceData(dm, sizeof od[0], od, &cnt, 0) == DI_OK, "DI5 unacquired GetDeviceData");
            dm->lpVtbl->Release(dm);
        }
        DestroyWindow(w);
        di5->lpVtbl->Release(di5);
    }
}

static int g_can_create_count, g_can_create_bad_surf;
static HRESULT WINAPI can_create_cb(IDirectDrawSurface7 *surf, DDSURFACEDESC2 *desc, void *ctx)
{
    (void)desc; (void)ctx;
    if (surf != NULL) g_can_create_bad_surf++;
    g_can_create_count++;
    return DDENUMRET_CANCEL;
}

static void test_ddraw_conformance(void)
{
    HINSTANCE hi = GetModuleHandleA(NULL);
    HWND w = CreateWindowExA(0, "STATIC", "dd909", WS_OVERLAPPEDWINDOW, 0, 0, 128, 128, NULL, NULL, hi, NULL);

    IDirectDraw7 *dd7 = NULL;
    CHECK(DirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7, "DirectDrawCreateEx");
    if (!dd7) { DestroyWindow(w); return; }

    /* CreateSurface before SetCooperativeLevel leaves out untouched */
    DDSURFACEDESC2 sd = { sizeof sd };
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN;
    sd.dwWidth = 16; sd.dwHeight = 16;
    IDirectDrawSurface7 *s = (IDirectDrawSurface7 *)(uintptr_t)0xdead;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &s, NULL) == DDERR_NOCOOPERATIVELEVELSET && s == (IDirectDrawSurface7 *)(uintptr_t)0xdead,
          "CreateSurface before coop");

    /* DDSCL_CREATEDEVICEWINDOW without focus window -> DDERR_NOFOCUSWINDOW; with SETFOCUSWINDOW+NULL -> creates DirectDrawDeviceWnd before DDERR_NOHWND (Win11) */
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, NULL, DDSCL_CREATEDEVICEWINDOW | DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DDERR_NOFOCUSWINDOW,
          "CREATEDEVICEWINDOW no focus");
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, NULL, DDSCL_SETFOCUSWINDOW | DDSCL_CREATEDEVICEWINDOW | DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DDERR_NOHWND,
          "CREATEDEVICEWINDOW + SETFOCUSWINDOW NULL -> DDERR_NOHWND");
    CHECK(FindWindowA("DirectDrawDeviceWnd", "DirectDrawDeviceWnd") != NULL, "DirectDrawDeviceWnd created on SETFOCUSWINDOW+CREATEDEVICEWINDOW NULL");
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, w, DDSCL_NORMAL) == DD_OK, "SetCooperativeLevel NORMAL");

    /* Caps validation: OVERLAY, WRITEONLY, ALLOCONLOAD, TEXTUREMANAGE */
    sd.ddsCaps.dwCaps = DDSCAPS_OVERLAY;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &s, NULL) == DDERR_NOOVERLAYHW, "OVERLAY -> NOOVERLAYHW");
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_WRITEONLY;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &s, NULL) == DDERR_INVALIDCAPS, "WRITEONLY on offscreen");
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_ALLOCONLOAD;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &s, NULL) == DDERR_INVALIDCAPS, "ALLOCONLOAD on offscreen");
    sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_VIDEOMEMORY; sd.ddsCaps.dwCaps2 = DDSCAPS2_TEXTUREMANAGE;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &s, NULL) == DDERR_INVALIDCAPS, "TEXTUREMANAGE + VIDMEM");

    /* Managed texture + SetSurfaceDesc error priority + DXT1 partial lock */
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE; sd.ddsCaps.dwCaps2 = DDSCAPS2_TEXTUREMANAGE;
    sd.dwWidth = 16; sd.dwHeight = 16;
    sd.ddpfPixelFormat.dwSize = sizeof sd.ddpfPixelFormat;
    sd.ddpfPixelFormat.dwFlags = DDPF_FOURCC; sd.ddpfPixelFormat.dwFourCC = MAKEFOURCC('D','X','T','1');
    IDirectDrawSurface7 *mtex = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &mtex, NULL) == DD_OK && mtex, "create managed DXT1");
    if (mtex) {
        DDSURFACEDESC2 ld = { sizeof ld };
        RECT part = { 1, 1, 8, 8 };
        CHECK(IDirectDrawSurface7_Lock(mtex, &part, &ld, DDLOCK_WAIT, NULL) == DD_OK, "managed DXT1 partial lock");
        IDirectDrawSurface7_Unlock(mtex, NULL);
        /* SetSurfaceDesc on managed texture -> INVALIDSURFACETYPE even with bad flags */
        DDSURFACEDESC2 badsd = { sizeof badsd }; badsd.dwFlags = DDSD_WIDTH;
        CHECK(IDirectDrawSurface7_SetSurfaceDesc(mtex, &badsd, 0) == DDERR_INVALIDSURFACETYPE, "SetSurfaceDesc managed priority");
        /* #6: DD7 sysmem texture Lock with non-standard dwSize=121 populates DDSURFACEDESC2 dwCaps2 while leaving dwTextureStage untouched */
        memset(&ld, 0, sizeof ld);
        ld.dwSize = 121;
        ld.dwTextureStage = 0xdeadbeef;
        CHECK(IDirectDrawSurface7_Lock(mtex, NULL, &ld, 0, NULL) == DD_OK, "DD7 sysmem tex ignores dwSize");
        CHECK((ld.ddsCaps.dwCaps2 & DDSCAPS2_TEXTUREMANAGE) != 0 && ld.dwTextureStage == 0xdeadbeef,
              "DD7 Lock dwSize=121 caps2=%#lx texStage=%#lx", (unsigned long)ld.ddsCaps.dwCaps2, (unsigned long)ld.dwTextureStage);
        IDirectDrawSurface7_Unlock(mtex, NULL);
        IDirectDrawSurface7_Release(mtex);
    }
    sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_VIDEOMEMORY; sd.ddsCaps.dwCaps2 = 0;
    IDirectDrawSurface7 *vtex = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &vtex, NULL) == DD_OK && vtex, "create vidmem DXT1");
    if (vtex) {
        DDSURFACEDESC2 ld = { sizeof ld };
        RECT part = { 1, 1, 8, 8 };
        ld.lpSurface = (void *)(uintptr_t)0x1111;
        CHECK(IDirectDrawSurface7_Lock(vtex, &part, &ld, DDLOCK_WAIT, NULL) == DDERR_INVALIDPARAMS && ld.lpSurface == NULL,
              "vidmem DXT1 partial lock fails & clears lpSurface");
        IDirectDrawSurface7_Release(vtex);
    }

    /* SetSurfaceDesc + GetDC/ReleaseDC writeback into user memory */
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    sd.dwWidth = 8; sd.dwHeight = 8;
    sd.ddpfPixelFormat.dwSize = sizeof sd.ddpfPixelFormat;
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB; sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0xFF0000; sd.ddpfPixelFormat.dwGBitMask = 0xFF00; sd.ddpfPixelFormat.dwBBitMask = 0xFF;
    IDirectDrawSurface7 *us = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &us, NULL) == DD_OK && us, "create sysmem surf");
    if (us) {
        DWORD buf[8 * 8];
        memset(buf, 0, sizeof buf);
        DDSURFACEDESC2 ud = { sizeof ud };
        ud.dwFlags = DDSD_LPSURFACE | DDSD_CAPS; ud.lpSurface = buf; ud.ddsCaps.dwCaps = 0;
        CHECK(IDirectDrawSurface7_SetSurfaceDesc(us, &ud, 0) == DD_OK, "SetSurfaceDesc with DDSD_CAPS=0");
        /* #7: SetSurfaceDesc rejects 32-bit pitch/span overflow (> 0x7FFFFFFF; artificial 16384 cap removed in H20-S2-05) */
        DDSURFACEDESC2 huge = { sizeof huge };
        huge.dwFlags = DDSD_LPSURFACE | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PITCH;
        huge.lpSurface = buf; huge.dwWidth = 0x20000001u; huge.dwHeight = 1; huge.lPitch = 32;
        CHECK(IDirectDrawSurface7_SetSurfaceDesc(us, &huge, 0) == DDERR_INVALIDPARAMS, "SetSurfaceDesc rejects w pitch/span overflow");
        huge.dwWidth = 8; huge.dwHeight = 0x04000001u; huge.lPitch = 32;
        CHECK(IDirectDrawSurface7_SetSurfaceDesc(us, &huge, 0) == DDERR_INVALIDPARAMS, "SetSurfaceDesc rejects h*pitch span overflow");
        HDC dc = NULL;
        CHECK(IDirectDrawSurface7_GetDC(us, &dc) == DD_OK && dc, "GetDC on client_mem");
        if (dc) {
            SetPixel(dc, 0, 0, RGB(0x12, 0x34, 0x56));
            HDC dc2 = (HDC)(uintptr_t)0x1234;
            CHECK(IDirectDrawSurface7_GetDC(us, &dc2) == DDERR_DCALREADYCREATED && dc2 == (HDC)(uintptr_t)0x1234, "DCALREADYCREATED keeps *out");
            CHECK(IDirectDrawSurface7_ReleaseDC(us, dc) == DD_OK, "ReleaseDC on client_mem");
            CHECK((buf[0] & 0xFFFFFF) == 0x123456, "GetDC/ReleaseDC wrote back %#lx", (unsigned long)buf[0]);
        }
        /* GetDC while DDLOCK_READONLY locked succeeds */
        DDSURFACEDESC2 ld = { sizeof ld };
        CHECK(IDirectDrawSurface7_Lock(us, NULL, &ld, DDLOCK_READONLY | DDLOCK_WAIT, NULL) == DD_OK, "Lock READONLY");
        CHECK(IDirectDrawSurface7_GetDC(us, &dc) == DD_OK && dc, "GetDC while READONLY locked");
        if (dc) CHECK(IDirectDrawSurface7_ReleaseDC(us, dc) == DD_OK, "ReleaseDC while READONLY locked");
        CHECK(IDirectDrawSurface7_Unlock(us, NULL) == DD_OK, "Unlock after GetDC");

        /* Private data: GetPrivateData does not AddRef IUnknown; NOTFOUND before size==NULL */
        CHECK(IDirectDrawSurface7_SetPrivateData(us, &g_priv_tag, &g_dummy_unk, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK, "SetPrivateData IUnk");
        CHECK(IDirectDrawSurface7_GetPrivateData(us, &g_priv_tag2, NULL, NULL) == DDERR_NOTFOUND, "GetPrivateData NOTFOUND before NULL size");
        DWORD psz = 1;
        CHECK(IDirectDrawSurface7_GetPrivateData(us, &g_priv_tag, NULL, &psz) == DDERR_MOREDATA && psz == sizeof(void *), "GetPrivateData MOREDATA");
        psz = 2 * sizeof(void *);
        CHECK(IDirectDrawSurface7_GetPrivateData(us, &g_priv_tag, NULL, &psz) == DDERR_INVALIDPARAMS && psz == 2 * sizeof(void *), "GetPrivateData NULL buf");

        /* X8R8G8B8 color-key ignores X channel while preserving X on non-keyed pixels */
        IDirectDrawSurface7 *dst = NULL;
        CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &dst, NULL) == DD_OK && dst, "create dst X8R8G8B8");
        if (dst) {
            buf[0] = 0x77010203; buf[1] = 0x77FF00FF;
            DDCOLORKEY ck = { 0x00FF00FF, 0x00FF00FF };
            CHECK(IDirectDrawSurface7_SetColorKey(us, DDCKEY_SRCBLT, &ck) == DD_OK, "SetColorKey");
            DDBLTFX fx = { sizeof fx }; fx.dwFillColor = 0xCCCCCCCC;
            CHECK(IDirectDrawSurface7_Blt(dst, NULL, NULL, NULL, DDBLT_COLORFILL, &fx) == DD_OK, "fill dst");
            CHECK(IDirectDrawSurface7_Blt(dst, NULL, us, NULL, DDBLT_KEYSRC, NULL) == DD_OK, "ck blit");
            DDSURFACEDESC2 dd2 = { sizeof dd2 };
            CHECK(IDirectDrawSurface7_Lock(dst, NULL, &dd2, DDLOCK_READONLY, NULL) == DD_OK, "lock dst");
            DWORD *dp = (DWORD *)dd2.lpSurface;
            CHECK(dp[0] == 0x77010203 && dp[1] == 0xCCCCCCCC, "X8R8G8B8 ck got %08lx %08lx", (unsigned long)dp[0], (unsigned long)dp[1]);
            IDirectDrawSurface7_Unlock(dst, NULL);

            /* #2: 8-bit palettized surface Blt to 32bpp RGB uses attached palette, grayscale fallback without palette */
            DDSURFACEDESC2 p8d = { sizeof p8d };
            p8d.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
            p8d.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
            p8d.dwWidth = 8; p8d.dwHeight = 8;
            p8d.ddpfPixelFormat.dwSize = sizeof p8d.ddpfPixelFormat;
            p8d.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
            p8d.ddpfPixelFormat.dwRGBBitCount = 8;
            IDirectDrawSurface7 *p8 = NULL;
            CHECK(IDirectDraw7_CreateSurface(dd7, &p8d, &p8, NULL) == DD_OK && p8, "create P8 surf");
            if (p8) {
                DDSURFACEDESC2 pl = { sizeof pl };
                CHECK(IDirectDrawSurface7_Lock(p8, NULL, &pl, DDLOCK_WAIT, NULL) == DD_OK, "lock P8");
                ((BYTE *)pl.lpSurface)[0] = 5;
                IDirectDrawSurface7_Unlock(p8, NULL);
                /* No palette attached: grayscale fallback 0x050505 */
                CHECK(IDirectDrawSurface7_Blt(dst, NULL, p8, NULL, DDBLT_WAIT, NULL) == DD_OK, "P8->RGB blit no pal");
                CHECK(IDirectDrawSurface7_Lock(dst, NULL, &dd2, DDLOCK_READONLY, NULL) == DD_OK, "lock dst no pal");
                CHECK((((DWORD *)dd2.lpSurface)[0] & 0xFFFFFF) == 0x050505, "P8 no pal pixel %#lx", (unsigned long)((DWORD *)dd2.lpSurface)[0]);
                IDirectDrawSurface7_Unlock(dst, NULL);
                /* Attach palette with entry 5 = RGB(0x12, 0x34, 0x56) -> 0x123456 */
                PALETTEENTRY pe[256];
                memset(pe, 0, sizeof pe);
                pe[5].peRed = 0x12; pe[5].peGreen = 0x34; pe[5].peBlue = 0x56;
                IDirectDrawPalette *pal = NULL;
                CHECK(IDirectDraw7_CreatePalette(dd7, DDPCAPS_8BIT | DDPCAPS_ALLOW256, pe, &pal, NULL) == DD_OK && pal, "create pal");
                if (pal) {
                    CHECK(IDirectDrawSurface7_SetPalette(p8, pal) == DD_OK, "SetPalette P8");
                    CHECK(IDirectDrawSurface7_Blt(dst, NULL, p8, NULL, DDBLT_WAIT, NULL) == DD_OK, "P8->RGB blit with pal");
                    CHECK(IDirectDrawSurface7_Lock(dst, NULL, &dd2, DDLOCK_READONLY, NULL) == DD_OK, "lock dst with pal");
                    CHECK((((DWORD *)dd2.lpSurface)[0] & 0xFFFFFF) == 0x123456, "P8 with pal pixel %#lx", (unsigned long)((DWORD *)dd2.lpSurface)[0]);
                    IDirectDrawSurface7_Unlock(dst, NULL);
                    IDirectDrawPalette_Release(pal);
                }
                IDirectDrawSurface7_Release(p8);
            }

            IDirectDrawSurface7_Release(dst);
        }
        /* GetDDInterface returns DD7 and AddRefs it */
        IDirectDraw7 *got_dd = NULL;
        CHECK(IDirectDrawSurface7_GetDDInterface(us, (void **)&got_dd) == DD_OK && got_dd == dd7, "GetDDInterface");
        if (got_dd) IDirectDraw7_Release(got_dd);
        IDirectDrawSurface7_Release(us);
    }

    /* EnumSurfaces CANBECREATED passes NULL surface pointer; Win11 accepts CANBECREATED | DOESEXIST via CANBECREATED path */
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN; sd.dwWidth = 32; sd.dwHeight = 32;
    g_can_create_count = 0; g_can_create_bad_surf = 0;
    CHECK(IDirectDraw7_EnumSurfaces(dd7, DDENUMSURFACES_CANBECREATED | DDENUMSURFACES_MATCH, &sd, NULL, can_create_cb) == DD_OK, "EnumSurfaces CANBECREATED");
    CHECK(g_can_create_count == 1 && g_can_create_bad_surf == 0, "CANBECREATED count=%d bad=%d", g_can_create_count, g_can_create_bad_surf);
    g_can_create_count = 0; g_can_create_bad_surf = 0;
    CHECK(IDirectDraw7_EnumSurfaces(dd7, DDENUMSURFACES_CANBECREATED | DDENUMSURFACES_DOESEXIST | DDENUMSURFACES_MATCH, &sd, NULL, can_create_cb) == DD_OK,
          "EnumSurfaces CANBECREATED | DOESEXIST accepted");
    CHECK(g_can_create_count == 1 && g_can_create_bad_surf == 0, "CANBECREATED|DOESEXIST count=%d bad=%d", g_can_create_count, g_can_create_bad_surf);

    /* Flip updates GetGDISurface and FlipToGDISurface restores primary; #4 second DD cannot stomp exclusive via CREATEDEVICEWINDOW */
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "coop EXCL");
    {
        IDirectDraw7 *dd_other = NULL;
        CHECK(DirectDrawCreateEx(NULL, (void **)&dd_other, &IID_IDirectDraw7, NULL) == DD_OK && dd_other, "create second DD7");
        if (dd_other) {
            CHECK(IDirectDraw7_SetCooperativeLevel(dd_other, w, DDSCL_SETFOCUSWINDOW | DDSCL_CREATEDEVICEWINDOW | DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DDERR_EXCLUSIVEMODEALREADYSET,
                  "second DD7 CREATEDEVICEWINDOW blocked while exclusive held");
            CHECK(FindWindowA("DirectDrawDeviceWnd", "DirectDrawDeviceWnd") == NULL, "no leaked device window on EXCLUSIVEMODEALREADYSET");
            IDirectDraw7_Release(dd_other);
        }
    }
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
    sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_COMPLEX | DDSCAPS_FLIP;
    sd.dwBackBufferCount = 1;
    IDirectDrawSurface7 *prim = NULL, *back = NULL, *gdi = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &prim, NULL) == DD_OK && prim, "create flip prim");
    if (prim) {
        DDSCAPS2 bc = { DDSCAPS_BACKBUFFER };
        CHECK(IDirectDrawSurface7_GetAttachedSurface(prim, &bc, &back) == DD_OK && back, "get back");
        CHECK(IDirectDrawSurface7_Flip(prim, NULL, DDFLIP_NOVSYNC) == DD_OK, "Flip");
        CHECK(IDirectDraw7_GetGDISurface(dd7, &gdi) == DD_OK && gdi == back, "GetGDISurface after Flip");
        if (gdi) IDirectDrawSurface7_Release(gdi);
        CHECK(IDirectDraw7_FlipToGDISurface(dd7) == DD_OK, "FlipToGDISurface");
        CHECK(IDirectDraw7_GetGDISurface(dd7, &gdi) == DD_OK && gdi == prim, "GetGDISurface after FlipToGDISurface");
        if (gdi) IDirectDrawSurface7_Release(gdi);
        if (back) IDirectDrawSurface7_Release(back);
        IDirectDrawSurface7_Release(prim);
    }

    IDirectDraw7_Release(dd7);
    DestroyWindow(w);
}

int main(void)
{
    test_matrix_entrypoints();
    test_dinput_conformance();
    test_ddraw_conformance();
    if (g_fail) {
        fprintf(stderr, "WAVE_909 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_909 OK\n");
    return 0;
}
