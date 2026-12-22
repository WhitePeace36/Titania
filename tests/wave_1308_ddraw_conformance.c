/*
 * Wave 1308: DirectDraw (ddraw) Windows 11 10.0.26100 conformance regression test.
 * Pins every verified root-cause fix from the Wave 1308 burn-down:
 *   1. Exclusive-mode GWLP_WNDPROC subclassing & conditional restore (never clobbers user proc)
 *   2. Win11 SetCooperativeLevel style preservation (keeps WS_OVERLAPPEDWINDOW/WS_EX_WINDOWEDGE, no rect restore)
 *   3. DDSCL_SETFOCUSWINDOW | DDSCL_CREATEDEVICEWINDOW with NULL HWND creates DirectDrawDeviceWnd before DDERR_NOHWND
 *   4. Versioned ddraw1 vs ddraw2/4/7 cooperative level (mode restore & vidmem loss), lost GetAttachedSurface, WM_PAINT
 *   5. Multi-ddraw SetDisplayMode release restoration guarded by active exclusive holder
 *   6. IDirect3D1 / IDirect3D2 EnumDevices (Ramp + RGB) & FindDevice (v1/v2/v3 sizes, D3DFDS_GUID, MMX on D3D2)
 *   7. Surface attachments (PRIMARY+COMPLEX+FLIP+FRONTBUFFER, reverse attach, 3-surface splice, complex dwBackBufferCount, v7 reject)
 *   8. SetSurfaceDesc (sysmem mipmap + aligned small pitch), EnumSurfaces(CANBECREATED|DOESEXIST), GetDisplayMode dwSize,
 *      IDirectDraw4::GetSurfaceFromDC + export OBJ_DC, HARDWAREONLY v4/v7 hel_caps, EMULATIONONLY Z-buffer, ALLOCONLOAD LPSURFACE,
 *      GetDC 32bpp A2R10G10B10 BI_RGB, and SetColorKey(NULL) + v1 vs v7 DDBLT_KEYDEST.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ddraw.h>
#include <d3d.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        g_fail++; \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static int g_paint_count;
static int g_disp_change_count;
static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PAINT) {
        g_paint_count++;
        PAINTSTRUCT ps;
        BeginPaint(h, &ps);
        EndPaint(h, &ps);
        return 0;
    }
    if (m == WM_DISPLAYCHANGE) g_disp_change_count++;
    return DefWindowProcA(h, m, w, l);
}

static LRESULT CALLBACK custom_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcA(h, m, w, l);
}

static HWND make_win(DWORD style, DWORD exstyle, int x, int y, int w, int h)
{
    static int reg;
    if (!reg) {
        WNDCLASSA wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = test_wndproc;
        wc.hInstance = GetModuleHandleA(NULL);
        wc.lpszClassName = "Wave1308DDrawWnd";
        RegisterClassA(&wc);
        reg = 1;
    }
    return CreateWindowExA(exstyle, "Wave1308DDrawWnd", "w1308", style, x, y, w, h, NULL, NULL, GetModuleHandleA(NULL), NULL);
}

static void pump(void)
{
    MSG m;
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
}

/* 1 & 2: Exclusive WndProc subclassing, conditional restore, and Win11 window style */
static void test_wndproc_and_style(void)
{
    HWND w = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, WS_EX_WINDOWEDGE, 40, 40, 240, 180);
    CHECK(w != NULL, "make_win");
    if (!w) return;
    SetForegroundWindow(w);
    pump();

    IDirectDraw7 *dd = NULL;
    CHECK(DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL) == DD_OK && dd, "CreateEx");
    if (!dd) { DestroyWindow(w); return; }

    /* DDSCL_NORMAL does NOT subclass */
    LONG_PTR orig = GetWindowLongPtrA(w, GWLP_WNDPROC);
    CHECK(orig == (LONG_PTR)test_wndproc, "initial wndproc");
    CHECK(IDirectDraw7_SetCooperativeLevel(dd, w, DDSCL_NORMAL) == DD_OK, "NORMAL");
    CHECK(GetWindowLongPtrA(w, GWLP_WNDPROC) == orig, "NORMAL must not subclass");

    /* DDSCL_EXCLUSIVE subclasses, keeps WS_CAPTION|WS_THICKFRAME & WS_EX_WINDOWEDGE, sets WS_EX_TOPMOST */
    CHECK(IDirectDraw7_SetCooperativeLevel(dd, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "EXCL");
    LONG_PTR sub = GetWindowLongPtrA(w, GWLP_WNDPROC);
    CHECK(sub != orig, "EXCLUSIVE must subclass wndproc");
    DWORD st = (DWORD)GetWindowLongA(w, GWL_STYLE);
    DWORD ex = (DWORD)GetWindowLongA(w, GWL_EXSTYLE);
    CHECK((st & (WS_CAPTION | WS_THICKFRAME)) == (WS_CAPTION | WS_THICKFRAME), "Win11 keeps caption/thickframe: 0x%lx", (unsigned long)st);
    CHECK((ex & WS_EX_WINDOWEDGE) != 0, "Win11 keeps WS_EX_WINDOWEDGE: 0x%lx", (unsigned long)ex);
    CHECK((ex & WS_EX_TOPMOST) != 0, "Win11 sets WS_EX_TOPMOST for foreground exclusive: 0x%lx", (unsigned long)ex);

    /* Leaving exclusive restores orig wndproc, clears WS_EX_TOPMOST, keeps fullscreen rect */
    RECT fs_rc, after_rc;
    GetWindowRect(w, &fs_rc);
    CHECK(IDirectDraw7_SetCooperativeLevel(dd, w, DDSCL_NORMAL) == DD_OK, "back to NORMAL");
    CHECK(GetWindowLongPtrA(w, GWLP_WNDPROC) == orig, "NORMAL must restore orig wndproc");
    CHECK(!(GetWindowLongA(w, GWL_EXSTYLE) & WS_EX_TOPMOST), "NORMAL clears WS_EX_TOPMOST");
    GetWindowRect(w, &after_rc);
    CHECK(EqualRect(&fs_rc, &after_rc), "NORMAL does not restore pre-exclusive rect");

    /* If app installs custom wndproc while exclusive, Release must NOT clobber it */
    CHECK(IDirectDraw7_SetCooperativeLevel(dd, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "EXCL 2");
    /* Bad WM_WINDOWPOSCHANGING lParam on subclassed exclusive HWND must not crash (#5) */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (noacc) {
        SendMessageA(w, WM_WINDOWPOSCHANGING, 0, (LPARAM)noacc);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
    SetWindowLongPtrA(w, GWLP_WNDPROC, (LONG_PTR)custom_wndproc);
    IDirectDraw7_Release(dd);
    CHECK(GetWindowLongPtrA(w, GWLP_WNDPROC) == (LONG_PTR)custom_wndproc, "Release must not clobber app-replaced wndproc");
    DestroyWindow(w);
}

/* 3: DDSCL_SETFOCUSWINDOW | DDSCL_CREATEDEVICEWINDOW with NULL HWND */
static void test_create_device_window_null(void)
{
    IDirectDraw7 *dd = NULL;
    CHECK(DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL) == DD_OK && dd, "CreateEx");
    if (!dd) return;
    HRESULT hr = IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_SETFOCUSWINDOW | DDSCL_CREATEDEVICEWINDOW | DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
    CHECK(hr == DDERR_NOHWND, "SETFOCUS+CREATEDEVICE NULL -> DDERR_NOHWND (0x%lx)", (unsigned long)hr);
    HWND dw = FindWindowA("DirectDrawDeviceWnd", "DirectDrawDeviceWnd");
    CHECK(dw != NULL, "DirectDrawDeviceWnd created before DDERR_NOHWND");
    IDirectDraw7_Release(dd);
    CHECK(FindWindowA("DirectDrawDeviceWnd", "DirectDrawDeviceWnd") == NULL, "DirectDrawDeviceWnd destroyed on Release");
}

/* 4 & 5: ddraw1 vs ddraw7 coop mode/lost semantics, WM_PAINT on primary release, multi-ddraw release */
static void test_coop_versions_and_multi(void)
{
    int nat_w = GetSystemMetrics(SM_CXSCREEN), nat_h = GetSystemMetrics(SM_CYSCREEN);
    HWND w = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 0, 320, 240);
    CHECK(w != NULL, "make_win");
    if (!w) return;
    SetForegroundWindow(w);

    /* IDirectDraw7 restores display mode and loses vidmem surfaces on EXCLUSIVE -> NORMAL */
    IDirectDraw7 *dd7 = NULL;
    CHECK(DirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7, "CreateEx dd7");
    if (dd7) {
        CHECK(IDirectDraw7_SetCooperativeLevel(dd7, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "dd7 EXCL");
        g_disp_change_count = 0;
        CHECK(IDirectDraw7_SetDisplayMode(dd7, 640, 480, 16, 0, 0) == DD_OK, "dd7 SetDisplayMode 640x480");
        CHECK(g_disp_change_count >= 1, "sync WM_DISPLAYCHANGE on SetDisplayMode");
        DDSURFACEDESC2 sd;
        memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
        sd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
        sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FLIP | DDSCAPS_COMPLEX;
        sd.dwBackBufferCount = 1;
        IDirectDrawSurface7 *prim = NULL;
        CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &prim, NULL) == DD_OK && prim, "dd7 primary");
        CHECK(IDirectDraw7_SetCooperativeLevel(dd7, w, DDSCL_NORMAL) == DD_OK, "dd7 -> NORMAL");
        CHECK(GetSystemMetrics(SM_CXSCREEN) == nat_w && GetSystemMetrics(SM_CYSCREEN) == nat_h, "dd7 restored mode on NORMAL");
        if (prim) {
            CHECK(IDirectDrawSurface7_IsLost(prim) == DDERR_SURFACELOST, "dd7 primary lost on NORMAL");
            DDSCAPS2 bc = { DDSCAPS_BACKBUFFER, 0, 0, { 0 } };
            IDirectDrawSurface7 *back = NULL;
            CHECK(IDirectDrawSurface7_GetAttachedSurface(prim, &bc, &back) == DDERR_SURFACELOST, "GetAttachedSurface on lost -> DDERR_SURFACELOST");
            IDirectDrawSurface7_Release(prim);
        }
        IDirectDraw7_Release(dd7);
    }

    /* IDirectDraw1 does NOT restore display mode or lose vidmem surfaces on EXCLUSIVE -> NORMAL; releasing primary posts WM_PAINT */
    IDirectDraw *dd1 = NULL;
    CHECK(DirectDrawCreate(NULL, &dd1, NULL) == DD_OK && dd1, "DirectDrawCreate dd1");
    if (dd1) {
        CHECK(IDirectDraw_SetCooperativeLevel(dd1, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "dd1 EXCL");
        CHECK(IDirectDraw_SetDisplayMode(dd1, 640, 480, 16) == DD_OK, "dd1 SetDisplayMode 640x480");
        DDSURFACEDESC sd1;
        memset(&sd1, 0, sizeof sd1); sd1.dwSize = sizeof sd1;
        sd1.dwFlags = DDSD_CAPS; sd1.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
        IDirectDrawSurface *prim1 = NULL;
        CHECK(IDirectDraw_CreateSurface(dd1, &sd1, &prim1, NULL) == DD_OK && prim1, "dd1 primary");
        CHECK(IDirectDraw_SetCooperativeLevel(dd1, w, DDSCL_NORMAL) == DD_OK, "dd1 -> NORMAL");
        CHECK(GetSystemMetrics(SM_CXSCREEN) == 640 && GetSystemMetrics(SM_CYSCREEN) == 480, "dd1 keeps mode on NORMAL");
        if (prim1) {
            CHECK(IDirectDrawSurface_IsLost(prim1) == DD_OK, "dd1 keeps primary alive on NORMAL");
            g_paint_count = 0;
            IDirectDrawSurface_Release(prim1);
            pump();
            CHECK(g_paint_count >= 1, "releasing primary while mode_set posts WM_PAINT");
        }
        IDirectDraw_Release(dd1);
        CHECK(GetSystemMetrics(SM_CXSCREEN) == nat_w && GetSystemMetrics(SM_CYSCREEN) == nat_h, "dd1 Release restores mode");
    }

    /* Multi-ddraw: releasing non-exclusive dd1 must NOT clobber mode while dd2 holds exclusive */
    IDirectDraw7 *a = NULL, *b = NULL;
    HWND w2 = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 10, 10, 200, 200);
    CHECK(DirectDrawCreateEx(NULL, (void **)&a, &IID_IDirectDraw7, NULL) == DD_OK && a, "multi a");
    CHECK(DirectDrawCreateEx(NULL, (void **)&b, &IID_IDirectDraw7, NULL) == DD_OK && b, "multi b");
    if (a && b && w2) {
        CHECK(IDirectDraw7_SetCooperativeLevel(a, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "a EXCL");
        CHECK(IDirectDraw7_SetDisplayMode(a, 640, 480, 16, 0, 0) == DD_OK, "a mode 640x480");
        CHECK(IDirectDraw7_SetCooperativeLevel(a, w, DDSCL_NORMAL) == DD_OK, "a NORMAL");
        CHECK(IDirectDraw7_SetCooperativeLevel(b, w2, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "b EXCL");
        CHECK(IDirectDraw7_SetDisplayMode(b, 800, 600, 16, 0, 0) == DD_OK, "b mode 800x600");
        IDirectDraw7_Release(a); a = NULL;
        CHECK(GetSystemMetrics(SM_CXSCREEN) == 800 && GetSystemMetrics(SM_CYSCREEN) == 600, "releasing a keeps b's exclusive mode");
        IDirectDraw7_Release(b); b = NULL;
        CHECK(GetSystemMetrics(SM_CXSCREEN) == nat_w && GetSystemMetrics(SM_CYSCREEN) == nat_h, "releasing b restores native mode");
    }
    if (a) IDirectDraw7_Release(a);
    if (b) IDirectDraw7_Release(b);
    if (w2) DestroyWindow(w2);
    DestroyWindow(w);
}

/* 6: IDirect3D1 / IDirect3D2 EnumDevices & FindDevice */
static int g_d3d_enum_count;
static int g_d3d_saw_ramp, g_d3d_saw_rgb;
static DWORD g_d3d_seen_size;
static HRESULT WINAPI d3d_enum_cb(GUID *guid, LPSTR desc, LPSTR name, LPD3DDEVICEDESC hal, LPD3DDEVICEDESC hel, void *ctx)
{
    (void)desc; (void)name; (void)ctx;
    g_d3d_enum_count++;
    if (hal && hel) g_d3d_seen_size = hel->dwSize;
    if (guid && IsEqualGUID(guid, &IID_IDirect3DRampDevice)) g_d3d_saw_ramp = 1;
    if (guid && IsEqualGUID(guid, &IID_IDirect3DRGBDevice)) g_d3d_saw_rgb = 1;
    return D3DENUMRET_OK;
}

static void test_d3d12_devices(void)
{
    IDirectDraw *dd = NULL;
    CHECK(DirectDrawCreate(NULL, &dd, NULL) == DD_OK && dd, "DirectDrawCreate for D3D");
    if (!dd) return;

    IDirect3D *d3d1 = NULL;
    IDirect3D2 *d3d2 = NULL;
    CHECK(IDirectDraw_QueryInterface(dd, &IID_IDirect3D, (void **)&d3d1) == DD_OK && d3d1, "QI IDirect3D");
    CHECK(IDirectDraw_QueryInterface(dd, &IID_IDirect3D2, (void **)&d3d2) == DD_OK && d3d2, "QI IDirect3D2");

    if (d3d1) {
        g_d3d_enum_count = g_d3d_saw_ramp = g_d3d_saw_rgb = 0; g_d3d_seen_size = 0;
        CHECK(IDirect3D_EnumDevices(d3d1, d3d_enum_cb, NULL) == D3D_OK, "D3D1 EnumDevices");
        CHECK(g_d3d_enum_count >= 2 && g_d3d_saw_ramp && g_d3d_saw_rgb, "D3D1 enumerated Ramp+RGB (%d)", g_d3d_enum_count);
        CHECK(g_d3d_seen_size == 172, "D3D1 D3DDEVICEDESC size=%lu expected 172", (unsigned long)g_d3d_seen_size);

        D3DFINDDEVICESEARCH s;
        D3DFINDDEVICERESULT r;
        memset(&s, 0, sizeof s); s.dwSize = sizeof s;
        s.dwFlags = D3DFDS_GUID;
        s.guid = IID_IDirect3DRGBDevice;
        memset(&r, 0, sizeof r); r.dwSize = sizeof r;
        CHECK(IDirect3D_FindDevice(d3d1, &s, &r) == D3D_OK && IsEqualGUID(&r.guid, &IID_IDirect3DRGBDevice), "D3D1 FindDevice RGB");
        s.guid = IID_IDirect3DMMXDevice;
        CHECK(IDirect3D_FindDevice(d3d1, &s, &r) == DDERR_NOTFOUND, "D3D1 FindDevice MMX -> DDERR_NOTFOUND");
        CHECK(IDirect3D_FindDevice(d3d1, NULL, &r) == DDERR_INVALIDPARAMS, "D3D1 FindDevice NULL search");
        IDirect3D_Release(d3d1);
    }

    if (d3d2) {
        g_d3d_enum_count = g_d3d_saw_ramp = g_d3d_saw_rgb = 0; g_d3d_seen_size = 0;
        CHECK(IDirect3D2_EnumDevices(d3d2, d3d_enum_cb, NULL) == D3D_OK, "D3D2 EnumDevices");
        CHECK(g_d3d_enum_count >= 2 && g_d3d_saw_ramp && g_d3d_saw_rgb, "D3D2 enumerated Ramp+RGB");
        CHECK(g_d3d_seen_size == 204, "D3D2 D3DDEVICEDESC size=%lu expected 204", (unsigned long)g_d3d_seen_size);

        D3DFINDDEVICESEARCH s;
        D3DFINDDEVICERESULT r;
        memset(&s, 0, sizeof s); s.dwSize = sizeof s;
        s.dwFlags = D3DFDS_GUID;
        s.guid = IID_IDirect3DMMXDevice;
        memset(&r, 0, sizeof r); r.dwSize = sizeof r;
        CHECK(IDirect3D2_FindDevice(d3d2, &s, &r) == D3D_OK && IsEqualGUID(&r.guid, &IID_IDirect3DMMXDevice), "D3D2 FindDevice MMX");
        /* v1 result (364 bytes) on IDirect3D2::FindDevice reports dwSize == 204 (Win11 ddraw2.c:14849-14852) without overrun */
        unsigned char r1[364 + 8];
        memset(r1, 0xaa, sizeof r1);
        DWORD r1_sz = 364, hal_sz = 0, hel_sz = 0;
        memcpy(r1, &r1_sz, 4);
        CHECK(IDirect3D2_FindDevice(d3d2, &s, (D3DFINDDEVICERESULT *)r1) == D3D_OK, "D3D2 FindDevice v1 result");
        memcpy(&hal_sz, r1 + 20, 4);
        memcpy(&hel_sz, r1 + 20 + 172, 4);
        CHECK(hal_sz == 204 && hel_sz == 204 && r1[364] == 0xaa, "D3D2 FindDevice v1 result dwSize hal=%lu hel=%lu sentinel=0x%02x",
              (unsigned long)hal_sz, (unsigned long)hel_sz, r1[364]);
        IDirect3D2_Release(d3d2);
    }

    IDirectDraw_Release(dd);
}

/* 7: Surface attachment rules, PRIMARY+COMPLEX+FLIP+FRONTBUFFER, splice, dwBackBufferCount, v7 reject */
static void test_attachments_and_caps(void)
{
    HWND w = make_win(WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 0, 320, 240);
    if (!w) return;
    IDirectDraw *dd1 = NULL;
    CHECK(DirectDrawCreate(NULL, &dd1, NULL) == DD_OK && dd1, "DirectDrawCreate");
    if (!dd1) { DestroyWindow(w); return; }
    CHECK(IDirectDraw_SetCooperativeLevel(dd1, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "EXCL");

    /* PRIMARYSURFACE | COMPLEX | FLIP | FRONTBUFFER -> DDERR_INVALIDCAPS; without COMPLEX|FLIP -> DD_OK */
    DDSURFACEDESC sd;
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
    sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_COMPLEX | DDSCAPS_FLIP | DDSCAPS_FRONTBUFFER;
    sd.dwBackBufferCount = 1;
    IDirectDrawSurface *s = NULL;
    CHECK(IDirectDraw_CreateSurface(dd1, &sd, &s, NULL) == DDERR_INVALIDCAPS, "PRIMARY|COMPLEX|FLIP|FRONTBUFFER -> INVALIDCAPS");

    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS;
    sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FRONTBUFFER;
    CHECK(IDirectDraw_CreateSurface(dd1, &sd, &s, NULL) == DD_OK && s, "PRIMARY|FRONTBUFFER succeeds");
    if (s) IDirectDrawSurface_Release(s);

    /* Complex flip chain: adding/deleting an extra offscreen updates dwBackBufferCount */
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
    sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_COMPLEX | DDSCAPS_FLIP;
    sd.dwBackBufferCount = 1;
    IDirectDrawSurface *prim = NULL, *extra = NULL;
    CHECK(IDirectDraw_CreateSurface(dd1, &sd, &prim, NULL) == DD_OK && prim, "complex primary");
    if (prim) {
        DDSURFACEDESC pdesc;
        memset(&pdesc, 0, sizeof pdesc); pdesc.dwSize = sizeof pdesc;
        IDirectDrawSurface_GetSurfaceDesc(prim, &pdesc);
        memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
        sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
        sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN;
        sd.dwWidth = pdesc.dwWidth; sd.dwHeight = pdesc.dwHeight;
        CHECK(IDirectDraw_CreateSurface(dd1, &sd, &extra, NULL) == DD_OK && extra, "extra offscreen");
        if (extra) {
            CHECK(IDirectDrawSurface_AddAttachedSurface(prim, extra) == DD_OK, "attach extra to complex primary");
            memset(&pdesc, 0, sizeof pdesc); pdesc.dwSize = sizeof pdesc;
            IDirectDrawSurface_GetSurfaceDesc(prim, &pdesc);
            CHECK(pdesc.dwBackBufferCount == 2, "dwBackBufferCount incremented to 2 (got %lu)", (unsigned long)pdesc.dwBackBufferCount);
            CHECK(IDirectDrawSurface_DeleteAttachedSurface(prim, 0, extra) == DD_OK, "detach extra");
            memset(&pdesc, 0, sizeof pdesc); pdesc.dwSize = sizeof pdesc;
            IDirectDrawSurface_GetSurfaceDesc(prim, &pdesc);
            CHECK(pdesc.dwBackBufferCount == 1, "dwBackBufferCount decremented to 1 (got %lu)", (unsigned long)pdesc.dwBackBufferCount);
            IDirectDrawSurface_Release(extra);
        }
        IDirectDrawSurface_Release(prim);
    }

    /* Reverse attach -> DDERR_SURFACEALREADYATTACHED; v7 rejects standalone non-zbuffer attach */
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN; sd.dwWidth = 32; sd.dwHeight = 32;
    IDirectDrawSurface *a = NULL, *b = NULL;
    CHECK(IDirectDraw_CreateSurface(dd1, &sd, &a, NULL) == DD_OK && a, "offscreen a");
    CHECK(IDirectDraw_CreateSurface(dd1, &sd, &b, NULL) == DD_OK && b, "offscreen b");
    if (a && b) {
        CHECK(IDirectDrawSurface_AddAttachedSurface(a, b) == DD_OK, "v1 attach a->b");
        CHECK(IDirectDrawSurface_AddAttachedSurface(b, a) == DDERR_SURFACEALREADYATTACHED, "reverse attach -> SURFACEALREADYATTACHED");
        CHECK(IDirectDrawSurface_DeleteAttachedSurface(a, 0, b) == DD_OK, "detach a->b");

        IDirectDrawSurface7 *a7 = NULL, *b7 = NULL;
        IDirectDrawSurface_QueryInterface(a, &IID_IDirectDrawSurface7, (void **)&a7);
        IDirectDrawSurface_QueryInterface(b, &IID_IDirectDrawSurface7, (void **)&b7);
        if (a7 && b7) {
            CHECK(IDirectDrawSurface7_AddAttachedSurface(a7, b7) == DDERR_CANNOTATTACHSURFACE, "v7 rejects standalone non-zbuffer attach");
        }
        if (a7) IDirectDrawSurface7_Release(a7);
        if (b7) IDirectDrawSurface7_Release(b7);
    }
    if (a) IDirectDrawSurface_Release(a);
    if (b) IDirectDrawSurface_Release(b);
    IDirectDraw_Release(dd1);
    DestroyWindow(w);
}

/* 8: SetSurfaceDesc, EnumSurfaces, GetDisplayMode, GetSurfaceFromDC, HARDWAREONLY/EMULATIONONLY, ALLOCONLOAD, GetDC A2R10G10B10, ColorKey */
static int g_es_calls, g_es_nonnull;
static HRESULT WINAPI es_cb(LPDIRECTDRAWSURFACE7 surf, LPDDSURFACEDESC2 desc, void *ctx)
{
    (void)desc; (void)ctx;
    g_es_calls++;
    if (surf) g_es_nonnull++;
    return DDENUMRET_OK;
}

static void test_misc_win11_parity(void)
{
    HWND w = make_win(WS_OVERLAPPEDWINDOW, 0, 0, 0, 64, 64);
    if (!w) return;

    /* 8a: HARDWAREONLY zeroes hel_caps on v4/v7 while preserving v1 */
    IDirectDraw *hw1 = NULL;
    CHECK(DirectDrawCreate((GUID *)(ULONG_PTR)1 /* DDCREATE_HARDWAREONLY */, &hw1, NULL) == DD_OK && hw1, "Create HARDWAREONLY");
    if (hw1) {
        DDCAPS hal, hel;
        memset(&hal, 0, sizeof hal); hal.dwSize = sizeof hal;
        memset(&hel, 0, sizeof hel); hel.dwSize = sizeof hel;
#ifdef _WIN64
        CHECK(IDirectDraw_GetCaps(hw1, &hal, &hel) == DD_OK && hel.ddsCaps.dwCaps != 0, "HARDWAREONLY v1 keeps hel caps on x64");
#else
        CHECK(IDirectDraw_GetCaps(hw1, &hal, &hel) == DD_OK && hel.ddsCaps.dwCaps == 0, "HARDWAREONLY v1 zeroes hel caps on i386");
#endif
        IDirectDraw4 *hw4 = NULL;
        if (IDirectDraw_QueryInterface(hw1, &IID_IDirectDraw4, (void **)&hw4) == DD_OK && hw4) {
            memset(&hal, 0, sizeof hal); hal.dwSize = sizeof hal;
            memset(&hel, 0, sizeof hel); hel.dwSize = sizeof hel;
            CHECK(IDirectDraw4_GetCaps(hw4, &hal, &hel) == DD_OK && hel.ddsCaps.dwCaps == 0, "HARDWAREONLY v4 zeroes hel caps");
            IDirectDraw4_Release(hw4);
        }
        IDirectDraw_Release(hw1);
    }

    /* 8b: EMULATIONONLY rejects 24-bit Z-buffer */
    IDirectDraw *emu = NULL;
    CHECK(DirectDrawCreate((GUID *)(ULONG_PTR)2 /* DDCREATE_EMULATIONONLY */, &emu, NULL) == DD_OK && emu, "Create EMULATIONONLY");
    if (emu) {
        CHECK(IDirectDraw_SetCooperativeLevel(emu, w, DDSCL_NORMAL) == DD_OK, "emu NORMAL");
        DDSURFACEDESC zsd;
        memset(&zsd, 0, sizeof zsd); zsd.dwSize = sizeof zsd;
        zsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
        zsd.ddsCaps.dwCaps = DDSCAPS_ZBUFFER;
        zsd.dwWidth = 16; zsd.dwHeight = 16;
        zsd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
        zsd.ddpfPixelFormat.dwFlags = DDPF_ZBUFFER;
        zsd.ddpfPixelFormat.dwZBufferBitDepth = 24;
        zsd.ddpfPixelFormat.dwZBitMask = 0x00ffffff;
        IDirectDrawSurface *zs = NULL;
        CHECK(IDirectDraw_CreateSurface(emu, &zsd, &zs, NULL) == DDERR_INVALIDPIXELFORMAT, "EMULATIONONLY 24-bit Z -> INVALIDPIXELFORMAT");
        if (zs) IDirectDrawSurface_Release(zs);
        IDirectDraw_Release(emu);
    }

    IDirectDraw7 *dd7 = NULL;
    CHECK(DirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7, "CreateEx dd7");
    if (!dd7) { DestroyWindow(w); return; }
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, w, DDSCL_NORMAL) == DD_OK, "dd7 NORMAL");

    /* 8c: GetDisplayMode writes version-specific dwSize */
    IDirectDraw *dd1 = NULL;
    IDirectDraw4 *dd4 = NULL;
    IDirectDraw7_QueryInterface(dd7, &IID_IDirectDraw, (void **)&dd1);
    IDirectDraw7_QueryInterface(dd7, &IID_IDirectDraw4, (void **)&dd4);
    if (dd1) {
        DDSURFACEDESC2 md;
        memset(&md, 0xcc, sizeof md); md.dwSize = sizeof(DDSURFACEDESC2);
        CHECK(IDirectDraw_GetDisplayMode(dd1, (DDSURFACEDESC *)&md) == DD_OK && md.dwSize == sizeof(DDSURFACEDESC),
              "v1 GetDisplayMode sets dwSize=108 (got %lu)", (unsigned long)md.dwSize);
        IDirectDraw_Release(dd1);
    }
    if (dd4) {
        DDSURFACEDESC2 md;
        memset(&md, 0xcc, sizeof md); md.dwSize = sizeof(DDSURFACEDESC);
        CHECK(IDirectDraw4_GetDisplayMode(dd4, &md) == DD_OK && md.dwSize == sizeof(DDSURFACEDESC2),
              "v4 GetDisplayMode sets dwSize=124 (got %lu)", (unsigned long)md.dwSize);
    }

    /* 8d: EnumSurfaces CANBECREATED | DOESEXIST takes CANBECREATED branch */
    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN; sd.dwWidth = 16; sd.dwHeight = 16;
    g_es_calls = g_es_nonnull = 0;
    CHECK(IDirectDraw7_EnumSurfaces(dd7, DDENUMSURFACES_CANBECREATED | DDENUMSURFACES_DOESEXIST | DDENUMSURFACES_MATCH, &sd, NULL, es_cb) == DD_OK,
          "EnumSurfaces CANBECREATED|DOESEXIST");
    CHECK(g_es_calls == 1 && g_es_nonnull == 0, "CANBECREATED|DOESEXIST calls=%d nonnull=%d", g_es_calls, g_es_nonnull);

    /* 8e: SetSurfaceDesc on sysmem mipmap sublevel + DDSD_LPSURFACE on ALLOCONLOAD texture */
    static DWORD buf[16 * 16];
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_MIPMAPCOUNT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_SYSTEMMEMORY | DDSCAPS_MIPMAP | DDSCAPS_COMPLEX;
    sd.dwWidth = 16; sd.dwHeight = 16; sd.dwMipMapCount = 2;
    sd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB; sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00ff0000; sd.ddpfPixelFormat.dwGBitMask = 0x0000ff00; sd.ddpfPixelFormat.dwBBitMask = 0x000000ff;
    IDirectDrawSurface7 *mip = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &mip, NULL) == DD_OK && mip, "sysmem mipmap");
    if (mip) {
        DDSCAPS2 mc = { DDSCAPS_TEXTURE | DDSCAPS_MIPMAP, 0, 0, { 0 } };
        IDirectDrawSurface7 *sub = NULL;
        CHECK(IDirectDrawSurface7_GetAttachedSurface(mip, &mc, &sub) == DD_OK && sub, "mipmap sublevel");
        if (sub) {
            DDSURFACEDESC2 up;
            memset(&up, 0, sizeof up); up.dwSize = sizeof up;
            up.dwFlags = DDSD_LPSURFACE | DDSD_WIDTH | DDSD_PITCH;
            up.dwWidth = 8; up.lPitch = 4; up.lpSurface = buf;
            CHECK(IDirectDrawSurface7_SetSurfaceDesc(sub, &up, 0) == DD_OK, "SetSurfaceDesc on sysmem mipmap sublevel");
            IDirectDrawSurface7_Release(sub);
        }
        IDirectDrawSurface7_Release(mip);
    }

    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_LPSURFACE | DDSD_PITCH | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_SYSTEMMEMORY | DDSCAPS_TEXTURE | DDSCAPS_ALLOCONLOAD;
    sd.dwWidth = 16; sd.dwHeight = 16; sd.lPitch = 64; sd.lpSurface = buf;
    sd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB; sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00ff0000; sd.ddpfPixelFormat.dwGBitMask = 0x0000ff00; sd.ddpfPixelFormat.dwBBitMask = 0x000000ff;
    IDirectDrawSurface7 *allocs = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &allocs, NULL) == DD_OK && allocs, "CreateSurface SYSMEM|TEXTURE|ALLOCONLOAD + LPSURFACE");
    if (allocs) IDirectDrawSurface7_Release(allocs);

    /* 8f: GetDC on 32bpp A2R10G10B10 uses BI_RGB; IDirectDraw4::GetSurfaceFromDC returns v1; export returns OBJ_DC */
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    sd.dwWidth = 16; sd.dwHeight = 16;
    sd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_ALPHAPIXELS;
    sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x3ff00000; sd.ddpfPixelFormat.dwGBitMask = 0x000ffc00;
    sd.ddpfPixelFormat.dwBBitMask = 0x000003ff; sd.ddpfPixelFormat.dwRGBAlphaBitMask = 0xc0000000;
    IDirectDrawSurface7 *a2r10 = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &a2r10, NULL) == DD_OK && a2r10, "A2R10G10B10 surface");
    if (a2r10) {
        HDC dc = NULL;
        CHECK(IDirectDrawSurface7_GetDC(a2r10, &dc) == DD_OK && dc, "GetDC A2R10G10B10");
        if (dc) {
            HBITMAP hbm = (HBITMAP)GetCurrentObject(dc, OBJ_BITMAP);
            DIBSECTION ds;
            memset(&ds, 0, sizeof ds);
            CHECK(GetObjectA(hbm, sizeof ds, &ds) == sizeof ds && ds.dsBmih.biCompression == BI_RGB,
                  "A2R10G10B10 DIB biCompression=%lu expected BI_RGB", (unsigned long)ds.dsBmih.biCompression);
            if (dd4) {
                IDirectDrawSurface4 *got4 = NULL;
                IDirectDrawSurface *s1 = NULL;
                IDirectDrawSurface7_QueryInterface(a2r10, &IID_IDirectDrawSurface, (void **)&s1);
                CHECK(IDirectDraw4_GetSurfaceFromDC(dd4, dc, &got4) == DD_OK && (void *)got4 == (void *)s1,
                      "IDirectDraw4::GetSurfaceFromDC returns v1 surface");
                if (got4) IDirectDrawSurface4_Release(got4);
                if (s1) IDirectDrawSurface_Release(s1);
            }
            typedef HRESULT (WINAPI *PFN_GSFDC)(HDC, void **, HDC *);
            PFN_GSFDC pGSFDC = (PFN_GSFDC)(void *)GetProcAddress(GetModuleHandleA("ddraw.dll"), "GetSurfaceFromDC");
            if (pGSFDC) {
                void *es = NULL; HDC out_dc = NULL, out_dc2 = NULL;
                CHECK(pGSFDC(dc, &es, &out_dc) == DD_OK && out_dc != NULL && GetObjectType(out_dc) == OBJ_DC &&
                      GetDeviceCaps(out_dc, TECHNOLOGY) == DT_RASDISPLAY, "export GetSurfaceFromDC returns OBJ_DC");
                if (es) IUnknown_Release((IUnknown *)es);
                es = NULL;
                CHECK(pGSFDC(dc, &es, &out_dc2) == DD_OK && out_dc2 == out_dc, "export GetSurfaceFromDC caches device_dc");
                if (es) IUnknown_Release((IUnknown *)es);
            }
            IDirectDrawSurface7_ReleaseDC(a2r10, dc);
        }
        IDirectDrawSurface7_Release(a2r10);
    }

    /* 8g: SetColorKey(NULL) zeroes ckSrcBlt, retains cached ckDestBlt for v1 Blt(DDBLT_KEYDEST) while v7 uses dst */
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    sd.dwWidth = 4; sd.dwHeight = 1;
    sd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB; sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00ff0000; sd.ddpfPixelFormat.dwGBitMask = 0x0000ff00; sd.ddpfPixelFormat.dwBBitMask = 0x000000ff;
    IDirectDrawSurface7 *src7 = NULL, *dst7 = NULL;
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &src7, NULL) == DD_OK && src7, "ck src");
    CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &dst7, NULL) == DD_OK && dst7, "ck dst");
    if (src7 && dst7) {
        IDirectDrawSurface *src1 = NULL, *dst1 = NULL;
        IDirectDrawSurface7_QueryInterface(src7, &IID_IDirectDrawSurface, (void **)&src1);
        IDirectDrawSurface7_QueryInterface(dst7, &IID_IDirectDrawSurface, (void **)&dst1);
        DDCOLORKEY ck_src = { 0x000000aa, 0x000000aa }, ck_dst = { 0x00ff0000, 0x00ff0000 };
        IDirectDrawSurface_SetColorKey(src1, DDCKEY_SRCBLT, &ck_src);
        IDirectDrawSurface_SetColorKey(src1, DDCKEY_DESTBLT, &ck_src);
        IDirectDrawSurface_SetColorKey(dst1, DDCKEY_DESTBLT, &ck_dst);
        IDirectDrawSurface_SetColorKey(src1, DDCKEY_SRCBLT, NULL);
        IDirectDrawSurface_SetColorKey(src1, DDCKEY_DESTBLT, NULL);

        DDSURFACEDESC gd;
        memset(&gd, 0, sizeof gd); gd.dwSize = sizeof gd;
        gd.ddckCKSrcBlt.dwColorSpaceLowValue = 0x12345678;
        IDirectDrawSurface_GetSurfaceDesc(src1, &gd);
        CHECK(gd.ddckCKSrcBlt.dwColorSpaceLowValue == 0, "SetColorKey(SRCBLT, NULL) zeroes ckSrcBlt");

        /* Fill src=[0x00112233, 0x00112233], dst=[0x00ff0000, 0x000000aa] */
        DDSURFACEDESC2 ld;
        memset(&ld, 0, sizeof ld); ld.dwSize = sizeof ld;
        IDirectDrawSurface7_Lock(src7, NULL, &ld, DDLOCK_WAIT, NULL);
        ((DWORD *)ld.lpSurface)[0] = 0x00112233; ((DWORD *)ld.lpSurface)[1] = 0x00112233;
        IDirectDrawSurface7_Unlock(src7, NULL);
        IDirectDrawSurface7_Lock(dst7, NULL, &ld, DDLOCK_WAIT, NULL);
        ((DWORD *)ld.lpSurface)[0] = 0x00ff0000; ((DWORD *)ld.lpSurface)[1] = 0x000000aa;
        IDirectDrawSurface7_Unlock(dst7, NULL);

        /* v1 Blt(DDBLT_KEYDEST) uses cached src key (0x000000aa -> pixel 1 replaced) */
        CHECK(IDirectDrawSurface_Blt(dst1, NULL, src1, NULL, DDBLT_KEYDEST, NULL) == DD_OK, "v1 Blt KEYDEST with cached src key");
        IDirectDrawSurface7_Lock(dst7, NULL, &ld, DDLOCK_WAIT, NULL);
        DWORD p0 = ((DWORD *)ld.lpSurface)[0], p1 = ((DWORD *)ld.lpSurface)[1];
        ((DWORD *)ld.lpSurface)[0] = 0x00ff0000; ((DWORD *)ld.lpSurface)[1] = 0x000000aa;
        IDirectDrawSurface7_Unlock(dst7, NULL);
        CHECK(p0 == 0x00ff0000 && p1 == 0x00112233, "v1 KEYDEST used src cached key: p0=0x%lx p1=0x%lx", (unsigned long)p0, (unsigned long)p1);

        /* v7 Blt(DDBLT_KEYDEST) uses dst key (0x00ff0000 -> pixel 0 replaced) */
        CHECK(IDirectDrawSurface7_Blt(dst7, NULL, src7, NULL, DDBLT_KEYDEST, NULL) == DD_OK, "v7 Blt KEYDEST");
        IDirectDrawSurface7_Lock(dst7, NULL, &ld, DDLOCK_WAIT, NULL);
        p0 = ((DWORD *)ld.lpSurface)[0]; p1 = ((DWORD *)ld.lpSurface)[1];
        IDirectDrawSurface7_Unlock(dst7, NULL);
        CHECK(p0 == 0x00112233 && p1 == 0x000000aa, "v7 KEYDEST used dst key: p0=0x%lx p1=0x%lx", (unsigned long)p0, (unsigned long)p1);

        IDirectDrawSurface_Release(src1);
        IDirectDrawSurface_Release(dst1);
        IDirectDrawSurface7_Release(src7);
        IDirectDrawSurface7_Release(dst7);
    }

    /* 8h: Small-pitch self-Blt safety (#4) & bad guest pointers to GetDisplayMode / SetColorKey / GetDC (#9) */
    {
        unsigned char *guard_base = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD oldp = 0;
        CHECK(guard_base != NULL, "VirtualAlloc guard region");
        if (guard_base) {
            VirtualProtect(guard_base + 4096, 4096, PAGE_NOACCESS, &oldp);
            void *noacc = guard_base + 4096;
            /* Bad pointers to GetDisplayMode (#9) */
            CHECK(IDirectDraw7_GetDisplayMode(dd7, (DDSURFACEDESC2 *)noacc) == DDERR_INVALIDPARAMS, "GetDisplayMode PAGE_NOACCESS");
            /* Read-only valid dwSize buffer for GetDisplayMode */
            DWORD *ro = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (ro) {
                ro[0] = sizeof(DDSURFACEDESC2);
                VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
                CHECK(IDirectDraw7_GetDisplayMode(dd7, (DDSURFACEDESC2 *)ro) == DDERR_INVALIDPARAMS, "GetDisplayMode PAGE_READONLY");
                VirtualFree(ro, 0, MEM_RELEASE);
            }

            /* Create 16x16 32bpp sysmem surface for small-pitch self-Blt (#4) & SetColorKey/GetDC probes (#9) */
            DDSURFACEDESC2 ssd;
            memset(&ssd, 0, sizeof ssd); ssd.dwSize = sizeof ssd;
            ssd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
            ssd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
            ssd.dwWidth = 16; ssd.dwHeight = 16;
            ssd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
            ssd.ddpfPixelFormat.dwFlags = DDPF_RGB; ssd.ddpfPixelFormat.dwRGBBitCount = 32;
            ssd.ddpfPixelFormat.dwRBitMask = 0x00ff0000; ssd.ddpfPixelFormat.dwGBitMask = 0x0000ff00; ssd.ddpfPixelFormat.dwBBitMask = 0x000000ff;
            IDirectDrawSurface7 *sp = NULL;
            CHECK(IDirectDraw7_CreateSurface(dd7, &ssd, &sp, NULL) == DD_OK && sp, "small-pitch surface");
            if (sp) {
                /* Bad pointers to SetColorKey and GetDC (#9) */
                CHECK(IDirectDrawSurface7_SetColorKey(sp, DDCKEY_SRCBLT, (DDCOLORKEY *)noacc) == DDERR_INVALIDPARAMS, "SetColorKey PAGE_NOACCESS");
                CHECK(IDirectDrawSurface7_GetDC(sp, (HDC *)noacc) == DDERR_INVALIDPARAMS, "GetDC PAGE_NOACCESS");

                /* Small lPitch=4 self-Blt inside readable page succeeds without host OOB (#4) */
                DDSURFACEDESC2 up;
                memset(&up, 0, sizeof up); up.dwSize = sizeof up;
                up.dwFlags = DDSD_LPSURFACE | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PITCH;
                up.dwWidth = 16; up.dwHeight = 16; up.lPitch = 4;
                up.lpSurface = guard_base;
                CHECK(IDirectDrawSurface7_SetSurfaceDesc(sp, &up, 0) == DD_OK, "SetSurfaceDesc small pitch readable");
                RECT rc = { 0, 0, 16, 16 };
                CHECK(IDirectDrawSurface7_Blt(sp, &rc, sp, &rc, DDBLT_WAIT, NULL) == DD_OK, "small-pitch self-Blt readable");

                /* Small lPitch=4 abutting PAGE_NOACCESS (only 64B readable, span needs 15*4+64=124B) rejected (#4) */
                up.lpSurface = guard_base + 4096 - 64;
                CHECK(IDirectDrawSurface7_SetSurfaceDesc(sp, &up, 0) == DD_OK, "SetSurfaceDesc abutting guard page");
                CHECK(IDirectDrawSurface7_Blt(sp, &rc, sp, &rc, DDBLT_WAIT, NULL) == DDERR_INVALIDPARAMS,
                      "small-pitch self-Blt crossing guard page -> DDERR_INVALIDPARAMS");
                IDirectDrawSurface7_Release(sp);
            }
            VirtualFree(guard_base, 0, MEM_RELEASE);
        }
    }

    if (dd4) IDirectDraw4_Release(dd4);
    IDirectDraw7_Release(dd7);
    DestroyWindow(w);
}

int main(void)
{
    test_wndproc_and_style();
    test_create_device_window_null();
    test_coop_versions_and_multi();
    test_d3d12_devices();
    test_attachments_and_caps();
    test_misc_win11_parity();
    if (g_fail) {
        printf("WAVE_1308_DDRAW_CONFORMANCE FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1308_DDRAW_CONFORMANCE OK\n");
    return 0;
}
