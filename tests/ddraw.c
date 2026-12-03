/* DirectDraw (src/ddraw.cpp), against the SDK's ddraw.h: creation and enumeration, cooperative levels,
 * emulated display modes, a primary flip chain, Lock with a written pattern, Blt/BltFast (colour fill, source
 * and destination colour keys, stretch, mirror, clipping, format conversion), 8-bit palettes, GetDC text,
 * clippers, lost surfaces, vertical blank and flip pacing.
 *
 * usage: ddraw.exe [hold-ms [popup]]   popup: the game window is a screen-sized popup (the usual game; else a
 * captioned 300x200 window that DirectDraw makes fullscreen). hold-ms > 0: show the last frame (fullscreen 640x480x8: top half red, bottom
 * half blue, a green 64x64 square through a colour key) for that long after "DDRAW SHOWN"; the runner takes a
 * compositor screenshot of it. */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ddraw.h>
#include <d3d.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int failures;
#define ok(c, ...) do { if (!(c)) { failures++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define hr_is(call, want) do { HRESULT h_ = (call); ok(h_ == (HRESULT)(want), "%s: %#lx, want %#lx", #call, (unsigned long)h_, (unsigned long)(want)); } while (0)

static ULONG refs(IUnknown *u) { IUnknown_AddRef(u); return IUnknown_Release(u); }

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static HWND make_window(DWORD style, int w, int hgt)
{
    static int reg;
    if (!reg) {
        WNDCLASSW wc = {0}; wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"TitaniaDDraw";
        RegisterClassW(&wc); reg = 1;
    }
    return CreateWindowExW(0, L"TitaniaDDraw", L"ddraw", style | WS_VISIBLE, 0, 0, w, hgt, NULL, NULL, GetModuleHandleW(NULL), NULL);
}
static void pump(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }

static int enum_calls;
static BOOL WINAPI enum_cb(GUID *g, LPSTR desc, LPSTR name, LPVOID ctx)
{
    enum_calls++;
    ok(!g && desc && name && ctx == (void *)0x1234, "DirectDrawEnumerateA callback: guid %p desc %p ctx %p", g, desc, ctx);
    return TRUE;
}
static BOOL WINAPI enum_ex_cb(GUID *g, LPSTR desc, LPSTR name, LPVOID ctx, HMONITOR mon)
{
    enum_calls++;
    ok(!g && desc && name && !mon && ctx == (void *)0x5678, "DirectDrawEnumerateExA callback");
    return TRUE;
}

static void test_create(void)
{
    enum_calls = 0;
    hr_is(DirectDrawEnumerateA(enum_cb, (void *)0x1234), DD_OK);
    ok(enum_calls == 1, "DirectDrawEnumerateA: %d calls", enum_calls);
    hr_is(DirectDrawEnumerateA(NULL, NULL), DDERR_INVALIDPARAMS);
    enum_calls = 0;
    hr_is(DirectDrawEnumerateExA(enum_ex_cb, (void *)0x5678, DDENUM_ATTACHEDSECONDARYDEVICES), DD_OK);
    ok(enum_calls == 1, "DirectDrawEnumerateExA: %d calls", enum_calls);
    hr_is(DirectDrawEnumerateExA(enum_ex_cb, NULL, 0x80), DDERR_INVALIDPARAMS);
    hr_is(DirectDrawEnumerateExA(NULL, NULL, 0), DDERR_INVALIDPARAMS);
    hr_is(DirectDrawEnumerateW(NULL, NULL), DDERR_UNSUPPORTED);

    IDirectDraw *dd = (IDirectDraw *)0xdead;
    GUID bogus = { 1, 2, 3, { 4 } };
    hr_is(DirectDrawCreate(&bogus, &dd, NULL), DDERR_INVALIDDIRECTDRAWGUID);
    ok(dd == NULL, "out not cleared on failure");
    hr_is(DirectDrawCreate(NULL, NULL, NULL), DDERR_INVALIDPARAMS);
    hr_is(DirectDrawCreate(NULL, &dd, (IUnknown *)0x1), CLASS_E_NOAGGREGATION);
    void *p = NULL;
    hr_is(DirectDrawCreateEx(NULL, &p, &IID_IDirectDraw, NULL), DDERR_INVALIDPARAMS);
    hr_is(DirectDrawCreateEx(NULL, &p, &IID_IDirectDraw7, NULL), DD_OK);
    if (p) IUnknown_Release((IUnknown *)p);

    hr_is(DirectDrawCreate((GUID *)DDCREATE_EMULATIONONLY, &dd, NULL), DD_OK);
    if (!dd) return;
    IDirectDraw2 *dd2 = NULL; IDirectDraw4 *dd4 = NULL; IDirectDraw7 *dd7 = NULL; IUnknown *d3d = (IUnknown *)0x1;
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirectDraw2, (void **)&dd2), S_OK);
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirectDraw4, (void **)&dd4), S_OK);
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirectDraw7, (void **)&dd7), S_OK);
    ok(dd2 && dd4 && dd7 && (void *)dd2 != (void *)dd && (void *)dd7 != (void *)dd4, "versioned interfaces are distinct");
    /* Direct3D is not this DLL's (d7vk sits on top for it) */
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirect3D7, (void **)&d3d), E_NOINTERFACE);
    ok(d3d == NULL, "IDirect3D7 out not cleared");
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirect3D, (void **)&d3d), E_NOINTERFACE);
    ok(refs((IUnknown *)dd) == 4, "refs %lu", refs((IUnknown *)dd));
    hr_is(IDirectDraw_Initialize(dd, NULL), DDERR_ALREADYINITIALIZED);
    /* before SetCooperativeLevel */
    DDSURFACEDESC sd = { sizeof sd }; sd.dwFlags = DDSD_CAPS; sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
    IDirectDrawSurface *s = (IDirectDrawSurface *)0x1;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &s, NULL), DDERR_NOCOOPERATIVELEVELSET);
    ok(s == NULL, "surface out not cleared");
    PALETTEENTRY pe[256] = {{0}};
    IDirectDrawPalette *pal = (IDirectDrawPalette *)0x1;
    hr_is(IDirectDraw_CreatePalette(dd, DDPCAPS_8BIT, pe, &pal, NULL), DDERR_NOCOOPERATIVELEVELSET);
    /* SetCooperativeLevel's rules */
    HWND w = make_window(WS_OVERLAPPEDWINDOW, 200, 150);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, 0), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_NORMAL | DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_EXCLUSIVE), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_NORMAL | DDSCL_FULLSCREEN), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, NULL, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, (HWND)0xdead0, DDSCL_NORMAL), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_NORMAL | 0x80000000), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL), DD_OK);
    hr_is(IDirectDraw7_SetCooperativeLevel(dd7, w, DDSCL_SETFOCUSWINDOW), DD_OK);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_SETFOCUSWINDOW), DDERR_INVALIDPARAMS);   /* IDirectDraw7 only */
    /* GetCaps */
    DDCAPS hal, hel;
    hr_is(IDirectDraw_GetCaps(dd, NULL, NULL), DDERR_INVALIDPARAMS);
    memset(&hal, 0, sizeof hal); hal.dwSize = 100;
    hr_is(IDirectDraw_GetCaps(dd, &hal, NULL), DDERR_INVALIDPARAMS);
    memset(&hal, 0, sizeof hal); hal.dwSize = sizeof hal; memset(&hel, 0, sizeof hel); hel.dwSize = sizeof(DDCAPS_DX3);
    hr_is(IDirectDraw_GetCaps(dd, &hal, &hel), DD_OK);
    ok((hal.dwCaps & (DDCAPS_BLT | DDCAPS_BLTSTRETCH | DDCAPS_COLORKEY | DDCAPS_PALETTE)) == (DDCAPS_BLT | DDCAPS_BLTSTRETCH | DDCAPS_COLORKEY | DDCAPS_PALETTE),
       "hal caps %#lx", hal.dwCaps);
    ok(!(hal.dwCaps & DDCAPS_3D) && (hal.dwCKeyCaps & DDCKEYCAPS_SRCBLT) && hel.dwSize == sizeof(DDCAPS_DX3) && hal.dwVidMemTotal, "caps");
    ok(hal.ddsCaps.dwCaps & DDSCAPS_PRIMARYSURFACE, "ddsCaps %#lx", hal.ddsCaps.dwCaps);
    DWORD f = 0;
    hr_is(IDirectDraw_GetMonitorFrequency(dd, &f), DD_OK);
    ok(f >= 24 && f <= 500, "refresh %lu", f);
    hr_is(IDirectDraw_GetMonitorFrequency(dd, NULL), DDERR_INVALIDPARAMS);
    DWORD n = 99;
    hr_is(IDirectDraw_GetFourCCCodes(dd, &n, NULL), DD_OK);
    ok(n >= 5, "fourcc count %lu", n);
    hr_is(IDirectDraw_GetFourCCCodes(dd, NULL, NULL), DDERR_INVALIDPARAMS);
    IDirectDraw7_Release(dd7); IDirectDraw4_Release(dd4); IDirectDraw2_Release(dd2);
    ok(IDirectDraw_Release(dd) == 0, "last release");
    DestroyWindow(w);
}

/* EnumDisplayModes */
static int modes_seen, have_640x480x8, have_320x200, other_than_filter;
static HRESULT WINAPI mode_cb(DDSURFACEDESC *d, void *ctx)
{
    modes_seen++;
    if (d->dwSize != sizeof(DDSURFACEDESC) || !(d->dwFlags & DDSD_PIXELFORMAT)) { ok(0, "mode desc"); return DDENUMRET_CANCEL; }
    if (d->dwWidth == 640 && d->dwHeight == 480 && d->ddpfPixelFormat.dwRGBBitCount == 8 && (d->ddpfPixelFormat.dwFlags & DDPF_PALETTEINDEXED8)) have_640x480x8++;
    if (d->dwWidth == 320 && d->dwHeight == 200) have_320x200++;
    if (ctx && (d->dwWidth != 640 || d->dwHeight != 480)) other_than_filter++;
    if (d->ddpfPixelFormat.dwRGBBitCount == 16) ok(d->ddpfPixelFormat.dwRBitMask == 0xF800 && d->lPitch == (LONG)d->dwWidth * 2, "16-bit mode is 565");
    return DDENUMRET_OK;
}
static HRESULT WINAPI mode_cancel(DDSURFACEDESC2 *d, void *ctx) { (void)d; (*(int *)ctx)++; return DDENUMRET_CANCEL; }

/* the main flow: fullscreen 640x480x8 with a flip chain */
static HWND fs_window;
static void fill8(BYTE *p, LONG pitch, int x0, int y0, int x1, int y1, BYTE v) { for (int y = y0; y < y1; y++) memset(p + y * pitch + x0, v, x1 - x0); }
static BYTE px8(IDirectDrawSurface *s, int x, int y)
{
    DDSURFACEDESC d = { sizeof d };
    if (IDirectDrawSurface_Lock(s, NULL, &d, DDLOCK_WAIT | DDLOCK_READONLY, NULL)) return 0xEE;
    BYTE v = ((BYTE *)d.lpSurface)[y * d.lPitch + x];
    IDirectDrawSurface_Unlock(s, NULL);
    return v;
}

static void test_fullscreen(DWORD hold, int popup)
{
    IDirectDraw *dd = NULL;
    hr_is(DirectDrawCreate(NULL, &dd, NULL), DD_OK);
    if (!dd) return;
    IDirectDraw2 *dd2 = NULL;
    IDirectDraw_QueryInterface(dd, &IID_IDirectDraw2, (void **)&dd2);
    int native_w = GetSystemMetrics(SM_CXSCREEN), native_h = GetSystemMetrics(SM_CYSCREEN);
    fs_window = popup ? make_window(WS_POPUP, native_w, native_h) : make_window(WS_OVERLAPPEDWINDOW, 300, 200);
    pump();

    modes_seen = have_640x480x8 = have_320x200 = 0;
    hr_is(IDirectDraw_EnumDisplayModes(dd, 0, NULL, NULL, mode_cb), DD_OK);
    ok(modes_seen > 6 && have_640x480x8 == 1, "EnumDisplayModes: %d modes, 640x480x8 %d", modes_seen, have_640x480x8);
    ok(have_320x200 == 3 || native_w < 320, "320x200 in 8/16/32 bits: %d", have_320x200);
    hr_is(IDirectDraw_EnumDisplayModes(dd, 0, NULL, NULL, NULL), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_EnumDisplayModes(dd, 0x100, NULL, NULL, mode_cb), DDERR_INVALIDPARAMS);
    DDSURFACEDESC filt = { sizeof filt }; filt.dwFlags = DDSD_WIDTH | DDSD_HEIGHT; filt.dwWidth = 640; filt.dwHeight = 480;
    modes_seen = other_than_filter = 0;
    hr_is(IDirectDraw_EnumDisplayModes(dd, DDEDM_REFRESHRATES, &filt, (void *)1, mode_cb), DD_OK);
    DWORD hz = 0;
    IDirectDraw_GetMonitorFrequency(dd, &hz);
    /* DDEDM_REFRESHRATES: 8/16/32 bits at 60 Hz and at the output's rate */
    ok(modes_seen == (hz == 60 ? 3 : 6) && !other_than_filter, "filtered: %d modes (output %lu Hz), %d others", modes_seen, hz, other_than_filter);
    filt.dwSize = 3;
    hr_is(IDirectDraw_EnumDisplayModes(dd, 0, &filt, NULL, mode_cb), DDERR_INVALIDPARAMS);
    IDirectDraw7 *dd7 = NULL; int cancels = 0;
    IDirectDraw_QueryInterface(dd, &IID_IDirectDraw7, (void **)&dd7);
    hr_is(IDirectDraw7_EnumDisplayModes(dd7, 0, NULL, &cancels, mode_cancel), DD_OK);
    ok(cancels == 1, "DDENUMRET_CANCEL stops the enumeration: %d calls", cancels);

    RECT orig; GetWindowRect(fs_window, &orig);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, fs_window, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN), DD_OK);
    /* a second DirectDraw object cannot take exclusive mode, nor change the mode */
    IDirectDraw *other = NULL;
    DirectDrawCreate(NULL, &other, NULL);
    hr_is(IDirectDraw_SetCooperativeLevel(other, fs_window, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN), DDERR_EXCLUSIVEMODEALREADYSET);
    hr_is(IDirectDraw_SetDisplayMode(other, 640, 480, 16), DDERR_NOEXCLUSIVEMODE);
    hr_is(IDirectDraw7_TestCooperativeLevel(dd7), DD_OK);
    IDirectDraw_Release(other);

    hr_is(IDirectDraw_SetDisplayMode(dd, 641, 480, 8), DDERR_INVALIDMODE);
    hr_is(IDirectDraw_SetDisplayMode(dd, 640, 480, 12), DDERR_INVALIDMODE);
    hr_is(IDirectDraw2_SetDisplayMode(dd2, 640, 480, 8, 0, 0x10), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw2_SetDisplayMode(dd2, 640, 480, 8, 0, 0), DD_OK);
    pump();
    ok(GetSystemMetrics(SM_CXSCREEN) == 640 && GetSystemMetrics(SM_CYSCREEN) == 480, "emulated mode: %dx%d", GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
    RECT wr; GetWindowRect(fs_window, &wr);
    ok(wr.left == 0 && wr.top == 0 && wr.right == 640 && wr.bottom == 480, "exclusive window covers the mode: %ld,%ld-%ld,%ld", wr.left, wr.top, wr.right, wr.bottom);
    ok(!(GetWindowLongW(fs_window, GWL_STYLE) & WS_CAPTION), "fullscreen popup style %#lx", GetWindowLongW(fs_window, GWL_STYLE));
    DDSURFACEDESC md = { sizeof md };
    hr_is(IDirectDraw_GetDisplayMode(dd, &md), DD_OK);
    ok(md.dwWidth == 640 && md.dwHeight == 480 && md.ddpfPixelFormat.dwRGBBitCount == 8 && (md.ddpfPixelFormat.dwFlags & DDPF_PALETTEINDEXED8) && md.lPitch == 640,
       "GetDisplayMode %lux%lu %lu bpp pitch %ld", md.dwWidth, md.dwHeight, md.ddpfPixelFormat.dwRGBBitCount, md.lPitch);
    md.dwSize = 0;
    hr_is(IDirectDraw_GetDisplayMode(dd, &md), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_GetDisplayMode(dd, NULL), DDERR_INVALIDPARAMS);

    /* the primary with one back buffer */
    DDSURFACEDESC sd = { sizeof sd };
    IDirectDrawSurface *front = NULL, *back = NULL, *s = NULL;
    sd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT; sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FLIP; sd.dwBackBufferCount = 1;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &s, NULL), DDERR_INVALIDCAPS);   /* FLIP without COMPLEX */
    sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FLIP | DDSCAPS_COMPLEX; sd.dwBackBufferCount = 0;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &s, NULL), DDERR_INVALIDCAPS);   /* no back buffer */
    sd.dwBackBufferCount = 1; sd.dwFlags |= DDSD_WIDTH; sd.dwWidth = 10;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &s, NULL), DDERR_INVALIDPARAMS); /* a primary has the mode's size */
    sd.dwFlags &= ~DDSD_WIDTH; sd.dwSize = sizeof(DDSURFACEDESC2);
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &s, NULL), DDERR_INVALIDPARAMS); /* IDirectDraw takes DDSURFACEDESC only */
    sd.dwSize = sizeof sd;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &front, (IUnknown *)0x1), CLASS_E_NOAGGREGATION);
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &front, NULL), DD_OK);
    if (!front) { IDirectDraw_Release(dd); return; }
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &s, NULL), DDERR_PRIMARYSURFACEALREADYEXISTS);
    DDSCAPS caps = { DDSCAPS_BACKBUFFER };
    hr_is(IDirectDrawSurface_GetAttachedSurface(front, &caps, &back), DD_OK);
    ok(back != NULL, "back buffer");
    caps.dwCaps = DDSCAPS_ZBUFFER;
    hr_is(IDirectDrawSurface_GetAttachedSurface(front, &caps, &s), DDERR_NOTFOUND);
    hr_is(IDirectDrawSurface_GetAttachedSurface(front, NULL, &s), DDERR_INVALIDPARAMS);
    DDSCAPS fc, bc;
    IDirectDrawSurface_GetCaps(front, &fc); IDirectDrawSurface_GetCaps(back, &bc);
    ok((fc.dwCaps & (DDSCAPS_PRIMARYSURFACE | DDSCAPS_FRONTBUFFER | DDSCAPS_FLIP | DDSCAPS_COMPLEX | DDSCAPS_VISIBLE | DDSCAPS_VIDEOMEMORY)) ==
       (DDSCAPS_PRIMARYSURFACE | DDSCAPS_FRONTBUFFER | DDSCAPS_FLIP | DDSCAPS_COMPLEX | DDSCAPS_VISIBLE | DDSCAPS_VIDEOMEMORY), "front caps %#lx", fc.dwCaps);
    ok((bc.dwCaps & (DDSCAPS_BACKBUFFER | DDSCAPS_FLIP | DDSCAPS_COMPLEX)) == (DDSCAPS_BACKBUFFER | DDSCAPS_FLIP | DDSCAPS_COMPLEX) &&
       !(bc.dwCaps & (DDSCAPS_PRIMARYSURFACE | DDSCAPS_FRONTBUFFER)), "back caps %#lx", bc.dwCaps);
    /* the chain is circular: the back buffer has the front attached */
    caps.dwCaps = DDSCAPS_FRONTBUFFER;
    hr_is(IDirectDrawSurface_GetAttachedSurface(back, &caps, &s), DD_OK);
    ok(s == front, "back's attached surface is the front");
    if (s) IDirectDrawSurface_Release(s);
    /* the back buffer counts its references on the front (one complex surface) */
    ULONG r0 = refs((IUnknown *)front);
    IDirectDrawSurface_AddRef(back);
    ok(refs((IUnknown *)front) == r0 + 1, "back buffer references count on the front");
    IDirectDrawSurface_Release(back);
    DDSURFACEDESC d = { sizeof d };
    hr_is(IDirectDrawSurface_GetSurfaceDesc(front, &d), DD_OK);
    ok(d.dwWidth == 640 && d.dwHeight == 480 && d.ddpfPixelFormat.dwRGBBitCount == 8 && d.lPitch >= 640 && (d.dwFlags & DDSD_BACKBUFFERCOUNT) && d.dwBackBufferCount == 1,
       "front desc %lux%lu", d.dwWidth, d.dwHeight);
    d.dwSize = sizeof(DDSURFACEDESC2);
    hr_is(IDirectDrawSurface_GetSurfaceDesc(front, &d), DDERR_INVALIDPARAMS);

    /* the palette */
    PALETTEENTRY pe[256];
    for (int i = 0; i < 256; i++) { pe[i].peRed = (BYTE)i; pe[i].peGreen = (BYTE)(255 - i); pe[i].peBlue = 0; pe[i].peFlags = 0; }
    pe[1] = (PALETTEENTRY){ 255, 0, 0, 0 }; pe[2] = (PALETTEENTRY){ 0, 0, 255, 0 }; pe[3] = (PALETTEENTRY){ 0, 255, 0, 0 };
    pe[4] = (PALETTEENTRY){ 255, 255, 255, 0 }; pe[5] = (PALETTEENTRY){ 255, 0, 255, 0 };
    IDirectDrawPalette *pal = NULL, *p2 = NULL;
    hr_is(IDirectDraw_CreatePalette(dd, DDPCAPS_8BIT | DDPCAPS_4BIT, pe, &pal, NULL), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_CreatePalette(dd, DDPCAPS_8BIT, NULL, &pal, NULL), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_CreatePalette(dd, 0, pe, &pal, NULL), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_CreatePalette(dd, DDPCAPS_8BIT | DDPCAPS_ALLOW256, pe, &pal, NULL), DD_OK);
    hr_is(IDirectDrawSurface_GetPalette(front, &p2), DDERR_NOPALETTEATTACHED);
    hr_is(IDirectDrawSurface_SetPalette(front, pal), DD_OK);
    ok(refs((IUnknown *)pal) == 2, "SetPalette holds a reference: %lu", refs((IUnknown *)pal));
    hr_is(IDirectDrawSurface_GetPalette(front, &p2), DD_OK);
    ok(p2 == pal, "GetPalette");
    if (p2) IDirectDrawPalette_Release(p2);
    DWORD pcaps = 0;
    hr_is(IDirectDrawPalette_GetCaps(pal, &pcaps), DD_OK);
    ok((pcaps & (DDPCAPS_8BIT | DDPCAPS_PRIMARYSURFACE | DDPCAPS_ALLOW256)) == (DDPCAPS_8BIT | DDPCAPS_PRIMARYSURFACE | DDPCAPS_ALLOW256), "palette caps %#lx", pcaps);
    PALETTEENTRY got[4];
    hr_is(IDirectDrawPalette_GetEntries(pal, 0, 1, 4, got), DD_OK);
    ok(!memcmp(got, pe + 1, sizeof got), "GetEntries");
    hr_is(IDirectDrawPalette_GetEntries(pal, 0, 250, 7, got), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawPalette_GetEntries(pal, 0, 256, 1, got), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawPalette_SetEntries(pal, 0, 255, 2, pe), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawPalette_SetEntries(pal, 1, 0, 1, pe), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawPalette_SetEntries(pal, 0, 6, 1, &pe[6]), DD_OK);
    hr_is(IDirectDrawPalette_Initialize(pal, NULL, 0, NULL), DDERR_ALREADYINITIALIZED);

    /* Lock: write a pattern into the back buffer, flip, read it from the front */
    hr_is(IDirectDrawSurface_Lock(back, NULL, NULL, 0, NULL), DDERR_INVALIDPARAMS);
    RECT bad = { 600, 0, 700, 10 };
    d.dwSize = sizeof d;
    hr_is(IDirectDrawSurface_Lock(back, &bad, &d, 0, NULL), DDERR_INVALIDPARAMS);
    RECT empty = { 10, 10, 10, 20 };
    hr_is(IDirectDrawSurface_Lock(back, &empty, &d, 0, NULL), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawSurface_Unlock(back, NULL), DDERR_NOTLOCKED);
    hr_is(IDirectDrawSurface_Lock(back, NULL, &d, DDLOCK_WAIT, NULL), DD_OK);
    ok(d.lpSurface && (d.dwFlags & DDSD_LPSURFACE) && d.lPitch >= 640, "Lock desc");
    if (d.lpSurface) {
        BYTE *p = d.lpSurface;
        fill8(p, d.lPitch, 0, 0, 640, 240, 1);     /* red */
        fill8(p, d.lPitch, 0, 240, 640, 480, 2);   /* blue */
    }
    DDSURFACEDESC d2 = { sizeof d2 };
    hr_is(IDirectDrawSurface_Lock(back, NULL, &d2, 0, NULL), DDERR_SURFACEBUSY);
    HDC dc;
    hr_is(IDirectDrawSurface_GetDC(back, &dc), DDERR_SURFACEBUSY);
    hr_is(IDirectDrawSurface_Blt(back, NULL, NULL, NULL, DDBLT_COLORFILL, &(DDBLTFX){ sizeof(DDBLTFX) }), DDERR_SURFACEBUSY);
    hr_is(IDirectDrawSurface_Flip(front, NULL, DDFLIP_WAIT), DDERR_SURFACEBUSY);
    hr_is(IDirectDrawSurface_Unlock(back, NULL), DD_OK);
    /* a rectangle: lpSurface points at its corner */
    RECT lr = { 8, 4, 16, 12 };
    hr_is(IDirectDrawSurface_Lock(back, &lr, &d2, 0, NULL), DD_OK);
    ok((BYTE *)d2.lpSurface == (BYTE *)d.lpSurface + 4 * d.lPitch + 8, "Lock rect pointer");
    IDirectDrawSurface_Unlock(back, NULL);
    hr_is(IDirectDrawSurface_Flip(back, NULL, DDFLIP_WAIT), DDERR_NOTFLIPPABLE);   /* only the front flips */
    hr_is(IDirectDrawSurface_Flip(front, NULL, DDFLIP_WAIT | DDFLIP_DONOTWAIT), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawSurface_Flip(front, NULL, DDFLIP_WAIT), DD_OK);
    ok(px8(front, 5, 5) == 1 && px8(front, 5, 400) == 2, "flipped front: %d %d", px8(front, 5, 5), px8(front, 5, 400));
    ok(px8(back, 5, 5) == 0, "the old front is the back buffer now: %d", px8(back, 5, 5));

    /* an offscreen 8-bit sprite with a source colour key */
    IDirectDrawSurface *spr = NULL;
    DDSURFACEDESC od = { sizeof od };
    od.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT; od.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN; od.dwWidth = 64; od.dwHeight = 64;
    hr_is(IDirectDraw_CreateSurface(dd, &od, &spr, NULL), DD_OK);
    if (!spr) return;
    DDSCAPS sc; IDirectDrawSurface_GetCaps(spr, &sc);
    ok((sc.dwCaps & (DDSCAPS_OFFSCREENPLAIN | DDSCAPS_VIDEOMEMORY)) == (DDSCAPS_OFFSCREENPLAIN | DDSCAPS_VIDEOMEMORY), "offscreen caps %#lx", sc.dwCaps);
    DDBLTFX fx = { sizeof fx };
    fx.dwFillColor = 5;   /* the key colour */
    hr_is(IDirectDrawSurface_Blt(spr, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx), DD_OK);
    RECT inner = { 16, 16, 48, 48 };
    fx.dwFillColor = 3;
    hr_is(IDirectDrawSurface_Blt(spr, &inner, NULL, NULL, DDBLT_COLORFILL, &fx), DD_OK);
    fx.dwSize = 1;
    hr_is(IDirectDrawSurface_Blt(spr, NULL, NULL, NULL, DDBLT_COLORFILL, &fx), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawSurface_Blt(spr, NULL, NULL, NULL, DDBLT_COLORFILL, NULL), DDERR_INVALIDPARAMS);
    fx.dwSize = sizeof fx;
    RECT outside = { 60, 60, 70, 70 };
    hr_is(IDirectDrawSurface_Blt(spr, &outside, NULL, NULL, DDBLT_COLORFILL, &fx), DDERR_INVALIDRECT);
    RECT inverted = { 20, 20, 10, 30 };
    hr_is(IDirectDrawSurface_Blt(spr, &inverted, NULL, NULL, DDBLT_COLORFILL, &fx), DDERR_INVALIDRECT);
    DDCOLORKEY ck = { 5, 5 }, ck2;
    hr_is(IDirectDrawSurface_GetColorKey(spr, DDCKEY_SRCBLT, &ck2), DDERR_NOCOLORKEY);
    /* KEYSRC without a key on the source */
    hr_is(IDirectDrawSurface_Blt(back, NULL, spr, NULL, DDBLT_KEYSRC, NULL), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawSurface_SetColorKey(spr, 0x40, &ck), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawSurface_SetColorKey(spr, DDCKEY_SRCBLT, &ck), DD_OK);
    hr_is(IDirectDrawSurface_GetColorKey(spr, DDCKEY_SRCBLT, &ck2), DD_OK);
    ok(ck2.dwColorSpaceLowValue == 5 && ck2.dwColorSpaceHighValue == 5, "GetColorKey");
    hr_is(IDirectDrawSurface_GetColorKey(spr, DDCKEY_DESTBLT, &ck2), DDERR_NOCOLORKEY);
    /* the back buffer: the old front (zero); fill it red/blue again, then the keyed sprite at 288,208 */
    fx.dwFillColor = 1;
    RECT top = { 0, 0, 640, 240 }, bottom = { 0, 240, 640, 480 };
    hr_is(IDirectDrawSurface_Blt(back, &top, NULL, NULL, DDBLT_COLORFILL, &fx), DD_OK);
    fx.dwFillColor = 2;
    hr_is(IDirectDrawSurface_Blt(back, &bottom, NULL, NULL, DDBLT_COLORFILL, &fx), DD_OK);
    RECT at = { 288, 208, 352, 272 };
    hr_is(IDirectDrawSurface_Blt(back, &at, spr, NULL, DDBLT_KEYSRC | DDBLT_WAIT, NULL), DD_OK);
    ok(px8(back, 290, 210) == 1 && px8(back, 290, 270) == 2, "keyed pixels stay: %d %d", px8(back, 290, 210), px8(back, 290, 270));
    ok(px8(back, 288 + 16, 208 + 16) == 3 && px8(back, 288 + 47, 208 + 47) == 3 && px8(back, 288 + 48, 208 + 47) == 1 + (208 + 47 >= 240),
       "sprite pixels: %d %d %d", px8(back, 304, 224), px8(back, 335, 255), px8(back, 336, 255));
    /* BltFast with the source key, and without */
    hr_is(IDirectDrawSurface_BltFast(back, 0, 0, spr, NULL, DDBLTFAST_SRCCOLORKEY | DDBLTFAST_WAIT), DD_OK);
    ok(px8(back, 0, 0) == 1 && px8(back, 20, 20) == 3, "BltFast keyed: %d %d", px8(back, 0, 0), px8(back, 20, 20));
    hr_is(IDirectDrawSurface_BltFast(back, 600, 0, spr, NULL, 0), DDERR_INVALIDRECT);   /* does not fit: no clipping */
    hr_is(IDirectDrawSurface_BltFast(back, 0, 0, spr, NULL, DDBLTFAST_SRCCOLORKEY | DDBLTFAST_DESTCOLORKEY), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawSurface_BltFast(back, 0, 0, NULL, NULL, 0), DDERR_INVALIDPARAMS);
    RECT srcbad = { 0, 0, 65, 10 };
    hr_is(IDirectDrawSurface_BltFast(back, 0, 0, spr, &srcbad, 0), DDERR_INVALIDRECT);
    hr_is(IDirectDrawSurface_BltFast(back, 100, 300, spr, NULL, DDBLTFAST_NOCOLORKEY), DD_OK);
    ok(px8(back, 100, 300) == 5, "BltFast without a key copies the key colour: %d", px8(back, 100, 300));
    /* destination key: only where the destination has the key colour (5 at 100,300..164,364 outside the inner square) */
    DDCOLORKEY dk = { 5, 5 };
    hr_is(IDirectDrawSurface_SetColorKey(back, DDCKEY_DESTBLT, &dk), DD_OK);
    fx.dwFillColor = 4;
    IDirectDrawSurface *white = NULL;
    hr_is(IDirectDraw_CreateSurface(dd, &od, &white, NULL), DD_OK);
    IDirectDrawSurface_Blt(white, NULL, NULL, NULL, DDBLT_COLORFILL, &fx);
    RECT dkr = { 100, 300, 164, 364 };
    hr_is(IDirectDrawSurface_Blt(back, &dkr, white, NULL, DDBLT_KEYDEST, NULL), DD_OK);
    ok(px8(back, 101, 301) == 4 && px8(back, 120, 320) == 3, "destination key: %d %d", px8(back, 101, 301), px8(back, 120, 320));
    /* stretch 2x and mirror */
    IDirectDrawSurface *tiny = NULL;
    DDSURFACEDESC td = od; td.dwWidth = 2; td.dwHeight = 2;
    hr_is(IDirectDraw_CreateSurface(dd, &td, &tiny, NULL), DD_OK);
    d.dwSize = sizeof d;
    if (tiny && !IDirectDrawSurface_Lock(tiny, NULL, &d, DDLOCK_WAIT, NULL)) {
        BYTE *p = d.lpSurface; p[0] = 10; p[1] = 11; p[d.lPitch] = 12; p[d.lPitch + 1] = 13;
        IDirectDrawSurface_Unlock(tiny, NULL);
    }
    RECT big = { 400, 20, 404, 24 };
    hr_is(IDirectDrawSurface_Blt(back, &big, tiny, NULL, DDBLT_WAIT, NULL), DD_OK);
    ok(px8(back, 400, 20) == 10 && px8(back, 401, 21) == 10 && px8(back, 402, 20) == 11 && px8(back, 403, 23) == 13, "stretch");
    DDBLTFX mfx = { sizeof mfx }; mfx.dwDDFX = DDBLTFX_MIRRORLEFTRIGHT | DDBLTFX_MIRRORUPDOWN;
    RECT mr = { 410, 20, 412, 22 };
    hr_is(IDirectDrawSurface_Blt(back, &mr, tiny, NULL, DDBLT_DDFX, &mfx), DD_OK);
    ok(px8(back, 410, 20) == 13 && px8(back, 411, 20) == 12 && px8(back, 410, 21) == 11, "mirror: %d %d %d", px8(back, 410, 20), px8(back, 411, 20), px8(back, 410, 21));
    mfx.dwDDFX = DDBLTFX_ROTATE90;
    hr_is(IDirectDrawSurface_Blt(back, &mr, tiny, NULL, DDBLT_DDFX, &mfx), DDERR_UNSUPPORTED);
    DDBLTFX rop = { sizeof rop }; rop.dwROP = 0x00EE0086 /* SRCPAINT */;
    hr_is(IDirectDrawSurface_Blt(back, &mr, tiny, NULL, DDBLT_ROP, &rop), DDERR_NORASTEROPHW);
    /* scrolling inside one surface (overlapping source and destination) */
    RECT s1 = { 400, 20, 404, 24 }, s2 = { 401, 20, 405, 24 };
    hr_is(IDirectDrawSurface_Blt(back, &s2, back, &s1, DDBLT_WAIT, NULL), DD_OK);
    ok(px8(back, 401, 20) == 10 && px8(back, 403, 20) == 11 && px8(back, 404, 23) == 13, "overlapping blit");

    /* GetDC: GDI draws into the 8-bit surface through the palette */
    hr_is(IDirectDrawSurface_ReleaseDC(spr, (HDC)1), DDERR_NODC);
    dc = NULL;
    hr_is(IDirectDrawSurface_GetDC(spr, &dc), DD_OK);
    HDC dc2;
    hr_is(IDirectDrawSurface_GetDC(spr, &dc2), DDERR_DCALREADYCREATED);
    hr_is(IDirectDrawSurface_Lock(spr, NULL, &d, 0, NULL), DDERR_SURFACEBUSY);
    if (dc) {
        RECT all = { 0, 0, 64, 64 };
        HBRUSH b = CreateSolidBrush(RGB(255, 0, 255));   /* palette index 5 */
        FillRect(dc, &all, b); DeleteObject(b);
        SetBkMode(dc, TRANSPARENT); SetTextColor(dc, RGB(255, 255, 255));   /* index 4 */
        TextOutA(dc, 2, 2, "Hi", 2);
    }
    hr_is(IDirectDrawSurface_ReleaseDC(spr, (HDC)1), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawSurface_ReleaseDC(spr, dc), DD_OK);
    int white_px = 0;
    d.dwSize = sizeof d;
    if (!IDirectDrawSurface_Lock(spr, NULL, &d, DDLOCK_READONLY, NULL)) {
        for (int y = 0; y < 24; y++) for (int x = 0; x < 30; x++) white_px += ((BYTE *)d.lpSurface)[y * d.lPitch + x] == 4;
        ok(((BYTE *)d.lpSurface)[63 * d.lPitch + 63] == 5, "GetDC fill: index %d", ((BYTE *)d.lpSurface)[63 * d.lPitch + 63]);
        IDirectDrawSurface_Unlock(spr, NULL);
    }
    ok(white_px > 10, "GetDC text: %d white pixels", white_px);
    /* the sprite's key is 5: GDI's fill is transparent now, the text is not */
    hr_is(IDirectDrawSurface_BltFast(back, 500, 400, spr, NULL, DDBLTFAST_SRCCOLORKEY), DD_OK);
    ok(px8(back, 563, 463) == 2, "keyed GDI fill: %d", px8(back, 563, 463));

    /* a 16-bit 565 surface into a 32-bit one: the colours convert */
    IDirectDrawSurface *s16 = NULL, *s32 = NULL;
    DDSURFACEDESC pd = od; pd.dwFlags |= DDSD_PIXELFORMAT; pd.dwWidth = 4; pd.dwHeight = 1;
    pd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT); pd.ddpfPixelFormat.dwFlags = DDPF_RGB; pd.ddpfPixelFormat.dwRGBBitCount = 16;
    pd.ddpfPixelFormat.dwRBitMask = 0xF800; pd.ddpfPixelFormat.dwGBitMask = 0x07E0; pd.ddpfPixelFormat.dwBBitMask = 0x001F;
    hr_is(IDirectDraw_CreateSurface(dd, &pd, &s16, NULL), DD_OK);
    pd.ddpfPixelFormat.dwRGBBitCount = 32; pd.ddpfPixelFormat.dwRBitMask = 0xFF0000; pd.ddpfPixelFormat.dwGBitMask = 0xFF00; pd.ddpfPixelFormat.dwBBitMask = 0xFF;
    hr_is(IDirectDraw_CreateSurface(dd, &pd, &s32, NULL), DD_OK);
    pd.ddpfPixelFormat.dwRGBBitCount = 12;
    hr_is(IDirectDraw_CreateSurface(dd, &pd, &s, NULL), DDERR_INVALIDPIXELFORMAT);
    if (s16 && s32) {
        if (!IDirectDrawSurface_Lock(s16, NULL, &d, 0, NULL)) {
            WORD *p = d.lpSurface; p[0] = 0xF800; p[1] = 0x07E0; p[2] = 0x001F; p[3] = 0x8410;
            IDirectDrawSurface_Unlock(s16, NULL);
        }
        hr_is(IDirectDrawSurface_Blt(s32, NULL, s16, NULL, 0, NULL), DD_OK);
        if (!IDirectDrawSurface_Lock(s32, NULL, &d, DDLOCK_READONLY, NULL)) {
            DWORD *p = d.lpSurface;
            ok((p[0] & 0xFFFFFF) == 0xFF0000 && (p[1] & 0xFFFFFF) == 0x00FF00 && (p[2] & 0xFFFFFF) == 0x0000FF && (p[3] & 0xFFFFFF) == 0x848284,
               "565 -> 888: %08lx %08lx %08lx %08lx", p[0], p[1], p[2], p[3]);
            IDirectDrawSurface_Unlock(s32, NULL);
        }
        hr_is(IDirectDrawSurface_SetPalette(s16, pal), DDERR_NOTPALETTIZED);
        /* colour to palette index: not converted */
        hr_is(IDirectDrawSurface_Blt(spr, NULL, s16, NULL, 0, NULL), DDERR_UNSUPPORTED);
        IDirectDrawSurface_Release(s16); IDirectDrawSurface_Release(s32);
    }

    /* a clipper with a list: Blt is clipped, BltFast refuses */
    IDirectDrawClipper *clip = NULL;
    hr_is(IDirectDraw_CreateClipper(dd, 1, &clip, NULL), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_CreateClipper(dd, 0, &clip, NULL), DD_OK);
    if (clip) {
        DWORD size = 0;
        hr_is(IDirectDrawClipper_GetClipList(clip, NULL, NULL, &size), DDERR_NOCLIPLIST);
        struct { RGNDATAHEADER h; RECT r[2]; } rgn = { { sizeof(RGNDATAHEADER), RDH_RECTANGLES, 1, sizeof(RECT), { 0, 0, 8, 8 } }, { { 0, 0, 8, 8 } } };
        hr_is(IDirectDrawClipper_SetClipList(clip, (RGNDATA *)&rgn, 1), DDERR_INVALIDPARAMS);
        hr_is(IDirectDrawClipper_SetClipList(clip, (RGNDATA *)&rgn, 0), DD_OK);
        hr_is(IDirectDrawClipper_GetClipList(clip, NULL, NULL, &size), DD_OK);
        ok(size == sizeof(RGNDATAHEADER) + sizeof(RECT), "clip list size %lu", size);
        size = 4;
        hr_is(IDirectDrawClipper_GetClipList(clip, NULL, (RGNDATA *)&rgn, &size), DDERR_REGIONTOOSMALL);
        hr_is(IDirectDrawClipper_SetHWnd(clip, 0, (HWND)0xdead0), DDERR_INVALIDPARAMS);
        HWND hw = (HWND)1;
        hr_is(IDirectDrawClipper_GetHWnd(clip, &hw), DD_OK);
        ok(hw == NULL, "no hwnd");
        BOOL changed = TRUE;
        hr_is(IDirectDrawClipper_IsClipListChanged(clip, &changed), DD_OK);
        hr_is(IDirectDrawSurface_SetClipper(white, clip), DD_OK);
        IDirectDrawClipper *gc = NULL;
        hr_is(IDirectDrawSurface_GetClipper(white, &gc), DD_OK);
        ok(gc == clip, "GetClipper");
        if (gc) IDirectDrawClipper_Release(gc);
        fx.dwFillColor = 9;
        hr_is(IDirectDrawSurface_Blt(white, NULL, NULL, NULL, DDBLT_COLORFILL, &fx), DD_OK);
        ok(px8(white, 7, 7) == 9 && px8(white, 8, 8) == 4, "clipped fill: %d %d", px8(white, 7, 7), px8(white, 8, 8));
        RECT farr = { 40, 40, 100, 100 };   /* outside the surface: clipped instead of refused */
        hr_is(IDirectDrawSurface_Blt(white, &farr, NULL, NULL, DDBLT_COLORFILL, &fx), DD_OK);
        hr_is(IDirectDrawSurface_BltFast(white, 0, 0, spr, NULL, 0), DDERR_BLTFASTCANTCLIP);
        hr_is(IDirectDrawClipper_SetHWnd(clip, 0, fs_window), DD_OK);
        hr_is(IDirectDrawClipper_SetClipList(clip, (RGNDATA *)&rgn, 0), DDERR_CLIPPERISUSINGHWND);
        hr_is(IDirectDrawSurface_SetClipper(white, NULL), DD_OK);
        hr_is(IDirectDrawSurface_GetClipper(white, &gc), DDERR_NOCLIPPERATTACHED);
        ok(IDirectDrawClipper_Release(clip) == 0, "clipper released");
    }
    IDirectDrawClipper *gclip = NULL;
    hr_is(DirectDrawCreateClipper(0, &gclip, NULL), DD_OK);
    if (gclip) IDirectDrawClipper_Release(gclip);
    hr_is(DirectDrawCreateClipper(0, NULL, NULL), DDERR_INVALIDPARAMS);

    /* vertical blank */
    hr_is(IDirectDraw_WaitForVerticalBlank(dd, DDWAITVB_BLOCKBEGIN, NULL), DD_OK);
    hr_is(IDirectDraw_WaitForVerticalBlank(dd, DDWAITVB_BLOCKEND, NULL), DD_OK);
    hr_is(IDirectDraw_WaitForVerticalBlank(dd, DDWAITVB_BLOCKBEGINEVENT, NULL), DDERR_UNSUPPORTED);
    hr_is(IDirectDraw_WaitForVerticalBlank(dd, 0, NULL), DDERR_INVALIDPARAMS);
    DWORD line = 0xFFFF; BOOL vb;
    HRESULT hr = IDirectDraw_GetScanLine(dd, &line);
    ok((hr == DD_OK && line < 480) || (hr == DDERR_VERTICALBLANKINPROGRESS && line >= 480), "GetScanLine %#lx line %lu", (unsigned long)hr, line);
    hr_is(IDirectDraw_GetScanLine(dd, NULL), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_GetVerticalBlankStatus(dd, &vb), DD_OK);
    hr_is(IDirectDraw_GetVerticalBlankStatus(dd, NULL), DDERR_INVALIDPARAMS);

    /* flip pacing: one flip per refresh; DDFLIP_NOVSYNC does not wait */
    DWORD f = 60;
    IDirectDraw_GetMonitorFrequency(dd, &f);
    LARGE_INTEGER fq, t0, t1;
    QueryPerformanceFrequency(&fq);
    IDirectDrawSurface_Flip(front, NULL, DDFLIP_WAIT);
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < 20; i++) IDirectDrawSurface_Flip(front, NULL, DDFLIP_WAIT);
    QueryPerformanceCounter(&t1);
    double ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / fq.QuadPart, per = 1000.0 / f;
    ok(ms >= 18 * per && ms <= 60 * per, "20 vsynced flips took %.1f ms (refresh %.2f ms)", ms, per);
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < 20; i++) IDirectDrawSurface_Flip(front, NULL, DDFLIP_NOVSYNC);
    QueryPerformanceCounter(&t1);
    ms = (t1.QuadPart - t0.QuadPart) * 1000.0 / fq.QuadPart;
    ok(ms < 10 * per, "20 DDFLIP_NOVSYNC flips took %.1f ms", ms);
    /* even number of flips since: the front has the picture again (red/blue + sprite); flip it to the screen */
    IDirectDrawSurface_Flip(front, back, DDFLIP_WAIT);   /* the explicit target: the back buffer */
    ok(px8(front, 310, 230) == 3 || px8(back, 310, 230) == 3, "the picture is in the chain");
    if (px8(front, 310, 230) != 3) IDirectDrawSurface_Flip(front, NULL, DDFLIP_WAIT);
    ok(px8(front, 310, 230) == 3 && px8(front, 5, 5) == 1 && px8(front, 5, 470) == 2, "front shows the picture");
    /* a palette change shows at once: index 3 (the square) green */
    PALETTEENTRY g3 = { 0, 255, 0, 0 };
    hr_is(IDirectDrawPalette_SetEntries(pal, 0, 3, 1, &g3), DD_OK);
    if (hold) {
        printf("DDRAW SHOWN\n"); fflush(stdout);
        DWORD end = GetTickCount() + hold;
        while (GetTickCount() < end) { pump(); Sleep(10); }
    }

    /* private data and uniqueness (IDirectDrawSurface4+) */
    IDirectDrawSurface4 *s4 = NULL;
    hr_is(IDirectDrawSurface_QueryInterface(spr, &IID_IDirectDrawSurface4, (void **)&s4), S_OK);
    if (s4) {
        DWORD v1 = 0, v2 = 0, data = 0x12345678, buf = 0, bs = 2;
        hr_is(IDirectDrawSurface4_GetUniquenessValue(s4, &v1), DD_OK);
        IDirectDrawSurface_Blt(spr, NULL, NULL, NULL, DDBLT_COLORFILL, &fx);
        hr_is(IDirectDrawSurface4_GetUniquenessValue(s4, &v2), DD_OK);
        ok(v1 != v2, "a blit changes the uniqueness value");
        hr_is(IDirectDrawSurface4_GetPrivateData(s4, &IID_IDirectDraw, &buf, &bs), DDERR_NOTFOUND);
        hr_is(IDirectDrawSurface4_SetPrivateData(s4, &IID_IDirectDraw, &data, sizeof data, 0), DD_OK);
        hr_is(IDirectDrawSurface4_GetPrivateData(s4, &IID_IDirectDraw, &buf, &bs), DDERR_MOREDATA);
        ok(bs == 4, "needed size %lu", bs);
        hr_is(IDirectDrawSurface4_GetPrivateData(s4, &IID_IDirectDraw, &buf, &bs), DD_OK);
        ok(buf == data, "private data");
        hr_is(IDirectDrawSurface4_FreePrivateData(s4, &IID_IDirectDraw), DD_OK);
        hr_is(IDirectDrawSurface4_FreePrivateData(s4, &IID_IDirectDraw), DDERR_NOTFOUND);
        IUnknown *ddi = NULL;
        hr_is(IDirectDrawSurface4_GetDDInterface(s4, (void **)&ddi), DD_OK);
        if (ddi) IUnknown_Release(ddi);
        IDirectDrawSurface4_Release(s4);
    }

    /* leaving exclusive mode loses the video-memory surfaces; Restore brings them back */
    hr_is(IDirectDrawSurface_IsLost(front), DD_OK);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, fs_window, DDSCL_NORMAL), DD_OK);
    hr_is(IDirectDrawSurface_IsLost(front), DDERR_SURFACELOST);
    hr_is(IDirectDrawSurface_Blt(spr, NULL, NULL, NULL, DDBLT_COLORFILL, &fx), DDERR_SURFACELOST);
    hr_is(IDirectDrawSurface_Lock(spr, NULL, &d, 0, NULL), DDERR_SURFACELOST);
    hr_is(IDirectDrawSurface_Restore(spr), DD_OK);
    hr_is(IDirectDrawSurface_IsLost(spr), DD_OK);
    hr_is(IDirectDrawSurface_Restore(front), DD_OK);
    hr_is(IDirectDrawSurface_IsLost(back), DD_OK);
    /* the window's place and size come back and stay (bug: a late fullscreen configure from the compositor made it
     * the monitor's size again) */
    for (int i = 0; i < 30; i++) { pump(); Sleep(10); }
    GetWindowRect(fs_window, &wr);
    ok(!(GetWindowLongW(fs_window, GWL_STYLE) & WS_CAPTION) == !!popup, "the window got its style back: %#lx", GetWindowLongW(fs_window, GWL_STYLE));
    ok(EqualRect(&wr, &orig), "the window's rectangle came back: %ld,%ld-%ld,%ld, was %ld,%ld-%ld,%ld", wr.left, wr.top, wr.right, wr.bottom,
       orig.left, orig.top, orig.right, orig.bottom);

    IDirectDrawSurface_Release(tiny); IDirectDrawSurface_Release(white); IDirectDrawSurface_Release(spr);
    IDirectDrawSurface_Release(back);
    ok(IDirectDrawSurface_Release(front) == 0, "the chain is freed with the front");
    ok(IDirectDrawPalette_Release(pal) == 0, "palette released");
    IDirectDraw7_Release(dd7);
    IDirectDraw2_Release(dd2);
    ok(IDirectDraw_Release(dd) == 0, "last release");
    /* the last release puts the display mode back */
    pump();
    ok(GetSystemMetrics(SM_CXSCREEN) == native_w && GetSystemMetrics(SM_CYSCREEN) == native_h, "mode restored: %dx%d (native %dx%d)",
       GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), native_w, native_h);
    DestroyWindow(fs_window);
}

/* windowed: DDSCL_NORMAL, a 32-bit primary over the desktop, a clipper on the window */
static void test_windowed(void)
{
    IDirectDraw7 *dd = NULL;
    hr_is(DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL), DD_OK);
    if (!dd) return;
    HWND w = make_window(WS_OVERLAPPEDWINDOW, 320, 240);
    pump();
    hr_is(IDirectDraw7_SetCooperativeLevel(dd, w, DDSCL_NORMAL), DD_OK);
    DDSURFACEDESC2 sd = { sizeof sd };
    IDirectDrawSurface7 *prim = NULL, *s = NULL, *off = NULL;
    sd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT; sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FLIP | DDSCAPS_COMPLEX; sd.dwBackBufferCount = 1;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &s, NULL), DDERR_NOEXCLUSIVEMODE);
    DDSURFACEDESC sd1 = { sizeof sd1 };
    hr_is(IDirectDraw7_CreateSurface(dd, (DDSURFACEDESC2 *)&sd1, &s, NULL), DDERR_INVALIDPARAMS);
    sd.dwFlags = DDSD_CAPS; sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &prim, NULL), DD_OK);
    if (!prim) { IDirectDraw7_Release(dd); return; }
    DDSURFACEDESC2 d = { sizeof d };
    hr_is(IDirectDrawSurface7_GetSurfaceDesc(prim, &d), DD_OK);
    ok(d.dwWidth == (DWORD)GetSystemMetrics(SM_CXSCREEN) && d.ddpfPixelFormat.dwRGBBitCount == 32, "desktop primary %lux%lu %lu bpp", d.dwWidth, d.dwHeight, d.ddpfPixelFormat.dwRGBBitCount);
    IDirectDrawSurface7 *gdi = NULL;
    hr_is(IDirectDraw7_GetGDISurface(dd, &gdi), DD_OK);
    ok(gdi == prim, "GetGDISurface is the primary");
    if (gdi) IDirectDrawSurface7_Release(gdi);
    IDirectDrawClipper *clip = NULL;
    IDirectDraw7_CreateClipper(dd, 0, &clip, NULL);
    hr_is(IDirectDrawClipper_SetHWnd(clip, 0, w), DD_OK);
    hr_is(IDirectDrawSurface7_SetClipper(prim, clip), DD_OK);
    DWORD size = 0;
    hr_is(IDirectDrawClipper_GetClipList(clip, NULL, NULL, &size), DD_OK);
    ok(size == sizeof(RGNDATAHEADER) + sizeof(RECT), "window clip list %lu", size);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT; sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY; sd.dwWidth = 64; sd.dwHeight = 64;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &off, NULL), DD_OK);
    DDBLTFX fx = { sizeof fx }; fx.dwFillColor = 0x00FF8000;
    IDirectDrawSurface7_Blt(off, NULL, NULL, NULL, DDBLT_COLORFILL, &fx);
    /* to the window's client area on the primary; the rest of the screen is clipped away */
    POINT o = { 0, 0 }; ClientToScreen(w, &o);
    RECT dst = { o.x, o.y, o.x + 64, o.y + 64 };
    hr_is(IDirectDrawSurface7_Blt(prim, &dst, off, NULL, DDBLT_WAIT, NULL), DD_OK);
    RECT huge = { -100, -100, 5000, 5000 };
    hr_is(IDirectDrawSurface7_Blt(prim, &huge, off, NULL, DDBLT_WAIT, NULL), DD_OK);
    d.dwSize = sizeof d;
    if (!IDirectDrawSurface7_Lock(prim, NULL, &d, DDLOCK_READONLY, NULL)) {
        DWORD *p = (DWORD *)((BYTE *)d.lpSurface + o.y * d.lPitch) + o.x;
        ok((p[0] & 0xFFFFFF) == 0xFF8000, "primary at the window: %08lx", p[0]);
        IDirectDrawSurface7_Unlock(prim, NULL);
    }
    /* the window shows it (GDI presentation) */
    HDC wdc = GetDC(w);
    COLORREF c = GetPixel(wdc, 2, 2);
    ReleaseDC(w, wdc);
    ok(c == RGB(255, 128, 0), "window pixel %06lx", c);
    IDirectDrawSurface7 *found = NULL;
    HDC sdc = NULL;
    hr_is(IDirectDrawSurface7_GetDC(off, &sdc), DD_OK);
    hr_is(IDirectDraw7_GetSurfaceFromDC(dd, sdc, &found), DD_OK);
    ok(found == off, "GetSurfaceFromDC");
    if (found) IDirectDrawSurface7_Release(found);
    IDirectDrawSurface7_ReleaseDC(off, sdc);
    hr_is(IDirectDraw7_GetSurfaceFromDC(dd, wdc, &found), DDERR_NOTFOUND);
    /* IDirectDrawSurface7 extras */
    hr_is(IDirectDrawSurface7_SetPriority(off, 1), DDERR_INVALIDOBJECT);   /* not a managed texture */
    DDSCAPS2 c2 = { DDSCAPS_VIDEOMEMORY };
    DWORD total = 0, fr = 0;
    hr_is(IDirectDraw7_GetAvailableVidMem(dd, &c2, &total, &fr), DD_OK);
    ok(total && fr <= total, "vidmem %lu/%lu", fr, total);
    hr_is(IDirectDraw7_GetAvailableVidMem(dd, NULL, &total, &fr), DDERR_INVALIDPARAMS);
    DDDEVICEIDENTIFIER2 id;
    hr_is(IDirectDraw7_GetDeviceIdentifier(dd, &id, 0), DD_OK);
    ok(id.szDescription[0] != 0, "device description");
    hr_is(IDirectDraw7_GetDeviceIdentifier(dd, NULL, 0), DDERR_INVALIDPARAMS);
    /* a 32-bit surface the application's memory backs (SetSurfaceDesc) */
    DWORD mem[16 * 4] = {0};
    DDSURFACEDESC2 md = { sizeof md };
    md.dwFlags = DDSD_LPSURFACE | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PITCH; md.lpSurface = mem; md.dwWidth = 16; md.dwHeight = 4; md.lPitch = 64;
    hr_is(IDirectDrawSurface7_SetSurfaceDesc(prim, &md, 0), DDERR_INVALIDSURFACETYPE);
    hr_is(IDirectDrawSurface7_SetSurfaceDesc(off, &md, 1), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawSurface7_SetSurfaceDesc(off, &md, 0), DD_OK);
    fx.dwFillColor = 0x123456;
    hr_is(IDirectDrawSurface7_Blt(off, NULL, NULL, NULL, DDBLT_COLORFILL, &fx), DD_OK);
    ok(mem[0] == 0x123456 && mem[63] == 0x123456, "client memory written: %08lx", mem[0]);
    hr_is(IDirectDrawSurface7_GetDC(off, &sdc), DDERR_CANTCREATEDC);

    IDirectDrawSurface7_Release(off);
    IDirectDrawClipper_Release(clip);
    IDirectDrawSurface7_Release(prim);
    ok(IDirectDraw7_Release(dd) == 0, "last release");
    DestroyWindow(w);
}

/* display modes: any refresh rate, one mode per process that GDI/user32 report with its depth, surfaces lost on a
 * mode change */
static void test_modes(void)
{
    IDirectDraw7 *dd = NULL, *dd2 = NULL;
    hr_is(DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL), DD_OK);
    hr_is(DirectDrawCreateEx(NULL, (void **)&dd2, &IID_IDirectDraw7, NULL), DD_OK);
    if (!dd || !dd2) return;
    int native_w = GetSystemMetrics(SM_CXSCREEN), native_h = GetSystemMetrics(SM_CYSCREEN);
    HWND w = make_window(WS_POPUP, native_w, native_h);
    pump();
    hr_is(IDirectDraw7_SetCooperativeLevel(dd, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN), DD_OK);
    hr_is(IDirectDraw7_SetCooperativeLevel(dd2, NULL, DDSCL_NORMAL), DD_OK);
    /* any refresh rate (bug: only the output's own was accepted, a 60 Hz mode failed on a 144 Hz monitor) */
    hr_is(IDirectDraw7_SetDisplayMode(dd, 640, 480, 16, 60, 0), DD_OK);
    DDSURFACEDESC2 md = { sizeof md };
    hr_is(IDirectDraw7_GetDisplayMode(dd, &md), DD_OK);
    ok(md.dwRefreshRate == 60 && md.ddpfPixelFormat.dwRGBBitCount == 16, "60 Hz mode: %lu Hz %lu bpp", md.dwRefreshRate, md.ddpfPixelFormat.dwRGBBitCount);
    hr_is(IDirectDraw7_SetDisplayMode(dd, 640, 480, 16, 75, 0), DD_OK);
    hr_is(IDirectDraw7_GetDisplayMode(dd, &md), DD_OK);
    ok(md.dwRefreshRate == 75, "75 Hz mode: %lu", md.dwRefreshRate);
    hr_is(IDirectDraw7_SetDisplayMode(dd, 640, 480, 15, 60, 0), DDERR_INVALIDMODE);

    /* the mode is the process's: another DirectDraw object, GDI and user32 see it, colour depth included (bug: they
     * reported 32 bits) */
    hr_is(IDirectDraw7_SetDisplayMode(dd, 640, 480, 8, 0, 0), DD_OK);
    pump();
    hr_is(IDirectDraw7_GetDisplayMode(dd2, &md), DD_OK);
    ok(md.dwWidth == 640 && md.ddpfPixelFormat.dwRGBBitCount == 8, "the other object's mode: %lux%lu %lu", md.dwWidth, md.dwHeight, md.ddpfPixelFormat.dwRGBBitCount);
    HDC sdc = GetDC(NULL);
    ok(GetDeviceCaps(sdc, BITSPIXEL) == 8 && GetDeviceCaps(sdc, PLANES) == 1, "BITSPIXEL %d", GetDeviceCaps(sdc, BITSPIXEL));
    ok((GetDeviceCaps(sdc, RASTERCAPS) & RC_PALETTE) && GetDeviceCaps(sdc, SIZEPALETTE) == 256 && GetDeviceCaps(sdc, NUMCOLORS) == 20,
       "palette device: rastercaps %#x sizepalette %d numcolors %d", GetDeviceCaps(sdc, RASTERCAPS), GetDeviceCaps(sdc, SIZEPALETTE), GetDeviceCaps(sdc, NUMCOLORS));
    ok(GetDeviceCaps(sdc, HORZRES) == 640 && GetDeviceCaps(sdc, VERTRES) == 480, "HORZRES %d", GetDeviceCaps(sdc, HORZRES));
    ReleaseDC(NULL, sdc);
    DEVMODEW dm = { .dmSize = sizeof dm };
    ok(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmBitsPerPel == 8 && dm.dmPelsWidth == 640 && dm.dmPelsHeight == 480,
       "ENUM_CURRENT_SETTINGS %lux%lu %lu bpp", dm.dmPelsWidth, dm.dmPelsHeight, dm.dmBitsPerPel);
    ok(EnumDisplaySettingsW(NULL, ENUM_REGISTRY_SETTINGS, &dm) && dm.dmBitsPerPel == 32, "ENUM_REGISTRY_SETTINGS %lu bpp", dm.dmBitsPerPel);
    MSG msg; int changes = 0; WPARAM depth = 0;
    hr_is(IDirectDraw7_SetDisplayMode(dd, 800, 600, 16, 0, 0), DD_OK);
    while (PeekMessageW(&msg, w, WM_DISPLAYCHANGE, WM_DISPLAYCHANGE, PM_REMOVE)) { changes++; depth = msg.wParam; }
    ok(changes >= 1 && depth == 16, "WM_DISPLAYCHANGE: %d, depth %lu", changes, (unsigned long)depth);
    /* ChangeDisplaySettings: a depth Windows has no mode for */
    dm.dmFields = DM_BITSPERPEL; dm.dmBitsPerPel = 12;
    ok(ChangeDisplaySettingsW(&dm, CDS_FULLSCREEN) == DISP_CHANGE_BADMODE, "12 bpp");

    /* a mode change loses the surfaces; the old primary is in the wrong mode */
    DDSURFACEDESC2 sd = { sizeof sd };
    sd.dwFlags = DDSD_CAPS; sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
    IDirectDrawSurface7 *prim = NULL, *off = NULL, *sys = NULL;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &prim, NULL), DD_OK);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT; sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN; sd.dwWidth = sd.dwHeight = 8;
    hr_is(IDirectDraw7_CreateSurface(dd2, &sd, &off, NULL), DD_OK);
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &sys, NULL), DD_OK);
    if (prim && off && sys) {
        hr_is(IDirectDraw7_SetDisplayMode(dd, 800, 600, 16, 60, 0), DD_OK);   /* the same mode: nothing lost */
        hr_is(IDirectDrawSurface7_IsLost(prim), DD_OK);
        hr_is(IDirectDraw7_SetDisplayMode(dd, 640, 480, 16, 0, 0), DD_OK);
        hr_is(IDirectDrawSurface7_IsLost(prim), DDERR_SURFACELOST);
        hr_is(IDirectDrawSurface7_IsLost(off), DDERR_SURFACELOST);   /* the other object's, too */
        hr_is(IDirectDrawSurface7_IsLost(sys), DD_OK);               /* system memory is not lost */
        DDBLTFX fx = { sizeof fx };
        hr_is(IDirectDrawSurface7_Blt(prim, NULL, NULL, NULL, DDBLT_COLORFILL, &fx), DDERR_SURFACELOST);
        hr_is(IDirectDrawSurface7_Restore(prim), DDERR_WRONGMODE);
        hr_is(IDirectDrawSurface7_Restore(off), DD_OK);
        hr_is(IDirectDraw7_RestoreAllSurfaces(dd), DD_OK);
        hr_is(IDirectDrawSurface7_IsLost(prim), DDERR_SURFACELOST);   /* in the wrong mode: still lost (bug: restored) */
        hr_is(IDirectDraw7_RestoreDisplayMode(dd), DD_OK);
        hr_is(IDirectDrawSurface7_IsLost(off), DDERR_SURFACELOST);   /* back to the desktop's mode: lost again */
        /* the desktop's own mode set and restored: no change, nothing lost (bug: restoring lost every surface) */
        hr_is(IDirectDrawSurface7_Restore(off), DD_OK);
        hr_is(IDirectDraw7_SetDisplayMode(dd, native_w, native_h, 32, 0, 0), DD_OK);
        hr_is(IDirectDrawSurface7_IsLost(off), DD_OK);
        hr_is(IDirectDraw7_RestoreDisplayMode(dd), DD_OK);
        hr_is(IDirectDrawSurface7_IsLost(off), DD_OK);
    }
    if (sys) IDirectDrawSurface7_Release(sys);
    if (off) IDirectDrawSurface7_Release(off);
    if (prim) IDirectDrawSurface7_Release(prim);
    pump();
    sdc = GetDC(NULL);
    ok(GetDeviceCaps(sdc, BITSPIXEL) == 32 && GetDeviceCaps(sdc, SIZEPALETTE) == 0, "restored: BITSPIXEL %d", GetDeviceCaps(sdc, BITSPIXEL));
    ReleaseDC(NULL, sdc);
    ok(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmBitsPerPel == 32, "restored: %lu bpp", dm.dmBitsPerPel);
    IDirectDraw7_Release(dd2);
    ok(IDirectDraw7_Release(dd) == 0, "last release");
    DestroyWindow(w);
}

/* an 8-bit surface that changes palettes gets the new colours in its DC (bug: two new palettes had the same version,
 * the DIB's colour table stayed the first one's) */
static void test_palette_switch(void)
{
    IDirectDraw *dd = NULL;
    hr_is(DirectDrawCreate(NULL, &dd, NULL), DD_OK);
    if (!dd) return;
    hr_is(IDirectDraw_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL), DD_OK);
    DDSURFACEDESC sd = { sizeof sd };
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT; sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN; sd.dwWidth = 16; sd.dwHeight = 1;
    sd.ddpfPixelFormat.dwSize = sizeof sd.ddpfPixelFormat; sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8; sd.ddpfPixelFormat.dwRGBBitCount = 8;
    IDirectDrawSurface *s = NULL;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &s, NULL), DD_OK);
    PALETTEENTRY a[256] = {{0}}, b[256] = {{0}};
    a[1] = (PALETTEENTRY){ 255, 0, 0, 0 }; b[1] = (PALETTEENTRY){ 0, 0, 255, 0 };
    IDirectDrawPalette *pa = NULL, *pb = NULL;
    hr_is(IDirectDraw_CreatePalette(dd, DDPCAPS_8BIT | DDPCAPS_ALLOW256, a, &pa, NULL), DD_OK);
    hr_is(IDirectDraw_CreatePalette(dd, DDPCAPS_8BIT | DDPCAPS_ALLOW256, b, &pb, NULL), DD_OK);
    if (s && pa && pb) {
        DDBLTFX fx = { sizeof fx }; fx.dwFillColor = 1;
        hr_is(IDirectDrawSurface_Blt(s, NULL, NULL, NULL, DDBLT_COLORFILL, &fx), DD_OK);
        HDC dc;
        hr_is(IDirectDrawSurface_SetPalette(s, pa), DD_OK);
        if (!IDirectDrawSurface_GetDC(s, &dc)) { ok(GetPixel(dc, 3, 0) == RGB(255, 0, 0), "palette a: %06lx", GetPixel(dc, 3, 0)); IDirectDrawSurface_ReleaseDC(s, dc); }
        hr_is(IDirectDrawSurface_SetPalette(s, pb), DD_OK);
        if (!IDirectDrawSurface_GetDC(s, &dc)) { ok(GetPixel(dc, 3, 0) == RGB(0, 0, 255), "palette b: %06lx", GetPixel(dc, 3, 0)); IDirectDrawSurface_ReleaseDC(s, dc); }
    }
    if (pb) IDirectDrawPalette_Release(pb);
    if (pa) IDirectDrawPalette_Release(pa);
    if (s) IDirectDrawSurface_Release(s);
    IDirectDraw_Release(dd);
}

/* blits with a clipper of several rectangles: an overlapping blit reads the source as it was (bug: the copy was
 * taken per rectangle), and a destination spanning the whole LONG range stretches without overflow */
static void test_clipped_blits(void)
{
    IDirectDraw *dd = NULL;
    hr_is(DirectDrawCreate(NULL, &dd, NULL), DD_OK);
    if (!dd) return;
    hr_is(IDirectDraw_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL), DD_OK);
    DDSURFACEDESC sd = { sizeof sd };
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT; sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN; sd.dwWidth = 16; sd.dwHeight = 2;
    sd.ddpfPixelFormat.dwSize = sizeof sd.ddpfPixelFormat; sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8; sd.ddpfPixelFormat.dwRGBBitCount = 8;
    IDirectDrawSurface *s = NULL, *src = NULL;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &s, NULL), DD_OK);
    sd.dwWidth = 2; sd.dwHeight = 1;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &src, NULL), DD_OK);
    IDirectDrawClipper *clip = NULL;
    hr_is(IDirectDraw_CreateClipper(dd, 0, &clip, NULL), DD_OK);
    if (s && src && clip) {
        DDSURFACEDESC d = { sizeof d };
        if (!IDirectDrawSurface_Lock(s, NULL, &d, DDLOCK_WAIT, NULL)) { for (int x = 0; x < 16; x++) ((BYTE *)d.lpSurface)[x] = (BYTE)x; IDirectDrawSurface_Unlock(s, NULL); }
        struct { RGNDATAHEADER h; RECT r[2]; } rgn = { { sizeof(RGNDATAHEADER), RDH_RECTANGLES, 2, 2 * sizeof(RECT), { 0, 0, 16, 2 } },
                                                     { { 0, 0, 5, 2 }, { 5, 0, 16, 2 } } };
        hr_is(IDirectDrawClipper_SetClipList(clip, (RGNDATA *)&rgn, 0), DD_OK);
        hr_is(IDirectDrawSurface_SetClipper(s, clip), DD_OK);
        RECT from = { 0, 0, 8, 1 }, to = { 1, 0, 9, 1 };
        hr_is(IDirectDrawSurface_Blt(s, &to, s, &from, DDBLT_WAIT, NULL), DD_OK);
        if (!IDirectDrawSurface_Lock(s, NULL, &d, DDLOCK_READONLY, NULL)) {
            BYTE *p = d.lpSurface; int bad = 0;
            for (int x = 1; x < 9; x++) bad += p[x] != x - 1;
            ok(!bad && p[0] == 0 && p[9] == 9, "scroll through two clip rectangles: %d %d %d %d %d %d %d %d %d %d", p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9]);
            IDirectDrawSurface_Unlock(s, NULL);
        }
        if (!IDirectDrawSurface_Lock(src, NULL, &d, DDLOCK_WAIT, NULL)) { ((BYTE *)d.lpSurface)[0] = 40; ((BYTE *)d.lpSurface)[1] = 41; IDirectDrawSurface_Unlock(src, NULL); }
        RECT huge = { -0x7FFFFFFF, 0, 0x7FFFFFFF, 1 };
        hr_is(IDirectDrawSurface_Blt(s, &huge, src, NULL, DDBLT_WAIT, NULL), DD_OK);
        if (!IDirectDrawSurface_Lock(s, NULL, &d, DDLOCK_READONLY, NULL)) {
            BYTE *p = d.lpSurface;
            ok(p[0] == 41 && p[15] == 41, "huge stretched destination: %d %d (the right half of a 2-pixel source)", p[0], p[15]);
            IDirectDrawSurface_Unlock(s, NULL);
        }
    }
    if (clip) IDirectDrawClipper_Release(clip);
    if (src) IDirectDrawSurface_Release(src);
    if (s) IDirectDrawSurface_Release(s);
    IDirectDraw_Release(dd);
}

/* the exclusive window belongs to another thread that is itself calling DirectDraw: the window changes are made
 * without DirectDraw's lock (bug: SetWindowPos under the lock waited for that thread, which waited for the lock) */
static IDirectDraw *thr_dd;
static HWND thr_window;
static volatile LONG thr_stop;
static DWORD WINAPI window_thread(void *ev)
{
    thr_window = make_window(WS_OVERLAPPEDWINDOW, 200, 150);
    SetEvent(ev);
    while (!thr_stop) {
        DDSURFACEDESC md = { sizeof md };
        IDirectDraw_GetDisplayMode(thr_dd, &md);
        pump();
    }
    DestroyWindow(thr_window);
    return 0;
}
static DWORD WINAPI coop_calls(void *arg)
{
    (void)arg;
    for (int i = 0; i < 20; i++) {
        IDirectDraw_SetCooperativeLevel(thr_dd, thr_window, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
        IDirectDraw_SetDisplayMode(thr_dd, 640, 480, 16);
        IDirectDraw_RestoreDisplayMode(thr_dd);
        IDirectDraw_SetCooperativeLevel(thr_dd, thr_window, DDSCL_NORMAL);
    }
    return 0;
}
static void test_window_thread(void)
{
    hr_is(DirectDrawCreate(NULL, &thr_dd, NULL), DD_OK);
    if (!thr_dd) return;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, window_thread, ev, 0, NULL);
    WaitForSingleObject(ev, 5000);
    HANDLE c = CreateThread(NULL, 0, coop_calls, NULL, 0, NULL);
    DWORD r = WaitForSingleObject(c, 20000);
    ok(r == WAIT_OBJECT_0, "cooperative level changes on another thread's window: %s", r == WAIT_TIMEOUT ? "deadlock" : "failed");
    if (r != WAIT_OBJECT_0) { printf("%d failures\n", failures + 1); fflush(stdout); ExitProcess(1); }
    thr_stop = 1;
    WaitForSingleObject(t, 5000);
    CloseHandle(c); CloseHandle(t); CloseHandle(ev);
    IDirectDraw_Release(thr_dd);
}

/* d7vk loads the DirectDraw it wraps as ddraw_.dll: the same builtin */
static void test_ddraw_underscore(void)
{
    HMODULE m = LoadLibraryA("ddraw_.dll");
    ok(m != NULL, "ddraw_.dll: %lu", GetLastError());
    if (!m) return;
    HRESULT (WINAPI *create)(GUID *, IDirectDraw **, IUnknown *) = (void *)GetProcAddress(m, "DirectDrawCreate");
    ok(create != NULL, "ddraw_!DirectDrawCreate");
    IDirectDraw *dd = NULL;
    if (create) hr_is(create(NULL, &dd, NULL), DD_OK);
    if (dd) IDirectDraw_Release(dd);
    FreeLibrary(m);
}

int main(int argc, char **argv)
{
    DWORD hold = argc > 1 ? (DWORD)atoi(argv[1]) : 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    test_create();
    test_fullscreen(hold, argc > 2 && !strcmp(argv[2], "popup"));
    test_modes();
    test_palette_switch();
    test_clipped_blits();
    test_window_thread();
    test_windowed();
    test_ddraw_underscore();
    if (failures) { printf("%d failures\n", failures); return 1; }
    printf("DDRAW OK\n");
    return 0;
}
