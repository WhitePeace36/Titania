/* DirectDraw (src/ddraw.cpp), against the SDK's ddraw.h: creation and enumeration, cooperative levels,
 * emulated display modes, a primary flip chain, Lock with a written pattern, Blt/BltFast (colour fill, source
 * and destination colour keys, stretch, mirror, clipping, format conversion), 8-bit palettes, GetDC text,
 * clippers, lost surfaces, vertical blank and flip pacing, mipmap chains, z-buffers (attach rules, depth fills).
 *
 * usage: ddraw.exe [hold-ms [popup]] | d7vk | builtin (tests/d7vk.sh: which ddraw.dll, DirectDraw through it)   popup: the game window is a screen-sized popup (the usual game; else a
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
#include <ctype.h>

static int failures;
#define ok(c, ...) do { if (!(c)) { failures++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define hr_is(call, want) do { HRESULT h_ = (call); ok(h_ == (HRESULT)(want), "%s: %#lx, want %#lx", #call, (unsigned long)h_, (unsigned long)(want)); } while (0)

static ULONG refs(IUnknown *u) { IUnknown_AddRef(u); return IUnknown_Release(u); }

static int g_display_changes;
static WPARAM g_display_depth;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DISPLAYCHANGE) { g_display_changes++; g_display_depth = w; }
    return DefWindowProcW(h, m, w, l);
}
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
static int enum_w_calls;
static BOOL WINAPI enum_ex_w_cb(GUID *g, LPWSTR desc, LPWSTR name, LPVOID ctx, HMONITOR mon)
{
    (void)g; (void)desc; (void)name; (void)ctx; (void)mon;
    enum_w_calls++;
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
    /* DirectDrawEnumerateW checks callback first, then returns DDERR_UNSUPPORTED */
    hr_is(DirectDrawEnumerateW(NULL, NULL), DDERR_INVALIDPARAMS);
    enum_calls = 0;
    hr_is(DirectDrawEnumerateW((LPDDENUMCALLBACKW)enum_cb, NULL), DDERR_UNSUPPORTED);
    ok(enum_calls == 0, "DirectDrawEnumerateW called back %d times", enum_calls);
    /* DirectDrawEnumerateExW is not implemented on Windows: returns DDERR_UNSUPPORTED without calling back */
    enum_w_calls = 0;
    hr_is(DirectDrawEnumerateExW(NULL, NULL, 0), DDERR_UNSUPPORTED);
    hr_is(DirectDrawEnumerateExW((LPDDENUMCALLBACKEXW)(uintptr_t)0xdeadbeef, NULL, 0), DDERR_UNSUPPORTED);
    hr_is(DirectDrawEnumerateExW(enum_ex_w_cb, (void *)0x9abc, ~0u), DDERR_UNSUPPORTED);
    hr_is(DirectDrawEnumerateExW(enum_ex_w_cb, (void *)0x9abc, 0), DDERR_UNSUPPORTED);
    hr_is(DirectDrawEnumerateExW(enum_ex_w_cb, (void *)0x9abc, DDENUM_ATTACHEDSECONDARYDEVICES), DDERR_UNSUPPORTED);
    ok(enum_w_calls == 0, "DirectDrawEnumerateExW called back %d times", enum_w_calls);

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
    if (dd) {
        DDCAPS ehal = { sizeof ehal }, ehel = { sizeof ehel };
        hr_is(IDirectDraw_GetCaps(dd, &ehal, &ehel), DD_OK);
        ok(ehal.ddsCaps.dwCaps == 0 && (ehel.ddsCaps.dwCaps & DDSCAPS_PRIMARYSURFACE), "emu caps %#lx/%#lx", ehal.ddsCaps.dwCaps, ehel.ddsCaps.dwCaps);
        IDirectDraw_Release(dd);
        dd = NULL;
    }
    hr_is(DirectDrawCreate(NULL, &dd, NULL), DD_OK);
    if (!dd) return;
    IDirectDraw2 *dd2 = NULL; IDirectDraw4 *dd4 = NULL; IDirectDraw7 *dd7 = NULL; IUnknown *d3d = (IUnknown *)0x1;
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirectDraw2, (void **)&dd2), S_OK);
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirectDraw4, (void **)&dd4), S_OK);
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirectDraw7, (void **)&dd7), S_OK);
    ok(dd2 && dd4 && dd7 && (void *)dd2 != (void *)dd && (void *)dd7 != (void *)dd4, "versioned interfaces are distinct");
    /* Direct3D7 is not this DLL's (d7vk sits on top for it); IDirect3D is exposed for D3DRM/ddraw parity */
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirect3D7, (void **)&d3d), E_NOINTERFACE);
    ok(d3d == NULL, "IDirect3D7 out not cleared");
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirect3D, (void **)&d3d), S_OK);
    ok(d3d != NULL, "IDirect3D returned NULL");
    if (d3d) IUnknown_Release(d3d);
    ok(refs((IUnknown *)dd) == 1, "refs %lu", refs((IUnknown *)dd));
    hr_is(IDirectDraw_Initialize(dd, NULL), DDERR_ALREADYINITIALIZED);
    /* before SetCooperativeLevel */
    DDSURFACEDESC sd = { sizeof sd }; sd.dwFlags = DDSD_CAPS; sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
    IDirectDrawSurface *s = (IDirectDrawSurface *)0x1;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &s, NULL), DDERR_NOCOOPERATIVELEVELSET);
    ok(s == (IDirectDrawSurface *)0x1, "surface out unchanged on NOCOOPERATIVELEVELSET");
    PALETTEENTRY pe[256] = {{0}};
    IDirectDrawPalette *pal = (IDirectDrawPalette *)0x1;
    hr_is(IDirectDraw_CreatePalette(dd, DDPCAPS_8BIT, pe, &pal, NULL), DDERR_NOCOOPERATIVELEVELSET);
    /* SetCooperativeLevel's rules */
    HWND w = make_window(WS_OVERLAPPEDWINDOW, 200, 150);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, 0), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_NORMAL | DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN), DD_OK);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_EXCLUSIVE), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_NORMAL | DDSCL_FULLSCREEN), DD_OK);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, NULL, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, (HWND)0xdead0, DDSCL_NORMAL), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_NORMAL | 0x80000000), DDERR_INVALIDPARAMS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL), DD_OK);
    hr_is(IDirectDraw7_SetCooperativeLevel(dd7, w, DDSCL_SETFOCUSWINDOW), DD_OK);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_SETFOCUSWINDOW), DD_OK);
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
    ok(!(GetWindowLongW(fs_window, GWL_STYLE) & WS_CAPTION) == !!popup, "exclusive window preserves caption style %#lx", GetWindowLongW(fs_window, GWL_STYLE));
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
    /* Win11 IDirectDrawSurface (v1): each surface in a complex chain tracks its own interface refcount
     * (ddraw1.c:6378/6421/6441/6444); only IDirectDrawSurface7 counts all chain refs on the root. */
    ULONG r0 = refs((IUnknown *)front), b0 = refs((IUnknown *)back);
    IDirectDrawSurface_AddRef(back);
    ok(refs((IUnknown *)front) == r0 && refs((IUnknown *)back) == b0 + 1,
       "v1 back buffer AddRef counts on back (%lu->%lu) without changing front (%lu)", b0, refs((IUnknown *)back), r0);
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
    RECT inv = { 20, 10, 10, 20 };
    hr_is(IDirectDrawSurface_Lock(back, &inv, &d, 0, NULL), DDERR_INVALIDPARAMS);
    hr_is(IDirectDrawSurface_Unlock(back, NULL), DDERR_NOTLOCKED);
    RECT empty = { 10, 10, 10, 20 };
    hr_is(IDirectDrawSurface_Lock(back, &empty, &d, 0, NULL), DD_OK);
    hr_is(IDirectDrawSurface_Unlock(back, NULL), DD_OK);
    hr_is(IDirectDrawSurface_Lock(back, NULL, &d, DDLOCK_WAIT, NULL), DD_OK);
    ok(d.lpSurface && !(d.dwFlags & DDSD_LPSURFACE) && d.lPitch >= 640, "Lock desc");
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
    /* destination key: only where the destination has the key colour (5 at 100,300..164,364 outside the inner square).
     * Win11 26100 parity: IDirectDrawSurface7::Blt(DDBLT_KEYDEST) reads dst's key (v1/v2 reads src's). */
    DDCOLORKEY dk = { 5, 5 };
    hr_is(IDirectDrawSurface_SetColorKey(back, DDCKEY_DESTBLT, &dk), DD_OK);
    fx.dwFillColor = 4;
    IDirectDrawSurface *white = NULL;
    hr_is(IDirectDraw_CreateSurface(dd, &od, &white, NULL), DD_OK);
    IDirectDrawSurface_Blt(white, NULL, NULL, NULL, DDBLT_COLORFILL, &fx);
    RECT dkr = { 100, 300, 164, 364 };
    {
        IDirectDrawSurface7 *back7 = NULL, *white7 = NULL;
        hr_is(IDirectDrawSurface_QueryInterface(back, &IID_IDirectDrawSurface7, (void **)&back7), DD_OK);
        hr_is(IDirectDrawSurface_QueryInterface(white, &IID_IDirectDrawSurface7, (void **)&white7), DD_OK);
        if (back7 && white7) hr_is(IDirectDrawSurface7_Blt(back7, &dkr, white7, NULL, DDBLT_KEYDEST, NULL), DD_OK);
        if (white7) IDirectDrawSurface7_Release(white7);
        if (back7) IDirectDrawSurface7_Release(back7);
    }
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
        hr_is(IDirectDrawSurface_SetPalette(s16, pal), DDERR_INVALIDPIXELFORMAT);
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

    /* Win11 26100 parity: because IDirectDraw1::SetCooperativeLevel latched v1 semantics on dd, leaving exclusive
     * keeps surfaces alive, while re-entering exclusive from NORMAL loses video-memory surfaces; Restore brings them back */
    hr_is(IDirectDrawSurface_IsLost(front), DD_OK);
    hr_is(IDirectDraw2_SetCooperativeLevel(dd2, fs_window, DDSCL_NORMAL), DD_OK);
    hr_is(IDirectDrawSurface_IsLost(front), DD_OK);
    hr_is(IDirectDraw2_SetCooperativeLevel(dd2, fs_window, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN), DD_OK);
    hr_is(IDirectDrawSurface_IsLost(front), DDERR_SURFACELOST);
    hr_is(IDirectDrawSurface_Blt(spr, NULL, NULL, NULL, DDBLT_COLORFILL, &fx), DDERR_SURFACELOST);
    hr_is(IDirectDrawSurface_Lock(spr, NULL, &d, 0, NULL), DDERR_SURFACELOST);
    hr_is(IDirectDrawSurface_Restore(spr), DD_OK);
    hr_is(IDirectDrawSurface_IsLost(spr), DD_OK);
    hr_is(IDirectDrawSurface_Restore(front), DD_OK);
    hr_is(IDirectDrawSurface_IsLost(back), DD_OK);
    hr_is(IDirectDraw2_SetCooperativeLevel(dd2, fs_window, DDSCL_NORMAL), DD_OK);
    /* Win11 26100 parity: DDSCL_NORMAL clears WS_EX_TOPMOST and preserves style without restoring the pre-exclusive rect */
    for (int i = 0; i < 30; i++) { pump(); Sleep(10); }
    GetWindowRect(fs_window, &wr);
    (void)orig;
    ok(!(GetWindowLongW(fs_window, GWL_STYLE) & WS_CAPTION) == !!popup, "the window kept its style: %#lx", GetWindowLongW(fs_window, GWL_STYLE));
    ok(!(GetWindowLongW(fs_window, GWL_EXSTYLE) & WS_EX_TOPMOST), "DDSCL_NORMAL cleared WS_EX_TOPMOST: %#lx", GetWindowLongW(fs_window, GWL_EXSTYLE));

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
    /* a Windows driver's names (bug: "titania.dll", "Titania Display Adapter") */
    ok(!strstr(id.szDriver, "titania") && !strstr(id.szDescription, "Titania") && strstr(id.szDriver, ".dll"), "driver %s, %s", id.szDriver, id.szDescription);
    /* AMD's and Intel's of this process's bitness, as DXVK's D3D9 reports them in the same process (review 170 L4) */
    ok((!strstr(id.szDriver, "aticfx") && !strstr(id.szDriver, "igdumd")) || strstr(id.szDriver, sizeof(void *) == 8 ? "64.dll" : "32.dll"),
       "driver %s", id.szDriver);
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
    hr_is(IDirectDrawSurface7_GetDC(off, &sdc), DD_OK);
    if (sdc) hr_is(IDirectDrawSurface7_ReleaseDC(off, sdc), DD_OK);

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
    g_display_changes = 0; g_display_depth = 0;
    hr_is(IDirectDraw7_SetDisplayMode(dd, 800, 600, 16, 0, 0), DD_OK);
    pump();
    ok(g_display_changes >= 1 && g_display_depth == 16, "WM_DISPLAYCHANGE: %d, depth %lu", g_display_changes, (unsigned long)g_display_depth);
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


/* ---- mipmapped textures (shapes and rules as Windows has them, cf. Wine's ddraw tests) */
static IDirectDrawSurface7 *mk7(IDirectDraw7 *dd, DWORD flags, DWORD caps, DWORD w, DWORD h, DWORD count, HRESULT want)
{
    DDSURFACEDESC2 sd = { sizeof sd };
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | flags; sd.ddsCaps.dwCaps = caps; sd.dwWidth = w; sd.dwHeight = h; sd.dwMipMapCount = count;
    IDirectDrawSurface7 *s = (IDirectDrawSurface7 *)0x1;
    HRESULT hr = IDirectDraw7_CreateSurface(dd, &sd, &s, NULL);
    ok(hr == want, "CreateSurface flags %#lx caps %#lx %lux%lu count %lu: %#lx, want %#lx", flags, caps, w, h, count, (unsigned long)hr, (unsigned long)want);
    if (FAILED(hr)) { ok(s == NULL, "out not cleared"); return NULL; }
    return s;
}
static HRESULT WINAPI counter(IDirectDrawSurface7 *s, DDSURFACEDESC2 *d, void *ctx) { (*(int *)ctx)++; IDirectDrawSurface7_Release(s); return DDENUMRET_OK; }
/* the levels of a chain: count, sizes, DDSD_MIPMAPCOUNT counting down, caps, Lock per level */
static void walk_mips(IDirectDrawSurface7 *top, DWORD levels, DWORD w, DWORD h)
{
    IDirectDrawSurface7 *s = top;
    IDirectDrawSurface7_AddRef(s);
    for (DWORD i = 0; i < levels; i++) {
        DDSURFACEDESC2 d = { sizeof d };
        hr_is(IDirectDrawSurface7_Lock(s, NULL, &d, DDLOCK_WAIT, NULL), DD_OK);
        DWORD ew = w >> i ? w >> i : 1, eh = h >> i ? h >> i : 1;
        ok(d.dwWidth == ew && d.dwHeight == eh && (d.dwFlags & DDSD_MIPMAPCOUNT) && d.dwMipMapCount == levels - i && d.lpSurface && d.lPitch >= (LONG)ew * 4,
           "level %lu: %lux%lu count %lu (flags %#lx), want %lux%lu count %lu", i, d.dwWidth, d.dwHeight, d.dwMipMapCount, d.dwFlags, ew, eh, levels - i);
        ok((d.ddsCaps.dwCaps & (DDSCAPS_TEXTURE | DDSCAPS_MIPMAP)) == (DDSCAPS_TEXTURE | DDSCAPS_MIPMAP) && (levels == 1 || (d.ddsCaps.dwCaps & DDSCAPS_COMPLEX)) &&
           !!(d.ddsCaps.dwCaps2 & DDSCAPS2_MIPMAPSUBLEVEL) == (i > 0), "level %lu caps %#lx %#lx", i, d.ddsCaps.dwCaps, d.ddsCaps.dwCaps2);
        if (d.lpSurface) ((DWORD *)d.lpSurface)[0] = 0x100 + i;
        IDirectDrawSurface7_Unlock(s, NULL);
        DDSCAPS2 c = { DDSCAPS_COMPLEX };
        IDirectDrawSurface7 *next = (IDirectDrawSurface7 *)0x1;
        HRESULT hr = IDirectDrawSurface7_GetAttachedSurface(s, &c, &next);
        if (i + 1 == levels) { ok(hr == DDERR_NOTFOUND && next == NULL, "after the last level: %#lx", (unsigned long)hr); next = NULL; }
        else ok(hr == DD_OK && next, "level %lu: GetAttachedSurface %#lx", i, (unsigned long)hr);
        int n = 0;
        IDirectDrawSurface7_EnumAttachedSurfaces(s, &n, counter);
        ok(n == (i + 1 < levels), "level %lu: %d attached", i, n);
        IDirectDrawSurface7_Release(s);
        if (!next) return;
        s = next;
    }
}
/* COM activation: Windows registers CLSID_DirectDraw/7 and CLSID_DirectDrawClipper for system32\ddraw.dll; the object
 * is not initialised until IDirectDraw7::Initialize (they were not registered at all: REGDB_E_CLASSNOTREG, review 150 F7) */
static void test_com(void)
{
    hr_is(CoInitialize(NULL), S_OK);
    IDirectDraw7 *dd = NULL;
    hr_is(CoCreateInstance(&CLSID_DirectDraw7, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectDraw7, (void **)&dd), S_OK);
    if (dd) {
        DDSURFACEDESC2 sd = { sizeof sd };
        sd.dwFlags = DDSD_CAPS; sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
        IDirectDrawSurface7 *s = NULL;
        hr_is(IDirectDraw7_CreateSurface(dd, &sd, &s, NULL), DDERR_NOTINITIALIZED);
        hr_is(IDirectDraw7_Initialize(dd, NULL), DD_OK);
        hr_is(IDirectDraw7_Initialize(dd, NULL), DDERR_ALREADYINITIALIZED);
        IDirectDraw7_Release(dd);
    }
    IDirectDraw *d1 = NULL;
    hr_is(CoCreateInstance(&CLSID_DirectDraw, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectDraw, (void **)&d1), S_OK);
    if (d1) IDirectDraw_Release(d1);
    IDirectDrawClipper *c = NULL;
    hr_is(CoCreateInstance(&CLSID_DirectDrawClipper, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectDrawClipper, (void **)&c), S_OK);
    if (c) IDirectDrawClipper_Release(c);
    IUnknown *u = (IUnknown *)0x1;
    hr_is(CoCreateInstance(&CLSID_DirectDraw7, NULL, CLSCTX_INPROC_SERVER, &IID_IDirect3D7, (void **)&u), E_NOINTERFACE);
    ok(u == NULL, "out not cleared");
    CoUninitialize();
}
static void test_mipmaps(void)
{
    IDirectDraw7 *dd = NULL;
    IDirectDraw *dd1 = NULL;
    hr_is(DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL), DD_OK);
    if (!dd) return;
    hr_is(IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL), DD_OK);
    DDCAPS hal = { sizeof hal };
    hr_is(IDirectDraw7_GetCaps(dd, &hal, NULL), DD_OK);
    ok((hal.ddsCaps.dwCaps & (DDSCAPS_TEXTURE | DDSCAPS_MIPMAP | DDSCAPS_ZBUFFER)) == (DDSCAPS_TEXTURE | DDSCAPS_MIPMAP | DDSCAPS_ZBUFFER), "HAL caps %#lx", hal.ddsCaps.dwCaps);
    const DWORD T = DDSCAPS_TEXTURE, C = DDSCAPS_COMPLEX, M = DDSCAPS_MIPMAP;
    /* cube maps: no cube cap, so refused (it made one face-less surface that d7vk took for a cube: review 150 F4) */
    ok(!(hal.ddsCaps.dwCaps2 & DDSCAPS2_CUBEMAP), "HAL caps2 %#lx claim cube maps", hal.ddsCaps.dwCaps2);
    {
        DDSURFACEDESC2 sd = { sizeof sd };
        sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT; sd.dwWidth = sd.dwHeight = 64;
        sd.ddsCaps.dwCaps = T | C; sd.ddsCaps.dwCaps2 = DDSCAPS2_CUBEMAP | DDSCAPS2_CUBEMAP_ALLFACES;
        IDirectDrawSurface7 *cs = (IDirectDrawSurface7 *)0x1;
        hr_is(IDirectDraw7_CreateSurface(dd, &sd, &cs, NULL), DDERR_INVALIDCAPS);
        ok(cs == NULL, "cube out not cleared");
        sd.ddsCaps.dwCaps = T | C | M;
        hr_is(IDirectDraw7_CreateSurface(dd, &sd, &cs, NULL), DDERR_INVALIDCAPS);
    }
    /* invalid shapes */
    mk7(dd, 0, M, 128, 32, 0, DDERR_INVALIDCAPS);            /* a mipmap is a texture */
    mk7(dd, 0, C, 128, 32, 0, DDERR_INVALIDCAPS);            /* complex without a flip chain or mipmaps */
    mk7(dd, 0, M | C, 128, 32, 0, DDERR_INVALIDCAPS);
    mk7(dd, 0, T | C, 128, 32, 0, DDERR_INVALIDCAPS);
    mk7(dd, DDSD_MIPMAPCOUNT, T | M, 128, 32, 1, DDERR_INVALIDCAPS);   /* a count needs a complex chain */
    mk7(dd, DDSD_MIPMAPCOUNT, T | M, 128, 32, 3, DDERR_INVALIDCAPS);
    mk7(dd, DDSD_MIPMAPCOUNT, T | C | M, 128, 32, 0, DDERR_INVALIDPARAMS);
    mk7(dd, DDSD_MIPMAPCOUNT, T | C | M, 128, 32, 9, DDERR_INVALIDPARAMS);   /* more levels than halving 128 to 1 gives */
    mk7(dd, DDSD_MIPMAPCOUNT, T | C | M, 1, 1, 2, DDERR_INVALIDPARAMS);
    mk7(dd, 0, T | C | M | DDSCAPS_PRIMARYSURFACE, 0, 0, 0, DDERR_INVALIDCAPS);
    /* one level without COMPLEX; IDirectDraw7: down to 1x1 (128x32: 8, 32x64: 7); a given count */
    IDirectDrawSurface7 *s;
    if ((s = mk7(dd, 0, T | M, 128, 32, 0, DD_OK))) { walk_mips(s, 1, 128, 32); IDirectDrawSurface7_Release(s); }
    if ((s = mk7(dd, 0, T | C | M, 128, 32, 0, DD_OK))) { walk_mips(s, 8, 128, 32); ok(IDirectDrawSurface7_Release(s) == 0, "chain freed with its top level"); }
    if ((s = mk7(dd, 0, T | C | M, 32, 64, 0, DD_OK))) { walk_mips(s, 7, 32, 64); IDirectDrawSurface7_Release(s); }
    if ((s = mk7(dd, DDSD_MIPMAPCOUNT, T | C | M, 128, 32, 3, DD_OK))) { walk_mips(s, 3, 128, 32); IDirectDrawSurface7_Release(s); }
    if ((s = mk7(dd, DDSD_MIPMAPCOUNT, T | C | M, 1, 1, 1, DD_OK))) { walk_mips(s, 1, 1, 1); IDirectDrawSurface7_Release(s); }
    if ((s = mk7(dd, DDSD_MIPMAPCOUNT, T | C | M | DDSCAPS_SYSTEMMEMORY, 7, 5, 3, DD_OK))) { walk_mips(s, 3, 7, 5); IDirectDrawSurface7_Release(s); }   /* odd sizes round down */
    /* older interfaces stop when the smaller side reaches 1 (128x32: 6, 32x64: 6) */
    hr_is(IDirectDraw7_QueryInterface(dd, &IID_IDirectDraw, (void **)&dd1), S_OK);
    if (dd1) {
        DDSURFACEDESC sd = { sizeof sd };
        sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT; sd.ddsCaps.dwCaps = T | C | M; sd.dwWidth = 32; sd.dwHeight = 64;
        IDirectDrawSurface *s1 = NULL;
        hr_is(IDirectDraw_CreateSurface(dd1, &sd, &s1, NULL), DD_OK);
        if (s1) {
            DDSURFACEDESC d = { sizeof d };
            hr_is(IDirectDrawSurface_GetSurfaceDesc(s1, &d), DD_OK);
            ok((d.dwFlags & DDSD_MIPMAPCOUNT) && d.dwMipMapCount == 6, "IDirectDraw mip count %lu", d.dwMipMapCount);
            IDirectDrawSurface7 *s7 = NULL;
            IDirectDrawSurface_QueryInterface(s1, &IID_IDirectDrawSurface7, (void **)&s7);
            if (s7) { walk_mips(s7, 6, 32, 64); IDirectDrawSurface7_Release(s7); }
            IDirectDrawSurface_Release(s1);
        }
        IDirectDraw_Release(dd1);
    }
    /* sublevels: references count on the top level, no palette of their own, not attachable or detachable */
    DDSURFACEDESC2 sd = { sizeof sd };
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT; sd.ddsCaps.dwCaps = T | C | M; sd.dwWidth = 16; sd.dwHeight = 16;
    sd.ddpfPixelFormat.dwSize = sizeof sd.ddpfPixelFormat; sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8; sd.ddpfPixelFormat.dwRGBBitCount = 8;
    IDirectDrawSurface7 *top = NULL, *l1 = NULL, *l2 = NULL, *other = NULL;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &top, NULL), DD_OK);
    if (top) {
        DDSCAPS2 c = { DDSCAPS_TEXTURE }, sub = { 0, DDSCAPS2_MIPMAPSUBLEVEL };
        hr_is(IDirectDrawSurface7_GetAttachedSurface(top, &c, &l1), DD_OK);
        if (l1) hr_is(IDirectDrawSurface7_GetAttachedSurface(l1, &sub, &l2), DD_OK);
        ok(refs((IUnknown *)top) == 3, "top refs %lu (the levels count on it)", refs((IUnknown *)top));
        PALETTEENTRY e[256] = { 0 };
        IDirectDrawPalette *pal = NULL, *got = (IDirectDrawPalette *)0x1;
        hr_is(IDirectDraw7_CreatePalette(dd, DDPCAPS_8BIT | DDPCAPS_ALLOW256, e, &pal, NULL), DD_OK);
        hr_is(IDirectDrawSurface7_SetPalette(top, pal), DD_OK);
        if (l1) {
            hr_is(IDirectDrawSurface7_SetPalette(l1, pal), DDERR_NOTONMIPMAPSUBLEVEL);
            hr_is(IDirectDrawSurface7_SetPalette(l1, NULL), DDERR_NOTONMIPMAPSUBLEVEL);
            hr_is(IDirectDrawSurface7_GetPalette(l1, &got), DDERR_NOPALETTEATTACHED);
            ok(got == NULL, "sublevel palette out not cleared");
            /* the colour key is the texture's: only on the top level (Windows: DDERR_NOTONMIPMAPSUBLEVEL) */
            DDCOLORKEY ck = { 32, 64 };
            hr_is(IDirectDrawSurface7_SetColorKey(l1, DDCKEY_SRCBLT, &ck), DDERR_NOTONMIPMAPSUBLEVEL);
            hr_is(IDirectDrawSurface7_SetColorKey(top, DDCKEY_SRCBLT, &ck), DD_OK);
            hr_is(IDirectDrawSurface7_DeleteAttachedSurface(top, 0, l1), DDERR_CANNOTDETACHSURFACE);
            hr_is(IDirectDrawSurface7_AddAttachedSurface(top, l2), DDERR_CANNOTATTACHSURFACE);
            hr_is(IDirectDrawSurface7_AddAttachedSurface(l2, l1), DDERR_CANNOTATTACHSURFACE);
        }
        if (pal) IDirectDrawPalette_Release(pal);
        /* Blt between levels: a stretch-down copy of level 0 into level 1, and back up */
        DDBLTFX fx = { sizeof fx }; fx.dwFillColor = 7;
        hr_is(IDirectDrawSurface7_Blt(top, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx), DD_OK);
        RECT q = { 0, 0, 8, 8 }; fx.dwFillColor = 9;
        hr_is(IDirectDrawSurface7_Blt(top, &q, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx), DD_OK);
        if (l1 && l2) {
            hr_is(IDirectDrawSurface7_Blt(l1, NULL, top, NULL, DDBLT_WAIT, NULL), DD_OK);
            hr_is(IDirectDrawSurface7_Blt(l2, NULL, l1, NULL, DDBLT_WAIT, NULL), DD_OK);
            DDSURFACEDESC2 d = { sizeof d };
            if (!IDirectDrawSurface7_Lock(l1, NULL, &d, DDLOCK_READONLY | DDLOCK_WAIT, NULL)) {
                BYTE *p = d.lpSurface;
                ok(d.dwWidth == 8 && p[0] == 9 && p[3] == 9 && p[4] == 7 && p[4 * d.lPitch] == 7, "level 1 after Blt: %d %d %d %d", p[0], p[3], p[4], p[4 * d.lPitch]);
                IDirectDrawSurface7_Unlock(l1, NULL);
            }
            if (!IDirectDrawSurface7_Lock(l2, NULL, &d, DDLOCK_READONLY | DDLOCK_WAIT, NULL)) {
                BYTE *p = d.lpSurface;
                ok(d.dwWidth == 4 && p[0] == 9 && p[3] == 7, "level 2 after Blt: %d %d", p[0], p[3]);
                IDirectDrawSurface7_Unlock(l2, NULL);
            }
            /* locks are per level: level 1 locked does not lock the top */
            hr_is(IDirectDrawSurface7_Lock(l1, NULL, &d, DDLOCK_WAIT, NULL), DD_OK);
            hr_is(IDirectDrawSurface7_Lock(l1, NULL, &d, DDLOCK_WAIT, NULL), DDERR_SURFACEBUSY);
            hr_is(IDirectDrawSurface7_Blt(top, NULL, l1, NULL, DDBLT_WAIT, NULL), DDERR_SURFACEBUSY);
            DDSURFACEDESC2 d0 = { sizeof d0 };
            hr_is(IDirectDrawSurface7_Lock(top, NULL, &d0, DDLOCK_WAIT, NULL), DD_OK);
            ok(d0.lpSurface != d.lpSurface, "levels have their own memory");
            IDirectDrawSurface7_Unlock(top, NULL);
            IDirectDrawSurface7_Unlock(l1, NULL);
            hr_is(IDirectDrawSurface7_Unlock(l1, NULL), DDERR_NOTLOCKED);
            /* a z-buffer of a level's size attaches to that level (a texture rendered to) */
            other = mk7(dd, DDSD_ZBUFFERBITDEPTH, DDSCAPS_ZBUFFER, 8, 8, 16, DD_OK);
            if (other) { hr_is(IDirectDrawSurface7_AddAttachedSurface(l1, other), DD_OK); hr_is(IDirectDrawSurface7_DeleteAttachedSurface(l1, 0, other), DD_OK); }
        }
        if (l2) IDirectDrawSurface7_Release(l2);
        if (l1) IDirectDrawSurface7_Release(l1);
        ok(IDirectDrawSurface7_Release(top) == 0, "texture freed");
        if (other) ok(IDirectDrawSurface7_Release(other) == 0, "z-buffer freed");
    }
    /* a lost chain is restored as a whole */
    if ((s = mk7(dd, 0, T | C | M | DDSCAPS_VIDEOMEMORY, 8, 8, 0, DD_OK))) {
        DDSCAPS2 c = { DDSCAPS_MIPMAP };
        IDirectDrawSurface7 *m1 = NULL;
        IDirectDrawSurface7_GetAttachedSurface(s, &c, &m1);
        hr_is(IDirectDraw7_SetDisplayMode(dd, 640, 480, 16, 0, 0), DD_OK);   /* normal level: allowed, loses video memory */
        if (m1) {
            hr_is(IDirectDrawSurface7_IsLost(m1), DDERR_SURFACELOST);
            hr_is(IDirectDrawSurface7_Restore(s), DD_OK);
            hr_is(IDirectDrawSurface7_IsLost(m1), DD_OK);
            IDirectDrawSurface7_Release(m1);
        }
        IDirectDraw7_RestoreDisplayMode(dd);
        IDirectDrawSurface7_Release(s);
    }
    IDirectDraw7_Release(dd);
}

/* ---- z-buffers: formats, attach/detach rules, depth fills */
static void test_zbuffers(void)
{
    IDirectDraw7 *dd = NULL;
    hr_is(DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL), DD_OK);
    if (!dd) return;
    hr_is(IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL), DD_OK);
    /* DDSD_ZBUFFERBITDEPTH 16/24/32; anything else fails */
    static const DWORD depths[] = { 16, 24, 32 };
    for (int i = 0; i < 3; i++) {
        IDirectDrawSurface7 *z = mk7(dd, DDSD_ZBUFFERBITDEPTH, DDSCAPS_ZBUFFER, 8, 4, depths[i], DD_OK);
        if (!z) continue;
        DDSURFACEDESC2 d = { sizeof d };
        hr_is(IDirectDrawSurface7_GetSurfaceDesc(z, &d), DD_OK);
        DWORD mask = depths[i] == 32 ? 0xFFFFFFFF : (1u << depths[i]) - 1;
        ok((d.ddpfPixelFormat.dwFlags & DDPF_ZBUFFER) && d.ddpfPixelFormat.dwZBufferBitDepth == depths[i] && d.ddpfPixelFormat.dwZBitMask == mask &&
           (d.ddsCaps.dwCaps & DDSCAPS_ZBUFFER) && d.lPitch >= (LONG)(8 * (depths[i] == 24 ? 32 : depths[i]) / 8), "z%lu desc: flags %#lx depth %lu mask %#lx pitch %ld", depths[i],
           d.ddpfPixelFormat.dwFlags, d.ddpfPixelFormat.dwZBufferBitDepth, d.ddpfPixelFormat.dwZBitMask, d.lPitch);
        /* depth fill: the value in the depth bits, the whole surface and a rectangle */
        DDBLTFX fx = { sizeof fx }; fx.dwFillDepth = 0xdeadbeef;
        hr_is(IDirectDrawSurface7_Blt(z, NULL, NULL, NULL, DDBLT_DEPTHFILL | DDBLT_WAIT, &fx), DD_OK);
        RECT r = { 2, 1, 4, 3 }; fx.dwFillDepth = 0x1234;
        hr_is(IDirectDrawSurface7_Blt(z, &r, NULL, NULL, DDBLT_DEPTHFILL | DDBLT_WAIT, &fx), DD_OK);
        if (!IDirectDrawSurface7_Lock(z, NULL, &d, DDLOCK_READONLY | DDLOCK_WAIT, NULL)) {
            int B = depths[i] == 24 ? 4 : depths[i] / 8;   /* 24-bit depth is X8D24: 4 bytes per pixel (review 150 F2) */
            BYTE *row0 = d.lpSurface, *row1 = row0 + d.lPitch;
            DWORD v0 = 0, v1 = 0;
            memcpy(&v0, row0 + 7 * B, B); memcpy(&v1, row1 + 2 * B, B);
            ok((v0 & mask) == (0xdeadbeef & mask) && (v1 & mask) == 0x1234, "z%lu after depth fills: %#lx %#lx", depths[i], v0, v1);
            IDirectDrawSurface7_Unlock(z, NULL);
        }
        /* colour fill on a z-buffer, depth fill with a source or a ROP, no DDBLTFX: refused */
        hr_is(IDirectDrawSurface7_Blt(z, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx), DDERR_INVALIDPARAMS);
        hr_is(IDirectDrawSurface7_Blt(z, NULL, NULL, NULL, DDBLT_DEPTHFILL | DDBLT_WAIT, NULL), DDERR_INVALIDPARAMS);
        hr_is(IDirectDrawSurface7_Blt(z, NULL, z, NULL, DDBLT_DEPTHFILL | DDBLT_WAIT, &fx), DDERR_INVALIDPARAMS);
        fx.dwROP = SRCCOPY;
        hr_is(IDirectDrawSurface7_Blt(z, NULL, NULL, NULL, DDBLT_DEPTHFILL | DDBLT_ROP | DDBLT_WAIT, &fx), DDERR_INVALIDPARAMS);
        RECT inv = { 5, 7, 7, 5 };
        hr_is(IDirectDrawSurface7_Blt(z, &inv, NULL, NULL, DDBLT_DEPTHFILL | DDBLT_WAIT, &fx), DDERR_INVALIDRECT);
        hr_is(IDirectDrawSurface7_Blt(z, NULL, NULL, &inv, DDBLT_DEPTHFILL | DDBLT_WAIT, &fx), DD_OK);   /* the source rectangle is ignored */
        /* WHITENESS on a z-buffer is a depth fill */
        fx.dwROP = WHITENESS;
        hr_is(IDirectDrawSurface7_Blt(z, NULL, NULL, NULL, DDBLT_ROP | DDBLT_WAIT, &fx), DD_OK);
        if (!IDirectDrawSurface7_Lock(z, NULL, &d, DDLOCK_READONLY | DDLOCK_WAIT, NULL)) {
            DWORD v = 0; memcpy(&v, d.lpSurface, depths[i] == 24 ? 4 : depths[i] / 8);
            ok((v & mask) == mask, "z%lu WHITENESS: %#lx", depths[i], v);
            IDirectDrawSurface7_Unlock(z, NULL);
        }
        IDirectDrawSurface7_Release(z);
    }
    /* 24-bit depth is stored X8D24 (4 bytes per pixel, as Windows and d7vk's D24X8 copies expect); it was packed
     * 3 bytes per pixel, so d7vk read garbled depth and lost the right quarter of every row (review 150 F2) */
    IDirectDrawSurface7 *z24 = mk7(dd, DDSD_ZBUFFERBITDEPTH, DDSCAPS_ZBUFFER, 128, 4, 24, DD_OK);
    if (z24) {
        DDBLTFX fx = { sizeof fx }; fx.dwFillDepth = 0x123456;
        hr_is(IDirectDrawSurface7_Blt(z24, NULL, NULL, NULL, DDBLT_DEPTHFILL | DDBLT_WAIT, &fx), DD_OK);
        DDSURFACEDESC2 d = { sizeof d };
        if (!IDirectDrawSurface7_Lock(z24, NULL, &d, DDLOCK_READONLY | DDLOCK_WAIT, NULL)) {
            ok(d.lPitch >= 128 * 4 && d.ddpfPixelFormat.dwZBufferBitDepth == 24 && d.ddpfPixelFormat.dwZBitMask == 0xFFFFFF,
               "z24 Lock: pitch %ld depth %lu mask %#lx", d.lPitch, d.ddpfPixelFormat.dwZBufferBitDepth, d.ddpfPixelFormat.dwZBitMask);
            int bad = 0;
            for (DWORD y = 0; y < 4; y++)
                for (DWORD x = 0; x < 128; x++) bad += (((DWORD *)((BYTE *)d.lpSurface + y * d.lPitch))[x] & 0xFFFFFF) != 0x123456;
            ok(!bad, "z24 depth fill: %d pixels not 0x123456 at a 4-byte stride", bad);
            IDirectDrawSurface7_Unlock(z24, NULL);
        }
        IDirectDrawSurface7_Release(z24);
    }
    mk7(dd, DDSD_ZBUFFERBITDEPTH, DDSCAPS_ZBUFFER, 8, 4, 8, DDERR_INVALIDPIXELFORMAT);
    mk7(dd, DDSD_ZBUFFERBITDEPTH, DDSCAPS_ZBUFFER, 8, 4, 15, DDERR_INVALIDPIXELFORMAT);
    mk7(dd, 0, DDSCAPS_ZBUFFER, 8, 4, 0, DDERR_INVALIDPARAMS);   /* no depth given */
    /* a pixel format: D24S8 keeps its stencil in a depth fill; a colour format on a z-buffer and a depth format on a
     * colour surface are refused */
    DDSURFACEDESC2 sd = { sizeof sd };
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT; sd.ddsCaps.dwCaps = DDSCAPS_ZBUFFER; sd.dwWidth = 4; sd.dwHeight = 4;
    sd.ddpfPixelFormat.dwSize = sizeof sd.ddpfPixelFormat; sd.ddpfPixelFormat.dwFlags = DDPF_ZBUFFER | DDPF_STENCILBUFFER;
    sd.ddpfPixelFormat.dwZBufferBitDepth = 32; sd.ddpfPixelFormat.dwStencilBitDepth = 8;
    sd.ddpfPixelFormat.dwZBitMask = 0xFFFFFF00; sd.ddpfPixelFormat.dwStencilBitMask = 0xFF;
    IDirectDrawSurface7 *z = NULL, *bad = (IDirectDrawSurface7 *)0x1;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &z, NULL), DD_OK);
    if (z) {
        DDSURFACEDESC2 d = { sizeof d };
        if (!IDirectDrawSurface7_Lock(z, NULL, &d, DDLOCK_WAIT, NULL)) { *(DWORD *)d.lpSurface = 0x000000A5; IDirectDrawSurface7_Unlock(z, NULL); }
        DDBLTFX fx = { sizeof fx }; fx.dwFillDepth = 0x123456;
        hr_is(IDirectDrawSurface7_Blt(z, NULL, NULL, NULL, DDBLT_DEPTHFILL | DDBLT_WAIT, &fx), DD_OK);
        if (!IDirectDrawSurface7_Lock(z, NULL, &d, DDLOCK_READONLY | DDLOCK_WAIT, NULL)) {
            ok(*(DWORD *)d.lpSurface == 0x123456A5, "D24S8 depth fill: %#lx (depth in the depth bits, stencil kept)", *(DWORD *)d.lpSurface);
            IDirectDrawSurface7_Unlock(z, NULL);
        }
        IDirectDrawSurface7_Release(z); z = NULL;
    }
    sd.ddpfPixelFormat.dwZBitMask = 0x1FFFF; sd.ddpfPixelFormat.dwFlags = DDPF_ZBUFFER; sd.ddpfPixelFormat.dwZBufferBitDepth = 16;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &bad, NULL), DDERR_INVALIDPIXELFORMAT);   /* mask wider than the pixel */
    sd.ddpfPixelFormat.dwZBitMask = 0xFFFF; sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &bad, NULL), DDERR_INVALIDPIXELFORMAT);   /* a depth format needs DDSCAPS_ZBUFFER */
    sd.ddsCaps.dwCaps = DDSCAPS_ZBUFFER; sd.ddpfPixelFormat.dwFlags = DDPF_RGB; sd.ddpfPixelFormat.dwRBitMask = 0xF800; sd.ddpfPixelFormat.dwGBitMask = 0x7E0; sd.ddpfPixelFormat.dwBBitMask = 0x1F;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &bad, NULL), DDERR_INVALIDPIXELFORMAT);   /* a z-buffer needs a depth format */

    /* attach rules: a same-size z-buffer to a render target; other sizes, non-z surfaces, z to z: refused */
    IDirectDrawSurface7 *rt = mk7(dd, 0, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE, 64, 64, 0, DD_OK);
    IDirectDrawSurface7 *rt2 = mk7(dd, 0, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE, 64, 64, 0, DD_OK);
    IDirectDrawSurface7 *z32 = mk7(dd, DDSD_ZBUFFERBITDEPTH, DDSCAPS_ZBUFFER, 32, 32, 16, DD_OK);
    IDirectDrawSurface7 *z64 = mk7(dd, DDSD_ZBUFFERBITDEPTH, DDSCAPS_ZBUFFER, 64, 64, 16, DD_OK);
    IDirectDrawSurface7 *z128 = mk7(dd, DDSD_ZBUFFERBITDEPTH, DDSCAPS_ZBUFFER, 128, 128, 16, DD_OK);
    if (rt && rt2 && z32 && z64 && z128) {
        hr_is(IDirectDrawSurface7_AddAttachedSurface(rt, z32), DDERR_CANNOTATTACHSURFACE);
        hr_is(IDirectDrawSurface7_AddAttachedSurface(rt, z128), DDERR_CANNOTATTACHSURFACE);
        hr_is(IDirectDrawSurface7_AddAttachedSurface(rt, rt2), DDERR_CANNOTATTACHSURFACE);
        hr_is(IDirectDrawSurface7_AddAttachedSurface(z64, rt), DDERR_CANNOTATTACHSURFACE);
        hr_is(IDirectDrawSurface7_AddAttachedSurface(rt, NULL), DDERR_INVALIDPARAMS);
        hr_is(IDirectDrawSurface7_AddAttachedSurface(rt, z64), DD_OK);
        ok(refs((IUnknown *)z64) == 2, "attached z-buffer refs %lu", refs((IUnknown *)z64));
        hr_is(IDirectDrawSurface7_AddAttachedSurface(rt, z64), DDERR_SURFACEALREADYATTACHED);
        DDSCAPS2 c = { DDSCAPS_ZBUFFER };
        IDirectDrawSurface7 *got = NULL;
        hr_is(IDirectDrawSurface7_GetAttachedSurface(rt, &c, &got), DD_OK);
        ok(got == z64, "GetAttachedSurface(ZBUFFER) is the z-buffer");
        if (got) IDirectDrawSurface7_Release(got);
        int n = 0;
        IDirectDrawSurface7_EnumAttachedSurfaces(rt, &n, counter);
        ok(n == 1, "%d attached", n);
        /* the interface version it was attached through: IDirectDrawSurface sees it as not attached */
        IDirectDrawSurface *rt1 = NULL, *z1 = NULL;
        IDirectDrawSurface7_QueryInterface(rt, &IID_IDirectDrawSurface, (void **)&rt1);
        IDirectDrawSurface7_QueryInterface(z64, &IID_IDirectDrawSurface, (void **)&z1);
        if (rt1 && z1) {
            hr_is(IDirectDrawSurface_AddAttachedSurface(rt1, z1), DDERR_CANNOTATTACHSURFACE);
            hr_is(IDirectDrawSurface_DeleteAttachedSurface(rt1, 0, z1), DDERR_SURFACENOTATTACHED);
        }
        /* one z-buffer may be attached to several render targets */
        hr_is(IDirectDrawSurface7_AddAttachedSurface(rt2, z64), DD_OK);
        hr_is(IDirectDrawSurface7_DeleteAttachedSurface(rt2, 0, z64), DD_OK);
        hr_is(IDirectDrawSurface7_DeleteAttachedSurface(rt2, 0, z64), DDERR_SURFACENOTATTACHED);
        hr_is(IDirectDrawSurface7_DeleteAttachedSurface(rt, 1, z64), DDERR_INVALIDPARAMS);
        /* bug: a pointer that is not a surface was taken for NULL (detach the first one) */
        hr_is(IDirectDrawSurface7_DeleteAttachedSurface(rt, 0, (IDirectDrawSurface7 *)dd), DDERR_INVALIDPARAMS);
        hr_is(IDirectDrawSurface7_DeleteAttachedSurface(rt, 0, z64), DD_OK);
        ok(refs((IUnknown *)z64) == 1, "detached z-buffer refs %lu (per-interface)", refs((IUnknown *)z64));
        /* attached through IDirectDrawSurface: only that version detaches it */
        if (rt1 && z1) {
            hr_is(IDirectDrawSurface_AddAttachedSurface(rt1, z1), DD_OK);
            hr_is(IDirectDrawSurface7_DeleteAttachedSurface(rt, 0, z64), DDERR_SURFACENOTATTACHED);
            hr_is(IDirectDrawSurface_DeleteAttachedSurface(rt1, 0, z1), DD_OK);
            /* the render target going away releases what is attached */
            hr_is(IDirectDrawSurface_AddAttachedSurface(rt1, z1), DD_OK);
        }
        if (z1) IDirectDrawSurface_Release(z1);
        if (rt1) IDirectDrawSurface_Release(rt1);
        IDirectDrawSurface7_Release(rt); rt = NULL;
        ok(refs((IUnknown *)z64) == 1, "z-buffer refs after its render target went away: %lu", refs((IUnknown *)z64));   /* z1 released */
        hr_is(IDirectDrawSurface7_AddAttachedSurface(rt2, z64), DD_OK);   /* attachable again: off the freed one's list */
        /* NULL detaches nothing (review 150 F5: it detached the first explicit attachment only) */
        hr_is(IDirectDrawSurface7_DeleteAttachedSurface(rt2, 0, NULL), DDERR_CANNOTDETACHSURFACE);
        hr_is(IDirectDrawSurface7_DeleteAttachedSurface(rt2, 0, z64), DD_OK);
        hr_is(IDirectDrawSurface7_DeleteAttachedSurface(rt2, 0, z64), DDERR_SURFACENOTATTACHED);
    }
    if (rt) IDirectDrawSurface7_Release(rt);
    if (rt2) IDirectDrawSurface7_Release(rt2);
    if (z32) IDirectDrawSurface7_Release(z32);
    if (z64) ok(IDirectDrawSurface7_Release(z64) == 0, "z-buffer freed");
    if (z128) IDirectDrawSurface7_Release(z128);
    /* colour fills: COLORFILL with DEPTHFILL is a colour fill; DEPTHFILL on a colour surface, a fill with a ROP or a
     * source surface: refused */
    IDirectDrawSurface7 *c16 = NULL, *c2 = NULL;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT; sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN; sd.dwWidth = 4; sd.dwHeight = 4;
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB; sd.ddpfPixelFormat.dwRGBBitCount = 16;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &c16, NULL), DD_OK);
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &c2, NULL), DD_OK);
    if (c16 && c2) {
        DDBLTFX fx = { sizeof fx }; fx.dwFillColor = 0x1234; fx.dwROP = SRCCOPY;
        hr_is(IDirectDrawSurface7_Blt(c16, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_DEPTHFILL | DDBLT_WAIT, &fx), DD_OK);
        hr_is(IDirectDrawSurface7_Blt(c16, NULL, NULL, NULL, DDBLT_DEPTHFILL | DDBLT_WAIT, &fx), DDERR_INVALIDPARAMS);
        hr_is(IDirectDrawSurface7_Blt(c16, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_ROP | DDBLT_WAIT, &fx), DDERR_INVALIDPARAMS);
        hr_is(IDirectDrawSurface7_Blt(c16, NULL, c2, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx), DDERR_INVALIDPARAMS);
        DDSURFACEDESC2 d = { sizeof d };
        if (!IDirectDrawSurface7_Lock(c16, NULL, &d, DDLOCK_READONLY | DDLOCK_WAIT, NULL)) {
            ok(*(WORD *)d.lpSurface == 0x1234, "COLORFILL|DEPTHFILL filled %#x", *(WORD *)d.lpSurface);
            IDirectDrawSurface7_Unlock(c16, NULL);
        }
    }
    if (c2) IDirectDrawSurface7_Release(c2);
    if (c16) IDirectDrawSurface7_Release(c16);
    IDirectDraw7_Release(dd);
}

/* ddraw.exe d7vk|builtin (tests/d7vk.sh): which ddraw.dll this process has, and DirectDraw through it */
static int test_which(int want_d7vk)
{
    char path[MAX_PATH] = "";
    GetModuleFileNameA(GetModuleHandleA("ddraw.dll"), path, sizeof path);
    for (char *c = path; *c; c++) *c = (char)tolower((unsigned char)*c);
    ok(strstr(path, "\\windows\\syswow64\\ddraw.dll") || strstr(path, "\\windows\\system32\\ddraw.dll"), "ddraw.dll is %s", path);
    IDirectDraw7 *dd = NULL;
    hr_is(DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL), DD_OK);
    if (dd) {
        /* d7vk wraps the builtin DirectDraw, loaded as ddraw_.dll */
        ok(!!GetModuleHandleA("ddraw_.dll") == !!want_d7vk, "ddraw_.dll loaded=%d want_d7vk=%d (%s)", !!GetModuleHandleA("ddraw_.dll"), want_d7vk, path);
        HWND w = make_window(WS_OVERLAPPEDWINDOW, 320, 240);
        hr_is(IDirectDraw7_SetCooperativeLevel(dd, w, DDSCL_NORMAL), DD_OK);
        IDirectDrawSurface7 *off = mk7(dd, 0, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 64, 64, 0, DD_OK);
        if (off) {
            DDBLTFX fx = { sizeof fx }; fx.dwFillColor = 0x00123456;
            hr_is(IDirectDrawSurface7_Blt(off, NULL, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx), DD_OK);
            DDSURFACEDESC2 d = { sizeof d };
            if (!IDirectDrawSurface7_Lock(off, NULL, &d, DDLOCK_READONLY | DDLOCK_WAIT, NULL)) {
                ok((*(DWORD *)d.lpSurface & 0xFFFFFF) == 0x123456, "colour fill through %s: %#lx", path, *(DWORD *)d.lpSurface);
                IDirectDrawSurface7_Unlock(off, NULL);
            }
            IDirectDrawSurface7_Release(off);
        }
        IDirectDrawSurface7 *tex = mk7(dd, 0, DDSCAPS_TEXTURE | DDSCAPS_COMPLEX | DDSCAPS_MIPMAP, 32, 32, 0, DD_OK);
        if (tex) {
            DDSURFACEDESC2 d = { sizeof d };
            hr_is(IDirectDrawSurface7_GetSurfaceDesc(tex, &d), DD_OK);
            ok(d.dwMipMapCount == 6, "mip count %lu through %s", d.dwMipMapCount, path);
            DDSCAPS2 c = { DDSCAPS_MIPMAP };
            IDirectDrawSurface7 *l1 = NULL;
            hr_is(IDirectDrawSurface7_GetAttachedSurface(tex, &c, &l1), DD_OK);
            if (l1) IDirectDrawSurface7_Release(l1);
            IDirectDrawSurface7_Release(tex);
        }
        IDirectDrawSurface7 *z = mk7(dd, DDSD_ZBUFFERBITDEPTH, DDSCAPS_ZBUFFER, 64, 64, 16, DD_OK);
        if (z) {
            DDBLTFX fx = { sizeof fx }; fx.dwFillDepth = 0xFFFF;
            hr_is(IDirectDrawSurface7_Blt(z, NULL, NULL, NULL, DDBLT_DEPTHFILL | DDBLT_WAIT, &fx), DD_OK);
            IDirectDrawSurface7_Release(z);
        }
        /* Direct3D: d7vk's (on the builtin's shells), never the builtin's for the program */
        IUnknown *d3d = NULL;
        HRESULT hr = IDirectDraw7_QueryInterface(dd, &IID_IDirect3D7, (void **)&d3d);
        if (want_d7vk) ok(hr == S_OK, "IDirect3D7 through d7vk: %#lx", (unsigned long)hr);
        else ok(hr == E_NOINTERFACE, "builtin IDirect3D7: %#lx", (unsigned long)hr);
        if (d3d) IUnknown_Release(d3d);
        IDirectDraw7_Release(dd);
        DestroyWindow(w);
    }
    /* COM (CLSID_DirectDraw7, InprocServer32 = system32\ddraw.dll) gets the same DirectDraw as DirectDrawCreateEx */
    hr_is(CoInitialize(NULL), S_OK);
    IDirectDraw7 *co = NULL;
    hr_is(CoCreateInstance(&CLSID_DirectDraw7, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectDraw7, (void **)&co), S_OK);
    if (co) {
        HMODULE m = NULL;
        char cpath[MAX_PATH] = "";
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (const char *)*(void **)co, &m);
        GetModuleFileNameA(m, cpath, sizeof cpath);
        /* (the builtin's code is not inside its module image: only d7vk's object is checked by address) */
        ok(!want_d7vk || m == GetModuleHandleA("ddraw.dll"), "CoCreateInstance(CLSID_DirectDraw7) object from %s, ddraw.dll is %s", cpath, path);
        IDirectDraw7_Release(co);
    }
    CoUninitialize();
    if (failures) { printf("%d failures\n", failures); return 1; }
    printf(want_d7vk ? "DDRAW D7VK OK\n" : "DDRAW BUILTIN OK\n");
    return 0;
}

/* ------------------------------------------------------------------ Direct3D shells (wrap mode)
 * The builtin DirectDraw gives IDirect3D3/7, a device and IDirect3DTexture/2 only to a native ddraw.dll that wraps it
 * (d7vk). ddwrap/ddraw.dll (tests/ddwrap_dll.c) is such a wrapper: it forwards DirectDraw* to ddraw_.dll (the builtin)
 * and its WrapQI asks for an interface from inside the wrapper. The loads follow Wine's ddraw7.c test_device_load,
 * test_ck_operation and d3d.c/ddraw2.c's IDirect3DTexture::Load tests (Windows semantics). */
typedef HRESULT (WINAPI *wrapqi_fn)(IUnknown *, const GUID *, void **);
static wrapqi_fn wrap_qi;
static IDirectDrawSurface7 *mktex(IDirectDraw7 *dd, DWORD caps, DWORD w, DWORD h, DWORD count, int bpp)
{
    DDSURFACEDESC2 sd = { sizeof sd };
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT | (count ? DDSD_MIPMAPCOUNT : 0);
    sd.ddsCaps.dwCaps = caps; sd.dwWidth = w; sd.dwHeight = h; sd.dwMipMapCount = count;
    sd.ddpfPixelFormat.dwSize = sizeof sd.ddpfPixelFormat;
    sd.ddpfPixelFormat.dwFlags = bpp == 8 ? DDPF_RGB | DDPF_PALETTEINDEXED8 : DDPF_RGB; sd.ddpfPixelFormat.dwRGBBitCount = bpp;
    if (bpp == 32) { sd.ddpfPixelFormat.dwRBitMask = 0xff0000; sd.ddpfPixelFormat.dwGBitMask = 0xff00; sd.ddpfPixelFormat.dwBBitMask = 0xff; }
    IDirectDrawSurface7 *s = NULL;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &s, NULL), DD_OK);
    return s;
}
static IDirectDrawSurface7 *next_level(IDirectDrawSurface7 *s)   /* releases s */
{
    DDSCAPS2 c = { 0, DDSCAPS2_MIPMAPSUBLEVEL };
    IDirectDrawSurface7 *n = NULL;
    if (FAILED(IDirectDrawSurface7_GetAttachedSurface(s, &c, &n))) n = NULL;
    IDirectDrawSurface7_Release(s);
    return n;
}
/* Wine's pattern: level in red, x in green, y in blue; dst levels cleared */
static void pattern(IDirectDrawSurface7 *top, int clear)
{
    IDirectDrawSurface7 *s = top;
    IDirectDrawSurface7_AddRef(s);
    for (DWORD k = 0; s; k++, s = next_level(s)) {
        DDSURFACEDESC2 d = { sizeof d };
        if (IDirectDrawSurface7_Lock(s, NULL, &d, DDLOCK_WAIT, NULL)) { ok(0, "Lock level %lu", k); continue; }
        for (DWORD y = 0; y < d.dwHeight; y++)
            for (DWORD x = 0; x < d.dwWidth; x++) ((DWORD *)((BYTE *)d.lpSurface + y * d.lPitch))[x] = clear ? 0 : (k << 16) | (x << 8) | y;
        IDirectDrawSurface7_Unlock(s, NULL);
    }
}
static unsigned loaded_diff(IDirectDrawSurface7 *s, DWORD level, const RECT *r, const POINT *p)
{
    DDSURFACEDESC2 d = { sizeof d };
    unsigned diff = 0;
    if (IDirectDrawSurface7_Lock(s, NULL, &d, DDLOCK_WAIT | DDLOCK_READONLY, NULL)) return 1;
    for (LONG y = 0; y < (LONG)d.dwHeight; y++)
        for (LONG x = 0; x < (LONG)d.dwWidth; x++) {
            DWORD c = ((DWORD *)((BYTE *)d.lpSurface + y * d.lPitch))[x] & 0xffffff;
            if (x < p->x || x >= p->x + r->right - r->left || y < p->y || y >= p->y + r->bottom - r->top) diff += c != 0;
            else diff += c != ((level << 16) | ((DWORD)(x + r->left - p->x) << 8) | (DWORD)(y + r->top - p->y));
        }
    IDirectDrawSurface7_Unlock(s, NULL);
    return diff;
}
static void test_device_load(IDirectDraw7 *dd, IDirect3DDevice7 *dev)
{
    enum { MIP = 1, NULLC = 2 };
    static const struct { DWORD sw, sh, sc; RECT r; DWORD sf; DWORD dw, dh, dc; POINT p; DWORD df; HRESULT hr; } t[] = {
        { 128, 128, 0, { 0, 0, 0, 0 }, MIP, 128, 128, 0, { 0, 0 }, MIP, DDERR_INVALIDPARAMS },        /* empty rectangle */
        { 128, 128, 0, { 0, 0, 100, 100 }, MIP, 128, 128, 0, { 50, 50 }, MIP, DDERR_INVALIDPARAMS },  /* out of dst */
        { 128, 128, 0, { 30, 20, 93, 52 }, MIP, 128, 128, 0, { 31, 31 }, MIP, D3D_OK },
        { 128, 128, 0, { 0, 0, 0, 0 }, NULLC, 128, 128, 0, { 0, 0 }, NULLC, D3D_OK },
        { 128, 128, 0, { 0, 0, 0, 0 }, NULLC, 256, 128, 0, { 0, 0 }, NULLC, DDERR_INVALIDPARAMS },    /* no src level that size */
        { 256, 128, 0, { 0, 0, 0, 0 }, NULLC, 128, 128, 0, { 0, 0 }, NULLC, DDERR_INVALIDPARAMS },
        { 128, 128, 0, { 30, 20, 93, 52 }, MIP, 128, 128, 4, { 31, 31 }, MIP, D3D_OK },
        { 128, 128, 4, { 30, 20, 93, 52 }, MIP, 128, 128, 0, { 31, 31 }, MIP, DDERR_INVALIDPARAMS },  /* fewer src levels */
        { 128, 128, 0, { 32, 32, 96, 96 }, MIP, 32, 32, 0, { 32, 32 }, 0, D3D_OK },                    /* into a smaller level */
        { 128, 128, 0, { 0, 0, 64, 64 }, MIP, 32, 32, 4, { 0, 0 }, MIP, D3D_OK },
    };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        DWORD tc = DDSCAPS_TEXTURE | DDSCAPS_SYSTEMMEMORY;
        IDirectDrawSurface7 *src = mktex(dd, tc | (t[i].sf & MIP ? DDSCAPS_COMPLEX | DDSCAPS_MIPMAP : 0), t[i].sw, t[i].sh, t[i].sc, 32);
        IDirectDrawSurface7 *dst = mktex(dd, tc | (t[i].df & MIP ? DDSCAPS_COMPLEX | DDSCAPS_MIPMAP : 0), t[i].dw, t[i].dh, t[i].dc, 32);
        if (!src || !dst) { if (src) IDirectDrawSurface7_Release(src); if (dst) IDirectDrawSurface7_Release(dst); continue; }
        pattern(src, 0); pattern(dst, 1);
        RECT r = t[i].r; POINT p = t[i].p;
        HRESULT hr = IDirect3DDevice7_Load(dev, dst, t[i].df & NULLC ? NULL : &p, src, t[i].sf & NULLC ? NULL : &r, 0);
        ok(hr == t[i].hr, "Load test %u: %#lx, want %#lx", i, (unsigned long)hr, (unsigned long)t[i].hr);
        if (SUCCEEDED(hr)) {
            DWORD off = 0;
            for (DWORD k = t[i].sw; k > t[i].dw; k /= 2) off++;
            if (t[i].sf & NULLC) SetRect(&r, 0, 0, t[i].sw, t[i].sh);
            if (t[i].df & NULLC) p.x = p.y = 0;
            /* the rectangle and the point are the source top level's: both scale down to the first loaded level */
            for (DWORD k = 0; k < off; k++) { p.x /= 2; p.y /= 2; r.left /= 2; r.top /= 2; r.right = (r.right + 1) / 2; r.bottom = (r.bottom + 1) / 2; }
            IDirectDrawSurface7 *s = dst;
            IDirectDrawSurface7_AddRef(s);
            for (DWORD k = 0; s; k++) {
                unsigned diff = loaded_diff(s, k + off, &r, &p);
                ok(!diff, "Load test %u level %lu: %u pixels differ", i, k, diff);
                s = next_level(s);
                p.x /= 2; p.y /= 2; r.left /= 2; r.top /= 2; r.right = (r.right + 1) / 2; r.bottom = (r.bottom + 1) / 2;
            }
        }
        IDirectDrawSurface7_Release(dst); IDirectDrawSurface7_Release(src);
    }
    /* not top levels, cube-map faces, foreign pointers */
    IDirectDrawSurface7 *a = mktex(dd, DDSCAPS_TEXTURE | DDSCAPS_COMPLEX | DDSCAPS_MIPMAP, 16, 16, 0, 32), *b = mktex(dd, DDSCAPS_TEXTURE, 16, 16, 0, 32);
    if (a && b) {
        IDirectDrawSurface7 *l1 = NULL;
        DDSCAPS2 sub = { 0, DDSCAPS2_MIPMAPSUBLEVEL };
        hr_is(IDirectDrawSurface7_GetAttachedSurface(a, &sub, &l1), DD_OK);
        if (l1) { hr_is(IDirect3DDevice7_Load(dev, b, NULL, l1, NULL, 0), DDERR_INVALIDPARAMS); IDirectDrawSurface7_Release(l1); }
        hr_is(IDirect3DDevice7_Load(dev, b, NULL, a, NULL, DDSCAPS2_CUBEMAP_ALLFACES), DDERR_INVALIDPARAMS);
        hr_is(IDirect3DDevice7_Load(dev, b, NULL, (IDirectDrawSurface7 *)dd, NULL, 0), DDERR_INVALIDPARAMS);
        hr_is(IDirect3DDevice7_Load(dev, b, NULL, a, NULL, 0), D3D_OK);   /* a's top level is 16x16 */
        /* colour keys (test_ck_operation): the source's is copied; none in the source deletes the destination's */
        DDCOLORKEY ck = { 0xdeadbeef, 0xdeadbeef };
        hr_is(IDirectDrawSurface7_GetColorKey(b, DDCKEY_SRCBLT, &ck), DDERR_NOCOLORKEY);
        ck.dwColorSpaceLowValue = ck.dwColorSpaceHighValue = 0xff00;
        hr_is(IDirectDrawSurface7_SetColorKey(a, DDCKEY_SRCBLT, &ck), DD_OK);
        ck.dwColorSpaceLowValue = ck.dwColorSpaceHighValue = 0xff;
        hr_is(IDirectDrawSurface7_SetColorKey(b, DDCKEY_SRCBLT, &ck), DD_OK);
        hr_is(IDirect3DDevice7_Load(dev, b, NULL, a, NULL, 0), D3D_OK);
        hr_is(IDirectDrawSurface7_GetColorKey(b, DDCKEY_SRCBLT, &ck), DD_OK);
        ok(ck.dwColorSpaceLowValue == 0xff00 && ck.dwColorSpaceHighValue == 0xff00, "loaded key %#lx-%#lx", ck.dwColorSpaceLowValue, ck.dwColorSpaceHighValue);
        hr_is(IDirectDrawSurface7_SetColorKey(a, DDCKEY_SRCBLT, NULL), DD_OK);
        hr_is(IDirect3DDevice7_Load(dev, b, NULL, a, NULL, 0), D3D_OK);
        hr_is(IDirectDrawSurface7_GetColorKey(b, DDCKEY_SRCBLT, &ck), DDERR_NOCOLORKEY);
    }
    if (a) IDirectDrawSurface7_Release(a);
    if (b) IDirectDrawSurface7_Release(b);
    /* palettes: a destination without one stays without; one with a palette gets the source's colours */
    a = mktex(dd, DDSCAPS_TEXTURE, 16, 16, 0, 8); b = mktex(dd, DDSCAPS_TEXTURE, 16, 16, 0, 8);
    PALETTEENTRY e[256] = { 0 };
    IDirectDrawPalette *ps = NULL, *pd = NULL, *got = NULL;
    e[0].peBlue = 1; hr_is(IDirectDraw7_CreatePalette(dd, DDPCAPS_8BIT | DDPCAPS_ALLOW256, e, &ps, NULL), DD_OK);
    e[0].peBlue = 3; hr_is(IDirectDraw7_CreatePalette(dd, DDPCAPS_8BIT | DDPCAPS_ALLOW256, e, &pd, NULL), DD_OK);
    if (a && b && ps && pd) {
        hr_is(IDirectDrawSurface7_SetPalette(a, ps), DD_OK);
        hr_is(IDirect3DDevice7_Load(dev, b, NULL, a, NULL, 0), D3D_OK);
        hr_is(IDirectDrawSurface7_GetPalette(b, &got), DDERR_NOPALETTEATTACHED);
        hr_is(IDirectDrawSurface7_SetPalette(b, pd), DD_OK);
        hr_is(IDirect3DDevice7_Load(dev, b, NULL, a, NULL, 0), D3D_OK);
        hr_is(IDirectDrawSurface7_GetPalette(b, &got), DD_OK);
        ok(got == pd, "dst palette %p, want its own %p", (void *)got, (void *)pd);
        memset(e, 0, sizeof e);
        if (got) { hr_is(IDirectDrawPalette_GetEntries(got, 0, 0, 256, e), DD_OK); IDirectDrawPalette_Release(got); }
        ok(e[0].peBlue == 1, "dst palette colour %u, want the source's 1", e[0].peBlue);
        /* a 32-bit source into an 8-bit destination: different formats */
        IDirectDrawSurface7 *c = mktex(dd, DDSCAPS_TEXTURE, 16, 16, 0, 32);
        if (c) { hr_is(IDirect3DDevice7_Load(dev, b, NULL, c, NULL, 0), DDERR_INVALIDPARAMS); IDirectDrawSurface7_Release(c); }
    }
    if (ps) IDirectDrawPalette_Release(ps);
    if (pd) IDirectDrawPalette_Release(pd);
    if (a) IDirectDrawSurface7_Release(a);
    if (b) IDirectDrawSurface7_Release(b);
}
/* IDirect3DTexture2::Load (d3d.c, ddraw2.c): every level of a same-size texture; a source palette needs one in the
 * destination; the source colour key is copied, the destination keeps its own when the source has none */
static void test_texture_load(IDirectDraw7 *dd)
{
    IDirectDrawSurface7 *a = mktex(dd, DDSCAPS_TEXTURE | DDSCAPS_COMPLEX | DDSCAPS_MIPMAP, 16, 16, 0, 32);
    IDirectDrawSurface7 *b = mktex(dd, DDSCAPS_TEXTURE | DDSCAPS_COMPLEX | DDSCAPS_MIPMAP, 16, 16, 0, 32);
    IDirect3DTexture2 *ta = NULL, *tb = NULL;
    if (!a || !b) goto done;
    hr_is(IDirectDrawSurface7_QueryInterface(a, &IID_IDirect3DTexture2, (void **)&ta), E_NOINTERFACE);   /* not for the program */
    ok(ta == NULL, "texture out not cleared");
    hr_is(wrap_qi((IUnknown *)a, &IID_IDirect3DTexture2, (void **)&ta), S_OK);
    hr_is(wrap_qi((IUnknown *)b, &IID_IDirect3DTexture2, (void **)&tb), S_OK);
    if (!ta || !tb) goto done;
    IDirectDrawSurface7 *back = NULL;
    hr_is(IDirect3DTexture2_QueryInterface(ta, &IID_IDirectDrawSurface7, (void **)&back), S_OK);
    ok(back == a, "texture's surface %p, want %p", (void *)back, (void *)a);
    if (back) IDirectDrawSurface7_Release(back);
    ok(refs((IUnknown *)a) == 2, "texture refs count on the surface: %lu", refs((IUnknown *)a));
    pattern(a, 0); pattern(b, 1);
    hr_is(IDirect3DTexture2_Load(ta, ta), D3D_OK);
    hr_is(IDirect3DTexture2_Load(tb, ta), D3D_OK);
    RECT r = { 0, 0, 16, 16 }; POINT p = { 0, 0 };
    IDirectDrawSurface7 *s = b;
    IDirectDrawSurface7_AddRef(s);
    for (DWORD k = 0; s; k++) {
        unsigned diff = loaded_diff(s, k, &r, &p);
        ok(!diff, "texture Load level %lu: %u pixels differ", k, diff);
        s = next_level(s);
        r.right = (r.right + 1) / 2; r.bottom = (r.bottom + 1) / 2;
    }
    DDCOLORKEY ck = { 0xff, 0xff };
    hr_is(IDirectDrawSurface7_SetColorKey(b, DDCKEY_SRCBLT, &ck), DD_OK);
    hr_is(IDirect3DTexture2_Load(tb, ta), D3D_OK);
    hr_is(IDirectDrawSurface7_GetColorKey(b, DDCKEY_SRCBLT, &ck), DD_OK);   /* kept: unlike IDirect3DDevice7::Load */
    ok(ck.dwColorSpaceLowValue == 0xff, "dst key %#lx", ck.dwColorSpaceLowValue);
    ck.dwColorSpaceLowValue = ck.dwColorSpaceHighValue = 0xff00;
    hr_is(IDirectDrawSurface7_SetColorKey(a, DDCKEY_SRCBLT, &ck), DD_OK);
    hr_is(IDirect3DTexture2_Load(tb, ta), D3D_OK);
    hr_is(IDirectDrawSurface7_GetColorKey(b, DDCKEY_SRCBLT, &ck), DD_OK);
    ok(ck.dwColorSpaceLowValue == 0xff00, "loaded key %#lx", ck.dwColorSpaceLowValue);
done:
    if (ta) IDirect3DTexture2_Release(ta);
    if (tb) IDirect3DTexture2_Release(tb);
    if (a) IDirectDrawSurface7_Release(a);
    if (b) IDirectDrawSurface7_Release(b);
    /* IDirect3DTexture (version 1) on 8-bit textures: a source palette needs one in the destination */
    a = mktex(dd, DDSCAPS_TEXTURE, 16, 16, 0, 8); b = mktex(dd, DDSCAPS_TEXTURE, 16, 16, 0, 8);
    IDirect3DTexture *t1a = NULL, *t1b = NULL;
    PALETTEENTRY e[256] = { 0 };
    IDirectDrawPalette *ps = NULL, *pd = NULL, *got = NULL;
    if (a && b) {
        hr_is(wrap_qi((IUnknown *)a, &IID_IDirect3DTexture, (void **)&t1a), S_OK);
        hr_is(wrap_qi((IUnknown *)b, &IID_IDirect3DTexture, (void **)&t1b), S_OK);
    }
    if (t1a && t1b) {
        hr_is(IDirect3DTexture_Load(t1b, t1a), D3D_OK);
        for (int i = 0; i < 256; i++) e[i].peRed = (BYTE)i;
        hr_is(IDirectDraw7_CreatePalette(dd, DDPCAPS_8BIT | DDPCAPS_ALLOW256, e, &ps, NULL), DD_OK);
        for (int i = 0; i < 256; i++) e[i].peRed = (BYTE)(255 - i);
        hr_is(IDirectDraw7_CreatePalette(dd, DDPCAPS_8BIT | DDPCAPS_ALLOW256, e, &pd, NULL), DD_OK);
        hr_is(IDirectDrawSurface7_SetPalette(a, ps), DD_OK);
        hr_is(IDirect3DTexture_Load(t1b, t1a), DDERR_NOPALETTEATTACHED);
        hr_is(IDirectDrawSurface7_SetPalette(a, NULL), DD_OK);
        hr_is(IDirectDrawSurface7_SetPalette(b, pd), DD_OK);
        hr_is(IDirect3DTexture_Load(t1b, t1a), D3D_OK);   /* no source palette: the destination's stays as it was */
        hr_is(IDirectDrawSurface7_GetPalette(b, &got), DD_OK);
        if (got) { hr_is(IDirectDrawPalette_GetEntries(got, 0, 0, 256, e), DD_OK); IDirectDrawPalette_Release(got); }
        ok(e[1].peRed == 254, "dst palette changed without a source palette: %u", e[1].peRed);
        hr_is(IDirectDrawSurface7_SetPalette(a, ps), DD_OK);
        hr_is(IDirect3DTexture_Load(t1b, t1a), D3D_OK);
        hr_is(IDirectDrawSurface7_GetPalette(b, &got), DD_OK);
        if (got) { hr_is(IDirectDrawPalette_GetEntries(got, 0, 0, 256, e), DD_OK); IDirectDrawPalette_Release(got); }
        ok(e[1].peRed == 1, "dst palette after Load: %u, want the source's", e[1].peRed);
    }
    if (t1a) IDirect3DTexture_Release(t1a);
    if (t1b) IDirect3DTexture_Release(t1b);
    if (ps) IDirectDrawPalette_Release(ps);
    if (pd) IDirectDrawPalette_Release(pd);
    if (a) IDirectDrawSurface7_Release(a);
    if (b) IDirectDrawSurface7_Release(b);
}
/* another native ddraw.dll wrapper (not d7vk: no ProductName "DXVK"): no shells, as for the program (review 150 F3) */
static int test_other_wrapper(void)
{
    wrap_qi = (wrapqi_fn)GetProcAddress(GetModuleHandleA("ddraw.dll"), "WrapQI");
    ok(wrap_qi != NULL, "ddraw.dll is not ddwrap_other (run from ddwrap_other/)");
    IDirectDraw7 *dd = NULL;
    hr_is(DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL), DD_OK);
    if (wrap_qi && dd) {
        IUnknown *u = (IUnknown *)0x1;
        hr_is(wrap_qi((IUnknown *)dd, &IID_IDirect3D7, (void **)&u), E_NOINTERFACE);
        ok(u == NULL, "out not cleared");
        IDirectDraw4 *dd4 = NULL;
        hr_is(IDirectDraw7_QueryInterface(dd, &IID_IDirectDraw4, (void **)&dd4), S_OK);
        if (dd4) { hr_is(wrap_qi((IUnknown *)dd4, &IID_IDirect3D3, (void **)&u), E_NOINTERFACE); IDirectDraw4_Release(dd4); }
        hr_is(IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL), DD_OK);
        IDirectDrawSurface7 *t = mktex(dd, DDSCAPS_TEXTURE, 16, 16, 0, 32);
        if (t) { hr_is(wrap_qi((IUnknown *)t, &IID_IDirect3DTexture2, (void **)&u), E_NOINTERFACE); IDirectDrawSurface7_Release(t); }
    }
    if (dd) IDirectDraw7_Release(dd);
    if (failures) { printf("%d failures\n", failures); return 1; }
    printf("DDRAW OTHER WRAPPER OK\n");
    return 0;
}
static int test_shells(void)
{
    wrap_qi = (wrapqi_fn)GetProcAddress(GetModuleHandleA("ddraw.dll"), "WrapQI");
    ok(wrap_qi != NULL, "ddraw.dll is not ddwrap (run from ddwrap/)");
    IDirectDraw7 *dd = NULL;
    hr_is(DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL), DD_OK);
    if (!wrap_qi || !dd) goto out;
    HWND w = make_window(WS_OVERLAPPEDWINDOW, 320, 240);
    hr_is(IDirectDraw7_SetCooperativeLevel(dd, w, DDSCL_NORMAL), DD_OK);
    IDirect3D7 *d3d = (IDirect3D7 *)0x1;
    hr_is(IDirectDraw7_QueryInterface(dd, &IID_IDirect3D7, (void **)&d3d), E_NOINTERFACE);   /* the program itself */
    ok(d3d == NULL, "out not cleared");
    hr_is(wrap_qi((IUnknown *)dd, &IID_IDirect3D7, (void **)&d3d), S_OK);
    IDirect3D3 *d3d3 = NULL;
    IDirectDraw4 *dd4 = NULL;
    hr_is(IDirectDraw7_QueryInterface(dd, &IID_IDirectDraw4, (void **)&dd4), S_OK);
    if (dd4) { hr_is(wrap_qi((IUnknown *)dd4, &IID_IDirect3D3, (void **)&d3d3), S_OK); IDirectDraw4_Release(dd4); }
    if (d3d3) { hr_is(IDirect3D3_EvictManagedTextures(d3d3), D3D_OK); IDirect3D3_Release(d3d3); }
    if (d3d) {
        ULONG base = refs((IUnknown *)dd);
        IDirectDraw7 *back = NULL;
        hr_is(IDirect3D7_QueryInterface(d3d, &IID_IDirectDraw7, (void **)&back), S_OK);
        ok(back == dd, "IDirect3D7's IDirectDraw7 %p, want %p", (void *)back, (void *)dd);
        if (back) IDirectDraw7_Release(back);
        hr_is(IDirect3D7_EvictManagedTextures(d3d), D3D_OK);
        IDirectDrawSurface7 *rt = mk7(dd, 0, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE | DDSCAPS_SYSTEMMEMORY, 64, 64, 0, DD_OK);
        IDirectDrawSurface7 *plain = mk7(dd, 0, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 64, 64, 0, DD_OK);
        base = refs((IUnknown *)dd);   /* IDirectDraw7 surfaces hold the DirectDraw object (Wine ddraw refcount.c) */
        IDirect3DDevice7 *dev = (IDirect3DDevice7 *)0x1;
        hr_is(IDirect3D7_CreateDevice(d3d, &IID_IDirect3DHALDevice, rt, NULL), DDERR_INVALIDPARAMS);
        hr_is(IDirect3D7_CreateDevice(d3d, &IID_IDirect3D7, rt, &dev), DDERR_INVALIDPARAMS);   /* not a device type */
        ok(dev == NULL, "device out not cleared");
        hr_is(IDirect3D7_CreateDevice(d3d, &IID_IDirect3DHALDevice, NULL, &dev), DDERR_INVALIDPARAMS);
        hr_is(IDirect3D7_CreateDevice(d3d, &IID_IDirect3DHALDevice, plain, &dev), DDERR_INVALIDCAPS);   /* no DDSCAPS_3DDEVICE */
        hr_is(IDirect3D7_CreateDevice(d3d, &IID_IDirect3DTnLHalDevice, rt, &dev), D3D_OK);
        if (dev && dev != (IDirect3DDevice7 *)0x1) {
            ok(refs((IUnknown *)dd) == base + 1, "the device holds the DirectDraw object: %lu, want %lu", refs((IUnknown *)dd), base + 1);
            IDirect3D7 *d2 = NULL; IDirectDrawSurface7 *t = NULL;
            hr_is(IDirect3DDevice7_GetDirect3D(dev, &d2), D3D_OK);
            ok(d2 == d3d, "device's IDirect3D7 %p, want %p", (void *)d2, (void *)d3d);
            if (d2) IDirect3D7_Release(d2);
            ULONG rt_refs = refs((IUnknown *)rt);
            hr_is(IDirect3DDevice7_GetRenderTarget(dev, &t), D3D_OK);
            ok(t == rt, "render target %p, want %p", (void *)t, (void *)rt);
            ok(refs((IUnknown *)rt) == rt_refs + 1, "GetRenderTarget v7 refcount %lu, want %lu", refs((IUnknown *)rt), rt_refs + 1);
            if (t) ok(IDirectDrawSurface7_Release(t) == rt_refs, "Release render target restores v7 refcount");
            hr_is(IDirect3DDevice7_BeginScene(dev), DDERR_UNSUPPORTED);   /* d7vk draws itself */
            test_device_load(dd, dev);
            ok(IDirect3DDevice7_Release(dev) == 0, "device refs left");
            ok(refs((IUnknown *)dd) == base, "DirectDraw refs after the device: %lu, want %lu", refs((IUnknown *)dd), base);
        }
        test_texture_load(dd);
        if (rt) IDirectDrawSurface7_Release(rt);
        if (plain) IDirectDrawSurface7_Release(plain);
        IDirect3D7_Release(d3d);
    }
    IDirectDraw7_Release(dd);
    DestroyWindow(w);
out:
    if (failures) { printf("%d failures\n", failures); return 1; }
    printf("DDRAW SHELLS OK\n");
    return 0;
}

/* ------------------------------------------------------------------ draw (tests/d7vk.sh, review 150's probe)
 * A real Direct3D 7 frame through d7vk: an offscreen 3D render target with a z-buffer of <z> bits attached, Clear to
 * blue, a red triangle at z 0.5, then a green one at z 0.9 that the z-test rejects, read back with Lock; presented
 * with a Blt to the primary. Without d7vk (no Vulkan device: the builtin) it says so and checks nothing. */
static DWORD draw_z;
static HRESULT CALLBACK draw_zfmt(DDPIXELFORMAT *pf, void *ctx)
{
    if (pf->dwZBufferBitDepth == draw_z && !((DDPIXELFORMAT *)ctx)->dwSize) *(DDPIXELFORMAT *)ctx = *pf;
    return D3DENUMRET_OK;
}
static DWORD draw_px(IDirectDrawSurface7 *s, int x, int y)
{
    DDSURFACEDESC2 d = { sizeof d };
    DWORD v = 0xDEADBEEF;
    if (IDirectDrawSurface7_Lock(s, NULL, &d, DDLOCK_WAIT | DDLOCK_READONLY, NULL)) return v;
    if (d.ddpfPixelFormat.dwRGBBitCount == 32) v = *(DWORD *)((BYTE *)d.lpSurface + y * d.lPitch + x * 4);
    IDirectDrawSurface7_Unlock(s, NULL);
    return v;
}
static int test_draw(DWORD z)
{
    char path[MAX_PATH] = "";
    GetModuleFileNameA(GetModuleHandleA("ddraw.dll"), path, sizeof path);
    for (char *c = path; *c; c++) *c = (char)tolower((unsigned char)*c);
    if (!strstr(path, "d7vk")) { printf("ddraw.dll is %s, not d7vk\nDDRAW DRAW NO D7VK\n", path); return 0; }
    draw_z = z;
    IDirectDraw7 *dd = NULL;
    hr_is(DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL), DD_OK);
    if (!dd) return 1;
    HWND w = make_window(WS_OVERLAPPEDWINDOW, 256, 256);
    /* as a game (and the review's probe): the window's first messages are handled before Direct3D presents to it.
     * Without this the device creation sometimes stalled after vkCreateWin32SurfaceKHR (open, review 150) */
    for (int i = 0; i < 20; i++) { pump(); Sleep(10); }
    hr_is(IDirectDraw7_SetCooperativeLevel(dd, w, DDSCL_NORMAL), DD_OK);
    DDSURFACEDESC2 sd = { sizeof sd };
    sd.dwFlags = DDSD_CAPS; sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
    IDirectDrawSurface7 *prim = NULL, *rt = NULL, *zs = NULL;
    hr_is(IDirectDraw7_CreateSurface(dd, &sd, &prim, NULL), DD_OK);
    IDirectDrawClipper *clip = NULL;
    hr_is(IDirectDraw7_CreateClipper(dd, 0, &clip, NULL), DD_OK);
    if (clip && prim) { IDirectDrawClipper_SetHWnd(clip, 0, w); IDirectDrawSurface7_SetClipper(prim, clip); }
    rt = mk7(dd, 0, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE | DDSCAPS_VIDEOMEMORY, 128, 128, 0, DD_OK);
    IDirect3D7 *d3d = NULL;
    hr_is(IDirectDraw7_QueryInterface(dd, &IID_IDirect3D7, (void **)&d3d), S_OK);
    IDirect3DDevice7 *dev = NULL;
    if (rt && d3d) {
        DDPIXELFORMAT zpf = { 0 };
        hr_is(IDirect3D7_EnumZBufferFormats(d3d, &IID_IDirect3DHALDevice, draw_zfmt, &zpf), D3D_OK);
        ok(zpf.dwSize != 0, "no %lu-bit z format enumerated", z);
        if (zpf.dwSize) {
            memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd; sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
            sd.dwWidth = sd.dwHeight = 128; sd.ddsCaps.dwCaps = DDSCAPS_ZBUFFER | DDSCAPS_VIDEOMEMORY; sd.ddpfPixelFormat = zpf;
            hr_is(IDirectDraw7_CreateSurface(dd, &sd, &zs, NULL), DD_OK);
            if (zs) hr_is(IDirectDrawSurface7_AddAttachedSurface(rt, zs), DD_OK);
        }
        hr_is(IDirect3D7_CreateDevice(d3d, &IID_IDirect3DHALDevice, rt, &dev), D3D_OK);
    }
    if (dev && zs) {
        D3DVIEWPORT7 vp = { 0, 0, 128, 128, 0.0f, 1.0f };
        hr_is(IDirect3DDevice7_SetViewport(dev, &vp), D3D_OK);
        hr_is(IDirect3DDevice7_Clear(dev, 0, NULL, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER, 0xFF0000FF, 1.0f, 0), D3D_OK);
        IDirect3DDevice7_SetRenderState(dev, D3DRENDERSTATE_LIGHTING, FALSE);
        IDirect3DDevice7_SetRenderState(dev, D3DRENDERSTATE_CULLMODE, D3DCULL_NONE);
        IDirect3DDevice7_SetRenderState(dev, D3DRENDERSTATE_ZENABLE, D3DZB_TRUE);
        struct { float x, y, z, rhw; DWORD c; } red[3] = { { 64, 8, 0.5f, 1, 0xFFFF0000 }, { 120, 120, 0.5f, 1, 0xFFFF0000 }, { 8, 120, 0.5f, 1, 0xFFFF0000 } },
            green[3] = { { 64, 8, 0.9f, 1, 0xFF00FF00 }, { 120, 120, 0.9f, 1, 0xFF00FF00 }, { 8, 120, 0.9f, 1, 0xFF00FF00 } };
        hr_is(IDirect3DDevice7_BeginScene(dev), D3D_OK);
        hr_is(IDirect3DDevice7_DrawPrimitive(dev, D3DPT_TRIANGLELIST, D3DFVF_XYZRHW | D3DFVF_DIFFUSE, red, 3, 0), D3D_OK);
        hr_is(IDirect3DDevice7_DrawPrimitive(dev, D3DPT_TRIANGLELIST, D3DFVF_XYZRHW | D3DFVF_DIFFUSE, green, 3, 0), D3D_OK);
        hr_is(IDirect3DDevice7_EndScene(dev), D3D_OK);
        DWORD c = draw_px(rt, 64, 90), k = draw_px(rt, 2, 2);
        ok((c & 0xFFFFFF) == 0xFF0000, "z%lu: triangle pixel %#lx, want red (the z-test rejects green)", z, c);
        ok((k & 0xFFFFFF) == 0x0000FF, "z%lu: cleared pixel %#lx, want blue", z, k);
        if (prim) {
            RECT r = { 0, 0, 128, 128 }; POINT o = { 0, 0 };
            ClientToScreen(w, &o); OffsetRect(&r, o.x, o.y);
            hr_is(IDirectDrawSurface7_Blt(prim, &r, rt, NULL, DDBLT_WAIT, NULL), DD_OK);
        }
    }
    if (dev) IDirect3DDevice7_Release(dev);
    if (zs) IDirectDrawSurface7_Release(zs);
    if (d3d) IDirect3D7_Release(d3d);
    if (rt) IDirectDrawSurface7_Release(rt);
    if (clip) IDirectDrawClipper_Release(clip);
    if (prim) IDirectDrawSurface7_Release(prim);
    IDirectDraw7_Release(dd);
    DestroyWindow(w);
    if (failures) { printf("%d failures\n", failures); return 1; }
    printf("DDRAW DRAW OK\n");
    return 0;
}

/* Conformance crash regressions: dsurface (no DDSD_CAPS), ddraw7 (pf.dwSize==0 & range color keys),
 * ddraw2/ddraw4 (v1/v2/v4 mipmap sublevel SetPalette/SetColorKey), ddraw1 (standalone FRONT/BACKBUFFER
 * & manual flip chains), palette 0/255 clamping without DDPCAPS_ALLOW256. */
static void test_conformance_regressions(void)
{
    IDirectDraw *dd = NULL;
    IDirectDraw2 *dd2 = NULL;
    IDirectDraw4 *dd4 = NULL;
    IDirectDraw7 *dd7 = NULL;
    HWND w = make_window(WS_OVERLAPPEDWINDOW, 160, 120);
    hr_is(DirectDrawCreate(NULL, &dd, NULL), DD_OK);
    if (!dd) { DestroyWindow(w); return; }
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirectDraw2, (void **)&dd2), S_OK);
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirectDraw4, (void **)&dd4), S_OK);
    hr_is(IDirectDraw_QueryInterface(dd, &IID_IDirectDraw7, (void **)&dd7), S_OK);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_NORMAL), DD_OK);

    /* 1. dsurface: CreateSurface reads ddsCaps even when DDSD_CAPS is unset */
    DDSURFACEDESC sd;
    IDirectDrawSurface *s = NULL;
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &s, NULL), DD_OK);
    if (s) {
        DDSURFACEDESC got = { sizeof got };
        hr_is(IDirectDrawSurface_GetSurfaceDesc(s, &got), DD_OK);
        ok((got.dwFlags & DDSD_CAPS) && (got.ddsCaps.dwCaps & DDSCAPS_PRIMARYSURFACE), "no-DDSD_CAPS primary");
        IDirectDrawSurface_Release(s);
    }
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_WIDTH | DDSD_HEIGHT; sd.dwWidth = 32; sd.dwHeight = 32;
    sd.ddsCaps.dwCaps = DDSCAPS_VIDEOMEMORY | DDSCAPS_SYSTEMMEMORY;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &s, NULL), DDERR_INVALIDCAPS);

    /* 2. ddraw7: ddpfPixelFormat.dwSize == 0 allowed + range color keys return DDERR_NOCOLORKEYHW */
    DDSURFACEDESC2 sd2;
    IDirectDrawSurface7 *s7 = NULL;
    memset(&sd2, 0, sizeof sd2); sd2.dwSize = sizeof sd2;
    sd2.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT | DDSD_CKSRCBLT;
    sd2.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN;
    sd2.dwWidth = 4; sd2.dwHeight = 4;
    sd2.ddpfPixelFormat.dwFlags = DDPF_RGB;
    sd2.ddpfPixelFormat.dwRGBBitCount = 32;
    sd2.ddpfPixelFormat.dwRBitMask = 0x00ff0000;
    sd2.ddpfPixelFormat.dwGBitMask = 0x0000ff00;
    sd2.ddpfPixelFormat.dwBBitMask = 0x000000ff;
    sd2.ddckCKSrcBlt.dwColorSpaceLowValue = 0; sd2.ddckCKSrcBlt.dwColorSpaceHighValue = 1;
    hr_is(IDirectDraw7_CreateSurface(dd7, &sd2, &s7, NULL), DDERR_NOCOLORKEYHW);
    sd2.ddckCKSrcBlt.dwColorSpaceLowValue = 0; sd2.ddckCKSrcBlt.dwColorSpaceHighValue = 0;
    hr_is(IDirectDraw7_CreateSurface(dd7, &sd2, &s7, NULL), DD_OK);
    if (s7) {
        DDCOLORKEY ck = { 0, 1 }, got = { 0, 0 };
        hr_is(IDirectDrawSurface7_SetColorKey(s7, DDCKEY_SRCBLT, &ck), DD_OK);
        hr_is(IDirectDrawSurface7_GetColorKey(s7, DDCKEY_SRCBLT, &got), DD_OK);
        ok(got.dwColorSpaceLowValue == 0 && got.dwColorSpaceHighValue == 0, "collapsed ckey %#lx-%#lx", got.dwColorSpaceLowValue, got.dwColorSpaceHighValue);
        hr_is(IDirectDrawSurface7_SetColorKey(s7, DDCKEY_SRCBLT | DDCKEY_COLORSPACE, &ck), DDERR_NOCOLORKEYHW);
        IDirectDrawSurface7_Release(s7);
    }

    /* 3. ddraw2/ddraw4: mipmap sublevel SetPalette/SetColorKey succeeds on v2/v4, fails on v7 */
    PALETTEENTRY pe[256];
    for (int i = 0; i < 256; i++) { pe[i].peRed = 255; pe[i].peGreen = 0; pe[i].peBlue = 0; pe[i].peFlags = 0; }
    IDirectDrawPalette *pal_clamp = NULL, *pal_mip = NULL;
    hr_is(IDirectDraw_CreatePalette(dd, DDPCAPS_8BIT, pe, &pal_clamp, NULL), DD_OK);
    if (pal_clamp) {
        PALETTEENTRY out[256];
        hr_is(IDirectDrawPalette_GetEntries(pal_clamp, 0, 0, 256, out), DD_OK);
        ok(out[0].peRed == 0 && out[0].peGreen == 0 && out[0].peBlue == 0, "palette[0] clamped");
        ok(out[255].peRed == 255 && out[255].peGreen == 255 && out[255].peBlue == 255, "palette[255] clamped");
        IDirectDrawPalette_Release(pal_clamp);
    }
    pe[1].peRed = 0xff; pe[1].peGreen = 0x80; pe[1].peBlue = 0;
    hr_is(IDirectDraw2_CreatePalette(dd2, DDPCAPS_8BIT | DDPCAPS_ALLOW256, pe, &pal_mip, NULL), DD_OK);
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_COMPLEX | DDSCAPS_MIPMAP;
    sd.dwWidth = 16; sd.dwHeight = 16;
    sd.ddpfPixelFormat.dwSize = sizeof sd.ddpfPixelFormat;
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
    sd.ddpfPixelFormat.dwRGBBitCount = 8;
    IDirectDrawSurface *mtop1 = NULL;
    hr_is(IDirectDraw2_CreateSurface(dd2, &sd, &mtop1, NULL), DD_OK);
    if (mtop1 && pal_mip) {
        IDirectDrawSurface2 *mtop2 = NULL, *msub2 = NULL;
        hr_is(IDirectDrawSurface_QueryInterface(mtop1, &IID_IDirectDrawSurface2, (void **)&mtop2), S_OK);
        DDSCAPS mc = { DDSCAPS_TEXTURE | DDSCAPS_MIPMAP };
        if (mtop2) {
            hr_is(IDirectDrawSurface2_GetAttachedSurface(mtop2, &mc, &msub2), DD_OK);
            if (msub2) {
                IDirectDrawPalette *gotp = NULL;
                hr_is(IDirectDrawSurface2_SetPalette(msub2, pal_mip), DD_OK);
                hr_is(IDirectDrawSurface2_GetPalette(msub2, &gotp), DD_OK);
                ok(gotp == pal_mip, "v2 mipmap sublevel palette");
                if (gotp) IDirectDrawPalette_Release(gotp);
                DDCOLORKEY ck = { 1, 1 };
                hr_is(IDirectDrawSurface2_SetColorKey(msub2, DDCKEY_SRCBLT, &ck), DD_OK);
                IDirectDrawSurface2_Release(msub2);
            }
            IDirectDrawSurface2_Release(mtop2);
        }
        IDirectDrawSurface_Release(mtop1);
    }
    if (pal_mip) IDirectDrawPalette_Release(pal_mip);

    /* 4. ddraw1: standalone BACKBUFFER/FRONTBUFFER (v1 ok, v2/v4/v7 DDERR_INVALIDCAPS) + manual flip chain */
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT; sd.dwWidth = 32; sd.dwHeight = 32;
    sd.ddsCaps.dwCaps = DDSCAPS_BACKBUFFER;
    IDirectDrawSurface *bb1 = NULL;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &bb1, NULL), DD_OK);
    if (bb1) {
        DDSURFACEDESC got = { sizeof got };
        hr_is(IDirectDrawSurface_GetSurfaceDesc(bb1, &got), DD_OK);
        ok((got.ddsCaps.dwCaps & DDSCAPS_BACKBUFFER) && !(got.ddsCaps.dwCaps & DDSCAPS_OFFSCREENPLAIN), "v1 standalone backbuffer caps %#lx", got.ddsCaps.dwCaps);
        IDirectDrawSurface_Release(bb1);
    }
    hr_is(IDirectDraw2_CreateSurface(dd2, &sd, &bb1, NULL), DDERR_INVALIDCAPS);
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN), DD_OK);
    memset(&sd, 0, sizeof sd); sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS; sd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_FRONTBUFFER;
    IDirectDrawSurface *front = NULL, *back = NULL;
    hr_is(IDirectDraw_CreateSurface(dd, &sd, &front, NULL), DD_OK);
    if (front) {
        DDSURFACEDESC fdesc = { sizeof fdesc };
        hr_is(IDirectDrawSurface_GetSurfaceDesc(front, &fdesc), DD_OK);
        fdesc.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
        fdesc.ddsCaps.dwCaps = DDSCAPS_BACKBUFFER | DDSCAPS_3DDEVICE;
        hr_is(IDirectDraw_CreateSurface(dd, &fdesc, &back, NULL), DD_OK);
        if (back) {
            hr_is(IDirectDrawSurface_Flip(front, NULL, DDFLIP_WAIT), DDERR_NOTFLIPPABLE);
            hr_is(IDirectDrawSurface_AddAttachedSurface(back, front), DD_OK);
            hr_is(IDirectDrawSurface_Flip(front, NULL, DDFLIP_NOVSYNC), DD_OK);
            hr_is(IDirectDrawSurface_Flip(back, NULL, DDFLIP_NOVSYNC), DDERR_NOTFLIPPABLE);
            hr_is(IDirectDrawSurface_DeleteAttachedSurface(front, 0, back), DDERR_CANNOTDETACHSURFACE);
            hr_is(IDirectDrawSurface_DeleteAttachedSurface(back, 0, front), DD_OK);
            /* Win11 26100 parity: DeleteAttachedSurface clears both DDSCAPS_FRONTBUFFER and DDSCAPS_FLIP */
            DDSURFACEDESC post = { sizeof post };
            hr_is(IDirectDrawSurface_GetSurfaceDesc(front, &post), DD_OK);
            ok(!(post.ddsCaps.dwCaps & (DDSCAPS_FRONTBUFFER | DDSCAPS_FLIP)),
               "standalone frontbuffer caps after detach %#lx", post.ddsCaps.dwCaps);
            /* 3-surface manual flip chain: back1 -> front -> back2; detaching front from back1 splices back1 -> back2 */
            IDirectDrawSurface *back2 = NULL;
            hr_is(IDirectDraw_CreateSurface(dd, &fdesc, &back2, NULL), DD_OK);
            if (back2) {
                hr_is(IDirectDrawSurface_AddAttachedSurface(back, front), DD_OK);
                hr_is(IDirectDrawSurface_AddAttachedSurface(front, back2), DD_OK);
                hr_is(IDirectDrawSurface_Flip(front, back, DDFLIP_NOVSYNC), DD_OK);
                hr_is(IDirectDrawSurface_Flip(front, back2, DDFLIP_NOVSYNC), DD_OK);
                hr_is(IDirectDrawSurface_DeleteAttachedSurface(back, 0, front), DD_OK);
                IDirectDrawSurface_Release(front);
                front = NULL;
                /* back2 stays spliced to back until back is released; releasing back clears DDSCAPS_FLIP on back2 */
                IDirectDrawSurface_Release(back);
                back = NULL;
                memset(&post, 0, sizeof post); post.dwSize = sizeof post;
                hr_is(IDirectDrawSurface_GetSurfaceDesc(back2, &post), DD_OK);
                ok(!(post.ddsCaps.dwCaps & DDSCAPS_FLIP), "back2 flip cap cleared after spliced parent release %#lx", post.ddsCaps.dwCaps);
                IDirectDrawSurface_Release(back2);
            }
            if (back) IDirectDrawSurface_Release(back);
        }
        if (front) IDirectDrawSurface_Release(front);
    }
    hr_is(IDirectDraw_SetCooperativeLevel(dd, w, DDSCL_NORMAL), DD_OK);

    /* 5. GetSurfaceFromDC (both IDirectDraw7 method and DLL export) must fail after ReleaseDC */
    {
        typedef HRESULT (WINAPI *PFN_GSFDC)(HDC, void **, HDC *);
        HMODULE hdd = GetModuleHandleA("ddraw.dll");
        PFN_GSFDC pGSFDC = hdd ? (PFN_GSFDC)GetProcAddress(hdd, "GetSurfaceFromDC") : NULL;
        DDSURFACEDESC2 dcsd;
        IDirectDrawSurface7 *dcs = NULL;
        memset(&dcsd, 0, sizeof dcsd); dcsd.dwSize = sizeof dcsd;
        dcsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
        dcsd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN;
        dcsd.dwWidth = 16; dcsd.dwHeight = 16;
        hr_is(IDirectDraw7_CreateSurface(dd7, &dcsd, &dcs, NULL), DD_OK);
        if (dcs) {
            HDC sdc = NULL, out_dc = NULL;
            IDirectDrawSurface7 *f7 = NULL;
            void *fexp = NULL;
            hr_is(IDirectDrawSurface7_GetDC(dcs, &sdc), DD_OK);
            ok(sdc != NULL, "GetDC returned HDC");
            if (sdc) {
                hr_is(IDirectDraw7_GetSurfaceFromDC(dd7, sdc, &f7), DD_OK);
                ok(f7 == dcs, "IDirectDraw7::GetSurfaceFromDC active");
                if (f7) IDirectDrawSurface7_Release(f7);
                if (pGSFDC) {
                    IDirectDrawSurface *dcs1 = NULL;
                    IDirectDrawSurface7_QueryInterface(dcs, &IID_IDirectDrawSurface, (void **)&dcs1);
                    hr_is(pGSFDC(sdc, &fexp, &out_dc), DD_OK);
                    ok(fexp == (void *)dcs1 && out_dc != NULL && GetObjectType(out_dc) == OBJ_DC &&
                       GetDeviceCaps(out_dc, TECHNOLOGY) == DT_RASDISPLAY, "export GetSurfaceFromDC active");
                    if (fexp) IDirectDrawSurface_Release((IDirectDrawSurface *)fexp);
                    if (dcs1) IDirectDrawSurface_Release(dcs1);
                }
                hr_is(IDirectDrawSurface7_ReleaseDC(dcs, sdc), DD_OK);
                f7 = (IDirectDrawSurface7 *)(uintptr_t)0x1;
                hr_is(IDirectDraw7_GetSurfaceFromDC(dd7, sdc, &f7), DDERR_NOTFOUND);
                ok(f7 == NULL, "IDirectDraw7::GetSurfaceFromDC after ReleaseDC");
                if (pGSFDC) {
                    fexp = (void *)(uintptr_t)0x1;
                    hr_is(pGSFDC(sdc, &fexp, &out_dc), DDERR_NOTFOUND);
                    ok(fexp == NULL, "export GetSurfaceFromDC after ReleaseDC");
                }
            }
            IDirectDrawSurface7_Release(dcs);
        }
    }
    if (dd7) IDirectDraw7_Release(dd7);
    if (dd4) IDirectDraw4_Release(dd4);
    if (dd2) IDirectDraw2_Release(dd2);
    IDirectDraw_Release(dd);
    DestroyWindow(w);
}

int main(int argc, char **argv)
{
    DWORD hold = argc > 1 ? (DWORD)atoi(argv[1]) : 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "wrap")) return test_shells();
    if (argc > 1 && !strcmp(argv[1], "wrapother")) return test_other_wrapper();
    if (argc > 2 && !strcmp(argv[1], "draw")) return test_draw((DWORD)atoi(argv[2]));
    if (argc > 1 && (!strcmp(argv[1], "d7vk") || !strcmp(argv[1], "builtin"))) return test_which(!strcmp(argv[1], "d7vk"));
    test_create();
    test_fullscreen(hold, argc > 2 && !strcmp(argv[2], "popup"));
    test_modes();
    test_palette_switch();
    test_clipped_blits();
    test_window_thread();
    test_windowed();
    test_ddraw_underscore();
    test_mipmaps();
    test_zbuffers();
    test_com();
    test_conformance_regressions();
    if (failures) { printf("%d failures\n", failures); return 1; }
    printf("DDRAW OK\n");
    return 0;
}
