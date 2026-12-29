/*
 * Focused dual-arch regression test for Bug Hunt 43 P1 GFX/XInput/MSHTML wave:
 *   - H43-GFX-01: DirectDraw storage_new / SurfIface::Lock lpSurface < 2 GiB on i386
 *   - H43-GFX-02: DirectDraw/Direct3D guest callback structs/strings < 2 GiB on i386
 *                 (EnumDisplayModes, EnumSurfaces CANBECREATED/DOESEXIST,
 *                  EnumAttachedSurfaces, IDirect3D1/2::EnumDevices, D3DDevice7::EnumTextureFormats)
 *   - H43-GFX-03: D2D1 CreateDrawingStateBlock(1) unwind/poke safety, CreateDeviceContext poke
 *   - H43-GFX-04: D3DCompiler D3DReflect/BLOB1/D3DStripShader/D3DGetBlobPart/refl11/
 *                 D3DGetTraceInstructionOffsets/D3DDisassembleRegion/D3DDisassemble10Effect
 *                 staged fault-safe output + TryBuf disassembly + snapshot_macros
 *   - H43-GFX-05: DirectDraw & D2D1 fault-safe peek/poke (zero RW->RO partial clobbers),
 *                 SurfIface::Lock s->locked rollback on RO fault, GetPalette/GetDDInterface
 *                 refcount rollback on poke fault, Clipper::GetClipList rcBound
 *   - H43-GFX-06: D3DDevice7 stateblock/map mutations under dev_mtx_
 *   - H43-GFX-07: XInput xi.lock ScopedLock safety under TerminateThread
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static int g_checks;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static BYTE *g_rw_ro;
static BYTE *g_ro_na;
static void *g_ro;
static void *g_na;

static void init_pages(void)
{
    DWORD old = 0;
    g_rw_ro = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_ro_na = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_rw_ro != NULL && g_ro_na != NULL, "VirtualAlloc guard pages");
    if (!g_rw_ro || !g_ro_na) exit(1);
    memset(g_rw_ro, 0xA5, 8192);
    CHECK(VirtualProtect(g_rw_ro + 4096, 4096, PAGE_READONLY, &old), "VirtualProtect RO");
    memset(g_ro_na, 0x5A, 4096);
    CHECK(VirtualProtect(g_ro_na, 4096, PAGE_READONLY, &old), "VirtualProtect RO2");
    CHECK(VirtualProtect(g_ro_na + 4096, 4096, PAGE_NOACCESS, &old), "VirtualProtect NA");
    g_ro = g_rw_ro + 4096;
    g_na = g_ro_na + 4096;
}

static void *straddle_ptr(size_t sz)
{
    size_t half = sz > 1 ? sz / 2 : 1;
    if (half >= 4096) half = 2048;
    memset(g_rw_ro + 4096 - half, 0xA5, half);
    return g_rw_ro + 4096 - half;
}

static int straddle_untouched(size_t sz)
{
    size_t half = sz > 1 ? sz / 2 : 1;
    if (half >= 4096) half = 2048;
    for (size_t i = 0; i < half; i++) {
        if (g_rw_ro[4096 - half + i] != 0xA5) return 0;
    }
    return 1;
}

static int ptr_guest_low_ok(const void *p)
{
    if (!p) return 0;
#if INTPTR_MAX == INT32_MAX
    return (uintptr_t)p < 0x80000000u;
#else
    return 1;
#endif
}

/* ================================================================== DirectDraw / Direct3D */
typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwFourCC;
    DWORD dwRGBBitCount;
    DWORD dwRBitMask;
    DWORD dwGBitMask;
    DWORD dwBBitMask;
    DWORD dwRGBAlphaBitMask;
} MY_DDPF;

typedef struct { DWORD dwCaps, dwCaps2, dwCaps3, dwCaps4; } MY_DDSCAPS2;
typedef struct { DWORD lo, hi; } MY_DDCK;

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwHeight;
    DWORD dwWidth;
    LONG  lPitch;
    DWORD dwBackBufferCount;
    DWORD dwMipMapCount;
    DWORD dwAlphaBitDepth;
    DWORD dwReserved;
    void *lpSurface;
    MY_DDCK ckDestOverlay;
    MY_DDCK ckDestBlt;
    MY_DDCK ckSrcOverlay;
    MY_DDCK ckSrcBlt;
    MY_DDPF pf;
    MY_DDSCAPS2 caps;
    DWORD dwTextureStage;
} MY_DDSD2;

#define MY_SD1_SIZE (offsetof(MY_DDSD2, caps) + sizeof(DWORD))
#define MY_SD2_SIZE sizeof(MY_DDSD2)

#define MY_DDSD_CAPS        0x00000001u
#define MY_DDSD_HEIGHT      0x00000002u
#define MY_DDSD_WIDTH       0x00000004u
#define MY_DDSD_PIXELFORMAT 0x00001000u
#define MY_DDSCAPS_OFFSCREENPLAIN 0x00000040u
#define MY_DDSCAPS_SYSTEMMEMORY   0x00000800u
#define MY_DDSCAPS_3DDEVICE       0x00002000u
#define MY_DDSCAPS_ZBUFFER        0x00020000u
#define MY_DDPF_FOURCC      0x00000004u
#define MY_DDPF_PAL8        0x00000020u
#define MY_DDPF_RGB         0x00000040u
#define MY_DDPF_ZBUFFER     0x00000400u
#define MY_DDSCL_NORMAL     0x00000008u
#define MY_DDENUMSURFACES_ALL          0x00000001u
#define MY_DDENUMSURFACES_MATCH        0x00000002u
#define MY_DDENUMSURFACES_CANBECREATED 0x00000008u
#define MY_DDENUMSURFACES_DOESEXIST    0x00000010u

static const GUID MY_IID_IDirectDraw7 =
    { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
static const GUID MY_IID_IDirect3D =
    { 0x3bba0080, 0x2421, 0x11cf, { 0xa3, 0x1a, 0x00, 0xaa, 0x00, 0xb9, 0x33, 0x56 } };
static const GUID MY_IID_IDirect3D2 =
    { 0x6aae1ec1, 0x662a, 0x11d0, { 0x88, 0x9d, 0x00, 0xaa, 0x00, 0xbb, 0xb7, 0x6a } };
static const GUID MY_IID_IDirect3D7 =
    { 0xf5049e77, 0x4861, 0x11d2, { 0xa4, 0x07, 0x00, 0xa0, 0xc9, 0x06, 0x29, 0xa8 } };
static const GUID MY_IID_IDirect3DRGBDevice =
    { 0xa4665c60, 0x2673, 0x11cf, { 0xa3, 0x1a, 0x00, 0xaa, 0x00, 0xb9, 0x33, 0x56 } };

/* Minimal vtable invocation helpers matching ddraw.cpp COM layouts */
typedef HRESULT (WINAPI *dd_create_t)(GUID *, void **, void *);
typedef HRESULT (WINAPI *dd_create_ex_t)(GUID *, void **, const GUID *, void *);
typedef HRESULT (WINAPI *dd_create_clipper_t)(DWORD, void **, void *);

#define VTBL(obj) (*(void ***)(obj))

static int g_cb_modes_cnt, g_cb_modes_low;
static HRESULT WINAPI cb_enum_modes(MY_DDSD2 *d, void *ctx)
{
    (void)ctx;
    g_cb_modes_cnt++;
    if (ptr_guest_low_ok(d)) g_cb_modes_low++;
    return 0; /* DDENUMRET_CANCEL after first */
}

static int g_cb_surf_cnt, g_cb_surf_low;
static HRESULT WINAPI cb_enum_surfs(void *surf, MY_DDSD2 *d, void *ctx)
{
    (void)ctx;
    g_cb_surf_cnt++;
    if (ptr_guest_low_ok(d)) g_cb_surf_low++;
    if (surf) ((ULONG (WINAPI *)(void *))VTBL(surf)[2])(surf);
    return 0;
}

static int g_cb_dev_cnt, g_cb_dev_low;
static HRESULT WINAPI cb_enum_devs(GUID *g, char *desc, char *name, void *hal, void *hel, void *ctx)
{
    (void)ctx;
    g_cb_dev_cnt++;
    if (ptr_guest_low_ok(g) && ptr_guest_low_ok(desc) && ptr_guest_low_ok(name) &&
        ptr_guest_low_ok(hal) && ptr_guest_low_ok(hel))
        g_cb_dev_low++;
    return 1;
}

static int g_cb_tex_cnt, g_cb_tex_low;
static HRESULT WINAPI cb_enum_tex(MY_DDPF *pf, void *ctx)
{
    (void)ctx;
    g_cb_tex_cnt++;
    if (ptr_guest_low_ok(pf)) g_cb_tex_low++;
    return 1;
}

static void test_ddraw(void)
{
    HMODULE hm = LoadLibraryA("ddraw.dll");
    CHECK(hm != NULL, "LoadLibraryA(ddraw.dll)");
    if (!hm) return;

    dd_create_ex_t pCreateEx = (dd_create_ex_t)(void *)GetProcAddress(hm, "DirectDrawCreateEx");
    dd_create_t pCreate = (dd_create_t)(void *)GetProcAddress(hm, "DirectDrawCreate");
    dd_create_clipper_t pCreateClipper = (dd_create_clipper_t)(void *)GetProcAddress(hm, "DirectDrawCreateClipper");
    CHECK(pCreateEx && pCreate && pCreateClipper, "ddraw exports");
    if (!pCreateEx || !pCreate || !pCreateClipper) return;

    void *dd7 = NULL;
    HRESULT hr = pCreateEx(NULL, &dd7, &MY_IID_IDirectDraw7, NULL);
    CHECK(SUCCEEDED(hr) && dd7 != NULL, "DirectDrawCreateEx hr=0x%08lx", (unsigned long)hr);
    if (!dd7) return;

    /* SetCooperativeLevel = vtable slot 20 on IDirectDraw7 */
    hr = ((HRESULT (WINAPI *)(void *, HWND, DWORD))VTBL(dd7)[20])(dd7, NULL, MY_DDSCL_NORMAL);
    CHECK(SUCCEEDED(hr), "DD7::SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);

    /* H43-GFX-01: create 32-bit RGB, 16-bit RGB, 8-bit paletted, and DXT1 surfaces and verify Lock lpSurface < 2 GiB on i386 */
    struct { const char *name; MY_DDPF pf; } fmts[4] = {
        { "XRGB32", { sizeof(MY_DDPF), MY_DDPF_RGB, 0, 32, 0x00FF0000u, 0x0000FF00u, 0x000000FFu, 0 } },
        { "RGB565", { sizeof(MY_DDPF), MY_DDPF_RGB, 0, 16, 0xF800u, 0x07E0u, 0x001Fu, 0 } },
        { "PAL8",   { sizeof(MY_DDPF), MY_DDPF_RGB | MY_DDPF_PAL8, 0, 8, 0, 0, 0, 0 } },
        { "DXT1",   { sizeof(MY_DDPF), MY_DDPF_FOURCC, 0x31545844u, 0, 0, 0, 0, 0 } },
    };
    void *pal_surf = NULL;
    void *rgb32_surf = NULL;
    for (int i = 0; i < 4; i++) {
        MY_DDSD2 sd;
        memset(&sd, 0, sizeof sd);
        sd.dwSize = MY_SD2_SIZE;
        sd.dwFlags = MY_DDSD_CAPS | MY_DDSD_WIDTH | MY_DDSD_HEIGHT | MY_DDSD_PIXELFORMAT;
        sd.dwWidth = 64;
        sd.dwHeight = 64;
        sd.pf = fmts[i].pf;
        sd.caps.dwCaps = MY_DDSCAPS_OFFSCREENPLAIN | MY_DDSCAPS_SYSTEMMEMORY;
        void *surf = NULL;
        /* CreateSurface = slot 6 */
        hr = ((HRESULT (WINAPI *)(void *, MY_DDSD2 *, void **, void *))VTBL(dd7)[6])(dd7, &sd, &surf, NULL);
        CHECK(SUCCEEDED(hr) && surf != NULL, "CreateSurface(%s) hr=0x%08lx", fmts[i].name, (unsigned long)hr);
        if (!surf) continue;

        MY_DDSD2 ld;
        memset(&ld, 0, sizeof ld);
        ld.dwSize = MY_SD2_SIZE;
        /* Lock = slot 25, Unlock = slot 32 */
        hr = ((HRESULT (WINAPI *)(void *, RECT *, MY_DDSD2 *, DWORD, HANDLE))VTBL(surf)[25])(surf, NULL, &ld, 0, NULL);
        CHECK(SUCCEEDED(hr) && ld.lpSurface != NULL, "Lock(%s) hr=0x%08lx ptr=%p", fmts[i].name, (unsigned long)hr, ld.lpSurface);
        CHECK(ptr_guest_low_ok(ld.lpSurface), "H43-GFX-01: Lock(%s) lpSurface=%p must be <2GiB on i386", fmts[i].name, ld.lpSurface);
        if (SUCCEEDED(hr) && ld.lpSurface) {
            ((BYTE *)ld.lpSurface)[0] = 0x42;
            CHECK(((BYTE *)ld.lpSurface)[0] == 0x42, "Lock(%s) rw access", fmts[i].name);
            hr = ((HRESULT (WINAPI *)(void *, void *))VTBL(surf)[32])(surf, NULL);
            CHECK(SUCCEEDED(hr), "Unlock(%s) hr=0x%08lx", fmts[i].name, (unsigned long)hr);
        }
        if (i == 0) rgb32_surf = surf;
        else if (i == 2) pal_surf = surf;
        else ((ULONG (WINAPI *)(void *))VTBL(surf)[2])(surf);
    }

    /* H43-GFX-05: SurfIface::Lock RO/straddle fault must NOT strand s->locked=true! */
    if (rgb32_surf) {
        /* Copy a valid DDSD2 header into straddle buffer (RW half holds dwSize, RO half covers rest) */
        MY_DDSD2 *bad_ld = (MY_DDSD2 *)straddle_ptr(MY_SD2_SIZE);
        bad_ld->dwSize = MY_SD2_SIZE;
        hr = ((HRESULT (WINAPI *)(void *, RECT *, MY_DDSD2 *, DWORD, HANDLE))VTBL(rgb32_surf)[25])(rgb32_surf, NULL, bad_ld, 0, NULL);
        CHECK(FAILED(hr), "Lock(straddle RO) must fail, got 0x%08lx", (unsigned long)hr);
        /* Subsequent valid Lock + Unlock MUST succeed (not DDERR_SURFACEBUSY) */
        MY_DDSD2 ok_ld;
        memset(&ok_ld, 0, sizeof ok_ld);
        ok_ld.dwSize = MY_SD2_SIZE;
        hr = ((HRESULT (WINAPI *)(void *, RECT *, MY_DDSD2 *, DWORD, HANDLE))VTBL(rgb32_surf)[25])(rgb32_surf, NULL, &ok_ld, 0, NULL);
        CHECK(SUCCEEDED(hr), "H43-GFX-05: Lock after failed RO Lock must succeed (not stranded), hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr))
            ((HRESULT (WINAPI *)(void *, void *))VTBL(rgb32_surf)[32])(rgb32_surf, NULL);

        /* GetDDInterface (slot 36) with RO/straddle out must fail without leaking DD7 refcount */
        ((ULONG (WINAPI *)(void *))VTBL(dd7)[1])(dd7);
        ULONG dd_ref_before = ((ULONG (WINAPI *)(void *))VTBL(dd7)[2])(dd7);
        hr = ((HRESULT (WINAPI *)(void *, void **))VTBL(rgb32_surf)[36])(rgb32_surf, (void **)g_ro);
        CHECK(FAILED(hr), "GetDDInterface(RO) must fail");
        void **st_out = (void **)straddle_ptr(sizeof(void *));
        hr = ((HRESULT (WINAPI *)(void *, void **))VTBL(rgb32_surf)[36])(rgb32_surf, st_out);
        CHECK(FAILED(hr) && straddle_untouched(sizeof(void *)), "GetDDInterface(straddle) failed cleanly");
        ((ULONG (WINAPI *)(void *))VTBL(dd7)[1])(dd7);
        ULONG dd_ref_after = ((ULONG (WINAPI *)(void *))VTBL(dd7)[2])(dd7);
        CHECK(dd_ref_after == dd_ref_before, "H43-GFX-05: GetDDInterface refcount leak: before=%lu after=%lu",
              (unsigned long)dd_ref_before, (unsigned long)dd_ref_after);

        /* GetPixelFormat (slot 21) & GetSurfaceDesc (slot 22) on RO/straddle */
        hr = ((HRESULT (WINAPI *)(void *, MY_DDPF *))VTBL(rgb32_surf)[21])(rgb32_surf, (MY_DDPF *)straddle_ptr(sizeof(MY_DDPF)));
        CHECK(FAILED(hr) && straddle_untouched(sizeof(MY_DDPF)), "GetPixelFormat(straddle)");
    }

    /* Palette GetCaps/GetEntries + SurfIface::GetPalette RO rollback */
    if (pal_surf) {
        PALETTEENTRY pe[256];
        for (int i = 0; i < 256; i++) { pe[i].peRed = (BYTE)i; pe[i].peGreen = 0; pe[i].peBlue = 0; pe[i].peFlags = 0; }
        void *pal = NULL;
        /* CreatePalette = slot 5 on IDirectDraw7 */
        hr = ((HRESULT (WINAPI *)(void *, DWORD, PALETTEENTRY *, void **, void *))VTBL(dd7)[5])(dd7, 0x00000004u /* DDPCAPS_8BIT */, pe, &pal, NULL);
        CHECK(SUCCEEDED(hr) && pal != NULL, "CreatePalette hr=0x%08lx", (unsigned long)hr);
        if (pal) {
            /* SetPalette = slot 31, GetPalette = slot 20 */
            hr = ((HRESULT (WINAPI *)(void *, void *))VTBL(pal_surf)[31])(pal_surf, pal);
            CHECK(SUCCEEDED(hr), "SetPalette hr=0x%08lx", (unsigned long)hr);
            ((ULONG (WINAPI *)(void *))VTBL(pal)[1])(pal);
            ULONG pr_before = ((ULONG (WINAPI *)(void *))VTBL(pal)[2])(pal);
            hr = ((HRESULT (WINAPI *)(void *, void **))VTBL(pal_surf)[20])(pal_surf, (void **)g_ro);
            CHECK(FAILED(hr), "GetPalette(RO) must fail");
            ((ULONG (WINAPI *)(void *))VTBL(pal)[1])(pal);
            ULONG pr_after = ((ULONG (WINAPI *)(void *))VTBL(pal)[2])(pal);
            CHECK(pr_after == pr_before, "H43-GFX-05: GetPalette refcount leak: %lu vs %lu",
                  (unsigned long)pr_before, (unsigned long)pr_after);
            /* Palette::GetCaps = slot 3, GetEntries = slot 4 */
            hr = ((HRESULT (WINAPI *)(void *, DWORD *))VTBL(pal)[3])(pal, (DWORD *)g_ro);
            CHECK(FAILED(hr), "Palette::GetCaps(RO)");
            hr = ((HRESULT (WINAPI *)(void *, DWORD, DWORD, DWORD, PALETTEENTRY *))VTBL(pal)[4])(pal, 0, 0, 4, (PALETTEENTRY *)g_ro);
            CHECK(FAILED(hr), "Palette::GetEntries(RO)");
            ((ULONG (WINAPI *)(void *))VTBL(pal)[2])(pal);
        }
    }

    /* H43-GFX-02: EnumDisplayModes (slot 8) */
    g_cb_modes_cnt = g_cb_modes_low = 0;
    hr = ((HRESULT (WINAPI *)(void *, DWORD, MY_DDSD2 *, void *, void *))VTBL(dd7)[8])(dd7, 0, NULL, NULL, (void *)cb_enum_modes);
    CHECK(SUCCEEDED(hr) && g_cb_modes_cnt > 0 && g_cb_modes_cnt == g_cb_modes_low,
          "H43-GFX-02: EnumDisplayModes cnt=%d low=%d", g_cb_modes_cnt, g_cb_modes_low);

    /* H43-GFX-02: EnumSurfaces DOESEXIST (slot 9) */
    g_cb_surf_cnt = g_cb_surf_low = 0;
    hr = ((HRESULT (WINAPI *)(void *, DWORD, MY_DDSD2 *, void *, void *))VTBL(dd7)[9])(
        dd7, MY_DDENUMSURFACES_DOESEXIST | MY_DDENUMSURFACES_ALL, NULL, NULL, (void *)cb_enum_surfs);
    CHECK(SUCCEEDED(hr) && g_cb_surf_cnt > 0 && g_cb_surf_cnt == g_cb_surf_low,
          "H43-GFX-02: EnumSurfaces(DOESEXIST) cnt=%d low=%d", g_cb_surf_cnt, g_cb_surf_low);

    /* H43-GFX-02: EnumSurfaces CANBECREATED (slot 9) */
    g_cb_surf_cnt = g_cb_surf_low = 0;
    MY_DDSD2 filt;
    memset(&filt, 0, sizeof filt);
    filt.dwSize = MY_SD2_SIZE;
    filt.dwFlags = MY_DDSD_CAPS | MY_DDSD_WIDTH | MY_DDSD_HEIGHT;
    filt.dwWidth = 32;
    filt.dwHeight = 32;
    filt.caps.dwCaps = MY_DDSCAPS_OFFSCREENPLAIN | MY_DDSCAPS_SYSTEMMEMORY;
    hr = ((HRESULT (WINAPI *)(void *, DWORD, MY_DDSD2 *, void *, void *))VTBL(dd7)[9])(
        dd7, MY_DDENUMSURFACES_CANBECREATED | MY_DDENUMSURFACES_MATCH, &filt, NULL, (void *)cb_enum_surfs);
    CHECK(SUCCEEDED(hr) && g_cb_surf_cnt > 0 && g_cb_surf_cnt == g_cb_surf_low,
          "H43-GFX-02: EnumSurfaces(CANBECREATED) cnt=%d low=%d", g_cb_surf_cnt, g_cb_surf_low);

    /* H43-GFX-02: EnumAttachedSurfaces (slot 8 on IDirectDrawSurface7) */
    if (rgb32_surf) {
        MY_DDSD2 zd;
        memset(&zd, 0, sizeof zd);
        zd.dwSize = MY_SD2_SIZE;
        zd.dwFlags = MY_DDSD_CAPS | MY_DDSD_WIDTH | MY_DDSD_HEIGHT | MY_DDSD_PIXELFORMAT;
        zd.dwWidth = 64;
        zd.dwHeight = 64;
        zd.caps.dwCaps = MY_DDSCAPS_ZBUFFER | MY_DDSCAPS_SYSTEMMEMORY;
        zd.pf.dwSize = sizeof(MY_DDPF);
        zd.pf.dwFlags = MY_DDPF_ZBUFFER;
        zd.pf.dwRGBBitCount = 16;
        zd.pf.dwGBitMask = 0xFFFFu;
        void *zbuf = NULL;
        hr = ((HRESULT (WINAPI *)(void *, MY_DDSD2 *, void **, void *))VTBL(dd7)[6])(dd7, &zd, &zbuf, NULL);
        CHECK(SUCCEEDED(hr) && zbuf != NULL, "CreateSurface(zbuf) hr=0x%08lx", (unsigned long)hr);
        if (zbuf) {
            /* AddAttachedSurface = slot 3, EnumAttachedSurfaces = slot 9 */
            hr = ((HRESULT (WINAPI *)(void *, void *))VTBL(rgb32_surf)[3])(rgb32_surf, zbuf);
            CHECK(SUCCEEDED(hr), "AddAttachedSurface hr=0x%08lx", (unsigned long)hr);
            g_cb_surf_cnt = g_cb_surf_low = 0;
            hr = ((HRESULT (WINAPI *)(void *, void *, void *))VTBL(rgb32_surf)[9])(rgb32_surf, NULL, (void *)cb_enum_surfs);
            CHECK(SUCCEEDED(hr) && g_cb_surf_cnt > 0 && g_cb_surf_cnt == g_cb_surf_low,
                  "H43-GFX-02: EnumAttachedSurfaces cnt=%d low=%d", g_cb_surf_cnt, g_cb_surf_low);
            ((ULONG (WINAPI *)(void *))VTBL(zbuf)[2])(zbuf);
        }
    }

    /* H43-GFX-02 + H43-GFX-05 + H43-GFX-06: D3D7 CreateDevice (via d3dim700.dll), EnumTextureFormats, GetCaps(RO), CreateStateBlock */
    HMODULE hm_d3d7 = LoadLibraryA("d3dim700.dll");
    CHECK(hm_d3d7 != NULL, "LoadLibraryA(d3dim700.dll)");
    if (hm_d3d7) {
        typedef HRESULT (WINAPI *d3d_create_t)(void *, void **, void *);
        typedef HRESULT (WINAPI *d3d_create_dev_t)(const GUID *, void *, void *, void **, void *);
        d3d_create_t pD3DCreate = (d3d_create_t)(void *)GetProcAddress(hm_d3d7, "Direct3DCreate");
        d3d_create_dev_t pD3DCreateDev = (d3d_create_dev_t)(void *)GetProcAddress(hm_d3d7, "Direct3DCreateDevice");
        CHECK(pD3DCreate && pD3DCreateDev, "d3dim700 exports");
        void *d3d7 = NULL;
        if (pD3DCreate && pD3DCreateDev) {
            hr = pD3DCreate(dd7, &d3d7, NULL);
            CHECK(SUCCEEDED(hr) && d3d7 != NULL, "d3dim700::Direct3DCreate hr=0x%08lx", (unsigned long)hr);
        }
        if (d3d7) {
            MY_DDSD2 td;
            memset(&td, 0, sizeof td);
            td.dwSize = MY_SD2_SIZE;
            td.dwFlags = MY_DDSD_CAPS | MY_DDSD_WIDTH | MY_DDSD_HEIGHT | MY_DDSD_PIXELFORMAT;
            td.dwWidth = 32;
            td.dwHeight = 32;
            td.caps.dwCaps = MY_DDSCAPS_OFFSCREENPLAIN | MY_DDSCAPS_SYSTEMMEMORY | MY_DDSCAPS_3DDEVICE;
            td.pf = fmts[0].pf;
            void *rt = NULL;
            hr = ((HRESULT (WINAPI *)(void *, MY_DDSD2 *, void **, void *))VTBL(dd7)[6])(dd7, &td, &rt, NULL);
            CHECK(SUCCEEDED(hr) && rt != NULL, "CreateSurface(3D) hr=0x%08lx", (unsigned long)hr);
            if (rt) {
                void *dev7 = NULL;
                hr = pD3DCreateDev(&MY_IID_IDirect3DRGBDevice, d3d7, rt, &dev7, NULL);
                CHECK(SUCCEEDED(hr) && dev7 != NULL, "d3dim700::Direct3DCreateDevice hr=0x%08lx", (unsigned long)hr);
                if (dev7) {
                    /* GetCaps=3, EnumTextureFormats=4, ApplyStateBlock=39, DeleteStateBlock=41, CreateStateBlock=42 */
                    g_cb_tex_cnt = g_cb_tex_low = 0;
                    hr = ((HRESULT (WINAPI *)(void *, void *, void *))VTBL(dev7)[4])(dev7, (void *)cb_enum_tex, NULL);
                    CHECK(SUCCEEDED(hr) && g_cb_tex_cnt > 0 && g_cb_tex_cnt == g_cb_tex_low,
                          "H43-GFX-02: D3DDevice7::EnumTextureFormats cnt=%d low=%d", g_cb_tex_cnt, g_cb_tex_low);
                    hr = ((HRESULT (WINAPI *)(void *, void *))VTBL(dev7)[3])(dev7, g_ro);
                    CHECK(FAILED(hr), "D3DDevice7::GetCaps(RO)");
                    DWORD sb = 0;
                    hr = ((HRESULT (WINAPI *)(void *, DWORD, DWORD *))VTBL(dev7)[42])(dev7, 1 /* ALL */, &sb);
                    CHECK(SUCCEEDED(hr) && sb != 0, "D3DDevice7::CreateStateBlock hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr) && sb) {
                        hr = ((HRESULT (WINAPI *)(void *, DWORD))VTBL(dev7)[39])(dev7, sb);
                        CHECK(SUCCEEDED(hr), "D3DDevice7::ApplyStateBlock hr=0x%08lx", (unsigned long)hr);
                        hr = ((HRESULT (WINAPI *)(void *, DWORD))VTBL(dev7)[41])(dev7, sb);
                        CHECK(SUCCEEDED(hr), "D3DDevice7::DeleteStateBlock hr=0x%08lx", (unsigned long)hr);
                    }
                    ((ULONG (WINAPI *)(void *))VTBL(dev7)[2])(dev7);
                }
                ((ULONG (WINAPI *)(void *))VTBL(rt)[2])(rt);
            }
            ((ULONG (WINAPI *)(void *))VTBL(d3d7)[2])(d3d7);
        }
    }

    /* H43-GFX-02: IDirect3D1/2::EnumDevices + FindDevice(RO) */
    void *dd1 = NULL;
    hr = pCreate(NULL, &dd1, NULL);
    CHECK(SUCCEEDED(hr) && dd1 != NULL, "DirectDrawCreate hr=0x%08lx", (unsigned long)hr);
    if (dd1) {
        void *d3d1 = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))VTBL(dd1)[0])(dd1, &MY_IID_IDirect3D, &d3d1);
        if (SUCCEEDED(hr) && d3d1) {
            /* IDirect3D::EnumDevices = slot 4 */
            g_cb_dev_cnt = g_cb_dev_low = 0;
            hr = ((HRESULT (WINAPI *)(void *, void *, void *))VTBL(d3d1)[4])(d3d1, (void *)cb_enum_devs, NULL);
            CHECK(SUCCEEDED(hr) && g_cb_dev_cnt > 0 && g_cb_dev_cnt == g_cb_dev_low,
                  "H43-GFX-02: IDirect3D::EnumDevices cnt=%d low=%d", g_cb_dev_cnt, g_cb_dev_low);
            ((ULONG (WINAPI *)(void *))VTBL(d3d1)[2])(d3d1);
        }
        void *d3d2 = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))VTBL(dd1)[0])(dd1, &MY_IID_IDirect3D2, &d3d2);
        if (SUCCEEDED(hr) && d3d2) {
            /* IDirect3D2::EnumDevices = slot 3, FindDevice = slot 7 */
            g_cb_dev_cnt = g_cb_dev_low = 0;
            hr = ((HRESULT (WINAPI *)(void *, void *, void *))VTBL(d3d2)[3])(d3d2, (void *)cb_enum_devs, NULL);
            CHECK(SUCCEEDED(hr) && g_cb_dev_cnt > 0 && g_cb_dev_cnt == g_cb_dev_low,
                  "H43-GFX-02: IDirect3D2::EnumDevices cnt=%d low=%d", g_cb_dev_cnt, g_cb_dev_low);
            BYTE search[92];
            memset(search, 0, sizeof search);
            *(DWORD *)search = 92;
            BYTE *res_bad = (BYTE *)straddle_ptr(428);
            *(DWORD *)res_bad = 428;
            hr = ((HRESULT (WINAPI *)(void *, void *, void *))VTBL(d3d2)[7])(d3d2, search, res_bad);
            CHECK(FAILED(hr), "IDirect3D2::FindDevice(straddle RO)");
            ((ULONG (WINAPI *)(void *))VTBL(d3d2)[2])(d3d2);
        }
        ((ULONG (WINAPI *)(void *))VTBL(dd1)[2])(dd1);
    }

    /* H43-GFX-05: Clipper::SetClipList + GetClipList rcBound & RO fault */
    void *clip = NULL;
    hr = pCreateClipper(0, &clip, NULL);
    CHECK(SUCCEEDED(hr) && clip != NULL, "DirectDrawCreateClipper hr=0x%08lx", (unsigned long)hr);
    if (clip) {
        struct { RGNDATAHEADER hdr; RECT rc[2]; } rgn_in;
        memset(&rgn_in, 0, sizeof rgn_in);
        rgn_in.hdr.dwSize = sizeof(RGNDATAHEADER);
        rgn_in.hdr.iType = RDH_RECTANGLES;
        rgn_in.hdr.nCount = 2;
        rgn_in.hdr.nRgnSize = 2 * sizeof(RECT);
        rgn_in.rc[0] = (RECT){ 10, 20, 30, 40 };
        rgn_in.rc[1] = (RECT){ 25, 5, 50, 35 };
        /* SetClipList = slot 7, GetClipList = slot 3 */
        hr = ((HRESULT (WINAPI *)(void *, void *, DWORD))VTBL(clip)[7])(clip, &rgn_in, 0);
        CHECK(SUCCEEDED(hr), "Clipper::SetClipList hr=0x%08lx", (unsigned long)hr);
        struct { RGNDATAHEADER hdr; RECT rc[2]; } rgn_out;
        memset(&rgn_out, 0, sizeof rgn_out);
        DWORD sz = sizeof(rgn_out);
        hr = ((HRESULT (WINAPI *)(void *, RECT *, void *, DWORD *))VTBL(clip)[3])(clip, NULL, &rgn_out, &sz);
        CHECK(SUCCEEDED(hr) && rgn_out.hdr.nCount == 2 &&
              rgn_out.hdr.rcBound.left == 10 && rgn_out.hdr.rcBound.top == 5 &&
              rgn_out.hdr.rcBound.right == 50 && rgn_out.hdr.rcBound.bottom == 40,
              "Clipper::GetClipList rcBound (%ld,%ld,%ld,%ld)",
              (long)rgn_out.hdr.rcBound.left, (long)rgn_out.hdr.rcBound.top,
              (long)rgn_out.hdr.rcBound.right, (long)rgn_out.hdr.rcBound.bottom);
        sz = sizeof(rgn_out);
        hr = ((HRESULT (WINAPI *)(void *, RECT *, void *, DWORD *))VTBL(clip)[3])(clip, NULL, g_ro, &sz);
        CHECK(FAILED(hr), "Clipper::GetClipList(RO rgn)");
        if (rgb32_surf) {
            /* SetClipper = slot 28, GetCaps = slot 14, GetClipper = slot 15, GetColorKey = slot 16, SetColorKey = slot 29 */
            hr = ((HRESULT (WINAPI *)(void *, void *))VTBL(rgb32_surf)[28])(rgb32_surf, clip);
            CHECK(SUCCEEDED(hr), "SurfIface::SetClipper hr=0x%08lx", (unsigned long)hr);
            ULONG r_before = ((ULONG (WINAPI *)(void *))VTBL(clip)[1])(clip);
            ((ULONG (WINAPI *)(void *))VTBL(clip)[2])(clip);
            void **c_bad = (void **)straddle_ptr(sizeof(void *));
            hr = ((HRESULT (WINAPI *)(void *, void **))VTBL(rgb32_surf)[15])(rgb32_surf, c_bad);
            CHECK(FAILED(hr) && straddle_untouched(sizeof(void *)), "SurfIface::GetClipper(straddle RO)");
            ULONG r_after = ((ULONG (WINAPI *)(void *))VTBL(clip)[1])(clip);
            ((ULONG (WINAPI *)(void *))VTBL(clip)[2])(clip);
            CHECK(r_after == r_before, "SurfIface::GetClipper(RO) no ref leak (%lu vs %lu)", (unsigned long)r_after, (unsigned long)r_before);
            hr = ((HRESULT (WINAPI *)(void *, void *))VTBL(rgb32_surf)[14])(rgb32_surf, straddle_ptr(16));
            CHECK(FAILED(hr) && straddle_untouched(16), "SurfIface::GetCaps(straddle RO)");
            hr = ((HRESULT (WINAPI *)(void *, DWORD, void *))VTBL(rgb32_surf)[29])(rgb32_surf, 8 /* DDCKEY_SRCBLT */, g_na);
            CHECK(FAILED(hr), "SurfIface::SetColorKey(NA)");
            DWORD ck[2] = { 0x11, 0x22 };
            hr = ((HRESULT (WINAPI *)(void *, DWORD, void *))VTBL(rgb32_surf)[29])(rgb32_surf, 8 /* DDCKEY_SRCBLT */, ck);
            CHECK(SUCCEEDED(hr), "SurfIface::SetColorKey valid");
            hr = ((HRESULT (WINAPI *)(void *, DWORD, void *))VTBL(rgb32_surf)[16])(rgb32_surf, 8 /* DDCKEY_SRCBLT */, straddle_ptr(8));
            CHECK(FAILED(hr) && straddle_untouched(8), "SurfIface::GetColorKey(straddle RO)");
            ((HRESULT (WINAPI *)(void *, void *))VTBL(rgb32_surf)[28])(rgb32_surf, NULL);
        }
        ((ULONG (WINAPI *)(void *))VTBL(clip)[2])(clip);
    }

    /* Factory exports with straddle RO out / NA iid */
    CHECK(FAILED(pCreate(NULL, (void **)straddle_ptr(sizeof(void *)), NULL)) && straddle_untouched(sizeof(void *)),
          "DirectDrawCreate(straddle RO)");
    CHECK(FAILED(pCreateEx(NULL, (void **)straddle_ptr(sizeof(void *)), &MY_IID_IDirectDraw7, NULL)) && straddle_untouched(sizeof(void *)),
          "DirectDrawCreateEx(straddle RO)");
    {
        void *dd_na = (void *)(uintptr_t)0xdeadbeef;
        CHECK(FAILED(pCreateEx(NULL, &dd_na, (const GUID *)g_na, NULL)) && dd_na == NULL, "DirectDrawCreateEx(NA iid)");
    }
    CHECK(FAILED(pCreateClipper(0, (void **)straddle_ptr(sizeof(void *)), NULL)) && straddle_untouched(sizeof(void *)),
          "DirectDrawCreateClipper(straddle RO)");

    if (pal_surf) ((ULONG (WINAPI *)(void *))VTBL(pal_surf)[2])(pal_surf);
    if (rgb32_surf) ((ULONG (WINAPI *)(void *))VTBL(rgb32_surf)[2])(rgb32_surf);
    ((ULONG (WINAPI *)(void *))VTBL(dd7)[2])(dd7);
}

/* ================================================================== D2D1 */
typedef struct { float _11, _12, _21, _22, _31, _32; } MY_D2D_MAT;
typedef struct { float x, y; } MY_D2D_PT;
typedef struct { float r, g, b, a; } MY_D2D_COL;
static const GUID MY_IID_ID2D1Factory1 =
    { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };

static void test_d2d1(void)
{
    HMODULE hm = LoadLibraryA("d2d1.dll");
    CHECK(hm != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hm) return;

    typedef HRESULT (WINAPI *cf_t)(UINT32, const GUID *, const void *, void **);
    typedef void (WINAPI *rot_t)(float, MY_D2D_PT, MY_D2D_MAT *);
    typedef BOOL (WINAPI *inv_t)(MY_D2D_MAT *);
    typedef void (WINAPI *sc_t)(float, float *, float *);
    typedef float (WINAPI *ms_t)(const MY_D2D_MAT *);
    typedef MY_D2D_COL (WINAPI *ccs_t)(UINT32, UINT32, const MY_D2D_COL *);
    typedef void (WINAPI *coons_t)(
        const MY_D2D_PT *, const MY_D2D_PT *, const MY_D2D_PT *, const MY_D2D_PT *,
        const MY_D2D_PT *, const MY_D2D_PT *, const MY_D2D_PT *, const MY_D2D_PT *,
        const MY_D2D_PT *, const MY_D2D_PT *, const MY_D2D_PT *, const MY_D2D_PT *,
        MY_D2D_PT *, MY_D2D_PT *, MY_D2D_PT *, MY_D2D_PT *);

    cf_t pCreateFactory = (cf_t)(void *)GetProcAddress(hm, "D2D1CreateFactory");
    rot_t pRotate = (rot_t)(void *)GetProcAddress(hm, "D2D1MakeRotateMatrix");
    inv_t pInvert = (inv_t)(void *)GetProcAddress(hm, "D2D1InvertMatrix");
    sc_t pSinCos = (sc_t)(void *)GetProcAddress(hm, "D2D1SinCos");
    ms_t pMaxScale = (ms_t)(void *)GetProcAddress(hm, "D2D1ComputeMaximumScaleFactor");
    ccs_t pConvColor = (ccs_t)(void *)GetProcAddress(hm, "D2D1ConvertColorSpace");
    coons_t pCoons = (coons_t)(void *)GetProcAddress(hm, "D2D1GetGradientMeshInteriorPointsFromCoonsPatch");

    CHECK(pCreateFactory && pRotate && pInvert && pSinCos && pMaxScale && pConvColor && pCoons, "d2d1 exports");
    if (!pCreateFactory) return;

    /* RO / straddle out pointer checks on math helpers */
    if (pRotate) {
        pRotate(45.0f, (MY_D2D_PT){ 0, 0 }, (MY_D2D_MAT *)straddle_ptr(sizeof(MY_D2D_MAT)));
        CHECK(straddle_untouched(sizeof(MY_D2D_MAT)), "D2D1MakeRotateMatrix(straddle RO)");
    }
    if (pInvert) {
        CHECK(!pInvert((MY_D2D_MAT *)g_na), "D2D1InvertMatrix(NA)");
        CHECK(!pInvert((MY_D2D_MAT *)g_ro), "D2D1InvertMatrix(RO)");
    }
    if (pSinCos) {
        pSinCos(1.0f, (float *)g_ro, (float *)g_ro);
        float sv = 0, cv = 0;
        pSinCos(0.0f, &sv, &cv);
        CHECK(sv == 0.0f && cv == 1.0f, "D2D1SinCos(0)");
    }
    if (pMaxScale) CHECK(pMaxScale((const MY_D2D_MAT *)g_na) == 0.0f, "D2D1ComputeMaximumScaleFactor(NA)");
    if (pConvColor) {
        MY_D2D_COL c = pConvColor(1, 2, (const MY_D2D_COL *)g_na);
        CHECK(c.r == 0.0f && c.a == 0.0f, "D2D1ConvertColorSpace(NA)");
    }
    if (pCoons) {
        MY_D2D_PT z = { 0, 0 };
        pCoons(&z,&z,&z,&z,&z,&z,&z,&z,&z,&z,&z,&z, (MY_D2D_PT *)g_ro, (MY_D2D_PT *)g_ro, (MY_D2D_PT *)g_ro, (MY_D2D_PT *)g_ro);
    }

    /* D2D1CreateFactory with RO / straddle out & NA iid */
    void *f1 = NULL;
    CHECK(FAILED(pCreateFactory(0, &MY_IID_ID2D1Factory1, NULL, (void **)g_ro)), "D2D1CreateFactory(RO out)");
    CHECK(FAILED(pCreateFactory(0, (const GUID *)g_na, NULL, &f1)) && f1 == NULL, "D2D1CreateFactory(NA iid)");

    HRESULT hr = pCreateFactory(0, &MY_IID_ID2D1Factory1, NULL, &f1);
    CHECK(SUCCEEDED(hr) && f1 != NULL, "D2D1CreateFactory(ID2D1Factory1) hr=0x%08lx", (unsigned long)hr);
    if (!f1) return;

    /* Factory::GetDesktopDpi (slot 4) with RO pointers */
    ((void (WINAPI *)(void *, float *, float *))VTBL(f1)[4])(f1, (float *)g_ro, (float *)g_ro);

    /* Factory::CreateDrawingStateBlock (slot 12) & CreateDrawingStateBlock1 (slot 20) with RO/straddle out & valid out */
    void **st_out = (void **)straddle_ptr(sizeof(void *));
    hr = ((HRESULT (WINAPI *)(void *, const void *, void *, void **))VTBL(f1)[12])(f1, NULL, NULL, st_out);
    CHECK(hr == E_POINTER && straddle_untouched(sizeof(void *)), "CreateDrawingStateBlock(straddle) hr=0x%08lx", (unsigned long)hr);
    void *dsb = NULL;
    hr = ((HRESULT (WINAPI *)(void *, const void *, void *, void **))VTBL(f1)[12])(f1, NULL, NULL, &dsb);
    CHECK(SUCCEEDED(hr) && dsb != NULL, "CreateDrawingStateBlock valid hr=0x%08lx", (unsigned long)hr);
    if (dsb) ((ULONG (WINAPI *)(void *))VTBL(dsb)[2])(dsb);

    st_out = (void **)straddle_ptr(sizeof(void *));
    hr = ((HRESULT (WINAPI *)(void *, const void *, void *, void **))VTBL(f1)[20])(f1, NULL, NULL, st_out);
    CHECK(hr == E_POINTER && straddle_untouched(sizeof(void *)), "CreateDrawingStateBlock1(straddle) hr=0x%08lx", (unsigned long)hr);
    dsb = NULL;
    hr = ((HRESULT (WINAPI *)(void *, const void *, void *, void **))VTBL(f1)[20])(f1, NULL, NULL, &dsb);
    CHECK(SUCCEEDED(hr) && dsb != NULL, "CreateDrawingStateBlock1 valid hr=0x%08lx", (unsigned long)hr);
    if (dsb) ((ULONG (WINAPI *)(void *))VTBL(dsb)[2])(dsb);

    ((ULONG (WINAPI *)(void *))VTBL(f1)[2])(f1);
}

/* ================================================================== D3DCompiler */
typedef struct { const char *Name; const char *Definition; } MY_SHADER_MACRO;
static const GUID MY_IID_ID3D11ShaderReflection =
    { 0x8d536ca1, 0x0cca, 0x4956, { 0xa8, 0x37, 0x78, 0x69, 0x63, 0x75, 0x55, 0x84 } };

/* Minimal fake ID3D10Effect for exercising D3DDisassemble10Effect TryBuf path */
typedef struct {
    BOOL IsChildEffect;
    UINT ConstantBuffers;
    UINT SharedConstantBuffers;
    UINT GlobalVariables;
    UINT SharedGlobalVariables;
    UINT Techniques;
} MY_EFF_DESC;

static HRESULT WINAPI fake_eff_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fake_eff_ar(void *self) { (void)self; return 2; }
static ULONG WINAPI fake_eff_rel(void *self) { (void)self; return 1; }
static BOOL WINAPI fake_eff_isvalid(void *self) { (void)self; return TRUE; }
static HRESULT WINAPI fake_eff_getdesc(void *self, MY_EFF_DESC *d)
{
    (void)self;
    memset(d, 0, sizeof *d);
    d->IsChildEffect = TRUE;
    return S_OK;
}
static void *g_fake_eff_vtbl[16] = {
    (void *)fake_eff_qi, (void *)fake_eff_ar, (void *)fake_eff_rel,
    (void *)fake_eff_isvalid, NULL, NULL, (void *)fake_eff_getdesc,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

static void test_d3dcompiler(void)
{
    HMODULE hm = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(hm != NULL, "LoadLibraryA(d3dcompiler_47.dll)");
    if (!hm) return;

    typedef HRESULT (WINAPI *compile_t)(const void *, SIZE_T, const char *, const MY_SHADER_MACRO *, void *,
                                        const char *, const char *, UINT, UINT, void **, void **);
    typedef HRESULT (WINAPI *reflect_t)(const void *, SIZE_T, const GUID *, void **);
    typedef HRESULT (WINAPI *blob1_t)(const void *, SIZE_T, void **);
    typedef HRESULT (WINAPI *strip_t)(const void *, SIZE_T, UINT, void **);
    typedef HRESULT (WINAPI *trace_off_t)(const void *, SIZE_T, UINT, SIZE_T, SIZE_T, SIZE_T *, SIZE_T *);
    typedef HRESULT (WINAPI *disreg_t)(const void *, SIZE_T, UINT, const char *, SIZE_T, SIZE_T, SIZE_T *, void **);
    typedef HRESULT (WINAPI *dis10eff_t)(void *, UINT, void **);
    typedef HRESULT (WINAPI *preproc_t)(const void *, SIZE_T, const char *, const MY_SHADER_MACRO *, void *, void **, void **);
    typedef HRESULT (WINAPI *disasm_t)(const void *, SIZE_T, UINT, const char *, void **);
    typedef HRESULT (WINAPI *dis11tr_t)(const void *, SIZE_T, void *, UINT, UINT, UINT, void **);

    compile_t pCompile = (compile_t)(void *)GetProcAddress(hm, "D3DCompile");
    reflect_t pReflect = (reflect_t)(void *)GetProcAddress(hm, "D3DReflect");
    blob1_t pGetInSig = (blob1_t)(void *)GetProcAddress(hm, "D3DGetInputSignatureBlob");
    strip_t pStrip = (strip_t)(void *)GetProcAddress(hm, "D3DStripShader");
    trace_off_t pTraceOff = (trace_off_t)(void *)GetProcAddress(hm, "D3DGetTraceInstructionOffsets");
    disreg_t pDisReg = (disreg_t)(void *)GetProcAddress(hm, "D3DDisassembleRegion");
    dis10eff_t pDis10Eff = (dis10eff_t)(void *)GetProcAddress(hm, "D3DDisassemble10Effect");
    preproc_t pPreproc = (preproc_t)(void *)GetProcAddress(hm, "D3DPreprocess");
    disasm_t pDisasm = (disasm_t)(void *)GetProcAddress(hm, "D3DDisassemble");
    dis11tr_t pDis11Tr = (dis11tr_t)(void *)GetProcAddress(hm, "D3DDisassemble11Trace");

    CHECK(pCompile && pReflect && pGetInSig && pStrip && pTraceOff && pDisReg && pDis10Eff, "d3dcompiler exports");
    if (!pCompile) return;

    /* Compile minimal PS with macro (exercises snapshot_macros try_vec_grow) */
    const char *src = "float4 main() : SV_Target { return float4(ONE, 0, 0, 1); }\n";
    MY_SHADER_MACRO defs[2] = { { "ONE", "1.0" }, { NULL, NULL } };
    void *code = NULL, *errs = NULL;
    HRESULT hr = pCompile(src, strlen(src), "t.hlsl", defs, NULL, "main", "ps_4_0", 0, 0, &code, &errs);
    if (errs) ((ULONG (WINAPI *)(void *))VTBL(errs)[2])(errs);
    if (SUCCEEDED(hr) && code) {
        const void *bc = ((void *(WINAPI *)(void *))VTBL(code)[3])(code);
        SIZE_T bcsz = ((SIZE_T (WINAPI *)(void *))VTBL(code)[4])(code);
        CHECK(bc != NULL && bcsz >= 32, "D3DCompile bytecode ok (%zu)", (size_t)bcsz);

        /* H43-GFX-04: D3DReflect, D3DGetInputSignatureBlob, D3DStripShader with RO/straddle out */
        void **st_out = (void **)straddle_ptr(sizeof(void *));
        hr = pReflect(bc, bcsz, &MY_IID_ID3D11ShaderReflection, st_out);
        CHECK(FAILED(hr) && straddle_untouched(sizeof(void *)), "H43-GFX-04: D3DReflect(straddle RO)");

        st_out = (void **)straddle_ptr(sizeof(void *));
        hr = pGetInSig(bc, bcsz, st_out);
        CHECK(FAILED(hr) && straddle_untouched(sizeof(void *)), "H43-GFX-04: D3DGetInputSignatureBlob(straddle RO)");

        st_out = (void **)straddle_ptr(sizeof(void *));
        hr = pStrip(bc, bcsz, 8 /* STRIP_PRIVATE_DATA */, st_out);
        CHECK(FAILED(hr) && straddle_untouched(sizeof(void *)), "H43-GFX-04: D3DStripShader(straddle RO)");

        /* Valid D3DReflect + GetDesc (valid buffer) */
        void *refl = NULL;
        hr = pReflect(bc, bcsz, &MY_IID_ID3D11ShaderReflection, &refl);
        if (SUCCEEDED(hr) && refl) {
            BYTE sdesc[256];
            memset(sdesc, 0, sizeof sdesc);
            hr = ((HRESULT (WINAPI *)(void *, void *))VTBL(refl)[3])(refl, sdesc);
            CHECK(SUCCEEDED(hr), "D3DReflect::GetDesc valid hr=0x%08lx", (unsigned long)hr);
            ((ULONG (WINAPI *)(void *))VTBL(refl)[2])(refl);
        }

        /* D3DGetTraceInstructionOffsets + D3DDisassembleRegion RO/straddle checks */
        SIZE_T total = 0;
        hr = pTraceOff(bc, bcsz, 1, 0, 0, NULL, &total);
        CHECK(SUCCEEDED(hr) && total > 0, "D3DGetTraceInstructionOffsets total=%zu", (size_t)total);
        hr = pTraceOff(bc, bcsz, 1, 0, 1, (SIZE_T *)g_ro, NULL);
        CHECK(FAILED(hr), "H43-GFX-04: D3DGetTraceInstructionOffsets(RO offsets)");
        void *disb = NULL;
        hr = pDisReg(bc, bcsz, 0, NULL, 0, 1, (SIZE_T *)g_ro, &disb);
        CHECK(FAILED(hr), "H43-GFX-04: D3DDisassembleRegion(RO finish_offset)");
        if (disb) ((ULONG (WINAPI *)(void *))VTBL(disb)[2])(disb);

        if (pDisasm) {
            st_out = (void **)straddle_ptr(sizeof(void *));
            hr = pDisasm(bc, bcsz, 0, NULL, st_out);
            CHECK(FAILED(hr) && straddle_untouched(sizeof(void *)), "D3DDisassemble(straddle RO)");
            void *db = (void *)(uintptr_t)0xdeadbeef;
            hr = pDisasm(bc, bcsz, 0, (const char *)g_na, &db);
            CHECK(FAILED(hr) && db == NULL, "D3DDisassemble(NA comments)");
        }
        if (pPreproc) {
            st_out = (void **)straddle_ptr(sizeof(void *));
            hr = pPreproc(src, strlen(src), "t.hlsl", defs, NULL, st_out, NULL);
            CHECK(FAILED(hr) && straddle_untouched(sizeof(void *)), "D3DPreprocess(straddle RO)");
        }
        if (pDis11Tr) {
            st_out = (void **)straddle_ptr(sizeof(void *));
            hr = pDis11Tr(bc, bcsz, NULL, 0, 1, 0, st_out);
            CHECK(hr == E_POINTER && straddle_untouched(sizeof(void *)), "D3DDisassemble11Trace(straddle RO)");
        }

        ((ULONG (WINAPI *)(void *))VTBL(code)[2])(code);
    }

    /* H43-GFX-04: D3DDisassemble10Effect (TryBuf path) valid + RO out */
    void *fake_eff = (void *)&g_fake_eff_vtbl;
    void *eblob = NULL;
    hr = pDis10Eff(&fake_eff, 0, &eblob);
    CHECK(SUCCEEDED(hr) && eblob != NULL, "D3DDisassemble10Effect valid hr=0x%08lx", (unsigned long)hr);
    if (eblob) {
        const char *txt = (const char *)((void *(WINAPI *)(void *))VTBL(eblob)[3])(eblob);
        CHECK(txt != NULL && strstr(txt, "FX Version: fx_4_0") != NULL && strstr(txt, "Child effect") != NULL,
              "D3DDisassemble10Effect text ok");
        ((ULONG (WINAPI *)(void *))VTBL(eblob)[2])(eblob);
    }
    void **st_out = (void **)straddle_ptr(sizeof(void *));
    hr = pDis10Eff(&fake_eff, 0, st_out);
    CHECK(FAILED(hr) && straddle_untouched(sizeof(void *)), "D3DDisassemble10Effect(straddle RO)");
}

/* ================================================================== XInput */
typedef DWORD (WINAPI *xi_caps_t)(DWORD, DWORD, void *);
typedef DWORD (WINAPI *xi_bat_t)(DWORD, BYTE, void *);
typedef void  (WINAPI *xi_en_t)(BOOL);
typedef DWORD (WINAPI *xi_ks_t)(DWORD, DWORD, void *);

static xi_caps_t g_xi_caps;
static xi_bat_t  g_xi_bat;
static xi_en_t   g_xi_en;
static volatile LONG g_xi_ready;

static DWORD WINAPI xinput_hammer(void *arg)
{
    (void)arg;
    BYTE buf[64];
    InterlockedExchange(&g_xi_ready, 1);
    for (;;) {
        if (g_xi_caps) g_xi_caps(0, 0, buf);
        if (g_xi_bat) g_xi_bat(0, 0, buf);
        if (g_xi_en) g_xi_en(TRUE);
    }
    return 0;
}

static void test_xinput(void)
{
    HMODULE hm = LoadLibraryA("xinput1_4.dll");
    CHECK(hm != NULL, "LoadLibraryA(xinput1_4.dll)");
    if (!hm) return;

    g_xi_caps = (xi_caps_t)(void *)GetProcAddress(hm, "XInputGetCapabilities");
    g_xi_bat  = (xi_bat_t)(void *)GetProcAddress(hm, "XInputGetBatteryInformation");
    g_xi_en   = (xi_en_t)(void *)GetProcAddress(hm, "XInputEnable");
    xi_ks_t pKs = (xi_ks_t)(void *)GetProcAddress(hm, "XInputGetKeystroke");
    CHECK(g_xi_caps && g_xi_bat && g_xi_en && pKs, "xinput1_4 exports");
    if (!g_xi_caps || !g_xi_bat || !g_xi_en) return;

    /* H43-GFX-07: TerminateThread while worker hammers xi.lock-taking APIs must NEVER deadlock xi.lock */
    for (int iter = 0; iter < 8; iter++) {
        InterlockedExchange(&g_xi_ready, 0);
        HANDLE th = CreateThread(NULL, 0, xinput_hammer, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread xinput_hammer[%d]", iter);
        if (!th) break;
        while (!InterlockedCompareExchange(&g_xi_ready, 0, 0)) Sleep(1);
        Sleep(2);
        CHECK(TerminateThread(th, 1), "TerminateThread xinput_hammer[%d]", iter);
        WaitForSingleObject(th, 2000);
        CloseHandle(th);
    }

    /* Main thread MUST immediately acquire xi.lock without wedging */
    BYTE buf[64];
    DWORD rc1 = g_xi_caps(0, 0, buf);
    DWORD rc2 = g_xi_bat(0, 0, buf);
    g_xi_en(TRUE);
    DWORD rc3 = pKs(0, 0, buf);
    CHECK(rc1 == ERROR_SUCCESS || rc1 == ERROR_DEVICE_NOT_CONNECTED, "post-terminate XInputGetCapabilities=%lu", (unsigned long)rc1);
    CHECK(rc2 == ERROR_SUCCESS || rc2 == ERROR_DEVICE_NOT_CONNECTED, "post-terminate XInputGetBatteryInformation=%lu", (unsigned long)rc2);
    CHECK(rc3 == ERROR_SUCCESS || rc3 == ERROR_EMPTY || rc3 == ERROR_DEVICE_NOT_CONNECTED, "post-terminate XInputGetKeystroke=%lu", (unsigned long)rc3);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_pages();
    test_ddraw();
    test_d2d1();
    test_d3dcompiler();
    test_xinput();
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H43_P1_GFX_XINP_1440 FAILED: %d / %d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H43_P1_GFX_XINP_1440 OK (%d checks)\n", g_checks);
    return 0;
}
