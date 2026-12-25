/* Hunt-12 Wave 2A regression test (H12G-6, H12G-7, H12G-13 + siblings in src/ddraw.cpp).
 * Covers:
 *  - H12G-6: Device7 off-lock guest writes (11 Get* / state-block methods under concurrent
 *            VirtualProtect race), chunked/non-OOM Device7::Clear (>256 rects), state blocks.
 *  - H12G-7: Full-size desc_size_ok probing on CreateSurface/EnumSurfaces/EnumDisplayModes/
 *            GetDisplayMode, probed guest reads/writes across SurfIface/Clipper/DDImpl/DD7Iface/
 *            Palette, and zero object/DirectDraw refcount leak-on-fault in CreatePalette,
 *            DuplicateSurface, CreateSurface.
 *  - H12G-13: tt_probe_com_slots + tt::AppCall + tt::UnwindUndo on SetPrivateData/FreePrivateData/
 *             surface teardown, EnumAttachedSurfaces, EnumSurfaces, EnumDisplayModes,
 *             Device7::EnumTextureFormats, IDirect3D::EnumDevices, DirectDrawEnumerate(Ex)A.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ddraw.h>
#include <d3d.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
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
typedef HRESULT (WINAPI *pfn_DirectDrawEnumerateA)(LPDDENUMCALLBACKA, void *);
typedef HRESULT (WINAPI *pfn_DirectDrawEnumerateExA)(LPDDENUMCALLBACKEXA, void *, DWORD);
typedef HRESULT (WINAPI *pfn_Direct3DCreateDevice)(const GUID *, void *, void *, void **, void *);

#define CUSTOM_UNWIND_EXC 0xE0001440u

static jmp_buf g_jb;
static volatile LONG g_catch_av;
static volatile LONG g_catch_custom;
static volatile LONG g_custom_hits;
static volatile DWORD g_last_exc;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_ACCESS_VIOLATION && g_catch_av) {
        g_catch_av = 0;
        g_last_exc = code;
        longjmp(g_jb, 1);
    }
    if (code == CUSTOM_UNWIND_EXC && g_catch_custom && g_custom_hits < 8) {
        g_custom_hits++;
        g_last_exc = code;
        longjmp(g_jb, 2);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_NO_AV(call, want_hr, desc) do { \
    HRESULT hr_ = (HRESULT)0xDEAD1440u; \
    g_last_exc = 0; \
    if (!setjmp(g_jb)) { \
        g_catch_av = 1; \
        hr_ = (call); \
        g_catch_av = 0; \
    } else { \
        g_catch_av = 0; \
    } \
    CHECK(g_last_exc == 0 && hr_ == (HRESULT)(want_hr), "%s: exc=%#lx hr=%#lx want=%#lx", \
          (desc), (unsigned long)g_last_exc, (unsigned long)hr_, (unsigned long)(want_hr)); \
} while (0)

static ULONG get_refs(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static IDirectDrawSurface7 *make_surf(IDirectDraw7 *dd7, DWORD caps, DWORD caps2, DWORD w, DWORD h)
{
    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = caps;
    sd.ddsCaps.dwCaps2 = caps2;
    sd.dwWidth = w;
    sd.dwHeight = h;
    sd.ddpfPixelFormat.dwSize = sizeof(sd.ddpfPixelFormat);
    if (caps & DDSCAPS_ZBUFFER) {
        sd.ddpfPixelFormat.dwFlags = DDPF_ZBUFFER;
        sd.ddpfPixelFormat.dwZBufferBitDepth = 16;
        sd.ddpfPixelFormat.dwZBitMask = 0xFFFFu;
    } else {
        sd.ddpfPixelFormat.dwFlags = DDPF_RGB;
        sd.ddpfPixelFormat.dwRGBBitCount = 32;
        sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
        sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
        sd.ddpfPixelFormat.dwBBitMask = 0x000000FFu;
    }
    IDirectDrawSurface7 *s = NULL;
    HRESULT hr = IDirectDraw7_CreateSurface(dd7, &sd, &s, NULL);
    CHECK(hr == DD_OK && s != NULL, "make_surf caps=%#lx hr=%#lx", (unsigned long)caps, (unsigned long)hr);
    return s;
}

static HRESULT WINAPI noop_enum_modes(LPDDSURFACEDESC2 d, void *ctx) { (void)d; (void)ctx; return DDENUMRET_CANCEL; }
static HRESULT WINAPI noop_enum_surfs(IDirectDrawSurface7 *s, LPDDSURFACEDESC2 d, void *ctx)
{
    (void)d; (void)ctx;
    if (s) IDirectDrawSurface7_Release(s);
    return DDENUMRET_CANCEL;
}

/* ---- H12G-7: Full-size desc_size_ok, probed reads/writes, zero leak-on-fault ---- */
static void test_h12g7(IDirectDraw7 *dd7, BYTE *two_pages, BYTE *noacc)
{
    /* Guard-page truncated DDSURFACEDESC2: only first 4 bytes (dwSize) mapped, rest PAGE_NOACCESS */
    DDSURFACEDESC2 *trunc_sd = (DDSURFACEDESC2 *)(two_pages + 4096 - sizeof(DWORD));
    trunc_sd->dwSize = sizeof(DDSURFACEDESC2);

    IDirectDrawSurface7 *out_s = NULL;
    EXPECT_NO_AV(IDirectDraw7_CreateSurface(dd7, trunc_sd, &out_s, NULL), DDERR_INVALIDPARAMS, "CreateSurface trunc desc");
    EXPECT_NO_AV(IDirectDraw7_EnumSurfaces(dd7, DDENUMSURFACES_DOESEXIST | DDENUMSURFACES_MATCH, trunc_sd, NULL, noop_enum_surfs),
                 DDERR_INVALIDPARAMS, "EnumSurfaces DOESEXIST trunc desc");
    EXPECT_NO_AV(IDirectDraw7_EnumSurfaces(dd7, DDENUMSURFACES_CANBECREATED | DDENUMSURFACES_MATCH, trunc_sd, NULL, noop_enum_surfs),
                 DDERR_INVALIDPARAMS, "EnumSurfaces CANBECREATED trunc desc");
    EXPECT_NO_AV(IDirectDraw7_EnumDisplayModes(dd7, 0, trunc_sd, NULL, noop_enum_modes),
                 DDERR_INVALIDPARAMS, "EnumDisplayModes trunc desc");
    EXPECT_NO_AV(IDirectDraw7_GetDisplayMode(dd7, trunc_sd), DDERR_INVALIDPARAMS, "GetDisplayMode trunc desc");

    /* Unwritable output pointers across DD7, Surface7, Clipper, Palette */
    IDirectDrawSurface7 *tex = make_surf(dd7, DDSCAPS_TEXTURE, DDSCAPS2_TEXTUREMANAGE, 16, 16);
    if (tex) {
        EXPECT_NO_AV(IDirectDrawSurface7_GetPriority(tex, (DWORD *)noacc), DDERR_INVALIDPARAMS, "Surf::GetPriority noacc");
        EXPECT_NO_AV(IDirectDrawSurface7_GetLOD(tex, (DWORD *)noacc), DDERR_INVALIDPARAMS, "Surf::GetLOD noacc");
        IDirectDrawSurface7_Release(tex);
    }

    IDirectDrawClipper *clip = NULL;
    EXPECT_NO_AV(IDirectDraw7_CreateClipper(dd7, 0, (IDirectDrawClipper **)noacc, NULL), DDERR_INVALIDPARAMS, "CreateClipper noacc out");
    CHECK(IDirectDraw7_CreateClipper(dd7, 0, &clip, NULL) == DD_OK && clip, "CreateClipper valid");
    if (clip) {
        EXPECT_NO_AV(IDirectDrawClipper_GetHWnd(clip, (HWND *)noacc), DDERR_INVALIDPARAMS, "Clipper::GetHWnd noacc");
        EXPECT_NO_AV(IDirectDrawClipper_IsClipListChanged(clip, (BOOL *)noacc), DDERR_INVALIDPARAMS, "Clipper::IsClipListChanged noacc");
        EXPECT_NO_AV(IDirectDrawClipper_QueryInterface(clip, &IID_IUnknown, (void **)noacc), E_POINTER, "Clipper::QI noacc out");
        EXPECT_NO_AV(IDirectDrawClipper_QueryInterface(clip, (REFIID)noacc, (void **)&out_s), E_POINTER, "Clipper::QI noacc riid");
        IDirectDrawClipper_Release(clip);
    }

    /* CreatePalette & DuplicateSurface & CreateSurface: zero refcount leak on bad input/out */
    ULONG dd_refs_before = get_refs((IUnknown *)dd7);
    PALETTEENTRY pal_entries[256];
    memset(pal_entries, 0, sizeof(pal_entries));
    IDirectDrawPalette *pal = (IDirectDrawPalette *)(uintptr_t)0x1234;
    EXPECT_NO_AV(IDirectDraw7_CreatePalette(dd7, DDPCAPS_8BIT, (PALETTEENTRY *)noacc, &pal, NULL),
                 DDERR_INVALIDPARAMS, "CreatePalette noacc entries");
    CHECK(pal == NULL, "CreatePalette zeroes *out on error");
    CHECK(get_refs((IUnknown *)dd7) == dd_refs_before, "CreatePalette bad entries no DD ref leak (%lu vs %lu)",
          (unsigned long)get_refs((IUnknown *)dd7), (unsigned long)dd_refs_before);

    /* Truncated palette entries (only 16 bytes readable before PAGE_NOACCESS, needs 1024) */
    PALETTEENTRY *trunc_e = (PALETTEENTRY *)(two_pages + 4096 - 16);
    EXPECT_NO_AV(IDirectDraw7_CreatePalette(dd7, DDPCAPS_8BIT, trunc_e, &pal, NULL),
                 DDERR_INVALIDPARAMS, "CreatePalette trunc entries");
    CHECK(get_refs((IUnknown *)dd7) == dd_refs_before, "CreatePalette trunc entries no DD ref leak");

    EXPECT_NO_AV(IDirectDraw7_CreatePalette(dd7, DDPCAPS_8BIT, pal_entries, (IDirectDrawPalette **)noacc, NULL),
                 DDERR_INVALIDPARAMS, "CreatePalette noacc out");
    CHECK(get_refs((IUnknown *)dd7) == dd_refs_before, "CreatePalette bad out no DD ref leak");

    /* Palette::QueryInterface bad pointers */
    CHECK(IDirectDraw7_CreatePalette(dd7, DDPCAPS_8BIT, pal_entries, &pal, NULL) == DD_OK && pal, "CreatePalette valid");
    if (pal) {
        EXPECT_NO_AV(IDirectDrawPalette_QueryInterface(pal, &IID_IUnknown, (void **)noacc), E_POINTER, "Palette::QI noacc out");
        EXPECT_NO_AV(IDirectDrawPalette_QueryInterface(pal, (REFIID)noacc, (void **)&out_s), E_POINTER, "Palette::QI noacc riid");
        IDirectDrawPalette_Release(pal);
    }

    IDirectDrawSurface7 *s = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
    if (s) {
        ULONG r0 = get_refs((IUnknown *)dd7);
        EXPECT_NO_AV(IDirectDraw7_DuplicateSurface(dd7, s, (IDirectDrawSurface7 **)noacc),
                     DDERR_INVALIDPARAMS, "DuplicateSurface noacc out");
        CHECK(get_refs((IUnknown *)dd7) == r0, "DuplicateSurface bad out no DD ref leak (%lu vs %lu)",
              (unsigned long)get_refs((IUnknown *)dd7), (unsigned long)r0);

        DDSURFACEDESC2 valid_sd;
        memset(&valid_sd, 0, sizeof(valid_sd));
        valid_sd.dwSize = sizeof(valid_sd);
        valid_sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
        valid_sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
        valid_sd.dwWidth = 8; valid_sd.dwHeight = 8;
        EXPECT_NO_AV(IDirectDraw7_CreateSurface(dd7, &valid_sd, (IDirectDrawSurface7 **)noacc, NULL),
                     DDERR_INVALIDPARAMS, "CreateSurface noacc out");
        CHECK(get_refs((IUnknown *)dd7) == r0, "CreateSurface bad out no DD ref leak");

        HDC dc = NULL;
        CHECK(IDirectDrawSurface7_GetDC(s, &dc) == DD_OK && dc, "GetDC valid");
        if (dc) {
            EXPECT_NO_AV(IDirectDraw7_GetSurfaceFromDC(dd7, dc, (IDirectDrawSurface7 **)noacc),
                         DDERR_INVALIDPARAMS, "GetSurfaceFromDC noacc out");
            IDirectDrawSurface7_ReleaseDC(s, dc);
        }
        IDirectDrawSurface7_Release(s);
    }

    /* DDImpl::GetCaps, GetFourCCCodes, GetGDISurface, GetMonitorFrequency, GetScanLine, GetVerticalBlankStatus, GetDeviceIdentifier */
    DDCAPS *trunc_caps = (DDCAPS *)(two_pages + 4096 - sizeof(DWORD));
    trunc_caps->dwSize = sizeof(DDCAPS);
    EXPECT_NO_AV(IDirectDraw7_GetCaps(dd7, (DDCAPS *)noacc, NULL), DDERR_INVALIDPARAMS, "GetCaps noacc hal");
    EXPECT_NO_AV(IDirectDraw7_GetCaps(dd7, trunc_caps, NULL), DDERR_INVALIDPARAMS, "GetCaps trunc hal");
    EXPECT_NO_AV(IDirectDraw7_GetCaps(dd7, NULL, trunc_caps), DDERR_INVALIDPARAMS, "GetCaps trunc hel");

    DWORD ncc = 4;
    EXPECT_NO_AV(IDirectDraw7_GetFourCCCodes(dd7, (DWORD *)noacc, NULL), DDERR_INVALIDPARAMS, "GetFourCCCodes noacc n");
    EXPECT_NO_AV(IDirectDraw7_GetFourCCCodes(dd7, &ncc, (DWORD *)noacc), DDERR_INVALIDPARAMS, "GetFourCCCodes noacc codes");

    EXPECT_NO_AV(IDirectDraw7_GetGDISurface(dd7, (IDirectDrawSurface7 **)noacc), DDERR_INVALIDPARAMS, "GetGDISurface noacc");
    EXPECT_NO_AV(IDirectDraw7_GetMonitorFrequency(dd7, (DWORD *)noacc), DDERR_INVALIDPARAMS, "GetMonitorFrequency noacc");
    EXPECT_NO_AV(IDirectDraw7_GetScanLine(dd7, (DWORD *)noacc), DDERR_INVALIDPARAMS, "GetScanLine noacc");
    EXPECT_NO_AV(IDirectDraw7_GetVerticalBlankStatus(dd7, (BOOL *)noacc), DDERR_INVALIDPARAMS, "GetVerticalBlankStatus noacc");

    DDDEVICEIDENTIFIER2 *trunc_id = (DDDEVICEIDENTIFIER2 *)(two_pages + 4096 - 16);
    EXPECT_NO_AV(IDirectDraw7_GetDeviceIdentifier(dd7, (DDDEVICEIDENTIFIER2 *)noacc, 0), DDERR_INVALIDPARAMS, "GetDeviceIdentifier noacc");
    EXPECT_NO_AV(IDirectDraw7_GetDeviceIdentifier(dd7, trunc_id, 0), DDERR_INVALIDPARAMS, "GetDeviceIdentifier trunc");
}

/* ---- H12G-13: COM slot probes, AppCall, UnwindUndo on private data & enum callbacks ---- */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG addrefs;
    LONG releases;
    int throw_on_addref;
    int throw_on_release;
} TrackUnk;

static HRESULT WINAPI trk_qi(IUnknown *self, REFIID riid, void **out) { (void)self; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI trk_addref(IUnknown *self)
{
    TrackUnk *u = (TrackUnk *)self;
    u->addrefs++;
    if (u->throw_on_addref) RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    return (ULONG)(u->addrefs + 1);
}
static ULONG WINAPI trk_release(IUnknown *self)
{
    TrackUnk *u = (TrackUnk *)self;
    u->releases++;
    if (u->throw_on_release) RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    return 0;
}
static IUnknownVtbl g_trk_vtbl = { trk_qi, trk_addref, trk_release };

static const GUID kTag1 = { 0x14400001, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
static const GUID kTag2 = { 0x14400002, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
static const GUID kTag3 = { 0x14400003, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };

typedef struct {
    IDirectDrawSurface7 *drop_on_first;
} CancelDropCtx;

static HRESULT WINAPI cancel_and_drop_cb(IDirectDrawSurface7 *s, LPDDSURFACEDESC2 d, void *ctx)
{
    (void)d;
    CancelDropCtx *cc = (CancelDropCtx *)ctx;
    if (s) IDirectDrawSurface7_Release(s);
    if (cc && cc->drop_on_first) {
        IDirectDrawSurface7 *victim = cc->drop_on_first;
        cc->drop_on_first = NULL;
        IDirectDrawSurface7_Release(victim);
    }
    return DDENUMRET_CANCEL;
}

static int g_enum_hits;
static HRESULT WINAPI unwind_surf_cb(IDirectDrawSurface7 *s, LPDDSURFACEDESC2 d, void *ctx)
{
    (void)d; (void)ctx;
    g_enum_hits++;
    if (s) IDirectDrawSurface7_Release(s); /* callback owns its ref */
    RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    return DDENUMRET_OK;
}
static HRESULT WINAPI unwind_mode_cb(LPDDSURFACEDESC2 d, void *ctx)
{
    (void)d; (void)ctx;
    g_enum_hits++;
    RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    return DDENUMRET_OK;
}
static HRESULT WINAPI unwind_texfmt_cb(DDPIXELFORMAT *pf, void *ctx)
{
    (void)pf; (void)ctx;
    g_enum_hits++;
    RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    return D3DENUMRET_OK;
}
static HRESULT WINAPI unwind_d3ddev_cb(GUID *g, LPSTR desc, LPSTR name, void *hal, void *hel, void *ctx)
{
    (void)g; (void)desc; (void)name; (void)hal; (void)hel; (void)ctx;
    g_enum_hits++;
    RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    return D3DENUMRET_OK;
}
static BOOL WINAPI unwind_dde_cb(GUID *g, LPSTR desc, LPSTR name, void *ctx)
{
    (void)g; (void)desc; (void)name; (void)ctx;
    g_enum_hits++;
    RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    return TRUE;
}
static BOOL WINAPI unwind_ddeex_cb(GUID *g, LPSTR desc, LPSTR name, void *ctx, HMONITOR hm)
{
    (void)g; (void)desc; (void)name; (void)ctx; (void)hm;
    g_enum_hits++;
    RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    return TRUE;
}

static void test_h12g13(HMODULE hdd, IDirectDraw7 *dd7, IDirect3DDevice7 *dev7, BYTE *noacc)
{
    /* 1. Bad COM vtables rejected by SetPrivateData(DDSPD_IUNKNOWNPOINTER) without AV */
    IDirectDrawSurface7 *s = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
    CHECK(s != NULL, "create surf for H12G-13");
    if (!s) return;

    void *null_vtbl_obj = NULL;
    void *bad_vtbl_obj = noacc;
    IUnknownVtbl null_addref_vtbl = { trk_qi, NULL, trk_release };
    IUnknownVtbl null_release_vtbl = { trk_qi, trk_addref, NULL };
    IUnknown obj_null_addref = { &null_addref_vtbl };
    IUnknown obj_null_release = { &null_release_vtbl };
    EXPECT_NO_AV(IDirectDrawSurface7_SetPrivateData(s, &kTag1, &null_vtbl_obj, sizeof(void *), DDSPD_IUNKNOWNPOINTER),
                 DDERR_INVALIDPARAMS, "SetPrivateData NULL vtbl");
    EXPECT_NO_AV(IDirectDrawSurface7_SetPrivateData(s, &kTag1, &bad_vtbl_obj, sizeof(void *), DDSPD_IUNKNOWNPOINTER),
                 DDERR_INVALIDPARAMS, "SetPrivateData noacc vtbl");
    EXPECT_NO_AV(IDirectDrawSurface7_SetPrivateData(s, &kTag1, &obj_null_addref, sizeof(void *), DDSPD_IUNKNOWNPOINTER),
                 DDERR_INVALIDPARAMS, "SetPrivateData NULL AddRef slot");
    EXPECT_NO_AV(IDirectDrawSurface7_SetPrivateData(s, &kTag1, &obj_null_release, sizeof(void *), DDSPD_IUNKNOWNPOINTER),
                 DDERR_INVALIDPARAMS, "SetPrivateData NULL Release slot");

    /* 2. Win11 GetPrivateData parity preserved (no AddRef on GetPrivateData) */
    TrackUnk u_ok = { &g_trk_vtbl, 0, 0, 0, 0 };
    CHECK(IDirectDrawSurface7_SetPrivateData(s, &kTag1, &u_ok, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK && u_ok.addrefs == 1,
          "SetPrivateData valid IUnk addrefs=%ld", u_ok.addrefs);
    void *got_unk = NULL;
    DWORD psz = sizeof(void *);
    CHECK(IDirectDrawSurface7_GetPrivateData(s, &kTag1, &got_unk, &psz) == DD_OK && got_unk == &u_ok && u_ok.addrefs == 1,
          "GetPrivateData Win11 no-AddRef parity addrefs=%ld", u_ok.addrefs);
    CHECK(IDirectDrawSurface7_FreePrivateData(s, &kTag1) == DD_OK && u_ok.releases == 1,
          "FreePrivateData releases=%ld", u_ok.releases);

    /* 3. SetPrivateData SEH unwind inside AddRef(): must NOT leak surface pin ref */
    TrackUnk u_throw_add = { &g_trk_vtbl, 0, 0, 1, 0 };
    g_last_exc = 0; g_custom_hits = 0;
    if (!setjmp(g_jb)) {
        g_catch_custom = 1;
        IDirectDrawSurface7_SetPrivateData(s, &kTag1, &u_throw_add, sizeof(void *), DDSPD_IUNKNOWNPOINTER);
        g_catch_custom = 0;
    } else {
        g_catch_custom = 0;
    }
    CHECK(g_last_exc == CUSTOM_UNWIND_EXC, "SetPrivateData AddRef unwind caught");
    CHECK(get_refs((IUnknown *)s) == 1, "SetPrivateData AddRef unwind no surf pin leak (refs=%lu)",
          (unsigned long)get_refs((IUnknown *)s));

    /* 4. SetPrivateData SEH unwind inside old Release() on replace: must NOT leak surface pin ref */
    TrackUnk u_throw_rel = { &g_trk_vtbl, 0, 0, 0, 1 };
    TrackUnk u_rep = { &g_trk_vtbl, 0, 0, 0, 0 };
    CHECK(IDirectDrawSurface7_SetPrivateData(s, &kTag1, &u_throw_rel, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK,
          "SetPrivateData install u_throw_rel");
    g_last_exc = 0; g_custom_hits = 0;
    if (!setjmp(g_jb)) {
        g_catch_custom = 1;
        IDirectDrawSurface7_SetPrivateData(s, &kTag1, &u_rep, sizeof(void *), DDSPD_IUNKNOWNPOINTER);
        g_catch_custom = 0;
    } else {
        g_catch_custom = 0;
    }
    CHECK(g_last_exc == CUSTOM_UNWIND_EXC && u_throw_rel.releases == 1, "SetPrivateData old Release unwind caught");
    CHECK(get_refs((IUnknown *)s) == 1, "SetPrivateData replace unwind no surf pin leak (refs=%lu)",
          (unsigned long)get_refs((IUnknown *)s));
    CHECK(IDirectDrawSurface7_Release(s) == 0 && u_rep.releases == 1, "final release after replace unwind");

    /* 5. surf_release_impl SEH unwind with 2 private-data IUnknowns: must NOT leak DD ref AND must release other IUnknown */
    ULONG dd_refs_pre = get_refs((IUnknown *)dd7);
    IDirectDrawSurface7 *s2 = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
    CHECK(s2 != NULL, "create s2");
    if (s2) {
        TrackUnk u1 = { &g_trk_vtbl, 0, 0, 0, 1 };
        TrackUnk u2 = { &g_trk_vtbl, 0, 0, 0, 1 };
        CHECK(IDirectDrawSurface7_SetPrivateData(s2, &kTag1, &u1, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK, "set u1");
        CHECK(IDirectDrawSurface7_SetPrivateData(s2, &kTag2, &u2, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK, "set u2");
        /* Only one throws so the other must still be released cleanly on unwind! */
        u1.throw_on_release = 0;
        u2.throw_on_release = 1;
        g_last_exc = 0; g_custom_hits = 0;
        if (!setjmp(g_jb)) {
            g_catch_custom = 1;
            IDirectDrawSurface7_Release(s2);
            g_catch_custom = 0;
        } else {
            g_catch_custom = 0;
        }
        CHECK(g_last_exc == CUSTOM_UNWIND_EXC, "surf_release_impl unwind caught");
        CHECK(u1.releases == 1 && u2.releases == 1, "surf_release_impl released both private IUnks (u1=%ld u2=%ld)",
              u1.releases, u2.releases);
        CHECK(get_refs((IUnknown *)dd7) == dd_refs_pre, "surf_release_impl unwind no DD ref leak (%lu vs %lu)",
              (unsigned long)get_refs((IUnknown *)dd7), (unsigned long)dd_refs_pre);
    }

    /* 5b. R1-1a: parent DD7 surface with attached child whose private-data Release() unwinds
     *     must still release parent's private-data IUnknown and DD7 refcount */
    {
        ULONG dd_refs_r1a = get_refs((IUnknown *)dd7);
        IDirectDrawSurface7 *parent = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
        IDirectDrawSurface7 *child = make_surf(dd7, DDSCAPS_ZBUFFER | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
        if (parent && child) {
            TrackUnk u_parent = { &g_trk_vtbl, 0, 0, 0, 0 };
            TrackUnk u_child = { &g_trk_vtbl, 0, 0, 0, 1 };
            CHECK(IDirectDrawSurface7_SetPrivateData(parent, &kTag1, &u_parent, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK, "r1a set u_parent");
            CHECK(IDirectDrawSurface7_SetPrivateData(child, &kTag1, &u_child, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK, "r1a set u_child");
            CHECK(IDirectDrawSurface7_AddAttachedSurface(parent, child) == DD_OK, "r1a attach child");
            /* Drop caller's ref on child so parent's teardown triggers child's final Release() */
            IDirectDrawSurface7_Release(child);
            g_last_exc = 0; g_custom_hits = 0;
            if (!setjmp(g_jb)) {
                g_catch_custom = 1;
                IDirectDrawSurface7_Release(parent);
                g_catch_custom = 0;
            } else {
                g_catch_custom = 0;
            }
            CHECK(g_last_exc == CUSTOM_UNWIND_EXC && u_child.releases == 1, "r1a child unwind caught (uc=%ld)", u_child.releases);
            CHECK(u_parent.releases == 1, "r1a parent private IUnk still released (up=%ld)", u_parent.releases);
            CHECK(get_refs((IUnknown *)dd7) == dd_refs_r1a, "r1a no DD7 ref leak (%lu vs %lu)",
                  (unsigned long)get_refs((IUnknown *)dd7), (unsigned long)dd_refs_r1a);
        } else {
            if (child) IDirectDrawSurface7_Release(child);
            if (parent) IDirectDrawSurface7_Release(parent);
        }
    }

    /* 5c. R1-1b: cascaded SEH unwind across 2 unwinding private-data IUnknowns on one surface
     *     must still release the 3rd remaining IUnknown */
    {
        ULONG dd_refs_r1b = get_refs((IUnknown *)dd7);
        IDirectDrawSurface7 *s3 = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
        if (s3) {
            TrackUnk u0 = { &g_trk_vtbl, 0, 0, 0, 0 };
            TrackUnk u1 = { &g_trk_vtbl, 0, 0, 0, 1 };
            TrackUnk u2 = { &g_trk_vtbl, 0, 0, 0, 1 };
            CHECK(IDirectDrawSurface7_SetPrivateData(s3, &kTag1, &u0, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK, "r1b set u0");
            CHECK(IDirectDrawSurface7_SetPrivateData(s3, &kTag2, &u1, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK, "r1b set u1");
            CHECK(IDirectDrawSurface7_SetPrivateData(s3, &kTag3, &u2, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK, "r1b set u2");
            g_last_exc = 0; g_custom_hits = 0;
            if (!setjmp(g_jb)) {
                g_catch_custom = 1;
                IDirectDrawSurface7_Release(s3);
                g_catch_custom = 0;
            } else {
                g_catch_custom = 0;
            }
            CHECK(g_custom_hits == 2, "r1b caught both cascaded unwinds (hits=%ld)", g_custom_hits);
            CHECK(u0.releases == 1 && u1.releases == 1 && u2.releases == 1,
                  "r1b all 3 private IUnks released (u0=%ld u1=%ld u2=%ld)", u0.releases, u1.releases, u2.releases);
            CHECK(get_refs((IUnknown *)dd7) == dd_refs_r1b, "r1b no DD7 ref leak (%lu vs %lu)",
                  (unsigned long)get_refs((IUnknown *)dd7), (unsigned long)dd_refs_r1b);
        }
    }

    /* 6. EnumAttachedSurfaces SEH unwind: must NOT leak remaining attached surface refs */
    IDirectDrawSurface7 *host = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
    IDirectDrawSurface7 *z1 = make_surf(dd7, DDSCAPS_ZBUFFER | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
    IDirectDrawSurface7 *z2 = make_surf(dd7, DDSCAPS_ZBUFFER | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
    if (host && z1 && z2) {
        CHECK(IDirectDrawSurface7_AddAttachedSurface(host, z1) == DD_OK, "attach z1");
        CHECK(IDirectDrawSurface7_AddAttachedSurface(host, z2) == DD_OK, "attach z2");
        ULONG z2_before = get_refs((IUnknown *)z2);
        g_enum_hits = 0; g_last_exc = 0; g_custom_hits = 0;
        if (!setjmp(g_jb)) {
            g_catch_custom = 1;
            IDirectDrawSurface7_EnumAttachedSurfaces(host, NULL, unwind_surf_cb);
            g_catch_custom = 0;
        } else {
            g_catch_custom = 0;
        }
        CHECK(g_last_exc == CUSTOM_UNWIND_EXC && g_enum_hits == 1, "EnumAttachedSurfaces unwind caught");
        CHECK(get_refs((IUnknown *)z2) == z2_before, "EnumAttachedSurfaces unwind no z2 ref leak (%lu vs %lu)",
              (unsigned long)get_refs((IUnknown *)z2), (unsigned long)z2_before);
        EXPECT_NO_AV(IDirectDrawSurface7_EnumAttachedSurfaces(host, NULL, (LPDDENUMSURFACESCALLBACK7)noacc),
                     DDERR_INVALIDPARAMS, "EnumAttachedSurfaces bad cb");
        IDirectDrawSurface7_DeleteAttachedSurface(host, 0, z2);
        IDirectDrawSurface7_DeleteAttachedSurface(host, 0, z1);
    }
    if (z2) IDirectDrawSurface7_Release(z2);
    if (z1) IDirectDrawSurface7_Release(z1);
    if (host) IDirectDrawSurface7_Release(host);

    /* 7. DDImpl::EnumSurfaces(DOESEXIST) SEH unwind: must NOT leak remaining surface refs */
    IDirectDrawSurface7 *ea = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
    IDirectDrawSurface7 *eb = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
    if (ea && eb) {
        ULONG eb_before = get_refs((IUnknown *)eb);
        g_enum_hits = 0; g_last_exc = 0; g_custom_hits = 0;
        if (!setjmp(g_jb)) {
            g_catch_custom = 1;
            IDirectDraw7_EnumSurfaces(dd7, DDENUMSURFACES_DOESEXIST | DDENUMSURFACES_ALL, NULL, NULL, unwind_surf_cb);
            g_catch_custom = 0;
        } else {
            g_catch_custom = 0;
        }
        CHECK(g_last_exc == CUSTOM_UNWIND_EXC && g_enum_hits == 1, "EnumSurfaces DOESEXIST unwind caught");
        CHECK(get_refs((IUnknown *)eb) == eb_before, "EnumSurfaces DOESEXIST unwind no eb ref leak (%lu vs %lu)",
              (unsigned long)get_refs((IUnknown *)eb), (unsigned long)eb_before);
        EXPECT_NO_AV(IDirectDraw7_EnumSurfaces(dd7, DDENUMSURFACES_DOESEXIST | DDENUMSURFACES_ALL, NULL, NULL, (LPDDENUMSURFACESCALLBACK7)noacc),
                     DDERR_INVALIDPARAMS, "EnumSurfaces bad cb");
    }
    if (eb) IDirectDrawSurface7_Release(eb);
    if (ea) IDirectDrawSurface7_Release(ea);

    /* 7b. R1-2: EnumSurfaces cancel where an un-enumerated surface's final Release() unwinds
     *     must still release the subsequent un-enumerated surface (zero ref leak) */
    {
        IDirectDrawSurface7 *es0 = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
        IDirectDrawSurface7 *es1 = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
        IDirectDrawSurface7 *es2 = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 0, 16, 16);
        if (es0 && es1 && es2) {
            TrackUnk u_es1 = { &g_trk_vtbl, 0, 0, 0, 1 };
            CHECK(IDirectDrawSurface7_SetPrivateData(es1, &kTag1, &u_es1, sizeof(void *), DDSPD_IUNKNOWNPOINTER) == DD_OK, "r1-2 set u_es1");
            ULONG es2_before = get_refs((IUnknown *)es2);
            CancelDropCtx cc = { es1 };
            g_last_exc = 0; g_custom_hits = 0;
            if (!setjmp(g_jb)) {
                g_catch_custom = 1;
                IDirectDraw7_EnumSurfaces(dd7, DDENUMSURFACES_DOESEXIST | DDENUMSURFACES_ALL, NULL, &cc, cancel_and_drop_cb);
                g_catch_custom = 0;
            } else {
                g_catch_custom = 0;
            }
            CHECK(g_last_exc == CUSTOM_UNWIND_EXC && u_es1.releases == 1, "r1-2 un-enumerated final Release unwind caught (u=%ld)", u_es1.releases);
            CHECK(get_refs((IUnknown *)es2) == es2_before, "r1-2 next un-enumerated surface no ref leak (%lu vs %lu)",
                  (unsigned long)get_refs((IUnknown *)es2), (unsigned long)es2_before);
            IDirectDrawSurface7_Release(es2);
            if (cc.drop_on_first) IDirectDrawSurface7_Release(cc.drop_on_first);
            IDirectDrawSurface7_Release(es0);
        } else {
            if (es2) IDirectDrawSurface7_Release(es2);
            if (es1) IDirectDrawSurface7_Release(es1);
            if (es0) IDirectDrawSurface7_Release(es0);
        }
    }

    /* 8. EnumDisplayModes & EnumSurfaces(CANBECREATED) SEH unwind + bad cb */
    g_enum_hits = 0; g_last_exc = 0; g_custom_hits = 0;
    if (!setjmp(g_jb)) {
        g_catch_custom = 1;
        IDirectDraw7_EnumDisplayModes(dd7, 0, NULL, NULL, unwind_mode_cb);
        g_catch_custom = 0;
    } else {
        g_catch_custom = 0;
    }
    CHECK(g_last_exc == CUSTOM_UNWIND_EXC && g_enum_hits == 1, "EnumDisplayModes unwind caught");
    EXPECT_NO_AV(IDirectDraw7_EnumDisplayModes(dd7, 0, NULL, NULL, (LPDDENUMMODESCALLBACK2)noacc),
                 DDERR_INVALIDPARAMS, "EnumDisplayModes bad cb");

    DDSURFACEDESC2 cbc;
    memset(&cbc, 0, sizeof(cbc));
    cbc.dwSize = sizeof(cbc);
    cbc.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
    cbc.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    cbc.dwWidth = 16; cbc.dwHeight = 16;
    g_enum_hits = 0; g_last_exc = 0; g_custom_hits = 0;
    if (!setjmp(g_jb)) {
        g_catch_custom = 1;
        IDirectDraw7_EnumSurfaces(dd7, DDENUMSURFACES_CANBECREATED | DDENUMSURFACES_MATCH, &cbc, NULL, unwind_surf_cb);
        g_catch_custom = 0;
    } else {
        g_catch_custom = 0;
    }
    CHECK(g_last_exc == CUSTOM_UNWIND_EXC && g_enum_hits == 1, "EnumSurfaces CANBECREATED unwind caught");

    /* 9. Device7::EnumTextureFormats SEH unwind: must NOT leak Device7 ref */
    if (dev7) {
        ULONG d_before = get_refs((IUnknown *)dev7);
        g_enum_hits = 0; g_last_exc = 0; g_custom_hits = 0;
        if (!setjmp(g_jb)) {
            g_catch_custom = 1;
            IDirect3DDevice7_EnumTextureFormats(dev7, unwind_texfmt_cb, NULL);
            g_catch_custom = 0;
        } else {
            g_catch_custom = 0;
        }
        CHECK(g_last_exc == CUSTOM_UNWIND_EXC && g_enum_hits == 1, "Device7::EnumTextureFormats unwind caught");
        CHECK(get_refs((IUnknown *)dev7) == d_before, "Device7::EnumTextureFormats unwind no dev ref leak (%lu vs %lu)",
              (unsigned long)get_refs((IUnknown *)dev7), (unsigned long)d_before);
    }

    /* 10. IDirect3D::EnumDevices, DirectDrawEnumerateA, DirectDrawEnumerateExA SEH unwind */
    pfn_DirectDrawCreate pDDC = (pfn_DirectDrawCreate)GetProcAddress(hdd, "DirectDrawCreate");
    if (pDDC) {
        IDirectDraw *dd1 = NULL;
        if (pDDC(NULL, &dd1, NULL) == DD_OK && dd1) {
            IDirect3D *d3d1 = NULL;
            if (IDirectDraw_QueryInterface(dd1, &IID_IDirect3D, (void **)&d3d1) == S_OK && d3d1) {
                EXPECT_NO_AV(IDirect3D_EnumDevices(d3d1, (LPD3DENUMDEVICESCALLBACK)noacc, NULL),
                             DDERR_INVALIDPARAMS, "IDirect3D::EnumDevices bad cb");
                g_enum_hits = 0; g_last_exc = 0; g_custom_hits = 0;
                if (!setjmp(g_jb)) {
                    g_catch_custom = 1;
                    IDirect3D_EnumDevices(d3d1, (LPD3DENUMDEVICESCALLBACK)unwind_d3ddev_cb, NULL);
                    g_catch_custom = 0;
                } else {
                    g_catch_custom = 0;
                }
                CHECK(g_last_exc == CUSTOM_UNWIND_EXC && g_enum_hits == 1, "IDirect3D::EnumDevices unwind caught");
                IDirect3D_Release(d3d1);
            }
            IDirectDraw_Release(dd1);
        }
    }

    pfn_DirectDrawEnumerateA pDDE = (pfn_DirectDrawEnumerateA)GetProcAddress(hdd, "DirectDrawEnumerateA");
    pfn_DirectDrawEnumerateExA pDDEEx = (pfn_DirectDrawEnumerateExA)GetProcAddress(hdd, "DirectDrawEnumerateExA");
    if (pDDE) {
        g_enum_hits = 0; g_last_exc = 0; g_custom_hits = 0;
        if (!setjmp(g_jb)) { g_catch_custom = 1; pDDE(unwind_dde_cb, NULL); g_catch_custom = 0; }
        else g_catch_custom = 0;
        CHECK(g_last_exc == CUSTOM_UNWIND_EXC && g_enum_hits == 1, "DirectDrawEnumerateA unwind caught");
    }
    if (pDDEEx) {
        g_enum_hits = 0; g_last_exc = 0; g_custom_hits = 0;
        if (!setjmp(g_jb)) { g_catch_custom = 1; pDDEEx(unwind_ddeex_cb, NULL, 0); g_catch_custom = 0; }
        else g_catch_custom = 0;
        CHECK(g_last_exc == CUSTOM_UNWIND_EXC && g_enum_hits == 1, "DirectDrawEnumerateExA unwind caught");
    }
}

/* ---- H12G-6: Device7 off-lock writes under VirtualProtect race + chunked Clear + state blocks ---- */
typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
} FlipCtx;

static DWORD WINAPI prot_flip_thread(void *arg)
{
    FlipCtx *c = (FlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &oldp);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
        InterlockedIncrement(&c->flips);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h12g6(IDirectDrawSurface7 *rt, IDirect3DDevice7 *dev7, BYTE *noacc)
{
    /* 1. Chunked Device7::Clear (>256 rects) clears across chunk boundaries without large heap alloc */
    D3DRECT rects[600];
    for (int i = 0; i < 600; i++) {
        rects[i].x1 = (i == 599) ? 4 : 0;
        rects[i].y1 = (i == 599) ? 4 : 0;
        rects[i].x2 = (i == 599) ? 8 : 0; /* 0..598 empty, 599 is [4,4]-[8,8] */
        rects[i].y2 = (i == 599) ? 8 : 0;
    }
    /* First clear whole target to 0x00112233, then 600-rect clear to 0x00AABBCC */
    CHECK(IDirect3DDevice7_Clear(dev7, 0, NULL, D3DCLEAR_TARGET, 0x00112233u, 1.0f, 0) == D3D_OK, "Clear whole");
    CHECK(IDirect3DDevice7_Clear(dev7, 600, rects, D3DCLEAR_TARGET, 0x00AABBCCu, 1.0f, 0) == D3D_OK, "Clear 600 rects");
    EXPECT_NO_AV(IDirect3DDevice7_Clear(dev7, 4, (D3DRECT *)noacc, D3DCLEAR_TARGET, 0, 1.0f, 0),
                 DDERR_INVALIDPARAMS, "Clear noacc rects");

    DDSURFACEDESC2 ld;
    memset(&ld, 0, sizeof(ld)); ld.dwSize = sizeof(ld);
    CHECK(IDirectDrawSurface7_Lock(rt, NULL, &ld, DDLOCK_READONLY, NULL) == DD_OK, "Lock rt");
    if (ld.lpSurface) {
        DWORD *row0 = (DWORD *)ld.lpSurface;
        DWORD *row5 = (DWORD *)((BYTE *)ld.lpSurface + 5 * ld.lPitch);
        CHECK((row0[0] & 0xFFFFFFu) == 0x112233u, "Clear preserved (0,0)=%#lx", (unsigned long)row0[0]);
        CHECK((row5[5] & 0xFFFFFFu) == 0xAABBCCu, "Clear chunk 3 wrote (5,5)=%#lx", (unsigned long)row5[5]);
        IDirectDrawSurface7_Unlock(rt, NULL);
    }

    /* 2. Seed all Device7 state so every Get* method hits a populated entry */
    D3DMATRIX mat;
    memset(&mat, 0, sizeof(mat));
    mat._11 = 2.0f; mat._22 = 3.0f; mat._33 = 4.0f; mat._44 = 1.0f;
    CHECK(IDirect3DDevice7_SetTransform(dev7, D3DTRANSFORMSTATE_WORLD, &mat) == D3D_OK, "SetTransform");
    D3DVIEWPORT7 vp = { 0, 0, 16, 16, 0.0f, 1.0f };
    CHECK(IDirect3DDevice7_SetViewport(dev7, &vp) == D3D_OK, "SetViewport");
    D3DMATERIAL7 mtl;
    memset(&mtl, 0, sizeof(mtl)); mtl.power = 12.5f;
    CHECK(IDirect3DDevice7_SetMaterial(dev7, &mtl) == D3D_OK, "SetMaterial");
    D3DLIGHT7 lt;
    memset(&lt, 0, sizeof(lt)); lt.dltType = D3DLIGHT_DIRECTIONAL; lt.dvDirection.z = 1.0f;
    CHECK(IDirect3DDevice7_SetLight(dev7, 0, &lt) == D3D_OK, "SetLight");
    CHECK(IDirect3DDevice7_LightEnable(dev7, 0, TRUE) == D3D_OK, "LightEnable");
    CHECK(IDirect3DDevice7_SetRenderState(dev7, D3DRENDERSTATE_ZENABLE, 0) == D3D_OK, "SetRenderState");
    D3DCLIPSTATUS cs;
    memset(&cs, 0, sizeof(cs)); cs.dwFlags = D3DCLIPSTATUS_STATUS; cs.dwStatus = 7;
    CHECK(IDirect3DDevice7_SetClipStatus(dev7, &cs) == D3D_OK, "SetClipStatus");
    CHECK(IDirect3DDevice7_SetTextureStageState(dev7, 0, D3DTSS_COLOROP, 2) == D3D_OK, "SetTSS");
    float plane[4] = { 1.0f, 0.0f, 0.0f, -0.5f };
    CHECK(IDirect3DDevice7_SetClipPlane(dev7, 0, plane) == D3D_OK, "SetClipPlane");

    /* Verify normal getters + state blocks */
    D3DMATRIX mat_out; memset(&mat_out, 0, sizeof(mat_out));
    CHECK(IDirect3DDevice7_GetTransform(dev7, D3DTRANSFORMSTATE_WORLD, &mat_out) == D3D_OK && mat_out._11 == 2.0f, "GetTransform");
    DWORD sb1 = 0, sb2 = 0;
    CHECK(IDirect3DDevice7_BeginStateBlock(dev7) == D3D_OK, "BeginStateBlock");
    CHECK(IDirect3DDevice7_SetRenderState(dev7, D3DRENDERSTATE_ZENABLE, 1) == D3D_OK, "record RS");
    CHECK(IDirect3DDevice7_EndStateBlock(dev7, &sb1) == D3D_OK && sb1 != 0, "EndStateBlock");
    CHECK(IDirect3DDevice7_CreateStateBlock(dev7, D3DSBT_ALL, &sb2) == D3D_OK && sb2 != 0 && sb2 != sb1, "CreateStateBlock");
    CHECK(IDirect3DDevice7_DeleteStateBlock(dev7, sb1) == D3D_OK, "DeleteStateBlock 1");
    CHECK(IDirect3DDevice7_DeleteStateBlock(dev7, sb2) == D3D_OK, "DeleteStateBlock 2");

    /* 3. Concurrent VirtualProtect race across Device7::Get* (must never hit tt_host_fault_fatal!) */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(race_page != NULL, "VirtualAlloc race_page");
    if (race_page) {
        FlipCtx fc = { race_page, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fc, 0, NULL);
        CHECK(th != NULL, "CreateThread prot_flip_thread");
        if (th) {
            DWORD t0 = GetTickCount();
            int ok_cnt = 0, err_cnt = 0;
            while (GetTickCount() - t0 < 250 || fc.flips < 50) {
                if (GetTickCount() - t0 > 1500) break;
                HRESULT h1 = IDirect3DDevice7_GetTransform(dev7, D3DTRANSFORMSTATE_WORLD, (D3DMATRIX *)race_page);
                HRESULT h2 = IDirect3DDevice7_GetViewport(dev7, (D3DVIEWPORT7 *)race_page);
                HRESULT h3 = IDirect3DDevice7_GetMaterial(dev7, (D3DMATERIAL7 *)race_page);
                HRESULT h4 = IDirect3DDevice7_GetLight(dev7, 0, (D3DLIGHT7 *)race_page);
                HRESULT h5 = IDirect3DDevice7_GetLightEnable(dev7, 0, (BOOL *)race_page);
                HRESULT h6 = IDirect3DDevice7_GetRenderState(dev7, D3DRENDERSTATE_ZENABLE, (DWORD *)race_page);
                HRESULT h7 = IDirect3DDevice7_GetClipStatus(dev7, (D3DCLIPSTATUS *)race_page);
                HRESULT h8 = IDirect3DDevice7_GetTextureStageState(dev7, 0, D3DTSS_COLOROP, (DWORD *)race_page);
                HRESULT h9 = IDirect3DDevice7_GetClipPlane(dev7, 0, (float *)race_page);
                HRESULT hs[9] = { h1, h2, h3, h4, h5, h6, h7, h8, h9 };
                for (int k = 0; k < 9; k++) {
                    if (hs[k] == D3D_OK) ok_cnt++;
                    else if (hs[k] == DDERR_INVALIDPARAMS) err_cnt++;
                    else CHECK(0, "unexpected race hr=%#lx idx=%d", (unsigned long)hs[k], k);
                }
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            CHECK(ok_cnt > 0 && fc.flips > 0, "race ran (ok=%d err=%d flips=%ld)", ok_cnt, err_cnt, fc.flips);
        }
        VirtualFree(race_page, 0, MEM_RELEASE);
    }
    /* Verify dev_mtx_ is completely healthy after race */
    DWORD rs_val = 99;
    CHECK(IDirect3DDevice7_GetRenderState(dev7, D3DRENDERSTATE_ZENABLE, &rs_val) == D3D_OK && rs_val == 0,
          "dev_mtx_ healthy after race (rs=%lu)", (unsigned long)rs_val);
}

int main(void)
{
    void *veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HMODULE hdd = LoadLibraryA("ddraw.dll");
    HMODULE hd3d = LoadLibraryA("d3dim700.dll");
    CHECK(hdd != NULL && hd3d != NULL, "LoadLibrary ddraw & d3dim700");
    if (!hdd || !hd3d) return 1;

    pfn_DirectDrawCreateEx pDDCEx = (pfn_DirectDrawCreateEx)GetProcAddress(hdd, "DirectDrawCreateEx");
    pfn_Direct3DCreateDevice pCreateDev = (pfn_Direct3DCreateDevice)GetProcAddress(hd3d, "Direct3DCreateDevice");
    CHECK(pDDCEx != NULL && pCreateDev != NULL, "GetProcAddress");
    if (!pDDCEx || !pCreateDev) return 1;

    /* Two adjacent pages: page 0 = RW, page 1 = PAGE_NOACCESS */
    BYTE *two_pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(two_pages != NULL, "VirtualAlloc two_pages");
    if (!two_pages) return 1;
    DWORD oldp = 0;
    BYTE *noacc = two_pages + 4096;
    CHECK(VirtualProtect(noacc, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");

    IDirectDraw7 *dd7 = NULL;
    CHECK(pDDCEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7, "DirectDrawCreateEx");
    if (dd7) {
        CHECK(IDirectDraw7_SetCooperativeLevel(dd7, NULL, DDSCL_NORMAL) == DD_OK, "SetCooperativeLevel");

        IDirectDrawSurface7 *rt = make_surf(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY | DDSCAPS_3DDEVICE, 0, 16, 16);
        IDirect3DDevice7 *dev7 = NULL;
        if (rt) {
            CHECK(pCreateDev(&IID_IDirect3DHALDevice, NULL, rt, (void **)&dev7, NULL) == D3D_OK && dev7,
                  "Direct3DCreateDevice");
        }

        test_h12g7(dd7, two_pages, noacc);
        test_h12g13(hdd, dd7, dev7, noacc);
        if (rt && dev7) test_h12g6(rt, dev7, noacc);

        if (dev7) IDirect3DDevice7_Release(dev7);
        if (rt) IDirectDrawSurface7_Release(rt);
        IDirectDraw7_Release(dd7);
    }

    VirtualFree(two_pages, 0, MEM_RELEASE);
    RemoveVectoredExceptionHandler(veh);
    if (g_fail) {
        fprintf(stderr, "TEST_H12_W2A_DDRAW_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H12_W2A_DDRAW_1440 OK\n");
    return 0;
}
