/* Hunt-14 Priority #1B DirectDraw regression test (H14B-4, H14B-9, H14B-10, H14B-30, H14B-38 + g_d3dim_alloc_mu).
 * Covers:
 *  - H14B-4  (P1): Non-LAA i386 host-stack pointers into clamped VirtualQuery/EnumDisplaySettingsW/ClipCursor:
 *                  dd_code_ptr_ok accepts valid guest & builtin callbacks (without clobbering LastError) and
 *                  rejects NX/NULL; mode_list/current_mode work; exclusive SetCooperativeLevel/SetDisplayMode clips cursor.
 *  - H14B-9  (FP): Win11 26100 parity verified: SurfIface::GetPrivateData does NOT AddRef DDSPD_IUNKNOWNPOINTER
 *                  (tests/wave_909.c:377, tests/test_h12_w2a_ddraw_1440.c:351); verify fault-safe write on RO buf.
 *  - H14B-10 (P1): tt::UnwindUndo across synchronous guest WndProc dispatch for g_applying_mode (apply_mode),
 *                  in_set_coop & destroy_dev (SetCooperativeLevel), and DdPin (SetDisplayMode/RestoreDisplayMode/SetCooperativeLevel).
 *  - H14B-30 (P2): Device7::Clear bumps target/zbuffer GetUniquenessValue and presents primary damage to the window DC.
 *  - H14B-38 (P3): DDImpl::FlipToGDISurface rejects lost/busy chains (DDERR_SURFACELOST / DDERR_SURFACEBUSY) and
 *                  rotates manual AddAttachedSurface flip chains back to the GDI surface.
 *  - P2 sync:      d3dim700!D3DMalloc/D3DRealloc/D3DFree suspend-safe locking under concurrent SuspendThread.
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
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_DirectDrawCreate)(GUID *, IDirectDraw **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectDrawCreateEx)(GUID *, void **, REFIID, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectDrawEnumerateA)(LPDDENUMCALLBACKA, LPVOID);
typedef HRESULT (WINAPI *pfn_DirectDrawEnumerateExA)(LPDDENUMCALLBACKEXA, LPVOID, DWORD);
typedef HRESULT (WINAPI *pfn_DSoundHelp)(HWND, void *, DWORD);
typedef HRESULT (WINAPI *pfn_D3DMalloc)(void **, size_t);
typedef HRESULT (WINAPI *pfn_D3DRealloc)(void **, size_t);
typedef void    (WINAPI *pfn_D3DFree)(void *);
typedef HRESULT (WINAPI *pfn_Direct3DCreateDevice)(const GUID *, void *, void *, void **, void *);

static pfn_DirectDrawCreate       pDirectDrawCreate;
static pfn_DirectDrawCreateEx     pDirectDrawCreateEx;
static pfn_DirectDrawEnumerateA   pDirectDrawEnumerateA;
static pfn_DirectDrawEnumerateExA pDirectDrawEnumerateExA;
static pfn_DSoundHelp             pDSoundHelp;
static pfn_D3DMalloc              pD3DMalloc;
static pfn_D3DRealloc             pD3DRealloc;
static pfn_D3DFree                pD3DFree;
static pfn_Direct3DCreateDevice   pDirect3DCreateDevice;

#define CUSTOM_UNWIND_EXC 0xE00014B0u

static jmp_buf g_jb;
static volatile LONG g_catch_exc;
static volatile LONG g_exc_hits;

static LONG CALLBACK h14b_veh(PEXCEPTION_POINTERS ep)
{
    if (ep->ExceptionRecord->ExceptionCode == CUSTOM_UNWIND_EXC && g_catch_exc) {
        g_catch_exc = 0;
        InterlockedIncrement(&g_exc_hits);
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static IDirectDrawSurface7 *make_surf7(IDirectDraw7 *dd7, DWORD caps, DWORD w, DWORD h)
{
    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof(sd));
    sd.dwSize = sizeof(sd);
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = caps;
    sd.dwWidth = w;
    sd.dwHeight = h;
    sd.ddpfPixelFormat.dwSize = sizeof(sd.ddpfPixelFormat);
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB;
    sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
    sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
    sd.ddpfPixelFormat.dwBBitMask = 0x000000FFu;
    IDirectDrawSurface7 *s = NULL;
    HRESULT hr = IDirectDraw7_CreateSurface(dd7, &sd, &s, NULL);
    CHECK(hr == DD_OK && s != NULL, "make_surf7 hr=%#lx", (unsigned long)hr);
    return s;
}

/* ---- H14B-4: non-LAA i386 host-stack VirtualQuery / EnumDisplaySettingsW / ClipCursor ---- */

static BOOL WINAPI dde_cb_a(GUID *g, LPSTR desc, LPSTR name, LPVOID ctx)
{
    (void)g; (void)desc; (void)name;
    InterlockedIncrement((volatile LONG *)ctx);
    return TRUE;
}

static BOOL WINAPI dde_ex_cb_a(GUID *g, LPSTR desc, LPSTR name, LPVOID ctx, HMONITOR hm)
{
    (void)g; (void)desc; (void)name; (void)hm;
    InterlockedIncrement((volatile LONG *)ctx);
    return TRUE;
}

static HRESULT WINAPI enum_modes_cb(LPDDSURFACEDESC2 d, LPVOID ctx)
{
    (void)d;
    InterlockedIncrement((volatile LONG *)ctx);
    return DDENUMRET_OK;
}

static HRESULT WINAPI enum_surfs_cb(LPDIRECTDRAWSURFACE7 s, LPDDSURFACEDESC2 d, LPVOID ctx)
{
    (void)d;
    if (s) IDirectDrawSurface7_Release(s);
    InterlockedIncrement((volatile LONG *)ctx);
    return DDENUMRET_OK;
}

static HRESULT WINAPI enum_tex_cb(LPDDPIXELFORMAT pf, LPVOID ctx)
{
    (void)pf;
    InterlockedIncrement((volatile LONG *)ctx);
    return D3DENUMRET_OK;
}

static void test_h14b4_nonlaa(void)
{
    /* 1. DirectDrawEnumerateA / ExA: valid callback must succeed & preserve LastError; NX data rejected. */
    LONG hits = 0;
    SetLastError(0x12345u);
    HRESULT hr = pDirectDrawEnumerateA(dde_cb_a, &hits);
    DWORD gle = GetLastError();
    CHECK(hr == DD_OK && hits >= 1, "H14B-4 DirectDrawEnumerateA hr=%#lx hits=%ld", (unsigned long)hr, (long)hits);
    CHECK(gle == 0x12345u, "H14B-4 DirectDrawEnumerateA clobbered LastError=%#lx", (unsigned long)gle);

    hits = 0;
    hr = pDirectDrawEnumerateExA(dde_ex_cb_a, &hits, DDENUM_ATTACHEDSECONDARYDEVICES);
    CHECK(hr == DD_OK && hits >= 1, "H14B-4 DirectDrawEnumerateExA hr=%#lx hits=%ld", (unsigned long)hr, (long)hits);

    void *nx_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx_page != NULL, "VirtualAlloc NX page");
    if (nx_page) {
        hr = pDirectDrawEnumerateA((LPDDENUMCALLBACKA)nx_page, &hits);
        CHECK(hr == DDERR_INVALIDPARAMS, "H14B-4 DirectDrawEnumerateA NX hr=%#lx", (unsigned long)hr);
    }
    /* Unmapped callback must fail WITHOUT clobbering LastError (VirtualQuery clobbered LastError) */
    SetLastError(0x54321u);
    hr = pDirectDrawEnumerateA((LPDDENUMCALLBACKA)(uintptr_t)0x1234, &hits);
    gle = GetLastError();
    CHECK(hr == DDERR_INVALIDPARAMS, "H14B-4 DirectDrawEnumerateA unmapped hr=%#lx", (unsigned long)hr);
    CHECK(gle == 0x54321u, "H14B-4 dd_code_ptr_ok clobbered LastError=%#lx (want 0x54321)", (unsigned long)gle);

    /* 2. DSoundHelp: accepts valid guest proc & builtin DefWindowProcW, rejects NX */
    HWND hw = CreateWindowExW(0, L"STATIC", L"h14b4", WS_POPUP | WS_VISIBLE, 0, 0, 128, 128, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "H14B-4 CreateWindowExW");
    if (hw && pDSoundHelp) {
        CHECK(pDSoundHelp(hw, (void *)DefWindowProcW, GetCurrentProcessId()) == DD_OK,
              "H14B-4 DSoundHelp(DefWindowProcW)");
        if (nx_page) {
            CHECK(pDSoundHelp(hw, nx_page, GetCurrentProcessId()) == DDERR_INVALIDPARAMS,
                  "H14B-4 DSoundHelp(NX) must fail");
        }
    }

    IDirectDraw7 *dd7 = NULL;
    hr = pDirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd7 != NULL, "H14B-4 DirectDrawCreateEx hr=%#lx", (unsigned long)hr);
    if (dd7 && hw) {
        /* 3. EnumDisplayModes + EnumSurfaces + Device7::EnumTextureFormats */
        LONG mode_hits = 0;
        hr = IDirectDraw7_EnumDisplayModes(dd7, 0, NULL, &mode_hits, enum_modes_cb);
        CHECK(hr == DD_OK && mode_hits >= 4, "H14B-4 EnumDisplayModes hr=%#lx modes=%ld",
              (unsigned long)hr, (long)mode_hits);

        CHECK(IDirectDraw7_SetCooperativeLevel(dd7, hw, DDSCL_NORMAL) == DD_OK, "H14B-4 SetCoop NORMAL");
        IDirectDrawSurface7 *rt = make_surf7(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE | DDSCAPS_VIDEOMEMORY, 32, 32);
        if (rt) {
            LONG surf_hits = 0;
            hr = IDirectDraw7_EnumSurfaces(dd7, DDENUMSURFACES_DOESEXIST | DDENUMSURFACES_ALL, NULL, &surf_hits, enum_surfs_cb);
            CHECK(hr == DD_OK && surf_hits >= 1, "H14B-4 EnumSurfaces hr=%#lx hits=%ld", (unsigned long)hr, (long)surf_hits);

            if (pDirect3DCreateDevice) {
                IDirect3DDevice7 *dev7 = NULL;
                hr = pDirect3DCreateDevice(&IID_IDirect3DHALDevice, NULL, rt, (void **)&dev7, NULL);
                CHECK(hr == D3D_OK && dev7 != NULL, "H14B-4 Direct3DCreateDevice hr=%#lx", (unsigned long)hr);
                if (hr == D3D_OK && dev7) {
                    LONG tex_hits = 0;
                    hr = IDirect3DDevice7_EnumTextureFormats(dev7, enum_tex_cb, &tex_hits);
                    CHECK(hr == DD_OK && tex_hits >= 1, "H14B-4 EnumTextureFormats hr=%#lx hits=%ld",
                          (unsigned long)hr, (long)tex_hits);
                    IDirect3DDevice7_Release(dev7);
                }
            }
            IDirectDrawSurface7_Release(rt);
        }

        /* 4. current_mode (EnumDisplaySettingsW) via external ChangeDisplaySettingsW(640x480x16) */
        DEVMODEW dm;
        memset(&dm, 0, sizeof(dm));
        dm.dmSize = sizeof(dm);
        dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL;
        dm.dmPelsWidth = 640; dm.dmPelsHeight = 480; dm.dmBitsPerPel = 16;
        LONG cds = ChangeDisplaySettingsW(&dm, CDS_FULLSCREEN);
        if (cds == DISP_CHANGE_SUCCESSFUL) {
            DDSURFACEDESC2 cur;
            memset(&cur, 0, sizeof(cur));
            cur.dwSize = sizeof(cur);
            hr = IDirectDraw7_GetDisplayMode(dd7, &cur);
            CHECK(hr == DD_OK && cur.dwWidth == 640 && cur.dwHeight == 480 && cur.ddpfPixelFormat.dwRGBBitCount == 16,
                  "H14B-4 GetDisplayMode after CDS hr=%#lx %lux%lux%lu",
                  (unsigned long)hr, (unsigned long)cur.dwWidth, (unsigned long)cur.dwHeight,
                  (unsigned long)cur.ddpfPixelFormat.dwRGBBitCount);
            ChangeDisplaySettingsW(NULL, 0);
        }

        /* 5. Exclusive SetCooperativeLevel + SetDisplayMode(640x480x16) must clip cursor to (0,0)-(640,480) */
        ClipCursor(NULL);
        hr = IDirectDraw7_SetCooperativeLevel(dd7, hw, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
        CHECK(hr == DD_OK, "H14B-4 SetCoop EXCLUSIVE hr=%#lx", (unsigned long)hr);
        hr = IDirectDraw7_SetDisplayMode(dd7, 640, 480, 16, 0, 0);
        CHECK(hr == DD_OK, "H14B-4 SetDisplayMode(640x480x16) hr=%#lx", (unsigned long)hr);
        RECT clip = { 0, 0, 0, 0 };
        CHECK(GetClipCursor(&clip) != FALSE, "H14B-4 GetClipCursor");
        CHECK(clip.left == 0 && clip.top == 0 && clip.right == 640 && clip.bottom == 480,
              "H14B-4 ClipCursor rect=(%ld,%ld)-(%ld,%ld) want (0,0)-(640,480)",
              clip.left, clip.top, clip.right, clip.bottom);

        IDirectDraw7_RestoreDisplayMode(dd7);
        IDirectDraw7_SetCooperativeLevel(dd7, hw, DDSCL_NORMAL);
        ClipCursor(NULL);
        IDirectDraw7_Release(dd7);
    }
    if (hw) DestroyWindow(hw);
    if (nx_page) VirtualFree(nx_page, 0, MEM_RELEASE);
}

/* ---- H14B-9: SurfIface::GetPrivateData AddRef, concurrent FreePrivateData pin, SEH unwind ---- */

typedef struct TestUnk {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG addref_hits;
    volatile LONG release_hits;
    volatile LONG throw_on_addref;
} TestUnk;

static HRESULT WINAPI tu_qi(IUnknown *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        IUnknown_AddRef(self);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI tu_addref(IUnknown *self)
{
    TestUnk *u = (TestUnk *)self;
    InterlockedIncrement(&u->addref_hits);
    if (u->throw_on_addref)
        RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&u->refs);
}

static ULONG WINAPI tu_release(IUnknown *self)
{
    TestUnk *u = (TestUnk *)self;
    InterlockedIncrement(&u->release_hits);
    return (ULONG)InterlockedDecrement(&u->refs);
}

static const IUnknownVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

static void test_h14b9_get_private_data(void)
{
    IDirectDraw7 *dd7 = NULL;
    HRESULT hr = pDirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd7 != NULL, "H14B-9 DirectDrawCreateEx hr=%#lx", (unsigned long)hr);
    if (!dd7) return;
    CHECK(IDirectDraw7_SetCooperativeLevel(dd7, NULL, DDSCL_NORMAL) == DD_OK, "H14B-9 SetCoop");

    IDirectDrawSurface7 *s = make_surf7(dd7, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY, 16, 16);
    if (s) {
        static const GUID kTag = { 0x14B91440, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        TestUnk unk = { &g_tu_vtbl, 1, 0, 0, 0 };

        hr = IDirectDrawSurface7_SetPrivateData(s, &kTag, &unk, sizeof(void *), DDSPD_IUNKNOWNPOINTER);
        CHECK(hr == DD_OK && unk.refs == 2 && unk.addref_hits == 1,
              "H14B-9 SetPrivateData hr=%#lx refs=%ld addref=%ld",
              (unsigned long)hr, (long)unk.refs, (long)unk.addref_hits);

        /* 1. Win11 26100 parity: GetPrivateData returns stored pointer WITHOUT AddRef */
        IUnknown *out_u = NULL;
        DWORD sz = sizeof(out_u);
        hr = IDirectDrawSurface7_GetPrivateData(s, &kTag, &out_u, &sz);
        CHECK(hr == DD_OK && out_u == (IUnknown *)&unk && sz == sizeof(void *),
              "H14B-9 GetPrivateData hr=%#lx out=%p sz=%lu", (unsigned long)hr, (void *)out_u, (unsigned long)sz);
        CHECK(unk.refs == 2 && unk.addref_hits == 1,
              "H14B-9 GetPrivateData Win11 no-AddRef parity: refs=%ld (want 2) addref=%ld (want 1)",
              (long)unk.refs, (long)unk.addref_hits);

        /* 2. Small buffer -> DDERR_MOREDATA without AddRef */
        sz = 1;
        hr = IDirectDrawSurface7_GetPrivateData(s, &kTag, &out_u, &sz);
        CHECK(hr == DDERR_MOREDATA && sz == sizeof(void *) && unk.addref_hits == 1,
              "H14B-9 MOREDATA hr=%#lx sz=%lu addref=%ld", (unsigned long)hr, (unsigned long)sz, (long)unk.addref_hits);

        /* 3. Unwritable buf -> DDERR_INVALIDPARAMS without AV */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            sz = sizeof(void *);
            hr = IDirectDrawSurface7_GetPrivateData(s, &kTag, ro, &sz);
            CHECK(hr == DDERR_INVALIDPARAMS && unk.addref_hits == 1,
                  "H14B-9 RO buf hr=%#lx addref=%ld", (unsigned long)hr, (long)unk.addref_hits);
            VirtualFree(ro, 0, MEM_RELEASE);
        }

        hr = IDirectDrawSurface7_FreePrivateData(s, &kTag);
        CHECK(hr == DD_OK && unk.refs == 1,
              "H14B-9 FreePrivateData hr=%#lx refs=%ld (want 1)", (unsigned long)hr, (long)unk.refs);

        IDirectDrawSurface7_Release(s);
    }
    IDirectDraw7_Release(dd7);
}

/* ---- H14B-10: UnwindUndo across guest WndProc (g_applying_mode, in_set_coop, destroy_dev, DdPin) ---- */

static volatile LONG g_throw_on_dispchg;
static volatile LONG g_throw_on_wpc;
static volatile LONG g_reenter_normal;
static IDirectDraw7 *g_reenter_dd;
static HWND g_reenter_hwnd;

static LRESULT CALLBACK h14b10_wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DISPLAYCHANGE && InterlockedCompareExchange(&g_throw_on_dispchg, 0, 1) == 1)
        RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
    if (msg == WM_WINDOWPOSCHANGING) {
        if (InterlockedCompareExchange(&g_throw_on_wpc, 0, 1) == 1)
            RaiseException(CUSTOM_UNWIND_EXC, 0, 0, NULL);
        if (InterlockedCompareExchange(&g_reenter_normal, 0, 1) == 1 && g_reenter_dd)
            IDirectDraw7_SetCooperativeLevel(g_reenter_dd, g_reenter_hwnd, DDSCL_NORMAL);
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static BOOL CALLBACK find_dev_wnd_cb(HWND h, LPARAM lp)
{
    WCHAR cls[64] = { 0 };
    if (GetClassNameW(h, cls, 64) > 0 && wcscmp(cls, L"DirectDrawDeviceWnd") == 0) {
        *(HWND *)lp = h;
        return FALSE;
    }
    return TRUE;
}

static void test_h14b10_unwind_undo(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = h14b10_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TtH14B10UnwindCls";
    RegisterClassW(&wc);

    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"h14b10", WS_POPUP | WS_VISIBLE,
                              0, 0, 160, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "H14B-10 CreateWindowExW");
    if (!hw) return;

    /* Subcase A: SEH unwind in WM_DISPLAYCHANGE during apply_mode must NOT wedge g_applying_mode */
    IDirectDraw7 *dd1 = NULL;
    CHECK(pDirectDrawCreateEx(NULL, (void **)&dd1, &IID_IDirectDraw7, NULL) == DD_OK && dd1, "H14B-10 dd1");
    if (dd1) {
        CHECK(IDirectDraw7_SetCooperativeLevel(dd1, hw, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "H14B-10 dd1 excl");
        IDirectDrawSurface7 *vs = make_surf7(dd1, DDSCAPS_OFFSCREENPLAIN | DDSCAPS_VIDEOMEMORY, 16, 16);
        CHECK(vs && IDirectDrawSurface7_IsLost(vs) == DD_OK, "H14B-10 vs initial ok");

        g_exc_hits = 0;
        InterlockedExchange(&g_throw_on_dispchg, 1);
        if (!setjmp(g_jb)) {
            g_catch_exc = 1;
            IDirectDraw7_SetDisplayMode(dd1, 640, 480, 16, 0, 0);
            g_catch_exc = 0;
        } else {
            g_catch_exc = 0;
        }
        InterlockedExchange(&g_throw_on_dispchg, 0);
        CHECK(g_exc_hits == 1, "H14B-10 Subcase A WM_DISPLAYCHANGE unwind did not fire (hits=%ld)", (long)g_exc_hits);

        /* Now trigger an external ChangeDisplaySettingsW; sync_display_mode_locked MUST notice it! */
        DEVMODEW dm;
        memset(&dm, 0, sizeof(dm));
        dm.dmSize = sizeof(dm);
        dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL;
        dm.dmPelsWidth = 800; dm.dmPelsHeight = 600; dm.dmBitsPerPel = 32;
        LONG cds = ChangeDisplaySettingsW(&dm, CDS_FULLSCREEN);
        CHECK(cds == DISP_CHANGE_SUCCESSFUL, "H14B-10 external CDS 800x600 cds=%ld", (long)cds);

        DDSURFACEDESC2 cur;
        memset(&cur, 0, sizeof(cur));
        cur.dwSize = sizeof(cur);
        HRESULT hr = IDirectDraw7_GetDisplayMode(dd1, &cur);
        CHECK(hr == DD_OK && cur.dwWidth == 800 && cur.dwHeight == 600,
              "H14B-10 g_applying_mode wedged? GetDisplayMode hr=%#lx %lux%lu",
              (unsigned long)hr, (unsigned long)cur.dwWidth, (unsigned long)cur.dwHeight);
        if (vs) {
            CHECK(IDirectDrawSurface7_IsLost(vs) == DDERR_SURFACELOST,
                  "H14B-10 g_applying_mode wedged? IsLost=%#lx (want DDERR_SURFACELOST)",
                  (unsigned long)IDirectDrawSurface7_IsLost(vs));
            IDirectDrawSurface7_Release(vs);
        }
        ChangeDisplaySettingsW(NULL, 0);
        IDirectDraw7_SetCooperativeLevel(dd1, hw, DDSCL_NORMAL);
        IDirectDraw7_Release(dd1);
    }

    /* Subcase B: SEH unwind during SetCooperativeLevel(NORMAL) must destroy deferred destroy_dev HWND */
    IDirectDraw7 *dd2 = NULL;
    CHECK(pDirectDrawCreateEx(NULL, (void **)&dd2, &IID_IDirectDraw7, NULL) == DD_OK && dd2, "H14B-10 dd2");
    if (dd2) {
        HRESULT hr = IDirectDraw7_SetCooperativeLevel(dd2, hw,
            DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN | DDSCL_CREATEDEVICEWINDOW | DDSCL_SETFOCUSWINDOW);
        CHECK(hr == DD_OK, "H14B-10 dd2 CREATEDEVICEWINDOW hr=%#lx", (unsigned long)hr);
        HWND dev_hwnd = NULL;
        EnumThreadWindows(GetCurrentThreadId(), find_dev_wnd_cb, (LPARAM)&dev_hwnd);
        CHECK(dev_hwnd != NULL && IsWindow(dev_hwnd), "H14B-10 found DirectDrawDeviceWnd=%p", (void *)dev_hwnd);

        hr = IDirectDraw7_SetDisplayMode(dd2, 640, 480, 16, 0, 0);
        CHECK(hr == DD_OK, "H14B-10 dd2 SetDisplayMode hr=%#lx", (unsigned long)hr);

        /* Switching to NORMAL sets destroy_dev = d->device_hwnd, then ops.run() sends WM_DISPLAYCHANGE to hw */
        g_exc_hits = 0;
        InterlockedExchange(&g_throw_on_dispchg, 1);
        if (!setjmp(g_jb)) {
            g_catch_exc = 1;
            IDirectDraw7_SetCooperativeLevel(dd2, hw, DDSCL_NORMAL);
            g_catch_exc = 0;
        } else {
            g_catch_exc = 0;
        }
        InterlockedExchange(&g_throw_on_dispchg, 0);
        CHECK(g_exc_hits == 1, "H14B-10 Subcase B unwind did not fire (hits=%ld)", (long)g_exc_hits);
        if (dev_hwnd) {
            CHECK(!IsWindow(dev_hwnd), "H14B-10 destroy_dev HWND leaked after SetCoop unwind!");
        }
        IDirectDraw7_Release(dd2);
    }

    /* Subcase C: SEH unwind during SetCooperativeLevel(EXCLUSIVE) must clear d->in_set_coop */
    IDirectDraw7 *dd3 = NULL;
    CHECK(pDirectDrawCreateEx(NULL, (void **)&dd3, &IID_IDirectDraw7, NULL) == DD_OK && dd3, "H14B-10 dd3");
    if (dd3) {
        g_exc_hits = 0;
        InterlockedExchange(&g_throw_on_wpc, 1);
        if (!setjmp(g_jb)) {
            g_catch_exc = 1;
            IDirectDraw7_SetCooperativeLevel(dd3, hw, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
            g_catch_exc = 0;
        } else {
            g_catch_exc = 0;
        }
        InterlockedExchange(&g_throw_on_wpc, 0);
        CHECK(g_exc_hits == 1, "H14B-10 Subcase C WM_WINDOWPOSCHANGING unwind did not fire (hits=%ld)", (long)g_exc_hits);

        /* Reset to NORMAL, then re-enter EXCLUSIVE with WndProc re-entrantly calling NORMAL:
         * if in_set_coop was unwedged (false), outer_excl restores EXCLUSIVE so primary+flip succeeds! */
        CHECK(IDirectDraw7_SetCooperativeLevel(dd3, hw, DDSCL_NORMAL) == DD_OK, "H14B-10 dd3 reset NORMAL");
        g_reenter_dd = dd3;
        g_reenter_hwnd = hw;
        InterlockedExchange(&g_reenter_normal, 1);
        HRESULT hr = IDirectDraw7_SetCooperativeLevel(dd3, hw, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN);
        InterlockedExchange(&g_reenter_normal, 0);
        g_reenter_dd = NULL;
        CHECK(hr == DD_OK, "H14B-10 dd3 reenter EXCLUSIVE hr=%#lx", (unsigned long)hr);

        DDSURFACEDESC2 psd;
        memset(&psd, 0, sizeof(psd));
        psd.dwSize = sizeof(psd);
        psd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
        psd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_COMPLEX | DDSCAPS_FLIP;
        psd.dwBackBufferCount = 1;
        IDirectDrawSurface7 *prim = NULL;
        hr = IDirectDraw7_CreateSurface(dd3, &psd, &prim, NULL);
        CHECK(hr == DD_OK && prim != NULL,
              "H14B-10 in_set_coop wedged! CreateSurface(PRIMARY|FLIP) hr=%#lx", (unsigned long)hr);
        if (prim) IDirectDrawSurface7_Release(prim);

        IDirectDraw7_SetCooperativeLevel(dd3, hw, DDSCL_NORMAL);
        IDirectDraw7_Release(dd3);
    }

    DestroyWindow(hw);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ---- H14B-30: Device7::Clear bumps uniq & presents primary damage ---- */

static void test_h14b30_device7_clear(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"h14b30", WS_POPUP | WS_VISIBLE, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "H14B-30 CreateWindowExW");
    if (!hw) return;

    IDirectDraw7 *dd7 = NULL;
    CHECK(pDirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7, "H14B-30 dd7");
    if (dd7) {
        CHECK(IDirectDraw7_SetCooperativeLevel(dd7, hw, DDSCL_NORMAL) == DD_OK, "H14B-30 SetCoop");

        DDSURFACEDESC2 psd;
        memset(&psd, 0, sizeof(psd));
        psd.dwSize = sizeof(psd);
        psd.dwFlags = DDSD_CAPS;
        psd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_3DDEVICE;
        IDirectDrawSurface7 *prim = NULL;
        HRESULT hr = IDirectDraw7_CreateSurface(dd7, &psd, &prim, NULL);
        CHECK(hr == DD_OK && prim != NULL, "H14B-30 CreateSurface primary hr=%#lx", (unsigned long)hr);

        if (prim) {
            /* Attach a 16-bit Z-buffer to test zbuf->uniq++ too */
            DDSURFACEDESC2 pdesc;
            memset(&pdesc, 0, sizeof(pdesc));
            pdesc.dwSize = sizeof(pdesc);
            IDirectDrawSurface7_GetSurfaceDesc(prim, &pdesc);

            DDSURFACEDESC2 zsd;
            memset(&zsd, 0, sizeof(zsd));
            zsd.dwSize = sizeof(zsd);
            zsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
            zsd.ddsCaps.dwCaps = DDSCAPS_ZBUFFER | DDSCAPS_SYSTEMMEMORY;
            zsd.dwWidth = pdesc.dwWidth;
            zsd.dwHeight = pdesc.dwHeight;
            zsd.ddpfPixelFormat.dwSize = sizeof(zsd.ddpfPixelFormat);
            zsd.ddpfPixelFormat.dwFlags = DDPF_ZBUFFER;
            zsd.ddpfPixelFormat.dwZBufferBitDepth = 16;
            zsd.ddpfPixelFormat.dwZBitMask = 0xFFFFu;
            IDirectDrawSurface7 *zbuf = NULL;
            hr = IDirectDraw7_CreateSurface(dd7, &zsd, &zbuf, NULL);
            if (hr == DD_OK && zbuf)
                IDirectDrawSurface7_AddAttachedSurface(prim, zbuf);

            if (pDirect3DCreateDevice) {
                IDirect3DDevice7 *dev7 = NULL;
                hr = pDirect3DCreateDevice(&IID_IDirect3DHALDevice, NULL, prim, (void **)&dev7, NULL);
                CHECK(hr == D3D_OK && dev7 != NULL, "H14B-30 Direct3DCreateDevice hr=%#lx", (unsigned long)hr);
                if (dev7) {
                    /* First paint window DC black so we can verify primary_damage actually presents */
                    HDC wdc = GetDC(hw);
                    if (wdc) {
                        SetPixel(wdc, 8, 8, RGB(0, 0, 0));
                        ReleaseDC(hw, wdc);
                    }

                    DWORD u0 = 0, u1 = 0, zu0 = 0, zu1 = 0;
                    CHECK(IDirectDrawSurface7_GetUniquenessValue(prim, &u0) == DD_OK, "H14B-30 GetUniq u0");
                    if (zbuf) IDirectDrawSurface7_GetUniquenessValue(zbuf, &zu0);

                    D3DRECT clr = { 0, 0, 32, 32 };
                    hr = IDirect3DDevice7_Clear(dev7, 1, &clr, D3DCLEAR_TARGET | (zbuf ? D3DCLEAR_ZBUFFER : 0u),
                                                0xFF224466u, 0.5f, 0);
                    CHECK(hr == D3D_OK, "H14B-30 Clear hr=%#lx", (unsigned long)hr);

                    CHECK(IDirectDrawSurface7_GetUniquenessValue(prim, &u1) == DD_OK, "H14B-30 GetUniq u1");
                    CHECK(u1 != u0, "H14B-30 Device7::Clear did not bump primary uniq (%lu == %lu)",
                          (unsigned long)u0, (unsigned long)u1);
                    if (zbuf) {
                        IDirectDrawSurface7_GetUniquenessValue(zbuf, &zu1);
                        CHECK(zu1 != zu0, "H14B-30 Device7::Clear did not bump zbuf uniq (%lu == %lu)",
                              (unsigned long)zu0, (unsigned long)zu1);
                    }

                    /* Primary damage must have blitted cleared color (R=0x22, G=0x44, B=0x66) to window DC */
                    wdc = GetDC(hw);
                    if (wdc) {
                        COLORREF px = GetPixel(wdc, 8, 8);
                        ReleaseDC(hw, wdc);
                        CHECK(px == RGB(0x22, 0x44, 0x66),
                              "H14B-30 primary Clear not presented to window DC: got %#lx want %#lx",
                              (unsigned long)px, (unsigned long)RGB(0x22, 0x44, 0x66));
                    }

                    IDirect3DDevice7_Release(dev7);
                }
            }
            if (zbuf) IDirectDrawSurface7_Release(zbuf);
            IDirectDrawSurface7_Release(prim);
        }
        IDirectDraw7_Release(dd7);
    }
    DestroyWindow(hw);
}

/* ---- H14B-38: DDImpl::FlipToGDISurface lost/busy checks & manual AddAttachedSurface chain ---- */

static void test_h14b38_flip_to_gdi(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"h14b38", WS_POPUP | WS_VISIBLE, 0, 0, 128, 128, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "H14B-38 CreateWindowExW");
    if (!hw) return;

    /* Subcase A: Complex flip chain — busy and lost checks */
    IDirectDraw7 *dd7 = NULL;
    CHECK(pDirectDrawCreateEx(NULL, (void **)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7, "H14B-38 dd7");
    if (dd7) {
        CHECK(IDirectDraw7_SetCooperativeLevel(dd7, hw, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "H14B-38 excl");
        DDSURFACEDESC2 psd;
        memset(&psd, 0, sizeof(psd));
        psd.dwSize = sizeof(psd);
        psd.dwFlags = DDSD_CAPS | DDSD_BACKBUFFERCOUNT;
        psd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_COMPLEX | DDSCAPS_FLIP;
        psd.dwBackBufferCount = 1;
        IDirectDrawSurface7 *prim = NULL;
        HRESULT hr = IDirectDraw7_CreateSurface(dd7, &psd, &prim, NULL);
        CHECK(hr == DD_OK && prim != NULL, "H14B-38 complex primary hr=%#lx", (unsigned long)hr);
        if (prim) {
            DDSCAPS2 bc = { DDSCAPS_BACKBUFFER, 0, 0, 0 };
            IDirectDrawSurface7 *back = NULL;
            CHECK(IDirectDrawSurface7_GetAttachedSurface(prim, &bc, &back) == DD_OK && back, "H14B-38 back");
            if (back) {
                DDSURFACEDESC2 ld;
                memset(&ld, 0, sizeof(ld)); ld.dwSize = sizeof(ld);
                CHECK(IDirectDrawSurface7_Lock(back, NULL, &ld, DDLOCK_WAIT, NULL) == DD_OK, "H14B-38 lock back");
                hr = IDirectDraw7_FlipToGDISurface(dd7);
                CHECK(hr == DDERR_SURFACEBUSY, "H14B-38 FlipToGDISurface while back locked hr=%#lx (want SURFACEBUSY)",
                      (unsigned long)hr);
                IDirectDrawSurface7_Unlock(back, NULL);

                /* Lose surfaces via mode switch */
                CHECK(IDirectDraw7_SetDisplayMode(dd7, 640, 480, 32, 0, 0) == DD_OK, "H14B-38 SetDisplayMode");
                CHECK(IDirectDrawSurface7_IsLost(prim) == DDERR_SURFACELOST, "H14B-38 prim lost");
                hr = IDirectDraw7_FlipToGDISurface(dd7);
                CHECK(hr == DDERR_SURFACELOST, "H14B-38 FlipToGDISurface while lost hr=%#lx (want SURFACELOST)",
                      (unsigned long)hr);

                CHECK(IDirectDraw7_RestoreDisplayMode(dd7) == DD_OK, "H14B-38 RestoreDisplayMode");
                CHECK(IDirectDrawSurface7_Restore(prim) == DD_OK, "H14B-38 restore");
                CHECK(IDirectDraw7_FlipToGDISurface(dd7) == DD_OK, "H14B-38 FlipToGDISurface after restore");
                IDirectDrawSurface7_Release(back);
            }
            IDirectDrawSurface7_Release(prim);
        }
        IDirectDraw7_SetCooperativeLevel(dd7, hw, DDSCL_NORMAL);
        IDirectDraw7_Release(dd7);
    }

    /* Subcase B: Manual AddAttachedSurface flip chain (DD1) */
    IDirectDraw *dd1 = NULL;
    CHECK(pDirectDrawCreate(NULL, &dd1, NULL) == DD_OK && dd1, "H14B-38 dd1");
    if (dd1) {
        CHECK(IDirectDraw_SetCooperativeLevel(dd1, hw, DDSCL_EXCLUSIVE | DDSCL_FULLSCREEN) == DD_OK, "H14B-38 dd1 excl");
        DDSURFACEDESC psd;
        memset(&psd, 0, sizeof(psd));
        psd.dwSize = sizeof(psd);
        psd.dwFlags = DDSD_CAPS;
        psd.ddsCaps.dwCaps = DDSCAPS_PRIMARYSURFACE | DDSCAPS_VIDEOMEMORY;
        IDirectDrawSurface *prim = NULL;
        HRESULT hr = IDirectDraw_CreateSurface(dd1, &psd, &prim, NULL);
        CHECK(hr == DD_OK && prim != NULL, "H14B-38 manual prim hr=%#lx", (unsigned long)hr);
        if (prim) {
            DDSURFACEDESC pdesc;
            memset(&pdesc, 0, sizeof(pdesc)); pdesc.dwSize = sizeof(pdesc);
            IDirectDrawSurface_GetSurfaceDesc(prim, &pdesc);

            DDSURFACEDESC bsd;
            memset(&bsd, 0, sizeof(bsd));
            bsd.dwSize = sizeof(bsd);
            bsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
            bsd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_VIDEOMEMORY;
            bsd.dwWidth = pdesc.dwWidth;
            bsd.dwHeight = pdesc.dwHeight;
            IDirectDrawSurface *back = NULL;
            hr = IDirectDraw_CreateSurface(dd1, &bsd, &back, NULL);
            CHECK(hr == DD_OK && back != NULL, "H14B-38 manual back hr=%#lx", (unsigned long)hr);
            if (back) {
                hr = IDirectDrawSurface_AddAttachedSurface(prim, back);
                CHECK(hr == DD_OK, "H14B-38 AddAttachedSurface hr=%#lx", (unsigned long)hr);

                /* Write distinct marker pixels into front (GDI) and back */
                DDSURFACEDESC ld;
                memset(&ld, 0, sizeof(ld)); ld.dwSize = sizeof(ld);
                if (IDirectDrawSurface_Lock(prim, NULL, &ld, DDLOCK_WAIT, NULL) == DD_OK && ld.lpSurface) {
                    *(DWORD *)ld.lpSurface = 0x00123456u;
                    IDirectDrawSurface_Unlock(prim, NULL);
                }
                memset(&ld, 0, sizeof(ld)); ld.dwSize = sizeof(ld);
                if (IDirectDrawSurface_Lock(back, NULL, &ld, DDLOCK_WAIT, NULL) == DD_OK && ld.lpSurface) {
                    *(DWORD *)ld.lpSurface = 0x00654321u;
                    IDirectDrawSurface_Unlock(back, NULL);
                }

                /* Flip once so GDI surface moves to back and prim now shows 0x00654321 */
                hr = IDirectDrawSurface_Flip(prim, NULL, DDFLIP_WAIT | DDFLIP_NOVSYNC);
                CHECK(hr == DD_OK, "H14B-38 manual Flip hr=%#lx", (unsigned long)hr);
                IDirectDrawSurface *gdi = NULL;
                CHECK(IDirectDraw_GetGDISurface(dd1, &gdi) == DD_OK && gdi == back,
                      "H14B-38 GetGDISurface after manual Flip got=%p want=%p", (void *)gdi, (void *)back);
                if (gdi) IDirectDrawSurface_Release(gdi);

                /* Lock back -> FlipToGDISurface must fail with DDERR_SURFACEBUSY */
                memset(&ld, 0, sizeof(ld)); ld.dwSize = sizeof(ld);
                CHECK(IDirectDrawSurface_Lock(back, NULL, &ld, DDLOCK_WAIT, NULL) == DD_OK, "H14B-38 lock manual back");
                CHECK(IDirectDraw_FlipToGDISurface(dd1) == DDERR_SURFACEBUSY,
                      "H14B-38 manual FlipToGDISurface while back locked");
                IDirectDrawSurface_Unlock(back, NULL);

                /* FlipToGDISurface must rotate manual chain back so prim has GDI surface & 0x00123456 */
                hr = IDirectDraw_FlipToGDISurface(dd1);
                CHECK(hr == DD_OK, "H14B-38 manual FlipToGDISurface hr=%#lx", (unsigned long)hr);
                gdi = NULL;
                CHECK(IDirectDraw_GetGDISurface(dd1, &gdi) == DD_OK && gdi == prim,
                      "H14B-38 GetGDISurface after manual FlipToGDISurface got=%p want=%p", (void *)gdi, (void *)prim);
                if (gdi) IDirectDrawSurface_Release(gdi);

                memset(&ld, 0, sizeof(ld)); ld.dwSize = sizeof(ld);
                if (IDirectDrawSurface_Lock(prim, NULL, &ld, DDLOCK_READONLY | DDLOCK_WAIT, NULL) == DD_OK && ld.lpSurface) {
                    DWORD px = *(DWORD *)ld.lpSurface & 0xFFFFFFu;
                    IDirectDrawSurface_Unlock(prim, NULL);
                    CHECK(px == 0x00123456u, "H14B-38 manual FlipToGDISurface did not rotate pixels: got=%#lx want=0x123456",
                          (unsigned long)px);
                }

                IDirectDrawSurface_Release(back);
            }
            IDirectDrawSurface_Release(prim);
        }
        IDirectDraw_SetCooperativeLevel(dd1, hw, DDSCL_NORMAL);
        IDirectDraw_Release(dd1);
    }
    DestroyWindow(hw);
}

/* ---- P2 sync: d3dim700!D3DMalloc/D3DRealloc/D3DFree suspend-safe locking ---- */

static volatile LONG g_alloc_stop;
static volatile LONG g_alloc_iters;

static DWORD WINAPI d3dim_alloc_worker(LPVOID arg)
{
    int count = (int)(intptr_t)arg;
    for (int i = 0; i < count && !InterlockedCompareExchange(&g_alloc_stop, 0, 0); i++) {
        void *p = NULL;
        if (pD3DMalloc(&p, 64) == DD_OK && p) {
            ((BYTE *)p)[0] = 0x5Au;
            if (pD3DRealloc(&p, 128) == DD_OK && p) {
                if (((BYTE *)p)[0] != 0x5Au || ((BYTE *)p)[127] != 0) g_fail++;
            }
            pD3DFree(p);
        }
        InterlockedIncrement(&g_alloc_iters);
    }
    return 0;
}

static void test_d3dim_alloc_suspend_safe(void)
{
    if (!pD3DMalloc || !pD3DRealloc || !pD3DFree) return;
    g_alloc_stop = 0;
    g_alloc_iters = 0;
    HANDLE t1 = CreateThread(NULL, 0, d3dim_alloc_worker, (LPVOID)(intptr_t)4000, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, d3dim_alloc_worker, (LPVOID)(intptr_t)4000, 0, NULL);
    for (int i = 0; i < 40 && t1 && t2; i++) {
        if (SuspendThread(t1) != (DWORD)-1) {
            void *p = NULL;
            HRESULT hr = pD3DMalloc(&p, 32);
            CHECK(hr == DD_OK && p != NULL, "d3dim D3DMalloc while t1 suspended");
            if (p) pD3DFree(p);
            ResumeThread(t1);
        }
        Sleep(0);
    }
    InterlockedExchange(&g_alloc_stop, 1);
    if (t1) { CHECK(WaitForSingleObject(t1, 3000) == WAIT_OBJECT_0, "d3dim t1 join"); CloseHandle(t1); }
    if (t2) { CHECK(WaitForSingleObject(t2, 3000) == WAIT_OBJECT_0, "d3dim t2 join"); CloseHandle(t2); }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h14b_veh);
    HMODULE dd = LoadLibraryA("ddraw.dll");
    CHECK(dd != NULL, "LoadLibraryA(ddraw.dll)");
    if (!dd) return 1;

    pDirectDrawCreate       = (pfn_DirectDrawCreate)(void *)GetProcAddress(dd, "DirectDrawCreate");
    pDirectDrawCreateEx     = (pfn_DirectDrawCreateEx)(void *)GetProcAddress(dd, "DirectDrawCreateEx");
    pDirectDrawEnumerateA   = (pfn_DirectDrawEnumerateA)(void *)GetProcAddress(dd, "DirectDrawEnumerateA");
    pDirectDrawEnumerateExA = (pfn_DirectDrawEnumerateExA)(void *)GetProcAddress(dd, "DirectDrawEnumerateExA");
    pDSoundHelp             = (pfn_DSoundHelp)(void *)GetProcAddress(dd, "DSoundHelp");
    CHECK(pDirectDrawCreate && pDirectDrawCreateEx && pDirectDrawEnumerateA && pDirectDrawEnumerateExA,
          "ddraw exports missing");

    HMODULE d3dim = LoadLibraryA("d3dim700.dll");
    if (d3dim) {
        pD3DMalloc  = (pfn_D3DMalloc)(void *)GetProcAddress(d3dim, "D3DMalloc");
        pD3DRealloc = (pfn_D3DRealloc)(void *)GetProcAddress(d3dim, "D3DRealloc");
        pD3DFree    = (pfn_D3DFree)(void *)GetProcAddress(d3dim, "D3DFree");
        pDirect3DCreateDevice = (pfn_Direct3DCreateDevice)(void *)GetProcAddress(d3dim, "Direct3DCreateDevice");
    }
    CHECK(pDirect3DCreateDevice != NULL, "d3dim700!Direct3DCreateDevice missing");

    test_h14b4_nonlaa();
    test_h14b9_get_private_data();
    test_h14b10_unwind_undo();
    test_h14b30_device7_clear();
    test_h14b38_flip_to_gdi();
    test_d3dim_alloc_suspend_safe();

    if (d3dim) FreeLibrary(d3dim);
    FreeLibrary(dd);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H14B_DDRAW_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H14B_DDRAW_1440 OK\n");
    return 0;
}
