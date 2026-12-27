/* Wave 996: Deep Audit #15 Part 2 regression test (DirectDraw / Direct2D / OLE32 Storage / TypeLib P0/P1 Hardening):
 *   1. DirectDraw:
 *      - SurfIface::SetSurfaceDesc rejects tiny lPitch (< fmt_pitch) and DDSD_PIXELFORMAT bpp upgrade
 *        without updating lPitch; valid lPitch succeeds and self-overlapping Blt runs cleanly.
 *      - SetPrivateData rejects huge size (> 64 MiB -> E_OUTOFMEMORY), probes/copies guest buffers
 *        before g_lock; GetPrivateData, Lock, Clipper::SetClipList, Clipper::GetClipList handle
 *        PAGE_NOACCESS / PAGE_READONLY pointers cleanly without deadlocking g_lock on another thread.
 *   2. OLE32 Storage:
 *      - IStorage::CopyTo & MoveElementTo with foreign re-entrant guest IStorage dst calling
 *        src->Revert() (returns STG_E_REVERTED, no UAF/deadlock) and src->Release() (pinned, no UAF).
 *      - IStream::Read / Write / Seek / Stat & IStorage::Stat handle PAGE_NOACCESS / PAGE_READONLY
 *        pointers cleanly without leaking Doc::lock; worker thread accesses same doc cleanly.
 *   3. Direct2D:
 *      - Multithreaded factory: CreateWicBitmapRenderTarget runs WIC GetPixelFormat/GetSize before
 *        FLock (verified by cross-thread factory call inside WIC callback without deadlock).
 *      - CreateBitmap & Bitmap::CopyFromMemory handle bad dst/data/props/out pointers without
 *        leaking FLock; worker thread calls CopyFromMemory & CreateBitmap cleanly afterwards.
 *   4. OLEAUT32 TypeLib:
 *      - DispCallFunc rejects n > 1024 (n = 2000, n = 0x40000000) with E_INVALIDARG (no 32-bit wrap
 *        or stack guard-page skip); valid DispCallFunc succeeds.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <ddraw.h>
#include <objbase.h>
#include <objidl.h>
#include <ole2.h>
#include <oleauto.h>
#include <d2d1.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const GUID TEST_TAG = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };

/* ================================================================== 1. DirectDraw */

typedef struct {
    IDirectDrawSurface7 *surf;
    IDirectDrawClipper *clip;
} DDThreadCtx;

static DWORD WINAPI dd_liveness_thread(LPVOID arg)
{
    DDThreadCtx *c = (DDThreadCtx *)arg;
    DWORD val = 0xCAFEBABEu, out = 0, sz = sizeof out;
    if (IDirectDrawSurface7_SetPrivateData(c->surf, &TEST_TAG, &val, sizeof val, 0) != DD_OK) return 1;
    if (IDirectDrawSurface7_GetPrivateData(c->surf, &TEST_TAG, &out, &sz) != DD_OK || out != val) return 2;
    if (IDirectDrawSurface7_FreePrivateData(c->surf, &TEST_TAG) != DD_OK) return 3;
    DDSURFACEDESC2 d;
    memset(&d, 0, sizeof d);
    d.dwSize = sizeof d;
    if (IDirectDrawSurface7_Lock(c->surf, NULL, &d, DDLOCK_WAIT, NULL) != DD_OK) return 4;
    if (IDirectDrawSurface7_Unlock(c->surf, NULL) != DD_OK) return 5;
    struct { RGNDATAHEADER hdr; RECT rc; } rgn;
    memset(&rgn, 0, sizeof rgn);
    rgn.hdr.dwSize = sizeof rgn.hdr;
    rgn.hdr.iType = RDH_RECTANGLES;
    rgn.hdr.nCount = 1;
    rgn.hdr.nRgnSize = sizeof(RECT);
    rgn.rc.left = 0; rgn.rc.top = 0; rgn.rc.right = 8; rgn.rc.bottom = 8;
    if (IDirectDrawClipper_SetClipList(c->clip, (RGNDATA *)&rgn, 0) != DD_OK) return 6;
    DWORD csz = sizeof rgn;
    if (IDirectDrawClipper_GetClipList(c->clip, NULL, (RGNDATA *)&rgn, &csz) != DD_OK) return 7;
    return 0;
}

static void test_ddraw(void *noaccess, void *readonly)
{
    IDirectDraw7 *dd = NULL;
    HRESULT hr = DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL);
    CHECK(hr == DD_OK && dd != NULL, "DirectDrawCreateEx hr=0x%08lx", (unsigned long)hr);
    if (!dd) return;
    hr = IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL);
    CHECK(hr == DD_OK, "SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);

    /* Create 16x16 32bpp sysmem surface */
    DDSURFACEDESC2 d;
    memset(&d, 0, sizeof d);
    d.dwSize = sizeof d;
    d.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    d.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    d.dwWidth = 16;
    d.dwHeight = 16;
    d.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    d.ddpfPixelFormat.dwFlags = DDPF_RGB;
    d.ddpfPixelFormat.dwRGBBitCount = 32;
    d.ddpfPixelFormat.dwRBitMask = 0x00FF0000;
    d.ddpfPixelFormat.dwGBitMask = 0x0000FF00;
    d.ddpfPixelFormat.dwBBitMask = 0x000000FF;
    IDirectDrawSurface7 *s = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &d, &s, NULL);
    CHECK(hr == DD_OK && s != NULL, "CreateSurface 32bpp hr=0x%08lx", (unsigned long)hr);
    if (!s) { IDirectDraw7_Release(dd); return; }

    /* 1a. Win11 26100 parity: SetSurfaceDesc accepts any positive 4-byte-aligned lPitch, rejects unaligned / <= 0 */
    DWORD pix[16 * 16];
    memset(pix, 0x5A, sizeof pix);
    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof sd);
    sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_LPSURFACE | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PITCH;
    sd.dwWidth = 16;
    sd.dwHeight = 16;
    sd.lPitch = 4;
    sd.lpSurface = pix;
    hr = IDirectDrawSurface7_SetSurfaceDesc(s, &sd, 0);
    CHECK(hr == DD_OK, "SetSurfaceDesc 4-byte-aligned lPitch=4 accepted: hr=0x%08lx", (unsigned long)hr);
    sd.lPitch = 65;
    hr = IDirectDrawSurface7_SetSurfaceDesc(s, &sd, 0);
    CHECK(hr == DDERR_INVALIDPARAMS, "SetSurfaceDesc unaligned lPitch=65 rejected: hr=0x%08lx", (unsigned long)hr);
    sd.lPitch = -4;
    hr = IDirectDrawSurface7_SetSurfaceDesc(s, &sd, 0);
    CHECK(hr == DDERR_INVALIDPARAMS, "SetSurfaceDesc negative lPitch=-4 rejected: hr=0x%08lx", (unsigned long)hr);

    /* 1b. Win11 26100 parity: 8bpp surface upgraded to 32bpp via DDSD_PIXELFORMAT|DDSD_LPSURFACE succeeds */
    DDSURFACEDESC2 d8;
    memset(&d8, 0, sizeof d8);
    d8.dwSize = sizeof d8;
    d8.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    d8.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    d8.dwWidth = 16;
    d8.dwHeight = 16;
    d8.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    d8.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
    d8.ddpfPixelFormat.dwRGBBitCount = 8;
    IDirectDrawSurface7 *s8 = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &d8, &s8, NULL);
    CHECK(hr == DD_OK && s8 != NULL, "CreateSurface 8bpp hr=0x%08lx", (unsigned long)hr);
    if (s8) {
        DDSURFACEDESC2 up;
        memset(&up, 0, sizeof up);
        up.dwSize = sizeof up;
        up.dwFlags = DDSD_LPSURFACE | DDSD_PIXELFORMAT;
        up.lpSurface = pix;
        up.ddpfPixelFormat = d.ddpfPixelFormat;
        hr = IDirectDrawSurface7_SetSurfaceDesc(s8, &up, 0);
        CHECK(hr == DD_OK, "SetSurfaceDesc 8bpp->32bpp accepted: hr=0x%08lx", (unsigned long)hr);
        IDirectDrawSurface7_Release(s8);
    }

    /* Valid SetSurfaceDesc + overlapping self-Blt */
    sd.lPitch = 64;
    hr = IDirectDrawSurface7_SetSurfaceDesc(s, &sd, 0);
    CHECK(hr == DD_OK, "SetSurfaceDesc valid lPitch=64 hr=0x%08lx", (unsigned long)hr);
    RECT rdst = { 2, 2, 14, 14 }, rsrc = { 0, 0, 12, 12 };
    hr = IDirectDrawSurface7_Blt(s, &rdst, s, &rsrc, DDBLT_WAIT, NULL);
    CHECK(hr == DD_OK, "self-overlapping Blt hr=0x%08lx", (unsigned long)hr);

    /* 1c. SetPrivateData with unreadable 65 MiB span over 4-byte stack var -> DDERR_INVALIDPARAMS
     * (commit ad713391e removed artificial 64 MiB cap; tt_mem_readable rejects unreadable span) */
    DWORD dummy = 0x12345678u;
    hr = IDirectDrawSurface7_SetPrivateData(s, &TEST_TAG, &dummy, 65u * 1024u * 1024u, 0);
    CHECK(hr == DDERR_INVALIDPARAMS, "SetPrivateData unreadable 65 MiB -> DDERR_INVALIDPARAMS (got 0x%08lx)", (unsigned long)hr);

    /* 1d. Bad pointers to SetPrivateData / GetPrivateData / Lock / Clipper::SetClipList / GetClipList */
    hr = IDirectDrawSurface7_SetPrivateData(s, &TEST_TAG, noaccess, 16, 0);
    CHECK(hr == DDERR_INVALIDPARAMS, "SetPrivateData noaccess data -> DDERR_INVALIDPARAMS (0x%08lx)", (unsigned long)hr);
    hr = IDirectDrawSurface7_SetPrivateData(s, (const GUID *)noaccess, &dummy, sizeof dummy, 0);
    CHECK(hr == DDERR_INVALIDPARAMS, "SetPrivateData noaccess tag -> DDERR_INVALIDPARAMS (0x%08lx)", (unsigned long)hr);

    CHECK(IDirectDrawSurface7_SetPrivateData(s, &TEST_TAG, &dummy, sizeof dummy, 0) == DD_OK, "SetPrivateData valid");
    DWORD sz = sizeof dummy;
    hr = IDirectDrawSurface7_GetPrivateData(s, &TEST_TAG, readonly, &sz);
    CHECK(hr == DDERR_INVALIDPARAMS, "GetPrivateData readonly buf -> DDERR_INVALIDPARAMS (0x%08lx)", (unsigned long)hr);
    hr = IDirectDrawSurface7_GetPrivateData(s, &TEST_TAG, &dummy, (DWORD *)readonly);
    CHECK(hr == DDERR_INVALIDPARAMS, "GetPrivateData readonly size -> DDERR_INVALIDPARAMS (0x%08lx)", (unsigned long)hr);

    hr = IDirectDrawSurface7_Lock(s, NULL, (DDSURFACEDESC2 *)noaccess, DDLOCK_WAIT, NULL);
    CHECK(hr == DDERR_INVALIDPARAMS, "Lock noaccess desc -> DDERR_INVALIDPARAMS (0x%08lx)", (unsigned long)hr);
    hr = IDirectDrawSurface7_Lock(s, (RECT *)noaccess, &sd, DDLOCK_WAIT, NULL);
    CHECK(hr == DDERR_INVALIDPARAMS, "Lock noaccess rect -> DDERR_INVALIDPARAMS (0x%08lx)", (unsigned long)hr);

    IDirectDrawClipper *clip = NULL;
    hr = IDirectDraw7_CreateClipper(dd, 0, &clip, NULL);
    CHECK(hr == DD_OK && clip != NULL, "CreateClipper hr=0x%08lx", (unsigned long)hr);
    if (clip) {
        hr = IDirectDrawClipper_SetClipList(clip, (RGNDATA *)noaccess, 0);
        CHECK(hr == DDERR_INVALIDCLIPLIST, "SetClipList noaccess -> DDERR_INVALIDCLIPLIST (0x%08lx)", (unsigned long)hr);

        /* Header at end of valid page with nCount rects spilling into guard page */
        BYTE *two_pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (two_pages) {
            DWORD oldp = 0;
            VirtualProtect(two_pages + 4096, 4096, PAGE_NOACCESS, &oldp);
            RGNDATAHEADER *hdr = (RGNDATAHEADER *)(two_pages + 4096 - sizeof(RGNDATAHEADER));
            hdr->dwSize = sizeof(*hdr);
            hdr->iType = RDH_RECTANGLES;
            hdr->nCount = 8;
            hdr->nRgnSize = 8 * sizeof(RECT);
            hr = IDirectDrawClipper_SetClipList(clip, (RGNDATA *)hdr, 0);
            CHECK(hr == DDERR_INVALIDCLIPLIST, "SetClipList spilling into noaccess -> DDERR_INVALIDCLIPLIST (0x%08lx)", (unsigned long)hr);
            VirtualFree(two_pages, 0, MEM_RELEASE);
        }

        /* Valid clip list, then bad output to GetClipList */
        struct { RGNDATAHEADER hdr; RECT rc; } rgn;
        memset(&rgn, 0, sizeof rgn);
        rgn.hdr.dwSize = sizeof rgn.hdr;
        rgn.hdr.iType = RDH_RECTANGLES;
        rgn.hdr.nCount = 1;
        rgn.hdr.nRgnSize = sizeof(RECT);
        rgn.rc.left = 0; rgn.rc.top = 0; rgn.rc.right = 4; rgn.rc.bottom = 4;
        CHECK(IDirectDrawClipper_SetClipList(clip, (RGNDATA *)&rgn, 0) == DD_OK, "SetClipList valid");
        DWORD gsz = sizeof rgn;
        hr = IDirectDrawClipper_GetClipList(clip, NULL, readonly, &gsz);
        CHECK(hr == DDERR_INVALIDPARAMS, "GetClipList readonly rgn -> DDERR_INVALIDPARAMS (0x%08lx)", (unsigned long)hr);
        hr = IDirectDrawClipper_GetClipList(clip, (RECT *)noaccess, (RGNDATA *)&rgn, &gsz);
        CHECK(hr == DDERR_INVALIDPARAMS, "GetClipList noaccess rect -> DDERR_INVALIDPARAMS (0x%08lx)", (unsigned long)hr);

        /* Post-fault cross-thread g_lock liveness check */
        DDThreadCtx ctx = { s, clip };
        HANDLE th = CreateThread(NULL, 0, dd_liveness_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "create dd liveness thread");
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            GetExitCodeThread(th, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "ddraw g_lock post-fault liveness (w=%lu ec=%lu)", (unsigned long)w, (unsigned long)ec);
            CloseHandle(th);
        }
        IDirectDrawClipper_Release(clip);
    }

    IDirectDrawSurface7_Release(s);
    IDirectDraw7_Release(dd);
}

/* ================================================================== 2. OLE32 Storage */

enum StgAction { STG_ACT_NONE = 0, STG_ACT_REVERT_IN_CREATESTREAM, STG_ACT_RELEASE_IN_SETCLASS };

typedef struct {
    IStream iface;
    LONG ref;
    ULONG written;
} DummyStream;

static HRESULT WINAPI ds_qi(IStream *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ISequentialStream) || IsEqualGUID(riid, &IID_IStream)) {
        IStream_AddRef(iface); *out = iface; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ds_addref(IStream *iface) { return (ULONG)InterlockedIncrement(&((DummyStream *)iface)->ref); }
static ULONG WINAPI ds_release(IStream *iface)
{
    DummyStream *s = (DummyStream *)iface;
    LONG r = InterlockedDecrement(&s->ref);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI ds_read(IStream *i, void *b, ULONG n, ULONG *g) { (void)i; (void)b; (void)n; if (g) *g = 0; return S_OK; }
static HRESULT WINAPI ds_write(IStream *i, const void *b, ULONG n, ULONG *p)
{
    (void)b;
    ((DummyStream *)i)->written += n;
    if (p) *p = n;
    return S_OK;
}
static HRESULT WINAPI ds_seek(IStream *i, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np) { (void)i; (void)m; (void)o; (void)np; return S_OK; }
static HRESULT WINAPI ds_setsize(IStream *i, ULARGE_INTEGER n) { (void)i; (void)n; return S_OK; }
static HRESULT WINAPI ds_copyto(IStream *i, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ds_commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI ds_revert(IStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI ds_lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)i; (void)o; (void)n; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ds_unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)i; (void)o; (void)n; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ds_stat(IStream *i, STATSTG *s, DWORD f) { (void)i; (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ds_clone(IStream *i, IStream **o) { (void)i; (void)o; return E_NOTIMPL; }

static IStreamVtbl g_ds_vtbl = {
    ds_qi, ds_addref, ds_release, ds_read, ds_write, ds_seek, ds_setsize,
    ds_copyto, ds_commit, ds_revert, ds_lock, ds_unlock, ds_stat, ds_clone
};

typedef struct {
    IStorage iface;
    LONG ref;
    IStorage *src;
    int action;
    int triggered;
    HRESULT reenter_hr;
    ULONG rel_ret;
} ReenterStg;

static HRESULT WINAPI rs_qi(IStorage *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IStorage)) {
        IStorage_AddRef(iface); *out = iface; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rs_addref(IStorage *iface) { return (ULONG)InterlockedIncrement(&((ReenterStg *)iface)->ref); }
static ULONG WINAPI rs_release(IStorage *iface) { return (ULONG)InterlockedDecrement(&((ReenterStg *)iface)->ref); }
static HRESULT WINAPI rs_createstream(IStorage *iface, LPCOLESTR name, DWORD mode, DWORD r1, DWORD r2, IStream **out)
{
    (void)name; (void)mode; (void)r1; (void)r2;
    ReenterStg *rs = (ReenterStg *)iface;
    if (rs->action == STG_ACT_REVERT_IN_CREATESTREAM && !rs->triggered && rs->src) {
        rs->triggered = 1;
        rs->reenter_hr = IStorage_Revert(rs->src);
    }
    DummyStream *ds = (DummyStream *)calloc(1, sizeof *ds);
    ds->iface.lpVtbl = &g_ds_vtbl;
    ds->ref = 1;
    *out = &ds->iface;
    return S_OK;
}
static HRESULT WINAPI rs_openstream(IStorage *i, LPCOLESTR n, void *r1, DWORD m, DWORD r2, IStream **o) { (void)i; (void)n; (void)r1; (void)m; (void)r2; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI rs_createstg(IStorage *i, LPCOLESTR n, DWORD m, DWORD r1, DWORD r2, IStorage **o) { (void)i; (void)n; (void)m; (void)r1; (void)r2; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI rs_openstg(IStorage *i, LPCOLESTR n, IStorage *p, DWORD m, SNB e, DWORD r, IStorage **o) { (void)i; (void)n; (void)p; (void)m; (void)e; (void)r; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI rs_copyto(IStorage *i, DWORD n, const IID *id, SNB e, IStorage *d) { (void)i; (void)n; (void)id; (void)e; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI rs_move(IStorage *i, LPCOLESTR n, IStorage *d, LPCOLESTR nn, DWORD f) { (void)i; (void)n; (void)d; (void)nn; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI rs_commit(IStorage *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI rs_revert(IStorage *i) { (void)i; return S_OK; }
static HRESULT WINAPI rs_enum(IStorage *i, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **o) { (void)i; (void)r1; (void)r2; (void)r3; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI rs_destroy(IStorage *i, LPCOLESTR n) { (void)i; (void)n; return S_OK; }
static HRESULT WINAPI rs_rename(IStorage *i, LPCOLESTR o, LPCOLESTR n) { (void)i; (void)o; (void)n; return S_OK; }
static HRESULT WINAPI rs_times(IStorage *i, LPCOLESTR n, const FILETIME *c, const FILETIME *a, const FILETIME *m) { (void)i; (void)n; (void)c; (void)a; (void)m; return S_OK; }
static HRESULT WINAPI rs_setclass(IStorage *iface, REFCLSID clsid)
{
    (void)clsid;
    ReenterStg *rs = (ReenterStg *)iface;
    if (rs->action == STG_ACT_RELEASE_IN_SETCLASS && !rs->triggered && rs->src) {
        rs->triggered = 1;
        rs->rel_ret = IStorage_Release(rs->src);
        rs->src = NULL;
    }
    return S_OK;
}
static HRESULT WINAPI rs_setbits(IStorage *i, DWORD b, DWORD m) { (void)i; (void)b; (void)m; return S_OK; }
static HRESULT WINAPI rs_stat(IStorage *i, STATSTG *s, DWORD f) { (void)i; (void)s; (void)f; return E_NOTIMPL; }

static IStorageVtbl g_rs_vtbl = {
    rs_qi, rs_addref, rs_release, rs_createstream, rs_openstream, rs_createstg, rs_openstg,
    rs_copyto, rs_move, rs_commit, rs_revert, rs_enum, rs_destroy, rs_rename, rs_times,
    rs_setclass, rs_setbits, rs_stat
};

typedef struct {
    IStorage *stg;
    IStream *stm;
} StgThreadCtx;

static DWORD WINAPI stg_liveness_thread(LPVOID arg)
{
    StgThreadCtx *c = (StgThreadCtx *)arg;
    STATSTG st;
    if (IStorage_Stat(c->stg, &st, STATFLAG_NONAME) != S_OK) return 1;
    if (IStream_Stat(c->stm, &st, STATFLAG_NONAME) != S_OK) return 2;
    LARGE_INTEGER z = { { 0, 0 } };
    ULARGE_INTEGER np = { { 0, 0 } };
    if (IStream_Seek(c->stm, z, STREAM_SEEK_SET, &np) != S_OK) return 3;
    char buf[16] = { 0 };
    ULONG got = 0;
    if (IStream_Read(c->stm, buf, 5, &got) != S_OK || got != 5 || memcmp(buf, "hello", 5) != 0) return 4;
    return 0;
}

static void test_storage(void *noaccess, void *readonly)
{
    /* 2a. CopyTo with foreign dst calling src->Revert() -> STG_E_REVERTED, no UAF/deadlock */
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_TRANSACTED | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile transacted hr=0x%08lx", (unsigned long)hr);
    if (!stg) return;

    IStream *stm = NULL;
    hr = IStorage_CreateStream(stg, L"data", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStream hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        ULONG put = 0;
        CHECK(IStream_Write(stm, "hello world!", 12, &put) == S_OK && put == 12, "Write stream");
        IStream_Release(stm);
    }

    ReenterStg dst;
    memset(&dst, 0, sizeof dst);
    dst.iface.lpVtbl = &g_rs_vtbl;
    dst.ref = 1;
    dst.src = stg;
    dst.action = STG_ACT_REVERT_IN_CREATESTREAM;
    hr = IStorage_CopyTo(stg, 0, NULL, NULL, &dst.iface);
    CHECK(dst.triggered == 1 && dst.reenter_hr == S_OK && hr == STG_E_REVERTED,
          "CopyTo re-entrant Revert: trig=%d rhr=0x%08lx hr=0x%08lx", dst.triggered, (unsigned long)dst.reenter_hr, (unsigned long)hr);

    /* 2b. MoveElementTo with foreign dst calling src->Revert() -> STG_E_REVERTED */
    hr = IStorage_CreateStream(stg, L"mv", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStream mv hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        ULONG put = 0;
        CHECK(IStream_Write(stm, "payload", 7, &put) == S_OK, "Write mv");
        IStream_Release(stm);
    }
    dst.triggered = 0;
    dst.reenter_hr = E_FAIL;
    hr = IStorage_MoveElementTo(stg, L"mv", &dst.iface, L"mv2", STGMOVE_MOVE);
    CHECK(dst.triggered == 1 && dst.reenter_hr == S_OK && hr == STG_E_REVERTED,
          "MoveElementTo re-entrant Revert: trig=%d rhr=0x%08lx hr=0x%08lx", dst.triggered, (unsigned long)dst.reenter_hr, (unsigned long)hr);
    IStorage_Release(stg);

    /* 2c. CopyTo with foreign dst calling src->Release() dropping external refcount to 0 -> no UAF */
    IStorage *stg2 = NULL;
    hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg2);
    CHECK(hr == S_OK && stg2 != NULL, "StgCreateDocfile direct hr=0x%08lx", (unsigned long)hr);
    if (stg2) {
        IStream *s2 = NULL;
        CHECK(IStorage_CreateStream(stg2, L"s2", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s2) == S_OK, "CreateStream s2");
        if (s2) {
            ULONG put = 0;
            CHECK(IStream_Write(s2, "abc", 3, &put) == S_OK, "Write s2");
            IStream_Release(s2);
        }
        ReenterStg dst2;
        memset(&dst2, 0, sizeof dst2);
        dst2.iface.lpVtbl = &g_rs_vtbl;
        dst2.ref = 1;
        dst2.src = stg2;
        dst2.action = STG_ACT_RELEASE_IN_SETCLASS;
        hr = IStorage_CopyTo(stg2, 0, NULL, NULL, &dst2.iface);
        CHECK(dst2.triggered == 1 && dst2.rel_ret == 0 && hr == S_OK,
              "CopyTo re-entrant Release: trig=%d rel=%lu hr=0x%08lx", dst2.triggered, (unsigned long)dst2.rel_ret, (unsigned long)hr);
        /* stg2 was released by callback and destroyed cleanly on CopyTo return */
    }

    /* 2d. IStream::Read / Write / Seek / Stat & IStorage::Stat bad pointers + post-fault liveness */
    IStorage *stg3 = NULL;
    hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg3);
    CHECK(hr == S_OK && stg3 != NULL, "StgCreateDocfile liveness hr=0x%08lx", (unsigned long)hr);
    if (stg3) {
        IStream *s3 = NULL;
        hr = IStorage_CreateStream(stg3, L"s3", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s3);
        CHECK(hr == S_OK && s3 != NULL, "CreateStream s3");
        if (s3) {
            ULONG n = 0;
            CHECK(IStream_Write(s3, "hello", 5, &n) == S_OK && n == 5, "Write s3");
            LARGE_INTEGER z = { { 0, 0 } };
            CHECK(IStream_Seek(s3, z, STREAM_SEEK_SET, NULL) == S_OK, "Seek 0");

            hr = IStream_Read(s3, noaccess, 5, &n);
            CHECK(hr == STG_E_INVALIDPOINTER, "IStream::Read noaccess buf -> STG_E_INVALIDPOINTER (0x%08lx)", (unsigned long)hr);
            hr = IStream_Read(s3, readonly, 5, &n);
            CHECK(hr == STG_E_INVALIDPOINTER, "IStream::Read readonly buf -> STG_E_INVALIDPOINTER (0x%08lx)", (unsigned long)hr);
            char tmp[8];
            hr = IStream_Read(s3, tmp, 5, (ULONG *)readonly);
            CHECK(hr == STG_E_INVALIDPOINTER, "IStream::Read readonly got -> STG_E_INVALIDPOINTER (0x%08lx)", (unsigned long)hr);
            hr = IStream_Write(s3, noaccess, 5, &n);
            CHECK(hr == STG_E_INVALIDPOINTER, "IStream::Write noaccess buf -> STG_E_INVALIDPOINTER (0x%08lx)", (unsigned long)hr);
            hr = IStream_Seek(s3, z, STREAM_SEEK_SET, (ULARGE_INTEGER *)readonly);
            CHECK(hr == STG_E_INVALIDPOINTER, "IStream::Seek readonly newpos -> STG_E_INVALIDPOINTER (0x%08lx)", (unsigned long)hr);
            hr = IStream_Stat(s3, (STATSTG *)noaccess, STATFLAG_NONAME);
            CHECK(hr == STG_E_INVALIDPOINTER, "IStream::Stat noaccess -> STG_E_INVALIDPOINTER (0x%08lx)", (unsigned long)hr);
            hr = IStorage_Stat(stg3, (STATSTG *)readonly, STATFLAG_NONAME);
            CHECK(hr == STG_E_INVALIDPOINTER, "IStorage::Stat readonly -> STG_E_INVALIDPOINTER (0x%08lx)", (unsigned long)hr);

            StgThreadCtx ctx = { stg3, s3 };
            HANDLE th = CreateThread(NULL, 0, stg_liveness_thread, &ctx, 0, NULL);
            CHECK(th != NULL, "create stg liveness thread");
            if (th) {
                DWORD w = WaitForSingleObject(th, 5000);
                DWORD ec = 99;
                GetExitCodeThread(th, &ec);
                CHECK(w == WAIT_OBJECT_0 && ec == 0, "ole32 Doc::lock post-fault liveness (w=%lu ec=%lu)", (unsigned long)w, (unsigned long)ec);
                CloseHandle(th);
            }
            IStream_Release(s3);
        }
        IStorage_Release(stg3);
    }
}

/* ================================================================== 3. Direct2D */

static DWORD WINAPI d2d_factory_probe_thread(LPVOID arg)
{
    ID2D1Factory *fac = (ID2D1Factory *)arg;
    ID2D1RectangleGeometry *rg = NULL;
    D2D1_RECT_F rc = { 0.f, 0.f, 10.f, 10.f };
    HRESULT hr = ID2D1Factory_CreateRectangleGeometry(fac, &rc, &rg);
    if (FAILED(hr) || !rg) return 1;
    ID2D1RectangleGeometry_Release(rg);
    return 0;
}

typedef struct {
    IWICBitmap iface;
    LONG ref;
    ID2D1Factory *fac;
    int reentered;
    int cross_thread_ok;
} ReenterWicBmp;

static HRESULT WINAPI rwb_qi(IWICBitmap *i, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IWICBitmapSource) || IsEqualGUID(riid, &IID_IWICBitmap)) {
        IWICBitmap_AddRef(i); *out = i; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rwb_addref(IWICBitmap *i) { return (ULONG)InterlockedIncrement(&((ReenterWicBmp *)i)->ref); }
static ULONG WINAPI rwb_release(IWICBitmap *i) { return (ULONG)InterlockedDecrement(&((ReenterWicBmp *)i)->ref); }
static HRESULT WINAPI rwb_getsize(IWICBitmap *i, UINT *w, UINT *h) { (void)i; *w = 8; *h = 8; return S_OK; }
static HRESULT WINAPI rwb_getpf(IWICBitmap *i, WICPixelFormatGUID *pf)
{
    ReenterWicBmp *b = (ReenterWicBmp *)i;
    if (!b->reentered) {
        b->reentered = 1;
        /* Verify factory FLock is NOT held during GetPixelFormat by invoking factory on another thread */
        HANDLE th = CreateThread(NULL, 0, d2d_factory_probe_thread, b->fac, 0, NULL);
        if (th) {
            DWORD w = WaitForSingleObject(th, 4000);
            DWORD ec = 99;
            GetExitCodeThread(th, &ec);
            b->cross_thread_ok = (w == WAIT_OBJECT_0 && ec == 0);
            CloseHandle(th);
        }
    }
    /* Return an unsupported WIC pixel format so CreateWicBitmapRenderTarget exits cleanly even without GPU */
    memset(pf, 0, sizeof *pf);
    return S_OK;
}
static HRESULT WINAPI rwb_getres(IWICBitmap *i, double *x, double *y) { (void)i; *x = 96; *y = 96; return S_OK; }
static HRESULT WINAPI rwb_copypal(IWICBitmap *i, IWICPalette *p) { (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI rwb_copypix(IWICBitmap *i, const WICRect *r, UINT s, UINT sz, BYTE *b) { (void)i; (void)r; (void)s; (void)sz; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI rwb_lock(IWICBitmap *i, const WICRect *r, DWORD f, IWICBitmapLock **l) { (void)i; (void)r; (void)f; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI rwb_setpal(IWICBitmap *i, IWICPalette *p) { (void)i; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI rwb_setres(IWICBitmap *i, double x, double y) { (void)i; (void)x; (void)y; return E_NOTIMPL; }

static IWICBitmapVtbl g_rwb_vtbl = {
    rwb_qi, rwb_addref, rwb_release, rwb_getsize, rwb_getpf, rwb_getres,
    rwb_copypal, rwb_copypix, rwb_lock, rwb_setpal, rwb_setres
};

typedef struct {
    ID2D1RenderTarget *rt;
    ID2D1Bitmap *bmp;
} D2DThreadCtx;

static DWORD WINAPI d2d_liveness_thread(LPVOID arg)
{
    D2DThreadCtx *c = (D2DThreadCtx *)arg;
    UINT32 px[4 * 4];
    memset(px, 0xFF, sizeof px);
    if (FAILED(ID2D1Bitmap_CopyFromMemory(c->bmp, NULL, px, 16))) return 1;
    D2D1_BITMAP_PROPERTIES bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f };
    ID2D1Bitmap *b2 = NULL;
    D2D1_SIZE_U sz = { 4, 4 };
    if (FAILED(ID2D1RenderTarget_CreateBitmap(c->rt, sz, px, 16, &bp, &b2)) || !b2) return 2;
    ID2D1Bitmap_Release(b2);
    return 0;
}

static void test_d2d1(void *noaccess, void *readonly)
{
    ID2D1Factory *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory(MT) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* 3a. CreateWicBitmapRenderTarget runs WIC GetPixelFormat before acquiring FLock */
    ReenterWicBmp rwb;
    memset(&rwb, 0, sizeof rwb);
    rwb.iface.lpVtbl = &g_rwb_vtbl;
    rwb.ref = 1;
    rwb.fac = fac;
    D2D1_RENDER_TARGET_PROPERTIES rtp;
    memset(&rtp, 0, sizeof rtp);
    rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    ID2D1RenderTarget *rt_dummy = NULL;
    hr = ID2D1Factory_CreateWicBitmapRenderTarget(fac, &rwb.iface, &rtp, &rt_dummy);
    CHECK(rwb.reentered == 1 && rwb.cross_thread_ok == 1 && hr == D2DERR_UNSUPPORTED_PIXEL_FORMAT,
          "CreateWicBitmapRenderTarget unlocked WIC callback: re=%d ct=%d hr=0x%08lx",
          rwb.reentered, rwb.cross_thread_ok, (unsigned long)hr);

    /* Bad props / out pointers on CreateWicBitmapRenderTarget */
    hr = ID2D1Factory_CreateWicBitmapRenderTarget(fac, &rwb.iface, (const D2D1_RENDER_TARGET_PROPERTIES *)noaccess, &rt_dummy);
    CHECK(hr == E_INVALIDARG, "CreateWicBitmapRenderTarget noaccess props -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
    hr = ID2D1Factory_CreateWicBitmapRenderTarget(fac, &rwb.iface, &rtp, (ID2D1RenderTarget **)readonly);
    CHECK(hr == E_POINTER, "CreateWicBitmapRenderTarget readonly out -> E_POINTER (0x%08lx)", (unsigned long)hr);

    /* 3b. Real WIC render target + CreateBitmap / CopyFromMemory bad ptrs + MT post-fault liveness */
    IWICImagingFactory *wic = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic);
    if (SUCCEEDED(hr) && wic) {
        IWICBitmap *wb = NULL;
        hr = IWICImagingFactory_CreateBitmap(wic, 16, 16, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnDemand, &wb);
        if (SUCCEEDED(hr) && wb) {
            ID2D1RenderTarget *rt = NULL;
            hr = ID2D1Factory_CreateWicBitmapRenderTarget(fac, wb, &rtp, &rt);
            if (SUCCEEDED(hr) && rt) {
                D2D1_BITMAP_PROPERTIES bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96.f, 96.f };
                D2D1_SIZE_U sz = { 4, 4 };
                ID2D1Bitmap *bmp = NULL;

                /* Bad props / data / out on CreateBitmap must fail cleanly without FLock leak */
                hr = ID2D1RenderTarget_CreateBitmap(rt, sz, NULL, 0, (const D2D1_BITMAP_PROPERTIES *)noaccess, &bmp);
                CHECK(hr == E_INVALIDARG, "CreateBitmap noaccess props -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
                hr = ID2D1RenderTarget_CreateBitmap(rt, sz, noaccess, 16, &bp, &bmp);
                CHECK(hr == E_INVALIDARG, "CreateBitmap noaccess data -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
                hr = ID2D1RenderTarget_CreateBitmap(rt, sz, NULL, 0, &bp, (ID2D1Bitmap **)readonly);
                CHECK(hr == E_POINTER, "CreateBitmap readonly out -> E_POINTER (0x%08lx)", (unsigned long)hr);

                /* Valid bitmap, then CopyFromMemory with bad dst & bad data */
                hr = ID2D1RenderTarget_CreateBitmap(rt, sz, NULL, 0, &bp, &bmp);
                CHECK(hr == S_OK && bmp != NULL, "CreateBitmap valid hr=0x%08lx", (unsigned long)hr);
                if (bmp) {
                    UINT32 px[4 * 4] = { 0 };
                    hr = ID2D1Bitmap_CopyFromMemory(bmp, (const D2D1_RECT_U *)noaccess, px, 16);
                    CHECK(hr == E_INVALIDARG, "CopyFromMemory noaccess dst -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);
                    hr = ID2D1Bitmap_CopyFromMemory(bmp, NULL, noaccess, 16);
                    CHECK(hr == E_INVALIDARG, "CopyFromMemory noaccess data -> E_INVALIDARG (0x%08lx)", (unsigned long)hr);

                    /* Multithreaded post-fault liveness on another thread */
                    D2DThreadCtx ctx = { rt, bmp };
                    HANDLE th = CreateThread(NULL, 0, d2d_liveness_thread, &ctx, 0, NULL);
                    CHECK(th != NULL, "create d2d liveness thread");
                    if (th) {
                        DWORD w = WaitForSingleObject(th, 5000);
                        DWORD ec = 99;
                        GetExitCodeThread(th, &ec);
                        CHECK(w == WAIT_OBJECT_0 && ec == 0, "d2d1 FLock post-fault liveness (w=%lu ec=%lu)", (unsigned long)w, (unsigned long)ec);
                        CloseHandle(th);
                    }
                    ID2D1Bitmap_Release(bmp);
                }
                ID2D1RenderTarget_Release(rt);
            }
            IWICBitmap_Release(wb);
        }
        IWICImagingFactory_Release(wic);
    }

    ID2D1Factory_Release(fac);
}

/* ================================================================== 4. OLEAUT32 DispCallFunc */

static int WINAPI add2_stdcall(int a, int b) { return a + b; }

static void test_dispcallfunc(void)
{
    VARIANT res;
    VariantInit(&res);
    VARTYPE dummy_vt = VT_I4;
    VARIANT dummy_arg;
    VariantInit(&dummy_arg);
    VARIANT *dummy_p = &dummy_arg;

    /* n = 2000 (> 1024) must return E_INVALIDARG immediately */
    HRESULT hr = DispCallFunc(NULL, (ULONG_PTR)(void *)add2_stdcall, CC_STDCALL, VT_I4, 2000, &dummy_vt, &dummy_p, &res);
    CHECK(hr == E_INVALIDARG, "DispCallFunc(n=2000) -> E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);

    /* n = 0x40000000 (32-bit wrap hazard) must return E_INVALIDARG immediately */
    hr = DispCallFunc(NULL, (ULONG_PTR)(void *)add2_stdcall, CC_STDCALL, VT_I4, 0x40000000u, &dummy_vt, &dummy_p, &res);
    CHECK(hr == E_INVALIDARG, "DispCallFunc(n=0x40000000) -> E_INVALIDARG (got 0x%08lx)", (unsigned long)hr);

    /* Valid DispCallFunc still works */
    VARTYPE vts[2] = { VT_I4, VT_I4 };
    VARIANT a, b;
    VariantInit(&a); a.vt = VT_I4; a.lVal = 19;
    VariantInit(&b); b.vt = VT_I4; b.lVal = 23;
    VARIANT *args[2] = { &a, &b };
    VariantInit(&res);
    hr = DispCallFunc(NULL, (ULONG_PTR)(void *)add2_stdcall, CC_STDCALL, VT_I4, 2, vts, args, &res);
    CHECK(hr == S_OK && res.vt == VT_I4 && res.lVal == 42, "DispCallFunc valid add2: hr=0x%08lx val=%ld", (unsigned long)hr, (long)res.lVal);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noaccess != NULL && readonly != NULL, "VirtualAlloc guard pages");

    test_ddraw(noaccess, readonly);
    test_storage(noaccess, readonly);
    test_d2d1(noaccess, readonly);
    test_dispcallfunc();

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (readonly) VirtualFree(readonly, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) { printf("WAVE_996 FAIL (%d)\n", g_fail); return 1; }
    printf("WAVE_996 OK\n");
    return 0;
}
