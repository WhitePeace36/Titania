/* Regression test for H33-CONT-16 (src/ddraw.cpp, src/mfsource.cpp):
 * Concurrent multi-threaded live-object rwlock lookups + register/unregister cycles
 * across DirectDraw (surfaces, textures, palettes, clippers) and MFSource
 * (ByteCount, StreamByteStream, ByteStreamIStream, ResolverResult). */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ddraw.h>
#include <d3d.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

typedef HRESULT (WINAPI *pfn_DirectDrawCreate)(GUID *, LPDIRECTDRAW *, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectDrawCreateClipper)(DWORD, LPDIRECTDRAWCLIPPER *, IUnknown *);
typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
typedef HRESULT (WINAPI *pfn_MFCreateMFByteStreamOnStream)(IStream *, IMFByteStream **);
typedef HRESULT (WINAPI *pfn_MFCreateStreamOnMFByteStream)(IMFByteStream *, IStream **);
typedef HRESULT (WINAPI *pfn_MFCreateSourceResolver)(IMFSourceResolver **);

static pfn_DirectDrawCreate g_DirectDrawCreate;
static pfn_DirectDrawCreateClipper g_DirectDrawCreateClipper;
static pfn_MFStartup g_MFStartup;
static pfn_MFShutdown g_MFShutdown;
static pfn_MFCreateMFByteStreamOnStream g_MFCreateMFByteStreamOnStream;
static pfn_MFCreateStreamOnMFByteStream g_MFCreateStreamOnMFByteStream;
static pfn_MFCreateSourceResolver g_MFCreateSourceResolver;

/* ------------------------------------------------------------------ DirectDraw */

typedef struct {
    IDirectDraw *dd;
    IDirectDrawSurface *src;
    IDirectDrawSurface *dst;
    IDirectDrawPalette *pal;
    IDirectDrawClipper *clip;
    IDirect3DTexture2 *tex_src;
    IDirect3DTexture2 *tex_dst;
    HANDLE go_evt;
    int id;
} DdShared;

static DWORD WINAPI dd_reader_thread(void *arg)
{
    DdShared *s = (DdShared *)arg;
    WaitForSingleObject(s->go_evt, INFINITE);

    for (int i = 0; i < 250; i++) {
        /* to_surface_raw via Blt */
        RECT rc = { 0, 0, 8, 8 };
        HRESULT hr = IDirectDrawSurface_Blt(s->dst, &rc, s->src, &rc, DDBLT_WAIT, NULL);
        if (hr != DD_OK) {
            printf("  Blt failed hr=%#lx\n", (unsigned long)hr);
            CHECK(hr == DD_OK);
            break;
        }
        /* to_palette via SetPalette */
        hr = IDirectDrawSurface_SetPalette(s->dst, s->pal);
        if (hr != DD_OK) {
            printf("  SetPalette failed hr=%#lx\n", (unsigned long)hr);
            CHECK(hr == DD_OK);
            break;
        }
        /* to_clipper via SetClipper */
        hr = IDirectDrawSurface_SetClipper(s->dst, s->clip);
        if (hr != DD_OK) {
            printf("  SetClipper failed hr=%#lx\n", (unsigned long)hr);
            CHECK(hr == DD_OK);
            break;
        }
        /* Clipper::AddRef / non-final Release (ScopedRdLock fast path) + clipper_valid */
        ULONG r1 = IDirectDrawClipper_AddRef(s->clip);
        CHECK(r1 >= 2);
        BOOL changed = FALSE;
        hr = IDirectDrawClipper_IsClipListChanged(s->clip, &changed);
        CHECK(hr == DD_OK);
        ULONG r2 = IDirectDrawClipper_Release(s->clip);
        CHECK(r2 >= 1);

        /* tex_surface via IDirect3DTexture2::Load */
        if (s->tex_src && s->tex_dst) {
            hr = IDirect3DTexture2_Load(s->tex_dst, s->tex_src);
            if (hr != DD_OK) {
                CHECK(hr == DD_OK);
                break;
            }
        }
        /* Miss path under ScopedRdLock (bogus pointers must fail cleanly) */
        if ((i & 31) == 0) {
            DWORD dummy_vtbl[4] = { 0, 0, 0, 0 };
            void *fake_obj = dummy_vtbl;
            CHECK(IDirectDrawSurface_SetPalette(s->dst, (LPDIRECTDRAWPALETTE)&fake_obj) != DD_OK);
            CHECK(IDirectDrawSurface_SetClipper(s->dst, (LPDIRECTDRAWCLIPPER)&fake_obj) != DD_OK);
        }
    }
    return 0;
}

static DWORD WINAPI dd_writer_thread(void *arg)
{
    DdShared *s = (DdShared *)arg;
    WaitForSingleObject(s->go_evt, INFINITE);

    PALETTEENTRY pe[256];
    for (int k = 0; k < 256; k++) {
        pe[k].peRed = (BYTE)k;
        pe[k].peGreen = (BYTE)(255 - k);
        pe[k].peBlue = (BYTE)(k ^ 0x55);
        pe[k].peFlags = 0;
    }

    /* Hold a batch alive across iterations to force live_surfs/live_texs/live_pals/live_clips rehashes. */
    enum { BATCH = 20 };
    IDirectDrawSurface *surfs[BATCH];
    IDirectDrawPalette *pals[BATCH];
    IDirectDrawClipper *clips[BATCH];
    memset(surfs, 0, sizeof surfs);
    memset(pals, 0, sizeof pals);
    memset(clips, 0, sizeof clips);

    for (int round = 0; round < 6; round++) {
        for (int i = 0; i < BATCH; i++) {
            DDSURFACEDESC dsd;
            memset(&dsd, 0, sizeof dsd);
            dsd.dwSize = sizeof dsd;
            dsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
            dsd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
            dsd.dwWidth = 16;
            dsd.dwHeight = 16;
            dsd.ddpfPixelFormat.dwSize = sizeof dsd.ddpfPixelFormat;
            dsd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
            dsd.ddpfPixelFormat.dwRGBBitCount = 8;

            HRESULT hr = IDirectDraw_CreateSurface(s->dd, &dsd, &surfs[i], NULL);
            CHECK(hr == DD_OK && surfs[i] != NULL);
            if (hr == DD_OK && surfs[i] && (i & 3) == 0) {
                IDirectDrawSurface *dup = NULL;
                hr = IDirectDraw_DuplicateSurface(s->dd, surfs[i], &dup);
                CHECK(hr == DD_OK && dup != NULL);
                if (dup) IDirectDrawSurface_Release(dup);
            }

            hr = IDirectDraw_CreatePalette(s->dd, DDPCAPS_8BIT | DDPCAPS_ALLOW256, pe, &pals[i], NULL);
            CHECK(hr == DD_OK && pals[i] != NULL);

            hr = g_DirectDrawCreateClipper(0, &clips[i], NULL);
            CHECK(hr == DD_OK && clips[i] != NULL);
            if (clips[i]) {
                /* Exercise non-final Release (ScopedRdLock) before final Release (ScopedWrLock). */
                CHECK(IDirectDrawClipper_AddRef(clips[i]) == 2);
                CHECK(IDirectDrawClipper_Release(clips[i]) == 1);
            }
        }
        for (int i = 0; i < BATCH; i++) {
            if (surfs[i]) { IDirectDrawSurface_Release(surfs[i]); surfs[i] = NULL; }
            if (pals[i]) { IDirectDrawPalette_Release(pals[i]); pals[i] = NULL; }
            if (clips[i]) { CHECK(IDirectDrawClipper_Release(clips[i]) == 0); clips[i] = NULL; }
        }
    }
    return 0;
}

static void test_ddraw_rwlock(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL);
    if (!hdd) return;
    g_DirectDrawCreate = (pfn_DirectDrawCreate)GetProcAddress(hdd, "DirectDrawCreate");
    g_DirectDrawCreateClipper = (pfn_DirectDrawCreateClipper)GetProcAddress(hdd, "DirectDrawCreateClipper");
    CHECK(g_DirectDrawCreate && g_DirectDrawCreateClipper);
    if (!g_DirectDrawCreate || !g_DirectDrawCreateClipper) return;

    IDirectDraw *dd = NULL;
    CHECK(g_DirectDrawCreate(NULL, &dd, NULL) == DD_OK && dd != NULL);
    if (!dd) return;
    CHECK(IDirectDraw_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL) == DD_OK);

    DDSURFACEDESC dsd;
    memset(&dsd, 0, sizeof dsd);
    dsd.dwSize = sizeof dsd;
    dsd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    dsd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    dsd.dwWidth = 16;
    dsd.dwHeight = 16;
    dsd.ddpfPixelFormat.dwSize = sizeof dsd.ddpfPixelFormat;
    dsd.ddpfPixelFormat.dwFlags = DDPF_RGB | DDPF_PALETTEINDEXED8;
    dsd.ddpfPixelFormat.dwRGBBitCount = 8;

    IDirectDrawSurface *src = NULL, *dst = NULL;
    CHECK(IDirectDraw_CreateSurface(dd, &dsd, &src, NULL) == DD_OK && src);
    CHECK(IDirectDraw_CreateSurface(dd, &dsd, &dst, NULL) == DD_OK && dst);

    /* Texture surfaces for tex_surface() coverage */
    dsd.ddsCaps.dwCaps = DDSCAPS_TEXTURE | DDSCAPS_SYSTEMMEMORY;
    IDirectDrawSurface *ts1 = NULL, *ts2 = NULL;
    IDirect3DTexture2 *tex_src = NULL, *tex_dst = NULL;
    if (IDirectDraw_CreateSurface(dd, &dsd, &ts1, NULL) == DD_OK && ts1)
        IDirectDrawSurface_QueryInterface(ts1, &IID_IDirect3DTexture2, (void **)&tex_src);
    if (IDirectDraw_CreateSurface(dd, &dsd, &ts2, NULL) == DD_OK && ts2)
        IDirectDrawSurface_QueryInterface(ts2, &IID_IDirect3DTexture2, (void **)&tex_dst);

    PALETTEENTRY pe[256];
    memset(pe, 0x7f, sizeof pe);
    IDirectDrawPalette *pal = NULL;
    CHECK(IDirectDraw_CreatePalette(dd, DDPCAPS_8BIT | DDPCAPS_ALLOW256, pe, &pal, NULL) == DD_OK && pal);

    IDirectDrawClipper *clip = NULL;
    CHECK(g_DirectDrawCreateClipper(0, &clip, NULL) == DD_OK && clip);
    if (clip) {
        struct { RGNDATAHEADER hdr; RECT rc; } rgn;
        memset(&rgn, 0, sizeof rgn);
        rgn.hdr.dwSize = sizeof rgn.hdr;
        rgn.hdr.iType = RDH_RECTANGLES;
        rgn.hdr.nCount = 1;
        rgn.hdr.nRgnSize = sizeof rgn.rc;
        rgn.hdr.rcBound.right = 16;
        rgn.hdr.rcBound.bottom = 16;
        rgn.rc.right = 16;
        rgn.rc.bottom = 16;
        CHECK(IDirectDrawClipper_SetClipList(clip, (LPRGNDATA)&rgn, 0) == DD_OK);
    }

    HANDLE go_evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(go_evt != NULL);

    DdShared shared = { dd, src, dst, pal, clip, tex_src, tex_dst, go_evt, 0 };
    HANDLE th[6];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, dd_reader_thread, &shared, 0, NULL);
    for (int i = 4; i < 6; i++) th[i] = CreateThread(NULL, 0, dd_writer_thread, &shared, 0, NULL);
    SetEvent(go_evt);
    CHECK(WaitForMultipleObjects(6, th, TRUE, 30000) == WAIT_OBJECT_0);
    for (int i = 0; i < 6; i++) CloseHandle(th[i]);
    CloseHandle(go_evt);

    if (tex_src) IDirect3DTexture2_Release(tex_src);
    if (tex_dst) IDirect3DTexture2_Release(tex_dst);
    if (ts1) IDirectDrawSurface_Release(ts1);
    if (ts2) IDirectDrawSurface_Release(ts2);
    if (dst) IDirectDrawSurface_SetClipper(dst, NULL);
    if (dst) IDirectDrawSurface_SetPalette(dst, NULL);
    if (clip) CHECK(IDirectDrawClipper_Release(clip) == 0);
    if (pal) IDirectDrawPalette_Release(pal);
    if (dst) IDirectDrawSurface_Release(dst);
    if (src) IDirectDrawSurface_Release(src);
    IDirectDraw_Release(dd);
}

/* ------------------------------------------------------------------ MFSource */

typedef struct {
    IMFAsyncCallback iface;
    LONG refs;
    HANDLE done;
    IMFAsyncResult *result;
} SyncCb;

static HRESULT WINAPI cb_qi(IMFAsyncCallback *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFAsyncCallback)) {
        *out = self;
        IMFAsyncCallback_AddRef(self);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cb_addref(IMFAsyncCallback *self)
{
    SyncCb *c = (SyncCb *)self;
    return (ULONG)InterlockedIncrement(&c->refs);
}
static ULONG WINAPI cb_release(IMFAsyncCallback *self)
{
    SyncCb *c = (SyncCb *)self;
    LONG r = InterlockedDecrement(&c->refs);
    if (r == 0) {
        if (c->result) IMFAsyncResult_Release(c->result);
        if (c->done) CloseHandle(c->done);
        free(c);
    }
    return (ULONG)r;
}
static HRESULT WINAPI cb_get_params(IMFAsyncCallback *self, DWORD *flags, DWORD *queue)
{
    (void)self;
    if (flags) *flags = 0;
    if (queue) *queue = MFASYNC_CALLBACK_QUEUE_MULTITHREADED;
    return S_OK;
}
static HRESULT WINAPI cb_invoke(IMFAsyncCallback *self, IMFAsyncResult *res)
{
    SyncCb *c = (SyncCb *)self;
    if (res) {
        IMFAsyncResult_AddRef(res);
        c->result = res;
    }
    SetEvent(c->done);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_cb_vtbl = {
    cb_qi, cb_addref, cb_release, cb_get_params, cb_invoke
};

static SyncCb *cb_new(void)
{
    SyncCb *c = (SyncCb *)calloc(1, sizeof *c);
    if (!c) return NULL;
    c->iface.lpVtbl = &g_cb_vtbl;
    c->refs = 1;
    c->done = CreateEventW(NULL, FALSE, FALSE, NULL);
    return c;
}

typedef struct {
    HANDLE go_evt;
    int id;
} MfWorkerArg;

static DWORD WINAPI mf_worker_thread(void *arg)
{
    MfWorkerArg *wa = (MfWorkerArg *)arg;
    WaitForSingleObject(wa->go_evt, INFINITE);

    /* 1. StreamByteStream + ByteStreamIStream create/destroy + CopyTo + BeginRead/EndRead (ByteCount) */
    enum { BATCH = 16 };
    IStream *stms[BATCH];
    IMFByteStream *bss[BATCH];
    IStream *bsis[BATCH];
    memset(stms, 0, sizeof stms);
    memset(bss, 0, sizeof bss);
    memset(bsis, 0, sizeof bsis);

    BYTE payload[128];
    for (int k = 0; k < (int)sizeof payload; k++) payload[k] = (BYTE)((k + wa->id * 17) & 0xff);

    for (int round = 0; round < 5; round++) {
        for (int i = 0; i < BATCH; i++) {
            CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stms[i]) == S_OK && stms[i]);
            ULONG wr = 0;
            CHECK(IStream_Write(stms[i], payload, sizeof payload, &wr) == S_OK && wr == sizeof payload);
            CHECK(g_MFCreateMFByteStreamOnStream(stms[i], &bss[i]) == S_OK && bss[i]);
            CHECK(g_MFCreateStreamOnMFByteStream(bss[i], &bsis[i]) == S_OK && bsis[i]);
        }

        /* Concurrent CopyTo between distinct ByteStreamIStream objects:
         * hits g_bsi_live_lock (ScopedRdLock) -> StreamByteStream::data_of -> g_sbs_live_lock (ScopedRdLock). */
        for (int i = 0; i + 1 < BATCH; i += 2) {
            LARGE_INTEGER zero;
            zero.QuadPart = 0;
            CHECK(IStream_Seek(bsis[i], zero, STREAM_SEEK_SET, NULL) == S_OK);
            CHECK(IStream_Seek(bsis[i + 1], zero, STREAM_SEEK_SET, NULL) == S_OK);
            ULARGE_INTEGER cbc, nr, nw;
            cbc.QuadPart = sizeof payload;
            nr.QuadPart = 0; nw.QuadPart = 0;
            CHECK(IStream_CopyTo(bsis[i], bsis[i + 1], cbc, &nr, &nw) == S_OK);
            CHECK(nr.QuadPart == sizeof payload && nw.QuadPart == sizeof payload);

            /* Async BeginRead / EndRead -> ByteCount::create (WrLock) + ByteCount::try_acquire (RdLock) + ~ByteCount (WrLock). */
            BYTE rbuf[128];
            memset(rbuf, 0, sizeof rbuf);
            CHECK(IMFByteStream_SetCurrentPosition(bss[i + 1], 0) == S_OK);
            SyncCb *cb = cb_new();
            CHECK(cb && cb->done);
            if (cb && cb->done) {
                CHECK(IMFByteStream_BeginRead(bss[i + 1], rbuf, sizeof rbuf, &cb->iface, NULL) == S_OK);
                CHECK(WaitForSingleObject(cb->done, 10000) == WAIT_OBJECT_0);
                CHECK(cb->result != NULL);
                ULONG got = 0;
                if (cb->result) {
                    CHECK(IMFByteStream_EndRead(bss[i + 1], cb->result, &got) == S_OK);
                    CHECK(got == sizeof payload && memcmp(rbuf, payload, sizeof payload) == 0);
                }
            }
            if (cb) IMFAsyncCallback_Release(&cb->iface);
        }

        for (int i = 0; i < BATCH; i++) {
            if (bsis[i]) { IStream_Release(bsis[i]); bsis[i] = NULL; }
            if (bss[i]) { IMFByteStream_Release(bss[i]); bss[i] = NULL; }
            if (stms[i]) { IStream_Release(stms[i]); stms[i] = NULL; }
        }
    }

    /* 2. SourceResolver BeginCreateObjectFromURL + CancelObjectCreation + EndCreateObjectFromURL
     * -> ResolverResult::create (WrLock) + ResolverResult::try_acquire (RdLock) + ~ResolverResult (WrLock). */
    IMFSourceResolver *resolver = NULL;
    CHECK(g_MFCreateSourceResolver(&resolver) == S_OK && resolver);
    if (resolver) {
        for (int i = 0; i < 20; i++) {
            IUnknown *cookie = NULL;
            SyncCb *cb = cb_new();
            CHECK(cb && cb->done);
            if (cb && cb->done) {
                HRESULT hr = IMFSourceResolver_BeginCreateObjectFromURL(
                    resolver, L"C:\\nonexistent_h33_cont16_media_file.mp4",
                    MF_RESOLUTION_MEDIASOURCE, NULL, &cookie, &cb->iface, NULL);
                CHECK(hr == S_OK);
                if (SUCCEEDED(hr)) {
                    if (cookie && (i & 1)) {
                        (void)IMFSourceResolver_CancelObjectCreation(resolver, cookie);
                    }
                    CHECK(WaitForSingleObject(cb->done, 10000) == WAIT_OBJECT_0);
                    if (cb->result) {
                        MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
                        IUnknown *obj = NULL;
                        HRESULT ehr = IMFSourceResolver_EndCreateObjectFromURL(resolver, cb->result, &otype, &obj);
                        CHECK(FAILED(ehr) && obj == NULL);
                        if (obj) IUnknown_Release(obj);
                    }
                }
            }
            if (cookie) IUnknown_Release(cookie);
            if (cb) IMFAsyncCallback_Release(&cb->iface);
        }
        IMFSourceResolver_Release(resolver);
    }

    return 0;
}

static void test_mfsource_rwlocks(void)
{
    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    CHECK(hmfp != NULL);
    if (!hmfp) return;
    g_MFStartup = (pfn_MFStartup)GetProcAddress(hmfp, "MFStartup");
    g_MFShutdown = (pfn_MFShutdown)GetProcAddress(hmfp, "MFShutdown");
    g_MFCreateMFByteStreamOnStream = (pfn_MFCreateMFByteStreamOnStream)GetProcAddress(hmfp, "MFCreateMFByteStreamOnStream");
    g_MFCreateStreamOnMFByteStream = (pfn_MFCreateStreamOnMFByteStream)GetProcAddress(hmfp, "MFCreateStreamOnMFByteStream");
    g_MFCreateSourceResolver = (pfn_MFCreateSourceResolver)GetProcAddress(hmfp, "MFCreateSourceResolver");
    CHECK(g_MFStartup && g_MFShutdown && g_MFCreateMFByteStreamOnStream &&
          g_MFCreateStreamOnMFByteStream && g_MFCreateSourceResolver);
    if (!g_MFStartup || !g_MFShutdown || !g_MFCreateMFByteStreamOnStream ||
        !g_MFCreateStreamOnMFByteStream || !g_MFCreateSourceResolver) return;

    CHECK(g_MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK);

    HANDLE go_evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(go_evt != NULL);
    HANDLE th[4];
    MfWorkerArg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].go_evt = go_evt;
        args[i].id = i;
        th[i] = CreateThread(NULL, 0, mf_worker_thread, &args[i], 0, NULL);
    }
    SetEvent(go_evt);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 30000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CloseHandle(go_evt);

    CHECK(g_MFShutdown() == S_OK);
}

int main(void)
{
    test_ddraw_rwlock();
    test_mfsource_rwlocks();
    if (g_fails != 0) {
        printf("TEST_P3_CONT16_DD_MFS_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_P3_CONT16_DD_MFS_1440 OK\n");
    return 0;
}
