#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <shobjidl.h>
#include <winsock2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;
#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int g_veh_caught = 0;
static DWORD g_veh_code = 0;
static jmp_buf g_jb;
static LONG CALLBACK seh_catch_veh(PEXCEPTION_POINTERS ep) {
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == g_veh_code) {
        g_veh_caught++;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- 1. H54-COM-02: D3D9SurfaceBuffer chained-SEH destroy ---- */
static const GUID MY_IID_IDirect3DSurface9 = { 0x0cfbaf3a, 0x9ff6, 0x429a, { 0x99,0xb3,0xa2,0x79,0x6a,0xf8,0xb8,0x9b } };
static const GUID MY_IID_IMF2DBuffer       = { 0x7dc9d5f9, 0x9ed9, 0x44ec, { 0x9b,0xbf,0x06,0x00,0xbb,0x58,0x9f,0xbb } };
static const GUID MY_IID_IMFMediaSink      = { 0x6ef2a660, 0x47c0, 0x4666, { 0xb1,0x3d,0xcb,0xb7,0x17,0xf2,0xfa,0x2c } };
static const GUID MY_IID_IMFSampleGrabberSinkCallback = { 0x8c7b80bf, 0xee42, 0x4b59, { 0xb1,0xdf,0x55,0x66,0x8e,0x1b,0xda,0x8c } };
static const GUID MY_MFMediaType_Audio     = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID MY_MFAudioFormat_PCM     = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID MY_MF_MT_MAJOR_TYPE      = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf,0x11,0x0a,0x74,0xc9,0xf9,0x6a,0x8f } };
static const GUID MY_MF_MT_SUBTYPE         = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7,0x4b,0xcb,0x29,0xd7,0x2c,0x35,0xe5 } };

typedef struct { DWORD Format, Type, Usage, Pool, MultiSampleType, MultiSampleQuality, Width, Height; } MyD3DDesc;
typedef struct { INT Pitch; void *pBits; } MyD3DLocked;

typedef struct MockD3D9Surf MockD3D9Surf;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockD3D9Surf *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockD3D9Surf *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockD3D9Surf *);
    HRESULT (STDMETHODCALLTYPE *GetDevice)(MockD3D9Surf *, void **);
    HRESULT (STDMETHODCALLTYPE *SetPrivateData)(MockD3D9Surf *, REFGUID, const void *, DWORD, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetPrivateData)(MockD3D9Surf *, REFGUID, void *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *FreePrivateData)(MockD3D9Surf *, REFGUID);
    DWORD   (STDMETHODCALLTYPE *SetPriority)(MockD3D9Surf *, DWORD);
    DWORD   (STDMETHODCALLTYPE *GetPriority)(MockD3D9Surf *);
    void    (STDMETHODCALLTYPE *PreLoad)(MockD3D9Surf *);
    DWORD   (STDMETHODCALLTYPE *GetType)(MockD3D9Surf *);
    HRESULT (STDMETHODCALLTYPE *GetContainer)(MockD3D9Surf *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *GetDesc)(MockD3D9Surf *, MyD3DDesc *);
    HRESULT (STDMETHODCALLTYPE *LockRect)(MockD3D9Surf *, MyD3DLocked *, const RECT *, DWORD);
    HRESULT (STDMETHODCALLTYPE *UnlockRect)(MockD3D9Surf *);
    HRESULT (STDMETHODCALLTYPE *GetDC)(MockD3D9Surf *, HDC *);
    HRESULT (STDMETHODCALLTYPE *ReleaseDC)(MockD3D9Surf *, HDC);
} MockD3D9SurfVtbl;

struct MockD3D9Surf {
    const MockD3D9SurfVtbl *lpVtbl;
    LONG refs;
    int unlock_calls;
    int throw_on_unlock;
    BYTE pixels[64];
};

static HRESULT STDMETHODCALLTYPE d3d_qi(MockD3D9Surf *s, REFIID iid, void **ppv) {
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &MY_IID_IDirect3DSurface9)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE d3d_addref(MockD3D9Surf *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE d3d_release(MockD3D9Surf *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE d3d_stub(MockD3D9Surf *s) { (void)s; return E_NOTIMPL; }
static DWORD   STDMETHODCALLTYPE d3d_dstub(MockD3D9Surf *s) { (void)s; return 0; }
static void    STDMETHODCALLTYPE d3d_vstub(MockD3D9Surf *s) { (void)s; }
static HRESULT STDMETHODCALLTYPE d3d_getdesc(MockD3D9Surf *s, MyD3DDesc *d) {
    (void)s;
    memset(d, 0, sizeof(*d));
    d->Format = 21; /* D3DFMT_A8R8G8B8 */
    d->Width = 4;
    d->Height = 4;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE d3d_lockrect(MockD3D9Surf *s, MyD3DLocked *r, const RECT *rc, DWORD fl) {
    (void)rc; (void)fl;
    r->Pitch = 16;
    r->pBits = s->pixels;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE d3d_unlockrect(MockD3D9Surf *s) {
    s->unlock_calls++;
    if (s->throw_on_unlock) {
        s->throw_on_unlock = 0;
        RaiseException(0xE0541001u, 0, 0, NULL);
    }
    return S_OK;
}
static const MockD3D9SurfVtbl g_d3d_vtbl = {
    d3d_qi, d3d_addref, d3d_release,
    (void *)d3d_stub, (void *)d3d_stub, (void *)d3d_stub, (void *)d3d_stub,
    (void *)d3d_dstub, (void *)d3d_dstub, (void *)d3d_vstub, (void *)d3d_dstub,
    (void *)d3d_stub, d3d_getdesc, d3d_lockrect, d3d_unlockrect,
    (void *)d3d_stub, (void *)d3d_stub
};

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *Lock2D)(void *, BYTE **, LONG *);
    HRESULT (STDMETHODCALLTYPE *Unlock2D)(void *);
} MyIMF2DBufferVtbl;
typedef struct { const MyIMF2DBufferVtbl *lpVtbl; } MyIMF2DBuffer;

static void test_d3d9_surface_buffer_seh_destroy(HMODULE hMfplat) {
    typedef HRESULT (WINAPI *fn_t)(REFIID, IUnknown *, BOOL, IUnknown **);
    fn_t pCreate = (fn_t)GetProcAddress(hMfplat, "MFCreateDXSurfaceBuffer");
    CHK(pCreate != NULL, "GetProcAddress MFCreateDXSurfaceBuffer");
    if (!pCreate) return;

    MockD3D9Surf surf;
    memset(&surf, 0, sizeof(surf));
    surf.lpVtbl = &g_d3d_vtbl;
    surf.refs = 1;

    IUnknown *buf = NULL;
    HRESULT hr = pCreate(&MY_IID_IDirect3DSurface9, (IUnknown *)&surf, FALSE, &buf);
    CHK(SUCCEEDED(hr) && buf != NULL, "MFCreateDXSurfaceBuffer hr=0x%08lx", (unsigned long)hr);
    if (!buf) return;
    CHK(surf.refs == 2, "D3D9SurfaceBuffer should hold ref on surf (got %ld)", (long)surf.refs);

    MyIMF2DBuffer *b2d = NULL;
    hr = buf->lpVtbl->QueryInterface(buf, &MY_IID_IMF2DBuffer, (void **)&b2d);
    CHK(SUCCEEDED(hr) && b2d != NULL, "QI IMF2DBuffer hr=0x%08lx", (unsigned long)hr);
    if (b2d) {
        BYTE *scan0 = NULL;
        LONG pitch = 0;
        hr = b2d->lpVtbl->Lock2D(b2d, &scan0, &pitch);
        CHK(SUCCEEDED(hr) && scan0 == surf.pixels && pitch == 16, "Lock2D hr=0x%08lx pitch=%ld", (unsigned long)hr, (long)pitch);
        b2d->lpVtbl->Release(b2d);
    }

    /* Leave buffer locked so destroy() calls UnlockRect() -> raises SEH -> chained destroy STILL releases surface! */
    surf.throw_on_unlock = 1;
    g_veh_caught = 0;
    g_veh_code = 0xE0541001u;
    PVOID veh = AddVectoredExceptionHandler(1, seh_catch_veh);
    if (setjmp(g_jb) == 0) {
        buf->lpVtbl->Release(buf);
    }
    RemoveVectoredExceptionHandler(veh);
    CHK(g_veh_caught == 1, "D3D9SurfaceBuffer UnlockRect SEH not caught (%d)", g_veh_caught);
    CHK(surf.unlock_calls == 1, "D3D9SurfaceBuffer UnlockRect calls=%d", surf.unlock_calls);
    CHK(surf.refs == 1, "D3D9SurfaceBuffer chained-SEH destroy leaked surface ref (refs=%ld)", (long)surf.refs);
}

/* ---- 2. H54-COM-02 + H54-COM-01: WavSourceReader chained-SEH destroy + ReadSample out-param pokes ---- */
typedef struct MockWavStream MockWavStream;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockWavStream *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockWavStream *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockWavStream *);
    HRESULT (STDMETHODCALLTYPE *GetCapabilities)(MockWavStream *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetLength)(MockWavStream *, ULONGLONG *);
    HRESULT (STDMETHODCALLTYPE *SetLength)(MockWavStream *, ULONGLONG);
    HRESULT (STDMETHODCALLTYPE *GetCurrentPosition)(MockWavStream *, ULONGLONG *);
    HRESULT (STDMETHODCALLTYPE *SetCurrentPosition)(MockWavStream *, ULONGLONG);
    HRESULT (STDMETHODCALLTYPE *IsEndOfStream)(MockWavStream *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *Read)(MockWavStream *, BYTE *, ULONG, ULONG *);
    HRESULT (STDMETHODCALLTYPE *BeginRead)(MockWavStream *, BYTE *, ULONG, void *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *EndRead)(MockWavStream *, void *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *Write)(MockWavStream *, const BYTE *, ULONG, ULONG *);
    HRESULT (STDMETHODCALLTYPE *BeginWrite)(MockWavStream *, const BYTE *, ULONG, void *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *EndWrite)(MockWavStream *, void *, ULONG *);
    HRESULT (STDMETHODCALLTYPE *Seek)(MockWavStream *, int, LONGLONG, DWORD, ULONGLONG *);
    HRESULT (STDMETHODCALLTYPE *Flush)(MockWavStream *);
    HRESULT (STDMETHODCALLTYPE *Close)(MockWavStream *);
} MockWavStreamVtbl;

struct MockWavStream {
    const MockWavStreamVtbl *lpVtbl;
    LONG refs;
    int throw_on_release;
    BYTE wav[44 + 256];
    ULONGLONG pos;
};

static HRESULT STDMETHODCALLTYPE mws_qi(MockWavStream *s, REFIID iid, void **ppv) {
    (void)iid;
    InterlockedIncrement(&s->refs);
    *ppv = s;
    return S_OK;
}
static ULONG STDMETHODCALLTYPE mws_addref(MockWavStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE mws_release(MockWavStream *s) {
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_on_release) {
        s->throw_on_release = 0;
        RaiseException(0xE0541002u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE mws_caps(MockWavStream *s, DWORD *c) { (void)s; *c = 1 | 4; return S_OK; }
static HRESULT STDMETHODCALLTYPE mws_len(MockWavStream *s, ULONGLONG *l) { *l = sizeof(s->wav); return S_OK; }
static HRESULT STDMETHODCALLTYPE mws_setlen(MockWavStream *s, ULONGLONG l) { (void)s; (void)l; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mws_getpos(MockWavStream *s, ULONGLONG *p) { *p = s->pos; return S_OK; }
static HRESULT STDMETHODCALLTYPE mws_setpos(MockWavStream *s, ULONGLONG p) { s->pos = p > sizeof(s->wav) ? sizeof(s->wav) : p; return S_OK; }
static HRESULT STDMETHODCALLTYPE mws_eos(MockWavStream *s, BOOL *e) { *e = (s->pos >= sizeof(s->wav)); return S_OK; }
static HRESULT STDMETHODCALLTYPE mws_read(MockWavStream *s, BYTE *b, ULONG n, ULONG *got) {
    ULONGLONG rem = s->pos < sizeof(s->wav) ? sizeof(s->wav) - s->pos : 0;
    ULONG take = (ULONG)(n < rem ? n : rem);
    if (take) memcpy(b, s->wav + s->pos, take);
    s->pos += take;
    if (got) *got = take;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mws_stub(MockWavStream *s) { (void)s; return E_NOTIMPL; }
static const MockWavStreamVtbl g_mws_vtbl = {
    mws_qi, mws_addref, mws_release,
    mws_caps, mws_len, mws_setlen, mws_getpos, mws_setpos, mws_eos, mws_read,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub,
    (void *)mws_stub, (void *)mws_stub, (void *)mws_stub, (void *)mws_stub
};

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetStreamSelection)(void *, DWORD, BOOL *);
    HRESULT (STDMETHODCALLTYPE *SetStreamSelection)(void *, DWORD, BOOL);
    HRESULT (STDMETHODCALLTYPE *GetNativeMediaType)(void *, DWORD, DWORD, void **);
    HRESULT (STDMETHODCALLTYPE *GetCurrentMediaType)(void *, DWORD, void **);
    HRESULT (STDMETHODCALLTYPE *SetCurrentMediaType)(void *, DWORD, DWORD *, void *);
    HRESULT (STDMETHODCALLTYPE *SetCurrentPosition)(void *, REFGUID, const PROPVARIANT *);
    HRESULT (STDMETHODCALLTYPE *ReadSample)(void *, DWORD, DWORD, DWORD *, DWORD *, LONGLONG *, IUnknown **);
} MySourceReaderVtbl;
typedef struct { const MySourceReaderVtbl *lpVtbl; } MySourceReader;

static void build_pcm_wav(BYTE *buf, DWORD data_bytes) {
    DWORD riff_sz = 36 + data_bytes;
    WORD fmt_tag = 1, ch = 1, align = 2, bits = 16;
    DWORD rate = 44100, bps = 88200, fmt_sz = 16;
    memcpy(buf + 0, "RIFF", 4);  memcpy(buf + 4, &riff_sz, 4); memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4); memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &fmt_tag, 2); memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &rate, 4); memcpy(buf + 28, &bps, 4);
    memcpy(buf + 32, &align, 2); memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4); memcpy(buf + 40, &data_bytes, 4);
    memset(buf + 44, 0x11, data_bytes);
}

static void test_wav_reader_pokes_and_seh_destroy(HMODULE hMfreadwrite, void *ro_page) {
    typedef HRESULT (WINAPI *fn_t)(void *, void *, void **);
    fn_t pCreate = (fn_t)GetProcAddress(hMfreadwrite, "MFCreateSourceReaderFromByteStream");
    CHK(pCreate != NULL, "GetProcAddress MFCreateSourceReaderFromByteStream");
    if (!pCreate) return;

    MockWavStream bs;
    memset(&bs, 0, sizeof(bs));
    bs.lpVtbl = &g_mws_vtbl;
    bs.refs = 1;
    build_pcm_wav(bs.wav, 256);

    MySourceReader *sr = NULL;
    HRESULT hr = pCreate(&bs, NULL, (void **)&sr);
    CHK(SUCCEEDED(hr) && sr != NULL, "MFCreateSourceReaderFromByteStream hr=0x%08lx", (unsigned long)hr);
    if (!sr) return;

    /* Read-only sflags must either fail cleanly with E_POINTER (WavSourceReader) or raise clean C0000005 AV (SourceReader) */
    IUnknown *smp = NULL;
    DWORD actual = 99, sflags = 0;
    LONGLONG ts = -1;
    g_veh_caught = 0;
    g_veh_code = STATUS_ACCESS_VIOLATION;
    PVOID av_veh = AddVectoredExceptionHandler(1, seh_catch_veh);
    if (setjmp(g_jb) == 0) {
        hr = sr->lpVtbl->ReadSample(sr, 0, 0, &actual, (DWORD *)ro_page, &ts, &smp);
    } else {
        hr = E_POINTER;
    }
    RemoveVectoredExceptionHandler(av_veh);
    CHK(hr == E_POINTER || g_veh_caught == 1, "SourceReader ReadSample RO sflags expected E_POINTER or C0000005 got hr=0x%08lx veh=%d", (unsigned long)hr, g_veh_caught);

    hr = sr->lpVtbl->ReadSample(sr, 0, 0, &actual, &sflags, &ts, &smp);
    CHK(SUCCEEDED(hr) && smp != NULL && actual == 0, "WavSourceReader ReadSample valid hr=0x%08lx smp=%p", (unsigned long)hr, (void *)smp);
    if (smp) smp->lpVtbl->Release(smp);

    /* Chained-SEH destroy when guest IMFByteStream::Release raises SEH */
    bs.throw_on_release = 1;
    g_veh_caught = 0;
    g_veh_code = 0xE0541002u;
    PVOID veh = AddVectoredExceptionHandler(1, seh_catch_veh);
    if (setjmp(g_jb) == 0) {
        sr->lpVtbl->Release(sr);
    }
    RemoveVectoredExceptionHandler(veh);
    CHK(bs.refs == 1, "WavSourceReader chained-SEH destroy leaked bs ref (refs=%ld)", (long)bs.refs);
}

/* ---- 3. H54-COM-02: Grabber chained-SEH destroy ---- */
typedef struct MockGrabCb MockGrabCb;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockGrabCb *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockGrabCb *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockGrabCb *);
    HRESULT (STDMETHODCALLTYPE *OnClockStart)(MockGrabCb *, LONGLONG, LONGLONG);
    HRESULT (STDMETHODCALLTYPE *OnClockStop)(MockGrabCb *, LONGLONG);
    HRESULT (STDMETHODCALLTYPE *OnClockPause)(MockGrabCb *, LONGLONG);
    HRESULT (STDMETHODCALLTYPE *OnClockRestart)(MockGrabCb *, LONGLONG);
    HRESULT (STDMETHODCALLTYPE *OnClockSetRate)(MockGrabCb *, LONGLONG, float);
    HRESULT (STDMETHODCALLTYPE *OnSetPresentationClock)(MockGrabCb *, void *);
    HRESULT (STDMETHODCALLTYPE *OnProcessSample)(MockGrabCb *, REFGUID, DWORD, LONGLONG, LONGLONG, const BYTE *, DWORD);
    HRESULT (STDMETHODCALLTYPE *OnShutdown)(MockGrabCb *);
} MockGrabCbVtbl;

struct MockGrabCb {
    const MockGrabCbVtbl *lpVtbl;
    LONG refs;
    int throw_on_release;
};
static HRESULT STDMETHODCALLTYPE mgc_qi(MockGrabCb *s, REFIID iid, void **ppv) {
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &MY_IID_IMFSampleGrabberSinkCallback)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mgc_addref(MockGrabCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE mgc_release(MockGrabCb *s) {
    LONG r = InterlockedDecrement(&s->refs);
    if (s->throw_on_release) {
        s->throw_on_release = 0;
        RaiseException(0xE0541003u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE mgc_ok(MockGrabCb *s) { (void)s; return S_OK; }
static const MockGrabCbVtbl g_mgc_vtbl = {
    mgc_qi, mgc_addref, mgc_release,
    (void *)mgc_ok, (void *)mgc_ok, (void *)mgc_ok, (void *)mgc_ok,
    (void *)mgc_ok, (void *)mgc_ok, (void *)mgc_ok, (void *)mgc_ok
};

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    /* IMFAttributes: slots 3..32 (30 methods), IMFActivate: ActivateObject=33, ShutdownObject=34, DetachObject=35 */
    void   *attrs[30];
    HRESULT (STDMETHODCALLTYPE *ActivateObject)(void *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *ShutdownObject)(void *);
} MyActivateVtbl;
typedef struct { const MyActivateVtbl *lpVtbl; } MyActivate;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    void   *slots[6];
    HRESULT (STDMETHODCALLTYPE *Shutdown)(void *);
} MySinkVtbl;
typedef struct { const MySinkVtbl *lpVtbl; } MySink;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    void   *pad[21];
    HRESULT (STDMETHODCALLTYPE *SetGUID)(void *, REFGUID, REFGUID);
} MyMediaTypeVtbl;
typedef struct { const MyMediaTypeVtbl *lpVtbl; } MyMediaType;

static void test_grabber_seh_destroy(HMODULE hMfplat, HMODULE hMf) {
    typedef HRESULT (WINAPI *cmt_t)(void **);
    typedef HRESULT (WINAPI *csg_t)(void *, void *, void **);
    cmt_t pCreateMT = (cmt_t)GetProcAddress(hMfplat, "MFCreateMediaType");
    csg_t pCreateSG = (csg_t)GetProcAddress(hMf, "MFCreateSampleGrabberSinkActivate");
    CHK(pCreateMT && pCreateSG, "MFCreateMediaType/MFCreateSampleGrabberSinkActivate lookup");
    if (!pCreateMT || !pCreateSG) return;

    MyMediaType *mt = NULL;
    HRESULT hr = pCreateMT((void **)&mt);
    CHK(SUCCEEDED(hr) && mt, "MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
    if (!mt) return;
    mt->lpVtbl->SetGUID(mt, &MY_MF_MT_MAJOR_TYPE, &MY_MFMediaType_Audio);
    mt->lpVtbl->SetGUID(mt, &MY_MF_MT_SUBTYPE, &MY_MFAudioFormat_PCM);

    MockGrabCb cb = { &g_mgc_vtbl, 1, 0 };
    MyActivate *act = NULL;
    hr = pCreateSG(mt, &cb, (void **)&act);
    CHK(SUCCEEDED(hr) && act, "MFCreateSampleGrabberSinkActivate hr=0x%08lx", (unsigned long)hr);
    if (act) {
        MySink *sink = NULL;
        hr = act->lpVtbl->ActivateObject(act, &MY_IID_IMFMediaSink, (void **)&sink);
        CHK(SUCCEEDED(hr) && sink, "Grabber ActivateObject hr=0x%08lx", (unsigned long)hr);
        act->lpVtbl->Release(act);
        if (sink) {
            /* Release without calling Shutdown first so Grabber::release_com_refs() drops cb_ under chained SEH */
            cb.throw_on_release = 1;
            g_veh_caught = 0;
            g_veh_code = 0xE0541003u;
            PVOID veh = AddVectoredExceptionHandler(1, seh_catch_veh);
            if (setjmp(g_jb) == 0) {
                sink->lpVtbl->Release(sink);
            }
            RemoveVectoredExceptionHandler(veh);
            CHK(g_veh_caught == 1, "Grabber cb Release SEH not caught (%d)", g_veh_caught);
            CHK(cb.refs == 1, "Grabber chained-SEH destroy leaked cb ref (refs=%ld)", (long)cb.refs);
        }
    }
    mt->lpVtbl->Release(mt);
}

/* ---- 4. H54-COM-01: MFEndGetHostByName peek/poke & CallRefs ---- */
typedef struct MockHostCb MockHostCb;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockHostCb *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockHostCb *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockHostCb *);
    HRESULT (STDMETHODCALLTYPE *GetParameters)(MockHostCb *, DWORD *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(MockHostCb *, IUnknown *);
} MockHostCbVtbl;
struct MockHostCb {
    const MockHostCbVtbl *lpVtbl;
    LONG refs;
    HANDLE ev;
    IUnknown *result;
};
static HRESULT STDMETHODCALLTYPE mhc_qi(MockHostCb *s, REFIID iid, void **ppv) {
    (void)iid; InterlockedIncrement(&s->refs); *ppv = s; return S_OK;
}
static ULONG STDMETHODCALLTYPE mhc_addref(MockHostCb *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE mhc_release(MockHostCb *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT STDMETHODCALLTYPE mhc_params(MockHostCb *s, DWORD *f, DWORD *q) { (void)s; *f = 0; *q = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mhc_invoke(MockHostCb *s, IUnknown *r) {
    if (r) r->lpVtbl->AddRef(r);
    s->result = r;
    SetEvent(s->ev);
    return S_OK;
}
static const MockHostCbVtbl g_mhc_vtbl = { mhc_qi, mhc_addref, mhc_release, mhc_params, mhc_invoke };

static void test_mf_host_by_name(HMODULE hMf, void *ro_page) {
    typedef HRESULT (WINAPI *beg_t)(const WCHAR *, void *, IUnknown *);
    typedef HRESULT (WINAPI *end_t)(IUnknown *, void *, DWORD *);
    beg_t pBeg = (beg_t)GetProcAddress(hMf, "MFBeginGetHostByName");
    end_t pEnd = (end_t)GetProcAddress(hMf, "MFEndGetHostByName");
    CHK(pBeg && pEnd, "MFBeginGetHostByName/MFEndGetHostByName lookup");
    if (!pBeg || !pEnd) return;

    MockHostCb cb = { &g_mhc_vtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
    HRESULT hr = pBeg(L"127.0.0.1", &cb, NULL);
    CHK(SUCCEEDED(hr), "MFBeginGetHostByName hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        DWORD w = WaitForSingleObject(cb.ev, 5000);
        CHK(w == WAIT_OBJECT_0 && cb.result != NULL, "MFBeginGetHostByName callback wait=%lu", (unsigned long)w);
        if (cb.result) {
            BYTE addr[128];
            DWORD sz = sizeof(addr);
            /* RO cb must return E_INVALIDARG cleanly */
            hr = pEnd(cb.result, addr, (DWORD *)ro_page);
            CHK(hr == E_INVALIDARG, "MFEndGetHostByName RO cb expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
            /* RO addr must return E_INVALIDARG cleanly */
            hr = pEnd(cb.result, ro_page, &sz);
            CHK(hr == E_INVALIDARG, "MFEndGetHostByName RO addr expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
            /* Too-small buffer must return E_NOT_SUFFICIENT_BUFFER and update cb */
            DWORD small_sz = 2;
            hr = pEnd(cb.result, addr, &small_sz);
            CHK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && small_sz >= 16,
                "MFEndGetHostByName small buf hr=0x%08lx need=%lu", (unsigned long)hr, (unsigned long)small_sz);
            /* Normal success */
            sz = sizeof(addr);
            memset(addr, 0, sizeof(addr));
            hr = pEnd(cb.result, addr, &sz);
            CHK(SUCCEEDED(hr) && sz >= 16, "MFEndGetHostByName valid hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)sz);
            cb.result->lpVtbl->Release(cb.result);
        }
    }
    CloseHandle(cb.ev);
}

/* ---- 5. H54-UNI-02: propsys BSTR allocations ---- */
static void test_propsys_bstr(void) {
    HMODULE hPs = LoadLibraryW(L"propsys.dll");
    CHK(hPs != NULL, "LoadLibrary propsys.dll");
    if (!hPs) return;
    typedef HRESULT (WINAPI *pv2b_t)(const PROPVARIANT *, BSTR *);
    pv2b_t pPv2Bstr = (pv2b_t)GetProcAddress(hPs, "PropVariantToBSTR");
    CHK(pPv2Bstr != NULL, "GetProcAddress PropVariantToBSTR");
    if (pPv2Bstr) {
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_LPWSTR;
        pv.pwszVal = (LPWSTR)L"HelloPropsysBstr";
        BSTR b = NULL;
        HRESULT hr = pPv2Bstr(&pv, &b);
        CHK(SUCCEEDED(hr) && b && SysStringLen(b) == 16 && wcscmp(b, L"HelloPropsysBstr") == 0,
            "PropVariantToBSTR VT_LPWSTR hr=0x%08lx", (unsigned long)hr);
        if (b) SysFreeString(b);

        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_EMPTY;
        b = NULL;
        hr = pPv2Bstr(&pv, &b);
        CHK(SUCCEEDED(hr) && b && SysStringLen(b) == 0, "PropVariantToBSTR VT_EMPTY hr=0x%08lx", (unsigned long)hr);
        if (b) SysFreeString(b);
    }
    FreeLibrary(hPs);
}

/* ---- 6. H54-UNI-04: oleaut32_ext deep TYPEDESC (> 16) + cycle + deep VT_CARRAY ---- */
static void test_oleaut_deep_typedesc(void) {
    WCHAR tmp_dir[MAX_PATH], tlb_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(tlb_path, L"%sh54_deep_%lu.tlb", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(tlb_path);

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN64, tlb_path, &ctl);
    CHK(SUCCEEDED(hr) && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (!ctl) return;

    /* 24-level VT_PTR -> ... -> VT_I4 (previously truncated at depth 16 to VT_VOID!) */
    ICreateTypeInfo *cti = NULL;
    hr = ctl->lpVtbl->CreateTypeInfo(ctl, L"DeepPtrAlias", TKIND_ALIAS, &cti);
    CHK(SUCCEEDED(hr) && cti != NULL, "CreateTypeInfo DeepPtrAlias hr=0x%08lx", (unsigned long)hr);
    if (cti) {
        TYPEDESC chain[25];
        memset(chain, 0, sizeof(chain));
        for (int i = 0; i < 24; i++) {
            chain[i].vt = VT_PTR;
            chain[i].lptdesc = &chain[i + 1];
        }
        chain[24].vt = VT_I4;
        hr = cti->lpVtbl->SetTypeDescAlias(cti, &chain[0]);
        CHK(SUCCEEDED(hr), "SetTypeDescAlias 24-deep ptr hr=0x%08lx", (unsigned long)hr);

        ITypeInfo *ti = NULL;
        hr = cti->lpVtbl->QueryInterface(cti, &IID_ITypeInfo, (void **)&ti);
        CHK(SUCCEEDED(hr) && ti != NULL, "QI ITypeInfo DeepPtrAlias");
        if (ti) {
            TYPEATTR *ta = NULL;
            hr = ti->lpVtbl->GetTypeAttr(ti, &ta);
            CHK(SUCCEEDED(hr) && ta != NULL, "GetTypeAttr DeepPtrAlias");
            if (ta) {
                const TYPEDESC *cur = &ta->tdescAlias;
                int ptr_depth = 0;
                while (cur->vt == VT_PTR && cur->lptdesc && ptr_depth < 30) {
                    ptr_depth++;
                    cur = cur->lptdesc;
                }
                CHK(ptr_depth == 24 && cur->vt == VT_I4,
                    "DeepPtrAlias expected 24 VT_PTR -> VT_I4, got depth=%d leaf=0x%x", ptr_depth, (unsigned)cur->vt);
                ti->lpVtbl->ReleaseTypeAttr(ti, ta);
            }
            ti->lpVtbl->Release(ti);
        }
        cti->lpVtbl->Release(cti);
    }

    /* Self-cyclic TYPEDESC must terminate cleanly instead of hanging/stack-overflowing */
    ICreateTypeInfo *cti_cyc = NULL;
    hr = ctl->lpVtbl->CreateTypeInfo(ctl, L"CyclicAlias", TKIND_ALIAS, &cti_cyc);
    if (SUCCEEDED(hr) && cti_cyc) {
        TYPEDESC cyc;
        memset(&cyc, 0, sizeof(cyc));
        cyc.vt = VT_PTR;
        cyc.lptdesc = &cyc;
        hr = cti_cyc->lpVtbl->SetTypeDescAlias(cti_cyc, &cyc);
        CHK(SUCCEEDED(hr), "SetTypeDescAlias cyclic hr=0x%08lx", (unsigned long)hr);
        cti_cyc->lpVtbl->Release(cti_cyc);
    }

    /* 20-level nested VT_CARRAY wrapping VT_I4: layout must compute size=4, align=4 (previously 0 at >16!) */
    ICreateTypeInfo *cti_arr = NULL;
    hr = ctl->lpVtbl->CreateTypeInfo(ctl, L"DeepArrAlias", TKIND_ALIAS, &cti_arr);
    if (SUCCEEDED(hr) && cti_arr) {
        ARRAYDESC ads[20];
        memset(ads, 0, sizeof(ads));
        for (int i = 0; i < 20; i++) {
            ads[i].cDims = 1;
            ads[i].rgbounds[0].cElements = 1;
            ads[i].rgbounds[0].lLbound = 0;
            if (i + 1 < 20) {
                ads[i].tdescElem.vt = VT_CARRAY;
                ads[i].tdescElem.lpadesc = &ads[i + 1];
            } else {
                ads[i].tdescElem.vt = VT_I4;
            }
        }
        TYPEDESC top;
        memset(&top, 0, sizeof(top));
        top.vt = VT_CARRAY;
        top.lpadesc = &ads[0];
        hr = cti_arr->lpVtbl->SetTypeDescAlias(cti_arr, &top);
        CHK(SUCCEEDED(hr), "SetTypeDescAlias 20-deep carray hr=0x%08lx", (unsigned long)hr);

        ITypeInfo *ti = NULL;
        if (SUCCEEDED(cti_arr->lpVtbl->QueryInterface(cti_arr, &IID_ITypeInfo, (void **)&ti)) && ti) {
            TYPEATTR *ta = NULL;
            if (SUCCEEDED(ti->lpVtbl->GetTypeAttr(ti, &ta)) && ta) {
                CHK(ta->cbSizeInstance == 4 && ta->cbAlignment == 4,
                    "DeepArrAlias layout expected size=4 align=4, got size=%lu align=%u",
                    (unsigned long)ta->cbSizeInstance, (unsigned)ta->cbAlignment);
                ti->lpVtbl->ReleaseTypeAttr(ti, ta);
            }
            ti->lpVtbl->Release(ti);
        }
        cti_arr->lpVtbl->Release(cti_arr);
    }

    hr = ctl->lpVtbl->SaveAllChanges(ctl);
    CHK(SUCCEEDED(hr), "SaveAllChanges deep typelib hr=0x%08lx", (unsigned long)hr);
    ctl->lpVtbl->Release(ctl);

    /* Verify MSFT file was written non-empty (note: LoadTypeLib hostile-file parser keeps MAX_DEPTH=16) */
    HANDLE hf = CreateFileW(tlb_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHK(hf != INVALID_HANDLE_VALUE, "CreateFileW deep typelib");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD fsz = GetFileSize(hf, NULL);
        CHK(fsz > 64, "deep typelib file too small (%lu)", (unsigned long)fsz);
        CloseHandle(hf);
    }
    DeleteFileW(tlb_path);
}

/* ---- 7. Smoke tests for WINAPI XMM dispatchers, mfplay register_live, mfengine cmds_, comdlg/wbemdisp ---- */
static void test_dispatchers_and_mf_smoke(void) {
    /* comdlg: DialogBase::qi_common & add_ctrl WINAPI */
    IFileOpenDialog *fod = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&fod);
    CHK(SUCCEEDED(hr) && fod != NULL, "CoCreateInstance FileOpenDialog hr=0x%08lx", (unsigned long)hr);
    if (fod) {
        IFileDialogCustomize *cust = NULL;
        hr = fod->lpVtbl->QueryInterface(fod, &IID_IFileDialogCustomize, (void **)&cust);
        CHK(SUCCEEDED(hr) && cust != NULL, "QI IFileDialogCustomize hr=0x%08lx", (unsigned long)hr);
        if (cust) {
            CHK(SUCCEEDED(cust->lpVtbl->AddPushButton(cust, 101, L"Btn")), "AddPushButton");
            CHK(SUCCEEDED(cust->lpVtbl->AddEditBox(cust, 102, L"Edit")), "AddEditBox");
            cust->lpVtbl->Release(cust);
        }
        fod->lpVtbl->Release(fod);
    }

    /* wbemdisp: lookup_dispid & make_wbem_typeinfo WINAPI */
    static const CLSID CLSID_SWbemLocator_ = { 0x76a64158, 0xcb41, 0x11d1, { 0x8b,0x02,0x00,0x60,0x08,0x06,0xd9,0xb6 } };
    IDispatch *loc = NULL;
    hr = CoCreateInstance(&CLSID_SWbemLocator_, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&loc);
    CHK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance SWbemLocator hr=0x%08lx", (unsigned long)hr);
    if (loc) {
        LPOLESTR nm = (LPOLESTR)L"ConnectServer";
        DISPID id = -1;
        hr = loc->lpVtbl->GetIDsOfNames(loc, &IID_NULL, &nm, 1, 0, &id);
        CHK(SUCCEEDED(hr) && id != -1, "SWbemLocator GetIDsOfNames hr=0x%08lx id=%ld", (unsigned long)hr, (long)id);
        ITypeInfo *ti = NULL;
        hr = loc->lpVtbl->GetTypeInfo(loc, 0, 0, &ti);
        CHK(SUCCEEDED(hr) && ti != NULL, "SWbemLocator GetTypeInfo hr=0x%08lx", (unsigned long)hr);
        if (ti) ti->lpVtbl->Release(ti);
        loc->lpVtbl->Release(loc);
    }

    /* mfplay: register_live out of ctor */
    HMODULE hMfplay = LoadLibraryW(L"mfplay.dll");
    if (hMfplay) {
        typedef HRESULT (WINAPI *mp_t)(const WCHAR *, BOOL, DWORD, void *, HWND, IUnknown **);
        mp_t pCreate = (mp_t)GetProcAddress(hMfplay, "MFPCreateMediaPlayer");
        CHK(pCreate != NULL, "GetProcAddress MFPCreateMediaPlayer");
        if (pCreate) {
            IUnknown *mp = NULL;
            hr = pCreate(NULL, FALSE, 0, NULL, NULL, &mp);
            CHK(SUCCEEDED(hr) && mp != NULL, "MFPCreateMediaPlayer hr=0x%08lx", (unsigned long)hr);
            if (mp) mp->lpVtbl->Release(mp);
        }
        FreeLibrary(hMfplay);
    }
}

int main(void) {
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHK(ro_page != NULL, "VirtualAlloc RO page");

    HMODULE hMfplat = LoadLibraryW(L"mfplat.dll");
    HMODULE hMf = LoadLibraryW(L"mf.dll");
    HMODULE hMfrw = LoadLibraryW(L"mfreadwrite.dll");
    typedef HRESULT (WINAPI *mfstart_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mfshut_t)(void);
    mfstart_t pStart = hMfplat ? (mfstart_t)GetProcAddress(hMfplat, "MFStartup") : NULL;
    mfshut_t  pShut  = hMfplat ? (mfshut_t)GetProcAddress(hMfplat, "MFShutdown") : NULL;
    if (pStart) pStart(0x00020070u, 0);

    if (hMfplat) test_d3d9_surface_buffer_seh_destroy(hMfplat);
    if (hMfrw && ro_page) test_wav_reader_pokes_and_seh_destroy(hMfrw, ro_page);
    if (hMfplat && hMf) test_grabber_seh_destroy(hMfplat, hMf);
    if (hMfplat && ro_page) test_mf_host_by_name(hMfplat, ro_page);
    test_propsys_bstr();
    test_oleaut_deep_typedesc();
    test_dispatchers_and_mf_smoke();

    if (pShut) pShut();
    if (hMfrw) FreeLibrary(hMfrw);
    if (hMf) FreeLibrary(hMf);
    if (hMfplat) FreeLibrary(hMfplat);
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H54_FINAL_CLOSE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H54_FINAL_CLOSE_1440 OK\n");
    return 0;
}
