/*
 * Wave S (1439): DirectShow amstream SplitOut & PullSplitterFilter dynamic GetMediaType
 * upright flip + sub-rect/pitch + Stop->Run latched format persistence + bottom-up sub-rect
 * Y-origin + (0,0) clipped rcTarget + negative rcTarget + unreadable dmt->pbFormat/pUnk +
 * SplitOut sub-rect->empty-rcTarget reset + AMStreamPin stopped-state EOS/BeginFlush
 * eos_count_ isolation + Win11 stopped Receive() parity.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <ddraw.h>
#include <amstream.h>
#include <dshow.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

DEFINE_GUID(T_CLSID_TtFFmpegSplitter, 0x7d1d4b62, 0x3c6e, 0x4f0a, 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01);

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)
#define CHECK_HR(expr, want) do { \
    HRESULT hr_ = (expr); \
    CHECK(hr_ == (HRESULT)(want), "%s: hr %#lx, want %#lx", #expr, (unsigned long)hr_, (unsigned long)(want)); \
} while (0)

static void put32(BYTE **p, DWORD v) { memcpy(*p, &v, 4); *p += 4; }
static void put16(BYTE **p, WORD v) { memcpy(*p, &v, 2); *p += 2; }
static void putcc(BYTE **p, const char *cc) { memcpy(*p, cc, 4); *p += 4; }

#define AVI_W 4
#define AVI_H 4
#define AVI_FRAMES 3

static DWORD avi_pixel(int f, int x, int y)
{
    return (DWORD)(((f + 1) << 16) | ((y + 1) << 8) | ((x + 1) << 4));
}

static void make_avi(const WCHAR *path)
{
    static BYTE buf[4096];
    const DWORD frame = AVI_W * AVI_H * 4;
    BYTE *p = buf, *riff_size, *hdrl_size, *strl_size, *movi_size, *movi_start;
    DWORD offs[AVI_FRAMES];

    putcc(&p, "RIFF"); riff_size = p; put32(&p, 0); putcc(&p, "AVI ");
    putcc(&p, "LIST"); hdrl_size = p; put32(&p, 0); putcc(&p, "hdrl");
    putcc(&p, "avih"); put32(&p, 56);
    put32(&p, 100000); put32(&p, frame * 10); put32(&p, 0); put32(&p, 0x10);
    put32(&p, AVI_FRAMES); put32(&p, 0); put32(&p, 1); put32(&p, frame);
    put32(&p, AVI_W); put32(&p, AVI_H); put32(&p, 0); put32(&p, 0); put32(&p, 0); put32(&p, 0);
    putcc(&p, "LIST"); strl_size = p; put32(&p, 0); putcc(&p, "strl");
    putcc(&p, "strh"); put32(&p, 56);
    putcc(&p, "vids"); put32(&p, 0); put32(&p, 0); put16(&p, 0); put16(&p, 0); put32(&p, 0);
    put32(&p, 1); put32(&p, 10); put32(&p, 0); put32(&p, AVI_FRAMES); put32(&p, frame); put32(&p, 0xFFFFFFFF); put32(&p, 0);
    put16(&p, 0); put16(&p, 0); put16(&p, AVI_W); put16(&p, AVI_H);
    putcc(&p, "strf"); put32(&p, 40);
    put32(&p, 40); put32(&p, AVI_W); put32(&p, AVI_H); put16(&p, 1); put16(&p, 32); put32(&p, 0);
    put32(&p, frame); put32(&p, 0); put32(&p, 0); put32(&p, 0); put32(&p, 0);
    { DWORD n = (DWORD)(p - strl_size - 4); memcpy(strl_size, &n, 4); }
    { DWORD n = (DWORD)(p - hdrl_size - 4); memcpy(hdrl_size, &n, 4); }
    putcc(&p, "LIST"); movi_size = p; put32(&p, 0); movi_start = p; putcc(&p, "movi");
    for (int f = 0; f < AVI_FRAMES; f++) {
        offs[f] = (DWORD)(p - movi_start);
        putcc(&p, "00db"); put32(&p, frame);
        /* Standard bottom-up DIB storage in AVI: row 0 on disk is bottom scanline (AVI_H - 1). */
        for (int row = 0; row < AVI_H; row++)
            for (int x = 0; x < AVI_W; x++)
                put32(&p, avi_pixel(f, x, AVI_H - 1 - row));
    }
    { DWORD n = (DWORD)(p - movi_size - 4); memcpy(movi_size, &n, 4); }
    putcc(&p, "idx1"); put32(&p, 16 * AVI_FRAMES);
    for (int f = 0; f < AVI_FRAMES; f++) {
        putcc(&p, "00db"); put32(&p, 0x10); put32(&p, offs[f]); put32(&p, frame);
    }
    { DWORD n = (DWORD)(p - riff_size - 4); memcpy(riff_size, &n, 4); }

    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD done = 0;
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW avi failed: %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        CHECK(WriteFile(h, buf, (DWORD)(p - buf), &done, NULL) && done == (DWORD)(p - buf), "WriteFile avi");
        CloseHandle(h);
    }
}

static IPin *find_pin_dir(IBaseFilter *flt, PIN_DIRECTION want)
{
    IEnumPins *ep = NULL;
    IPin *pin = NULL, *ret = NULL;
    ULONG n = 0;
    if (IBaseFilter_EnumPins(flt, &ep) != S_OK || !ep) return NULL;
    while (IEnumPins_Next(ep, 1, &pin, &n) == S_OK && n == 1) {
        PIN_DIRECTION dir = PINDIR_INPUT;
        if (IPin_QueryDirection(pin, &dir) == S_OK && dir == want) { ret = pin; break; }
        IPin_Release(pin);
    }
    IEnumPins_Release(ep);
    return ret;
}

static void test_avi_ddallocator_upright(const WCHAR *path)
{
    IAMMultiMediaStream *mm = NULL;
    IMediaStream *ms = NULL;
    IDirectDrawMediaStream *dds = NULL;
    IDirectDrawStreamSample *sample = NULL;
    IDirectDrawSurface *surf = NULL;
    RECT rc;

    CHECK_HR(CoCreateInstance(&CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream, (void **)&mm), S_OK);
    if (!mm) return;
    CHECK_HR(IAMMultiMediaStream_Initialize(mm, STREAMTYPE_READ, 0, NULL), S_OK);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, 0, &ms), S_OK);
    if (!ms) goto out;
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IDirectDrawMediaStream, (void **)&dds), S_OK);
    CHECK_HR(IAMMultiMediaStream_OpenFile(mm, path, 0), S_OK);
    if (!dds) goto out;
    CHECK_HR(IDirectDrawMediaStream_CreateSample(dds, NULL, NULL, 0, &sample), S_OK);
    if (!sample) goto out;
    CHECK_HR(IDirectDrawStreamSample_GetSurface(sample, &surf, &rc), S_OK);
    CHECK(rc.right - rc.left == AVI_W && rc.bottom - rc.top == AVI_H, "rect %ldx%ld", rc.right - rc.left, rc.bottom - rc.top);
    if (!surf) goto out;

    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    for (int f = 0; f < AVI_FRAMES; f++) {
        CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), S_OK);
        DDSURFACEDESC d;
        memset(&d, 0, sizeof d);
        d.dwSize = sizeof d;
        HRESULT hr = IDirectDrawSurface_Lock(surf, NULL, &d, DDLOCK_WAIT, NULL);
        CHECK(hr == S_OK, "Lock frame %d: %#lx", f, (unsigned long)hr);
        if (hr != S_OK) break;
        int bad = 0;
        for (int y = 0; y < AVI_H; y++) {
            for (int x = 0; x < AVI_W; x++) {
                DWORD px = 0;
                memcpy(&px, (BYTE *)d.lpSurface + y * d.lPitch + x * 4, 4);
                if ((px & 0xFFFFFFu) != avi_pixel(f, x, y)) bad++;
            }
        }
        IDirectDrawSurface_Unlock(surf, d.lpSurface);
        CHECK(!bad, "frame %d: %d pixels wrong (upside down or unflipped)", f, bad);
    }
    CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), MS_S_ENDOFSTREAM);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
out:
    if (surf) IDirectDrawSurface_Release(surf);
    if (sample) IDirectDrawStreamSample_Release(sample);
    if (dds) IDirectDrawMediaStream_Release(dds);
    if (ms) IMediaStream_Release(ms);
    IAMMultiMediaStream_Release(mm);
}

static void fill_surface_sentinel(IDirectDrawSurface *surf, int w, int h, DWORD sentinel)
{
    DDSURFACEDESC sd;
    memset(&sd, 0, sizeof sd);
    sd.dwSize = sizeof sd;
    CHECK_HR(IDirectDrawSurface_Lock(surf, NULL, &sd, DDLOCK_WAIT, NULL), S_OK);
    for (int y = 0; y < h; y++)
        for (int x = 0; x < w; x++)
            memcpy((BYTE *)sd.lpSurface + y * sd.lPitch + x * 4, &sentinel, 4);
    IDirectDrawSurface_Unlock(surf, sd.lpSurface);
}

static void check_surface_subrect(IDirectDrawSurface *surf, int w, int h, const RECT *sub, int f, DWORD sentinel, const char *tag)
{
    DDSURFACEDESC sd;
    memset(&sd, 0, sizeof sd);
    sd.dwSize = sizeof sd;
    HRESULT hr = IDirectDrawSurface_Lock(surf, NULL, &sd, DDLOCK_WAIT, NULL);
    CHECK(hr == S_OK, "%s Lock frame %d: %#lx", tag, f, (unsigned long)hr);
    if (hr != S_OK) return;
    int bad_in = 0, bad_out = 0;
    for (int y = 0; y < h; y++) {
        for (int x = 0; x < w; x++) {
            DWORD px = 0;
            memcpy(&px, (BYTE *)sd.lpSurface + y * sd.lPitch + x * 4, 4);
            px &= 0xFFFFFFu;
            if (x >= sub->left && x < sub->right && y >= sub->top && y < sub->bottom) {
                if (px != avi_pixel(f, x - sub->left, y - sub->top)) bad_in++;
            } else {
                if (px != sentinel) bad_out++;
            }
        }
    }
    IDirectDrawSurface_Unlock(surf, sd.lpSurface);
    CHECK(!bad_in && !bad_out, "%s frame %d: bad_in=%d bad_out=%d", tag, f, bad_in, bad_out);
}

static void test_avi_ddallocator_subrect_pitch(const WCHAR *path)
{
    IAMMultiMediaStream *mm = NULL;
    IMediaStream *ms = NULL;
    IDirectDrawMediaStream *dds = NULL;
    IDirectDraw *dd = NULL;
    IDirectDrawSurface *surf = NULL;
    IDirectDrawStreamSample *sample = NULL;
    DDSURFACEDESC sd;
    RECT sub = { 2, 3, 2 + AVI_W, 3 + AVI_H };

    CHECK_HR(CoCreateInstance(&CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream, (void **)&mm), S_OK);
    if (!mm) return;
    CHECK_HR(IAMMultiMediaStream_Initialize(mm, STREAMTYPE_READ, 0, NULL), S_OK);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, 0, &ms), S_OK);
    if (!ms) goto out;
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IDirectDrawMediaStream, (void **)&dds), S_OK);
    CHECK_HR(IAMMultiMediaStream_OpenFile(mm, path, 0), S_OK);
    if (!dds) goto out;
    CHECK_HR(IDirectDrawMediaStream_GetDirectDraw(dds, &dd), S_OK);
    if (!dd) goto out;

    memset(&sd, 0, sizeof sd);
    sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    sd.dwWidth = 10;
    sd.dwHeight = 10;
    sd.ddpfPixelFormat.dwSize = sizeof sd.ddpfPixelFormat;
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB;
    sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000;
    sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00;
    sd.ddpfPixelFormat.dwBBitMask = 0x000000FF;
    CHECK_HR(IDirectDraw_CreateSurface(dd, &sd, &surf, NULL), S_OK);
    if (!surf) goto out;

    fill_surface_sentinel(surf, 10, 10, 0x0055AA55u);
    CHECK_HR(IDirectDrawMediaStream_CreateSample(dds, surf, &sub, 0, &sample), S_OK);
    if (!sample) goto out;
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    for (int f = 0; f < AVI_FRAMES; f++) {
        CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), S_OK);
        check_surface_subrect(surf, 10, 10, &sub, f, 0x0055AA55u, "ffmpeg-subrect");
    }
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
out:
    if (sample) IDirectDrawStreamSample_Release(sample);
    if (surf) IDirectDrawSurface_Release(surf);
    if (dd) IDirectDraw_Release(dd);
    if (dds) IDirectDrawMediaStream_Release(dds);
    if (ms) IMediaStream_Release(ms);
    IAMMultiMediaStream_Release(mm);
}

/* Explicitly connect CLSID_AsyncReader -> CLSID_AviSplitter -> AMDirectDrawStream, exercising
 * PullSplitterFilter::stream_proc across Run #1 AND Stop -> Run #2 with the same IDirectDrawStreamSample
 * (so mt_sent_ is already true on Run #2 and PullSplitterOutPin's latched dynamic format must survive). */
static void test_avisplitter_ddallocator_stop_run(const WCHAR *path)
{
    IAMMultiMediaStream *mm = NULL;
    IGraphBuilder *graph = NULL;
    IMediaStream *ms = NULL;
    IDirectDrawMediaStream *dds = NULL;
    IDirectDraw *dd = NULL;
    IDirectDrawSurface *surf = NULL;
    IDirectDrawStreamSample *sample = NULL;
    IBaseFilter *src = NULL, *avi = NULL;
    IFileSourceFilter *fsf = NULL;
    IPin *src_out = NULL, *avi_in = NULL, *avi_out = NULL, *dd_in = NULL;
    DDSURFACEDESC sd;
    RECT sub = { 2, 3, 2 + AVI_W, 3 + AVI_H };

    CHECK_HR(CoCreateInstance(&CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream, (void **)&mm), S_OK);
    if (!mm) return;
    CHECK_HR(IAMMultiMediaStream_Initialize(mm, STREAMTYPE_READ, 0, NULL), S_OK);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, 0, &ms), S_OK);
    if (!ms) goto out;
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IDirectDrawMediaStream, (void **)&dds), S_OK);
    CHECK_HR(IMediaStream_QueryInterface(ms, &IID_IPin, (void **)&dd_in), S_OK);
    CHECK_HR(IAMMultiMediaStream_GetFilterGraph(mm, &graph), S_OK);
    CHECK_HR(CoCreateInstance(&CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&src), S_OK);
    CHECK_HR(CoCreateInstance(&CLSID_AviSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&avi), S_OK);
    if (!dds || !dd_in || !graph || !src || !avi) goto out;

    CHECK_HR(IBaseFilter_QueryInterface(src, &IID_IFileSourceFilter, (void **)&fsf), S_OK);
    if (!fsf) goto out;
    CHECK_HR(IFileSourceFilter_Load(fsf, path, NULL), S_OK);
    CHECK_HR(IGraphBuilder_AddFilter(graph, src, L"src"), S_OK);
    CHECK_HR(IGraphBuilder_AddFilter(graph, avi, L"avi"), S_OK);

    src_out = find_pin_dir(src, PINDIR_OUTPUT);
    avi_in = find_pin_dir(avi, PINDIR_INPUT);
    CHECK(src_out && avi_in, "src_out/avi_in found");
    if (!src_out || !avi_in) goto out;
    CHECK_HR(IGraphBuilder_ConnectDirect(graph, src_out, avi_in, NULL), S_OK);

    avi_out = find_pin_dir(avi, PINDIR_OUTPUT);
    CHECK(avi_out != NULL, "avi_out found");
    if (!avi_out) goto out;
    CHECK_HR(IGraphBuilder_Connect(graph, avi_out, dd_in), S_OK);

    CHECK_HR(IDirectDrawMediaStream_GetDirectDraw(dds, &dd), S_OK);
    if (!dd) goto out;
    memset(&sd, 0, sizeof sd);
    sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
    sd.dwWidth = 10;
    sd.dwHeight = 10;
    sd.ddpfPixelFormat.dwSize = sizeof sd.ddpfPixelFormat;
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB;
    sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000;
    sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00;
    sd.ddpfPixelFormat.dwBBitMask = 0x000000FF;
    CHECK_HR(IDirectDraw_CreateSurface(dd, &sd, &surf, NULL), S_OK);
    if (!surf) goto out;
    CHECK_HR(IDirectDrawMediaStream_CreateSample(dds, surf, &sub, 0, &sample), S_OK);
    if (!sample) goto out;

    /* Run #1 (mt_sent_ flips false -> true on frame 0) and Run #2 (mt_sent_ already true!). */
    for (int run = 0; run < 2; run++) {
        fill_surface_sentinel(surf, 10, 10, 0x0055AA55u);
        CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
        for (int f = 0; f < AVI_FRAMES; f++) {
            CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), S_OK);
            check_surface_subrect(surf, 10, 10, &sub, f, 0x0055AA55u, run == 0 ? "avisplit-run1" : "avisplit-run2");
        }
        CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), MS_S_ENDOFSTREAM);
        CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
    }

out:
    if (sample) IDirectDrawStreamSample_Release(sample);
    if (surf) IDirectDrawSurface_Release(surf);
    if (dd) IDirectDraw_Release(dd);
    if (avi_out) IPin_Release(avi_out);
    if (avi_in) IPin_Release(avi_in);
    if (src_out) IPin_Release(src_out);
    if (fsf) IFileSourceFilter_Release(fsf);
    if (avi) IBaseFilter_Release(avi);
    if (src) IBaseFilter_Release(src);
    if (graph) IGraphBuilder_Release(graph);
    if (dd_in) IPin_Release(dd_in);
    if (dds) IDirectDrawMediaStream_Release(dds);
    if (ms) IMediaStream_Release(ms);
    IAMMultiMediaStream_Release(mm);
}

/* ============================================================================
 * Custom downstream sink/allocator/sample to inject dynamic IMediaSample::GetMediaType
 * edge cases into BOTH PullSplitterFilter (CLSID_AviSplitter) and SplitOut (CLSID_TtFFmpegSplitter).
 */
typedef struct DynFrameSpec {
    int mode;       /* 0 = none, 1 = normal VIDEOINFO, 2 = unreadable pbFormat + bogus pUnk */
    LONG w, h;      /* signed biHeight (>0 bottom-up, <0 top-down) */
    RECT rc_target;
    DWORD buf_bytes;
} DynFrameSpec;

typedef struct DynSink DynSink;

typedef struct DynSample {
    IMediaSample sample;
    LONG refs;
    DynSink *sink;
    int frame_idx;
    BYTE *buf;
    LONG size;
    LONG actual;
} DynSample;

struct DynSink {
    IBaseFilter filter;
    IPin pin;
    IMemInputPin mem;
    IMemAllocator alloc;
    LONG refs;
    IPin *peer;
    IFilterGraph *graph;
    AM_MEDIA_TYPE conn_mt;
    int committed;
    int next_frame;
    int received_count;
    HANDLE eos_ev;
    void *noaccess_page;
    DynFrameSpec specs[AVI_FRAMES];
    BYTE captured[AVI_FRAMES][10 * 10 * 4];
    LONG captured_len[AVI_FRAMES];
};

static HRESULT WINAPI dyn_smp_qi(IMediaSample *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaSample)) {
        IMediaSample_AddRef(t); *out = t; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dyn_smp_addref(IMediaSample *t) { DynSample *s = (DynSample *)t; return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dyn_smp_release(IMediaSample *t)
{
    DynSample *s = (DynSample *)t;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) { HeapFree(GetProcessHeap(), 0, s->buf); HeapFree(GetProcessHeap(), 0, s); }
    return (ULONG)r;
}
static HRESULT WINAPI dyn_smp_getptr(IMediaSample *t, BYTE **p) { DynSample *s = (DynSample *)t; *p = s->buf; return S_OK; }
static LONG WINAPI dyn_smp_getsize(IMediaSample *t) { DynSample *s = (DynSample *)t; return s->size; }
static HRESULT WINAPI dyn_smp_gettime(IMediaSample *t, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)t; if (a) *a = 0; if (b) *b = 0; return VFW_E_SAMPLE_TIME_NOT_SET; }
static HRESULT WINAPI dyn_smp_settime(IMediaSample *t, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)t; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dyn_smp_issync(IMediaSample *t) { (void)t; return S_OK; }
static HRESULT WINAPI dyn_smp_setsync(IMediaSample *t, BOOL v) { (void)t; (void)v; return S_OK; }
static HRESULT WINAPI dyn_smp_ispreroll(IMediaSample *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI dyn_smp_setpreroll(IMediaSample *t, BOOL v) { (void)t; (void)v; return S_OK; }
static LONG WINAPI dyn_smp_getactual(IMediaSample *t) { DynSample *s = (DynSample *)t; return s->actual; }
static HRESULT WINAPI dyn_smp_setactual(IMediaSample *t, LONG n) { DynSample *s = (DynSample *)t; s->actual = n; return S_OK; }
static HRESULT WINAPI dyn_smp_getmt(IMediaSample *t, AM_MEDIA_TYPE **pp)
{
    DynSample *s = (DynSample *)t;
    *pp = NULL;
    if (s->frame_idx < 0 || s->frame_idx >= AVI_FRAMES) return S_FALSE;
    const DynFrameSpec *sp = &s->sink->specs[s->frame_idx];
    if (sp->mode == 0) return S_FALSE;
    AM_MEDIA_TYPE *mt = (AM_MEDIA_TYPE *)CoTaskMemAlloc(sizeof *mt);
    if (!mt) return E_OUTOFMEMORY;
    memset(mt, 0, sizeof *mt);
    mt->majortype = MEDIATYPE_Video;
    mt->subtype = MEDIASUBTYPE_RGB32;
    mt->bFixedSizeSamples = TRUE;
    mt->formattype = FORMAT_VideoInfo;
    if (sp->mode == 2) {
        /* Hostile unreadable pbFormat + invalid non-COM pUnk: must NOT crash in mt_bih/mt_free! */
        mt->cbFormat = sizeof(VIDEOINFOHEADER);
        mt->pbFormat = (BYTE *)s->sink->noaccess_page;
        mt->pUnk = (IUnknown *)(ULONG_PTR)0x1000;
        *pp = mt;
        return S_OK;
    }
    VIDEOINFOHEADER *vih = (VIDEOINFOHEADER *)CoTaskMemAlloc(sizeof *vih);
    if (!vih) { CoTaskMemFree(mt); return E_OUTOFMEMORY; }
    memset(vih, 0, sizeof *vih);
    vih->rcTarget = sp->rc_target;
    vih->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih->bmiHeader.biWidth = sp->w;
    vih->bmiHeader.biHeight = sp->h;
    vih->bmiHeader.biPlanes = 1;
    vih->bmiHeader.biBitCount = 32;
    vih->bmiHeader.biCompression = BI_RGB;
    LONG absh = sp->h < 0 ? -sp->h : sp->h;
    vih->bmiHeader.biSizeImage = (DWORD)(sp->w * absh * 4);
    mt->lSampleSize = vih->bmiHeader.biSizeImage;
    mt->cbFormat = sizeof *vih;
    mt->pbFormat = (BYTE *)vih;
    *pp = mt;
    return S_OK;
}
static HRESULT WINAPI dyn_smp_setmt(IMediaSample *t, AM_MEDIA_TYPE *mt) { (void)t; (void)mt; return S_OK; }
static HRESULT WINAPI dyn_smp_isdisc(IMediaSample *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI dyn_smp_setdisc(IMediaSample *t, BOOL v) { (void)t; (void)v; return S_OK; }
static HRESULT WINAPI dyn_smp_getmgt(IMediaSample *t, LONGLONG *a, LONGLONG *b) { (void)t; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI dyn_smp_setmgt(IMediaSample *t, LONGLONG *a, LONGLONG *b) { (void)t; (void)a; (void)b; return S_OK; }

static IMediaSampleVtbl g_dyn_smp_vtbl = {
    dyn_smp_qi, dyn_smp_addref, dyn_smp_release,
    dyn_smp_getptr, dyn_smp_getsize, dyn_smp_gettime, dyn_smp_settime,
    dyn_smp_issync, dyn_smp_setsync, dyn_smp_ispreroll, dyn_smp_setpreroll,
    dyn_smp_getactual, dyn_smp_setactual, dyn_smp_getmt, dyn_smp_setmt,
    dyn_smp_isdisc, dyn_smp_setdisc, dyn_smp_getmgt, dyn_smp_setmgt,
};

static HRESULT WINAPI dyn_sink_qi(IBaseFilter *t, REFIID iid, void **out)
{
    DynSink *sk = (DynSink *)t;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPersist) ||
        IsEqualIID(iid, &IID_IMediaFilter) || IsEqualIID(iid, &IID_IBaseFilter)) { *out = &sk->filter; return S_OK; }
    if (IsEqualIID(iid, &IID_IPin)) { *out = &sk->pin; return S_OK; }
    if (IsEqualIID(iid, &IID_IMemInputPin)) { *out = &sk->mem; return S_OK; }
    if (IsEqualIID(iid, &IID_IMemAllocator)) { *out = &sk->alloc; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dyn_sink_ref(IBaseFilter *t) { (void)t; return 1; }
static HRESULT WINAPI dyn_flt_clsid(IBaseFilter *t, CLSID *c) { (void)t; memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI dyn_flt_stop(IBaseFilter *t) { (void)t; return S_OK; }
static HRESULT WINAPI dyn_flt_pause(IBaseFilter *t) { (void)t; return S_OK; }
static HRESULT WINAPI dyn_flt_run(IBaseFilter *t, REFERENCE_TIME r) { (void)t; (void)r; return S_OK; }
static HRESULT WINAPI dyn_flt_state(IBaseFilter *t, DWORD ms, FILTER_STATE *st) { (void)t; (void)ms; *st = State_Running; return S_OK; }
static HRESULT WINAPI dyn_flt_setsync(IBaseFilter *t, IReferenceClock *c) { (void)t; (void)c; return S_OK; }
static HRESULT WINAPI dyn_flt_getsync(IBaseFilter *t, IReferenceClock **c) { (void)t; *c = NULL; return S_OK; }
static HRESULT WINAPI dyn_flt_enumpins(IBaseFilter *t, IEnumPins **ep) { (void)t; *ep = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dyn_flt_findpin(IBaseFilter *t, LPCWSTR id, IPin **p) { (void)t; (void)id; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dyn_flt_qinfo(IBaseFilter *t, FILTER_INFO *fi) { DynSink *sk = (DynSink *)t; memset(fi, 0, sizeof *fi); fi->pGraph = sk->graph; if (sk->graph) IFilterGraph_AddRef(sk->graph); return S_OK; }
static HRESULT WINAPI dyn_flt_join(IBaseFilter *t, IFilterGraph *g, LPCWSTR n) { DynSink *sk = (DynSink *)t; (void)n; sk->graph = g; return S_OK; }
static HRESULT WINAPI dyn_flt_qvend(IBaseFilter *t, LPWSTR *s) { (void)t; *s = NULL; return E_NOTIMPL; }

static HRESULT WINAPI dyn_pin_qi(IPin *t, REFIID iid, void **out) { DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, pin)); return dyn_sink_qi(&sk->filter, iid, out); }
static ULONG WINAPI dyn_pin_ref(IPin *t) { (void)t; return 1; }
static HRESULT WINAPI dyn_pin_connect(IPin *t, IPin *r, const AM_MEDIA_TYPE *m) { (void)t; (void)r; (void)m; return E_UNEXPECTED; }
static HRESULT WINAPI dyn_pin_recvconn(IPin *t, IPin *c, const AM_MEDIA_TYPE *m)
{
    DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, pin));
    if (!IsEqualGUID(&m->majortype, &MEDIATYPE_Video) || !IsEqualGUID(&m->subtype, &MEDIASUBTYPE_RGB32))
        return VFW_E_TYPE_NOT_ACCEPTED;
    sk->peer = c;
    sk->conn_mt = *m;
    sk->conn_mt.pbFormat = NULL;
    sk->conn_mt.cbFormat = 0;
    return S_OK;
}
static HRESULT WINAPI dyn_pin_disc(IPin *t) { DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, pin)); sk->peer = NULL; return S_OK; }
static HRESULT WINAPI dyn_pin_connto(IPin *t, IPin **p) { DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, pin)); *p = sk->peer; if (sk->peer) IPin_AddRef(sk->peer); return sk->peer ? S_OK : VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI dyn_pin_cmt(IPin *t, AM_MEDIA_TYPE *m) { DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, pin)); *m = sk->conn_mt; return S_OK; }
static HRESULT WINAPI dyn_pin_qinfo(IPin *t, PIN_INFO *pi) { DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, pin)); memset(pi, 0, sizeof *pi); pi->pFilter = &sk->filter; pi->dir = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI dyn_pin_qdir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI dyn_pin_qid(IPin *t, LPWSTR *id) { (void)t; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dyn_pin_qacc(IPin *t, const AM_MEDIA_TYPE *m) { (void)t; return (IsEqualGUID(&m->majortype, &MEDIATYPE_Video) && IsEqualGUID(&m->subtype, &MEDIASUBTYPE_RGB32)) ? S_OK : S_FALSE; }
static HRESULT WINAPI dyn_pin_enummt(IPin *t, IEnumMediaTypes **e) { (void)t; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dyn_pin_qic(IPin *t, IPin **p, ULONG *n) { (void)t; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI dyn_pin_eos(IPin *t) { DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, pin)); SetEvent(sk->eos_ev); return S_OK; }
static HRESULT WINAPI dyn_pin_bf(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI dyn_pin_ef(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI dyn_pin_ns(IPin *t, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)t; (void)a; (void)b; (void)r; return S_OK; }

static HRESULT WINAPI dyn_mem_qi(IMemInputPin *t, REFIID iid, void **out) { DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, mem)); return dyn_sink_qi(&sk->filter, iid, out); }
static ULONG WINAPI dyn_mem_ref(IMemInputPin *t) { (void)t; return 1; }
static HRESULT WINAPI dyn_mem_getalloc(IMemInputPin *t, IMemAllocator **a) { DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, mem)); *a = &sk->alloc; return S_OK; }
static HRESULT WINAPI dyn_mem_notify(IMemInputPin *t, IMemAllocator *a, BOOL ro) { (void)t; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI dyn_mem_req(IMemInputPin *t, ALLOCATOR_PROPERTIES *p) { (void)t; memset(p, 0, sizeof *p); p->cBuffers = 1; p->cbBuffer = 10 * 10 * 4; p->cbAlign = 1; return S_OK; }
static HRESULT WINAPI dyn_mem_recv(IMemInputPin *t, IMediaSample *s)
{
    DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, mem));
    int idx = sk->received_count;
    if (idx < AVI_FRAMES) {
        BYTE *p = NULL;
        LONG sz = IMediaSample_GetSize(s);
        if (sz > (LONG)sizeof(sk->captured[0])) sz = (LONG)sizeof(sk->captured[0]);
        if (IMediaSample_GetPointer(s, &p) == S_OK && p && sz > 0) {
            memcpy(sk->captured[idx], p, (size_t)sz);
            sk->captured_len[idx] = IMediaSample_GetActualDataLength(s);
        }
    }
    sk->received_count++;
    return S_OK;
}
static HRESULT WINAPI dyn_mem_recvmult(IMemInputPin *t, IMediaSample **s, LONG n, LONG *done)
{
    LONG i = 0;
    for (; i < n; i++) if (dyn_mem_recv(t, s[i]) != S_OK) break;
    if (done) *done = i;
    return S_OK;
}
static HRESULT WINAPI dyn_mem_canblock(IMemInputPin *t) { (void)t; return S_FALSE; }

static HRESULT WINAPI dyn_alloc_qi(IMemAllocator *t, REFIID iid, void **out) { DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, alloc)); return dyn_sink_qi(&sk->filter, iid, out); }
static ULONG WINAPI dyn_alloc_ref(IMemAllocator *t) { (void)t; return 1; }
static HRESULT WINAPI dyn_alloc_setprop(IMemAllocator *t, ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act) { (void)t; *act = *req; if (act->cBuffers < 1) act->cBuffers = 1; if (act->cbBuffer < 10 * 10 * 4) act->cbBuffer = 10 * 10 * 4; if (act->cbAlign < 1) act->cbAlign = 1; return S_OK; }
static HRESULT WINAPI dyn_alloc_getprop(IMemAllocator *t, ALLOCATOR_PROPERTIES *p) { (void)t; memset(p, 0, sizeof *p); p->cBuffers = 1; p->cbBuffer = 10 * 10 * 4; p->cbAlign = 1; return S_OK; }
static HRESULT WINAPI dyn_alloc_commit(IMemAllocator *t) { DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, alloc)); sk->committed = 1; return S_OK; }
static HRESULT WINAPI dyn_alloc_decommit(IMemAllocator *t) { DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, alloc)); sk->committed = 0; return S_OK; }
static HRESULT WINAPI dyn_alloc_getbuf(IMemAllocator *t, IMediaSample **out, REFERENCE_TIME *a, REFERENCE_TIME *b, DWORD f)
{
    DynSink *sk = (DynSink *)((BYTE *)t - offsetof(DynSink, alloc));
    (void)a; (void)b; (void)f;
    if (!sk->committed) return VFW_E_NOT_COMMITTED;
    int idx = sk->next_frame++;
    DWORD sz = (idx < AVI_FRAMES && sk->specs[idx].buf_bytes) ? sk->specs[idx].buf_bytes : (AVI_W * AVI_H * 4);
    DynSample *s = (DynSample *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *s);
    if (!s) return E_OUTOFMEMORY;
    s->sample.lpVtbl = &g_dyn_smp_vtbl;
    s->refs = 1;
    s->sink = sk;
    s->frame_idx = idx;
    s->size = (LONG)sz;
    s->buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sz);
    if (!s->buf) { HeapFree(GetProcessHeap(), 0, s); return E_OUTOFMEMORY; }
    for (DWORD i = 0; i + 4 <= sz; i += 4) {
        DWORD sent = 0x0055AA55u;
        memcpy(s->buf + i, &sent, 4);
    }
    *out = &s->sample;
    return S_OK;
}
static HRESULT WINAPI dyn_alloc_relbuf(IMemAllocator *t, IMediaSample *s) { (void)t; (void)s; return S_OK; }

static IBaseFilterVtbl g_dyn_flt_vtbl = {
    dyn_sink_qi, dyn_sink_ref, dyn_sink_ref, dyn_flt_clsid,
    dyn_flt_stop, dyn_flt_pause, dyn_flt_run, dyn_flt_state,
    dyn_flt_setsync, dyn_flt_getsync, dyn_flt_enumpins, dyn_flt_findpin,
    dyn_flt_qinfo, dyn_flt_join, dyn_flt_qvend,
};
static IPinVtbl g_dyn_pin_vtbl = {
    dyn_pin_qi, dyn_pin_ref, dyn_pin_ref, dyn_pin_connect, dyn_pin_recvconn,
    dyn_pin_disc, dyn_pin_connto, dyn_pin_cmt, dyn_pin_qinfo, dyn_pin_qdir,
    dyn_pin_qid, dyn_pin_qacc, dyn_pin_enummt, dyn_pin_qic, dyn_pin_eos,
    dyn_pin_bf, dyn_pin_ef, dyn_pin_ns,
};
static IMemInputPinVtbl g_dyn_mem_vtbl = {
    dyn_mem_qi, dyn_mem_ref, dyn_mem_ref, dyn_mem_getalloc, dyn_mem_notify,
    dyn_mem_req, dyn_mem_recv, dyn_mem_recvmult, dyn_mem_canblock,
};
static IMemAllocatorVtbl g_dyn_alloc_vtbl = {
    dyn_alloc_qi, dyn_alloc_ref, dyn_alloc_ref, dyn_alloc_setprop, dyn_alloc_getprop,
    dyn_alloc_commit, dyn_alloc_decommit, dyn_alloc_getbuf, dyn_alloc_relbuf,
};

static void run_splitter_with_dyn_sink(const WCHAR *path, const GUID *splitter_clsid, DynSink *sk, const char *tag)
{
    IGraphBuilder *graph = NULL;
    IMediaControl *mc = NULL;
    IBaseFilter *src = NULL, *spl = NULL;
    IFileSourceFilter *fsf = NULL;
    IPin *src_out = NULL, *spl_in = NULL, *spl_out = NULL;

    sk->filter.lpVtbl = &g_dyn_flt_vtbl;
    sk->pin.lpVtbl = &g_dyn_pin_vtbl;
    sk->mem.lpVtbl = &g_dyn_mem_vtbl;
    sk->alloc.lpVtbl = &g_dyn_alloc_vtbl;
    sk->refs = 1;
    sk->eos_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    sk->noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(sk->eos_ev && sk->noaccess_page, "%s init handles", tag);

    CHECK_HR(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&graph), S_OK);
    CHECK_HR(CoCreateInstance(&CLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&src), S_OK);
    CHECK_HR(CoCreateInstance(splitter_clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl), S_OK);
    if (!graph || !src || !spl) goto out;
    CHECK_HR(IGraphBuilder_QueryInterface(graph, &IID_IMediaControl, (void **)&mc), S_OK);
    CHECK_HR(IBaseFilter_QueryInterface(src, &IID_IFileSourceFilter, (void **)&fsf), S_OK);
    CHECK_HR(IFileSourceFilter_Load(fsf, path, NULL), S_OK);
    CHECK_HR(IGraphBuilder_AddFilter(graph, src, L"src"), S_OK);
    CHECK_HR(IGraphBuilder_AddFilter(graph, spl, L"spl"), S_OK);
    CHECK_HR(IGraphBuilder_AddFilter(graph, &sk->filter, L"sink"), S_OK);

    src_out = find_pin_dir(src, PINDIR_OUTPUT);
    spl_in = find_pin_dir(spl, PINDIR_INPUT);
    CHECK(src_out && spl_in, "%s src_out/spl_in", tag);
    if (!src_out || !spl_in) goto out;
    CHECK_HR(IGraphBuilder_ConnectDirect(graph, src_out, spl_in, NULL), S_OK);

    spl_out = find_pin_dir(spl, PINDIR_OUTPUT);
    CHECK(spl_out != NULL, "%s spl_out", tag);
    if (!spl_out) goto out;
    CHECK_HR(IGraphBuilder_Connect(graph, spl_out, &sk->pin), S_OK);

    CHECK_HR(IMediaControl_Run(mc), S_OK);
    CHECK(WaitForSingleObject(sk->eos_ev, 5000) == WAIT_OBJECT_0, "%s eos timeout (got %d frames)", tag, sk->received_count);
    CHECK_HR(IMediaControl_Stop(mc), S_OK);
    CHECK(sk->received_count == AVI_FRAMES, "%s received %d frames, want %d", tag, sk->received_count, AVI_FRAMES);

out:
    if (spl_out) IPin_Release(spl_out);
    if (spl_in) IPin_Release(spl_in);
    if (src_out) IPin_Release(src_out);
    if (fsf) IFileSourceFilter_Release(fsf);
    if (mc) IMediaControl_Release(mc);
    if (spl) IBaseFilter_Release(spl);
    if (src) IBaseFilter_Release(src);
    if (graph) IGraphBuilder_Release(graph);
    if (sk->noaccess_page) VirtualFree(sk->noaccess_page, 0, MEM_RELEASE);
    if (sk->eos_ev) CloseHandle(sk->eos_ev);
}

static void test_dynamic_edge_cases(const WCHAR *path)
{
    /* 1. PullSplitterFilter (CLSID_AviSplitter):
     *    Frame 0: unreadable dmt->pbFormat + bogus pUnk (no crash; normal bottom-up 4x4 copy)
     *    Frame 1: bottom-up 10x10 with rcTarget={2,3,6,7} -> visual row y maps to memory row (10-1-(3+y))
     *    Frame 2: bottom-up 4x4 with (0,0) clipped rcTarget={0,0,2,2} -> ONLY top-left 2x2 overwritten */
    {
        DynSink sk;
        memset(&sk, 0, sizeof sk);
        sk.specs[0] = (DynFrameSpec){ 2, 0, 0, { 0, 0, 0, 0 }, 4 * 4 * 4 };
        sk.specs[1] = (DynFrameSpec){ 1, 10, 10, { 2, 3, 6, 7 }, 10 * 10 * 4 };
        sk.specs[2] = (DynFrameSpec){ 1, 4, 4, { 0, 0, 2, 2 }, 4 * 4 * 4 };
        run_splitter_with_dyn_sink(path, &CLSID_AviSplitter, &sk, "avisplit-edges");

        /* Frame 1: bottom-up 10x10 sub-rect {2,3,6,7}: visual (x,y) lives at memory row (9 - y). */
        int bad_in = 0, bad_out = 0;
        for (int vy = 0; vy < 10; vy++) {
            int my = 9 - vy;
            for (int x = 0; x < 10; x++) {
                DWORD px = 0;
                memcpy(&px, sk.captured[1] + (my * 10 + x) * 4, 4);
                px &= 0xFFFFFFu;
                if (x >= 2 && x < 6 && vy >= 3 && vy < 7) {
                    if (px != avi_pixel(1, x - 2, vy - 3)) bad_in++;
                } else {
                    if (px != 0x0055AA55u) bad_out++;
                }
            }
        }
        CHECK(!bad_in && !bad_out, "avisplit bottom-up subrect: bad_in=%d bad_out=%d", bad_in, bad_out);

        /* Frame 2: bottom-up 4x4 clipped rcTarget {0,0,2,2}: only visual (0..1, 0..1) = mem rows 3,2 cols 0,1! */
        bad_in = bad_out = 0;
        for (int vy = 0; vy < 4; vy++) {
            int my = 3 - vy;
            for (int x = 0; x < 4; x++) {
                DWORD px = 0;
                memcpy(&px, sk.captured[2] + (my * 4 + x) * 4, 4);
                px &= 0xFFFFFFu;
                if (x < 2 && vy < 2) {
                    if (px != avi_pixel(2, x, vy)) bad_in++;
                } else {
                    if (px != 0x0055AA55u) bad_out++;
                }
            }
        }
        CHECK(!bad_in && !bad_out, "avisplit (0,0) clipped rcTarget: bad_in=%d bad_out=%d", bad_in, bad_out);
    }

    /* 2. PullSplitterFilter: negative rcTarget rejected -> falls back to full 10x10 top-down at (0,0). */
    {
        DynSink sk;
        memset(&sk, 0, sizeof sk);
        sk.specs[0] = (DynFrameSpec){ 1, 10, -10, { -2, -1, 4, 4 }, 10 * 10 * 4 };
        sk.specs[1] = (DynFrameSpec){ 0, 0, 0, { 0, 0, 0, 0 }, 10 * 10 * 4 };
        sk.specs[2] = (DynFrameSpec){ 0, 0, 0, { 0, 0, 0, 0 }, 10 * 10 * 4 };
        run_splitter_with_dyn_sink(path, &CLSID_AviSplitter, &sk, "avisplit-negrc");

        int bad_in = 0, bad_out = 0;
        for (int y = 0; y < 10; y++) {
            for (int x = 0; x < 10; x++) {
                DWORD px = 0;
                memcpy(&px, sk.captured[0] + (y * 10 + x) * 4, 4);
                px &= 0xFFFFFFu;
                if (x < AVI_W && y < AVI_H) {
                    if (px != avi_pixel(0, x, y)) bad_in++;
                } else {
                    if (px != 0x0055AA55u) bad_out++;
                }
            }
        }
        CHECK(!bad_in && !bad_out, "avisplit negative rcTarget fallback: bad_in=%d bad_out=%d", bad_in, bad_out);
    }

    /* 3. SplitOut (CLSID_TtFFmpegSplitter):
     *    Frame 0: unreadable dmt->pbFormat + bogus pUnk (no crash!)
     *    Frame 1: bottom-up 10x10 with rcTarget={2,3,6,7} -> bottom-up Y-origin check
     *    Frame 2: top-down 4x4 with EMPTY rcTarget={0,0,0,0} -> resets off_x_/off_y_/ow_/oh_ to full 4x4! */
    {
        DynSink sk;
        memset(&sk, 0, sizeof sk);
        sk.specs[0] = (DynFrameSpec){ 2, 0, 0, { 0, 0, 0, 0 }, 4 * 4 * 4 };
        sk.specs[1] = (DynFrameSpec){ 1, 10, 10, { 2, 3, 6, 7 }, 10 * 10 * 4 };
        sk.specs[2] = (DynFrameSpec){ 1, 4, -4, { 0, 0, 0, 0 }, 4 * 4 * 4 };
        run_splitter_with_dyn_sink(path, &T_CLSID_TtFFmpegSplitter, &sk, "splitout-edges");

        int bad_in = 0, bad_out = 0;
        for (int vy = 0; vy < 10; vy++) {
            int my = 9 - vy;
            for (int x = 0; x < 10; x++) {
                DWORD px = 0;
                memcpy(&px, sk.captured[1] + (my * 10 + x) * 4, 4);
                px &= 0xFFFFFFu;
                if (x >= 2 && x < 6 && vy >= 3 && vy < 7) {
                    if (px != avi_pixel(1, x - 2, vy - 3)) bad_in++;
                } else {
                    if (px != 0x0055AA55u) bad_out++;
                }
            }
        }
        CHECK(!bad_in && !bad_out, "splitout bottom-up subrect: bad_in=%d bad_out=%d", bad_in, bad_out);

        /* Frame 2: full 4x4 upright after empty rcTarget reset. */
        int bad_full = 0;
        for (int y = 0; y < 4; y++) {
            for (int x = 0; x < 4; x++) {
                DWORD px = 0;
                memcpy(&px, sk.captured[2] + (y * 4 + x) * 4, 4);
                if ((px & 0xFFFFFFu) != avi_pixel(2, x, y)) bad_full++;
            }
        }
        CHECK(!bad_full, "splitout subrect->empty-rcTarget full-frame reset: bad=%d", bad_full);
    }

    /* 4. SplitOut: shrunk rcTarget {1,1,3,3} (2x2) -> empty rcTarget {0,0,0,0} restores 4x4! */
    {
        DynSink sk;
        memset(&sk, 0, sizeof sk);
        sk.specs[0] = (DynFrameSpec){ 1, 10, -10, { 1, 1, 3, 3 }, 10 * 10 * 4 };
        sk.specs[1] = (DynFrameSpec){ 1, 4, -4, { 0, 0, 0, 0 }, 4 * 4 * 4 };
        sk.specs[2] = (DynFrameSpec){ 0, 0, 0, { 0, 0, 0, 0 }, 4 * 4 * 4 };
        run_splitter_with_dyn_sink(path, &T_CLSID_TtFFmpegSplitter, &sk, "splitout-shrink-reset");

        int bad_full = 0;
        for (int y = 0; y < 4; y++) {
            for (int x = 0; x < 4; x++) {
                DWORD px = 0;
                memcpy(&px, sk.captured[1] + (y * 4 + x) * 4, 4);
                if ((px & 0xFFFFFFu) != avi_pixel(1, x, y)) bad_full++;
            }
        }
        CHECK(!bad_full, "splitout 2x2 subrect->4x4 empty rcTarget reset: bad=%d", bad_full);
    }
}

/* Minimal upstream IPin + IMediaSeeking so IMediaStreamFilter::SupportSeeking(TRUE) enables EC_COMPLETE. */
typedef struct SeekPin {
    IPin pin;
    IMediaSeeking seek;
} SeekPin;

static HRESULT WINAPI seek_pin_qi(IPin *t, REFIID iid, void **out)
{
    SeekPin *sp = (SeekPin *)t;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { *out = &sp->pin; return S_OK; }
    if (IsEqualIID(iid, &IID_IMediaSeeking)) { *out = &sp->seek; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI seek_pin_ref(IPin *t) { (void)t; return 1; }
static HRESULT WINAPI seek_pin_connect(IPin *t, IPin *r, const AM_MEDIA_TYPE *m) { (void)t; (void)r; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI seek_pin_recv_conn(IPin *t, IPin *c, const AM_MEDIA_TYPE *m) { (void)t; (void)c; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI seek_pin_disconnect(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI seek_pin_connected_to(IPin *t, IPin **p) { (void)t; if (p) *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI seek_pin_conn_mt(IPin *t, AM_MEDIA_TYPE *m) { (void)t; (void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI seek_pin_query_info(IPin *t, PIN_INFO *i) { (void)t; if (!i) return E_POINTER; memset(i, 0, sizeof *i); i->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI seek_pin_query_dir(IPin *t, PIN_DIRECTION *d) { (void)t; if (!d) return E_POINTER; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI seek_pin_query_id(IPin *t, LPWSTR *id) { (void)t; if (id) *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI seek_pin_query_accept(IPin *t, const AM_MEDIA_TYPE *mt) { (void)t; (void)mt; return S_OK; }
static HRESULT WINAPI seek_pin_enum_mt(IPin *t, IEnumMediaTypes **e) { (void)t; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI seek_pin_query_ic(IPin *t, IPin **p, ULONG *n) { (void)t; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI seek_pin_eos(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI seek_pin_bf(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI seek_pin_ef(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI seek_pin_ns(IPin *t, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)t; (void)a; (void)b; (void)r; return S_OK; }

static HRESULT WINAPI seek_qi(IMediaSeeking *t, REFIID iid, void **out)
{
    SeekPin *sp = (SeekPin *)((BYTE *)t - offsetof(SeekPin, seek));
    return seek_pin_qi(&sp->pin, iid, out);
}
static ULONG WINAPI seek_ref(IMediaSeeking *t) { (void)t; return 1; }
static HRESULT WINAPI seek_get_caps(IMediaSeeking *t, DWORD *c) { (void)t; if (c) *c = AM_SEEKING_CanGetDuration; return S_OK; }
static HRESULT WINAPI seek_check_caps(IMediaSeeking *t, DWORD *c) { (void)t; (void)c; return S_OK; }
static HRESULT WINAPI seek_is_fmt(IMediaSeeking *t, const GUID *f) { (void)t; (void)f; return S_OK; }
static HRESULT WINAPI seek_pref_fmt(IMediaSeeking *t, GUID *f) { (void)t; if (f) *f = TIME_FORMAT_MEDIA_TIME; return S_OK; }
static HRESULT WINAPI seek_get_fmt(IMediaSeeking *t, GUID *f) { (void)t; if (f) *f = TIME_FORMAT_MEDIA_TIME; return S_OK; }
static HRESULT WINAPI seek_using_fmt(IMediaSeeking *t, const GUID *f) { (void)t; (void)f; return S_OK; }
static HRESULT WINAPI seek_set_fmt(IMediaSeeking *t, const GUID *f) { (void)t; (void)f; return S_OK; }
static HRESULT WINAPI seek_get_duration(IMediaSeeking *t, LONGLONG *dur) { (void)t; *dur = 10000000; return S_OK; }
static HRESULT WINAPI seek_get_stop(IMediaSeeking *t, LONGLONG *s) { (void)t; if (s) *s = 10000000; return S_OK; }
static HRESULT WINAPI seek_get_cur(IMediaSeeking *t, LONGLONG *c) { (void)t; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI seek_conv(IMediaSeeking *t, LONGLONG *o, const GUID *tf, LONGLONG s, const GUID *sf) { (void)t; (void)o; (void)tf; (void)s; (void)sf; return E_NOTIMPL; }
static HRESULT WINAPI seek_set_pos(IMediaSeeking *t, LONGLONG *c, DWORD cf, LONGLONG *s, DWORD sf) { (void)t; (void)c; (void)cf; (void)s; (void)sf; return S_OK; }
static HRESULT WINAPI seek_get_pos(IMediaSeeking *t, LONGLONG *c, LONGLONG *s) { (void)t; if (c) *c = 0; if (s) *s = 10000000; return S_OK; }
static HRESULT WINAPI seek_get_avail(IMediaSeeking *t, LONGLONG *e, LONGLONG *l) { (void)t; if (e) *e = 0; if (l) *l = 10000000; return S_OK; }
static HRESULT WINAPI seek_set_rate(IMediaSeeking *t, double r) { (void)t; (void)r; return S_OK; }
static HRESULT WINAPI seek_get_rate(IMediaSeeking *t, double *r) { (void)t; if (r) *r = 1.0; return S_OK; }
static HRESULT WINAPI seek_get_preroll(IMediaSeeking *t, LONGLONG *p) { (void)t; if (p) *p = 0; return S_OK; }

static IPinVtbl g_seek_pin_vtbl = {
    seek_pin_qi, seek_pin_ref, seek_pin_ref,
    seek_pin_connect, seek_pin_recv_conn, seek_pin_disconnect,
    seek_pin_connected_to, seek_pin_conn_mt, seek_pin_query_info,
    seek_pin_query_dir, seek_pin_query_id, seek_pin_query_accept,
    seek_pin_enum_mt, seek_pin_query_ic, seek_pin_eos,
    seek_pin_bf, seek_pin_ef, seek_pin_ns,
};
static IMediaSeekingVtbl g_seek_vtbl = {
    seek_qi, seek_ref, seek_ref,
    seek_get_caps, seek_check_caps, seek_is_fmt, seek_pref_fmt,
    seek_get_fmt, seek_using_fmt, seek_set_fmt, seek_get_duration,
    seek_get_stop, seek_get_cur, seek_conv, seek_set_pos,
    seek_get_pos, seek_get_avail, seek_set_rate, seek_get_rate, seek_get_preroll,
};
static SeekPin g_seek_pin = { { &g_seek_pin_vtbl }, { &g_seek_vtbl } };

static void test_stopped_eos_and_receive_parity(void)
{
    IAMMultiMediaStream *mm = NULL;
    IGraphBuilder *graph = NULL;
    IBaseFilter *msf_bf = NULL;
    IMediaStreamFilter *msf = NULL;
    IMediaStream *vms = NULL, *ams = NULL;
    IPin *vpin = NULL, *apin = NULL;
    IMemInputPin *vmem = NULL, *amem = NULL;
    IMemAllocator *alloc = NULL;
    IMediaSample *media = NULL;
    HANDLE eos = NULL;
    VIDEOINFOHEADER vih;
    WAVEFORMATEX wfx;
    AM_MEDIA_TYPE vmt, amt;
    ALLOCATOR_PROPERTIES req = { 1, AVI_W * AVI_H * 4, 1, 0 }, got;

    CHECK_HR(CoCreateInstance(&CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream, (void **)&mm), S_OK);
    if (!mm) return;
    CHECK_HR(IAMMultiMediaStream_Initialize(mm, STREAMTYPE_READ, 0, NULL), S_OK);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryVideo, 0, &vms), S_OK);
    if (!vms) goto out;
    CHECK_HR(IMediaStream_QueryInterface(vms, &IID_IPin, (void **)&vpin), S_OK);
    CHECK_HR(IMediaStream_QueryInterface(vms, &IID_IMemInputPin, (void **)&vmem), S_OK);
    CHECK_HR(IAMMultiMediaStream_GetFilterGraph(mm, &graph), S_OK);
    CHECK_HR(IAMMultiMediaStream_GetEndOfStreamEventHandle(mm, &eos), S_OK);
    if (!vpin || !vmem || !graph) goto out;

    IEnumFilters *ef = NULL;
    if (IGraphBuilder_EnumFilters(graph, &ef) == S_OK && ef) {
        IBaseFilter *f = NULL;
        ULONG n = 0;
        while (IEnumFilters_Next(ef, 1, &f, &n) == S_OK && n == 1) {
            if (IBaseFilter_QueryInterface(f, &IID_IMediaStreamFilter, (void **)&msf) == S_OK) {
                msf_bf = f;
                break;
            }
            IBaseFilter_Release(f);
        }
        IEnumFilters_Release(ef);
    }
    CHECK(msf != NULL, "MediaStreamFilter found in graph");

    memset(&vih, 0, sizeof vih);
    vih.bmiHeader.biSize = sizeof vih.bmiHeader;
    vih.bmiHeader.biWidth = AVI_W;
    vih.bmiHeader.biHeight = -AVI_H;
    vih.bmiHeader.biPlanes = 1;
    vih.bmiHeader.biBitCount = 32;
    memset(&vmt, 0, sizeof vmt);
    vmt.majortype = MEDIATYPE_Video;
    vmt.subtype = MEDIASUBTYPE_RGB32;
    vmt.formattype = FORMAT_VideoInfo;
    vmt.bFixedSizeSamples = TRUE;
    vmt.lSampleSize = req.cbBuffer;
    vmt.cbFormat = sizeof vih;
    vmt.pbFormat = (BYTE *)&vih;
    CHECK_HR(IPin_ReceiveConnection(vpin, &g_seek_pin.pin, &vmt), S_OK);

    CHECK_HR(CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&alloc), S_OK);
    if (!alloc) goto out;
    CHECK_HR(IMemAllocator_SetProperties(alloc, &req, &got), S_OK);
    CHECK_HR(IMemAllocator_Commit(alloc), S_OK);
    CHECK_HR(IMemAllocator_GetBuffer(alloc, &media, NULL, NULL, 0), S_OK);
    if (!media) goto out;
    CHECK_HR(IMediaSample_SetActualDataLength(media, req.cbBuffer), S_OK);

    /* Win11 parity: DirectDraw video stream Receive() returns S_OK when stopped. */
    CHECK_HR(IMemInputPin_Receive(vmem, media), S_OK);

    if (msf) CHECK_HR(IMediaStreamFilter_SupportSeeking(msf, TRUE), S_OK);

    /* Case 1: Late IPin::EndOfStream() while State_Stopped must NOT pollute eos_count_. */
    CHECK_HR(IPin_EndOfStream(vpin), S_OK);
    CHECK_HR(IPin_EndOfStream(vpin), E_FAIL);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    CHECK(WaitForSingleObject(eos, 0) == WAIT_TIMEOUT, "stale stopped EOS fired EC_COMPLETE on next Run");
    CHECK_HR(IPin_EndOfStream(vpin), S_OK);
    CHECK(WaitForSingleObject(eos, 2000) == WAIT_OBJECT_0, "real running EOS did not signal event");
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);

    /* Case 2: BeginFlush after stopped EOS must NOT underflow eos_count_ below 0. */
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
    CHECK_HR(IPin_EndOfStream(vpin), S_OK);
    CHECK_HR(IPin_BeginFlush(vpin), S_OK);
    CHECK_HR(IPin_EndFlush(vpin), S_OK);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    CHECK(WaitForSingleObject(eos, 0) == WAIT_TIMEOUT, "EOS event signalled prematurely after flush");
    CHECK_HR(IPin_EndOfStream(vpin), S_OK);
    CHECK(WaitForSingleObject(eos, 2000) == WAIT_OBJECT_0, "EOS after stopped-EOS+flush failed (eos_count underflow)");

    /* Case 3: Running BeginFlush DOES cancel running EOS so re-EOS signals again. */
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    CHECK_HR(IPin_EndOfStream(vpin), S_OK);
    CHECK(WaitForSingleObject(eos, 2000) == WAIT_OBJECT_0, "first running EOS");
    CHECK_HR(IPin_BeginFlush(vpin), S_OK);
    CHECK_HR(IPin_EndFlush(vpin), S_OK);
    CHECK_HR(IPin_EndOfStream(vpin), S_OK);
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP), S_OK);

    /* Win11 parity: Audio stream Receive() returns VFW_E_WRONG_STATE when stopped. */
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(mm, NULL, &MSPID_PrimaryAudio, 0, &ams), S_OK);
    if (ams) {
        CHECK_HR(IMediaStream_QueryInterface(ams, &IID_IPin, (void **)&apin), S_OK);
        CHECK_HR(IMediaStream_QueryInterface(ams, &IID_IMemInputPin, (void **)&amem), S_OK);
        if (apin && amem) {
            memset(&wfx, 0, sizeof wfx);
            wfx.wFormatTag = WAVE_FORMAT_PCM;
            wfx.nChannels = 1;
            wfx.nSamplesPerSec = 11025;
            wfx.nAvgBytesPerSec = 22050;
            wfx.nBlockAlign = 2;
            wfx.wBitsPerSample = 16;
            memset(&amt, 0, sizeof amt);
            amt.majortype = MEDIATYPE_Audio;
            amt.subtype = MEDIASUBTYPE_PCM;
            amt.formattype = FORMAT_WaveFormatEx;
            amt.bFixedSizeSamples = TRUE;
            amt.lSampleSize = 2;
            amt.cbFormat = sizeof wfx;
            amt.pbFormat = (BYTE *)&wfx;
            CHECK_HR(IPin_ReceiveConnection(apin, &g_seek_pin.pin, &amt), S_OK);
            CHECK_HR(IMemInputPin_Receive(amem, media), VFW_E_WRONG_STATE);
            IPin_Disconnect(apin);
        }
    }
    IPin_Disconnect(vpin);

out:
    if (media) IMediaSample_Release(media);
    if (alloc) { IMemAllocator_Decommit(alloc); IMemAllocator_Release(alloc); }
    if (amem) IMemInputPin_Release(amem);
    if (apin) IPin_Release(apin);
    if (ams) IMediaStream_Release(ams);
    if (vmem) IMemInputPin_Release(vmem);
    if (vpin) IPin_Release(vpin);
    if (vms) IMediaStream_Release(vms);
    if (msf) IMediaStreamFilter_Release(msf);
    if (msf_bf) IBaseFilter_Release(msf_bf);
    if (graph) IGraphBuilder_Release(graph);
    IAMMultiMediaStream_Release(mm);
}

int main(void)
{
    WCHAR dir[MAX_PATH], avi[MAX_PATH];
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    GetTempPathW(MAX_PATH, dir);
    lstrcatW(lstrcpyW(avi, dir), L"wave_s_1439_test.avi");
    make_avi(avi);

    test_avi_ddallocator_upright(avi);
    test_avi_ddallocator_subrect_pitch(avi);
    test_avisplitter_ddallocator_stop_run(avi);
    test_dynamic_edge_cases(avi);
    test_stopped_eos_and_receive_parity();

    DeleteFileW(avi);
    CoUninitialize();
    printf("wave_s_conf_media_gl_1439: %d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) printf("WAVE_S_CONF_MEDIA_GL_1439 OK\n");
    return g_fail ? 1 : 0;
}
