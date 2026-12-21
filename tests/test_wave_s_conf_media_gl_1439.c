/*
 * Wave S (1439): DirectShow amstream PullSplitter -> DDAllocatorSample upright frame orientation /
 * dynamic GetMediaType latching (frame 0 + frame 1+ + sub-rect/pitched DirectDraw surface),
 * AMStreamPin stopped-state EndOfStream / BeginFlush eos_count_ isolation, and Win11 Receive()
 * stopped-state parity (video S_OK vs audio VFW_E_WRONG_STATE).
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

    /* Fill surface with sentinel 0x55AA55 so out-of-rect pixels must remain untouched. */
    memset(&sd, 0, sizeof sd);
    sd.dwSize = sizeof sd;
    CHECK_HR(IDirectDrawSurface_Lock(surf, NULL, &sd, DDLOCK_WAIT, NULL), S_OK);
    for (int y = 0; y < 10; y++)
        for (int x = 0; x < 10; x++) {
            DWORD sent = 0x0055AA55u;
            memcpy((BYTE *)sd.lpSurface + y * sd.lPitch + x * 4, &sent, 4);
        }
    IDirectDrawSurface_Unlock(surf, sd.lpSurface);

    CHECK_HR(IDirectDrawMediaStream_CreateSample(dds, surf, &sub, 0, &sample), S_OK);
    if (!sample) goto out;
    CHECK_HR(IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN), S_OK);
    for (int f = 0; f < AVI_FRAMES; f++) {
        CHECK_HR(IDirectDrawStreamSample_Update(sample, 0, NULL, NULL, 0), S_OK);
        memset(&sd, 0, sizeof sd);
        sd.dwSize = sizeof sd;
        HRESULT hr = IDirectDrawSurface_Lock(surf, NULL, &sd, DDLOCK_WAIT, NULL);
        CHECK(hr == S_OK, "subrect Lock frame %d: %#lx", f, (unsigned long)hr);
        if (hr != S_OK) break;
        int bad_in = 0, bad_out = 0;
        for (int y = 0; y < 10; y++) {
            for (int x = 0; x < 10; x++) {
                DWORD px = 0;
                memcpy(&px, (BYTE *)sd.lpSurface + y * sd.lPitch + x * 4, 4);
                px &= 0xFFFFFFu;
                if (x >= sub.left && x < sub.right && y >= sub.top && y < sub.bottom) {
                    if (px != avi_pixel(f, x - sub.left, y - sub.top)) bad_in++;
                } else {
                    if (px != 0x0055AA55u) bad_out++;
                }
            }
        }
        IDirectDrawSurface_Unlock(surf, sd.lpSurface);
        CHECK(!bad_in && !bad_out, "subrect frame %d: bad_in=%d bad_out=%d", f, bad_in, bad_out);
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

    /* Find the MediaStreamFilter in the graph so we can call SupportSeeking(TRUE). */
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
    test_stopped_eos_and_receive_parity();

    DeleteFileW(avi);
    CoUninitialize();
    printf("wave_s_conf_media_gl_1439: %d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) printf("WAVE_S_CONF_MEDIA_GL_1439 OK\n");
    return g_fail ? 1 : 0;
}
