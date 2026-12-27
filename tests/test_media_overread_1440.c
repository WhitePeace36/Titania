/*
 * test_media_overread_1440.c: FFmpeg's SIMD code against the program's memory. Every case runs in its own process,
 * because a fault inside the runtime ends it.
 *   vp1d, vp2d         VideoProcessorMFT: a source frame that ends right before a PAGE_NOACCESS page
 *   convert, encode    the sink writer's converter and encoder with such frames
 *   aperture, narrow, rgb8  8-bit planes written outside their rectangle or their row
 *   bottomup, y41p     the same in the DirectShow MPEG video decoder (RGB8, Y41P)
 *   badvideo, badaudio a media sample whose memory is not readable: E_POINTER, not an unhandled fault or end of process
 *   yvu9               planes of an odd width scaled from 4:1:0 to 4:2:0
 *   bad-*              the MFTs and the sink writer with an IMFMediaBuffer whose memory is not readable: an error (H.264:
 *                      an access violation in ProcessInput), and usable afterwards
 *   fault-*            an access violation raised by the program's object itself (buffer, media type, surface) or for its
 *                      memory while a transform or a surface buffer uses it: caught, no lock and no reference stays held,
 *                      and the state is the one before the call
 *   callback           the media engine holds no reference to its callback once Shutdown has returned
 *   rects              IMFMediaEngine::TransferVideoFrame with unreadable rectangles: likewise, and usable afterwards
 *   texture            the same into BGRA and NV12 textures (needs D3D11), and a narrow NV12 texture
 */
#define main wave_1351_main
#include "wave_1351_media_tls_p5_siblings.c"   /* MiniSrc, MiniSink, run_filter_one_sample, k_m1v_data, CHECK */
#undef main
#include <mfreadwrite.h>
#include <mfmediaengine.h>
#include <d3d11.h>
#include <wincodec.h>
#include <setjmp.h>

static const GUID SUB_YVU9 = { 0x39555659, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID SUB_RGB8 = { 41, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

/* ------------------------------------------------------------------ access violations */
static jmp_buf av_jmp;
static volatile LONG av_armed;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && InterlockedExchange(&av_armed, 0)) longjmp(av_jmp, 1);
    return EXCEPTION_CONTINUE_SEARCH;
}
/* 1 when `stmt` raised an access violation in this thread */
#define RAISES_AV(stmt) ({ volatile int r_ = 1; av_armed = 1; if (!setjmp(av_jmp)) { stmt; r_ = 0; av_armed = 0; } r_; })

/* ------------------------------------------------------------------ a frame with a chosen end */
typedef struct {
    IMFMediaBuffer iface;
    IMF2DBuffer iface2d;
    LONG ref;
    BYTE *base, *p;
    DWORD len;
    LONG pitch;   /* 0: no IMF2DBuffer */
    UINT h;       /* rows of a bottom-up image */
    volatile BYTE *fault;   /* read by Lock and Lock2D: a page that is not readable */
    LONG locks;
} Frame;
#define F2(i) ((Frame *)((BYTE *)(i) - offsetof(Frame, iface2d)))
static HRESULT frame_qi(Frame *f, REFIID iid, void **out)
{
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaBuffer)) *out = &f->iface;
    else if (f->pitch && IsEqualIID(iid, &IID_IMF2DBuffer)) *out = &f->iface2d;
    else return E_NOINTERFACE;
    InterlockedIncrement(&f->ref);
    return S_OK;
}
static ULONG frame_release(Frame *f)
{
    ULONG n = InterlockedDecrement(&f->ref);
    if (!n) { VirtualFree(f->base, 0, MEM_RELEASE); free(f); }
    return n;
}
static HRESULT WINAPI fb_qi(IMFMediaBuffer *i, REFIID iid, void **out) { return frame_qi((Frame *)i, iid, out); }
static ULONG WINAPI fb_addref(IMFMediaBuffer *i) { return InterlockedIncrement(&((Frame *)i)->ref); }
static ULONG WINAPI fb_release(IMFMediaBuffer *i) { return frame_release((Frame *)i); }
static HRESULT WINAPI fb_lock(IMFMediaBuffer *i, BYTE **p, DWORD *max, DWORD *len)
{
    Frame *f = (Frame *)i;
    if (f->fault) (void)*f->fault;
    f->locks++;
    *p = f->p;
    if (max) *max = f->len;
    if (len) *len = f->len;
    return S_OK;
}
static HRESULT WINAPI fb_unlock(IMFMediaBuffer *i) { ((Frame *)i)->locks--; return S_OK; }
static HRESULT WINAPI fb_getlen(IMFMediaBuffer *i, DWORD *n) { *n = ((Frame *)i)->len; return S_OK; }
static HRESULT WINAPI fb_setlen(IMFMediaBuffer *i, DWORD n) { (void)i; (void)n; return S_OK; }
static IMFMediaBufferVtbl fb_vtbl = { fb_qi, fb_addref, fb_release, fb_lock, fb_unlock, fb_getlen, fb_setlen, fb_getlen };
static HRESULT WINAPI f2_qi(IMF2DBuffer *i, REFIID iid, void **out) { return frame_qi(F2(i), iid, out); }
static ULONG WINAPI f2_addref(IMF2DBuffer *i) { return InterlockedIncrement(&F2(i)->ref); }
static ULONG WINAPI f2_release(IMF2DBuffer *i) { return frame_release(F2(i)); }
static HRESULT WINAPI f2_get(IMF2DBuffer *i, BYTE **p, LONG *pitch)
{
    Frame *f = F2(i);
    if (f->fault) (void)*f->fault;
    *p = f->pitch < 0 ? f->p - (LONG_PTR)f->pitch * (f->h - 1) : f->p;
    *pitch = f->pitch;
    return S_OK;
}
static HRESULT WINAPI f2_lock(IMF2DBuffer *i, BYTE **p, LONG *pitch) { HRESULT hr = f2_get(i, p, pitch); F2(i)->locks++; return hr; }
static HRESULT WINAPI f2_unlock(IMF2DBuffer *i) { F2(i)->locks--; return S_OK; }
static HRESULT WINAPI f2_iscontig(IMF2DBuffer *i, BOOL *c) { (void)i; *c = TRUE; return S_OK; }
static HRESULT WINAPI f2_len(IMF2DBuffer *i, DWORD *n) { *n = F2(i)->len; return S_OK; }
static HRESULT WINAPI f2_to(IMF2DBuffer *i, BYTE *d, DWORD n) { (void)i; (void)d; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI f2_from(IMF2DBuffer *i, const BYTE *s, DWORD n) { (void)i; (void)s; (void)n; return E_NOTIMPL; }
static IMF2DBufferVtbl f2_vtbl = { f2_qi, f2_addref, f2_release, f2_lock, f2_unlock, f2_get, f2_iscontig, f2_len, f2_to, f2_from };

/* `len` bytes of the same noise each time; `guarded`: the last one is the last byte before a PAGE_NOACCESS page */
static Frame *frame(DWORD len, BOOL guarded, LONG pitch, UINT h)
{
    Frame *f = calloc(1, sizeof *f);
    DWORD room = ((len + 4095) & ~4095u) + 4096, old;
    f->iface.lpVtbl = &fb_vtbl;
    f->iface2d.lpVtbl = &f2_vtbl;
    f->ref = 1;
    f->base = VirtualAlloc(NULL, room + 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!f->base) { printf("FAIL: VirtualAlloc\n"); ExitProcess(2); }
    f->p = guarded ? f->base + room - len : f->base + ((room - len - 1024) & ~15u);
    f->len = len;
    f->pitch = pitch;
    f->h = h;
    DWORD r = 12345;
    for (DWORD i = 0; i < len; i++) { r = r * 1103515245 + 12345; f->p[i] = (BYTE)(r >> 16); }
    CHECK(VirtualProtect(f->base + room, 4096, PAGE_NOACCESS, &old), "guard page");
    return f;
}
static IMFSample *sample_of(Frame *f, int i)
{
    IMFSample *s = NULL;
    MFCreateSample(&s);
    IMFSample_AddBuffer(s, &f->iface);
    IMFMediaBuffer_Release(&f->iface);
    IMFSample_SetSampleTime(s, (LONGLONG)i * 400000);
    IMFSample_SetSampleDuration(s, 400000);
    return s;
}
/* a tightly packed frame */
static DWORD frame_size(const GUID *sub, UINT w, UINT h)
{
    if (IsEqualGUID(sub, &MFVideoFormat_NV12) || IsEqualGUID(sub, &MFVideoFormat_I420)) return w * h + (w + 1) / 2 * ((h + 1) / 2) * 2;
    if (IsEqualGUID(sub, &SUB_YVU9)) return w * h + w / 4 * (h / 4) * 2;
    if (IsEqualGUID(sub, &MFVideoFormat_RGB32)) return w * h * 4;
    if (IsEqualGUID(sub, &MFVideoFormat_RGB24)) return w * h * 3;
    if (IsEqualGUID(sub, &SUB_RGB8)) return w * h;
    return (w + 1) / 2 * 4 * h;   /* YUY2 */
}
static IMFMediaType *vtype(const GUID *sub, UINT w, UINT h, LONG stride, const MFVideoArea *area)
{
    IMFMediaType *t = NULL;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, (UINT64)w << 32 | h);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_RATE, (UINT64)25 << 32 | 1);
    IMFMediaType_SetUINT64(t, &MF_MT_PIXEL_ASPECT_RATIO, (UINT64)1 << 32 | 1);
    IMFMediaType_SetUINT32(t, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    if (stride) IMFMediaType_SetUINT32(t, &MF_MT_DEFAULT_STRIDE, (UINT32)stride);
    if (area) IMFMediaType_SetBlob(t, &MF_MT_MINIMUM_DISPLAY_APERTURE, (const BYTE *)area, sizeof *area);
    return t;
}
static const GUID T_CLSID_ColorConvert = { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };
static const GUID *vp_clsid = &T_CLSID_VideoProcessor;
/* one frame through the VideoProcessorMFT, or vp_clsid (which wants an output sample); the types and the frame are released */
static HRESULT vp(IMFMediaType *in, IMFMediaType *out, Frame *f, BYTE *dst, DWORD cap, DWORD *got)
{
    IMFTransform *m = NULL;
    HRESULT hr = CoCreateInstance(vp_clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&m);
    IMFSample *s = sample_of(f, 0);
    MFT_OUTPUT_DATA_BUFFER o = { 0 };
    if (vp_clsid != &T_CLSID_VideoProcessor) {
        IMFMediaBuffer *b = NULL;
        MFCreateSample(&o.pSample);
        MFCreateMemoryBuffer(cap, &b);
        IMFSample_AddBuffer(o.pSample, b);
        IMFMediaBuffer_Release(b);
    }
    DWORD st = 0;
    *got = 0;
    if (hr == S_OK) hr = IMFTransform_SetInputType(m, 0, in, 0);
    if (hr == S_OK) hr = IMFTransform_SetOutputType(m, 0, out, 0);
    if (hr == S_OK) hr = IMFTransform_ProcessInput(m, 0, s, 0);
    if (hr == S_OK) hr = IMFTransform_ProcessOutput(m, 0, 1, &o, &st);
    if (hr == S_OK && o.pSample) {
        IMFMediaBuffer *b = NULL;
        BYTE *p;
        DWORD n = 0;
        IMFSample_ConvertToContiguousBuffer(o.pSample, &b);
        IMFMediaBuffer_Lock(b, &p, NULL, &n);
        if (n <= cap) { memcpy(dst, p, n); *got = n; }
        IMFMediaBuffer_Unlock(b);
        IMFMediaBuffer_Release(b);
        IMFSample_Release(o.pSample);
    }
    IMFSample_Release(s);
    IMFMediaType_Release(in);
    IMFMediaType_Release(out);
    if (m) IMFTransform_Release(m);
    return hr;
}

static const struct { const char *name; const GUID *sub; UINT bpp; } FMT[] = {
    { "NV12", &MFVideoFormat_NV12, 0 }, { "I420", &MFVideoFormat_I420, 0 }, { "YUY2", &MFVideoFormat_YUY2, 2 },
    { "RGB24", &MFVideoFormat_RGB24, 3 }, { "RGB32", &MFVideoFormat_RGB32, 4 },
};
static BYTE out_a[1 << 20], out_b[1 << 20];

static void test_vp(BOOL twod)
{
    static const UINT W[] = { 2, 3, 8, 17, 33, 62, 95, 318 };
    int ran = 0, odd = 0;
    for (int i = 0; i < 5; i++) for (int k = 0; k < 8; k++) for (int neg = 0; neg < 2; neg++) for (int scaled = 0; scaled < 2; scaled++) {
        UINT w = W[k], h = 6, ow = scaled ? w + 9 : w, oh = scaled ? 10 : h;
        LONG pitch = (LONG)(FMT[i].bpp ? (FMT[i].bpp == 2 ? (w + 1) / 2 * 4 : w * FMT[i].bpp) : (w + 1) / 2 * 2);
        DWORD len = twod && !FMT[i].bpp ? (DWORD)pitch * 9 : frame_size(FMT[i].sub, w, h), na, nb;
        if (neg && !FMT[i].bpp) continue;   /* YUV planes are never bottom-up */
        if (neg) pitch = -pitch;
        HRESULT a = vp(vtype(FMT[i].sub, w, h, pitch, NULL), vtype(&MFVideoFormat_RGB32, ow, oh, (LONG)ow * 4, NULL),
                       frame(len, FALSE, twod ? pitch : 0, h), out_a, sizeof out_a, &na);
        HRESULT b = vp(vtype(FMT[i].sub, w, h, pitch, NULL), vtype(&MFVideoFormat_RGB32, ow, oh, (LONG)ow * 4, NULL),
                       frame(len, TRUE, twod ? pitch : 0, h), out_b, sizeof out_b, &nb);
        CHECK(a == b, "%s %ux%u: hr %#lx, %#lx at the guard page", FMT[i].name, w, h, a, b);
        CHECK(!(w & 1) == 0 || a == S_OK, "%s %ux%u not converted: %#lx", FMT[i].name, w, h, a);
        if (a != S_OK || b != S_OK) continue;
        CHECK(na == ow * oh * 4 && na == nb && !memcmp(out_a, out_b, na), "%s %ux%u -> %ux%u pitch %ld: pixels differ", FMT[i].name, w, h, ow, oh, pitch);
        ran++;
        odd += w & 1;
    }
    CHECK(ran >= 60 && odd >= 20, "only %d conversions, %d of an odd width", ran, odd);
}

/* a buffer whose Lock returns a PAGE_NOACCESS page */
static Frame *bad_frame(DWORD len, LONG pitch, UINT h)
{
    Frame *f = frame(len, FALSE, pitch, h);
    DWORD old;
    CHECK(VirtualProtect(f->base, (((len + 4095) & ~4095u) + 4096), PAGE_NOACCESS, &old), "VirtualProtect");
    return f;
}
static const GUID SUB_Y41P = { 0x50313459, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID T_CLSID_H264Dec = { 0x62ce7e72, 0x4c71, 0x4d20, { 0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d } };
static const GUID T_CLSID_Mp3Dec = { 0xbbeea841, 0x0a63, 0x4f52, { 0xa7, 0xab, 0xa9, 0xb3, 0xa8, 0x4e, 0xd3, 0x8a } };
static const GUID T_CLSID_WmaDec = { 0x2eeb4adf, 0x4578, 0x4d10, { 0xbc, 0xa7, 0xbb, 0x95, 0x5f, 0x56, 0x32, 0x0a } };
static const GUID T_CLSID_Resampler = { 0xf447b69e, 0x1884, 0x4a7e, { 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3 } };
static const GUID SUB_WMA8 = { 0x0161, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static IMFMediaType *atype(const GUID *sub, UINT bits, UINT align, UINT avg, const BYTE *user, UINT user_len)
{
    IMFMediaType *t = NULL;
    MFCreateMediaType(&t);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    if (bits) IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_BLOCK_ALIGNMENT, align);
    IMFMediaType_SetUINT32(t, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, avg);
    if (user) IMFMediaType_SetBlob(t, &MF_MT_USER_DATA, user, user_len);
    return t;
}
static ULONG refs_of(void *u) { IUnknown_AddRef((IUnknown *)u); return IUnknown_Release((IUnknown *)u); }
/* only the test holds the sample, only the sample its buffer, and that is not locked */
static void check_let_go(const char *name, const char *what, IMFSample *s, const Frame *f)
{
    CHECK(refs_of(s) == 1 && f->ref == 1 && !f->locks, "%s: %s: %lu references to the sample, %ld to its buffer, %ld locks", name, what, refs_of(s), f->ref, f->locks);
}
typedef struct { IMFTransform *m; IMFSample *s; HRESULT flush, in; } Good;
static DWORD WINAPI good_thread(void *p)
{
    Good *g = p;
    g->flush = IMFTransform_ProcessMessage(g->m, MFT_MESSAGE_COMMAND_FLUSH, 0);
    g->in = IMFTransform_ProcessInput(g->m, 0, g->s, 0);
    return 0;
}
/* flush and a good sample from another thread: hangs when the exception left a lock held */
static BOOL good_from_thread(const char *name, IMFTransform *m, DWORD len, LONG pitch, UINT h)
{
    static Good g;   /* outlives a thread that hangs */
    g = (Good){ m, sample_of(frame(len, FALSE, pitch, h), 1), E_FAIL, E_FAIL };
    HANDLE t = CreateThread(NULL, 0, good_thread, &g, 0, NULL);
    BOOL done = WaitForSingleObject(t, 5000) == WAIT_OBJECT_0;
    CHECK(done, "%s: a call from another thread hangs", name);
    if (!done) return FALSE;
    CHECK(g.flush == S_OK && g.in == S_OK, "%s: from another thread: flush %#lx, input %#lx", name, g.flush, g.in);
    CloseHandle(t);
    IMFSample_Release(g.s);
    return TRUE;
}
/* the types are released; ProcessInput raises an access violation (refused) or the sample is dropped, and the next good one is accepted */
static void bad_mft(const char *name, const GUID *clsid, IMFMediaType *in, IMFMediaType *out, DWORD len, BOOL refused)
{
    IMFTransform *m = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&m);
    if (hr == S_OK) hr = IMFTransform_SetInputType(m, 0, in, 0);
    if (hr == S_OK) hr = IMFTransform_SetOutputType(m, 0, out, 0);
    CHECK(hr == S_OK, "%s: set-up %#lx", name, hr);
    for (int bad = 1; hr == S_OK && bad >= 0; bad--) {
        static BYTE pcm[1 << 20];
        IMFMediaBuffer *ob = NULL;
        MFT_OUTPUT_DATA_BUFFER o = { 0 };
        DWORD st;
        Frame *f = bad ? bad_frame(len, 0, 0) : frame(len, FALSE, 0, 0);
        IMFSample *s = sample_of(f, 0);
        HRESULT a = S_OK, b;
        if (bad && refused) {
            CHECK(RAISES_AV(IMFTransform_ProcessInput(m, 0, s, 0)), "%s: no access violation", name);
            if (!good_from_thread(name, m, len, 0, 0)) return;
            check_let_go(name, "input", s, f);
            IMFSample_Release(s);
            continue;
        }
        a = IMFTransform_ProcessInput(m, 0, s, 0);
        MFCreateSample(&o.pSample);
        MFCreateMemoryBuffer(sizeof pcm, &ob);
        IMFSample_AddBuffer(o.pSample, ob);
        b = IMFTransform_ProcessOutput(m, 0, 1, &o, &st);
        if (bad) CHECK(a == S_OK && b != S_OK, "%s: unreadable: input %#lx, output %#lx", name, a, b);
        else CHECK(a == S_OK, "%s: good sample after it: %#lx", name, a);
        IMFMediaBuffer_Release(ob);
        IMFSample_Release(o.pSample);
        IMFSample_Release(s);
    }
    if (m) IMFTransform_Release(m);
    IMFMediaType_Release(in);
    IMFMediaType_Release(out);
}
static HRESULT output(IMFTransform *m, Frame *f, BYTE *dst)   /* a good call; f is released */
{
    DWORD st;
    MFT_OUTPUT_DATA_BUFFER o = { 0, sample_of(f, 0) };
    HRESULT hr = IMFTransform_ProcessOutput(m, 0, 1, &o, &st);
    if (hr == S_OK) memcpy(dst, f->p, f->len);
    IMFSample_Release(o.pSample);
    return hr;
}
static void test_fault(const char *c)
{
    BOOL pcm = !strcmp(c, "pcm");
    LONG pitch = !strcmp(c, "nv12-2d") ? 64 : 0;
    DWORD len = pcm ? 8000 : 64 * 72, out_len = pcm ? 1 << 17 : 64 * 48 * 4, st;
    IMFTransform *m = NULL;
    HRESULT hr = CoCreateInstance(pcm ? &T_CLSID_Resampler : &T_CLSID_VideoProcessor, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&m);
    if (hr == S_OK) hr = IMFTransform_SetInputType(m, 0, pcm ? atype(&MFAudioFormat_PCM, 16, 4, 176400, NULL, 0) : vtype(&MFVideoFormat_NV12, 64, 48, 64, NULL), 0);
    if (hr == S_OK) hr = IMFTransform_SetOutputType(m, 0, pcm ? atype(&MFAudioFormat_Float, 32, 8, 352800, NULL, 0) : vtype(&MFVideoFormat_RGB32, 64, 48, -256, NULL), 0);
    IMFSample *s = sample_of(frame(len, FALSE, pitch, 48), 0);
    if (hr == S_OK) hr = IMFTransform_ProcessInput(m, 0, s, 0);
    IMFSample_Release(s);
    if (hr == S_OK) hr = output(m, frame(out_len, FALSE, 0, 48), out_a);
    CHECK(hr == S_OK, "%s: set-up %#lx", c, hr);
    if (hr != S_OK) return;
    for (int i = 0; i < 2; i++) {   /* the source buffer raises it, the output's memory */
        Frame *f = frame(len, FALSE, pitch, 48), *of = i ? bad_frame(out_len, pcm || !pitch ? 0 : 256, 48) : frame(out_len, FALSE, pcm ? 0 : 256, 48);
        MFT_OUTPUT_DATA_BUFFER o = { 0, sample_of(of, 0) };
        CHECK(IMFTransform_ProcessMessage(m, MFT_MESSAGE_COMMAND_FLUSH, 0) == S_OK, "%s: flush", c);
        CHECK(IMFTransform_ProcessInput(m, 0, s = sample_of(f, 0), 0) == S_OK, "%s: input", c);
        if (!i) f->fault = f->base + ((len + 4095) & ~4095u) + 4096;   /* the PAGE_NOACCESS page */
        CHECK(RAISES_AV(IMFTransform_ProcessOutput(m, 0, 1, &o, &st)), "%s: no access violation", c);
        if (!good_from_thread(c, m, len, pitch, 48)) return;
        check_let_go(c, i ? "source, bad output" : "source", s, f);
        check_let_go(c, i ? "bad output" : "output", o.pSample, of);
        hr = output(m, frame(out_len, FALSE, 0, 48), out_b);
        CHECK(hr == S_OK, "%s: good sample after it: %#lx", c, hr);
        if (!pcm) CHECK(!memcmp(out_a, out_b, out_len), "%s: the next picture differs, %s", c, memcmp(out_a, out_b + out_len - 256, 256) ? "not flipped" : "upside down");
        IMFSample_Release(s);
        IMFSample_Release(o.pSample);
    }
    IMFTransform_Release(m);
}
/* an exception while ProcessOutput holds the device manager */
typedef struct { IUnknownVtbl *vtbl; LONG ref; } Manager;
static HRESULT WINAPI mgr_qi(IUnknown *i, REFIID iid, void **out) { (void)iid; IUnknown_AddRef(i); *out = i; return S_OK; }
static ULONG WINAPI mgr_addref(IUnknown *i) { return InterlockedIncrement(&((Manager *)i)->ref); }
static ULONG WINAPI mgr_release(IUnknown *i) { return InterlockedDecrement(&((Manager *)i)->ref); }
static void test_fault_manager(void)
{
    static struct { IUnknownVtbl v; void *more[8]; } vt = { { mgr_qi, mgr_addref, mgr_release }, { NULL } };
    static Manager mgr = { &vt.v, 1 };
    IMFTransform *m = NULL;
    DWORD st;
    Frame *of = frame(64 * 72, FALSE, 64, 48);
    MFT_OUTPUT_DATA_BUFFER o = { 0, sample_of(of, 0) };
    for (int i = 0; i < 8; i++) vt.more[i] = (void *)mgr_addref;   /* never called */
    HRESULT hr = CoCreateInstance(&T_CLSID_H264Dec, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&m);
    if (hr == S_OK) hr = IMFTransform_SetInputType(m, 0, vtype(&MFVideoFormat_H264, 64, 48, 0, NULL), 0);
    if (hr == S_OK) hr = IMFTransform_SetOutputType(m, 0, vtype(&MFVideoFormat_NV12, 64, 48, 0, NULL), 0);
    if (hr == S_OK) hr = IMFTransform_ProcessMessage(m, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)&mgr);
    CHECK(hr == S_OK && mgr.ref == 2, "manager: set-up %#lx, %ld references", hr, mgr.ref);
    if (hr != S_OK) return;
    of->fault = of->base + ((of->len + 4095) & ~4095u) + 4096;
    CHECK(RAISES_AV(IMFTransform_ProcessOutput(m, 0, 1, &o, &st)), "manager: no access violation");
    check_let_go("manager", "output", o.pSample, of);
    CHECK(IMFTransform_ProcessMessage(m, MFT_MESSAGE_SET_D3D_MANAGER, 0) == S_OK && mgr.ref == 1, "manager: %ld references", mgr.ref);
    IMFTransform_Release(m);
    IMFSample_Release(o.pSample);
}
/* a media type of Media Foundation whose n-th read raises an access violation */
static IMFMediaTypeVtbl rt_vtbl, *rt_real;
static int rt_n;
static volatile BYTE *rt_bad;
static void rt_read(void) { if (rt_n-- == 0) (void)*rt_bad; }
static HRESULT WINAPI rt_guid(IMFMediaType *t, REFGUID k, GUID *v) { rt_read(); return rt_real->GetGUID(t, k, v); }
static HRESULT WINAPI rt_u32(IMFMediaType *t, REFGUID k, UINT32 *v) { rt_read(); return rt_real->GetUINT32(t, k, v); }
static HRESULT WINAPI rt_u64(IMFMediaType *t, REFGUID k, UINT64 *v) { rt_read(); return rt_real->GetUINT64(t, k, v); }
static HRESULT WINAPI rt_blob(IMFMediaType *t, REFGUID k, UINT8 *p, UINT32 n, UINT32 *got) { rt_read(); return rt_real->GetBlob(t, k, p, n, got); }
static HRESULT WINAPI rt_blobsize(IMFMediaType *t, REFGUID k, UINT32 *n) { rt_read(); return rt_real->GetBlobSize(t, k, n); }
static HRESULT WINAPI rt_copy(IMFMediaType *t, IMFAttributes *to) { rt_read(); return rt_real->CopyAllItems(t, to); }
static IMFMediaType *raising(IMFMediaType *t, int n)
{
    if (!rt_real) {
        rt_bad = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
        rt_real = t->lpVtbl;
        rt_vtbl = *rt_real;
        rt_vtbl.GetGUID = rt_guid; rt_vtbl.GetUINT32 = rt_u32; rt_vtbl.GetUINT64 = rt_u64;
        rt_vtbl.GetBlob = rt_blob; rt_vtbl.GetBlobSize = rt_blobsize; rt_vtbl.CopyAllItems = rt_copy;
    }
    t->lpVtbl = &rt_vtbl;
    rt_n = n;
    return t;
}
static DWORD WINAPI types_thread(void *p)   /* the frame width of the input type << 16 | of the output type */
{
    IMFMediaType *t[2] = { NULL, NULL };
    UINT64 a = 0, b = 0;
    if (IMFTransform_GetInputCurrentType((IMFTransform *)p, 0, &t[0]) == S_OK) IMFMediaType_GetUINT64(t[0], &MF_MT_FRAME_SIZE, &a);
    if (IMFTransform_GetOutputCurrentType((IMFTransform *)p, 0, &t[1]) == S_OK) IMFMediaType_GetUINT64(t[1], &MF_MT_FRAME_SIZE, &b);
    for (int i = 0; i < 2; i++) if (t[i]) IMFMediaType_Release(t[i]);
    return (DWORD)(a >> 32) << 16 | (DWORD)(b >> 32);
}
static void test_fault_type(void)
{
    for (int i = 0; i < 4; i++) {   /* the video processor's input and output type, the H.264 decoder's */
        const char *name = i == 0 ? "processor input" : i == 1 ? "processor output" : i == 2 ? "decoder input" : "decoder output";
        const GUID *in = i < 2 ? &MFVideoFormat_NV12 : &MFVideoFormat_H264, *out = i < 2 ? &MFVideoFormat_RGB32 : &MFVideoFormat_NV12;
        IMFTransform *m = NULL;
        int n = 0, fails = g_fails;
        HRESULT hr = CoCreateInstance(i < 2 ? &T_CLSID_VideoProcessor : &T_CLSID_H264Dec, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&m);
        if (hr == S_OK) hr = IMFTransform_SetInputType(m, 0, vtype(in, 64, 48, 0, NULL), 0);
        if (hr == S_OK) hr = IMFTransform_SetOutputType(m, 0, vtype(out, 64, 48, 0, NULL), 0);
        CHECK(hr == S_OK, "%s: set-up %#lx", name, hr);
        for (; hr == S_OK && n < 100; n++) {
            IMFMediaType *t = raising(vtype(i & 1 ? out : in, 128, 96, 0, NULL), n);
            volatile HRESULT set = E_FAIL;
            DWORD got = 0;
            if (!RAISES_AV(set = i & 1 ? IMFTransform_SetOutputType(m, 0, t, 0) : IMFTransform_SetInputType(m, 0, t, 0))) {
                CHECK(set == S_OK, "%s: good type: %#lx", name, set);
                break;
            }
            HANDLE th = CreateThread(NULL, 0, types_thread, m, 0, NULL);
            BOOL done = WaitForSingleObject(th, 5000) == WAIT_OBJECT_0;
            CHECK(done, "%s: a call from another thread hangs", name);
            if (!done) return;
            GetExitCodeThread(th, &got);
            CloseHandle(th);
            CHECK(refs_of(t) == 1, "%s, read %d: %lu references to the type", name, n, refs_of(t));
            CHECK(got == (64 << 16 | 64), "%s, read %d: the types changed: %#lx", name, n, got);
            if (g_fails > fails) break;
            IMFMediaType_Release(t);
        }
        CHECK(n > 0 && n < 100, "%s: %d reads", name, n);
        if (m) IMFTransform_Release(m);
    }
}
/* MFCreateDXSurfaceBuffer on a surface whose LockRect raises, or returns memory that does */
typedef struct { INT Pitch; void *pBits; } LockedRect;
typedef struct { void **vtbl; LONG ref, locks; BYTE *bits; BOOL raise; } Surface;
static const GUID T_IID_Surface9 = { 0x0cfbaf3a, 0x9ff6, 0x429a, { 0x99, 0xb3, 0xa2, 0x79, 0x6a, 0xf8, 0xb8, 0x9b } };
static HRESULT WINAPI su_qi(Surface *s, REFIID iid, void **out)
{
    *out = NULL;
    if (!IsEqualIID(iid, &IID_IUnknown) && !IsEqualIID(iid, &T_IID_Surface9)) return E_NOINTERFACE;
    s->ref++;
    *out = s;
    return S_OK;
}
static ULONG WINAPI su_addref(Surface *s) { return ++s->ref; }
static ULONG WINAPI su_release(Surface *s) { return --s->ref; }
static HRESULT WINAPI su_desc(Surface *s, DWORD *d) { (void)s; memset(d, 0, 32); d[0] = 22; d[1] = 1; d[6] = 64; d[7] = 48; return S_OK; }   /* X8R8G8B8 */
static HRESULT WINAPI su_lock(Surface *s, LockedRect *r, const RECT *rc, DWORD flags)
{
    (void)rc; (void)flags;
    if (s->raise) (void)*rt_bad;
    if (s->locks) return E_FAIL;   /* as Direct3D: not twice */
    s->locks++;
    r->Pitch = 256;
    r->pBits = s->bits;
    return S_OK;
}
static HRESULT WINAPI su_unlock(Surface *s) { s->locks--; return S_OK; }
static void test_fault_surface(void)
{
    static void *vt[17];
    static BYTE bits[256 * 48];
    static Surface s = { vt, 1, 0, bits, FALSE };
    typedef HRESULT (WINAPI *create_t)(REFIID, IUnknown *, BOOL, IMFMediaBuffer **);
    create_t create = (create_t)(void *)GetProcAddress(GetModuleHandleA("mfplat.dll"), "MFCreateDXSurfaceBuffer");
    IMFMediaBuffer *b = NULL;
    IMF2DBuffer *b2 = NULL;
    BYTE *p, *bad;
    LONG pitch;
    bad = VirtualAlloc(NULL, sizeof bits, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    rt_bad = bad;
    vt[0] = (void *)su_qi; vt[1] = (void *)su_addref; vt[2] = (void *)su_release; vt[12] = (void *)su_desc; vt[13] = (void *)su_lock; vt[14] = (void *)su_unlock;
    HRESULT hr = create ? create(&T_IID_Surface9, (IUnknown *)&s, FALSE, &b) : E_NOTIMPL;
    if (hr == S_OK) hr = IMFMediaBuffer_QueryInterface(b, &IID_IMF2DBuffer, (void **)&b2);
    CHECK(hr == S_OK, "surface buffer: %#lx", hr);
    if (hr != S_OK) return;
    for (int i = 0; i < 4; i++) {   /* Lock, Unlock; LockRect raises, the memory does */
        const char *name = i & 1 ? "Unlock" : "Lock";
        if (i & 1) { hr = IMFMediaBuffer_Lock(b, &p, NULL, NULL); CHECK(hr == S_OK, "surface: Lock %#lx", hr); }
        s.raise = i < 2;
        s.bits = i < 2 ? bits : bad;
        CHECK(RAISES_AV(i & 1 ? IMFMediaBuffer_Unlock(b) : IMFMediaBuffer_Lock(b, &p, NULL, NULL)), "surface: %s %d: no access violation", name, i);
        CHECK(!s.locks, "surface: %s %d: %ld locks stay on the surface", name, i, s.locks);
        s.raise = FALSE;
        s.bits = bits;
        s.locks = 0;
        hr = IMF2DBuffer_Lock2D(b2, &p, &pitch);
        CHECK(hr == S_OK && p == bits, "surface: Lock2D after %s %d: %#lx", name, i, hr);
        if (hr == S_OK) IMF2DBuffer_Unlock2D(b2);
        memset(bits, i + 1, sizeof bits);
        hr = IMFMediaBuffer_Lock(b, &p, NULL, NULL);
        CHECK(hr == S_OK && p[0] == i + 1, "surface: Lock after %s %d: %#lx, old contents", name, i, hr);
        if (hr == S_OK) IMFMediaBuffer_Unlock(b);
    }
    IMF2DBuffer_Release(b2);
    CHECK(IMFMediaBuffer_Release(b) == 0 && s.ref == 1, "surface: %ld references", s.ref);
}
static void test_badbuffer(const char *c)   /* one place that reads the buffer each: the first fault would hide the others */
{
    static const BYTE mp3_user[12] = { 1, 0, 2, 0, 0, 0, 0xa1, 1, 1, 0, 0x71, 5 }, wma_user[10] = { 0, 0x88, 0, 0, 0xf, 0, 0, 0, 0, 0 };
    if (!strcmp(c, "nv12") || !strcmp(c, "nv12-2d") || !strcmp(c, "y41p")) {   /* Lock, Lock2D, unpacked by hand */
        const GUID *sub = *c == 'n' ? &MFVideoFormat_NV12 : &SUB_Y41P;
        LONG pitch = *c == 'n' ? 64 : 96, pitch2d = c[1] == 'v' && c[4] ? pitch : 0;
        DWORD n = 0;
        for (int bad = 1; bad >= 0; bad--) {
            HRESULT hr = vp(vtype(sub, 64, 48, pitch, NULL), vtype(&MFVideoFormat_RGB32, 64, 48, 256, NULL),
                            bad ? bad_frame(96 * 48, pitch2d, 48) : frame(96 * 48, FALSE, pitch2d, 48), out_a, sizeof out_a, &n);
            CHECK(bad ? hr == E_INVALIDARG : hr == S_OK && n == 64 * 48 * 4, "%s, %s: %#lx, %lu bytes", c, bad ? "unreadable" : "good", hr, n);
        }
    } else if (!strcmp(c, "h264"))
        bad_mft(c, &T_CLSID_H264Dec, vtype(&MFVideoFormat_H264, 64, 48, 0, NULL), vtype(&MFVideoFormat_NV12, 64, 48, 0, NULL), 500, TRUE);
    else if (!strcmp(c, "pcm"))
        bad_mft(c, &T_CLSID_Resampler, atype(&MFAudioFormat_PCM, 16, 4, 176400, NULL, 0), atype(&MFAudioFormat_Float, 32, 8, 352800, NULL, 0), 8000, FALSE);
    else if (!strcmp(c, "mp3"))
        bad_mft(c, &T_CLSID_Mp3Dec, atype(&MFAudioFormat_MP3, 0, 1, 16000, mp3_user, 12), atype(&MFAudioFormat_PCM, 16, 4, 176400, NULL, 0), 8000, FALSE);
    else if (!strcmp(c, "wma"))
        bad_mft(c, &T_CLSID_WmaDec, atype(&SUB_WMA8, 16, 4096, 16000, wma_user, 10), atype(&MFAudioFormat_PCM, 16, 4, 176400, NULL, 0), 8192, FALSE);
    else CHECK(0, "no case %s", c);
}

/* ------------------------------------------------------------------ sink writer */
typedef struct { IMFSampleGrabberSinkCallback iface; DWORD size; int n; } Grab;
static HRESULT WINAPI gr_qi(IMFSampleGrabberSinkCallback *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFClockStateSink) || IsEqualIID(iid, &IID_IMFSampleGrabberSinkCallback)) { *out = i; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gr_ref(IMFSampleGrabberSinkCallback *i) { (void)i; return 2; }   /* on the stack */
static HRESULT WINAPI gr_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI gr_state(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI gr_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI gr_clock(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI gr_sample(IMFSampleGrabberSinkCallback *i, REFGUID major, DWORD flags, LONGLONG t, LONGLONG d, const BYTE *p, DWORD n)
{
    Grab *g = (Grab *)i;
    (void)major; (void)flags; (void)t; (void)d;
    if (n <= sizeof out_a / 4 && g->n < 4) memcpy((g->size ? out_b : out_a) + g->n * (sizeof out_a / 4), p, n);
    g->n++;
    return S_OK;
}
static HRESULT WINAPI gr_shutdown(IMFSampleGrabberSinkCallback *i) { (void)i; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl gr_vtbl = { gr_qi, gr_ref, gr_ref, gr_start, gr_state, gr_state, gr_state, gr_rate, gr_clock, gr_sample, gr_shutdown };

static void test_convert(void)
{
    static const UINT W[] = { 2, 34, 62 };
    for (int i = 0; i < 5; i++) for (int k = 0; k < 3; k++) for (int neg = 0; neg < 2; neg++) for (int twod = 0; twod < 2; twod++) {
        const GUID *sub = FMT[i].sub, *to = i == 4 ? &MFVideoFormat_RGB24 : &MFVideoFormat_RGB32;
        UINT w = W[k], h = 6;
        LONG pitch = (LONG)(w * (FMT[i].bpp ? FMT[i].bpp : 1));
        if (neg && !FMT[i].bpp) continue;
        if (neg) pitch = -pitch;
        memset(out_a, 1, sizeof out_a);
        memset(out_b, 2, sizeof out_b);
        for (int guarded = 0; guarded < 2; guarded++) {
            Grab g = { { &gr_vtbl }, (DWORD)guarded, 0 };
            IMFMediaType *in = vtype(sub, w, h, pitch, NULL), *out = vtype(to, w, h, 0, NULL);
            IMFActivate *act = NULL;
            IMFMediaSink *sink = NULL;
            IMFSinkWriter *wr = NULL;
            HRESULT hr = MFCreateSampleGrabberSinkActivate(out, &g.iface, &act);
            if (hr == S_OK) IMFActivate_SetUINT32(act, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, TRUE);
            if (hr == S_OK) hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink);
            if (hr == S_OK) hr = MFCreateSinkWriterFromMediaSink(sink, NULL, &wr);
            if (hr == S_OK) hr = IMFSinkWriter_SetInputMediaType(wr, 0, in, NULL);
            if (hr == S_OK) hr = IMFSinkWriter_BeginWriting(wr);
            CHECK(hr == S_OK, "%s %ux%u writer: %#lx", FMT[i].name, w, h, hr);
            if (hr == S_OK) {
                IMFSample *s = sample_of(frame(frame_size(sub, w, h), guarded, twod ? pitch : 0, h), 0);
                CHECK(IMFSinkWriter_WriteSample(wr, 0, s) == S_OK, "WriteSample");
                IMFSample_Release(s);
                CHECK(IMFSinkWriter_Finalize(wr) == S_OK && g.n == 1, "%s %ux%u: %d samples", FMT[i].name, w, h, g.n);
            }
            if (wr) IMFSinkWriter_Release(wr);
            if (sink) { IMFMediaSink_Shutdown(sink); IMFMediaSink_Release(sink); }
            if (act) IMFActivate_Release(act);
            IMFMediaType_Release(in);
            IMFMediaType_Release(out);
        }
        CHECK(!memcmp(out_a, out_b, w * h * (i == 4 ? 3 : 4)), "%s %ux%u pitch %ld 2d %d: pixels differ", FMT[i].name, w, h, pitch, twod);
    }
}

static HRESULT write_mp4(const WCHAR *path, int fmt, UINT w, UINT h, UINT ow, UINT oh, BOOL guarded, BOOL solid, int frames)
{
    const GUID *sub = FMT[fmt].sub;
    IMFSinkWriter *wr = NULL;
    DWORD id = 0;
    IMFMediaType *in = vtype(sub, w, h, 0, NULL), *out = vtype(&MFVideoFormat_H264, ow, oh, 0, NULL);
    IMFMediaType_SetUINT32(out, &MF_MT_AVG_BITRATE, 2000000);
    HRESULT hr = MFCreateSinkWriterFromURL(path, NULL, NULL, &wr);
    if (hr == S_OK) hr = IMFSinkWriter_AddStream(wr, out, &id);
    if (hr == S_OK) hr = IMFSinkWriter_SetInputMediaType(wr, id, in, NULL);
    if (hr == S_OK) hr = IMFSinkWriter_BeginWriting(wr);
    for (int i = 0; hr == S_OK && i < frames; i++) {
        Frame *f = guarded == 2 ? bad_frame(frame_size(sub, w, h), 0, h) : frame(frame_size(sub, w, h), guarded, 0, h);
        if (solid) for (DWORD k = 0; k < f->len; k += 4) { f->p[k] = 200; f->p[k + 1] = 40; f->p[k + 2] = 90; f->p[k + 3] = 255; }
        IMFSample *s = sample_of(f, i);
        hr = IMFSinkWriter_WriteSample(wr, id, s);
        IMFSample_Release(s);
    }
    if (hr == S_OK) hr = IMFSinkWriter_Finalize(wr);
    if (wr) IMFSinkWriter_Release(wr);
    IMFMediaType_Release(in);
    IMFMediaType_Release(out);
    return hr;
}
static DWORD slurp(const WCHAR *path, BYTE *buf, DWORD cap)
{
    DWORD n = 0;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    ReadFile(f, buf, cap, &n, NULL);
    CloseHandle(f);
    return n;
}
static void test_bad_writer(void)   /* read on the writer's own thread */
{
    WCHAR dir[MAX_PATH], path[MAX_PATH + 32];
    GetTempPathW(MAX_PATH, dir);
    wsprintfW(path, L"%lsovr1440_%lu.mp4", dir, GetCurrentProcessId());
    HRESULT bad = write_mp4(path, 0, 64, 48, 64, 48, 2, FALSE, 1), good = write_mp4(path, 0, 64, 48, 64, 48, FALSE, FALSE, 3);
    CHECK(bad == E_INVALIDARG && good == S_OK, "unreadable %#lx, good %#lx", bad, good);
    DeleteFileW(path);
}
static void test_encode(void)
{
    WCHAR dir[MAX_PATH], path[2][MAX_PATH + 32];
    GetTempPathW(MAX_PATH, dir);
    for (int g = 0; g < 2; g++) wsprintfW(path[g], L"%lsovr1440_%lu_%d.mp4", dir, GetCurrentProcessId(), g);
    for (int i = 0; i < 5; i++) for (int size = 0; size < 2; size++) {   /* 1: the encoder's own size (I420: no conversion) */
        UINT w = size ? 64 : 62, h = size ? 48 : 34;
        HRESULT a = write_mp4(path[0], i, w, h, 64, 48, FALSE, FALSE, 3), b = write_mp4(path[1], i, w, h, 64, 48, TRUE, FALSE, 3);
        CHECK(a == S_OK && b == S_OK, "%s %ux%u: %#lx, %#lx at the guard page", FMT[i].name, w, h, a, b);
        DWORD na = slurp(path[0], out_a, sizeof out_a), nb = slurp(path[1], out_b, sizeof out_b);
        CHECK(na > 1000 && na == nb && !memcmp(out_a, out_b, na), "%s %ux%u: the files differ (%lu, %lu bytes)", FMT[i].name, w, h, na, nb);
    }
    DeleteFileW(path[0]);
    DeleteFileW(path[1]);
}

/* ------------------------------------------------------------------ 8-bit planes: nothing outside the rectangle or the row */
static void test_aperture(void)
{
    static const GUID *const SUB[] = { &MFVideoFormat_NV12, &MFVideoFormat_I420 };
    for (int i = 0; i < 2; i++) for (int k = 0; k < 2; k++) {
        const UINT w = 128, h = 64, x = 10, y = 8, cx = k ? 118 : 42, cy = 32;   /* k: up to the right edge */
        MFVideoArea area = { { 0, (short)x }, { 0, (short)y }, { (LONG)cx, (LONG)cy } };
        DWORD n, bad = 0, set = 0;
        HRESULT hr = vp(vtype(&MFVideoFormat_RGB32, 64, 48, 256, NULL), vtype(SUB[i], w, h, 0, &area), frame(64 * 48 * 4, FALSE, 0, 48), out_a, sizeof out_a, &n);
        CHECK(hr == S_OK && n == w * h * 3 / 2, "aperture: %#lx, %lu bytes", hr, n);
        if (hr != S_OK || n != w * h * 3 / 2) continue;
        for (UINT r = 0; r < h; r++) for (UINT c = 0; c < w; c++)
            if (r >= y && r < y + cy && c >= x && c < x + cx) set += out_a[r * w + c] != 0; else bad += out_a[r * w + c] != 0;
        for (UINT r = 0; r < h / 2; r++) for (UINT c = 0; c < w; c++) {
            UINT cc = i ? c % (w / 2) : c / 2, rr = i ? r * 2 + c / (w / 2) : r;   /* I420: two chroma rows per line */
            if (i) rr = (r * 2 + c / (w / 2)) % (h / 2);
            if (rr >= y / 2 && rr < (y + cy) / 2 && cc >= x / 2 && cc < (x + cx) / 2) set += out_a[w * h + r * w + c] != 0;
            else bad += out_a[w * h + r * w + c] != 0;
        }
        CHECK(!bad && set > cx * cy, "%s aperture %u+%u: %lu bytes outside written, %lu inside", i ? "I420" : "NV12", x, cx, bad, set);
    }
}
/* A plane of one colour equals its last pixel (written last), but for 1: FFmpeg rounds the last two rows differently
 * from its SIMD ones. A byte spilled from another plane is off by 50 and more in the colours used here. */
static void check_plane(const char *name, UINT w, UINT h, const BYTE *p, UINT step, DWORD n)
{
    DWORD bad = 0;
    for (DWORD i = 0; i < n; i++) bad += abs(p[i] - p[n - step + i % step]) > 1;
    CHECK(!bad, "%s %ux%u: %lu wrong bytes in a plane of one colour", name, w, h, bad);
}
static void test_narrow(void)
{
    static const UINT W[] = { 2, 4, 6, 8, 12, 14, 20, 128 };
    for (int i = 0; i < 3; i++) for (int k = 0; k < 8; k++) {
        const GUID *sub = i == 2 ? &SUB_YVU9 : FMT[i].sub;
        const char *name = i == 2 ? "YVU9" : FMT[i].name;
        UINT w = W[k], h = 16;
        DWORD n, c = i == 2 ? w / 4 * (h / 4) : w / 2 * (h / 2);
        if (i == 2 && (w & 3)) continue;
        Frame *f = frame(w * h * 4, FALSE, 0, h);
        for (DWORD q = 0; q < f->len; q += 4) { f->p[q] = 200; f->p[q + 1] = 40; f->p[q + 2] = 90; f->p[q + 3] = 255; }
        HRESULT hr = vp(vtype(&MFVideoFormat_RGB32, w, h, (LONG)w * 4, NULL), vtype(sub, w, h, 0, NULL), f, out_a, sizeof out_a, &n);
        CHECK(hr == S_OK && n == frame_size(sub, w, h), "%s %ux%u: %#lx, %lu bytes", name, w, h, hr, n);
        if (hr != S_OK || n != frame_size(sub, w, h)) continue;
        check_plane(name, w, h, out_a, 1, w * h);
        if (!i) check_plane(name, w, h, out_a + w * h, 2, c * 2);
        else { check_plane(name, w, h, out_a + w * h, 1, c); check_plane(name, w, h, out_a + w * h + c, 1, c); }
    }
}
static void test_yvu9(void)   /* FFmpeg doubles whole chroma bytes: one too many when the width is 1 or 2 more than a multiple of 4 */
{
    static const UINT W[] = { 64, 65, 66, 67, 68, 129, 130 };
    vp_clsid = &T_CLSID_ColorConvert;   /* the video processor does not take YVU9 */
    for (int k = 0; k < 7; k++) {
        UINT w = W[k], h = 16, cw = (w + 1) / 2;
        DWORD n, c4 = (w + 3) / 4 * (h / 4), want = w * h + cw * (h / 2) * 2;
        Frame *f = frame(w * h + c4 * 2, FALSE, 0, h);
        /* chroma changes along the row only, so that a byte written past a row differs from the one it replaces */
        memset(f->p, 80, w * h);
        for (DWORD q = 0; q < c4 * 2; q++) f->p[w * h + q] = (BYTE)(q < c4 ? 30 + q % ((w + 3) / 4) * 3 : 230 - q % ((w + 3) / 4) * 3);
        HRESULT hr = vp(vtype(&SUB_YVU9, w, h, 0, NULL), vtype(&MFVideoFormat_I420, w, h, 0, NULL), f, out_a, sizeof out_a, &n);
        CHECK(hr == S_OK && n == want, "YVU9 %ux%u: %#lx, %lu bytes, want %lu", w, h, hr, n, want);
        if (hr != S_OK || n != want) continue;
        check_plane("Y", w, h, out_a, 1, w * h);
        check_plane("U", w, h, out_a + w * h, cw, cw * (h / 2));   /* every row equals the last one */
        check_plane("V", w, h, out_a + w * h + cw * (h / 2), cw, cw * (h / 2));
        CHECK(abs(out_a[w * h] - out_a[w * h + cw - 1]) > 40, "YVU9 %ux%u: no chroma", w, h);
    }
}
static void test_rgb8(void)
{
    /* RGB8 is a grey plane: bottom-up, a row spills into the one above */
    for (int k = 0; k < 2; k++) {
        UINT w = k ? 72 : 20, h = 16;
        DWORD na, nb, bad = 0;
        HRESULT a = vp(vtype(&MFVideoFormat_RGB32, w, h, (LONG)w * 4, NULL), vtype(&SUB_RGB8, w, h, (LONG)w, NULL), frame(w * h * 4, FALSE, 0, h), out_a, sizeof out_a, &na);
        HRESULT b = vp(vtype(&MFVideoFormat_RGB32, w, h, (LONG)w * 4, NULL), vtype(&SUB_RGB8, w, h, 0, NULL), frame(w * h * 4, FALSE, 0, h), out_b, sizeof out_b, &nb);
        CHECK(a == S_OK && b == S_OK && na == w * h && nb == na, "RGB8 %ux%u: %#lx %#lx, %lu %lu bytes", w, h, a, b, na, nb);
        if (a != S_OK || b != S_OK || na != w * h || nb != na) continue;
        BOOL flipped = memcmp(out_a, out_b, w) != 0;
        for (UINT y = 0; y < h; y++) bad += memcmp(out_a + y * w, out_b + (flipped ? h - 1 - y : y) * w, w) != 0;
        CHECK(flipped && !bad, "RGB8 %ux%u: %lu rows differ between top-down and bottom-up", w, h, bad);
    }
}

/* ------------------------------------------------------------------ DirectShow MPEG decoders */
static HRESULT mpeg_frame(const GUID *sub, DWORD fourcc, UINT bits, UINT w, UINT h, DWORD size, MiniSink **sink)
{
    VIDEOINFOHEADER iv = { 0 }, ov = { 0 };
    AM_MEDIA_TYPE it = { 0 }, ot = { 0 };
    iv.bmiHeader.biSize = ov.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    iv.bmiHeader.biWidth = 32; iv.bmiHeader.biHeight = 24; iv.bmiHeader.biPlanes = ov.bmiHeader.biPlanes = 1;
    ov.bmiHeader.biWidth = (LONG)w; ov.bmiHeader.biHeight = (LONG)h; ov.bmiHeader.biBitCount = (WORD)bits;
    ov.bmiHeader.biCompression = fourcc; ov.bmiHeader.biSizeImage = size;
    it.majortype = ot.majortype = MEDIATYPE_Video;
    it.subtype = T_SUB_MPEG1Payload; it.formattype = T_FORMAT_MPEGVideo; it.cbFormat = sizeof iv; it.pbFormat = (BYTE *)&iv;
    ot.subtype = *sub; ot.bFixedSizeSamples = TRUE; ot.lSampleSize = size;
    ot.formattype = FORMAT_VideoInfo; ot.cbFormat = sizeof ov; ot.pbFormat = (BYTE *)&ov;
    *sink = NULL;
    return run_filter_one_sample(&T_CLSID_CMpegVideoCodec, L"In", L"Out", &it, &ot, k_m1v_data, sizeof k_m1v_data, 1, sink, 0);
}
static void test_bottomup(void)
{
    static const UINT W[] = { 6, 33, 70, 129 };
    for (int k = 0; k < 4; k++) {
        UINT w = W[k], h = 24, stride = (w + 3) & ~3u, bad = 0;
        MiniSink *s;
        HRESULT hr = mpeg_frame(&MEDIASUBTYPE_RGB8, 0, 8, w, h, stride * h, &s);
        CHECK(hr == S_OK && s && s->got_len == (LONG)(stride * h), "RGB8 %ux%u: %#lx", w, h, hr);
        if (hr != S_OK || !s || s->got_len != (LONG)(stride * h)) continue;
        for (UINT y = 0; y < h; y++) for (UINT x = 0; x < stride; x++) bad += s->buf[y * stride + x] != (x < w ? s->buf[0] : 0);
        CHECK(s->buf[0] && !bad, "RGB8 %ux%u: %u bytes wrong (grey %u)", w, h, bad, s->buf[0]);
        IPin_Release(&s->IPin_iface);
    }
}
static void test_y41p(void)   /* 8 pixels in 12 bytes, from a 4:1:1 image; YV12 output is refused, as on Windows 11 */
{
    static const UINT W[] = { 8, 16, 24, 72 };
    for (int k = 0; k < 4; k++) {
        UINT w = W[k], h = 24;
        MiniSink *s;
        HRESULT hr = mpeg_frame(&MEDIASUBTYPE_Y41P, MAKEFOURCC('Y', '4', '1', 'P'), 12, w, h, w / 8 * 12 * h, &s);
        CHECK(hr == S_OK && s && s->got_len == (LONG)(w / 8 * 12 * h), "Y41P %ux%u: %#lx", w, h, hr);
        if (hr == S_OK && s && s->got_len == (LONG)(w / 8 * 12 * h)) check_plane("Y41P", w, h, s->buf, 12, w / 8 * 12 * h);
        if (s) IPin_Release(&s->IPin_iface);
    }
}
/* a sample whose data lies on a page that is not readable (all but its first page) */
static void test_bad_sample(BOOL video)
{
    VIDEOINFOHEADER iv = { 0 }, ov = { 0 };
    MPEG1WAVEFORMAT iw = { { WAVE_FORMAT_MPEG, 1, 44100, 8000, 1, 0, 22 }, ACM_MPEG_LAYER2, 64000, 0, 0, 0, 0, 0 };
    WAVEFORMATEX ow = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
    AM_MEDIA_TYPE it = { 0 }, ot = { 0 };
    IBaseFilter *f = NULL;
    IPin *in = NULL, *out = NULL;
    IMemInputPin *mem = NULL;
    IMemAllocator *al = NULL;
    IMediaSample *s = NULL;
    ALLOCATOR_PROPERTIES req = { 1, 65536, 1, 0 }, act;
    BYTE *p = NULL;
    DWORD old;
    if (video) {
        iv.bmiHeader.biSize = ov.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        iv.bmiHeader.biWidth = ov.bmiHeader.biWidth = 32; iv.bmiHeader.biHeight = ov.bmiHeader.biHeight = 24;
        iv.bmiHeader.biPlanes = ov.bmiHeader.biPlanes = 1; ov.bmiHeader.biBitCount = 32; ov.bmiHeader.biSizeImage = 32 * 24 * 4;
        it.majortype = ot.majortype = MEDIATYPE_Video;
        it.subtype = T_SUB_MPEG1Payload; it.formattype = T_FORMAT_MPEGVideo; it.cbFormat = sizeof iv; it.pbFormat = (BYTE *)&iv;
        ot.subtype = MEDIASUBTYPE_RGB32; ot.formattype = FORMAT_VideoInfo; ot.cbFormat = sizeof ov; ot.pbFormat = (BYTE *)&ov;
        ot.lSampleSize = 32 * 24 * 4;
    } else {
        it.majortype = ot.majortype = MEDIATYPE_Audio;
        it.subtype = T_SUB_MPEG1AudioPayload; it.formattype = ot.formattype = FORMAT_WaveFormatEx; it.cbFormat = sizeof iw; it.pbFormat = (BYTE *)&iw;
        ot.subtype = MEDIASUBTYPE_PCM; ot.cbFormat = sizeof ow; ot.pbFormat = (BYTE *)&ow; ot.lSampleSize = 2;
    }
    HRESULT hr = CoCreateInstance(video ? &T_CLSID_CMpegVideoCodec : &T_CLSID_CMpegAudioCodec, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
    if (hr == S_OK) hr = IBaseFilter_FindPin(f, L"In", &in);
    if (hr == S_OK) hr = IBaseFilter_FindPin(f, L"Out", &out);
    if (hr == S_OK) hr = IPin_ReceiveConnection(in, &create_mini_src()->IPin_iface, &it);
    if (hr == S_OK) hr = IPin_Connect(out, &create_mini_sink(1 << 20)->IPin_iface, &ot);
    if (hr == S_OK) hr = IPin_QueryInterface(in, &IID_IMemInputPin, (void **)&mem);
    if (hr == S_OK) hr = CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&al);
    if (hr == S_OK) hr = IMemAllocator_SetProperties(al, &req, &act);
    if (hr == S_OK) hr = IMemInputPin_NotifyAllocator(mem, al, FALSE);
    if (hr == S_OK) hr = IMemAllocator_Commit(al);
    if (hr == S_OK) hr = IBaseFilter_Run(f, 0);
    if (hr == S_OK || hr == S_FALSE) hr = IMemAllocator_GetBuffer(al, &s, NULL, NULL, 0);
    CHECK(hr == S_OK && s, "MPEG decoder setup: %#lx", hr);
    if (hr != S_OK || !s) return;
    IMediaSample_GetPointer(s, &p);
    memset(p, 0, 65536);
    IMediaSample_SetActualDataLength(s, 65536);
    CHECK(VirtualProtect((void *)(((ULONG_PTR)p + 8191) & ~(ULONG_PTR)4095), 32768, PAGE_NOACCESS, &old), "VirtualProtect");
    HRESULT rhr = IMemInputPin_Receive(mem, s);
    CHECK(rhr == E_POINTER, "unreadable sample expected E_POINTER got %#lx", (unsigned long)rhr);
}

/* ------------------------------------------------------------------ media engine */
typedef struct { IMFMediaEngineNotify iface; HANDLE ready; LONG ref; DWORD raise; IMFMediaEngine *ask; } Note;   /* ask: Release asks this engine from another thread; raise: the thread whose events raise an access violation */
static HRESULT WINAPI no_qi(IMFMediaEngineNotify *i, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFMediaEngineNotify)) { IMFMediaEngineNotify_AddRef(i); *out = i; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI no_addref(IMFMediaEngineNotify *i) { return InterlockedIncrement(&((Note *)i)->ref); }
static DWORD WINAPI ask_thread(void *e) { IMFMediaEngine_GetCurrentTime((IMFMediaEngine *)e); return 0; }
static ULONG WINAPI no_release(IMFMediaEngineNotify *i)   /* static storage */
{
    IMFMediaEngine *ask = ((Note *)i)->ask;
    if (ask) {
        HANDLE t = CreateThread(NULL, 0, ask_thread, ask, 0, NULL);
        CHECK(WaitForSingleObject(t, 3000) == WAIT_OBJECT_0, "the callback is released with a lock of the engine held");
        CloseHandle(t);
    }
    return InterlockedDecrement(&((Note *)i)->ref);
}
static HRESULT WINAPI no_event(IMFMediaEngineNotify *i, DWORD ev, DWORD_PTR a, DWORD b)
{
    (void)a; (void)b;
    if (((Note *)i)->raise == GetCurrentThreadId()) *(volatile BYTE *)8 = 0;
    if (ev == MF_MEDIA_ENGINE_EVENT_FIRSTFRAMEREADY) SetEvent(((Note *)i)->ready);
    return S_OK;
}
static IMFMediaEngineNotifyVtbl no_vtbl = { no_qi, no_addref, no_release, no_event };
static Note note = { { &no_vtbl }, NULL, 1, 0, NULL };

/* an engine that shows a one-colour 64x48 video */
static IMFMediaEngine *engine(IMFDXGIDeviceManager *mgr)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH + 32];
    IMFMediaEngineClassFactory *fac = NULL;
    IMFAttributes *a = NULL;
    IMFMediaEngine *e = NULL;
    GetTempPathW(MAX_PATH, dir);
    wsprintfW(path, L"%lsovr1440_%lu.mp4", dir, GetCurrentProcessId());
    HRESULT hr = write_mp4(path, 4, 64, 48, 64, 48, FALSE, TRUE, 10);
    CHECK(hr == S_OK, "fixture: %#lx", hr);
    note.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactory, (void **)&fac);
    if (hr == S_OK) hr = MFCreateAttributes(&a, 3);
    if (hr == S_OK) {
        IMFAttributes_SetUnknown(a, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&note.iface);
        IMFAttributes_SetUINT32(a, &MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM);
        if (mgr) IMFAttributes_SetUnknown(a, &MF_MEDIA_ENGINE_DXGI_MANAGER, (IUnknown *)mgr);
        hr = IMFMediaEngineClassFactory_CreateInstance(fac, 0, a, &e);
    }
    if (a) IMFAttributes_Release(a);
    if (hr == S_OK) { BSTR u = SysAllocString(path); hr = IMFMediaEngine_SetSource(e, u); SysFreeString(u); }
    CHECK(hr == S_OK && WaitForSingleObject(note.ready, 10000) == WAIT_OBJECT_0, "media engine: %#lx", hr);
    DeleteFileW(path);
    return hr == S_OK ? e : NULL;
}
static void bad_rects(IMFMediaEngine *e, IUnknown *surface, const char *what)
{
    static const MFVideoNormalizedRect src = { 0, 0, 1, 1 };
    static const MFARGB border = { 0, 0, 255, 255 };
    static const RECT dst = { 4, 4, 60, 44 };
    BYTE *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(IMFMediaEngine_TransferVideoFrame(e, surface, &src, &dst, &border) == S_OK, "%s: good rectangles", what);
    CHECK(RAISES_AV(IMFMediaEngine_TransferVideoFrame(e, surface, (MFVideoNormalizedRect *)bad, &dst, &border)), "%s: unreadable source", what);
    CHECK(RAISES_AV(IMFMediaEngine_TransferVideoFrame(e, surface, &src, (RECT *)bad, &border)), "%s: unreadable destination", what);
    CHECK(RAISES_AV(IMFMediaEngine_TransferVideoFrame(e, surface, &src, &dst, (MFARGB *)bad)), "%s: unreadable border", what);
    CHECK(IMFMediaEngine_TransferVideoFrame(e, surface, &src, &dst, &border) == S_OK, "%s: after the exceptions", what);
}
/* recorded on Windows 11 (26100, x64 and x86, audio only and frame server, with and without a source): the engine holds two
 * references to the callback, none when Shutdown has returned; a second Shutdown is MF_E_SHUTDOWN */
static void test_callback(void)
{
    for (int i = 0; i < 4; i++) {
        IMFMediaEngineClassFactory *fac = NULL;
        IMFMediaEngine *e = NULL;
        IMFAttributes *a = NULL;
        LONG made;
        note.ref = 1;
        if (i == 3) e = engine(NULL);   /* with a source, and an event that raised an exception in our own call */
        else {
            CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactory, (void **)&fac);
            MFCreateAttributes(&a, 2);
            IMFAttributes_SetUnknown(a, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&note.iface);
            if (i) IMFAttributes_SetUINT32(a, &MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM);
            if (fac) IMFMediaEngineClassFactory_CreateInstance(fac, i ? 0 : MF_MEDIA_ENGINE_AUDIOONLY, a, &e);
            IMFAttributes_Release(a);
            if (fac) IMFMediaEngineClassFactory_Release(fac);
        }
        CHECK(e != NULL, "engine %d", i);
        if (!e) return;
        made = note.ref;
        CHECK(made == 3, "engine %d: %ld references to the callback", i, made);
        if (i == 2) {
            BSTR u = SysAllocString(L"C:\\no\\such\\file.wav");
            CHECK(IMFMediaEngine_SetSource(e, u) == S_OK, "missing source");
            SysFreeString(u);
        }
        if (i == 3) {
            note.raise = GetCurrentThreadId();
            CHECK(RAISES_AV(IMFMediaEngine_SetCurrentTime(e, 0.1)), "seeking: no access violation");
            note.raise = 0;
        }
        note.ask = e;
        HRESULT hr = IMFMediaEngine_Shutdown(e);
        note.ask = NULL;
        CHECK(hr == S_OK && note.ref == 1, "engine %d: %ld references to the callback after Shutdown", i, note.ref);
        CHECK(IMFMediaEngine_Shutdown(e) == MF_E_SHUTDOWN && note.ref == 1, "engine %d: second Shutdown, %ld references", i, note.ref);
        IMFMediaEngine_Release(e);
        CHECK(note.ref == 1, "engine %d: %ld references to the callback after Release", i, note.ref);
    }
}
static void test_rects(void)
{
    IWICImagingFactory *wic = NULL;
    IWICBitmap *bmp = NULL;
    IMFMediaEngine *e = engine(NULL);
    if (!e) return;
    CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic);
    if (wic) IWICImagingFactory_CreateBitmap(wic, 64, 48, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp);
    CHECK(bmp != NULL, "WIC bitmap");
    if (bmp) bad_rects(e, (IUnknown *)bmp, "WIC bitmap");
    IMFMediaEngine_Shutdown(e);
}
static void test_texture(void)
{
    ID3D11Device *dev = NULL;
    ID3D11DeviceContext *ctx = NULL;
    IMFDXGIDeviceManager *mgr = NULL;
    IMFMediaEngine *e;
    UINT token = 0;
    HMODULE m = LoadLibraryA("d3d11.dll");
    PFN_D3D11_CREATE_DEVICE create = m ? (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(m, "D3D11CreateDevice") : NULL;
    if (!create || create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx) != S_OK) {
        printf("  texture: no D3D11 device, not run\n");
        return;
    }
    CHECK(MFCreateDXGIDeviceManager(&token, &mgr) == S_OK && IMFDXGIDeviceManager_ResetDevice(mgr, (IUnknown *)dev, token) == S_OK, "device manager");
    if (!(e = engine(mgr))) return;
    for (int i = 0; i < 4; i++) {
        static const UINT W[] = { 4, 2, 64, 64 };
        D3D11_TEXTURE2D_DESC d = { W[i], 48, 1, 1, i < 3 ? DXGI_FORMAT_NV12 : DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, i < 3 ? 0 : D3D11_BIND_RENDER_TARGET, 0, 0 };
        ID3D11Texture2D *t = NULL, *st = NULL;
        D3D11_MAPPED_SUBRESOURCE map;
        CHECK(ID3D11Device_CreateTexture2D(dev, &d, NULL, &t) == S_OK, "texture %d", i);
        if (!t) continue;
        if (i > 1) { bad_rects(e, (IUnknown *)t, i < 3 ? "NV12 texture" : "BGRA texture"); ID3D11Texture2D_Release(t); continue; }
        /* a narrow NV12 texture, scaled up from the one-colour video */
        MFVideoNormalizedRect src = { 0.5f, 0, 0.5f + d.Width / 128.f, 0.5f };
        CHECK(IMFMediaEngine_TransferVideoFrame(e, (IUnknown *)t, &src, NULL, NULL) == S_OK, "NV12 %ux48", d.Width);
        d.Usage = D3D11_USAGE_STAGING; d.BindFlags = 0; d.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        CHECK(ID3D11Device_CreateTexture2D(dev, &d, NULL, &st) == S_OK, "staging texture");
        if (st) {
            ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)st, (ID3D11Resource *)t);
            if (ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)st, 0, D3D11_MAP_READ, 0, &map) == S_OK) {
                const BYTE *p = map.pData;
                int far_off = 0;   /* lossy video: near the first pixel, while a spilled luma byte is far from the chroma */
                for (UINT y = 0; y < 72; y++) for (UINT x = 0; x < d.Width; x++)
                    far_off += abs(p[y * map.RowPitch + x] - p[(y < 48 ? 0 : 48) * map.RowPitch + (y < 48 ? 0 : x & 1)]) > 12;
                CHECK(!far_off && abs(p[0] - p[48 * map.RowPitch]) > 24, "NV12 %ux48: %d bytes off, Y %u U %u V %u", d.Width, far_off, p[0], p[48 * map.RowPitch], p[48 * map.RowPitch + 1]);
                ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)st, 0);
            } else CHECK(0, "Map");
            ID3D11Texture2D_Release(st);
        }
        ID3D11Texture2D_Release(t);
    }
    IMFMediaEngine_Shutdown(e);
}

int main(int argc, char **argv)
{
    static const char *const CASES[] = { "vp1d", "vp2d", "convert", "encode", "aperture", "narrow", "rgb8", "yvu9", "bottomup", "y41p", "badvideo", "badaudio", "bad-nv12", "bad-nv12-2d", "bad-y41p", "bad-h264", "bad-pcm", "bad-mp3", "bad-wma", "bad-writer", "fault-nv12", "fault-nv12-2d", "fault-pcm", "fault-manager", "fault-type", "fault-surface", "callback", "rects", "texture" };
    if (argc > 1) {
        const char *c = argv[1];
        CoInitializeEx(NULL, COINIT_MULTITHREADED);
        MFStartup(MF_VERSION, MFSTARTUP_FULL);
        AddVectoredExceptionHandler(1, av_veh);
        if (!strcmp(c, "vp1d") || !strcmp(c, "vp2d")) test_vp(c[2] == '2');
        else if (!strcmp(c, "convert")) test_convert();
        else if (!strcmp(c, "encode")) test_encode();
        else if (!strcmp(c, "aperture")) test_aperture();
        else if (!strcmp(c, "narrow")) test_narrow();
        else if (!strcmp(c, "rgb8")) test_rgb8();
        else if (!strcmp(c, "yvu9")) test_yvu9();
        else if (!strcmp(c, "bottomup")) test_bottomup();
        else if (!strcmp(c, "y41p")) test_y41p();
        else if (!strcmp(c, "badvideo") || !strcmp(c, "badaudio")) test_bad_sample(c[3] == 'v');
        else if (!strcmp(c, "fault-manager")) test_fault_manager();
        else if (!strcmp(c, "fault-type")) test_fault_type();
        else if (!strcmp(c, "fault-surface")) test_fault_surface();
        else if (!strncmp(c, "fault-", 6)) test_fault(c + 6);
        else if (!strcmp(c, "bad-writer")) test_bad_writer();
        else if (!strncmp(c, "bad-", 4)) test_badbuffer(c + 4);
        else if (!strcmp(c, "callback")) test_callback();
        else if (!strcmp(c, "rects")) test_rects();
        else if (!strcmp(c, "texture")) test_texture();
        else return 99;
        fflush(NULL);
        TerminateProcess(GetCurrentProcess(), g_fails ? 1 : 42);   /* objects left behind by an exception are not torn down */
    }
    for (unsigned i = 0; i < sizeof CASES / sizeof *CASES; i++) {
        char exe[MAX_PATH], cmd[MAX_PATH + 32];
        STARTUPINFOA si = { .cb = sizeof si };
        PROCESS_INFORMATION pi;
        DWORD code = 0;
        GetModuleFileNameA(NULL, exe, sizeof exe);
        snprintf(cmd, sizeof cmd, "\"%s\" %s", exe, CASES[i]);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CHECK(0, "CreateProcess"); break; }
        if (WaitForSingleObject(pi.hProcess, 30000) != WAIT_OBJECT_0) { TerminateProcess(pi.hProcess, 98); WaitForSingleObject(pi.hProcess, 5000); }
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        printf("  %-13s %s (exit code %#lx)\n", CASES[i], code == 42 ? "ok" : "FAILED", code);
        fflush(stdout);
        if (code != 42) g_fails++;
    }
    if (g_fails) return 1;
    printf("TEST_MEDIA_OVERREAD_1440 OK\n");
    return 0;
}
