/*
 * Hunt-15 P2A Media Foundation regression tests:
 *   H15C-1  [P0]: ArchiveMediaSink::ensure_muxer_unlocked vs AddStreamSink/RemoveStreamSink
 *   H15C-3  [P1]: Mid-stream audio channel/rate switch in CMP3DecMediaObject & SourceReader (SwrContext reinit)
 *   H15C-8  [P1]: SourceReader::to_texture DXGI LockDevice & Transform::wrap_d3d11_sample SEH unwind
 *   H15C-10 [P1]: MF OOM / factory / descriptor / MFT media-type paths
 *   H15C-17 [P2]: Transform::ProcessOutput & DmoTearOff::ProcessOutput unprobed output buffer + SEH unwind
 *   H15C-18 [P2]: MFMediaEngine SetCurrentTime(NaN/+Inf/-Inf/1e20) & Shutdown() SEH SELF_REFS unwind
 *   H15C-19 [P2]: MFPlay OnMediaPlayerEvent SEH & MediaSource::worker ExitThread/SEH unwind
 *   H15C-22 [P3]: BufferWrapper::Lock out-pointer probes + mfav 4:2:2 / packed crop stride
 *   H15C-23 [P3]: ArchiveMediaSink / Sink::Shutdown / SinkWriter SEH COM & FFmpeg cleanup
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <mfmediaengine.h>
#include <mfplay.h>
#include <mferror.h>
#include <d3d11.h>
#include <math.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp SEH unwind helper ---- */
#define TEST_SEH_CODE 0xE015C001u

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile LONG g_seh_caught = 0;
static volatile LONG g_av_caught = 0;
static volatile int g_catch_av = 0;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == TEST_SEH_CODE) {
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    if (g_catch_av && code == EXCEPTION_ACCESS_VIOLATION) {
        InterlockedIncrement(&g_av_caught);
        longjmp(g_seh_jmp, 2);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Shared GUIDs not always in older MinGW headers ---- */
static const GUID L_CLSID_CMP3DecMediaObject =
    { 0xbbeea841, 0x0a63, 0x4f52, { 0xa7, 0xab, 0xa9, 0xb3, 0xa8, 0x4e, 0xd3, 0x8a } };
static const GUID L_CLSID_CResamplerMediaObject =
    { 0xf447b69e, 0x1884, 0x4a7e, { 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3 } };
static const GUID L_CLSID_CColorConvertDMO =
    { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };
static const GUID L_CLSID_VideoProcessorMFT =
    { 0x88753b26, 0x5b24, 0x49bd, { 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82 } };
static const GUID L_IID_IMediaObject =
    { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const GUID L_IID_IMediaBuffer =
    { 0x59eff8b9, 0x938c, 0x4a26, { 0x82, 0xf2, 0x95, 0xcb, 0x84, 0xcd, 0xc8, 0x37 } };
static const GUID L_IID_IMFDXGIDeviceManager =
    { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97, 0xa9, 0x49, 0x46, 0x92, 0x01, 0x4f, 0x07 } };
static const GUID L_IID_ID3D11Device =
    { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };

/* ---- Helper: make PCM / AAC / Video media types ---- */
static IMFMediaType *make_aac_mt(void)
{
    IMFMediaType *mt = NULL;
    static const BYTE heaac[14] = { 0,0,0,0,0,0,0,0,0,0,0,0, 0x12, 0x10 }; /* 44100 Hz 2ch LC-AAC */
    if (FAILED(MFCreateMediaType(&mt))) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_AAC);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);
    IMFMediaType_SetBlob(mt, &MF_MT_USER_DATA, heaac, sizeof(heaac));
    return mt;
}

static IMFMediaType *make_pcm_mt(UINT32 rate, UINT32 ch, UINT32 bits)
{
    IMFMediaType *mt = NULL;
    UINT32 ba = ch * (bits / 8);
    if (FAILED(MFCreateMediaType(&mt))) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, rate);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, ch);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, bits);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, ba);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, rate * ba);
    IMFMediaType_SetUINT32(mt, &MF_MT_ALL_SAMPLES_INDEPENDENT, 1);
    return mt;
}

static IMFMediaType *make_video_mt(const GUID *sub, UINT32 w, UINT32 h)
{
    IMFMediaType *mt = NULL;
    if (FAILED(MFCreateMediaType(&mt))) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);
    IMFMediaType_SetUINT64(mt, &MF_MT_PIXEL_ASPECT_RATIO, ((UINT64)1 << 32) | 1);
    IMFMediaType_SetUINT32(mt, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    return mt;
}

static IMFSample *make_sample(const BYTE *data, DWORD len, LONGLONG ts, LONGLONG dur)
{
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    BYTE *p = NULL;
    if (FAILED(MFCreateSample(&s))) return NULL;
    if (FAILED(MFCreateMemoryBuffer(len, &b))) { IMFSample_Release(s); return NULL; }
    if (SUCCEEDED(IMFMediaBuffer_Lock(b, &p, NULL, NULL))) {
        if (data && len) memcpy(p, data, len);
        else if (len) memset(p, 0, len);
        IMFMediaBuffer_Unlock(b);
    }
    IMFMediaBuffer_SetCurrentLength(b, len);
    IMFSample_AddBuffer(s, b);
    IMFMediaBuffer_Release(b);
    IMFSample_SetSampleTime(s, ts);
    IMFSample_SetSampleDuration(s, dur);
    return s;
}

/* =========================================================================
 * Custom in-memory IMFByteStream (supports hooks for H15C-1, H15C-3, H15C-8, H15C-19, H15C-23)
 * ========================================================================= */
typedef struct MemBS {
    IMFByteStream iface;
    LONG refs;
    BYTE *buf;
    QWORD len, cap, pos;
    int writable;
    int non_seekable;
    /* H15C-1 hook: mutate sink inside GetCapabilities */
    IMFMediaSink *hook_sink;
    HRESULT add_hr, rem_hr;
    int hook_fired;
    /* H15C-23 hook: raise SEH on Write */
    volatile LONG throw_on_write;
    /* H15C-19 hook: reentrant Shutdown + ExitThread on Read */
    IMFMediaSource *hook_src;
    HANDLE read_entered_ev;
    HANDLE read_go_ev;
    volatile LONG exit_on_read;
    volatile LONG read_count;
} MemBS;

static HRESULT WINAPI mbs_qi(IMFByteStream *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFByteStream)) {
        InterlockedIncrement(&((MemBS *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mbs_addref(IMFByteStream *T) { return (ULONG)InterlockedIncrement(&((MemBS *)T)->refs); }
static ULONG WINAPI mbs_release(IMFByteStream *T) { return (ULONG)InterlockedDecrement(&((MemBS *)T)->refs); }
static HRESULT WINAPI mbs_caps(IMFByteStream *T, DWORD *caps)
{
    MemBS *b = (MemBS *)T;
    if (!caps) return E_POINTER;
    if (b->hook_sink && !b->hook_fired) {
        b->hook_fired = 1;
        IMFMediaType *mt2 = make_aac_mt();
        IMFStreamSink *ss2 = NULL;
        b->add_hr = IMFMediaSink_AddStreamSink(b->hook_sink, 99, mt2, &ss2);
        if (ss2) IMFStreamSink_Release(ss2);
        if (mt2) IMFMediaType_Release(mt2);
        b->rem_hr = IMFMediaSink_RemoveStreamSink(b->hook_sink, 1);
    }
    *caps = MFBYTESTREAM_IS_READABLE | (b->non_seekable ? 0 : MFBYTESTREAM_IS_SEEKABLE) | (b->writable ? MFBYTESTREAM_IS_WRITABLE : 0);
    return S_OK;
}
static HRESULT WINAPI mbs_getlen(IMFByteStream *T, QWORD *l) { *l = ((MemBS *)T)->len; return S_OK; }
static HRESULT WINAPI mbs_setlen(IMFByteStream *T, QWORD l) { ((MemBS *)T)->len = l; return S_OK; }
static HRESULT WINAPI mbs_getpos(IMFByteStream *T, QWORD *p) { *p = ((MemBS *)T)->pos; return S_OK; }
static HRESULT WINAPI mbs_setpos(IMFByteStream *T, QWORD p) { ((MemBS *)T)->pos = p; return S_OK; }
static HRESULT WINAPI mbs_iseos(IMFByteStream *T, BOOL *e) { MemBS *b = (MemBS *)T; *e = b->pos >= b->len; return S_OK; }
static HRESULT WINAPI mbs_read(IMFByteStream *T, BYTE *p, ULONG cb, ULONG *rd)
{
    MemBS *b = (MemBS *)T;
    InterlockedIncrement(&b->read_count);
    if (InterlockedCompareExchange(&b->exit_on_read, 0, 1) == 1) {
        if (b->hook_src) IMFMediaSource_Shutdown(b->hook_src);
        if (b->read_entered_ev) SetEvent(b->read_entered_ev);
        if (b->read_go_ev) WaitForSingleObject(b->read_go_ev, 3000);
        ExitThread(0);
    }
    QWORD avail = b->pos < b->len ? b->len - b->pos : 0;
    ULONG n = (ULONG)(cb < avail ? cb : avail);
    if (n) memcpy(p, b->buf + b->pos, n);
    b->pos += n;
    if (rd) *rd = n;
    return S_OK;
}
static HRESULT WINAPI mbs_bread(IMFByteStream *T, BYTE *p, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st)
{ (void)T;(void)p;(void)cb;(void)cbk;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_eread(IMFByteStream *T, IMFAsyncResult *r, ULONG *rd)
{ (void)T;(void)r;(void)rd; return E_NOTIMPL; }
static HRESULT WINAPI mbs_write(IMFByteStream *T, const BYTE *p, ULONG cb, ULONG *wr)
{
    MemBS *b = (MemBS *)T;
    if (InterlockedCompareExchange(&b->throw_on_write, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (!b->writable) return E_ACCESSDENIED;
    if (b->pos + cb > b->cap) {
        QWORD nc = b->cap ? b->cap * 2 : 4096;
        while (nc < b->pos + cb) nc *= 2;
        BYTE *nb = (BYTE *)realloc(b->buf, (size_t)nc);
        if (!nb) return E_OUTOFMEMORY;
        b->buf = nb;
        b->cap = nc;
    }
    if (cb) memcpy(b->buf + b->pos, p, cb);
    b->pos += cb;
    if (b->pos > b->len) b->len = b->pos;
    if (wr) *wr = cb;
    return S_OK;
}
static HRESULT WINAPI mbs_bwrite(IMFByteStream *T, const BYTE *p, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st)
{ (void)T;(void)p;(void)cb;(void)cbk;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_ewrite(IMFByteStream *T, IMFAsyncResult *r, ULONG *wr)
{ (void)T;(void)r;(void)wr; return E_NOTIMPL; }
static HRESULT WINAPI mbs_seek(IMFByteStream *T, MFBYTESTREAM_SEEK_ORIGIN orig, LONGLONG off, DWORD fl, QWORD *np)
{
    MemBS *b = (MemBS *)T;
    (void)fl;
    LONGLONG base = (orig == msoCurrent) ? (LONGLONG)b->pos : 0;
    LONGLONG dst = base + off;
    if (dst < 0) return E_INVALIDARG;
    b->pos = (QWORD)dst;
    if (np) *np = b->pos;
    return S_OK;
}
static HRESULT WINAPI mbs_flush(IMFByteStream *T) { (void)T; return S_OK; }
static HRESULT WINAPI mbs_close(IMFByteStream *T) { (void)T; return S_OK; }

static IMFByteStreamVtbl g_mbs_vtbl = {
    mbs_qi, mbs_addref, mbs_release,
    mbs_caps, mbs_getlen, mbs_setlen, mbs_getpos, mbs_setpos, mbs_iseos,
    mbs_read, mbs_bread, mbs_eread, mbs_write, mbs_bwrite, mbs_ewrite,
    mbs_seek, mbs_flush, mbs_close
};

static void mbs_init(MemBS *b, BYTE *data, QWORD len, int writable)
{
    memset(b, 0, sizeof(*b));
    b->iface.lpVtbl = &g_mbs_vtbl;
    b->refs = 1;
    b->buf = data;
    b->len = len;
    b->cap = len;
    b->writable = writable;
    b->add_hr = S_FALSE;
    b->rem_hr = S_FALSE;
}

/* =========================================================================
 * Test 1: H15C-1 [P0] + H15C-23 (ArchiveMediaSink streams_ race & SEH)
 * ========================================================================= */
static void test_h15c1_and_23_archive_sink(void)
{
    /* 1a: H15C-1 — AddStreamSink / RemoveStreamSink during ensure_muxer_unlocked & after header */
    MemBS bs;
    mbs_init(&bs, NULL, 0, 1);
    IMFMediaType *amt = make_aac_mt();
    IMFMediaSink *sink = NULL;
    HRESULT hr = MFCreateMPEG4MediaSink(&bs.iface, NULL, amt, &sink);
    CHECK(SUCCEEDED(hr) && sink != NULL, "H15C-1 MFCreateMPEG4MediaSink hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sink) {
        IMFStreamSink *ss = NULL;
        hr = IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss);
        CHECK(SUCCEEDED(hr) && ss != NULL, "H15C-1 GetStreamSinkByIndex hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ss) {
            IMFPresentationClock *clk = NULL;
            IMFPresentationTimeSource *ts = NULL;
            MFCreatePresentationClock(&clk);
            MFCreateSystemTimeSource(&ts);
            if (clk && ts) {
                IMFPresentationClock_SetTimeSource(clk, ts);
                IMFMediaSink_SetPresentationClock(sink, clk);
                IMFPresentationClock_Start(clk, 0);
            }
            bs.hook_sink = sink;
            static const BYTE aac_pkt[8] = { 0x21, 0x00, 0x49, 0x90, 0x02, 0x19, 0x00, 0x23 };
            IMFSample *smp = make_sample(aac_pkt, sizeof(aac_pkt), 0, 232199);
            hr = IMFStreamSink_ProcessSample(ss, smp);
            CHECK(SUCCEEDED(hr), "H15C-1 ProcessSample hr=0x%08lx", (unsigned long)hr);
            CHECK(bs.hook_fired == 1, "H15C-1 GetCapabilities hook did not fire");
            CHECK(bs.add_hr == MF_E_INVALIDREQUEST,
                  "H15C-1 AddStreamSink during ensure_muxer_unlocked expected MF_E_INVALIDREQUEST, got 0x%08lx",
                  (unsigned long)bs.add_hr);
            CHECK(bs.rem_hr == MF_E_INVALIDREQUEST,
                  "H15C-1 RemoveStreamSink during ensure_muxer_unlocked expected MF_E_INVALIDREQUEST, got 0x%08lx",
                  (unsigned long)bs.rem_hr);
            /* Also rejected once header_written_ / fmt_ is live */
            IMFStreamSink *ss2 = NULL;
            HRESULT ahr = IMFMediaSink_AddStreamSink(sink, 100, amt, &ss2);
            if (ss2) IMFStreamSink_Release(ss2);
            HRESULT rhr = IMFMediaSink_RemoveStreamSink(sink, 1);
            CHECK(ahr == MF_E_INVALIDREQUEST,
                  "H15C-1 AddStreamSink after header_written expected MF_E_INVALIDREQUEST, got 0x%08lx",
                  (unsigned long)ahr);
            CHECK(rhr == MF_E_INVALIDREQUEST,
                  "H15C-1 RemoveStreamSink after header_written expected MF_E_INVALIDREQUEST, got 0x%08lx",
                  (unsigned long)rhr);
            IMFSample_Release(smp);
            if (clk) { IMFPresentationClock_Stop(clk); IMFPresentationClock_Release(clk); }
            if (ts) IMFPresentationTimeSource_Release(ts);
            IMFStreamSink_Release(ss);
        }
        IMFMediaSink_Shutdown(sink);
        IMFMediaSink_Release(sink);
    }
    free(bs.buf);

    /* 1b: H15C-23 — SEH during avformat_write_header in ensure_muxer_unlocked must clear av_st_ & free fmt/io */
    mbs_init(&bs, NULL, 0, 1);
    bs.throw_on_write = 1;
    sink = NULL;
    hr = MFCreateMPEG4MediaSink(&bs.iface, NULL, amt, &sink);
    if (SUCCEEDED(hr) && sink) {
        IMFStreamSink *ss = NULL;
        if (SUCCEEDED(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss)) && ss) {
            IMFPresentationClock *clk = NULL;
            IMFPresentationTimeSource *ts = NULL;
            MFCreatePresentationClock(&clk);
            MFCreateSystemTimeSource(&ts);
            if (clk && ts) {
                IMFPresentationClock_SetTimeSource(clk, ts);
                IMFMediaSink_SetPresentationClock(sink, clk);
                IMFPresentationClock_Start(clk, 0);
            }
            static const BYTE aac_pkt[8] = { 0x21, 0x00, 0x49, 0x90, 0x02, 0x19, 0x00, 0x23 };
            IMFSample *smp = make_sample(aac_pkt, sizeof(aac_pkt), 0, 232199);
            g_seh_tid = GetCurrentThreadId();
            g_seh_caught = 0;
            g_catch_av = 0;
            if (setjmp(g_seh_jmp) == 0) {
                IMFStreamSink_ProcessSample(ss, smp);
            }
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "H15C-23 ArchiveMediaSink SEH caught=%ld", (long)g_seh_caught);
            /* Next ProcessSample must not UAF dangling s->av_st_ */
            bs.pos = 0; bs.len = 0;
            hr = IMFStreamSink_ProcessSample(ss, smp);
            CHECK(SUCCEEDED(hr), "H15C-23 ArchiveMediaSink post-SEH ProcessSample hr=0x%08lx", (unsigned long)hr);
            IMFSample_Release(smp);
            if (clk) { IMFPresentationClock_Stop(clk); IMFPresentationClock_Release(clk); }
            if (ts) IMFPresentationTimeSource_Release(ts);
            IMFStreamSink_Release(ss);
        }
        IMFMediaSink_Shutdown(sink);
        IMFMediaSink_Release(sink);
        CHECK(bs.refs == 1, "H15C-23 ArchiveMediaSink bs.refs=%ld (expected 1)", (long)bs.refs);
    }
    free(bs.buf);
    if (amt) IMFMediaType_Release(amt);
}

/* =========================================================================
 * Test 2: H15C-23 (Sink::Shutdown SEH unwind drops clock/stream_app refs)
 * ========================================================================= */
typedef struct ThrowClock {
    IMFPresentationClock iface;
    LONG refs;
    volatile LONG throw_on_remove;
    volatile LONG remove_called;
} ThrowClock;

static HRESULT WINAPI tc_qi(IMFPresentationClock *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFClock) || IsEqualIID(r, &IID_IMFPresentationClock)) {
        InterlockedIncrement(&((ThrowClock *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tc_addref(IMFPresentationClock *T) { return (ULONG)InterlockedIncrement(&((ThrowClock *)T)->refs); }
static ULONG WINAPI tc_release(IMFPresentationClock *T) { return (ULONG)InterlockedDecrement(&((ThrowClock *)T)->refs); }
static HRESULT WINAPI tc_getchars(IMFPresentationClock *T, DWORD *c) { (void)T; *c = 0; return S_OK; }
static HRESULT WINAPI tc_getcor(IMFPresentationClock *T, DWORD r, LONGLONG *c, MFTIME *s) { (void)T;(void)r; *c = 0; *s = 0; return S_OK; }
static HRESULT WINAPI tc_getkey(IMFPresentationClock *T, DWORD *k) { (void)T; *k = 0; return S_OK; }
static HRESULT WINAPI tc_getstate(IMFPresentationClock *T, DWORD r, MFCLOCK_STATE *s) { (void)T;(void)r; *s = MFCLOCK_STATE_STOPPED; return S_OK; }
static HRESULT WINAPI tc_getprops(IMFPresentationClock *T, MFCLOCK_PROPERTIES *p) { (void)T; memset(p, 0, sizeof(*p)); return S_OK; }
static HRESULT WINAPI tc_setts(IMFPresentationClock *T, IMFPresentationTimeSource *s) { (void)T;(void)s; return S_OK; }
static HRESULT WINAPI tc_getts(IMFPresentationClock *T, IMFPresentationTimeSource **s) { (void)T; *s = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tc_gettime(IMFPresentationClock *T, MFTIME *t) { (void)T; *t = 0; return S_OK; }
static HRESULT WINAPI tc_addsink(IMFPresentationClock *T, IMFClockStateSink *s) { (void)T;(void)s; return S_OK; }
static HRESULT WINAPI tc_remsink(IMFPresentationClock *T, IMFClockStateSink *s)
{
    ThrowClock *c = (ThrowClock *)T;
    (void)s;
    InterlockedIncrement(&c->remove_called);
    if (InterlockedCompareExchange(&c->throw_on_remove, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tc_start(IMFPresentationClock *T, LONGLONG o) { (void)T;(void)o; return S_OK; }
static HRESULT WINAPI tc_stop(IMFPresentationClock *T) { (void)T; return S_OK; }
static HRESULT WINAPI tc_pause(IMFPresentationClock *T) { (void)T; return S_OK; }

static IMFPresentationClockVtbl g_tc_vtbl = {
    tc_qi, tc_addref, tc_release,
    tc_getchars, tc_getcor, tc_getkey, tc_getstate, tc_getprops,
    tc_setts, tc_getts, tc_gettime, tc_addsink, tc_remsink, tc_start, tc_stop, tc_pause
};

typedef struct DummyGrabCb {
    IMFSampleGrabberSinkCallback iface;
    LONG refs;
} DummyGrabCb;
static HRESULT WINAPI dg_qi(IMFSampleGrabberSinkCallback *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFClockStateSink) || IsEqualIID(r, &IID_IMFSampleGrabberSinkCallback)) {
        InterlockedIncrement(&((DummyGrabCb *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dg_addref(IMFSampleGrabberSinkCallback *T) { return (ULONG)InterlockedIncrement(&((DummyGrabCb *)T)->refs); }
static ULONG WINAPI dg_release(IMFSampleGrabberSinkCallback *T) { return (ULONG)InterlockedDecrement(&((DummyGrabCb *)T)->refs); }
static HRESULT WINAPI dg_cstart(IMFSampleGrabberSinkCallback *T, MFTIME a, LONGLONG b) { (void)T;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI dg_cstop(IMFSampleGrabberSinkCallback *T, MFTIME a) { (void)T;(void)a; return S_OK; }
static HRESULT WINAPI dg_cpause(IMFSampleGrabberSinkCallback *T, MFTIME a) { (void)T;(void)a; return S_OK; }
static HRESULT WINAPI dg_crestart(IMFSampleGrabberSinkCallback *T, MFTIME a) { (void)T;(void)a; return S_OK; }
static HRESULT WINAPI dg_crate(IMFSampleGrabberSinkCallback *T, MFTIME a, float b) { (void)T;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI dg_setclock(IMFSampleGrabberSinkCallback *T, IMFPresentationClock *c) { (void)T;(void)c; return S_OK; }
static HRESULT WINAPI dg_sample(IMFSampleGrabberSinkCallback *T, REFGUID g, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD sz)
{ (void)T;(void)g;(void)f;(void)t;(void)d;(void)b;(void)sz; return S_OK; }
static HRESULT WINAPI dg_shutdown(IMFSampleGrabberSinkCallback *T) { (void)T; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl g_dg_vtbl = {
    dg_qi, dg_addref, dg_release, dg_cstart, dg_cstop, dg_cpause, dg_crestart, dg_crate, dg_setclock, dg_sample, dg_shutdown
};

static void test_h15c23_sink_shutdown_seh(void)
{
    IMFMediaType *mt = make_pcm_mt(44100, 2, 16);
    DummyGrabCb cb = { { &g_dg_vtbl }, 1 };
    IMFActivate *act = NULL;
    HRESULT hr = MFCreateSampleGrabberSinkActivate(mt, &cb.iface, &act);
    CHECK(SUCCEEDED(hr) && act != NULL, "H15C-23 MFCreateSampleGrabberSinkActivate hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && act) {
        IMFMediaSink *sink = NULL;
        hr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink);
        IMFActivate_Release(act);
        act = NULL;
        CHECK(SUCCEEDED(hr) && sink != NULL, "H15C-23 ActivateObject hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && sink) {
            ThrowClock clk = { { &g_tc_vtbl }, 1, 1, 0 };
            IMFMediaSink_SetPresentationClock(sink, &clk.iface);
            g_seh_tid = GetCurrentThreadId();
            g_seh_caught = 0;
            g_catch_av = 0;
            if (setjmp(g_seh_jmp) == 0) {
                IMFMediaSink_Shutdown(sink);
            }
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "H15C-23 Sink::Shutdown SEH caught=%ld", (long)g_seh_caught);
            CHECK(clk.remove_called == 1, "H15C-23 Sink::Shutdown RemoveClockStateSink not called");
            CHECK(clk.refs == 1, "H15C-23 Sink::Shutdown leaked clock ref: clk.refs=%ld", (long)clk.refs);
            ULONG rem = IMFMediaSink_Release(sink);
            CHECK(rem == 0, "H15C-23 Sink::Shutdown leaked Sink ref: rem=%lu", (unsigned long)rem);
        }
        if (act) IMFActivate_Release(act);
    }
    if (mt) IMFMediaType_Release(mt);
}

/* =========================================================================
 * Test 3: H15C-3 (Mid-stream audio channel/rate switch in MFT & SourceReader)
 * ========================================================================= */
static void test_h15c3_audio_switch(void)
{
    /* Frame A: MPEG-1 Layer III, 128 kbps, 44100 Hz, Stereo (2ch), 417 bytes */
    BYTE mp3_2ch[417];
    memset(mp3_2ch, 0, sizeof(mp3_2ch));
    mp3_2ch[0] = 0xFF; mp3_2ch[1] = 0xFB; mp3_2ch[2] = 0x90; mp3_2ch[3] = 0x00;
    /* Frame B: MPEG-1 Layer III, 64 kbps, 48000 Hz, Mono (1ch), 192 bytes */
    BYTE mp3_1ch[192];
    memset(mp3_1ch, 0, sizeof(mp3_1ch));
    mp3_1ch[0] = 0xFF; mp3_1ch[1] = 0xFB; mp3_1ch[2] = 0x54; mp3_1ch[3] = 0xC0;

    /* 3a: CMP3DecMediaObject (mftransform.cpp convert_audio_to_fifo) */
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_CMP3DecMediaObject, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(SUCCEEDED(hr) && mft != NULL, "H15C-3 CoCreate CMP3Dec hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && mft) {
        IMFMediaType *in_mt = NULL;
        MFCreateMediaType(&in_mt);
        IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
        IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFAudioFormat_MP3);
        IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
        IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
        IMFMediaType *out_mt = make_pcm_mt(44100, 2, 16);
        hr = IMFTransform_SetInputType(mft, 0, in_mt, 0);
        if (SUCCEEDED(hr)) hr = IMFTransform_SetOutputType(mft, 0, out_mt, 0);
        CHECK(SUCCEEDED(hr), "H15C-3 CMP3Dec SetTypes hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            int out_count = 0;
            g_seh_tid = GetCurrentThreadId();
            g_av_caught = 0;
            g_catch_av = 1;
            if (setjmp(g_seh_jmp) == 0) {
                for (int i = 0; i < 4; i++) {
                    const BYTE *fr = (i < 2) ? mp3_2ch : mp3_1ch;
                    DWORD flen = (i < 2) ? (DWORD)sizeof(mp3_2ch) : (DWORD)sizeof(mp3_1ch);
                    IMFSample *s = make_sample(fr, flen, (LONGLONG)i * 261224, 261224);
                    IMFTransform_ProcessInput(mft, 0, s, 0);
                    IMFSample_Release(s);
                    for (;;) {
                        MFT_OUTPUT_DATA_BUFFER ob = { 0, NULL, 0, NULL };
                        DWORD st = 0;
                        HRESULT ohr = IMFTransform_ProcessOutput(mft, 0, 1, &ob, &st);
                        if (ob.pSample) { IMFSample_Release(ob.pSample); out_count++; }
                        if (ob.pEvents) IMFCollection_Release(ob.pEvents);
                        if (FAILED(ohr)) break;
                    }
                }
                IMFTransform_ProcessMessage(mft, MFT_MESSAGE_COMMAND_DRAIN, 0);
                for (;;) {
                    MFT_OUTPUT_DATA_BUFFER ob = { 0, NULL, 0, NULL };
                    DWORD st = 0;
                    HRESULT ohr = IMFTransform_ProcessOutput(mft, 0, 1, &ob, &st);
                    if (ob.pSample) { IMFSample_Release(ob.pSample); out_count++; }
                    if (ob.pEvents) IMFCollection_Release(ob.pEvents);
                    if (FAILED(ohr)) break;
                }
            }
            g_catch_av = 0;
            g_seh_tid = 0;
            CHECK(g_av_caught == 0, "H15C-3a CMP3Dec crashed on 2ch->1ch/44.1k->48k switch (av=%ld)", (long)g_av_caught);
            CHECK(out_count >= 3, "H15C-3a CMP3Dec decoded only %d samples across format switch", out_count);
        }
        IMFMediaType_Release(in_mt);
        IMFMediaType_Release(out_mt);
        IMFTransform_Release(mft);
    }

    /* 3b: SourceReader (mfav.cpp tt_av_convert) */
    BYTE stream_buf[sizeof(mp3_2ch) * 3 + sizeof(mp3_1ch) * 3];
    size_t off = 0;
    for (int i = 0; i < 3; i++) { memcpy(stream_buf + off, mp3_2ch, sizeof(mp3_2ch)); off += sizeof(mp3_2ch); }
    for (int i = 0; i < 3; i++) { memcpy(stream_buf + off, mp3_1ch, sizeof(mp3_1ch)); off += sizeof(mp3_1ch); }
    MemBS bs;
    mbs_init(&bs, stream_buf, sizeof(stream_buf), 0);
    IMFSourceReader *sr = NULL;
    hr = MFCreateSourceReaderFromByteStream(&bs.iface, NULL, &sr);
    CHECK(SUCCEEDED(hr) && sr != NULL, "H15C-3b MFCreateSourceReaderFromByteStream hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sr) {
        IMFMediaType *pcm = make_pcm_mt(44100, 2, 16);
        hr = IMFSourceReader_SetCurrentMediaType(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, pcm);
        CHECK(SUCCEEDED(hr), "H15C-3b SetCurrentMediaType PCM hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            int got = 0;
            g_seh_tid = GetCurrentThreadId();
            g_av_caught = 0;
            g_catch_av = 1;
            if (setjmp(g_seh_jmp) == 0) {
                for (int i = 0; i < 16; i++) {
                    DWORD idx = 0, fl = 0; LONGLONG ts = 0; IMFSample *s = NULL;
                    HRESULT rhr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &idx, &fl, &ts, &s);
                    if (s) { got++; IMFSample_Release(s); }
                    if (FAILED(rhr) || (fl & MF_SOURCE_READERF_ENDOFSTREAM)) break;
                }
            }
            g_catch_av = 0;
            g_seh_tid = 0;
            CHECK(g_av_caught == 0, "H15C-3b SourceReader crashed on 2ch->1ch/44.1k->48k switch (av=%ld)", (long)g_av_caught);
            CHECK(got >= 4, "H15C-3b SourceReader decoded only %d frames across switch", got);
        }
        IMFMediaType_Release(pcm);
        IMFSourceReader_Release(sr);
    }
}

/* =========================================================================
 * Test 4: H15C-8 (SourceReader::to_texture & Transform::wrap_d3d11_sample SEH unwind)
 * ========================================================================= */
typedef struct FakeD3DDev {
    IUnknown iface;
    LONG refs;
    volatile LONG throw_on_qi;
} FakeD3DDev;
static HRESULT WINAPI fdev_qi(IUnknown *T, REFIID r, void **o)
{
    FakeD3DDev *d = (FakeD3DDev *)T;
    (void)r;
    if (InterlockedCompareExchange(&d->throw_on_qi, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (o) *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fdev_addref(IUnknown *T) { return (ULONG)InterlockedIncrement(&((FakeD3DDev *)T)->refs); }
static ULONG WINAPI fdev_release(IUnknown *T) { return (ULONG)InterlockedDecrement(&((FakeD3DDev *)T)->refs); }
static IUnknownVtbl g_fdev_vtbl = { fdev_qi, fdev_addref, fdev_release };

typedef struct FakeDxgiMgr {
    IMFDXGIDeviceManager iface;
    LONG refs;
    LONG open_handles;
    LONG lock_count;
    volatile LONG throw_in_getvs;
    FakeD3DDev *dev;
} FakeDxgiMgr;
static HRESULT WINAPI fdm_qi(IMFDXGIDeviceManager *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &L_IID_IMFDXGIDeviceManager)) {
        InterlockedIncrement(&((FakeDxgiMgr *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fdm_addref(IMFDXGIDeviceManager *T) { return (ULONG)InterlockedIncrement(&((FakeDxgiMgr *)T)->refs); }
static ULONG WINAPI fdm_release(IMFDXGIDeviceManager *T) { return (ULONG)InterlockedDecrement(&((FakeDxgiMgr *)T)->refs); }
static HRESULT WINAPI fdm_close(IMFDXGIDeviceManager *T, HANDLE h)
{ (void)h; InterlockedDecrement(&((FakeDxgiMgr *)T)->open_handles); return S_OK; }
static HRESULT WINAPI fdm_getvs(IMFDXGIDeviceManager *T, HANDLE h, REFIID r, void **o)
{
    FakeDxgiMgr *m = (FakeDxgiMgr *)T;
    (void)h; (void)r;
    if (InterlockedCompareExchange(&m->throw_in_getvs, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    InterlockedIncrement(&m->dev->refs);
    *o = &m->dev->iface;
    return S_OK;
}
static HRESULT WINAPI fdm_lock(IMFDXGIDeviceManager *T, HANDLE h, REFIID r, void **o, BOOL blk)
{
    FakeDxgiMgr *m = (FakeDxgiMgr *)T;
    (void)h; (void)r; (void)blk;
    InterlockedIncrement(&m->lock_count);
    InterlockedIncrement(&m->dev->refs);
    *o = &m->dev->iface;
    return S_OK;
}
static HRESULT WINAPI fdm_open(IMFDXGIDeviceManager *T, HANDLE *h)
{
    InterlockedIncrement(&((FakeDxgiMgr *)T)->open_handles);
    *h = (HANDLE)(uintptr_t)0x1234;
    return S_OK;
}
static HRESULT WINAPI fdm_reset(IMFDXGIDeviceManager *T, IUnknown *d, UINT tok) { (void)T;(void)d;(void)tok; return S_OK; }
static HRESULT WINAPI fdm_test(IMFDXGIDeviceManager *T, HANDLE h) { (void)T;(void)h; return S_OK; }
static HRESULT WINAPI fdm_unlock(IMFDXGIDeviceManager *T, HANDLE h, BOOL save)
{ (void)h;(void)save; InterlockedDecrement(&((FakeDxgiMgr *)T)->lock_count); return S_OK; }

static IMFDXGIDeviceManagerVtbl g_fdm_vtbl = {
    fdm_qi, fdm_addref, fdm_release,
    fdm_close, fdm_getvs, fdm_lock, fdm_open, fdm_reset, fdm_test, fdm_unlock
};

/* Minimal 4x4 32-bit BI_RGB uncompressed AVI (1 frame) */
static void put_le32(BYTE *p, uint32_t v) { p[0]=(BYTE)v; p[1]=(BYTE)(v>>8); p[2]=(BYTE)(v>>16); p[3]=(BYTE)(v>>24); }
static void put_le16(BYTE *p, uint16_t v) { p[0]=(BYTE)v; p[1]=(BYTE)(v>>8); }
static size_t build_raw_avi(BYTE *buf)
{
    /* RIFF AVI -> LIST hdrl (avih + LIST strl (strh + strf)) + LIST movi (00db 64B) */
    memset(buf, 0, 512);
    BYTE *p = buf;
    memcpy(p, "RIFF", 4); p += 8; memcpy(p, "AVI ", 4); p += 4;
    BYTE *hdrl = p; memcpy(p, "LIST", 4); p += 8; memcpy(p, "hdrl", 4); p += 4;
    memcpy(p, "avih", 4); put_le32(p + 4, 56); p += 8;
    put_le32(p + 0, 33333);  /* us per frame */
    put_le32(p + 16, 1);     /* total frames */
    put_le32(p + 24, 1);     /* streams */
    put_le32(p + 32, 4);     /* width */
    put_le32(p + 36, 4);     /* height */
    p += 56;
    BYTE *strl = p; memcpy(p, "LIST", 4); p += 8; memcpy(p, "strl", 4); p += 4;
    memcpy(p, "strh", 4); put_le32(p + 4, 56); p += 8;
    memcpy(p + 0, "vids", 4);
    put_le32(p + 20, 1); put_le32(p + 24, 30); /* scale/rate */
    put_le32(p + 32, 1); /* length */
    p += 56;
    memcpy(p, "strf", 4); put_le32(p + 4, 40); p += 8;
    put_le32(p + 0, 40); put_le32(p + 4, 4); put_le32(p + 8, 4);
    put_le16(p + 12, 1); put_le16(p + 14, 32); put_le32(p + 16, 0); /* BI_RGB 32bpp */
    put_le32(p + 20, 64);
    p += 40;
    put_le32(strl + 4, (uint32_t)(p - strl - 8));
    put_le32(hdrl + 4, (uint32_t)(p - hdrl - 8));
    BYTE *movi = p; memcpy(p, "LIST", 4); p += 8; memcpy(p, "movi", 4); p += 4;
    memcpy(p, "00db", 4); put_le32(p + 4, 64); p += 8;
    memset(p, 0x7F, 64); p += 64;
    put_le32(movi + 4, (uint32_t)(p - movi - 8));
    put_le32(buf + 4, (uint32_t)(p - buf - 8));
    return (size_t)(p - buf);
}

static void test_h15c8_dxgi_seh(void)
{
    /* 8a: SourceReader::to_texture SEH inside tt_d3d::protect(dev) -> must unlock DXGI device & close handle */
    BYTE avi[512];
    size_t avi_len = build_raw_avi(avi);
    MemBS bs;
    mbs_init(&bs, avi, avi_len, 0);
    FakeD3DDev dev = { { &g_fdev_vtbl }, 1, 1 };
    FakeDxgiMgr mgr = { { &g_fdm_vtbl }, 1, 0, 0, 0, &dev };
    IMFAttributes *attrs = NULL;
    MFCreateAttributes(&attrs, 1);
    IMFAttributes_SetUnknown(attrs, &MF_SOURCE_READER_D3D_MANAGER, (IUnknown *)&mgr.iface);
    IMFSourceReader *sr = NULL;
    HRESULT hr = MFCreateSourceReaderFromByteStream(&bs.iface, attrs, &sr);
    IMFAttributes_Release(attrs);
    CHECK(SUCCEEDED(hr) && sr != NULL, "H15C-8a MFCreateSourceReaderFromByteStream hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && sr) {
        IMFMediaType *vmt = make_video_mt(&MFVideoFormat_RGB32, 4, 4);
        IMFSourceReader_SetCurrentMediaType(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, vmt);
        IMFMediaType_Release(vmt);
        DWORD idx = 0, fl = 0; LONGLONG ts = 0; IMFSample *s = NULL;
        g_seh_tid = GetCurrentThreadId();
        g_seh_caught = 0;
        g_catch_av = 0;
        if (setjmp(g_seh_jmp) == 0) {
            IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &fl, &ts, &s);
        }
        g_seh_tid = 0;
        if (s) IMFSample_Release(s);
        CHECK(g_seh_caught == 1, "H15C-8a to_texture SEH caught=%ld", (long)g_seh_caught);
        CHECK(mgr.lock_count == 0, "H15C-8a DXGI LockDevice leaked! lock_count=%ld", (long)mgr.lock_count);
        CHECK(mgr.open_handles == 0, "H15C-8a DXGI handle leaked! open_handles=%ld", (long)mgr.open_handles);
        CHECK(dev.refs == 1, "H15C-8a d3d_dev leaked! dev.refs=%ld", (long)dev.refs);
        IMFSourceReader_Release(sr);
    }

    /* 8b: Transform::wrap_d3d11_sample SEH inside GetVideoService -> must close hdev */
    IMFTransform *vp = NULL;
    hr = CoCreateInstance(&L_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&vp);
    CHECK(SUCCEEDED(hr) && vp != NULL, "H15C-8b CoCreate VideoProcessorMFT hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && vp) {
        mgr.open_handles = 0;
        mgr.throw_in_getvs = 1;
        IMFTransform_ProcessMessage(vp, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)&mgr.iface);
        IMFMediaType *vmt = make_video_mt(&MFVideoFormat_RGB32, 4, 4);
        IMFTransform_SetInputType(vp, 0, vmt, 0);
        IMFTransform_SetOutputType(vp, 0, vmt, 0);
        IMFMediaType_Release(vmt);
        BYTE px[64];
        memset(px, 0x40, sizeof(px));
        IMFSample *in_s = make_sample(px, sizeof(px), 0, 333333);
        IMFTransform_ProcessInput(vp, 0, in_s, 0);
        IMFSample_Release(in_s);
        MFT_OUTPUT_DATA_BUFFER ob = { 0, NULL, 0, NULL };
        DWORD st = 0;
        g_seh_tid = GetCurrentThreadId();
        g_seh_caught = 0;
        g_catch_av = 0;
        if (setjmp(g_seh_jmp) == 0) {
            IMFTransform_ProcessOutput(vp, 0, 1, &ob, &st);
        }
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "H15C-8b wrap_d3d11_sample GetVideoService SEH caught=%ld", (long)g_seh_caught);
        CHECK(mgr.open_handles == 0, "H15C-8b wrap_d3d11_sample leaked hdev! open_handles=%ld", (long)mgr.open_handles);
        IMFTransform_ProcessMessage(vp, MFT_MESSAGE_SET_D3D_MANAGER, 0);
        IMFTransform_Release(vp);
    }
}

/* =========================================================================
 * Test 5: H15C-17 (ProcessOutput / DmoTearOff::ProcessOutput bad output ptr & SEH)
 * ========================================================================= */
typedef struct BadMFBuf {
    IMFMediaBuffer iface;
    LONG refs;
    LONG lock_count;
    BYTE *ptr;
    DWORD max_len, cur_len;
} BadMFBuf;
static HRESULT WINAPI bmb_qi(IMFMediaBuffer *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaBuffer)) {
        InterlockedIncrement(&((BadMFBuf *)T)->refs);
        *o = T;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bmb_addref(IMFMediaBuffer *T) { return (ULONG)InterlockedIncrement(&((BadMFBuf *)T)->refs); }
static ULONG WINAPI bmb_release(IMFMediaBuffer *T) { return (ULONG)InterlockedDecrement(&((BadMFBuf *)T)->refs); }
static HRESULT WINAPI bmb_lock(IMFMediaBuffer *T, BYTE **p, DWORD *mx, DWORD *cu)
{
    BadMFBuf *b = (BadMFBuf *)T;
    InterlockedIncrement(&b->lock_count);
    if (p) *p = b->ptr;
    if (mx) *mx = b->max_len;
    if (cu) *cu = b->cur_len;
    return S_OK;
}
static HRESULT WINAPI bmb_unlock(IMFMediaBuffer *T) { InterlockedDecrement(&((BadMFBuf *)T)->lock_count); return S_OK; }
static HRESULT WINAPI bmb_getcur(IMFMediaBuffer *T, DWORD *l) { *l = ((BadMFBuf *)T)->cur_len; return S_OK; }
static HRESULT WINAPI bmb_setcur(IMFMediaBuffer *T, DWORD l) { ((BadMFBuf *)T)->cur_len = l; return S_OK; }
static HRESULT WINAPI bmb_getmax(IMFMediaBuffer *T, DWORD *l) { *l = ((BadMFBuf *)T)->max_len; return S_OK; }
static IMFMediaBufferVtbl g_bmb_vtbl = { bmb_qi, bmb_addref, bmb_release, bmb_lock, bmb_unlock, bmb_getcur, bmb_setcur, bmb_getmax };

/* Minimal IMediaObject / IMediaBuffer definitions matching Titania DmoTearOff */
typedef struct L_IMediaBuffer L_IMediaBuffer;
typedef struct L_IMediaBufferVtbl {
    HRESULT (WINAPI *QueryInterface)(L_IMediaBuffer *, REFIID, void **);
    ULONG (WINAPI *AddRef)(L_IMediaBuffer *);
    ULONG (WINAPI *Release)(L_IMediaBuffer *);
    HRESULT (WINAPI *SetLength)(L_IMediaBuffer *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(L_IMediaBuffer *, DWORD *);
    HRESULT (WINAPI *GetBufferAndLength)(L_IMediaBuffer *, BYTE **, DWORD *);
} L_IMediaBufferVtbl;
struct L_IMediaBuffer { const L_IMediaBufferVtbl *lpVtbl; };

typedef struct L_DMO_OUT_BUF {
    L_IMediaBuffer *pBuffer;
    DWORD dwStatus;
    LONGLONG rtTimestamp;
    LONGLONG rtTimelength;
} L_DMO_OUT_BUF;

typedef struct L_IMediaObject L_IMediaObject;
typedef struct L_IMediaObjectVtbl {
    HRESULT (WINAPI *QueryInterface)(L_IMediaObject *, REFIID, void **);
    ULONG (WINAPI *AddRef)(L_IMediaObject *);
    ULONG (WINAPI *Release)(L_IMediaObject *);
    HRESULT (WINAPI *GetStreamCount)(L_IMediaObject *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(L_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(L_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(L_IMediaObject *, DWORD, DWORD, void *);
    HRESULT (WINAPI *GetOutputType)(L_IMediaObject *, DWORD, DWORD, void *);
    HRESULT (WINAPI *SetInputType)(L_IMediaObject *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *SetOutputType)(L_IMediaObject *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(L_IMediaObject *, DWORD, void *);
    HRESULT (WINAPI *GetOutputCurrentType)(L_IMediaObject *, DWORD, void *);
    HRESULT (WINAPI *GetInputSizeInfo)(L_IMediaObject *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(L_IMediaObject *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(L_IMediaObject *, DWORD, LONGLONG *);
    HRESULT (WINAPI *SetInputMaxLatency)(L_IMediaObject *, DWORD, LONGLONG);
    HRESULT (WINAPI *Flush)(L_IMediaObject *);
    HRESULT (WINAPI *Discontinuity)(L_IMediaObject *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(L_IMediaObject *);
    HRESULT (WINAPI *FreeStreamingResources)(L_IMediaObject *);
    HRESULT (WINAPI *GetInputStatus)(L_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(L_IMediaObject *, DWORD, L_IMediaBuffer *, DWORD, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessOutput)(L_IMediaObject *, DWORD, DWORD, L_DMO_OUT_BUF *, DWORD *);
    HRESULT (WINAPI *Lock)(L_IMediaObject *, LONG);
} L_IMediaObjectVtbl;
struct L_IMediaObject { const L_IMediaObjectVtbl *lpVtbl; };

typedef struct BadDmoBuf {
    L_IMediaBuffer iface;
    LONG refs;
    BYTE *ptr;
    DWORD max_len, cur_len;
    volatile LONG throw_setlen;
} BadDmoBuf;
static HRESULT WINAPI bdb_qi(L_IMediaBuffer *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &L_IID_IMediaBuffer)) {
        InterlockedIncrement(&((BadDmoBuf *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bdb_addref(L_IMediaBuffer *T) { return (ULONG)InterlockedIncrement(&((BadDmoBuf *)T)->refs); }
static ULONG WINAPI bdb_release(L_IMediaBuffer *T) { return (ULONG)InterlockedDecrement(&((BadDmoBuf *)T)->refs); }
static HRESULT WINAPI bdb_setlen(L_IMediaBuffer *T, DWORD l)
{
    BadDmoBuf *b = (BadDmoBuf *)T;
    if (InterlockedCompareExchange(&b->throw_setlen, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    b->cur_len = l;
    return S_OK;
}
static HRESULT WINAPI bdb_getmax(L_IMediaBuffer *T, DWORD *l) { *l = ((BadDmoBuf *)T)->max_len; return S_OK; }
static HRESULT WINAPI bdb_getbuf(L_IMediaBuffer *T, BYTE **p, DWORD *l)
{
    BadDmoBuf *b = (BadDmoBuf *)T;
    if (p) *p = b->ptr;
    if (l) *l = b->cur_len;
    return S_OK;
}
static const L_IMediaBufferVtbl g_bdb_vtbl = { bdb_qi, bdb_addref, bdb_release, bdb_setlen, bdb_getmax, bdb_getbuf };

static void test_h15c17_mft_processoutput(void)
{
    /* 17a: Audio Resampler ProcessOutput with unwritable dp -> E_POINTER (no AV) + Unlock */
    IMFTransform *res = NULL;
    HRESULT hr = CoCreateInstance(&L_CLSID_CResamplerMediaObject, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&res);
    CHECK(SUCCEEDED(hr) && res != NULL, "H15C-17a CoCreate Resampler hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && res) {
        IMFMediaType *in_mt = make_pcm_mt(44100, 1, 16);
        IMFMediaType *out_mt = make_pcm_mt(48000, 1, 16);
        IMFTransform_SetInputType(res, 0, in_mt, 0);
        IMFTransform_SetOutputType(res, 0, out_mt, 0);
        BYTE pcm[512]; memset(pcm, 0x11, sizeof(pcm));
        IMFSample *in_s = make_sample(pcm, sizeof(pcm), 0, 58049);
        IMFTransform_ProcessInput(res, 0, in_s, 0);
        IMFSample_Release(in_s);

        /* 17a-1: NULL dp -> E_POINTER (no AV) + Unlock + FIFO preserved */
        BadMFBuf bbuf_null = { { &g_bmb_vtbl }, 1, 0, NULL, 4096, 0 };
        IMFSample *out_s_null = NULL;
        MFCreateSample(&out_s_null);
        IMFSample_AddBuffer(out_s_null, &bbuf_null.iface);
        MFT_OUTPUT_DATA_BUFFER ob = { 0, out_s_null, 0, NULL };
        DWORD st = 0;
        HRESULT phr = S_OK;
        g_seh_tid = GetCurrentThreadId();
        g_av_caught = 0;
        g_catch_av = 1;
        if (setjmp(g_seh_jmp) == 0) {
            phr = IMFTransform_ProcessOutput(res, 0, 1, &ob, &st);
        }
        g_catch_av = 0;
        g_seh_tid = 0;
        CHECK(g_av_caught == 0, "H15C-17a audio ProcessOutput faulted on NULL dp!");
        CHECK(phr == E_POINTER, "H15C-17a audio ProcessOutput NULL dp expected E_POINTER, got 0x%08lx", (unsigned long)phr);
        CHECK(bbuf_null.lock_count == 0, "H15C-17a audio ProcessOutput NULL dp leaked lock_count=%ld", (long)bbuf_null.lock_count);
        IMFSample_Release(out_s_null);

        /* 17a-2: non-NULL unwritable dp -> Win11 EXCEPTION_ACCESS_VIOLATION + clean Unlock */
        BadMFBuf bbuf = { { &g_bmb_vtbl }, 1, 0, (BYTE *)(uintptr_t)0x1, 4096, 0 };
        IMFSample *out_s = NULL;
        MFCreateSample(&out_s);
        IMFSample_AddBuffer(out_s, &bbuf.iface);
        ob.pSample = out_s; ob.dwStatus = 0; ob.pEvents = NULL;
        st = 0;
        g_seh_tid = GetCurrentThreadId();
        g_av_caught = 0;
        g_catch_av = 1;
        if (setjmp(g_seh_jmp) == 0) {
            IMFTransform_ProcessOutput(res, 0, 1, &ob, &st);
        }
        g_catch_av = 0;
        g_seh_tid = 0;
        CHECK(g_av_caught == 1, "H15C-17a audio ProcessOutput bad dp expected AV, caught=%ld", (long)g_av_caught);
        CHECK(bbuf.lock_count == 0, "H15C-17a audio ProcessOutput leaked lock_count=%ld", (long)bbuf.lock_count);
        IMFSample_Release(out_s);

        /* 17b: DmoTearOff::ProcessOutput bad dst + SEH in SetLength */
        L_IMediaObject *dmo = NULL;
        if (SUCCEEDED(IMFTransform_QueryInterface(res, &L_IID_IMediaObject, (void **)&dmo)) && dmo) {
            IMFTransform_ProcessMessage(res, MFT_MESSAGE_COMMAND_FLUSH, 0);
            in_s = make_sample(pcm, sizeof(pcm), 0, 58049);
            IMFTransform_ProcessInput(res, 0, in_s, 0);
            IMFSample_Release(in_s);
            BadDmoBuf db1 = { { &g_bdb_vtbl }, 1, (BYTE *)(uintptr_t)0x1, 4096, 0, 0 };
            L_DMO_OUT_BUF dob = { &db1.iface, 0, 0, 0 };
            DWORD dst = 0;
            HRESULT dhr = S_OK;
            g_seh_tid = GetCurrentThreadId();
            g_av_caught = 0;
            g_catch_av = 1;
            if (setjmp(g_seh_jmp) == 0) {
                dhr = dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &dob, &dst);
            }
            g_catch_av = 0;
            g_seh_tid = 0;
            CHECK(g_av_caught == 0, "H15C-17b DmoTearOff::ProcessOutput faulted on bad dst!");
            CHECK(dhr == E_POINTER, "H15C-17b DmoTearOff::ProcessOutput bad dst expected E_POINTER, got 0x%08lx", (unsigned long)dhr);

            /* SEH in SetLength */
            BYTE okbuf[4096];
            in_s = make_sample(pcm, sizeof(pcm), 0, 58049);
            IMFTransform_ProcessInput(res, 0, in_s, 0);
            IMFSample_Release(in_s);
            BadDmoBuf db2 = { { &g_bdb_vtbl }, 1, okbuf, sizeof(okbuf), 0, 1 };
            dob.pBuffer = &db2.iface; dob.dwStatus = 0;
            g_seh_tid = GetCurrentThreadId();
            g_seh_caught = 0;
            g_catch_av = 0;
            if (setjmp(g_seh_jmp) == 0) {
                dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &dob, &dst);
            }
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "H15C-17b DmoTearOff SetLength SEH caught=%ld", (long)g_seh_caught);
            dmo->lpVtbl->Release(dmo);
        }
        IMFMediaType_Release(in_mt);
        IMFMediaType_Release(out_mt);
        IMFTransform_Release(res);
    }

    /* 17c: Video ColorConvertDMO ProcessOutput with unwritable dp */
    IMFTransform *cc = NULL;
    hr = CoCreateInstance(&L_CLSID_CColorConvertDMO, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&cc);
    if (SUCCEEDED(hr) && cc) {
        IMFMediaType *in_mt = make_video_mt(&MFVideoFormat_RGB32, 4, 4);
        IMFMediaType *out_mt = make_video_mt(&MFVideoFormat_ARGB32, 4, 4);
        IMFTransform_SetInputType(cc, 0, in_mt, 0);
        IMFTransform_SetOutputType(cc, 0, out_mt, 0);
        BYTE px[64]; memset(px, 0x33, sizeof(px));
        IMFSample *in_s = make_sample(px, sizeof(px), 0, 333333);
        IMFTransform_ProcessInput(cc, 0, in_s, 0);
        IMFSample_Release(in_s);
        /* 17c-1: NULL dp -> E_POINTER (no AV) + Unlock */
        BadMFBuf bbuf_null = { { &g_bmb_vtbl }, 1, 0, NULL, 4096, 0 };
        IMFSample *out_s_null = NULL;
        MFCreateSample(&out_s_null);
        IMFSample_AddBuffer(out_s_null, &bbuf_null.iface);
        MFT_OUTPUT_DATA_BUFFER ob = { 0, out_s_null, 0, NULL };
        DWORD st = 0;
        HRESULT phr = S_OK;
        g_seh_tid = GetCurrentThreadId();
        g_av_caught = 0;
        g_catch_av = 1;
        if (setjmp(g_seh_jmp) == 0) {
            phr = IMFTransform_ProcessOutput(cc, 0, 1, &ob, &st);
        }
        g_catch_av = 0;
        g_seh_tid = 0;
        CHECK(g_av_caught == 0, "H15C-17c video ProcessOutput faulted on NULL dp!");
        CHECK(phr == E_POINTER, "H15C-17c video ProcessOutput NULL dp expected E_POINTER, got 0x%08lx", (unsigned long)phr);
        CHECK(bbuf_null.lock_count == 0, "H15C-17c video ProcessOutput NULL dp leaked lock_count=%ld", (long)bbuf_null.lock_count);
        IMFSample_Release(out_s_null);

        /* 17c-2: non-NULL unwritable dp -> Win11 EXCEPTION_ACCESS_VIOLATION + clean Unlock */
        in_s = make_sample(px, sizeof(px), 0, 333333);
        IMFTransform_ProcessInput(cc, 0, in_s, 0);
        IMFSample_Release(in_s);
        BadMFBuf bbuf = { { &g_bmb_vtbl }, 1, 0, (BYTE *)(uintptr_t)0x1, 4096, 0 };
        IMFSample *out_s = NULL;
        MFCreateSample(&out_s);
        IMFSample_AddBuffer(out_s, &bbuf.iface);
        ob.pSample = out_s; ob.dwStatus = 0; ob.pEvents = NULL;
        st = 0;
        g_seh_tid = GetCurrentThreadId();
        g_av_caught = 0;
        g_catch_av = 1;
        if (setjmp(g_seh_jmp) == 0) {
            IMFTransform_ProcessOutput(cc, 0, 1, &ob, &st);
        }
        g_catch_av = 0;
        g_seh_tid = 0;
        CHECK(g_av_caught == 1, "H15C-17c video ProcessOutput bad dp expected AV, caught=%ld", (long)g_av_caught);
        CHECK(bbuf.lock_count == 0, "H15C-17c video ProcessOutput leaked lock_count=%ld", (long)bbuf.lock_count);
        IMFSample_Release(out_s);
        IMFMediaType_Release(in_mt);
        IMFMediaType_Release(out_mt);
        IMFTransform_Release(cc);
    }
}

/* =========================================================================
 * Test 6: H15C-18 (MFMediaEngine SetCurrentTime NaN/Inf/1e20 & Shutdown SEH)
 * ========================================================================= */
typedef struct EngineNotify {
    IMFMediaEngineNotify iface;
    LONG refs;
    volatile LONG throw_on_release;
} EngineNotify;
static HRESULT WINAPI en_qi(IMFMediaEngineNotify *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEngineNotify)) {
        InterlockedIncrement(&((EngineNotify *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI en_addref(IMFMediaEngineNotify *T) { return (ULONG)InterlockedIncrement(&((EngineNotify *)T)->refs); }
static ULONG WINAPI en_release(IMFMediaEngineNotify *T)
{
    EngineNotify *n = (EngineNotify *)T;
    LONG r = InterlockedDecrement(&n->refs);
    if (InterlockedCompareExchange(&n->throw_on_release, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI en_event(IMFMediaEngineNotify *T, DWORD ev, DWORD_PTR p1, DWORD p2)
{ (void)T;(void)ev;(void)p1;(void)p2; return S_OK; }
static IMFMediaEngineNotifyVtbl g_en_vtbl = { en_qi, en_addref, en_release, en_event };

static void test_h15c18_mfengine(void)
{
    IMFMediaEngineClassFactory *cf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMFMediaEngineClassFactory, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "H15C-18 CoCreate MFMediaEngineClassFactory hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !cf) return;

    EngineNotify en = { { &g_en_vtbl }, 1, 0 };
    IMFAttributes *attrs = NULL;
    MFCreateAttributes(&attrs, 1);
    IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&en.iface);
    IMFMediaEngine *eng = NULL;
    hr = IMFMediaEngineClassFactory_CreateInstance(cf, 0, attrs, &eng);
    IMFAttributes_Release(attrs);
    CHECK(SUCCEEDED(hr) && eng != NULL, "H15C-18 CreateInstance hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && eng) {
        /* 18a: NaN, +Inf, -Inf, 1e20 while duration_ is NaN */
        CHECK(IMFMediaEngine_SetCurrentTime(eng, (double)NAN) == E_INVALIDARG, "H15C-18a SetCurrentTime(NaN)");
        CHECK(IMFMediaEngine_SetCurrentTime(eng, (double)INFINITY) == E_INVALIDARG, "H15C-18a SetCurrentTime(+Inf)");
        CHECK(IMFMediaEngine_SetCurrentTime(eng, -(double)INFINITY) == E_INVALIDARG, "H15C-18a SetCurrentTime(-Inf)");
        CHECK(IMFMediaEngine_SetCurrentTime(eng, 1e20) == E_INVALIDARG, "H15C-18a SetCurrentTime(1e20)");
        double cur = IMFMediaEngine_GetCurrentTime(eng);
        CHECK(cur >= 0.0 && cur < 1.0, "H15C-18a GetCurrentTime corrupted after bad seeks: %.3f", cur);

        /* 18b: SEH during Shutdown() drop_notify must still decrement SELF_REFS (16) */
        en.throw_on_release = 1;
        g_seh_tid = GetCurrentThreadId();
        g_seh_caught = 0;
        g_catch_av = 0;
        if (setjmp(g_seh_jmp) == 0) {
            IMFMediaEngine_Shutdown(eng);
        }
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "H15C-18b Shutdown SEH caught=%ld", (long)g_seh_caught);
        ULONG rem = IMFMediaEngine_Release(eng);
        CHECK(rem == 0, "H15C-18b Shutdown SEH leaked SELF_REFS! Release() returned %lu (expected 0)", (unsigned long)rem);
        CHECK(en.refs == 1, "H15C-18b Shutdown SEH leaked notify ref! en.refs=%ld (expected 1)", (long)en.refs);
    }
    IMFMediaEngineClassFactory_Release(cf);
}

/* =========================================================================
 * Test 7: H15C-19 (MediaSource::worker ExitThread + MFPlay lifecycle)
 * ========================================================================= */
static void make_pcm_wav(BYTE *buf, ULONG total_size)
{
    ULONG data_sz = total_size - 44;
    memset(buf, 0, total_size);
    memcpy(buf + 0, "RIFF", 4); put_le32(buf + 4, total_size - 8);
    memcpy(buf + 8, "WAVE", 4); memcpy(buf + 12, "fmt ", 4);
    put_le32(buf + 16, 16); put_le16(buf + 20, 1); put_le16(buf + 22, 1);
    put_le32(buf + 24, 8000); put_le32(buf + 28, 16000);
    put_le16(buf + 32, 2); put_le16(buf + 34, 16);
    memcpy(buf + 36, "data", 4); put_le32(buf + 40, data_sz);
}

static void test_h15c19_mfsource_worker_exit(void)
{
    ULONG wav_sz = 44 + 1024 * 1024;
    BYTE *wav = (BYTE *)malloc(wav_sz);
    if (!wav) { CHECK(0, "H15C-19 malloc"); return; }
    make_pcm_wav(wav, wav_sz);
    MemBS bs;
    mbs_init(&bs, wav, wav_sz, 0);
    bs.non_seekable = 1;
    bs.read_entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    bs.read_go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    IMFSourceResolver *res = NULL;
    HRESULT hr = MFCreateSourceResolver(&res);
    CHECK(SUCCEEDED(hr) && res != NULL, "H15C-19 MFCreateSourceResolver hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && res) {
        MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
        IUnknown *unk = NULL;
        hr = IMFSourceResolver_CreateObjectFromByteStream(res, &bs.iface, L"test.wav",
            MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk);
        CHECK(SUCCEEDED(hr) && unk != NULL, "H15C-19 CreateObjectFromByteStream hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && unk) {
            IMFMediaSource *src = NULL;
            hr = IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&src);
            IUnknown_Release(unk);
            if (SUCCEEDED(hr) && src) {
                IMFPresentationDescriptor *pd = NULL;
                if (SUCCEEDED(IMFMediaSource_CreatePresentationDescriptor(src, &pd)) && pd) {
                    IMFPresentationDescriptor_SelectStream(pd, 0);
                    PROPVARIANT pv; PropVariantInit(&pv);
                    static const GUID zero_guid = {0};
                    if (SUCCEEDED(IMFMediaSource_Start(src, pd, &zero_guid, &pv))) {
                        IMFMediaEvent *ev = NULL;
                        IMFMediaStream *ms = NULL;
                        for (int i = 0; i < 4 && !ms; i++) {
                            if (FAILED(IMFMediaSource_GetEvent(src, 0, &ev)) || !ev) break;
                            MediaEventType et = 0;
                            IMFMediaEvent_GetType(ev, &et);
                            if (et == MENewStream) {
                                PROPVARIANT v; PropVariantInit(&v);
                                if (SUCCEEDED(IMFMediaEvent_GetValue(ev, &v)) && v.vt == VT_UNKNOWN && v.punkVal) {
                                    IUnknown_QueryInterface(v.punkVal, &IID_IMFMediaStream, (void **)&ms);
                                }
                                PropVariantClear(&v);
                            }
                            IMFMediaEvent_Release(ev);
                        }
                        if (ms) {
                            /* Arm reentrant Shutdown (sets pending_close_=true) + ExitThread on Read
                             * inside MediaSource::worker after draining FFmpeg's internal buffer. */
                            bs.hook_src = src;
                            bs.exit_on_read = 1;
                            HRESULT rhr = S_OK;
                            for (int q = 0; q < 300; q++) {
                                rhr = IMFMediaStream_RequestSample(ms, NULL);
                                if (FAILED(rhr)) break;
                                if (WaitForSingleObject(bs.read_entered_ev, 0) == WAIT_OBJECT_0) break;
                            }
                            DWORD wr = WaitForSingleObject(bs.read_entered_ev, 2000);
                            CHECK(wr == WAIT_OBJECT_0, "H15C-19 worker never entered bs::Read (rhr=0x%08lx pos=%llu reads=%ld)",
                                  (unsigned long)rhr, (unsigned long long)bs.pos, (long)bs.read_count);
                            /* Let worker ExitThread(0) */
                            SetEvent(bs.read_go_ev);
                            /* Give worker thread a moment to finish ExitThread unwind before final Release */
                            Sleep(50);
                            IMFMediaStream_Release(ms);
                        }
                    }
                    IMFPresentationDescriptor_Release(pd);
                }
                IMFMediaSource_Shutdown(src);
                IMFMediaSource_Release(src);
                CHECK(bs.refs == 1, "H15C-19 MediaSource::worker ExitThread leaked MediaSource/bs! bs.refs=%ld", (long)bs.refs);
            }
        }
        IMFSourceResolver_Release(res);
    }
    CloseHandle(bs.read_entered_ev);
    CloseHandle(bs.read_go_ev);
    free(wav);
}

/* =========================================================================
 * Test 8: H15C-22 (BufferWrapper::Lock out-pointer probes)
 * ========================================================================= */
static void test_h15c22_bufwrap_and_crop(void)
{
    IMFMediaBuffer *inner = NULL, *wrap = NULL;
    HRESULT hr = MFCreateMemoryBuffer(64, &inner);
    CHECK(SUCCEEDED(hr) && inner != NULL, "H15C-22 MFCreateMemoryBuffer hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && inner) {
        IMFMediaBuffer_SetCurrentLength(inner, 64);
        hr = MFCreateMediaBufferWrapper(inner, 8, 32, &wrap);
        CHECK(SUCCEEDED(hr) && wrap != NULL, "H15C-22 MFCreateMediaBufferWrapper hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && wrap) {
            BYTE *p = NULL;
            HRESULT hr1 = S_OK, hr2 = S_OK;
            g_seh_tid = GetCurrentThreadId();
            g_av_caught = 0;
            g_catch_av = 1;
            if (setjmp(g_seh_jmp) == 0) hr1 = IMFMediaBuffer_Lock(wrap, &p, (DWORD *)(uintptr_t)0x1, NULL);
            if (setjmp(g_seh_jmp) == 0) hr2 = IMFMediaBuffer_Lock(wrap, &p, NULL, (DWORD *)(uintptr_t)0x1);
            g_catch_av = 0;
            g_seh_tid = 0;
            CHECK(g_av_caught == 0, "H15C-22 BufferWrapper::Lock faulted on bad max/cur pointer! av=%ld", (long)g_av_caught);
            CHECK(hr1 == E_POINTER, "H15C-22 Lock(bad max) expected E_POINTER, got 0x%08lx", (unsigned long)hr1);
            CHECK(hr2 == E_POINTER, "H15C-22 Lock(bad cur) expected E_POINTER, got 0x%08lx", (unsigned long)hr2);
            /* Valid lock still works cleanly */
            DWORD mx = 0, cu = 0;
            CHECK(IMFMediaBuffer_Lock(wrap, &p, &mx, &cu) == S_OK && mx == 32 && cu == 32, "H15C-22 valid Lock");
            IMFMediaBuffer_Unlock(wrap);
            IMFMediaBuffer_Release(wrap);
        }
        IMFMediaBuffer_Release(inner);
    }

    /* 22b: VideoProcessorMFT 4:2:2 (YUY2) + odd aperture crop sanity via mfav.cpp shift_planes */
    IMFTransform *vp = NULL;
    hr = CoCreateInstance(&L_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&vp);
    if (SUCCEEDED(hr) && vp) {
        IMFMediaType *in_mt = make_video_mt(&MFVideoFormat_YUY2, 8, 4);
        IMFMediaType *out_mt = make_video_mt(&MFVideoFormat_RGB32, 4, 4);
        MFVideoArea area = { {0, 4}, {0, 0}, {4, 4} };
        IMFMediaType_SetBlob(in_mt, &MF_MT_MINIMUM_DISPLAY_APERTURE, (const BYTE *)&area, sizeof(area));
        if (SUCCEEDED(IMFTransform_SetInputType(vp, 0, in_mt, 0)) &&
            SUCCEEDED(IMFTransform_SetOutputType(vp, 0, out_mt, 0))) {
            BYTE yuy2[8 * 4 * 2];
            /* Left half dark (Y=16, U=128, V=128), right half bright (Y=235, U=128, V=128) */
            for (int y = 0; y < 4; y++) {
                for (int x = 0; x < 8; x += 2) {
                    BYTE Y = (x < 4) ? 16 : 235;
                    BYTE *q = yuy2 + (y * 8 + x) * 2;
                    q[0] = Y; q[1] = 128; q[2] = Y; q[3] = 128;
                }
            }
            IMFSample *in_s = make_sample(yuy2, sizeof(yuy2), 0, 333333);
            IMFTransform_ProcessInput(vp, 0, in_s, 0);
            IMFSample_Release(in_s);
            MFT_OUTPUT_DATA_BUFFER ob = { 0, NULL, 0, NULL };
            DWORD st = 0;
            if (SUCCEEDED(IMFTransform_ProcessOutput(vp, 0, 1, &ob, &st)) && ob.pSample) {
                IMFMediaBuffer *obuf = NULL;
                if (SUCCEEDED(IMFSample_ConvertToContiguousBuffer(ob.pSample, &obuf)) && obuf) {
                    BYTE *op = NULL; DWORD olen = 0;
                    if (SUCCEEDED(IMFMediaBuffer_Lock(obuf, &op, NULL, &olen)) && olen >= 16) {
                        CHECK(op[0] > 200 && op[1] > 200 && op[2] > 200,
                              "H15C-22b YUY2 crop pixel expected bright, got (%u,%u,%u)", op[0], op[1], op[2]);
                        IMFMediaBuffer_Unlock(obuf);
                    }
                    IMFMediaBuffer_Release(obuf);
                }
                IMFSample_Release(ob.pSample);
            }
        }
        IMFMediaType_Release(in_mt);
        IMFMediaType_Release(out_mt);
        IMFTransform_Release(vp);
    }
}

/* =========================================================================
 * Test 9: H15C-23 (SinkWriter::WriteSample SEH sample ref leak) + H15C-10 sanity
 * ========================================================================= */
typedef struct ThrowSample {
    IMFSample iface;
    LONG refs;
    volatile LONG throw_gettime;
    volatile LONG throw_release;
} ThrowSample;
static HRESULT WINAPI ts_qi(IMFSample *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes) || IsEqualIID(r, &IID_IMFSample)) {
        InterlockedIncrement(&((ThrowSample *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IMFSample *T) { return (ULONG)InterlockedIncrement(&((ThrowSample *)T)->refs); }
static ULONG WINAPI ts_release(IMFSample *T)
{
    ThrowSample *s = (ThrowSample *)T;
    LONG r = InterlockedDecrement(&s->refs);
    if (InterlockedCompareExchange(&s->throw_release, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI ts_e1(IMFSample *T) { (void)T; return E_NOTIMPL; }
static HRESULT WINAPI ts_gettime(IMFSample *T, LONGLONG *t)
{
    ThrowSample *s = (ThrowSample *)T;
    if (InterlockedCompareExchange(&s->throw_gettime, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *t = 0;
    return S_OK;
}
static HRESULT WINAPI ts_getdur(IMFSample *T, LONGLONG *d) { (void)T; *d = 10000; return S_OK; }
static HRESULT WINAPI ts_getbufcnt(IMFSample *T, DWORD *n) { (void)T; *n = 1; return S_OK; }
static HRESULT WINAPI ts_gettotlen(IMFSample *T, DWORD *l) { (void)T; *l = 64; return S_OK; }
static IMFSampleVtbl g_ts_vtbl;

typedef struct MfpCb {
    IMFPMediaPlayerCallback iface;
    LONG refs;
    volatile LONG throw_on_set;
    volatile LONG seen_set;
    HANDLE got_ev;
} MfpCb;
static HRESULT WINAPI mfpcb_qi(IMFPMediaPlayerCallback *T, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFPMediaPlayerCallback)) {
        InterlockedIncrement(&((MfpCb *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mfpcb_addref(IMFPMediaPlayerCallback *T) { return (ULONG)InterlockedIncrement(&((MfpCb *)T)->refs); }
static ULONG WINAPI mfpcb_release(IMFPMediaPlayerCallback *T) { return (ULONG)InterlockedDecrement(&((MfpCb *)T)->refs); }
static void WINAPI mfpcb_event(IMFPMediaPlayerCallback *T, MFP_EVENT_HEADER *hdr)
{
    MfpCb *c = (MfpCb *)T;
    if (hdr && hdr->eEventType == MFP_EVENT_TYPE_MEDIAITEM_SET) {
        InterlockedIncrement(&c->seen_set);
        if (c->got_ev) SetEvent(c->got_ev);
        if (InterlockedCompareExchange(&c->throw_on_set, 0, 1) == 1)
            RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
}
static IMFPMediaPlayerCallbackVtbl g_mfpcb_vtbl = { mfpcb_qi, mfpcb_addref, mfpcb_release, mfpcb_event };

static void test_h15c19_mfplay_seh(void)
{
    typedef HRESULT (WINAPI *PFN_MFPCreateMediaPlayer)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);
    HMODULE hmfp = LoadLibraryA("mfplay.dll");
    CHECK(hmfp != NULL, "H15C-19b LoadLibraryA(mfplay.dll)");
    if (!hmfp) return;
    PFN_MFPCreateMediaPlayer pCreate = (PFN_MFPCreateMediaPlayer)(void *)GetProcAddress(hmfp, "MFPCreateMediaPlayer");
    CHECK(pCreate != NULL, "H15C-19b GetProcAddress(MFPCreateMediaPlayer)");
    if (!pCreate) return;

    BYTE wav[44 + 4096];
    make_pcm_wav(wav, sizeof(wav));
    MemBS bs;
    mbs_init(&bs, wav, sizeof(wav), 0);

    MfpCb cb = { { &g_mfpcb_vtbl }, 1, 1, 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
    IMFPMediaPlayer *player = NULL;
    HRESULT hr = pCreate(NULL, FALSE, 0, &cb.iface, NULL, &player);
    CHECK(SUCCEEDED(hr) && player != NULL, "H15C-19b MFPCreateMediaPlayer hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && player) {
        IMFPMediaItem *item = NULL;
        hr = IMFPMediaPlayer_CreateMediaItemFromObject(player, (IUnknown *)&bs.iface, TRUE, 0, &item);
        CHECK(SUCCEEDED(hr) && item != NULL, "H15C-19b CreateMediaItemFromObject hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && item) {
            hr = IMFPMediaPlayer_SetMediaItem(player, item);
            CHECK(SUCCEEDED(hr), "H15C-19b SetMediaItem hr=0x%08lx", (unsigned long)hr);
            /* Pump thread message queue inside VEH+longjmp so WM_MFP_EVENT invokes OnMediaPlayerEvent on this thread */
            g_seh_tid = GetCurrentThreadId();
            g_seh_caught = 0;
            g_catch_av = 0;
            DWORD deadline = GetTickCount() + 2000;
            while (!cb.seen_set && GetTickCount() < deadline) {
                MSG msg;
                if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                    if (setjmp(g_seh_jmp) == 0) {
                        DispatchMessageW(&msg);
                    }
                } else {
                    MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
                }
            }
            g_seh_tid = 0;
            CHECK(cb.seen_set >= 1 && g_seh_caught == 1,
                  "H15C-19b OnMediaPlayerEvent SEH seen=%ld caught=%ld", (long)cb.seen_set, (long)g_seh_caught);
            IMFPMediaPlayer_Shutdown(player);
            ULONG prem = IMFPMediaPlayer_Release(player);
            CHECK(prem == 0, "H15C-19b player leaked after event SEH: prem=%lu", (unsigned long)prem);
            ULONG irem = IMFPMediaItem_Release(item);
            CHECK(irem == 0, "H15C-19b MediaItem leaked after OnMediaPlayerEvent SEH: irem=%lu", (unsigned long)irem);
        } else {
            IMFPMediaPlayer_Shutdown(player);
            IMFPMediaPlayer_Release(player);
        }
    }
    CloseHandle(cb.got_ev);
}

static void test_h15c23_writer_and_h15c10(void)
{
    /* Fill ThrowSample vtable with non-null callable stubs (slot 0..45) */
    void **vt = (void **)&g_ts_vtbl;
    for (size_t i = 0; i < sizeof(g_ts_vtbl) / sizeof(void *); i++) vt[i] = (void *)ts_e1;
    g_ts_vtbl.QueryInterface = ts_qi;
    g_ts_vtbl.AddRef = ts_addref;
    g_ts_vtbl.Release = ts_release;
    g_ts_vtbl.GetSampleTime = ts_gettime;
    g_ts_vtbl.GetSampleDuration = ts_getdur;
    g_ts_vtbl.GetBufferCount = ts_getbufcnt;
    g_ts_vtbl.GetTotalLength = ts_gettotlen;

    /* Review finding #1: Sink::Shutdown with queued guest IMFSample throwing on Release() ->
     * remaining queued sample MUST still be released AND RemoveClockStateSink MUST still run! */
    {
        IMFMediaType *pmt = make_pcm_mt(44100, 2, 16);
        DummyGrabCb gcb = { { &g_dg_vtbl }, 1 };
        IMFActivate *act = NULL;
        if (SUCCEEDED(MFCreateSampleGrabberSinkActivate(pmt, &gcb.iface, &act)) && act) {
            IMFMediaSink *gsink = NULL;
            HRESULT ahr = IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&gsink);
            IMFActivate_Release(act);
            if (SUCCEEDED(ahr) && gsink) {
                ThrowClock clk = { { &g_tc_vtbl }, 1, 0, 0 };
                IMFMediaSink_SetPresentationClock(gsink, &clk.iface);
                IMFStreamSink *ss = NULL;
                if (SUCCEEDED(IMFMediaSink_GetStreamSinkByIndex(gsink, 0, &ss)) && ss) {
                    IMFClockStateSink *css = NULL;
                    if (SUCCEEDED(IMFMediaSink_QueryInterface(gsink, &IID_IMFClockStateSink, (void **)&css)) && css) {
                        IMFClockStateSink_OnClockPause(css, 0);
                        IMFClockStateSink_Release(css);
                    }
                    ThrowSample s1 = { { &g_ts_vtbl }, 1, 0, 1 };
                    ThrowSample s2 = { { &g_ts_vtbl }, 1, 0, 0 };
                    HRESULT p1 = IMFStreamSink_ProcessSample(ss, &s1.iface);
                    HRESULT p2 = IMFStreamSink_ProcessSample(ss, &s2.iface);
                    CHECK(SUCCEEDED(p1) && SUCCEEDED(p2), "H15C-23 rev1 queue samples p1=0x%08lx p2=0x%08lx",
                          (unsigned long)p1, (unsigned long)p2);
                    g_seh_tid = GetCurrentThreadId();
                    g_seh_caught = 0;
                    g_catch_av = 0;
                    if (setjmp(g_seh_jmp) == 0) {
                        IMFMediaSink_Shutdown(gsink);
                    }
                    g_seh_tid = 0;
                    CHECK(g_seh_caught == 1, "H15C-23 rev1 queued sample Release SEH caught=%ld", (long)g_seh_caught);
                    CHECK(s2.refs == 1, "H15C-23 rev1 leaked second queued sample: s2.refs=%ld", (long)s2.refs);
                    CHECK(clk.remove_called == 1, "H15C-23 rev1 RemoveClockStateSink skipped on sample SEH!");
                    CHECK(clk.refs == 1, "H15C-23 rev1 leaked clock ref: clk.refs=%ld", (long)clk.refs);
                    IMFStreamSink_Release(ss);
                }
                ULONG rem = IMFMediaSink_Release(gsink);
                CHECK(rem == 0, "H15C-23 rev1 leaked Sink ref: rem=%lu", (unsigned long)rem);
            }
        }
        if (pmt) IMFMediaType_Release(pmt);
    }

    /* Create SinkWriter on an ArchiveMediaSink (MP4) */
    MemBS bs;
    mbs_init(&bs, NULL, 0, 1);
    IMFMediaType *amt = make_aac_mt();
    IMFMediaSink *sink = NULL;
    HRESULT hr = MFCreateMPEG4MediaSink(&bs.iface, NULL, amt, &sink);
    if (SUCCEEDED(hr) && sink) {
        IMFSinkWriter *sw = NULL;
        hr = MFCreateSinkWriterFromMediaSink(sink, NULL, &sw);
        CHECK(SUCCEEDED(hr) && sw != NULL, "H15C-23 MFCreateSinkWriterFromMediaSink hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && sw) {
            DWORD idx = 0;
            hr = IMFSinkWriter_AddStream(sw, amt, &idx);
            if (SUCCEEDED(hr)) hr = IMFSinkWriter_BeginWriting(sw);
            if (SUCCEEDED(hr)) {
                ThrowSample tsmp = { { &g_ts_vtbl }, 1, 1, 0 };
                g_seh_tid = GetCurrentThreadId();
                g_seh_caught = 0;
                g_catch_av = 0;
                if (setjmp(g_seh_jmp) == 0) {
                    IMFSinkWriter_WriteSample(sw, idx, &tsmp.iface);
                }
                g_seh_tid = 0;
                CHECK(g_seh_caught == 1, "H15C-23 WriteSample SEH caught=%ld", (long)g_seh_caught);
                CHECK(tsmp.refs == 1, "H15C-23 WriteSample SEH leaked sample ref! tsmp.refs=%ld (expected 1)", (long)tsmp.refs);
            }
            IMFSinkWriter_Release(sw);
        }
        IMFMediaSink_Shutdown(sink);
        IMFMediaSink_Release(sink);
    }
    free(bs.buf);

    /* Review finding #4: Writer::process_sample + audio_sample with unwritable guest buffer pointer -> E_POINTER, no crash/leak */
    {
        MemBS wbs;
        mbs_init(&wbs, NULL, 0, 1);
        IMFSinkWriter *sw = NULL;
        HRESULT whr = MFCreateSinkWriterFromURL(L".mp4", &wbs.iface, NULL, &sw);
        if (SUCCEEDED(whr) && sw) {
            DWORD idx = 0;
            IMFMediaType *pcm = make_pcm_mt(44100, 2, 16);
            whr = IMFSinkWriter_AddStream(sw, amt, &idx);
            if (SUCCEEDED(whr)) whr = IMFSinkWriter_SetInputMediaType(sw, idx, pcm, NULL);
            if (SUCCEEDED(whr)) whr = IMFSinkWriter_BeginWriting(sw);
            if (SUCCEEDED(whr)) {
                BadMFBuf bbuf = { { &g_bmb_vtbl }, 1, 0, (BYTE *)(uintptr_t)0x1, 4096, 1024 };
                IMFSample *bsmp = NULL;
                MFCreateSample(&bsmp);
                IMFSample_AddBuffer(bsmp, &bbuf.iface);
                IMFSample_SetSampleTime(bsmp, 0);
                IMFSample_SetSampleDuration(bsmp, 58049);
                HRESULT whr2 = IMFSinkWriter_WriteSample(sw, idx, bsmp);
                IMFSample_Release(bsmp);
                HRESULT fhr = IMFSinkWriter_Finalize(sw);
                CHECK(whr2 == S_OK || whr2 == E_POINTER, "H15C-23 rev4 WriteSample unexpected hr=0x%08lx", (unsigned long)whr2);
                CHECK(fhr == E_POINTER, "H15C-23 rev4 audio_sample bad ptr Finalize expected E_POINTER, got 0x%08lx", (unsigned long)fhr);
                CHECK(bbuf.lock_count == 0, "H15C-23 rev4 audio_sample leaked lock_count=%ld", (long)bbuf.lock_count);
                CHECK(bbuf.refs == 1, "H15C-23 rev4 process_sample leaked buffer ref! refs=%ld", (long)bbuf.refs);
            }
            if (pcm) IMFMediaType_Release(pcm);
            IMFSinkWriter_Release(sw);
        }
        free(wbs.buf);
    }

    /* H15C-10 sanity: StreamDescriptor, PresentationDescriptor, GetInputAvailableType across MFTs */
    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    CHECK(MFCreateStreamDescriptor(0, 1, &amt, &sd) == S_OK && sd != NULL, "H15C-10 MFCreateStreamDescriptor");
    if (sd) {
        CHECK(MFCreatePresentationDescriptor(1, &sd, &pd) == S_OK && pd != NULL, "H15C-10 MFCreatePresentationDescriptor");
        if (pd) IMFPresentationDescriptor_Release(pd);
        IMFStreamDescriptor_Release(sd);
    }
    const GUID *mfts[] = { &L_CLSID_CMP3DecMediaObject, &L_CLSID_CResamplerMediaObject, &L_CLSID_CColorConvertDMO };
    for (size_t i = 0; i < sizeof(mfts) / sizeof(mfts[0]); i++) {
        IMFTransform *m = NULL;
        if (SUCCEEDED(CoCreateInstance(mfts[i], NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&m)) && m) {
            IMFMediaType *avt = NULL;
            CHECK(SUCCEEDED(IMFTransform_GetInputAvailableType(m, 0, 0, &avt)) && avt != NULL,
                  "H15C-10 GetInputAvailableType[%u]", (unsigned)i);
            if (avt) IMFMediaType_Release(avt);
            IMFTransform_Release(m);
        }
    }
    if (amt) IMFMediaType_Release(amt);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    test_h15c1_and_23_archive_sink();
    test_h15c23_sink_shutdown_seh();
    test_h15c3_audio_switch();
    test_h15c8_dxgi_seh();
    test_h15c17_mft_processoutput();
    test_h15c18_mfengine();
    test_h15c19_mfsource_worker_exit();
    test_h15c19_mfplay_seh();
    test_h15c22_bufwrap_and_crop();
    test_h15c23_writer_and_h15c10();

    MFShutdown();
    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        fprintf(stderr, "TEST_H15C_MF_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15C_MF_1440 OK\n");
    return 0;
}
