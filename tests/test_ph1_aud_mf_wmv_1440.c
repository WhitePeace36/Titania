/* Regression test for PerfHunt 1 Media Foundation / WMVCore / DXGI / DirectShow fixes:
 *   - PH1-AUD-03: SourceReader, MediaSource, and WmCore (IWMSyncReader) do not hold state lock
 *     across blocking guest IMFByteStream::Read / IStream::Read or FFmpeg decode/demux.
 *   - PH1-AUD-04: mfdxgi.cpp pools D3D11_QUERY_EVENT per TtTexturePool slot (no per-frame CreateQuery)
 *     and defers GetData() wait out of ReadSample until IMFDXGIBuffer::GetResource handoff.
 *   - PH1-AUD-09: mfav.cpp direct-plane copy fast path, narrow-width tt_av_scale scratch reuse,
 *     zero-extra-copy swr_convert audio + EOS flush, and SourceReader DXGI reusable stage buffer.
 *   - PH1-AUD-13: DirectShow AudioRenderer (DirectSound large-chunk write + WaveOut prepared WAVEHDR pool).
 *   - PH1-AUD-14: mfsource.cpp zero-IoLeaveToken multi-packet demux; mfsinks.cpp SAR hoisted channel
 *     volume, off-lock Start(), and event-driven WASAPI wakeup. */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <dshow.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(expr, want) do { \
    HRESULT _hr = (expr); \
    if (_hr != (HRESULT)(want)) { \
        printf("FAIL line %d: %s -> 0x%08lx (want 0x%08lx)\n", __LINE__, #expr, (unsigned long)_hr, (unsigned long)(want)); \
        fails++; \
    } \
} while (0)

static const GUID kGuidNull = { 0 };
DEFINE_GUID(kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 0x39dbd44d, 0x2e44, 0x4931, 0xa4, 0xc8, 0x35, 0x2d, 0x3d, 0xc4, 0x21, 0x15);
DEFINE_GUID(kMF_SOURCE_READER_D3D_MANAGER,     0xec822da2, 0xe1e9, 0x4b29, 0xa0, 0xd8, 0x56, 0x3c, 0x71, 0x9f, 0x52, 0x69);
DEFINE_GUID(kMF_SOURCE_READER_ASYNC_CALLBACK,  0x1e3dbeac, 0xbb43, 0x4c35, 0xb5, 0x07, 0xcd, 0x64, 0x44, 0x64, 0xc9, 0x65);
DEFINE_GUID(kMF_PD_DURATION,                   0x6c990d33, 0xbb8e, 0x477a, 0x85, 0x98, 0x0d, 0x5d, 0x96, 0xfc, 0xd8, 0x8a);
DEFINE_GUID(kMR_AUDIO_POLICY_SERVICE,          0x911fd737, 0x6775, 0x4ab0, 0xa6, 0x14, 0x29, 0xae, 0x60, 0x1a, 0x00, 0x20);
DEFINE_GUID(kMR_STREAM_VOLUME_SERVICE,         0xf8b5fa2f, 0x32ef, 0x46f5, 0xb1, 0x72, 0x13, 0x21, 0x21, 0x2f, 0xb2, 0xc4);
DEFINE_GUID(kIID_IMFAudioStreamVolume,         0x76b1bbdb, 0x4ec8, 0x4f36, 0xb1, 0x06, 0x70, 0xa9, 0x31, 0x6d, 0xf5, 0x93);

/* ---- Minimal in-memory AVI generator (uncompressed BGR24 video + 16-bit PCM stereo audio) ---- */
static void put_u16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put_u32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static BYTE *build_test_avi(int w, int h, int nframes, int with_audio, size_t *out_len)
{
    DWORD vid_sz = (DWORD)(w * h * 3);
    DWORD aud_samples = 1024;
    DWORD aud_sz = with_audio ? aud_samples * 4 : 0; /* 16-bit stereo */
    DWORD nstreams = with_audio ? 2 : 1;
    DWORD movi_body = 4; /* "movi" */
    for (int f = 0; f < nframes; f++) {
        movi_body += 8 + vid_sz;
        if (with_audio) movi_body += 8 + aud_sz;
    }
    DWORD idx_cnt = (DWORD)(nframes * (with_audio ? 2 : 1));
    DWORD idx_sz = idx_cnt * 16;
    DWORD strl_v_body = 4 + (8 + 56) + (8 + 40);
    DWORD strl_a_body = with_audio ? (4 + (8 + 56) + (8 + 18)) : 0;
    DWORD hdrl_body = 4 + (8 + 56) + (8 + strl_v_body) + (with_audio ? (8 + strl_a_body) : 0);
    DWORD riff_body = 4 + (8 + hdrl_body) + (8 + movi_body) + (8 + idx_sz);
    size_t total = 8 + riff_body;
    BYTE *buf = (BYTE *)calloc(1, total);
    if (!buf) return NULL;
    BYTE *p = buf;
    memcpy(p, "RIFF", 4); put_u32(p + 4, riff_body); memcpy(p + 8, "AVI ", 4); p += 12;
    /* hdrl */
    memcpy(p, "LIST", 4); put_u32(p + 4, hdrl_body); memcpy(p + 8, "hdrl", 4); p += 12;
    memcpy(p, "avih", 4); put_u32(p + 4, 56); p += 8;
    put_u32(p + 0, 33333);           /* dwMicroSecPerFrame */
    put_u32(p + 12, 0x10);           /* AVIF_HASINDEX */
    put_u32(p + 16, (DWORD)nframes); /* dwTotalFrames */
    put_u32(p + 24, nstreams);       /* dwStreams */
    put_u32(p + 28, vid_sz);         /* dwSuggestedBufferSize */
    put_u32(p + 32, (DWORD)w);
    put_u32(p + 36, (DWORD)h);
    p += 56;
    /* video strl */
    memcpy(p, "LIST", 4); put_u32(p + 4, strl_v_body); memcpy(p + 8, "strl", 4); p += 12;
    memcpy(p, "strh", 4); put_u32(p + 4, 56); p += 8;
    memcpy(p + 0, "vids", 4);
    put_u32(p + 20, 1);              /* dwScale */
    put_u32(p + 24, 30);             /* dwRate */
    put_u32(p + 32, (DWORD)nframes); /* dwLength */
    put_u32(p + 36, vid_sz);
    put_u16(p + 52, (WORD)w); put_u16(p + 54, (WORD)h);
    p += 56;
    memcpy(p, "strf", 4); put_u32(p + 4, 40); p += 8;
    put_u32(p + 0, 40);
    put_u32(p + 4, (DWORD)w);
    put_u32(p + 8, (DWORD)(-h));     /* top-down BGR24 */
    put_u16(p + 12, 1);
    put_u16(p + 14, 24);
    put_u32(p + 20, vid_sz);
    p += 40;
    /* audio strl */
    if (with_audio) {
        memcpy(p, "LIST", 4); put_u32(p + 4, strl_a_body); memcpy(p + 8, "strl", 4); p += 12;
        memcpy(p, "strh", 4); put_u32(p + 4, 56); p += 8;
        memcpy(p + 0, "auds", 4);
        put_u32(p + 20, 4);              /* dwScale = nBlockAlign */
        put_u32(p + 24, 44100 * 4);      /* dwRate = nAvgBytesPerSec */
        put_u32(p + 32, (DWORD)(nframes * aud_samples));
        put_u32(p + 36, aud_sz);
        put_u32(p + 44, 4);              /* dwSampleSize */
        p += 56;
        memcpy(p, "strf", 4); put_u32(p + 4, 18); p += 8;
        put_u16(p + 0, 1);               /* WAVE_FORMAT_PCM */
        put_u16(p + 2, 2);               /* channels */
        put_u32(p + 4, 44100);           /* sample rate */
        put_u32(p + 8, 44100 * 4);       /* avg bytes/sec */
        put_u16(p + 12, 4);              /* block align */
        put_u16(p + 14, 16);             /* bits */
        put_u16(p + 16, 0);              /* cbSize */
        p += 18;
    }
    /* movi */
    memcpy(p, "LIST", 4); put_u32(p + 4, movi_body); memcpy(p + 8, "movi", 4); p += 12;
    BYTE *movi_start = p - 4;
    DWORD *idx_offs = (DWORD *)malloc(idx_cnt * sizeof(DWORD));
    DWORD *idx_lens = (DWORD *)malloc(idx_cnt * sizeof(DWORD));
    DWORD *idx_fccs = (DWORD *)malloc(idx_cnt * sizeof(DWORD));
    DWORD ii = 0;
    for (int f = 0; f < nframes; f++) {
        idx_offs[ii] = (DWORD)(p - movi_start);
        idx_lens[ii] = vid_sz;
        memcpy(&idx_fccs[ii], "00db", 4);
        ii++;
        memcpy(p, "00db", 4); put_u32(p + 4, vid_sz); p += 8;
        BYTE b = (BYTE)(20 + f * 7), g = (BYTE)(60 + f * 5), r = (BYTE)(100 + f * 3);
        for (int i = 0; i < w * h; i++) { p[i * 3 + 0] = b; p[i * 3 + 1] = g; p[i * 3 + 2] = r; }
        p += vid_sz;
        if (with_audio) {
            idx_offs[ii] = (DWORD)(p - movi_start);
            idx_lens[ii] = aud_sz;
            memcpy(&idx_fccs[ii], "01wb", 4);
            ii++;
            memcpy(p, "01wb", 4); put_u32(p + 4, aud_sz); p += 8;
            int16_t *pcm = (int16_t *)p;
            for (DWORD s = 0; s < aud_samples; s++) {
                int16_t v = (int16_t)((((f * aud_samples + s) & 31) < 16) ? 8192 : -8192);
                pcm[s * 2 + 0] = v;
                pcm[s * 2 + 1] = (int16_t)(-v);
            }
            p += aud_sz;
        }
    }
    memcpy(p, "idx1", 4); put_u32(p + 4, idx_sz); p += 8;
    for (DWORD i = 0; i < idx_cnt; i++) {
        memcpy(p + 0, &idx_fccs[i], 4);
        put_u32(p + 4, 0x10); /* AVIIF_KEYFRAME */
        put_u32(p + 8, idx_offs[i]);
        put_u32(p + 12, idx_lens[i]);
        p += 16;
    }
    free(idx_offs); free(idx_lens); free(idx_fccs);
    *out_len = total;
    return buf;
}

/* ---- Blocking IMFByteStream for PH1-AUD-03 (SourceReader + MediaSource) ---- */
typedef struct {
    IMFByteStream iface;
    LONG refs;
    const BYTE *data;
    QWORD size;
    QWORD pos;
    volatile LONG arm_block;
    volatile LONG blocked_once;
    HANDLE ev_entered;
    HANDLE ev_release;
} BlockBS;

static HRESULT WINAPI bbs_QI(IMFByteStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFByteStream)) {
        *out = s; InterlockedIncrement(&((BlockBS *)s)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bbs_AddRef(IMFByteStream *s) { return (ULONG)InterlockedIncrement(&((BlockBS *)s)->refs); }
static ULONG WINAPI bbs_Release(IMFByteStream *s)
{
    BlockBS *b = (BlockBS *)s;
    ULONG r = (ULONG)InterlockedDecrement(&b->refs);
    if (!r) { CloseHandle(b->ev_entered); CloseHandle(b->ev_release); free(b); }
    return r;
}
static HRESULT WINAPI bbs_GetCaps(IMFByteStream *s, DWORD *c) { (void)s; *c = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI bbs_GetLen(IMFByteStream *s, QWORD *l) { *l = ((BlockBS *)s)->size; return S_OK; }
static HRESULT WINAPI bbs_SetLen(IMFByteStream *s, QWORD l) { (void)s; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI bbs_GetPos(IMFByteStream *s, QWORD *p) { *p = ((BlockBS *)s)->pos; return S_OK; }
static HRESULT WINAPI bbs_SetPos(IMFByteStream *s, QWORD p) { ((BlockBS *)s)->pos = p; return S_OK; }
static HRESULT WINAPI bbs_IsEos(IMFByteStream *s, BOOL *e) { BlockBS *b = (BlockBS *)s; *e = b->pos >= b->size; return S_OK; }
static HRESULT WINAPI bbs_Read(IMFByteStream *s, BYTE *pb, ULONG cb, ULONG *got)
{
    BlockBS *b = (BlockBS *)s;
    if (InterlockedCompareExchange(&b->arm_block, 0, 1) == 1) {
        InterlockedExchange(&b->blocked_once, 1);
        SetEvent(b->ev_entered);
        WaitForSingleObject(b->ev_release, 5000);
    }
    if (b->pos >= b->size) { *got = 0; return S_OK; }
    ULONG n = (b->size - b->pos < cb) ? (ULONG)(b->size - b->pos) : cb;
    memcpy(pb, b->data + b->pos, n);
    b->pos += n;
    *got = n;
    return S_OK;
}
static HRESULT WINAPI bbs_BeginRead(IMFByteStream *s, BYTE *pb, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)s; (void)pb; (void)cb; (void)cbk; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI bbs_EndRead(IMFByteStream *s, IMFAsyncResult *r, ULONG *got) { (void)s; (void)r; (void)got; return E_NOTIMPL; }
static HRESULT WINAPI bbs_Write(IMFByteStream *s, const BYTE *pb, ULONG cb, ULONG *w) { (void)s; (void)pb; (void)cb; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI bbs_BeginWrite(IMFByteStream *s, const BYTE *pb, ULONG cb, IMFAsyncCallback *cbk, IUnknown *st) { (void)s; (void)pb; (void)cb; (void)cbk; (void)st; return E_NOTIMPL; }
static HRESULT WINAPI bbs_EndWrite(IMFByteStream *s, IMFAsyncResult *r, ULONG *w) { (void)s; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI bbs_Seek(IMFByteStream *s, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *np)
{
    BlockBS *b = (BlockBS *)s; (void)f;
    LONGLONG p = (o == msoCurrent) ? (LONGLONG)b->pos + off : off;
    if (p < 0) p = 0;
    b->pos = (QWORD)p;
    if (np) *np = b->pos;
    return S_OK;
}
static HRESULT WINAPI bbs_Flush(IMFByteStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI bbs_Close(IMFByteStream *s) { (void)s; return S_OK; }

static IMFByteStreamVtbl g_bbs_vtbl = {
    bbs_QI, bbs_AddRef, bbs_Release, bbs_GetCaps, bbs_GetLen, bbs_SetLen,
    bbs_GetPos, bbs_SetPos, bbs_IsEos, bbs_Read, bbs_BeginRead, bbs_EndRead,
    bbs_Write, bbs_BeginWrite, bbs_EndWrite, bbs_Seek, bbs_Flush, bbs_Close
};

static BlockBS *make_block_bs(const BYTE *data, size_t size)
{
    BlockBS *b = (BlockBS *)calloc(1, sizeof *b);
    b->iface.lpVtbl = &g_bbs_vtbl;
    b->refs = 1;
    b->data = data;
    b->size = size;
    b->ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    b->ev_release = CreateEventW(NULL, TRUE, FALSE, NULL);
    return b;
}

/* ---- Async SourceReader callback ---- */
typedef struct {
    IMFSourceReaderCallback iface;
    LONG refs;
    volatile LONG sample_cnt;
    volatile LONG flush_cnt;
    HANDLE ev_sample;
    HANDLE ev_flush;
} AsyncSRCallback;

static HRESULT WINAPI asr_QI(IMFSourceReaderCallback *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFSourceReaderCallback)) {
        *out = s; InterlockedIncrement(&((AsyncSRCallback *)s)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI asr_AddRef(IMFSourceReaderCallback *s) { return (ULONG)InterlockedIncrement(&((AsyncSRCallback *)s)->refs); }
static ULONG WINAPI asr_Release(IMFSourceReaderCallback *s)
{
    AsyncSRCallback *c = (AsyncSRCallback *)s;
    ULONG r = (ULONG)InterlockedDecrement(&c->refs);
    if (!r) { CloseHandle(c->ev_sample); CloseHandle(c->ev_flush); free(c); }
    return r;
}
static HRESULT WINAPI asr_OnReadSample(IMFSourceReaderCallback *s, HRESULT hr, DWORD idx, DWORD fl, LONGLONG ts, IMFSample *smp)
{
    AsyncSRCallback *c = (AsyncSRCallback *)s;
    (void)hr; (void)idx; (void)fl; (void)ts; (void)smp;
    InterlockedIncrement(&c->sample_cnt);
    SetEvent(c->ev_sample);
    return S_OK;
}
static HRESULT WINAPI asr_OnFlush(IMFSourceReaderCallback *s, DWORD idx)
{
    AsyncSRCallback *c = (AsyncSRCallback *)s;
    (void)idx;
    InterlockedIncrement(&c->flush_cnt);
    SetEvent(c->ev_flush);
    return S_OK;
}
static HRESULT WINAPI asr_OnEvent(IMFSourceReaderCallback *s, DWORD idx, IMFMediaEvent *ev) { (void)s; (void)idx; (void)ev; return S_OK; }

static IMFSourceReaderCallbackVtbl g_asr_vtbl = {
    asr_QI, asr_AddRef, asr_Release, asr_OnReadSample, asr_OnFlush, asr_OnEvent
};

/* ---- Test 1: PH1-AUD-03 SourceReader non-blocking state/Flush during guest Read ---- */
static void test_ph1_aud_03_source_reader(const BYTE *avi, size_t avi_len)
{
    BlockBS *bs = make_block_bs(avi, avi_len);
    AsyncSRCallback *cb = (AsyncSRCallback *)calloc(1, sizeof *cb);
    cb->iface.lpVtbl = &g_asr_vtbl;
    cb->refs = 1;
    cb->ev_sample = CreateEventW(NULL, FALSE, FALSE, NULL);
    cb->ev_flush = CreateEventW(NULL, TRUE, FALSE, NULL);

    IMFAttributes *attrs = NULL;
    CHECK_HR(MFCreateAttributes(&attrs, 2), S_OK);
    CHECK_HR(IMFAttributes_SetUnknown(attrs, &kMF_SOURCE_READER_ASYNC_CALLBACK, (IUnknown *)&cb->iface), S_OK);

    IMFSourceReader *sr = NULL;
    CHECK_HR(MFCreateSourceReaderFromByteStream(&bs->iface, attrs, &sr), S_OK);
    IMFAttributes_Release(attrs);
    if (!sr) goto done;

    /* Pump frames until arm_block triggers inside AvIo::io_read (past the initial 64 KiB + AVIO buffers). */
    InterlockedExchange(&bs->arm_block, 1);
    for (int i = 0; i < 48; i++) {
        CHECK_HR(IMFSourceReader_ReadSample(sr, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, NULL, NULL, NULL, NULL), S_OK);
        if (WaitForSingleObject(bs->ev_entered, 150) == WAIT_OBJECT_0) break;
        WaitForSingleObject(cb->ev_sample, 500);
    }
    CHECK(bs->blocked_once == 1);
    if (bs->blocked_once == 1) {
        /* While async_worker is blocked inside guest IMFByteStream::Read, state calls + Flush MUST NOT deadlock! */
        DWORD t0 = GetTickCount();
        BOOL sel = FALSE;
        CHECK_HR(IMFSourceReader_GetStreamSelection(sr, 0, &sel), S_OK);
        CHECK(sel == TRUE);
        IMFMediaType *cur = NULL;
        CHECK_HR(IMFSourceReader_GetCurrentMediaType(sr, 0, &cur), S_OK);
        if (cur) IMFMediaType_Release(cur);
        PROPVARIANT pv;
        PropVariantInit(&pv);
        CHECK_HR(IMFSourceReader_GetPresentationAttribute(sr, (DWORD)MF_SOURCE_READER_MEDIASOURCE, &kMF_PD_DURATION, &pv), S_OK);
        PropVariantClear(&pv);
        CHECK_HR(IMFSourceReader_Flush(sr, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM), S_OK);
        DWORD dt = GetTickCount() - t0;
        CHECK(dt < 1500);
    }
    SetEvent(bs->ev_release);
    CHECK(WaitForSingleObject(cb->ev_flush, 5000) == WAIT_OBJECT_0);
    CHECK(cb->flush_cnt >= 1);
    IMFSourceReader_Release(sr);
done:
    IMFSourceReaderCallback_Release(&cb->iface);
    IMFByteStream_Release(&bs->iface);
}

/* ---- Test 2: PH1-AUD-03 & PH1-AUD-14 MediaSource non-blocking state/Pause during guest Read ---- */
static void test_ph1_aud_03_14_media_source(const BYTE *avi, size_t avi_len)
{
    BlockBS *bs = make_block_bs(avi, avi_len);
    IMFSourceResolver *res = NULL;
    CHECK_HR(MFCreateSourceResolver(&res), S_OK);
    MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
    IUnknown *unk = NULL;
    CHECK_HR(IMFSourceResolver_CreateObjectFromByteStream(res, &bs->iface, L"test.avi",
             MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &unk), S_OK);
    IMFSourceResolver_Release(res);
    IMFMediaSource *src = NULL;
    if (unk) {
        CHECK_HR(IUnknown_QueryInterface(unk, &IID_IMFMediaSource, (void **)&src), S_OK);
        IUnknown_Release(unk);
    }
    if (!src) { IMFByteStream_Release(&bs->iface); return; }

    IMFPresentationDescriptor *pd = NULL;
    CHECK_HR(IMFMediaSource_CreatePresentationDescriptor(src, &pd), S_OK);
    PROPVARIANT start;
    PropVariantInit(&start);
    CHECK_HR(IMFMediaSource_Start(src, pd, &kGuidNull, &start), S_OK);

    IMFMediaStream *vstream = NULL;
    for (int i = 0; i < 8 && !vstream; i++) {
        IMFMediaEvent *ev = NULL;
        if (IMFMediaSource_GetEvent(src, 0, &ev) < 0 || !ev) break;
        MediaEventType met = 0;
        IMFMediaEvent_GetType(ev, &met);
        if (met == MENewStream) {
            PROPVARIANT v; PropVariantInit(&v);
            if (IMFMediaEvent_GetValue(ev, &v) >= 0 && v.vt == VT_UNKNOWN && v.punkVal) {
                IMFMediaStream *ms = NULL;
                if (IUnknown_QueryInterface(v.punkVal, &IID_IMFMediaStream, (void **)&ms) == S_OK && ms) {
                    if (!vstream) vstream = ms;
                    else IMFMediaStream_Release(ms);
                }
            }
            PropVariantClear(&v);
        }
        IMFMediaEvent_Release(ev);
    }
    CHECK(vstream != NULL);
    if (vstream) {
        /* Drain stream started event */
        IMFMediaEvent *ev0 = NULL;
        if (IMFMediaStream_GetEvent(vstream, 0, &ev0) == S_OK && ev0) IMFMediaEvent_Release(ev0);

        /* Request samples until blocking read fires past the initial cache blocks */
        InterlockedExchange(&bs->arm_block, 1);
        int reqs = 0;
        for (int i = 0; i < 48; i++) {
            CHECK_HR(IMFMediaStream_RequestSample(vstream, NULL), S_OK);
            reqs++;
            if (WaitForSingleObject(bs->ev_entered, 150) == WAIT_OBJECT_0) break;
            IMFMediaEvent *sev = NULL;
            if (IMFMediaStream_GetEvent(vstream, 0, &sev) == S_OK && sev) {
                IMFMediaEvent_Release(sev);
                reqs--;
            }
        }
        CHECK(bs->blocked_once == 1);
        if (bs->blocked_once == 1) {
            /* While MediaSource::worker is blocked inside av_read_frame -> guest Read,
             * GetCharacteristics, CreatePresentationDescriptor, RequestSample, and Pause MUST NOT deadlock! */
            DWORD t0 = GetTickCount();
            DWORD caps = 0;
            CHECK_HR(IMFMediaSource_GetCharacteristics(src, &caps), S_OK);
            IMFPresentationDescriptor *pd2 = NULL;
            CHECK_HR(IMFMediaSource_CreatePresentationDescriptor(src, &pd2), S_OK);
            if (pd2) IMFPresentationDescriptor_Release(pd2);
            CHECK_HR(IMFMediaStream_RequestSample(vstream, NULL), S_OK);
            CHECK_HR(IMFMediaSource_Pause(src), S_OK);
            DWORD dt = GetTickCount() - t0;
            CHECK(dt < 1500);
        }
        SetEvent(bs->ev_release);
        /* Shutdown while/after I/O completes */
        CHECK_HR(IMFMediaSource_Shutdown(src), S_OK);
        IMFMediaStream_Release(vstream);
    } else {
        IMFMediaSource_Shutdown(src);
    }
    if (pd) IMFPresentationDescriptor_Release(pd);
    IMFMediaSource_Release(src);
    IMFByteStream_Release(&bs->iface);
}

/* ---- Test 3: PH1-AUD-03 WmCore (IWMSyncReader) non-blocking state during guest IStream::Read ---- */
typedef struct {
    IStream iface;
    LONG refs;
    const BYTE *data;
    ULONGLONG size;
    ULONGLONG pos;
    volatile LONG arm_block;
    volatile LONG blocked_once;
    HANDLE ev_entered;
    HANDLE ev_release;
} BlockIStream;

static HRESULT WINAPI bistm_QI(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ISequentialStream) || IsEqualGUID(riid, &IID_IStream)) {
        *out = s; InterlockedIncrement(&((BlockIStream *)s)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bistm_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((BlockIStream *)s)->refs); }
static ULONG WINAPI bistm_Release(IStream *s)
{
    BlockIStream *b = (BlockIStream *)s;
    ULONG r = (ULONG)InterlockedDecrement(&b->refs);
    if (!r) { CloseHandle(b->ev_entered); CloseHandle(b->ev_release); free(b); }
    return r;
}
static HRESULT WINAPI bistm_Read(IStream *s, void *pv, ULONG cb, ULONG *got)
{
    BlockIStream *b = (BlockIStream *)s;
    if (InterlockedCompareExchange(&b->arm_block, 0, 1) == 1) {
        InterlockedExchange(&b->blocked_once, 1);
        SetEvent(b->ev_entered);
        WaitForSingleObject(b->ev_release, 5000);
    }
    ULONG n = (b->pos < b->size) ? (ULONG)((b->size - b->pos < cb) ? (b->size - b->pos) : cb) : 0;
    if (n) memcpy(pv, b->data + b->pos, n);
    b->pos += n;
    if (got) *got = n;
    return n < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI bistm_Write(IStream *s, const void *pv, ULONG cb, ULONG *w) { (void)s; (void)pv; (void)cb; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI bistm_Seek(IStream *s, LARGE_INTEGER move, DWORD org, ULARGE_INTEGER *np)
{
    BlockIStream *b = (BlockIStream *)s;
    LONGLONG base = org == STREAM_SEEK_CUR ? (LONGLONG)b->pos : org == STREAM_SEEK_END ? (LONGLONG)b->size : 0;
    LONGLONG p = base + move.QuadPart;
    if (p < 0) return STG_E_INVALIDFUNCTION;
    b->pos = (ULONGLONG)p;
    if (np) np->QuadPart = b->pos;
    return S_OK;
}
static HRESULT WINAPI bistm_SetSize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI bistm_CopyTo(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI bistm_Commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI bistm_Revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI bistm_Lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI bistm_Unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI bistm_Stat(IStream *s, STATSTG *st, DWORD fl)
{
    BlockIStream *b = (BlockIStream *)s; (void)fl;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = b->size;
    return S_OK;
}
static HRESULT WINAPI bistm_Clone(IStream *s, IStream **o) { (void)s; (void)o; return E_NOTIMPL; }

static IStreamVtbl g_bistm_vtbl = {
    bistm_QI, bistm_AddRef, bistm_Release, bistm_Read, bistm_Write, bistm_Seek,
    bistm_SetSize, bistm_CopyTo, bistm_Commit, bistm_Revert, bistm_Lock, bistm_Unlock,
    bistm_Stat, bistm_Clone
};

/* Minimal IWMSyncReader vtable (exact SDK slot order) */
typedef struct MinWMSyncReader MinWMSyncReader;
typedef struct {
    HRESULT (WINAPI *QI)(MinWMSyncReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MinWMSyncReader *);
    ULONG   (WINAPI *Release)(MinWMSyncReader *);
    HRESULT (WINAPI *Open)(MinWMSyncReader *, const WCHAR *);
    HRESULT (WINAPI *Close)(MinWMSyncReader *);
    HRESULT (WINAPI *SetRange)(MinWMSyncReader *, QWORD, LONGLONG);
    HRESULT (WINAPI *SetRangeByFrame)(MinWMSyncReader *, WORD, QWORD, LONGLONG);
    HRESULT (WINAPI *GetNextSample)(MinWMSyncReader *, WORD, IUnknown **, QWORD *, QWORD *, DWORD *, DWORD *, WORD *);
    HRESULT (WINAPI *SetStreamsSelected)(MinWMSyncReader *, WORD, WORD *, int *);
    HRESULT (WINAPI *GetStreamSelected)(MinWMSyncReader *, WORD, int *);
    HRESULT (WINAPI *SetReadStreamSamples)(MinWMSyncReader *, WORD, BOOL);
    HRESULT (WINAPI *GetReadStreamSamples)(MinWMSyncReader *, WORD, BOOL *);
    HRESULT (WINAPI *GetOutputSetting)(MinWMSyncReader *, DWORD, const WCHAR *, int *, BYTE *, WORD *);
    HRESULT (WINAPI *SetOutputSetting)(MinWMSyncReader *, DWORD, const WCHAR *, int, const BYTE *, WORD);
    HRESULT (WINAPI *GetOutputCount)(MinWMSyncReader *, DWORD *);
    HRESULT (WINAPI *GetOutputProps)(MinWMSyncReader *, DWORD, IUnknown **);
    HRESULT (WINAPI *SetOutputProps)(MinWMSyncReader *, DWORD, IUnknown *);
    HRESULT (WINAPI *GetOutputFormatCount)(MinWMSyncReader *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputFormat)(MinWMSyncReader *, DWORD, DWORD, IUnknown **);
    HRESULT (WINAPI *GetOutputNumberForStream)(MinWMSyncReader *, WORD, DWORD *);
    HRESULT (WINAPI *GetStreamNumberForOutput)(MinWMSyncReader *, DWORD, WORD *);
    HRESULT (WINAPI *GetMaxOutputSampleSize)(MinWMSyncReader *, DWORD, DWORD *);
    HRESULT (WINAPI *GetMaxStreamSampleSize)(MinWMSyncReader *, WORD, DWORD *);
    HRESULT (WINAPI *OpenStream)(MinWMSyncReader *, IStream *);
} MinWMSyncReaderVtbl;
struct MinWMSyncReader { MinWMSyncReaderVtbl *lpVtbl; };

typedef struct {
    MinWMSyncReader *rdr;
    BlockIStream *stm;
    int got_samples;
} WmReadCtx;

static DWORD WINAPI wm_read_thread(void *arg)
{
    WmReadCtx *cx = (WmReadCtx *)arg;
    for (int i = 0; i < 32; i++) {
        IUnknown *buf = NULL;
        QWORD ts = 0, dur = 0;
        DWORD fl = 0, out_n = 0;
        WORD s_n = 0;
        HRESULT hr = cx->rdr->lpVtbl->GetNextSample(cx->rdr, 0, &buf, &ts, &dur, &fl, &out_n, &s_n);
        if (hr < 0 || !buf) break;
        IUnknown_Release(buf);
        cx->got_samples++;
        if (cx->stm->blocked_once) break;
    }
    return 0;
}

static void test_ph1_aud_03_wmvcore(const BYTE *avi, size_t avi_len)
{
    HMODULE wmv = LoadLibraryA("wmvcore.dll");
    CHECK(wmv != NULL);
    if (!wmv) return;
    typedef HRESULT (WINAPI *fn_create_t)(IUnknown *, DWORD, MinWMSyncReader **);
    fn_create_t pCreate = (fn_create_t)GetProcAddress(wmv, "WMCreateSyncReader");
    CHECK(pCreate != NULL);
    if (!pCreate) return;

    BlockIStream *stm = (BlockIStream *)calloc(1, sizeof *stm);
    stm->iface.lpVtbl = &g_bistm_vtbl;
    stm->refs = 1;
    stm->data = avi;
    stm->size = avi_len;
    stm->ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    stm->ev_release = CreateEventW(NULL, TRUE, FALSE, NULL);

    MinWMSyncReader *rdr = NULL;
    CHECK_HR(pCreate(NULL, 0, &rdr), S_OK);
    if (rdr) {
        CHECK_HR(rdr->lpVtbl->OpenStream(rdr, &stm->iface), S_OK);
        InterlockedExchange(&stm->arm_block, 1);
        WmReadCtx cx = { rdr, stm, 0 };
        HANDLE th = CreateThread(NULL, 0, wm_read_thread, &cx, 0, NULL);
        CHECK(th != NULL);
        CHECK(WaitForSingleObject(stm->ev_entered, 5000) == WAIT_OBJECT_0);
        if (stm->blocked_once) {
            /* While worker thread is blocked inside WmCore::read -> SourceReader -> IStream::Read,
             * state queries on core.lock MUST NOT deadlock! */
            DWORD t0 = GetTickCount();
            DWORD cnt = 0;
            CHECK_HR(rdr->lpVtbl->GetOutputCount(rdr, &cnt), S_OK);
            CHECK(cnt >= 1);
            IUnknown *props = NULL;
            CHECK_HR(rdr->lpVtbl->GetOutputProps(rdr, 0, &props), S_OK);
            if (props) IUnknown_Release(props);
            WORD snum = 0;
            CHECK_HR(rdr->lpVtbl->GetStreamNumberForOutput(rdr, 0, &snum), S_OK);
            int sel = 0;
            CHECK_HR(rdr->lpVtbl->GetStreamSelected(rdr, snum, &sel), S_OK);
            DWORD dt = GetTickCount() - t0;
            CHECK(dt < 1500);
        }
        SetEvent(stm->ev_release);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(cx.got_samples >= 1);

        /* Review item 5: concurrent Close() + OpenStream(new_stm) while read thread is blocked
         * inside IStream::Read must reject stale open_gen without touching the newly opened stream. */
        BlockIStream *stm2 = (BlockIStream *)calloc(1, sizeof *stm2);
        stm2->iface.lpVtbl = &g_bistm_vtbl;
        stm2->refs = 1;
        stm2->data = avi;
        stm2->size = avi_len;
        stm2->ev_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        stm2->ev_release = CreateEventW(NULL, TRUE, FALSE, NULL);

        ResetEvent(stm->ev_entered);
        ResetEvent(stm->ev_release);
        InterlockedExchange(&stm->blocked_once, 0);
        InterlockedExchange(&stm->arm_block, 1);
        WmReadCtx cx2 = { rdr, stm, 0 };
        HANDLE th2 = CreateThread(NULL, 0, wm_read_thread, &cx2, 0, NULL);
        CHECK(th2 != NULL);
        if (WaitForSingleObject(stm->ev_entered, 5000) == WAIT_OBJECT_0) {
            CHECK_HR(rdr->lpVtbl->Close(rdr), S_OK);
            CHECK_HR(rdr->lpVtbl->OpenStream(rdr, &stm2->iface), S_OK);
        }
        SetEvent(stm->ev_release);
        if (th2) { WaitForSingleObject(th2, 5000); CloseHandle(th2); }
        /* Newly opened stream must cleanly yield its first sample at timestamp 0 */
        IUnknown *sbuf = NULL; QWORD sts = 1, sdur = 0; DWORD sfl = 0, sout = 0; WORD snum2 = 0;
        CHECK_HR(rdr->lpVtbl->GetNextSample(rdr, 0, &sbuf, &sts, &sdur, &sfl, &sout, &snum2), S_OK);
        CHECK(sbuf != NULL && sts == 0);
        if (sbuf) IUnknown_Release(sbuf);
        IStream_Release(&stm2->iface);

        CHECK_HR(rdr->lpVtbl->Close(rdr), S_OK);
        rdr->lpVtbl->Release(rdr);
    }
    IStream_Release(&stm->iface);
}

/* ---- Test 4: PH1-AUD-04 Spy D3D11 device verifying pooled ID3D11Query & deferred GetData wait ---- */
typedef struct SpyDev SpyDev;
typedef struct { void **vtbl; LONG refs; SpyDev *dev; } SpyQuery;
typedef struct { void **vtbl; LONG refs; SpyDev *dev; D3D11_TEXTURE2D_DESC desc; } SpyTex;
typedef struct { void **vtbl; LONG refs; SpyDev *dev; } SpyCtx;
struct SpyDev {
    void **vtbl;
    LONG refs;
    SpyCtx *ctx;
    LONG create_tex_cnt;
    LONG create_query_cnt;
    LONG live_query_cnt;
    LONG update_cnt;
    LONG end_cnt;
    LONG flush_cnt;
    LONG getdata_cnt;
};

static void *g_spyq_vtbl[8], *g_spyt_vtbl[12], *g_spyc_vtbl[116], *g_spyd_vtbl[44];

static HRESULT WINAPI spyq_QI(void *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&((SpyQuery *)s)->refs); return S_OK; }
static ULONG WINAPI spyq_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((SpyQuery *)s)->refs); }
static ULONG WINAPI spyq_Release(void *s)
{
    SpyQuery *q = (SpyQuery *)s;
    ULONG r = (ULONG)InterlockedDecrement(&q->refs);
    if (!r) { InterlockedDecrement(&q->dev->live_query_cnt); free(q); }
    return r;
}

static HRESULT WINAPI spyt_QI(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ID3D11Texture2D)) {
        *o = s; InterlockedIncrement(&((SpyTex *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI spyt_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((SpyTex *)s)->refs); }
static ULONG WINAPI spyt_Release(void *s) { SpyTex *t = (SpyTex *)s; ULONG r = (ULONG)InterlockedDecrement(&t->refs); if (!r) free(t); return r; }
static void WINAPI spyt_GetDevice(void *s, void **d) { SpyDev *dev = ((SpyTex *)s)->dev; InterlockedIncrement(&dev->refs); *d = dev; }
static void WINAPI spyt_GetDesc(void *s, D3D11_TEXTURE2D_DESC *d) { *d = ((SpyTex *)s)->desc; }

static HRESULT WINAPI spyc_QI(void *s, REFIID r, void **o) { (void)s; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI spyc_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((SpyCtx *)s)->refs); }
static ULONG WINAPI spyc_Release(void *s) { return (ULONG)InterlockedDecrement(&((SpyCtx *)s)->refs); }
static void WINAPI spyc_End(void *s, void *q) { (void)q; InterlockedIncrement(&((SpyCtx *)s)->dev->end_cnt); }
static HRESULT WINAPI spyc_GetData(void *s, void *q, void *data, UINT sz, UINT fl)
{
    (void)q; (void)fl;
    InterlockedIncrement(&((SpyCtx *)s)->dev->getdata_cnt);
    if (data && sz >= sizeof(BOOL)) *(BOOL *)data = TRUE;
    return S_OK;
}
static void WINAPI spyc_Update(void *s, void *dst, UINT sub, const void *box, const void *data, UINT pitch, UINT depth)
{
    (void)dst; (void)sub; (void)box; (void)data; (void)pitch; (void)depth;
    InterlockedIncrement(&((SpyCtx *)s)->dev->update_cnt);
}
static void WINAPI spyc_Flush(void *s) { InterlockedIncrement(&((SpyCtx *)s)->dev->flush_cnt); }

static HRESULT WINAPI spyd_QI(void *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ID3D11Device)) {
        *o = s; InterlockedIncrement(&((SpyDev *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI spyd_AddRef(void *s) { return (ULONG)InterlockedIncrement(&((SpyDev *)s)->refs); }
static ULONG WINAPI spyd_Release(void *s) { return (ULONG)InterlockedDecrement(&((SpyDev *)s)->refs); }
static HRESULT WINAPI spyd_CreateTex2D(void *s, const D3D11_TEXTURE2D_DESC *d, const void *init, void **out)
{
    (void)init;
    SpyDev *dev = (SpyDev *)s;
    InterlockedIncrement(&dev->create_tex_cnt);
    SpyTex *t = (SpyTex *)calloc(1, sizeof *t);
    t->vtbl = g_spyt_vtbl; t->refs = 1; t->dev = dev; t->desc = *d;
    *out = t;
    return S_OK;
}
static HRESULT WINAPI spyd_CreateQuery(void *s, const D3D11_QUERY_DESC *qd, void **out)
{
    (void)qd;
    SpyDev *dev = (SpyDev *)s;
    InterlockedIncrement(&dev->create_query_cnt);
    InterlockedIncrement(&dev->live_query_cnt);
    SpyQuery *q = (SpyQuery *)calloc(1, sizeof *q);
    q->vtbl = g_spyq_vtbl; q->refs = 1; q->dev = dev;
    *out = q;
    return S_OK;
}
static void WINAPI spyd_GetImmCtx(void *s, void **out)
{
    SpyCtx *c = ((SpyDev *)s)->ctx;
    InterlockedIncrement(&c->refs);
    *out = c;
}

static void test_ph1_aud_04_dxgi_query_pool(const BYTE *avi, size_t avi_len)
{
    memset(g_spyq_vtbl, 0, sizeof g_spyq_vtbl);
    g_spyq_vtbl[0] = (void *)spyq_QI; g_spyq_vtbl[1] = (void *)spyq_AddRef; g_spyq_vtbl[2] = (void *)spyq_Release;
    memset(g_spyt_vtbl, 0, sizeof g_spyt_vtbl);
    g_spyt_vtbl[0] = (void *)spyt_QI; g_spyt_vtbl[1] = (void *)spyt_AddRef; g_spyt_vtbl[2] = (void *)spyt_Release;
    g_spyt_vtbl[3] = (void *)spyt_GetDevice; g_spyt_vtbl[10] = (void *)spyt_GetDesc;
    memset(g_spyc_vtbl, 0, sizeof g_spyc_vtbl);
    g_spyc_vtbl[0] = (void *)spyc_QI; g_spyc_vtbl[1] = (void *)spyc_AddRef; g_spyc_vtbl[2] = (void *)spyc_Release;
    g_spyc_vtbl[28] = (void *)spyc_End; g_spyc_vtbl[29] = (void *)spyc_GetData;
    g_spyc_vtbl[48] = (void *)spyc_Update; g_spyc_vtbl[111] = (void *)spyc_Flush;
    memset(g_spyd_vtbl, 0, sizeof g_spyd_vtbl);
    g_spyd_vtbl[0] = (void *)spyd_QI; g_spyd_vtbl[1] = (void *)spyd_AddRef; g_spyd_vtbl[2] = (void *)spyd_Release;
    g_spyd_vtbl[5] = (void *)spyd_CreateTex2D; g_spyd_vtbl[24] = (void *)spyd_CreateQuery;
    g_spyd_vtbl[40] = (void *)spyd_GetImmCtx;

    SpyCtx sctx = { g_spyc_vtbl, 1, NULL };
    SpyDev sdev = { g_spyd_vtbl, 1, &sctx, 0, 0, 0, 0, 0, 0, 0 };
    sctx.dev = &sdev;

    UINT token = 0;
    IMFDXGIDeviceManager *mgr = NULL;
    CHECK_HR(MFCreateDXGIDeviceManager(&token, &mgr), S_OK);
    CHECK_HR(IMFDXGIDeviceManager_ResetDevice(mgr, (IUnknown *)&sdev, token), S_OK);

    BlockBS *bs = make_block_bs(avi, avi_len);
    IMFAttributes *attrs = NULL;
    CHECK_HR(MFCreateAttributes(&attrs, 2), S_OK);
    CHECK_HR(IMFAttributes_SetUnknown(attrs, &kMF_SOURCE_READER_D3D_MANAGER, (IUnknown *)mgr), S_OK);
    CHECK_HR(IMFAttributes_SetUINT32(attrs, &kMF_SA_D3D11_SHARED_WITHOUT_MUTEX, 1), S_OK);

    IMFSourceReader *sr = NULL;
    CHECK_HR(MFCreateSourceReaderFromByteStream(&bs->iface, attrs, &sr), S_OK);
    IMFAttributes_Release(attrs);
    if (!sr) { IMFByteStream_Release(&bs->iface); IMFDXGIDeviceManager_Release(mgr); return; }

    IMFMediaType *mt = NULL;
    CHECK_HR(MFCreateMediaType(&mt), S_OK);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
    CHECK_HR(IMFSourceReader_SetCurrentMediaType(sr, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, mt), S_OK);
    IMFMediaType_Release(mt);

    for (int f = 0; f < 6; f++) {
        DWORD act = 0, fl = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
        CHECK_HR(IMFSourceReader_ReadSample(sr, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &act, &fl, &ts, &smp), S_OK);
        CHECK(smp != NULL);
        if (!smp) break;
        /* ReadSample MUST NOT synchronously spin on GetData()! */
        CHECK(sdev.end_cnt == f + 1);
        CHECK(sdev.flush_cnt == f + 1);
        CHECK(sdev.getdata_cnt == f); /* still 0 after frame 0, f after frame f */

        IMFMediaBuffer *mb = NULL;
        CHECK_HR(IMFSample_GetBufferByIndex(smp, 0, &mb), S_OK);
        IMFDXGIBuffer *db = NULL;
        CHECK_HR(IMFMediaBuffer_QueryInterface(mb, &IID_IMFDXGIBuffer, (void **)&db), S_OK);
        IUnknown *tex = NULL;
        CHECK_HR(IMFDXGIBuffer_GetResource(db, &IID_ID3D11Texture2D, (void **)&tex), S_OK);
        /* Lazy sync happens on GetResource() before cross-device handoff */
        CHECK(sdev.getdata_cnt == f + 1);
        if (tex) IUnknown_Release(tex);
        IMFDXGIBuffer_Release(db);
        IMFMediaBuffer_Release(mb);
        IMFSample_Release(smp);
    }
    /* Pooled texture & query MUST be reused across all 6 frames (1 create, not 6)! */
    CHECK(sdev.create_tex_cnt == 1);
    CHECK(sdev.create_query_cnt == 1);
    CHECK(sdev.update_cnt == 6);

    IMFSourceReader_Release(sr);
    IMFByteStream_Release(&bs->iface);
    IMFDXGIDeviceManager_Release(mgr);
    /* Review item 3: pooled D3D11 query must be cleanly released with zero leaks */
    CHECK(sdev.live_query_cnt == 0);
}

/* ---- Test 5: PH1-AUD-09 Direct plane copy, narrow sws scratch reuse, and zero-copy swr audio ---- */
static void test_ph1_aud_09_av_convert(const BYTE *avi, size_t avi_len)
{
    /* 5a: Identical pixel format BGR24 -> BGR24 (direct plane memcpy) + resampled Float32 audio */
    BlockBS *bs = make_block_bs(avi, avi_len);
    IMFSourceReader *sr = NULL;
    CHECK_HR(MFCreateSourceReaderFromByteStream(&bs->iface, NULL, &sr), S_OK);
    if (!sr) { IMFByteStream_Release(&bs->iface); return; }

    IMFMediaType *vmt = NULL;
    CHECK_HR(MFCreateMediaType(&vmt), S_OK);
    IMFMediaType_SetGUID(vmt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(vmt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB24);
    CHECK_HR(IMFSourceReader_SetCurrentMediaType(sr, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, vmt), S_OK);
    IMFMediaType_Release(vmt);

    IMFMediaType *amt = NULL;
    CHECK_HR(MFCreateMediaType(&amt), S_OK);
    IMFMediaType_SetGUID(amt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(amt, &MF_MT_SUBTYPE, &MFAudioFormat_Float);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 48000);
    IMFMediaType_SetUINT32(amt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 32);
    CHECK_HR(IMFSourceReader_SetCurrentMediaType(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, NULL, amt), S_OK);
    IMFMediaType_Release(amt);

    /* Verify exact pixel values from direct-plane BGR24 copy across first 3 frames */
    for (int f = 0; f < 3; f++) {
        DWORD act = 0, fl = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
        CHECK_HR(IMFSourceReader_ReadSample(sr, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &act, &fl, &ts, &smp), S_OK);
        CHECK(smp != NULL);
        if (smp) {
            IMFMediaBuffer *mb = NULL;
            CHECK_HR(IMFSample_ConvertToContiguousBuffer(smp, &mb), S_OK);
            BYTE *p = NULL; DWORD cur = 0;
            CHECK_HR(IMFMediaBuffer_Lock(mb, &p, NULL, &cur), S_OK);
            CHECK(cur == 64 * 64 * 3);
            BYTE eb = (BYTE)(20 + f * 7), eg = (BYTE)(60 + f * 5), er = (BYTE)(100 + f * 3);
            CHECK(p[0] == eb && p[1] == eg && p[2] == er);
            IMFMediaBuffer_Unlock(mb);
            IMFMediaBuffer_Release(mb);
            IMFSample_Release(smp);
        }
    }

    /* Read all resampled Float32 audio frames through EOS (exercises direct-to-buffer swr_convert + EOS flush) */
    int aud_frames = 0;
    size_t aud_bytes = 0;
    float max_abs = 0.0f;
    for (;;) {
        DWORD act = 0, fl = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
        CHECK_HR(IMFSourceReader_ReadSample(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &act, &fl, &ts, &smp), S_OK);
        if (fl & MF_SOURCE_READERF_ENDOFSTREAM) { if (smp) IMFSample_Release(smp); break; }
        if (smp) {
            IMFMediaBuffer *mb = NULL;
            if (IMFSample_ConvertToContiguousBuffer(smp, &mb) == S_OK && mb) {
                BYTE *p = NULL; DWORD cur = 0;
                if (IMFMediaBuffer_Lock(mb, &p, NULL, &cur) == S_OK && p) {
                    aud_bytes += cur;
                    const float *fp = (const float *)p;
                    for (DWORD i = 0; i < cur / 4; i++) {
                        float a = fp[i] < 0 ? -fp[i] : fp[i];
                        if (a > max_abs) max_abs = a;
                    }
                    IMFMediaBuffer_Unlock(mb);
                }
                IMFMediaBuffer_Release(mb);
            }
            IMFSample_Release(smp);
            aud_frames++;
        }
    }
    CHECK(aud_frames >= 10);
    CHECK(aud_bytes > 40000);
    CHECK(max_abs > 0.1f && max_abs <= 1.0f);
    IMFSourceReader_Release(sr);
    IMFByteStream_Release(&bs->iface);

    /* 5b: Narrow (< 64px) BGR24 -> NV12 conversion exercising tt_av_scale reusable scratch buffer */
    size_t nlen = 0;
    BYTE *navi = build_test_avi(32, 32, 6, 0, &nlen);
    BlockBS *nbs = make_block_bs(navi, nlen);
    IMFSourceReader *nsr = NULL;
    CHECK_HR(MFCreateSourceReaderFromByteStream(&nbs->iface, NULL, &nsr), S_OK);
    if (!nsr) { IMFByteStream_Release(&nbs->iface); free(navi); return; }
    IMFMediaType *nmt = NULL;
    CHECK_HR(MFCreateMediaType(&nmt), S_OK);
    IMFMediaType_SetGUID(nmt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(nmt, &MF_MT_SUBTYPE, &MFVideoFormat_NV12);
    CHECK_HR(IMFSourceReader_SetCurrentMediaType(nsr, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, nmt), S_OK);
    IMFMediaType_Release(nmt);
    int n_got = 0;
    for (int f = 0; f < 6; f++) {
        DWORD act = 0, fl = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
        CHECK_HR(IMFSourceReader_ReadSample(nsr, (DWORD)MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &act, &fl, &ts, &smp), S_OK);
        if (smp) {
            DWORD len = 0;
            IMFSample_GetTotalLength(smp, &len);
            CHECK(len == 32 * 32 * 3 / 2);
            IMFSample_Release(smp);
            n_got++;
        }
    }
    CHECK(n_got == 6);
    IMFSourceReader_Release(nsr);
    IMFByteStream_Release(&nbs->iface);
    free(navi);
}

/* ---- Test 6: PH1-AUD-13 (DirectShow DSound + WaveOut renderers) & PH1-AUD-14 (MF SAR) ---- */
static void test_ph1_aud_13_dshow_audio_renderers(void)
{
    const CLSID *clsids[2] = { &CLSID_DSoundRender, &CLSID_AudioRender };
    for (int ci = 0; ci < 2; ci++) {
        IBaseFilter *flt = NULL;
        HRESULT hr = CoCreateInstance(clsids[ci], NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
        CHECK_HR(hr, S_OK);
        if (!flt) continue;

        IEnumPins *ep = NULL;
        IPin *pin = NULL;
        CHECK_HR(IBaseFilter_EnumPins(flt, &ep), S_OK);
        if (ep) {
            ULONG fetched = 0;
            IEnumPins_Next(ep, 1, &pin, &fetched);
            IEnumPins_Release(ep);
        }
        CHECK(pin != NULL);
        if (pin) {
            WAVEFORMATEX wf;
            memset(&wf, 0, sizeof wf);
            wf.wFormatTag = WAVE_FORMAT_PCM;
            wf.nChannels = 2;
            wf.nSamplesPerSec = 48000;
            wf.wBitsPerSample = 16;
            wf.nBlockAlign = 4;
            wf.nAvgBytesPerSec = 48000 * 4;

            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof mt);
            mt.majortype = MEDIATYPE_Audio;
            mt.subtype = MEDIASUBTYPE_PCM;
            mt.bFixedSizeSamples = TRUE;
            mt.lSampleSize = 4;
            mt.formattype = FORMAT_WaveFormatEx;
            mt.cbFormat = sizeof wf;
            mt.pbFormat = (BYTE *)&wf;

            CHECK_HR(IPin_QueryAccept(pin, &mt), S_OK);
            IMemInputPin *mip = NULL;
            CHECK_HR(IPin_QueryInterface(pin, &IID_IMemInputPin, (void **)&mip), S_OK);
            if (mip) {
                IMemAllocator *alloc = NULL;
                CHECK_HR(IMemInputPin_GetAllocator(mip, &alloc), S_OK);
                /* Create a dummy connected source pin isn't needed if ReceiveConnection is called directly: */
                /* Use a minimal no-op IPin to satisfy ReceiveConnection */
                typedef struct { IPin iface; LONG refs; } DummyPin;
                /* Connect via FilterGraph with a WAV file or call ReceiveConnection with NULL-safe check?
                 * ReceiveConnection requires non-NULL pConnector; build a tiny static vtable below. */
                if (alloc) IMemAllocator_Release(alloc);
                IMemInputPin_Release(mip);
            }
            IPin_Release(pin);
        }
        IBaseFilter_Release(flt);
    }
}

/* Minimal DummyPin + DummySample for DirectShow AudioRenderer Receive() stress (DSound & WaveOut) */
typedef struct { IPin iface; LONG refs; } DsDummyPin;
static HRESULT WINAPI dp_QI(IPin *s, REFIID r, void **o) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IPin)) { *o = s; InterlockedIncrement(&((DsDummyPin *)s)->refs); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI dp_AddRef(IPin *s) { return (ULONG)InterlockedIncrement(&((DsDummyPin *)s)->refs); }
static ULONG WINAPI dp_Release(IPin *s) { return (ULONG)InterlockedDecrement(&((DsDummyPin *)s)->refs); }
static HRESULT WINAPI dp_Stub(IPin *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI dp_QueryDir(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_OUTPUT; return S_OK; }

typedef struct { IMediaSample iface; LONG refs; BYTE *buf; LONG size; LONG actual; REFERENCE_TIME t0, t1; } DsDummySample;
static HRESULT WINAPI ds_QI(IMediaSample *s, REFIID r, void **o) { if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IMediaSample)) { *o = s; InterlockedIncrement(&((DsDummySample *)s)->refs); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ds_AddRef(IMediaSample *s) { return (ULONG)InterlockedIncrement(&((DsDummySample *)s)->refs); }
static ULONG WINAPI ds_Release(IMediaSample *s) { return (ULONG)InterlockedDecrement(&((DsDummySample *)s)->refs); }
static HRESULT WINAPI ds_GetPtr(IMediaSample *s, BYTE **p) { *p = ((DsDummySample *)s)->buf; return S_OK; }
static LONG WINAPI ds_GetSize(IMediaSample *s) { return ((DsDummySample *)s)->size; }
static HRESULT WINAPI ds_GetTime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { DsDummySample *x = (DsDummySample *)s; *a = x->t0; *b = x->t1; return S_OK; }
static HRESULT WINAPI ds_SetTime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI ds_IsSync(IMediaSample *s) { (void)s; return S_OK; }
static HRESULT WINAPI ds_SetSync(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI ds_IsPre(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI ds_SetPre(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI ds_GetMT(IMediaSample *s, AM_MEDIA_TYPE **m) { (void)s; *m = NULL; return S_FALSE; }
static HRESULT WINAPI ds_SetMT(IMediaSample *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI ds_IsDisc(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI ds_SetDisc(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI ds_GetMTime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI ds_SetMTime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }
static LONG WINAPI ds_GetActual(IMediaSample *s) { return ((DsDummySample *)s)->actual; }
static HRESULT WINAPI ds_SetActual(IMediaSample *s, LONG n) { ((DsDummySample *)s)->actual = n; return S_OK; }

static void test_ph1_aud_13_dshow_streaming(void)
{
    static IPinVtbl dp_vtbl;
    memset(&dp_vtbl, 0, sizeof dp_vtbl);
    dp_vtbl.QueryInterface = dp_QI; dp_vtbl.AddRef = dp_AddRef; dp_vtbl.Release = dp_Release;
    dp_vtbl.QueryDirection = dp_QueryDir;
    dp_vtbl.Disconnect = dp_Stub;

    static IMediaSampleVtbl ds_vtbl = {
        ds_QI, ds_AddRef, ds_Release, ds_GetPtr, ds_GetSize, ds_GetTime, ds_SetTime,
        ds_IsSync, ds_SetSync, ds_IsPre, ds_SetPre, ds_GetActual, ds_SetActual,
        ds_GetMT, ds_SetMT, ds_IsDisc, ds_SetDisc, ds_GetMTime, ds_SetMTime
    };

    const DWORD chunk_bytes = 16384; /* > 2048 to exercise single-lock write_ds & WaveOut pool reuse */
    BYTE *pcm = (BYTE *)calloc(1, chunk_bytes);
    for (DWORD i = 0; i < chunk_bytes / 2; i++) ((int16_t *)pcm)[i] = (int16_t)((i & 15) * 200);

    const CLSID *clsids[2] = { &CLSID_DSoundRender, &CLSID_AudioRender };
    for (int ci = 0; ci < 2; ci++) {
        IBaseFilter *flt = NULL;
        CHECK_HR(CoCreateInstance(clsids[ci], NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt), S_OK);
        if (!flt) continue;
        IEnumPins *ep = NULL; IPin *pin = NULL;
        if (IBaseFilter_EnumPins(flt, &ep) == S_OK && ep) {
            ULONG f = 0; IEnumPins_Next(ep, 1, &pin, &f); IEnumPins_Release(ep);
        }
        if (pin) {
            WAVEFORMATEX wf;
            memset(&wf, 0, sizeof wf);
            wf.wFormatTag = WAVE_FORMAT_PCM; wf.nChannels = 2; wf.nSamplesPerSec = 48000;
            wf.wBitsPerSample = 16; wf.nBlockAlign = 4; wf.nAvgBytesPerSec = 48000 * 4;
            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof mt);
            mt.majortype = MEDIATYPE_Audio; mt.subtype = MEDIASUBTYPE_PCM;
            mt.bFixedSizeSamples = TRUE; mt.lSampleSize = 4;
            mt.formattype = FORMAT_WaveFormatEx; mt.cbFormat = sizeof wf; mt.pbFormat = (BYTE *)&wf;

            DsDummyPin dpin = { { &dp_vtbl }, 1 };
            CHECK_HR(IPin_ReceiveConnection(pin, &dpin.iface, &mt), S_OK);
            IMemInputPin *mip = NULL;
            CHECK_HR(IPin_QueryInterface(pin, &IID_IMemInputPin, (void **)&mip), S_OK);
            CHECK_HR(IBaseFilter_Run(flt, 0), S_OK);
            if (mip) {
                /* Review item 7: first push 20 small 512-byte samples + flush (filling all 16 WaveOut
                 * hdr_pool_ slots with small buffers), then push 12 larger 16 KiB samples to exercise
                 * undersized header eviction & pool replacement. */
                for (int s = 0; s < 20; s++) {
                    DsDummySample smp = { { &ds_vtbl }, 1, pcm, 512, 512,
                                          (REFERENCE_TIME)s * 26666LL, (REFERENCE_TIME)(s + 1) * 26666LL };
                    CHECK_HR(IMemInputPin_Receive(mip, &smp.iface), S_OK);
                }
                CHECK_HR(IPin_BeginFlush(pin), S_OK);
                CHECK_HR(IPin_EndFlush(pin), S_OK);
                for (int s = 0; s < 12; s++) {
                    DsDummySample smp = { { &ds_vtbl }, 1, pcm, (LONG)chunk_bytes, (LONG)chunk_bytes,
                                          (REFERENCE_TIME)s * 853333LL, (REFERENCE_TIME)(s + 1) * 853333LL };
                    CHECK_HR(IMemInputPin_Receive(mip, &smp.iface), S_OK);
                    if (s == 5) {
                        /* Exercise flush + restart (reuses prepared WAVEHDR pool on WaveOut) */
                        CHECK_HR(IPin_BeginFlush(pin), S_OK);
                        CHECK_HR(IPin_EndFlush(pin), S_OK);
                    }
                }
                IMemInputPin_Release(mip);
            }
            CHECK_HR(IBaseFilter_Stop(flt), S_OK);
            IPin_Disconnect(pin);
            IPin_Release(pin);
        }
        IBaseFilter_Release(flt);
    }
    free(pcm);
}

static void test_ph1_aud_14_mf_sar(void)
{
    IMFMediaSink *sink = NULL;
    CHECK_HR(MFCreateAudioRenderer(NULL, &sink), S_OK);
    if (!sink) return;

    IMFStreamSink *ss = NULL;
    CHECK_HR(IMFMediaSink_GetStreamSinkByIndex(sink, 0, &ss), S_OK);
    IMFMediaTypeHandler *mth = NULL;
    if (ss) CHECK_HR(IMFStreamSink_GetMediaTypeHandler(ss, &mth), S_OK);
    IMFMediaType *mt = NULL;
    if (mth) {
        CHECK_HR(IMFMediaTypeHandler_GetMediaTypeByIndex(mth, 0, &mt), S_OK);
        if (mt) CHECK_HR(IMFMediaTypeHandler_SetCurrentMediaType(mth, mt), S_OK);
    }

    /* Set non-unity channel volume via IMFAudioStreamVolume to exercise hoisted vol_sbo[] path */
    IMFGetService *gs = NULL;
    if (IMFMediaSink_QueryInterface(sink, &IID_IMFGetService, (void **)&gs) == S_OK && gs) {
        IMFAudioStreamVolume *sv = NULL;
        if (IMFGetService_GetService(gs, &kMR_STREAM_VOLUME_SERVICE, &kIID_IMFAudioStreamVolume, (void **)&sv) == S_OK && sv) {
            UINT32 ch = 0;
            CHECK_HR(IMFAudioStreamVolume_GetChannelCount(sv, &ch), S_OK);
            if (ch >= 2) {
                CHECK_HR(IMFAudioStreamVolume_SetChannelVolume(sv, 0, 0.5f), S_OK);
                CHECK_HR(IMFAudioStreamVolume_SetChannelVolume(sv, 1, 0.25f), S_OK);
            }
            IMFAudioStreamVolume_Release(sv);
        }
        IMFGetService_Release(gs);
    }

    IMFPresentationClock *clk = NULL;
    IMFPresentationTimeSource *tsrc = NULL;
    CHECK_HR(MFCreatePresentationClock(&clk), S_OK);
    CHECK_HR(MFCreateSystemTimeSource(&tsrc), S_OK);
    CHECK_HR(IMFPresentationClock_SetTimeSource(clk, tsrc), S_OK);
    CHECK_HR(IMFMediaSink_SetPresentationClock(sink, clk), S_OK);
    CHECK_HR(IMFPresentationClock_Start(clk, 0), S_OK);

    if (ss && mt) {
        UINT32 rate = 48000, ch = 2, ba = 8;
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, &rate);
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &ch);
        IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, &ba);
        UINT32 frames = rate / 20; /* 50 ms per sample */
        DWORD bytes = frames * ba;
        for (int i = 0; i < 6; i++) {
            IMFSample *smp = NULL;
            IMFMediaBuffer *mb = NULL;
            CHECK_HR(MFCreateSample(&smp), S_OK);
            CHECK_HR(MFCreateMemoryBuffer(bytes, &mb), S_OK);
            BYTE *p = NULL;
            if (IMFMediaBuffer_Lock(mb, &p, NULL, NULL) == S_OK && p) {
                memset(p, 0, bytes);
                IMFMediaBuffer_Unlock(mb);
                IMFMediaBuffer_SetCurrentLength(mb, bytes);
            }
            IMFSample_AddBuffer(smp, mb);
            IMFMediaBuffer_Release(mb);
            IMFSample_SetSampleTime(smp, (LONGLONG)i * 500000LL);
            IMFSample_SetSampleDuration(smp, 500000LL);
            CHECK_HR(IMFStreamSink_ProcessSample(ss, smp), S_OK);
            IMFSample_Release(smp);
        }
        /* Review item 1: rapid Pause/Restart/Stop/Start cycles during active off-lock Start()
         * must neither silence a restarted stream nor hang ~AudioRenderer() on start_in_flight_. */
        for (int cyc = 0; cyc < 4; cyc++) {
            CHECK_HR(IMFPresentationClock_Pause(clk), S_OK);
            CHECK_HR(IMFPresentationClock_Start(clk, 0x7fffffffffffffffLL), S_OK);
        }
        Sleep(20);
        CHECK_HR(IMFPresentationClock_Stop(clk), S_OK);
        CHECK_HR(IMFPresentationClock_Start(clk, 0), S_OK);
        CHECK_HR(IMFPresentationClock_Stop(clk), S_OK);
    }

    CHECK_HR(IMFMediaSink_Shutdown(sink), S_OK);
    if (mt) IMFMediaType_Release(mt);
    if (mth) IMFMediaTypeHandler_Release(mth);
    if (ss) IMFStreamSink_Release(ss);
    if (tsrc) IMFPresentationTimeSource_Release(tsrc);
    if (clk) IMFPresentationClock_Release(clk);
    IMFMediaSink_Release(sink);
}

int main(void)
{
    CHECK_HR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    CHECK_HR(MFStartup(MF_VERSION, MFSTARTUP_FULL), S_OK);

    /* 48 frames of 64x64 BGR24 + 48 PCM audio chunks (~780 KB) so reads span multiple 64 KiB AvIo blocks */
    size_t avi_len = 0;
    BYTE *avi = build_test_avi(64, 64, 48, 1, &avi_len);
    CHECK(avi != NULL && avi_len > 500000);
    if (avi) {
        /* Probe whether FFmpeg is available for this runtime arch before running FFmpeg-backed tests */
        BlockBS *probe_bs = make_block_bs(avi, avi_len);
        IMFSourceReader *probe_sr = NULL;
        HRESULT probe_hr = MFCreateSourceReaderFromByteStream(&probe_bs->iface, NULL, &probe_sr);
        if (probe_sr) IMFSourceReader_Release(probe_sr);
        IMFByteStream_Release(&probe_bs->iface);
        if (probe_hr == S_OK) {
            test_ph1_aud_03_source_reader(avi, avi_len);
            test_ph1_aud_03_14_media_source(avi, avi_len);
            test_ph1_aud_03_wmvcore(avi, avi_len);
            test_ph1_aud_04_dxgi_query_pool(avi, avi_len);
            test_ph1_aud_09_av_convert(avi, avi_len);
        }
        free(avi);
    }
    test_ph1_aud_13_dshow_audio_renderers();
    test_ph1_aud_13_dshow_streaming();
    test_ph1_aud_14_mf_sar();

    MFShutdown();
    CoUninitialize();
    if (fails) { printf("TEST_PH1_AUD_MF_WMV_1440 FAILED (%d)\n", fails); return 1; }
    printf("TEST_PH1_AUD_MF_WMV_1440 OK\n");
    return 0;
}
