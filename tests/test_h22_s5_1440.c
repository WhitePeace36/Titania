/* Regression test for Bug Hunt 22 Slice 5 (P1=4, P2=2):
 *  1. mfwriter.cpp / mfav.cpp: planar YUV (NV12/IYUV) negative pitch & INT32_MIN UB in IMFSinkWriter/Lock2D.
 *  2. mfsession.cpp: IMFTopologyNode::inputs_/outputs_ concurrent Connect/Disconnect/Get/CloneFrom/RemoveNode race.
 *  3. dshow_base.cpp / dshow_render.cpp: Renderer::receive re-entrant IMediaSample deadlock & unprobed slots {3,11}.
 *  4. dshow_classes.cpp: CLSID_Colour SEH out_s leak, bad out_s vtable/RO buffer, concurrent MT change;
 *                        CLSID_SmartTee bad preview out_s; AMStreamPin::receive_video unprobed slots {3,4,11}.
 *  5. mf_video_classes.cpp: H264EncoderMFT >64 MiB frame & unbounded encoded queue + drain + BUFFERTOOSMALL push_front.
 *  6. mfsource.cpp: try_local_bytestream_handlers unclamped got=0xFFFFFFFF, huge mlen=0xFFFFFFFF, and attrs SEH ref leak.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <mftransform.h>
#include <dshow.h>
#include <mmstream.h>
#include <amstream.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); g_fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); g_fails++; } } while (0)

/* ---- SEH catch helper (VEH + longjmp, dual-arch) ---- */
static __thread volatile LONG g_seh_armed;
static __thread DWORD g_seh_code;
static __thread jmp_buf g_seh_jmp;

static LONG CALLBACK seh_veh(PEXCEPTION_POINTERS ep)
{
    if (g_seh_armed && ep->ExceptionRecord->ExceptionCode == g_seh_code) {
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_SEH(code, stmt) do { \
    PVOID vh_ = AddVectoredExceptionHandler(1, seh_veh); \
    volatile int caught_ = 1; \
    g_seh_code = (code); \
    g_seh_armed = 1; \
    if (!setjmp(g_seh_jmp)) { stmt; g_seh_armed = 0; caught_ = 0; } \
    RemoveVectoredExceptionHandler(vh_); \
    CHECK(caught_ == 1); \
} while (0)

#define TEST_SEH_CODE 0xE0001440u

DEFINE_GUID(T_CLSID_Colour,             0x1643e180, 0x90f5, 0x11ce, 0x97,0xd5, 0x00,0xaa,0x00,0x55,0x59,0x5a);
DEFINE_GUID(T_CLSID_SmartTee,           0xcc58e280, 0x8aa1, 0x11d1, 0xb3,0xf1, 0x00,0xaa,0x00,0x37,0x61,0xc5);
DEFINE_GUID(T_CLSID_AMMultiMediaStream, 0x49c47ce5, 0x9ba4, 0x11d0, 0x82,0x12, 0x00,0xc0,0x4f,0xc3,0x2c,0x45);
DEFINE_GUID(T_CLSID_CMSH264EncoderMFT,  0x6ca50344, 0x051a, 0x4ded, 0x97,0x79, 0xa4,0x33,0x05,0x16,0x5e,0x35);
DEFINE_GUID(T_MSPID_PrimaryVideo,       0xa35ff56a, 0x9fda, 0x11d0, 0x8f,0xdf, 0x00,0xc0,0x4f,0xd9,0x18,0x9d);
DEFINE_GUID(T_MF_BYTESTREAM_CONTENT_TYPE, 0xfc358289, 0x3cb6, 0x460c, 0xa4,0x24, 0xb6,0x68,0x12,0x60,0x37,0x5a);

/* ============================================================================
 * Test 1: Bug 1 — mfwriter / tt_av_guard_2d planar YUV negative pitch & INT32_MIN
 * ============================================================================ */
typedef struct {
    IMFMediaBuffer iface_mb;
    IMF2DBuffer iface_2d;
    volatile LONG ref;
    BYTE *scan0;
    LONG pitch;
    DWORD contig_len;
    LONG locks;
    LONG unlocks;
} Guest2DBuf;

static Guest2DBuf *g2d_from_2d(IMF2DBuffer *p)
{
    return (Guest2DBuf *)((BYTE *)p - offsetof(Guest2DBuf, iface_2d));
}

static HRESULT WINAPI g2d_mb_qi(IMFMediaBuffer *This, REFIID riid, void **ppv)
{
    Guest2DBuf *b = (Guest2DBuf *)This;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaBuffer)) {
        *ppv = &b->iface_mb;
        InterlockedIncrement(&b->ref);
        return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMF2DBuffer)) {
        *ppv = &b->iface_2d;
        InterlockedIncrement(&b->ref);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI g2d_mb_addref(IMFMediaBuffer *This) { return (ULONG)InterlockedIncrement(&((Guest2DBuf *)This)->ref); }
static ULONG WINAPI g2d_mb_release(IMFMediaBuffer *This) { return (ULONG)InterlockedDecrement(&((Guest2DBuf *)This)->ref); }
static HRESULT WINAPI g2d_mb_lock(IMFMediaBuffer *This, BYTE **pp, DWORD *maxl, DWORD *curl)
{
    Guest2DBuf *b = (Guest2DBuf *)This;
    *pp = b->scan0;
    if (maxl) *maxl = b->contig_len;
    if (curl) *curl = b->contig_len;
    return S_OK;
}
static HRESULT WINAPI g2d_mb_unlock(IMFMediaBuffer *This) { (void)This; return S_OK; }
static HRESULT WINAPI g2d_mb_getcur(IMFMediaBuffer *This, DWORD *len) { *len = ((Guest2DBuf *)This)->contig_len; return S_OK; }
static HRESULT WINAPI g2d_mb_setcur(IMFMediaBuffer *This, DWORD len) { ((Guest2DBuf *)This)->contig_len = len; return S_OK; }
static HRESULT WINAPI g2d_mb_getmax(IMFMediaBuffer *This, DWORD *len) { *len = ((Guest2DBuf *)This)->contig_len; return S_OK; }

static IMFMediaBufferVtbl g2d_mb_vtbl = {
    g2d_mb_qi, g2d_mb_addref, g2d_mb_release,
    g2d_mb_lock, g2d_mb_unlock, g2d_mb_getcur, g2d_mb_setcur, g2d_mb_getmax
};

static HRESULT WINAPI g2d_2d_qi(IMF2DBuffer *This, REFIID riid, void **ppv) { return g2d_mb_qi(&g2d_from_2d(This)->iface_mb, riid, ppv); }
static ULONG WINAPI g2d_2d_addref(IMF2DBuffer *This) { return g2d_mb_addref(&g2d_from_2d(This)->iface_mb); }
static ULONG WINAPI g2d_2d_release(IMF2DBuffer *This) { return g2d_mb_release(&g2d_from_2d(This)->iface_mb); }
static HRESULT WINAPI g2d_2d_lock2d(IMF2DBuffer *This, BYTE **scan0, LONG *pitch)
{
    Guest2DBuf *b = g2d_from_2d(This);
    InterlockedIncrement(&b->locks);
    *scan0 = b->scan0;
    *pitch = b->pitch;
    return S_OK;
}
static HRESULT WINAPI g2d_2d_unlock2d(IMF2DBuffer *This)
{
    InterlockedIncrement(&g2d_from_2d(This)->unlocks);
    return S_OK;
}
static HRESULT WINAPI g2d_2d_getscan(IMF2DBuffer *This, BYTE **scan0, LONG *pitch)
{
    Guest2DBuf *b = g2d_from_2d(This);
    *scan0 = b->scan0;
    *pitch = b->pitch;
    return S_OK;
}
static HRESULT WINAPI g2d_2d_iscontig(IMF2DBuffer *This, BOOL *f) { (void)This; *f = TRUE; return S_OK; }
static HRESULT WINAPI g2d_2d_getclen(IMF2DBuffer *This, DWORD *len) { *len = g2d_from_2d(This)->contig_len; return S_OK; }
static HRESULT WINAPI g2d_2d_copyto(IMF2DBuffer *This, BYTE *d, DWORD n) { (void)This; (void)d; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI g2d_2d_copyfrom(IMF2DBuffer *This, const BYTE *s, DWORD n) { (void)This; (void)s; (void)n; return E_NOTIMPL; }

static IMF2DBufferVtbl g2d_2d_vtbl = {
    g2d_2d_qi, g2d_2d_addref, g2d_2d_release,
    g2d_2d_lock2d, g2d_2d_unlock2d, g2d_2d_getscan, g2d_2d_iscontig, g2d_2d_getclen, g2d_2d_copyto, g2d_2d_copyfrom
};

static IMFMediaType *make_mf_vtype(const GUID *sub, UINT32 w, UINT32 h, UINT32 br)
{
    IMFMediaType *mt = NULL;
    if (FAILED(MFCreateMediaType(&mt))) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);
    IMFMediaType_SetUINT32(mt, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    if (br) IMFMediaType_SetUINT32(mt, &MF_MT_AVG_BITRATE, br);
    return mt;
}

static void run_mfwriter_2d_case(const GUID *sub, LONG pitch, BYTE *scan0, DWORD clen, HRESULT want_fin_hr)
{
    typedef HRESULT (WINAPI *onstream_t)(IStream *, IMFByteStream **);
    HMODULE hmfplat = GetModuleHandleA("mfplat.dll");
    if (!hmfplat) hmfplat = LoadLibraryA("mfplat.dll");
    onstream_t pOnStream = hmfplat ? (onstream_t)(void *)GetProcAddress(hmfplat, "MFCreateMFByteStreamOnStream") : NULL;
    CHECK(pOnStream != NULL);
    if (!pOnStream) return;

    IStream *istm = NULL;
    IMFByteStream *bs = NULL;
    IMFSinkWriter *w = NULL;
    CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &istm), S_OK);
    CHECK_HR(pOnStream(istm, &bs), S_OK);
    if (!bs) { if (istm) IStream_Release(istm); return; }

    CHECK_HR(MFCreateSinkWriterFromURL(L"test_h22_s5.mp4", bs, NULL, &w), S_OK);
    IMFMediaType *out_mt = make_mf_vtype(&MFVideoFormat_H264, 32, 32, 200000);
    DWORD sid = 0;
    CHECK_HR(IMFSinkWriter_AddStream(w, out_mt, &sid), S_OK);
    IMFMediaType_Release(out_mt);

    IMFMediaType *in_mt = make_mf_vtype(sub, 32, 32, 0);
    CHECK_HR(IMFSinkWriter_SetInputMediaType(w, sid, in_mt, NULL), S_OK);
    IMFMediaType_Release(in_mt);
    CHECK_HR(IMFSinkWriter_BeginWriting(w), S_OK);

    Guest2DBuf g2d = { { &g2d_mb_vtbl }, { &g2d_2d_vtbl }, 1, scan0, pitch, clen, 0, 0 };
    IMFSample *samp = NULL;
    CHECK_HR(MFCreateSample(&samp), S_OK);
    CHECK_HR(IMFSample_AddBuffer(samp, &g2d.iface_mb), S_OK);
    IMFSample_SetSampleTime(samp, 0);
    IMFSample_SetSampleDuration(samp, 333333);

    CHECK_HR(IMFSinkWriter_WriteSample(w, sid, samp), S_OK);
    IMFSample_Release(samp);
    /* Finalize drains the worker queue and surfaces video_sample's HRESULT synchronously */
    CHECK_HR(IMFSinkWriter_Finalize(w), want_fin_hr);
    CHECK(g2d.locks == 1 && g2d.unlocks == 1);
    IMFSinkWriter_Release(w);
    CHECK(g2d.ref == 1);
    IMFByteStream_Release(bs);
    IStream_Release(istm);
}

static void test_bug1_mfwriter_pitch(void)
{
    /* Guard page right before our frame buffer so any heap underflow immediately faults! */
    BYTE *guard_region = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard_region != NULL);
    DWORD oldp = 0;
    CHECK(VirtualProtect(guard_region, 4096, PAGE_NOACCESS, &oldp));
    BYTE *pix = guard_region + 4096;
    memset(pix, 0x80, 4096);

    /* 1a: NV12 negative pitch -> E_INVALIDARG (no underflow into PAGE_NOACCESS) */
    run_mfwriter_2d_case(&MFVideoFormat_NV12, -32, pix + 32 * 31, 32 * 32 * 3 / 2, E_INVALIDARG);
    /* 1b: IYUV negative pitch -> E_INVALIDARG */
    run_mfwriter_2d_case(&MFVideoFormat_IYUV, -32, pix + 32 * 31, 32 * 32 * 3 / 2, E_INVALIDARG);
    /* 1c: NV12 INT32_MIN pitch -> E_INVALIDARG */
    run_mfwriter_2d_case(&MFVideoFormat_NV12, (LONG)0x80000000L, pix, 32 * 32 * 3 / 2, E_INVALIDARG);
    /* 1d: RGB32 INT32_MIN pitch -> E_INVALIDARG */
    run_mfwriter_2d_case(&MFVideoFormat_RGB32, (LONG)0x80000000L, pix, 32 * 32 * 4, E_INVALIDARG);
    /* 1f: Positive control: valid NV12 positive pitch -> S_OK */
    run_mfwriter_2d_case(&MFVideoFormat_NV12, 32, pix, 32 * 32 * 3 / 2, S_OK);

    /* 1e: 1D buffer with MF_MT_DEFAULT_STRIDE == INT32_MIN -> E_INVALIDARG */
    typedef HRESULT (WINAPI *onstream_t)(IStream *, IMFByteStream **);
    HMODULE hmfplat = GetModuleHandleA("mfplat.dll");
    onstream_t pOnStream = hmfplat ? (onstream_t)(void *)GetProcAddress(hmfplat, "MFCreateMFByteStreamOnStream") : NULL;
    IStream *istm = NULL;
    IMFByteStream *bs = NULL;
    IMFSinkWriter *w = NULL;
    CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &istm), S_OK);
    CHECK_HR(pOnStream(istm, &bs), S_OK);
    CHECK_HR(MFCreateSinkWriterFromURL(L"test_rgb32_1d.mp4", bs, NULL, &w), S_OK);
    IMFMediaType *out_mt = make_mf_vtype(&MFVideoFormat_H264, 32, 32, 200000);
    DWORD sid = 0;
    CHECK_HR(IMFSinkWriter_AddStream(w, out_mt, &sid), S_OK);
    IMFMediaType_Release(out_mt);
    IMFMediaType *in_rgb = make_mf_vtype(&MFVideoFormat_RGB32, 32, 32, 0);
    IMFMediaType_SetUINT32(in_rgb, &MF_MT_DEFAULT_STRIDE, 0x80000000u);
    CHECK_HR(IMFSinkWriter_SetInputMediaType(w, sid, in_rgb, NULL), S_OK);
    IMFMediaType_Release(in_rgb);
    CHECK_HR(IMFSinkWriter_BeginWriting(w), S_OK);

    IMFMediaBuffer *b1d = NULL;
    IMFSample *samp = NULL;
    CHECK_HR(MFCreateMemoryBuffer(32 * 32 * 4, &b1d), S_OK);
    IMFMediaBuffer_SetCurrentLength(b1d, 32 * 32 * 4);
    CHECK_HR(MFCreateSample(&samp), S_OK);
    CHECK_HR(IMFSample_AddBuffer(samp, b1d), S_OK);
    IMFSample_SetSampleTime(samp, 0);
    IMFSample_SetSampleDuration(samp, 333333);
    CHECK_HR(IMFSinkWriter_WriteSample(w, sid, samp), S_OK);
    IMFSample_Release(samp);
    IMFMediaBuffer_Release(b1d);
    CHECK_HR(IMFSinkWriter_Finalize(w), E_INVALIDARG);
    IMFSinkWriter_Release(w);
    IMFByteStream_Release(bs);
    IStream_Release(istm);

    VirtualFree(guard_region, 0, MEM_RELEASE);
    printf("test_bug1_mfwriter_pitch done (fails=%d)\n", g_fails);
}

/* ============================================================================
 * Test 2: Bug 2 — IMFTopologyNode::inputs_/outputs_ concurrent race & UAF
 * ============================================================================ */
typedef struct {
    IMFTopology *topo;
    IMFTopologyNode *n[4];
    volatile LONG stop;
    volatile LONG iters;
} TopoRaceCtx;

static DWORD WINAPI topo_mutator_thread(void *arg)
{
    TopoRaceCtx *c = (TopoRaceCtx *)arg;
    unsigned step = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD out_idx = step & 7u;
        DWORD in_idx = (step >> 3) & 3u;
        IMFTopologyNode *dst = (step & 1) ? c->n[1] : c->n[2];
        IMFTopologyNode_ConnectOutput(c->n[0], out_idx, dst, in_idx);
        IMFTopologyNode_ConnectOutput(dst, 0, c->n[3], step & 3u);
        if ((step & 3) == 0) IMFTopologyNode_DisconnectOutput(c->n[0], out_idx);
        if ((step & 7) == 5) IMFTopologyNode_DisconnectOutput(dst, 0);
        step++;
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static DWORD WINAPI topo_reader_thread(void *arg)
{
    TopoRaceCtx *c = (TopoRaceCtx *)arg;
    unsigned step = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD cnt = 0, idx = 0;
        IMFTopologyNode *peer = NULL;
        IMFTopologyNode_GetOutputCount(c->n[0], &cnt);
        if (IMFTopologyNode_GetOutput(c->n[0], step & 7u, &peer, &idx) == S_OK && peer)
            IMFTopologyNode_Release(peer);
        peer = NULL;
        IMFTopologyNode_GetInputCount(c->n[1], &cnt);
        if (IMFTopologyNode_GetInput(c->n[1], step & 3u, &peer, &idx) == S_OK && peer)
            IMFTopologyNode_Release(peer);
        peer = NULL;
        if (IMFTopologyNode_GetInput(c->n[3], step & 3u, &peer, &idx) == S_OK && peer)
            IMFTopologyNode_Release(peer);
        IMFMediaType *mt = NULL;
        if (IMFTopologyNode_GetOutputPrefType(c->n[0], step & 7u, &mt) == S_OK && mt)
            IMFMediaType_Release(mt);
        step++;
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static DWORD WINAPI topo_cloner_thread(void *arg)
{
    TopoRaceCtx *c = (TopoRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        IMFTopology *clone = NULL;
        if (MFCreateTopology(&clone) == S_OK && clone) {
            IMFTopology_CloneFrom(clone, c->topo);
            IMFTopology_Release(clone);
        }
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static DWORD WINAPI topo_remove_thread(void *arg)
{
    TopoRaceCtx *c = (TopoRaceCtx *)arg;
    unsigned step = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        IMFTopologyNode *tmp = NULL;
        if (MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &tmp) == S_OK && tmp) {
            IMFTopology_AddNode(c->topo, tmp);
            IMFTopologyNode_ConnectOutput(c->n[0], 4 + (step & 3u), tmp, 0);
            IMFTopologyNode_ConnectOutput(tmp, 0, c->n[3], 4 + (step & 3u));
            IMFTopology_RemoveNode(c->topo, tmp);
            IMFTopologyNode_Release(tmp);
        }
        step++;
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_bug2_mfsession_topo_race(void)
{
    TopoRaceCtx ctx = { 0 };
    CHECK_HR(MFCreateTopology(&ctx.topo), S_OK);
    CHECK_HR(MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &ctx.n[0]), S_OK);
    CHECK_HR(MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &ctx.n[1]), S_OK);
    CHECK_HR(MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &ctx.n[2]), S_OK);
    CHECK_HR(MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &ctx.n[3]), S_OK);
    for (int i = 0; i < 4; i++) CHECK_HR(IMFTopology_AddNode(ctx.topo, ctx.n[i]), S_OK);

    HANDLE th[4];
    th[0] = CreateThread(NULL, 0, topo_mutator_thread, &ctx, 0, NULL);
    th[1] = CreateThread(NULL, 0, topo_reader_thread, &ctx, 0, NULL);
    th[2] = CreateThread(NULL, 0, topo_cloner_thread, &ctx, 0, NULL);
    th[3] = CreateThread(NULL, 0, topo_remove_thread, &ctx, 0, NULL);
    Sleep(250);
    InterlockedExchange(&ctx.stop, 1);
    WaitForMultipleObjects(4, th, TRUE, 5000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(ctx.iters > 100);

    IMFTopology_Clear(ctx.topo);
    for (int i = 0; i < 4; i++) IMFTopologyNode_Release(ctx.n[i]);
    IMFTopology_Release(ctx.topo);
    printf("test_bug2_mfsession_topo_race done (iters=%ld, fails=%d)\n", ctx.iters, g_fails);
}

/* ============================================================================
 * Shared DirectShow mock helpers for Tests 3 & 4
 * ============================================================================ */
typedef struct {
    IMediaSample iface;
    volatile LONG ref;
    BYTE *buf;
    LONG size;
    LONG actual;
    REFERENCE_TIME t0, t1;
    BOOL has_time;
    IBaseFilter *reenter_filter;
    LONG reenter_hits;
    BOOL raise_on_get_actual;
    AM_MEDIA_TYPE *attached_mt;
    HANDLE entered_ev;
    HANDLE block_ev;
} MockSample;

static HRESULT WINAPI ms_qi(IMediaSample *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMediaSample)) {
        *ppv = This;
        InterlockedIncrement(&((MockSample *)This)->ref);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IMediaSample *This) { return (ULONG)InterlockedIncrement(&((MockSample *)This)->ref); }
static ULONG WINAPI ms_release(IMediaSample *This) { return (ULONG)InterlockedDecrement(&((MockSample *)This)->ref); }
static HRESULT WINAPI ms_getptr(IMediaSample *This, BYTE **pp)
{
    MockSample *s = (MockSample *)This;
    if (s->reenter_filter) {
        FILTER_STATE st;
        if (SUCCEEDED(IBaseFilter_GetState(s->reenter_filter, 0, &st)))
            InterlockedIncrement(&s->reenter_hits);
    }
    if (s->entered_ev) SetEvent(s->entered_ev);
    if (s->block_ev) WaitForSingleObject(s->block_ev, 5000);
    *pp = s->buf;
    return s->buf ? S_OK : E_FAIL;
}
static LONG WINAPI ms_getsize(IMediaSample *This) { return ((MockSample *)This)->size; }
static HRESULT WINAPI ms_gettime(IMediaSample *This, REFERENCE_TIME *a, REFERENCE_TIME *b)
{
    MockSample *s = (MockSample *)This;
    if (s->reenter_filter) {
        FILTER_STATE st;
        if (SUCCEEDED(IBaseFilter_GetState(s->reenter_filter, 0, &st)))
            InterlockedIncrement(&s->reenter_hits);
    }
    if (!s->has_time) return VFW_E_SAMPLE_TIME_NOT_SET;
    if (a) *a = s->t0;
    if (b) *b = s->t1;
    return S_OK;
}
static HRESULT WINAPI ms_settime(IMediaSample *This, REFERENCE_TIME *a, REFERENCE_TIME *b)
{
    MockSample *s = (MockSample *)This;
    if (a) { s->t0 = *a; s->t1 = b ? *b : *a; s->has_time = TRUE; } else s->has_time = FALSE;
    return S_OK;
}
static HRESULT WINAPI ms_issync(IMediaSample *This) { (void)This; return S_OK; }
static HRESULT WINAPI ms_setsync(IMediaSample *This, BOOL v) { (void)This; (void)v; return S_OK; }
static HRESULT WINAPI ms_ispre(IMediaSample *This) { (void)This; return S_FALSE; }
static HRESULT WINAPI ms_setpre(IMediaSample *This, BOOL v) { (void)This; (void)v; return S_OK; }
static LONG WINAPI ms_getact(IMediaSample *This)
{
    MockSample *s = (MockSample *)This;
    if (s->raise_on_get_actual) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (s->reenter_filter) {
        FILTER_STATE st;
        if (SUCCEEDED(IBaseFilter_GetState(s->reenter_filter, 0, &st)))
            InterlockedIncrement(&s->reenter_hits);
    }
    return s->actual;
}
static HRESULT WINAPI ms_setact(IMediaSample *This, LONG n) { ((MockSample *)This)->actual = n; return S_OK; }
static HRESULT WINAPI ms_getmt(IMediaSample *This, AM_MEDIA_TYPE **pp)
{
    MockSample *s = (MockSample *)This;
    if (!s->attached_mt) { *pp = NULL; return S_FALSE; }
    AM_MEDIA_TYPE *c = (AM_MEDIA_TYPE *)CoTaskMemAlloc(sizeof(*c));
    if (!c) return E_OUTOFMEMORY;
    *c = *s->attached_mt;
    c->pUnk = NULL;
    if (c->cbFormat && s->attached_mt->pbFormat) {
        c->pbFormat = (BYTE *)CoTaskMemAlloc(c->cbFormat);
        if (!c->pbFormat) { CoTaskMemFree(c); return E_OUTOFMEMORY; }
        memcpy(c->pbFormat, s->attached_mt->pbFormat, c->cbFormat);
    } else {
        c->pbFormat = NULL;
        c->cbFormat = 0;
    }
    *pp = c;
    return S_OK;
}
static HRESULT WINAPI ms_setmt(IMediaSample *This, AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return S_OK; }
static HRESULT WINAPI ms_isdisc(IMediaSample *This) { (void)This; return S_FALSE; }
static HRESULT WINAPI ms_setdisc(IMediaSample *This, BOOL v) { (void)This; (void)v; return S_OK; }
static HRESULT WINAPI ms_getmtime(IMediaSample *This, LONGLONG *a, LONGLONG *b) { (void)This; (void)a; (void)b; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI ms_setmtime(IMediaSample *This, LONGLONG *a, LONGLONG *b) { (void)This; (void)a; (void)b; return S_OK; }

static IMediaSampleVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_release,
    ms_getptr, ms_getsize, ms_gettime, ms_settime,
    ms_issync, ms_setsync, ms_ispre, ms_setpre,
    ms_getact, ms_setact, ms_getmt, ms_setmt,
    ms_isdisc, ms_setdisc, ms_getmtime, ms_setmtime
};

/* Minimal mock IPin + IMemInputPin + IMemAllocator for connecting filters */
typedef struct MockDownPin MockDownPin;
typedef struct {
    IMemAllocator iface;
    volatile LONG ref;
    IMediaSample *next_sample;
    LONG buf_size;
} MockAlloc;

static HRESULT WINAPI ma_qi(IMemAllocator *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMemAllocator)) {
        *ppv = This; InterlockedIncrement(&((MockAlloc *)This)->ref); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ma_addref(IMemAllocator *This) { return (ULONG)InterlockedIncrement(&((MockAlloc *)This)->ref); }
static ULONG WINAPI ma_release(IMemAllocator *This) { return (ULONG)InterlockedDecrement(&((MockAlloc *)This)->ref); }
static HRESULT WINAPI ma_setprop(IMemAllocator *This, ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act)
{
    MockAlloc *a = (MockAlloc *)This;
    if (act) {
        act->cBuffers = req && req->cBuffers > 0 ? req->cBuffers : 1;
        act->cbBuffer = req && req->cbBuffer > 0 ? req->cbBuffer : a->buf_size;
        act->cbAlign = 1;
        act->cbPrefix = 0;
    }
    return S_OK;
}
static HRESULT WINAPI ma_getprop(IMemAllocator *This, ALLOCATOR_PROPERTIES *act)
{
    MockAlloc *a = (MockAlloc *)This;
    if (act) { act->cBuffers = 1; act->cbBuffer = a->buf_size; act->cbAlign = 1; act->cbPrefix = 0; }
    return S_OK;
}
static HRESULT WINAPI ma_commit(IMemAllocator *This) { (void)This; return S_OK; }
static HRESULT WINAPI ma_decommit(IMemAllocator *This) { (void)This; return S_OK; }
static HRESULT WINAPI ma_getbuf(IMemAllocator *This, IMediaSample **pp, REFERENCE_TIME *a, REFERENCE_TIME *b, DWORD f)
{
    MockAlloc *al = (MockAlloc *)This;
    (void)a; (void)b; (void)f;
    if (!al->next_sample) return E_FAIL;
    *pp = al->next_sample;
    IMediaSample_AddRef(*pp);
    return S_OK;
}
static HRESULT WINAPI ma_relbuf(IMemAllocator *This, IMediaSample *s) { (void)This; (void)s; return S_OK; }

static IMemAllocatorVtbl g_ma_vtbl = {
    ma_qi, ma_addref, ma_release,
    ma_setprop, ma_getprop, ma_commit, ma_decommit, ma_getbuf, ma_relbuf
};

struct MockDownPin {
    IPin iface_pin;
    IMemInputPin iface_mip;
    volatile LONG ref;
    PIN_DIRECTION dir;
    IPin *peer;
    MockAlloc *alloc;
    LONG received;
    BYTE last_pixels[64];
    LONG last_len;
};

static MockDownPin *mdp_from_mip(IMemInputPin *p)
{
    return (MockDownPin *)((BYTE *)p - offsetof(MockDownPin, iface_mip));
}

static HRESULT WINAPI mp_qi(IPin *This, REFIID riid, void **ppv)
{
    MockDownPin *p = (MockDownPin *)This;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) {
        *ppv = &p->iface_pin; InterlockedIncrement(&p->ref); return S_OK;
    }
    if (p->dir == PINDIR_INPUT && IsEqualIID(riid, &IID_IMemInputPin)) {
        *ppv = &p->iface_mip; InterlockedIncrement(&p->ref); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(IPin *This) { return (ULONG)InterlockedIncrement(&((MockDownPin *)This)->ref); }
static ULONG WINAPI mp_release(IPin *This) { return (ULONG)InterlockedDecrement(&((MockDownPin *)This)->ref); }
static HRESULT WINAPI mp_connect(IPin *This, IPin *r, const AM_MEDIA_TYPE *mt) { (void)This; (void)r; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mp_recvconn(IPin *This, IPin *c, const AM_MEDIA_TYPE *mt)
{
    MockDownPin *p = (MockDownPin *)This;
    (void)mt;
    p->peer = c;
    return S_OK;
}
static HRESULT WINAPI mp_disc(IPin *This) { ((MockDownPin *)This)->peer = NULL; return S_OK; }
static HRESULT WINAPI mp_connto(IPin *This, IPin **pp)
{
    MockDownPin *p = (MockDownPin *)This;
    if (!p->peer) { *pp = NULL; return VFW_E_NOT_CONNECTED; }
    *pp = p->peer; IPin_AddRef(*pp); return S_OK;
}
static HRESULT WINAPI mp_connmt(IPin *This, AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI mp_qinfo(IPin *This, PIN_INFO *pi)
{
    memset(pi, 0, sizeof(*pi));
    pi->dir = ((MockDownPin *)This)->dir;
    return S_OK;
}
static HRESULT WINAPI mp_qdir(IPin *This, PIN_DIRECTION *d) { *d = ((MockDownPin *)This)->dir; return S_OK; }
static HRESULT WINAPI mp_qid(IPin *This, LPWSTR *id) { (void)This; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI mp_qacc(IPin *This, const AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return S_OK; }
static HRESULT WINAPI mp_enum(IPin *This, IEnumMediaTypes **e) { (void)This; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mp_qint(IPin *This, IPin **a, ULONG *n) { (void)This; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mp_eos(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI mp_bf(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI mp_ef(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI mp_ns(IPin *This, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)This; (void)a; (void)b; (void)r; return S_OK; }

static IPinVtbl g_mp_vtbl = {
    mp_qi, mp_addref, mp_release,
    mp_connect, mp_recvconn, mp_disc, mp_connto, mp_connmt,
    mp_qinfo, mp_qdir, mp_qid, mp_qacc, mp_enum, mp_qint,
    mp_eos, mp_bf, mp_ef, mp_ns
};

static HRESULT WINAPI mip_qi(IMemInputPin *This, REFIID riid, void **ppv) { return mp_qi(&mdp_from_mip(This)->iface_pin, riid, ppv); }
static ULONG WINAPI mip_addref(IMemInputPin *This) { return mp_addref(&mdp_from_mip(This)->iface_pin); }
static ULONG WINAPI mip_release(IMemInputPin *This) { return mp_release(&mdp_from_mip(This)->iface_pin); }
static HRESULT WINAPI mip_getalloc(IMemInputPin *This, IMemAllocator **pp)
{
    MockDownPin *p = mdp_from_mip(This);
    if (!p->alloc) return VFW_E_NO_ALLOCATOR;
    *pp = &p->alloc->iface;
    IMemAllocator_AddRef(*pp);
    return S_OK;
}
static HRESULT WINAPI mip_notify(IMemInputPin *This, IMemAllocator *a, BOOL ro) { (void)This; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI mip_req(IMemInputPin *This, ALLOCATOR_PROPERTIES *pr) { (void)This; (void)pr; return S_OK; }
static HRESULT WINAPI mip_recv(IMemInputPin *This, IMediaSample *s)
{
    MockDownPin *p = mdp_from_mip(This);
    InterlockedIncrement(&p->received);
    BYTE *ptr = NULL;
    LONG len = IMediaSample_GetActualDataLength(s);
    if (SUCCEEDED(IMediaSample_GetPointer(s, &ptr)) && ptr && len > 0) {
        LONG cp = len < (LONG)sizeof(p->last_pixels) ? len : (LONG)sizeof(p->last_pixels);
        memcpy(p->last_pixels, ptr, (size_t)cp);
        p->last_len = len;
    }
    return S_OK;
}
static HRESULT WINAPI mip_recv_m(IMemInputPin *This, IMediaSample **ss, LONG n, LONG *done)
{
    LONG ok = 0;
    for (LONG i = 0; i < n; i++) { if (SUCCEEDED(mip_recv(This, ss[i]))) ok++; }
    if (done) *done = ok;
    return S_OK;
}
static HRESULT WINAPI mip_block(IMemInputPin *This) { (void)This; return S_FALSE; }

static IMemInputPinVtbl g_mip_vtbl = {
    mip_qi, mip_addref, mip_release,
    mip_getalloc, mip_notify, mip_req, mip_recv, mip_recv_m, mip_block
};

static IPin *find_filter_pin(IBaseFilter *f, PIN_DIRECTION dir, int index)
{
    IEnumPins *ep = NULL;
    if (FAILED(IBaseFilter_EnumPins(f, &ep)) || !ep) return NULL;
    IPin *pin = NULL, *found = NULL;
    int seen = 0;
    while (IEnumPins_Next(ep, 1, &pin, NULL) == S_OK) {
        PIN_DIRECTION d;
        if (SUCCEEDED(IPin_QueryDirection(pin, &d)) && d == dir) {
            if (seen == index) { found = pin; break; }
            seen++;
        }
        IPin_Release(pin);
    }
    IEnumPins_Release(ep);
    return found;
}

static void init_rgb_mt(AM_MEDIA_TYPE *mt, VIDEOINFOHEADER *vih, const GUID *sub, LONG w, LONG h, WORD bpp)
{
    memset(mt, 0, sizeof(*mt));
    memset(vih, 0, sizeof(*vih));
    DWORD stride = (((DWORD)w * (bpp / 8u)) + 3u) & ~3u;
    DWORD sz = stride * (DWORD)(h < 0 ? -h : h);
    vih->rcSource.right = w; vih->rcSource.bottom = h < 0 ? -h : h;
    vih->rcTarget = vih->rcSource;
    vih->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih->bmiHeader.biWidth = w;
    vih->bmiHeader.biHeight = h;
    vih->bmiHeader.biPlanes = 1;
    vih->bmiHeader.biBitCount = bpp;
    vih->bmiHeader.biCompression = BI_RGB;
    vih->bmiHeader.biSizeImage = sz;
    mt->majortype = MEDIATYPE_Video;
    mt->subtype = *sub;
    mt->bFixedSizeSamples = TRUE;
    mt->lSampleSize = sz;
    mt->formattype = FORMAT_VideoInfo;
    mt->cbFormat = sizeof(*vih);
    mt->pbFormat = (BYTE *)vih;
}

/* ============================================================================
 * Test 3: Bug 3 — Renderer::receive re-entrant guest IMediaSample & slot probes
 * ============================================================================ */
typedef struct {
    IMemInputPin *mip;
    IMediaSample *sample;
} RecvThreadArg;

static DWORD WINAPI recv_term_thread(void *p)
{
    RecvThreadArg *a = (RecvThreadArg *)p;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IMemInputPin_Receive(a->mip, a->sample);
    CoUninitialize();
    return 0;
}

typedef struct {
    IBaseFilter *f;
    HRESULT hr;
} StopThreadArg;

static DWORD WINAPI stop_filter_thread(void *p)
{
    StopThreadArg *a = (StopThreadArg *)p;
    a->hr = IBaseFilter_Stop(a->f);
    return 0;
}

static void test_renderer_one(const CLSID *clsid, const AM_MEDIA_TYPE *mt, DWORD sample_bytes, const char *name)
{
    IBaseFilter *f = NULL;
    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f);
    CHECK_HR(hr, S_OK);
    if (FAILED(hr) || !f) return;

    IPin *in_pin = find_filter_pin(f, PINDIR_INPUT, 0);
    CHECK(in_pin != NULL);
    IMemInputPin *mip = NULL;
    if (in_pin) IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mip);
    CHECK(mip != NULL);
    if (!mip) { if (in_pin) IPin_Release(in_pin); IBaseFilter_Release(f); return; }

    MockDownPin up = { { &g_mp_vtbl }, { &g_mip_vtbl }, 1, PINDIR_OUTPUT, NULL, NULL, 0, { 0 }, 0 };
    CHECK_HR(IPin_ReceiveConnection(in_pin, &up.iface_pin, mt), S_OK);
    CHECK_HR(IBaseFilter_Run(f, 0), S_OK);

    BYTE *buf = (BYTE *)calloc(1, sample_bytes);
    CHECK(buf != NULL);

    /* 3a: Re-entrant IMediaSample calling IBaseFilter::GetState inside GetTime/GetPointer/GetActualDataLength */
    MockSample s = { { &g_ms_vtbl }, 1, buf, (LONG)sample_bytes, (LONG)sample_bytes, 0, 10000, TRUE, f, 0, FALSE, NULL };
    CHECK_HR(IMemInputPin_Receive(mip, &s.iface), S_OK);
    CHECK(s.reenter_hits >= 3);

    /* 3b: Truncated vtable — slot 3 (GetPointer) = NULL -> E_POINTER */
    IMediaSampleVtbl bad_ptr_vtbl = g_ms_vtbl;
    bad_ptr_vtbl.GetPointer = NULL;
    MockSample bad1 = s;
    bad1.iface.lpVtbl = &bad_ptr_vtbl;
    bad1.reenter_filter = NULL;
    CHECK_HR(IMemInputPin_Receive(mip, &bad1.iface), E_POINTER);

    /* 3c: Truncated vtable — slot 11 (GetActualDataLength) = NULL -> E_POINTER */
    IMediaSampleVtbl bad_act_vtbl = g_ms_vtbl;
    bad_act_vtbl.GetActualDataLength = NULL;
    MockSample bad2 = s;
    bad2.iface.lpVtbl = &bad_act_vtbl;
    bad2.reenter_filter = NULL;
    CHECK_HR(IMemInputPin_Receive(mip, &bad2.iface), E_POINTER);

    /* 3d: TerminateThread mid-Receive snapshot must unwind rendering_ cleanly (at_end plain lock/broadcast) so Stop() completes */
    MockSample term_s = { { &g_ms_vtbl }, 1, buf, (LONG)sample_bytes, (LONG)sample_bytes, 0, 10000, TRUE, NULL, 0, FALSE, NULL,
                          CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    RecvThreadArg rarg = { mip, &term_s.iface };
    HANDLE rth = CreateThread(NULL, 0, recv_term_thread, &rarg, 0, NULL);
    CHECK(rth != NULL);
    if (rth) {
        CHECK(WaitForSingleObject(term_s.entered_ev, 3000) == WAIT_OBJECT_0);
        CHECK(TerminateThread(rth, 0xDEADu));
        CHECK(WaitForSingleObject(rth, 3000) == WAIT_OBJECT_0);
        CloseHandle(rth);
    }
    StopThreadArg sarg = { f, E_FAIL };
    HANDLE sth = CreateThread(NULL, 0, stop_filter_thread, &sarg, 0, NULL);
    CHECK(sth != NULL);
    if (sth) {
        CHECK(WaitForSingleObject(sth, 3000) == WAIT_OBJECT_0);
        CHECK_HR(sarg.hr, S_OK);
        CloseHandle(sth);
    }
    CloseHandle(term_s.entered_ev);
    CloseHandle(term_s.block_ev);

    CHECK_HR(IBaseFilter_Run(f, 0), S_OK);
    CHECK_HR(IMemInputPin_Receive(mip, &s.iface), S_OK);
    IBaseFilter_Stop(f);
    free(buf);
    IMemInputPin_Release(mip);
    IPin_Release(in_pin);
    IBaseFilter_Release(f);
    printf("  renderer %s ok (reenter_hits=%ld, fails=%d)\n", name, s.reenter_hits, g_fails);
}

static void test_bug3_dshow_renderer(void)
{
    AM_MEDIA_TYPE vmt;
    VIDEOINFOHEADER vih;
    init_rgb_mt(&vmt, &vih, &MEDIASUBTYPE_RGB32, 16, 16, 32);
    test_renderer_one(&CLSID_VideoRenderer, &vmt, 16 * 16 * 4, "VideoRenderer");

    AM_MEDIA_TYPE amt;
    WAVEFORMATEX wfx;
    memset(&amt, 0, sizeof(amt));
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 44100 * 4;
    amt.majortype = MEDIATYPE_Audio;
    amt.subtype = MEDIASUBTYPE_PCM;
    amt.bFixedSizeSamples = TRUE;
    amt.lSampleSize = 4;
    amt.formattype = FORMAT_WaveFormatEx;
    amt.cbFormat = sizeof(wfx);
    amt.pbFormat = (BYTE *)&wfx;
    test_renderer_one(&CLSID_DSoundRender, &amt, 1764, "DSoundRender");
}

/* ============================================================================
 * Test 4: Bug 4 — CLSID_Colour, CLSID_SmartTee, AMStreamPin::receive_video
 * ============================================================================ */
typedef struct {
    IMemInputPin *mip;
    volatile LONG stop;
    AM_MEDIA_TYPE *mt_a;
    AM_MEDIA_TYPE *mt_b;
} ColourRaceCtx;

static DWORD WINAPI colour_dyn_thread(void *arg)
{
    ColourRaceCtx *c = (ColourRaceCtx *)arg;
    BYTE pix[8 * 8 * 4];
    memset(pix, 0x5A, sizeof(pix));
    unsigned step = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        MockSample s = { { &g_ms_vtbl }, 1, pix, (LONG)sizeof(pix), 4 * 4 * 4, 0, 10000, TRUE, NULL, 0, FALSE, (step & 1) ? c->mt_a : c->mt_b };
        IMemInputPin_Receive(c->mip, &s.iface);
        step++;
    }
    return 0;
}

static void test_bug4_dshow_classes(void)
{
    /* ---- 4a: CLSID_Colour ---- */
    IBaseFilter *col = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_Colour, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&col), S_OK);
    if (col) {
        IPin *in_pin = find_filter_pin(col, PINDIR_INPUT, 0);
        IPin *out_pin = find_filter_pin(col, PINDIR_OUTPUT, 0);
        IMemInputPin *in_mip = NULL;
        if (in_pin) IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&in_mip);
        CHECK(in_pin && out_pin && in_mip);

        AM_MEDIA_TYPE in_mt4, in_mt8, out_mt4;
        VIDEOINFOHEADER in_v4, in_v8, out_v4;
        init_rgb_mt(&in_mt4, &in_v4, &MEDIASUBTYPE_RGB32, 4, 4, 32);
        init_rgb_mt(&in_mt8, &in_v8, &MEDIASUBTYPE_RGB32, 8, 8, 32);
        init_rgb_mt(&out_mt4, &out_v4, &MEDIASUBTYPE_RGB24, 4, 4, 24);

        MockDownPin up = { { &g_mp_vtbl }, { &g_mip_vtbl }, 1, PINDIR_OUTPUT, NULL, NULL, 0, { 0 }, 0 };
        MockAlloc out_alloc = { { &g_ma_vtbl }, 1, NULL, 4 * 4 * 3 };
        MockDownPin down = { { &g_mp_vtbl }, { &g_mip_vtbl }, 1, PINDIR_INPUT, NULL, &out_alloc, 0, { 0 }, 0 };

        CHECK_HR(IPin_ReceiveConnection(in_pin, &up.iface_pin, &in_mt4), S_OK);
        CHECK_HR(IPin_Connect(out_pin, &down.iface_pin, &out_mt4), S_OK);
        CHECK_HR(IBaseFilter_Run(col, 0), S_OK);

        BYTE src_buf[4 * 4 * 4], dst_buf[4 * 4 * 3];
        for (int i = 0; i < 16; i++) { src_buf[i*4+0] = 0x11; src_buf[i*4+1] = 0x22; src_buf[i*4+2] = 0x33; src_buf[i*4+3] = 0xff; }

        /* (i) Positive control */
        MockSample out_s = { { &g_ms_vtbl }, 1, dst_buf, (LONG)sizeof(dst_buf), 0, 0, 0, FALSE, NULL, 0, FALSE, NULL };
        out_alloc.next_sample = &out_s.iface;
        MockSample in_s = { { &g_ms_vtbl }, 1, src_buf, (LONG)sizeof(src_buf), (LONG)sizeof(src_buf), 0, 10000, TRUE, NULL, 0, FALSE, NULL };
        CHECK_HR(IMemInputPin_Receive(in_mip, &in_s.iface), S_OK);
        CHECK(down.received == 1 && down.last_len == 48);
        CHECK(down.last_pixels[0] == 0x11 && down.last_pixels[1] == 0x22 && down.last_pixels[2] == 0x33);
        CHECK(out_s.ref == 1);

        /* (ii) SEH unwind inside s->GetActualDataLength() MUST NOT leak out_s */
        MockSample seh_in = in_s;
        seh_in.raise_on_get_actual = TRUE;
        EXPECT_SEH(TEST_SEH_CODE, IMemInputPin_Receive(in_mip, &seh_in.iface));
        CHECK(out_s.ref == 1);

        /* (iii) Downstream out_s with truncated vtable (slot 4 GetSize = NULL) -> E_POINTER, no leak */
        IMediaSampleVtbl bad_sz_vtbl = g_ms_vtbl;
        bad_sz_vtbl.GetSize = NULL;
        MockSample bad_out = out_s;
        bad_out.iface.lpVtbl = &bad_sz_vtbl;
        bad_out.ref = 1;
        out_alloc.next_sample = &bad_out.iface;
        CHECK_HR(IMemInputPin_Receive(in_mip, &in_s.iface), E_POINTER);
        CHECK(bad_out.ref == 1);

        /* (iv) Downstream out_s with PAGE_READONLY buffer -> E_POINTER, no SIGSEGV, no leak */
        BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro_page != NULL);
        MockSample ro_out = out_s;
        ro_out.buf = ro_page;
        ro_out.ref = 1;
        out_alloc.next_sample = &ro_out.iface;
        CHECK_HR(IMemInputPin_Receive(in_mip, &in_s.iface), E_POINTER);
        CHECK(ro_out.ref == 1);
        VirtualFree(ro_page, 0, MEM_RELEASE);

        /* (v) Concurrent dynamic format change race test */
        out_alloc.next_sample = &out_s.iface;
        ColourRaceCtx rc = { in_mip, 0, &in_mt4, &in_mt8 };
        HANDLE th = CreateThread(NULL, 0, colour_dyn_thread, &rc, 0, NULL);
        for (int i = 0; i < 200; i++) IMemInputPin_Receive(in_mip, &in_s.iface);
        InterlockedExchange(&rc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(out_s.ref == 1);

        IBaseFilter_Stop(col);
        IPin_Disconnect(out_pin);
        IPin_Disconnect(in_pin);
        IMemInputPin_Release(in_mip);
        IPin_Release(out_pin);
        IPin_Release(in_pin);
        IBaseFilter_Release(col);
    }

    /* ---- 4b: CLSID_SmartTee bad preview out_s ---- */
    IBaseFilter *tee = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_SmartTee, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&tee), S_OK);
    if (tee) {
        IPin *in_pin = find_filter_pin(tee, PINDIR_INPUT, 0);
        IPin *cap_pin = find_filter_pin(tee, PINDIR_OUTPUT, 0);
        IPin *prv_pin = find_filter_pin(tee, PINDIR_OUTPUT, 1);
        IMemInputPin *in_mip = NULL;
        if (in_pin) IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&in_mip);
        CHECK(in_pin && cap_pin && prv_pin && in_mip);

        AM_MEDIA_TYPE mt;
        VIDEOINFOHEADER vih;
        init_rgb_mt(&mt, &vih, &MEDIASUBTYPE_RGB32, 4, 4, 32);
        MockDownPin up = { { &g_mp_vtbl }, { &g_mip_vtbl }, 1, PINDIR_OUTPUT, NULL, NULL, 0, { 0 }, 0 };
        MockAlloc cap_al = { { &g_ma_vtbl }, 1, NULL, 64 };
        MockAlloc prv_al = { { &g_ma_vtbl }, 1, NULL, 64 };
        MockDownPin cap_d = { { &g_mp_vtbl }, { &g_mip_vtbl }, 1, PINDIR_INPUT, NULL, &cap_al, 0, { 0 }, 0 };
        MockDownPin prv_d = { { &g_mp_vtbl }, { &g_mip_vtbl }, 1, PINDIR_INPUT, NULL, &prv_al, 0, { 0 }, 0 };

        CHECK_HR(IPin_ReceiveConnection(in_pin, &up.iface_pin, &mt), S_OK);
        /* SmartTee shares its input pin's allocator with Capture and Preview outputs */
        CHECK_HR(IMemInputPin_NotifyAllocator(in_mip, &prv_al.iface, FALSE), S_OK);
        CHECK_HR(IPin_Connect(cap_pin, &cap_d.iface_pin, &mt), S_OK);
        CHECK_HR(IPin_Connect(prv_pin, &prv_d.iface_pin, &mt), S_OK);
        CHECK_HR(IBaseFilter_Run(tee, 0), S_OK);

        BYTE src[64] = { 0 };
        MockSample in_s = { { &g_ms_vtbl }, 1, src, 64, 64, 0, 10000, TRUE, NULL, 0, FALSE, NULL };

        /* Preview allocator returns bad vtable (slot 6 SetTime = NULL) -> E_POINTER */
        IMediaSampleVtbl bad_st = g_ms_vtbl;
        bad_st.SetTime = NULL;
        MockSample bad_copy = { { &bad_st }, 1, src, 64, 0, 0, 0, FALSE, NULL, 0, FALSE, NULL };
        prv_al.next_sample = &bad_copy.iface;
        CHECK_HR(IMemInputPin_Receive(in_mip, &in_s.iface), E_POINTER);
        CHECK(bad_copy.ref == 1);

        /* Preview allocator returns PAGE_READONLY dst_p -> E_POINTER */
        BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        MockSample ro_copy = { { &g_ms_vtbl }, 1, ro_page, 64, 0, 0, 0, FALSE, NULL, 0, FALSE, NULL };
        prv_al.next_sample = &ro_copy.iface;
        CHECK_HR(IMemInputPin_Receive(in_mip, &in_s.iface), E_POINTER);
        CHECK(ro_copy.ref == 1);
        VirtualFree(ro_page, 0, MEM_RELEASE);

        IBaseFilter_Stop(tee);
        IPin_Disconnect(prv_pin);
        IPin_Disconnect(cap_pin);
        IPin_Disconnect(in_pin);
        IMemInputPin_Release(in_mip);
        IPin_Release(prv_pin);
        IPin_Release(cap_pin);
        IPin_Release(in_pin);
        IBaseFilter_Release(tee);
    }

    /* ---- 4c: AMStreamPin::receive_video unprobed slots {3, 4, 11} ---- */
    IAMMultiMediaStream *amm = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream, (void **)&amm), S_OK);
    if (amm) {
        CHECK_HR(IAMMultiMediaStream_Initialize(amm, STREAMTYPE_READ, 0, NULL), S_OK);
        IMediaStream *vid_ms = NULL;
        CHECK_HR(IAMMultiMediaStream_AddMediaStream(amm, NULL, &T_MSPID_PrimaryVideo, 0, &vid_ms), S_OK);
        IGraphBuilder *gb = NULL;
        CHECK_HR(IAMMultiMediaStream_GetFilterGraph(amm, &gb), S_OK);
        IMemInputPin *vmip = NULL;
        if (gb) {
            IEnumFilters *ef = NULL;
            if (SUCCEEDED(IGraphBuilder_EnumFilters(gb, &ef)) && ef) {
                IBaseFilter *flt = NULL;
                while (IEnumFilters_Next(ef, 1, &flt, NULL) == S_OK && !vmip) {
                    IPin *p = find_filter_pin(flt, PINDIR_INPUT, 0);
                    if (p) {
                        IPin_QueryInterface(p, &IID_IMemInputPin, (void **)&vmip);
                        IPin_Release(p);
                    }
                    IBaseFilter_Release(flt);
                }
                IEnumFilters_Release(ef);
            }
            IGraphBuilder_Release(gb);
        }
        CHECK(vmip != NULL);
        if (vmip) {
            BYTE buf[64] = { 0 };
            IMediaSampleVtbl no_ptr = g_ms_vtbl;
            no_ptr.GetPointer = NULL;
            MockSample s1 = { { &no_ptr }, 1, buf, 64, 64, 0, 10000, TRUE, NULL, 0, FALSE, NULL };
            CHECK_HR(IMemInputPin_Receive(vmip, &s1.iface), E_POINTER);

            IMediaSampleVtbl no_act = g_ms_vtbl;
            no_act.GetActualDataLength = NULL;
            MockSample s2 = { { &no_act }, 1, buf, 64, 64, 0, 10000, TRUE, NULL, 0, FALSE, NULL };
            CHECK_HR(IMemInputPin_Receive(vmip, &s2.iface), E_POINTER);
            IMemInputPin_Release(vmip);
        }
        if (vid_ms) IMediaStream_Release(vid_ms);
        IAMMultiMediaStream_Release(amm);
    }
    printf("test_bug4_dshow_classes done (fails=%d)\n", g_fails);
}

/* ============================================================================
 * Test 5: Bug 5 — H264EncoderMFT >64 MiB frame & unbounded queue + drain
 * ============================================================================ */
typedef struct {
    IMFMediaBuffer iface;
    volatile LONG ref;
    BYTE *ptr;
    DWORD len;
} BigBuf;

static HRESULT WINAPI bb_qi(IMFMediaBuffer *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFMediaBuffer)) {
        *ppv = This; InterlockedIncrement(&((BigBuf *)This)->ref); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bb_addref(IMFMediaBuffer *This) { return (ULONG)InterlockedIncrement(&((BigBuf *)This)->ref); }
static ULONG WINAPI bb_release(IMFMediaBuffer *This) { return (ULONG)InterlockedDecrement(&((BigBuf *)This)->ref); }
static HRESULT WINAPI bb_lock(IMFMediaBuffer *This, BYTE **pp, DWORD *maxl, DWORD *curl)
{
    BigBuf *b = (BigBuf *)This;
    *pp = b->ptr;
    if (maxl) *maxl = b->len;
    if (curl) *curl = b->len;
    return S_OK;
}
static HRESULT WINAPI bb_unlock(IMFMediaBuffer *This) { (void)This; return S_OK; }
static HRESULT WINAPI bb_getcur(IMFMediaBuffer *This, DWORD *l) { *l = ((BigBuf *)This)->len; return S_OK; }
static HRESULT WINAPI bb_setcur(IMFMediaBuffer *This, DWORD l) { ((BigBuf *)This)->len = l; return S_OK; }
static HRESULT WINAPI bb_getmax(IMFMediaBuffer *This, DWORD *l) { *l = ((BigBuf *)This)->len; return S_OK; }

static IMFMediaBufferVtbl g_bb_vtbl = { bb_qi, bb_addref, bb_release, bb_lock, bb_unlock, bb_getcur, bb_setcur, bb_getmax };

static void test_bug5_h264_encoder(void)
{
    IMFTransform *enc = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&enc), S_OK);
    if (!enc) return;

    IMFMediaType *out_mt = make_mf_vtype(&MFVideoFormat_H264, 32, 32, 400000);
    IMFMediaType *in_mt = make_mf_vtype(&MFVideoFormat_NV12, 32, 32, 0);
    CHECK_HR(IMFTransform_SetOutputType(enc, 0, out_mt, 0), S_OK);
    CHECK_HR(IMFTransform_SetInputType(enc, 0, in_mt, 0), S_OK);
    IMFMediaType_Release(out_mt);
    IMFMediaType_Release(in_mt);

    /* 5a: >64 MiB buffer (65 MiB) MUST NOT be silently dropped to 6-byte fake AUD NAL */
    const DWORD big_sz = 65u * 1024u * 1024u;
    BYTE *big_mem = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_mem != NULL);
    if (big_mem) {
        memset(big_mem, 0x80, 32 * 32 * 3 / 2);
        BigBuf bb = { { &g_bb_vtbl }, 1, big_mem, big_sz };
        IMFSample *in_s = NULL;
        CHECK_HR(MFCreateSample(&in_s), S_OK);
        CHECK_HR(IMFSample_AddBuffer(in_s, &bb.iface), S_OK);
        IMFSample_SetSampleTime(in_s, 0);
        IMFSample_SetSampleDuration(in_s, 333333);
        CHECK_HR(IMFTransform_ProcessInput(enc, 0, in_s, 0), S_OK);

        MFT_OUTPUT_DATA_BUFFER ob = { 0 };
        DWORD status = 0;
        HRESULT hr = IMFTransform_ProcessOutput(enc, 0, 1, &ob, &status);
        CHECK_HR(hr, S_OK);
        DWORD total_real_bytes = 0;
        if (SUCCEEDED(hr) && ob.pSample) {
            DWORD len = 0;
            IMFSample_GetTotalLength(ob.pSample, &len);
            if (len > 6) total_real_bytes += len;
            IMFSample_Release(ob.pSample);
        }
        /* Drain in case x264 buffered the first frame */
        CHECK_HR(IMFTransform_ProcessMessage(enc, MFT_MESSAGE_COMMAND_DRAIN, 0), S_OK);
        for (;;) {
            memset(&ob, 0, sizeof(ob));
            status = 0;
            hr = IMFTransform_ProcessOutput(enc, 0, 1, &ob, &status);
            if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) break;
            CHECK_HR(hr, S_OK);
            if (FAILED(hr)) break;
            if (ob.pSample) {
                DWORD len = 0;
                IMFSample_GetTotalLength(ob.pSample, &len);
                if (len > 6) total_real_bytes += len;
                IMFSample_Release(ob.pSample);
            }
        }
        CHECK(total_real_bytes > 6);
        IMFSample_Release(in_s);
        CHECK(bb.ref == 1);
        VirtualFree(big_mem, 0, MEM_RELEASE);
    }

    /* 5b: Flush, encode 270 frames + test BUFFERTOOSMALL push_front + full DRAIN */
    CHECK_HR(IMFTransform_ProcessMessage(enc, MFT_MESSAGE_COMMAND_FLUSH, 0), S_OK);
    const DWORD fsz = 32 * 32 * 3 / 2;
    IMFMediaBuffer *fb = NULL;
    CHECK_HR(MFCreateMemoryBuffer(fsz, &fb), S_OK);
    BYTE *fp = NULL;
    if (SUCCEEDED(IMFMediaBuffer_Lock(fb, &fp, NULL, NULL)) && fp) {
        memset(fp, 0x60, fsz);
        IMFMediaBuffer_Unlock(fb);
    }
    IMFMediaBuffer_SetCurrentLength(fb, fsz);

    int out_pkts = 0;
    BOOL tested_small = FALSE;
    for (int i = 0; i < 270; i++) {
        IMFSample *in_s = NULL;
        CHECK_HR(MFCreateSample(&in_s), S_OK);
        CHECK_HR(IMFSample_AddBuffer(in_s, fb), S_OK);
        IMFSample_SetSampleTime(in_s, (LONGLONG)i * 333333);
        IMFSample_SetSampleDuration(in_s, 333333);
        CHECK_HR(IMFTransform_ProcessInput(enc, 0, in_s, 0), S_OK);
        IMFSample_Release(in_s);

        MFT_OUTPUT_DATA_BUFFER ob = { 0 };
        DWORD status = 0;
        if (!tested_small && i == 10) {
            /* Supply a 6-byte caller buffer -> expect MF_E_BUFFERTOOSMALL (or S_OK if 6-byte AUD) */
            IMFSample *sm_s = NULL;
            IMFMediaBuffer *sm_b = NULL;
            MFCreateSample(&sm_s);
            MFCreateMemoryBuffer(6, &sm_b);
            IMFSample_AddBuffer(sm_s, sm_b);
            ob.pSample = sm_s;
            HRESULT shr = IMFTransform_ProcessOutput(enc, 0, 1, &ob, &status);
            if (shr == MF_E_BUFFERTOOSMALL) {
                tested_small = TRUE;
                /* Retry without caller buffer -> must get the pushed-back packet */
                memset(&ob, 0, sizeof(ob));
                status = 0;
                CHECK_HR(IMFTransform_ProcessOutput(enc, 0, 1, &ob, &status), S_OK);
                if (ob.pSample) { out_pkts++; IMFSample_Release(ob.pSample); }
            } else if (SUCCEEDED(shr)) {
                out_pkts++;
            }
            IMFMediaBuffer_Release(sm_b);
            IMFSample_Release(sm_s);
        } else {
            HRESULT hr = IMFTransform_ProcessOutput(enc, 0, 1, &ob, &status);
            CHECK_HR(hr, S_OK);
            if (ob.pSample) { out_pkts++; IMFSample_Release(ob.pSample); }
        }
    }
    CHECK_HR(IMFTransform_ProcessMessage(enc, MFT_MESSAGE_COMMAND_DRAIN, 0), S_OK);
    for (;;) {
        MFT_OUTPUT_DATA_BUFFER ob = { 0 };
        DWORD status = 0;
        HRESULT hr = IMFTransform_ProcessOutput(enc, 0, 1, &ob, &status);
        if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) break;
        CHECK_HR(hr, S_OK);
        if (FAILED(hr)) break;
        if (ob.pSample) { out_pkts++; IMFSample_Release(ob.pSample); }
    }
    CHECK(out_pkts >= 270);
    IMFMediaBuffer_Release(fb);
    IMFTransform_Release(enc);
    printf("test_bug5_h264_encoder done (out_pkts=%d, small_requeued=%d, fails=%d)\n", out_pkts, (int)tested_small, g_fails);
}

/* ============================================================================
 * Test 6: Bug 6 — mfsource try_local_bytestream_handlers unclamped got & attrs SEH leak
 * ============================================================================ */
typedef struct {
    IMFByteStream iface_bs;
    IMFAttributes iface_attr;
    volatile LONG bs_ref;
    volatile LONG attr_ref;
    UINT32 report_len;
    UINT32 report_got;
    BOOL raise_in_getstring;
} EvilByteStream;

static EvilByteStream *ebs_from_attr(IMFAttributes *p)
{
    return (EvilByteStream *)((BYTE *)p - offsetof(EvilByteStream, iface_attr));
}

static HRESULT WINAPI ebs_qi(IMFByteStream *This, REFIID riid, void **ppv)
{
    EvilByteStream *e = (EvilByteStream *)This;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFByteStream)) {
        *ppv = &e->iface_bs; InterlockedIncrement(&e->bs_ref); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMFAttributes)) {
        *ppv = &e->iface_attr; InterlockedIncrement(&e->attr_ref); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ebs_addref(IMFByteStream *This) { return (ULONG)InterlockedIncrement(&((EvilByteStream *)This)->bs_ref); }
static ULONG WINAPI ebs_release(IMFByteStream *This) { return (ULONG)InterlockedDecrement(&((EvilByteStream *)This)->bs_ref); }
static HRESULT WINAPI ebs_getcaps(IMFByteStream *This, DWORD *c) { (void)This; *c = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI ebs_getlen(IMFByteStream *This, QWORD *l) { (void)This; *l = 0; return S_OK; }
static HRESULT WINAPI ebs_setlen(IMFByteStream *This, QWORD l) { (void)This; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI ebs_getpos(IMFByteStream *This, QWORD *p) { (void)This; *p = 0; return S_OK; }
static HRESULT WINAPI ebs_setpos(IMFByteStream *This, QWORD p) { (void)This; (void)p; return S_OK; }
static HRESULT WINAPI ebs_iseos(IMFByteStream *This, BOOL *f) { (void)This; *f = TRUE; return S_OK; }
static HRESULT WINAPI ebs_read(IMFByteStream *This, BYTE *b, ULONG cb, ULONG *r) { (void)This; (void)b; (void)cb; *r = 0; return S_OK; }
static HRESULT WINAPI ebs_bread(IMFByteStream *This, BYTE *b, ULONG cb, IMFAsyncCallback *c, IUnknown *s) { (void)This;(void)b;(void)cb;(void)c;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI ebs_eread(IMFByteStream *This, IMFAsyncResult *r, ULONG *cb) { (void)This;(void)r;(void)cb; return E_NOTIMPL; }
static HRESULT WINAPI ebs_write(IMFByteStream *This, const BYTE *b, ULONG cb, ULONG *w) { (void)This;(void)b;(void)cb;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI ebs_bwrite(IMFByteStream *This, const BYTE *b, ULONG cb, IMFAsyncCallback *c, IUnknown *s) { (void)This;(void)b;(void)cb;(void)c;(void)s; return E_NOTIMPL; }
static HRESULT WINAPI ebs_ewrite(IMFByteStream *This, IMFAsyncResult *r, ULONG *cb) { (void)This;(void)r;(void)cb; return E_NOTIMPL; }
static HRESULT WINAPI ebs_seek(IMFByteStream *This, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *np) { (void)This;(void)o;(void)off;(void)f; if (np) *np = 0; return S_OK; }
static HRESULT WINAPI ebs_flush(IMFByteStream *This) { (void)This; return S_OK; }
static HRESULT WINAPI ebs_close(IMFByteStream *This) { (void)This; return S_OK; }

static IMFByteStreamVtbl g_ebs_vtbl = {
    ebs_qi, ebs_addref, ebs_release,
    ebs_getcaps, ebs_getlen, ebs_setlen, ebs_getpos, ebs_setpos, ebs_iseos,
    ebs_read, ebs_bread, ebs_eread, ebs_write, ebs_bwrite, ebs_ewrite,
    ebs_seek, ebs_flush, ebs_close
};

static HRESULT WINAPI ea_qi(IMFAttributes *This, REFIID riid, void **ppv) { return ebs_qi(&ebs_from_attr(This)->iface_bs, riid, ppv); }
static ULONG WINAPI ea_addref(IMFAttributes *This) { return (ULONG)InterlockedIncrement(&ebs_from_attr(This)->attr_ref); }
static ULONG WINAPI ea_release(IMFAttributes *This) { return (ULONG)InterlockedDecrement(&ebs_from_attr(This)->attr_ref); }
static HRESULT WINAPI ea_stub_notimpl(IMFAttributes *This, ...) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI ea_getstrlen(IMFAttributes *This, REFGUID k, UINT32 *len)
{
    EvilByteStream *e = ebs_from_attr(This);
    if (IsEqualGUID(k, &T_MF_BYTESTREAM_CONTENT_TYPE)) {
        *len = e->report_len;
        return S_OK;
    }
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT WINAPI ea_getstr(IMFAttributes *This, REFGUID k, LPWSTR val, UINT32 cch, UINT32 *got)
{
    EvilByteStream *e = ebs_from_attr(This);
    if (!IsEqualGUID(k, &T_MF_BYTESTREAM_CONTENT_TYPE)) return MF_E_ATTRIBUTENOTFOUND;
    if (e->raise_in_getstring) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    static const WCHAR sample[] = L"video/test";
    if (val && cch > 0) {
        UINT32 cp = cch - 1;
        if (cp > 10) cp = 10;
        memcpy(val, sample, cp * sizeof(WCHAR));
        val[cp] = 0;
    }
    if (got) *got = e->report_got;
    return S_OK;
}

static IMFAttributesVtbl g_ea_vtbl = {
    ea_qi, ea_addref, ea_release,
    (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl,
    (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl,
    ea_getstrlen, ea_getstr,
    (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl,
    (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl,
    (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl,
    (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl,
    (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl, (void *)ea_stub_notimpl
};

static void test_bug6_mfsource_mime(void)
{
    IMFSourceResolver *res = NULL;
    CHECK_HR(MFCreateSourceResolver(&res), S_OK);
    if (!res) return;

    /* 6a: Unclamped got = 0xFFFFFFFF -> must clamp cleanly, no SIGABRT, no attr ref leak */
    EvilByteStream ebs = { { &g_ebs_vtbl }, { &g_ea_vtbl }, 1, 0, 10, 0xFFFFFFFFu, FALSE };
    MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
    IUnknown *obj = NULL;
    HRESULT hr = IMFSourceResolver_CreateObjectFromByteStream(res, &ebs.iface_bs, L"test.unknownext", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj);
    CHECK(FAILED(hr));
    if (obj) IUnknown_Release(obj);
    CHECK(ebs.attr_ref == 0);

    /* 6b: Huge mlen = 0xFFFFFFFF -> checked_add/try_vec_grow rejects cleanly, no attr ref leak */
    ebs.report_len = 0xFFFFFFFFu;
    ebs.report_got = 0;
    obj = NULL;
    hr = IMFSourceResolver_CreateObjectFromByteStream(res, &ebs.iface_bs, L"test.unknownext", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj);
    CHECK(FAILED(hr));
    if (obj) IUnknown_Release(obj);
    CHECK(ebs.attr_ref == 0);

    /* 6c: SEH exception inside IMFAttributes::GetString -> attrs ref MUST be released via CallRefs */
    ebs.report_len = 10;
    ebs.raise_in_getstring = TRUE;
    obj = NULL;
    EXPECT_SEH(TEST_SEH_CODE, IMFSourceResolver_CreateObjectFromByteStream(res, &ebs.iface_bs, L"test.unknownext", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj));
    CHECK(ebs.attr_ref == 0);

    IMFSourceResolver_Release(res);
    printf("test_bug6_mfsource_mime done (fails=%d)\n", g_fails);
}

int main(void)
{
    CHECK_HR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    CHECK_HR(MFStartup(MF_VERSION, MFSTARTUP_FULL), S_OK);

    test_bug1_mfwriter_pitch();
    test_bug2_mfsession_topo_race();
    test_bug3_dshow_renderer();
    test_bug4_dshow_classes();
    test_bug5_h264_encoder();
    test_bug6_mfsource_mime();

    MFShutdown();
    CoUninitialize();

    if (g_fails) {
        printf("TEST_H22_S5_1440 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H22_S5_1440 OK\n");
    return 0;
}
