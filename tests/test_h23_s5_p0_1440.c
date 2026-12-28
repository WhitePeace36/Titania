/* Regression test for Bug Hunt 23 Slice 5 P0 + adjacent P1/P2 fixes:
 *  1. mfengine.cpp: WIC TransferVideoFrame i386 mul/add overflow (stride=0x01000000, h=257, w=16, size=1024) + valid WIC transfer.
 *  2. mfsource.cpp: StreamByteStream Read/Write/Flush TerminateThread (UnwindLock, no deadlock), SEH self-ref unwind,
 *                   and try_local_bytestream_handlers longjmp out of GetString (heap-boxed mime BoxVec, no stack UAR).
 *  3. dshow_classes.cpp: DmoWrapperFilter::Init truncated DMO vtable probe, snap_outputs & end_of_stream TerminateThread
 *                        (no Disconnect hang, eos_ unwound cleanly).
 *  4. dshow_base.cpp: OutputPin::Connect TerminateThread inside ReceiveConnection (no dangling peer_),
 *                     PinQualityControl::SetSink / qc_notify slot-3 probe & normal delivery.
 *  5. mftransform.cpp & mfwriter.cpp: truncated IMFMediaBuffer / IMF2DBuffer / IMFFinalizableMediaSink vtables,
 *                                     unmapped Lock pointer in SinkWriter::video_sample, plus normal VideoProcessorMFT path.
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
#include <objbase.h>
#include <oleauto.h>
#include <wincodec.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfmediaengine.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <mftransform.h>
#include <dshow.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); g_fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fflush(stdout); g_fails++; } } while (0)

/* ---- Dynamic MF exports (avoid missing import libs on i386/x64) ---- */
static HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
static HRESULT (WINAPI *pMFShutdown)(void);
static HRESULT (WINAPI *pMFCreateMFByteStreamOnStream)(IStream *, IMFByteStream **);
static HRESULT (WINAPI *pMFCreateMediaType)(IMFMediaType **);
static HRESULT (WINAPI *pMFCreateSample)(IMFSample **);
static HRESULT (WINAPI *pMFCreateMemoryBuffer)(DWORD, IMFMediaBuffer **);
static HRESULT (WINAPI *pMFCreateSourceResolver)(IMFSourceResolver **);
static HRESULT (WINAPI *pMFRegisterLocalByteStreamHandler)(LPCWSTR, LPCWSTR, IMFActivate *);
static HRESULT (WINAPI *pMFCreateSinkWriterFromMediaSink)(IMFMediaSink *, IMFAttributes *, IMFSinkWriter **);

static int load_mf(void)
{
    HMODULE mfp = LoadLibraryW(L"mfplat.dll");
    HMODULE mfrw = LoadLibraryW(L"mfreadwrite.dll");
    if (!mfp || !mfrw) return 0;
    pMFStartup = (void *)GetProcAddress(mfp, "MFStartup");
    pMFShutdown = (void *)GetProcAddress(mfp, "MFShutdown");
    pMFCreateMFByteStreamOnStream = (void *)GetProcAddress(mfp, "MFCreateMFByteStreamOnStream");
    pMFCreateMediaType = (void *)GetProcAddress(mfp, "MFCreateMediaType");
    pMFCreateSample = (void *)GetProcAddress(mfp, "MFCreateSample");
    pMFCreateMemoryBuffer = (void *)GetProcAddress(mfp, "MFCreateMemoryBuffer");
    pMFCreateSourceResolver = (void *)GetProcAddress(mfp, "MFCreateSourceResolver");
    pMFRegisterLocalByteStreamHandler = (void *)GetProcAddress(mfp, "MFRegisterLocalByteStreamHandler");
    pMFCreateSinkWriterFromMediaSink = (void *)GetProcAddress(mfrw, "MFCreateSinkWriterFromMediaSink");
    return pMFStartup && pMFShutdown && pMFCreateMFByteStreamOnStream && pMFCreateMediaType &&
           pMFCreateSample && pMFCreateMemoryBuffer && pMFCreateSourceResolver &&
           pMFRegisterLocalByteStreamHandler && pMFCreateSinkWriterFromMediaSink;
}

/* ---- SEH helper ---- */
static __thread volatile LONG g_seh_armed;
static __thread DWORD g_seh_code;
static __thread jmp_buf g_seh_jmp;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_seh_armed && ep->ExceptionRecord->ExceptionCode == g_seh_code) {
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define TEST_SEH_CODE 0xE0002350u

#define EXPECT_SEH(code, stmt) do { \
    PVOID vh_ = AddVectoredExceptionHandler(1, test_veh); \
    volatile int caught_ = 1; \
    g_seh_code = (code); \
    g_seh_armed = 1; \
    if (!setjmp(g_seh_jmp)) { stmt; g_seh_armed = 0; caught_ = 0; } \
    RemoveVectoredExceptionHandler(vh_); \
    CHECK(caught_ == 1); \
} while (0)

/* ============================================================================
 * Test 1: mfengine.cpp P0 — WIC TransferVideoFrame stride*h overflow on i386
 * ============================================================================ */
static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void wr_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}

static size_t build_tiny_avi(uint8_t *buf, size_t cap, uint32_t w, uint32_t h, const uint8_t *frame, uint32_t frame_sz)
{
    uint32_t avih_sz = 56, strh_sz = 56, strf_sz = 40;
    uint32_t strl_sz = 4 + (8 + strh_sz) + (8 + strf_sz);
    uint32_t hdrl_sz = 4 + (8 + avih_sz) + (8 + strl_sz);
    uint32_t pad_frame_sz = (frame_sz + 1u) & ~1u;
    uint32_t movi_sz = 4 + 8 + pad_frame_sz;
    uint32_t riff_sz = 4 + (8 + hdrl_sz) + (8 + movi_sz);
    if (8u + riff_sz > cap) return 0;
    memset(buf, 0, 8u + riff_sz);
    uint8_t *p = buf;
    memcpy(p, "RIFF", 4); wr_le32(p + 4, riff_sz); memcpy(p + 8, "AVI ", 4); p += 12;
    memcpy(p, "LIST", 4); wr_le32(p + 4, hdrl_sz); memcpy(p + 8, "hdrl", 4); p += 12;
    memcpy(p, "avih", 4); wr_le32(p + 4, avih_sz); p += 8;
    wr_le32(p + 0, 100000); wr_le32(p + 16, 1); wr_le32(p + 24, 1);
    wr_le32(p + 28, frame_sz); wr_le32(p + 32, w); wr_le32(p + 36, h); p += avih_sz;
    memcpy(p, "LIST", 4); wr_le32(p + 4, strl_sz); memcpy(p + 8, "strl", 4); p += 12;
    memcpy(p, "strh", 4); wr_le32(p + 4, strh_sz); p += 8;
    memcpy(p + 0, "vids", 4); memcpy(p + 4, "DIB ", 4);
    wr_le32(p + 20, 1); wr_le32(p + 24, 10); wr_le32(p + 32, 1); wr_le32(p + 36, frame_sz);
    wr_le16(p + 52, (uint16_t)w); wr_le16(p + 54, (uint16_t)h); p += strh_sz;
    memcpy(p, "strf", 4); wr_le32(p + 4, strf_sz); p += 8;
    wr_le32(p + 0, 40); wr_le32(p + 4, w); wr_le32(p + 8, h);
    wr_le16(p + 12, 1); wr_le16(p + 14, 32); wr_le32(p + 20, frame_sz); p += strf_sz;
    memcpy(p, "LIST", 4); wr_le32(p + 4, movi_sz); memcpy(p + 8, "movi", 4); p += 12;
    memcpy(p, "00db", 4); wr_le32(p + 4, frame_sz); p += 8;
    memcpy(p, frame, frame_sz);
    return (size_t)(8u + riff_sz);
}

typedef struct {
    IMFMediaEngineNotify iface;
    volatile LONG refs;
    HANDLE ev_loaded;
    HANDLE ev_error;
} EngNotify;

static HRESULT WINAPI en_qi(IMFMediaEngineNotify *i, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaEngineNotify)) {
        *out = i; InterlockedIncrement(&((EngNotify *)i)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI en_addref(IMFMediaEngineNotify *i) { return (ULONG)InterlockedIncrement(&((EngNotify *)i)->refs); }
static ULONG WINAPI en_release(IMFMediaEngineNotify *i) { return (ULONG)InterlockedDecrement(&((EngNotify *)i)->refs); }
static HRESULT WINAPI en_event(IMFMediaEngineNotify *i, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    EngNotify *n = (EngNotify *)i; (void)p1; (void)p2;
    if (ev == MF_MEDIA_ENGINE_EVENT_LOADEDDATA || ev == MF_MEDIA_ENGINE_EVENT_CANPLAY ||
        ev == MF_MEDIA_ENGINE_EVENT_FIRSTFRAMEREADY) SetEvent(n->ev_loaded);
    if (ev == MF_MEDIA_ENGINE_EVENT_ERROR) SetEvent(n->ev_error);
    return S_OK;
}
static IMFMediaEngineNotifyVtbl g_en_vtbl = { en_qi, en_addref, en_release, en_event };

typedef struct {
    IWICBitmapLock iface;
    volatile LONG refs;
    UINT w, h, stride, size;
    BYTE *data;
} MockWicLock;

static HRESULT WINAPI mlk_qi(IWICBitmapLock *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IWICBitmapLock)) { *o = t; InterlockedIncrement(&((MockWicLock *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mlk_ar(IWICBitmapLock *t) { return (ULONG)InterlockedIncrement(&((MockWicLock *)t)->refs); }
static ULONG WINAPI mlk_rel(IWICBitmapLock *t) { return (ULONG)InterlockedDecrement(&((MockWicLock *)t)->refs); }
static HRESULT WINAPI mlk_sz(IWICBitmapLock *t, UINT *w, UINT *h) { MockWicLock *m = (MockWicLock *)t; *w = m->w; *h = m->h; return S_OK; }
static HRESULT WINAPI mlk_st(IWICBitmapLock *t, UINT *s) { *s = ((MockWicLock *)t)->stride; return S_OK; }
static HRESULT WINAPI mlk_dp(IWICBitmapLock *t, UINT *sz, BYTE **p) { MockWicLock *m = (MockWicLock *)t; *sz = m->size; *p = m->data; return S_OK; }
static HRESULT WINAPI mlk_pf(IWICBitmapLock *t, WICPixelFormatGUID *pf) { (void)t; *pf = GUID_WICPixelFormat32bppBGRA; return S_OK; }
static IWICBitmapLockVtbl g_mlk_vtbl = { mlk_qi, mlk_ar, mlk_rel, mlk_sz, mlk_st, mlk_dp, mlk_pf };

typedef struct {
    IWICBitmap iface;
    volatile LONG refs;
    MockWicLock lk;
} MockWicBmp;

static HRESULT WINAPI mbmp_qi(IWICBitmap *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IWICBitmapSource) || IsEqualIID(r, &IID_IWICBitmap)) {
        *o = t; InterlockedIncrement(&((MockWicBmp *)t)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mbmp_ar(IWICBitmap *t) { return (ULONG)InterlockedIncrement(&((MockWicBmp *)t)->refs); }
static ULONG WINAPI mbmp_rel(IWICBitmap *t) { return (ULONG)InterlockedDecrement(&((MockWicBmp *)t)->refs); }
static HRESULT WINAPI mbmp_sz(IWICBitmap *t, UINT *w, UINT *h) { MockWicBmp *m = (MockWicBmp *)t; *w = m->lk.w; *h = m->lk.h; return S_OK; }
static HRESULT WINAPI mbmp_pf(IWICBitmap *t, WICPixelFormatGUID *pf) { (void)t; *pf = GUID_WICPixelFormat32bppBGRA; return S_OK; }
static HRESULT WINAPI mbmp_res(IWICBitmap *t, double *x, double *y) { (void)t; *x = 96.0; *y = 96.0; return S_OK; }
static HRESULT WINAPI mbmp_pal(IWICBitmap *t, IWICPalette *p) { (void)t; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mbmp_cp(IWICBitmap *t, const WICRect *rc, UINT st, UINT sz, BYTE *b) { (void)t; (void)rc; (void)st; (void)sz; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mbmp_lock(IWICBitmap *t, const WICRect *rc, DWORD fl, IWICBitmapLock **out)
{
    MockWicBmp *m = (MockWicBmp *)t; (void)rc; (void)fl;
    InterlockedIncrement(&m->lk.refs);
    *out = &m->lk.iface;
    return S_OK;
}
static HRESULT WINAPI mbmp_spal(IWICBitmap *t, IWICPalette *p) { (void)t; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI mbmp_sres(IWICBitmap *t, double x, double y) { (void)t; (void)x; (void)y; return E_NOTIMPL; }
static IWICBitmapVtbl g_mbmp_vtbl = { mbmp_qi, mbmp_ar, mbmp_rel, mbmp_sz, mbmp_pf, mbmp_res, mbmp_pal, mbmp_cp, mbmp_lock, mbmp_spal, mbmp_sres };

static void test_mfengine_wic_overflow(void)
{
    IMFMediaEngineClassFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IMFMediaEngineClassFactory, (void **)&fac);
    CHECK_HR(hr, S_OK);
    if (!fac) return;

    uint8_t px[4 * 4 * 4];
    for (int i = 0; i < 16; i++) { px[i*4+0] = 0x10; px[i*4+1] = 0x20; px[i*4+2] = 0xCC; px[i*4+3] = 0xFF; }
    uint8_t avi[512];
    size_t avi_sz = build_tiny_avi(avi, sizeof(avi), 4, 4, px, sizeof(px));
    CHECK(avi_sz > 0);

    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, avi_sz);
    void *gp = GlobalLock(hg);
    memcpy(gp, avi, avi_sz);
    GlobalUnlock(hg);
    IStream *stm = NULL;
    IMFByteStream *bs = NULL;
    CHECK_HR(CreateStreamOnHGlobal(hg, TRUE, &stm), S_OK);
    CHECK_HR(pMFCreateMFByteStreamOnStream(stm, &bs), S_OK);

    EngNotify nt = { { &g_en_vtbl }, 1, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL) };
    IMFMediaType *mt_attr = NULL;
    CHECK_HR(pMFCreateMediaType(&mt_attr), S_OK);
    IMFAttributes *attrs = (IMFAttributes *)mt_attr;
    IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&nt.iface);
    IMFAttributes_SetUINT32(attrs, &MF_MEDIA_ENGINE_VIDEO_OUTPUT_FORMAT, 87 /* BGRA8 */);

    IMFMediaEngine *eng = NULL;
    IMFMediaEngineEx *ex = NULL;
    CHECK_HR(IMFMediaEngineClassFactory_CreateInstance(fac, 0, attrs, &eng), S_OK);
    if (eng && SUCCEEDED(IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineEx, (void **)&ex))) {
        BSTR url = SysAllocString(L"ovf.avi");
        CHECK_HR(IMFMediaEngineEx_SetSourceFromByteStream(ex, bs, url), S_OK);
        SysFreeString(url);
        HANDLE hs[2] = { nt.ev_loaded, nt.ev_error };
        DWORD wr = WaitForMultipleObjects(2, hs, FALSE, 2500);
        CHECK(wr == WAIT_OBJECT_0);
        LONGLONG pts = -1;
        CHECK_HR(IMFMediaEngine_OnVideoStreamTick(eng, &pts), S_OK);

        /* Overflow trigger: w=16, h=257, stride=0x01000000, size=1024 -> 32-bit wrap to 64 <= 1024 */
        BYTE small_buf[1024];
        memset(small_buf, 0xA5, sizeof(small_buf));
        MockWicBmp bmp = { { &g_mbmp_vtbl }, 1, { { &g_mlk_vtbl }, 1, 16, 257, 0x01000000u, sizeof(small_buf), small_buf } };
        RECT dst = { 0, 0, 16, 257 };
        CHECK_HR(IMFMediaEngine_TransferVideoFrame(eng, (IUnknown *)&bmp.iface, NULL, &dst, NULL), E_FAIL);
        CHECK(small_buf[0] == 0xA5 && small_buf[1023] == 0xA5);

        /* Normal path on mock WIC bitmap: 4x4, stride=16, size=64 -> S_OK */
        memset(small_buf, 0, 64);
        bmp.lk.w = 4; bmp.lk.h = 4; bmp.lk.stride = 16; bmp.lk.size = 64;
        RECT dst_ok = { 0, 0, 4, 4 };
        CHECK_HR(IMFMediaEngine_TransferVideoFrame(eng, (IUnknown *)&bmp.iface, NULL, &dst_ok, NULL), S_OK);
        CHECK(small_buf[3] == 0xFF);

        IMFMediaEngineEx_Release(ex);
    }
    if (eng) { IMFMediaEngine_Shutdown(eng); IMFMediaEngine_Release(eng); }
    CloseHandle(nt.ev_loaded);
    CloseHandle(nt.ev_error);
    IMFAttributes_Release(attrs);
    IMFByteStream_Release(bs);
    IStream_Release(stm);
    IMFMediaEngineClassFactory_Release(fac);
}

/* ============================================================================
 * Test 2: mfsource.cpp P0 — StreamByteStream TerminateThread + SEH + BoxVec longjmp
 * ============================================================================ */
typedef struct {
    IStream iface;
    volatile LONG refs;
    volatile LONG block_mode; /* 0=normal, 1=block_in_read, 2=block_in_write, 3=block_in_commit, 4=raise_in_stat */
    HANDLE ev_entered;
    BYTE data[64];
    ULONG pos;
} TestIStream;

static HRESULT WINAPI ts_qi(IStream *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        *o = t; InterlockedIncrement(&((TestIStream *)t)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ts_ar(IStream *t) { return (ULONG)InterlockedIncrement(&((TestIStream *)t)->refs); }
static ULONG WINAPI ts_rel(IStream *t) { return (ULONG)InterlockedDecrement(&((TestIStream *)t)->refs); }
static HRESULT WINAPI ts_read(IStream *t, void *pv, ULONG cb, ULONG *got)
{
    TestIStream *s = (TestIStream *)t;
    if (InterlockedCompareExchange(&s->block_mode, 0, 0) == 1) {
        SetEvent(s->ev_entered);
        Sleep(10000);
    }
    ULONG avail = s->pos < sizeof(s->data) ? (ULONG)sizeof(s->data) - s->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, s->data + s->pos, n);
    s->pos += n;
    if (got) *got = n;
    return S_OK;
}
static HRESULT WINAPI ts_write(IStream *t, const void *pv, ULONG cb, ULONG *wr)
{
    TestIStream *s = (TestIStream *)t;
    if (InterlockedCompareExchange(&s->block_mode, 0, 0) == 2) {
        SetEvent(s->ev_entered);
        Sleep(10000);
    }
    ULONG avail = s->pos < sizeof(s->data) ? (ULONG)sizeof(s->data) - s->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(s->data + s->pos, pv, n);
    s->pos += n;
    if (wr) *wr = n;
    return S_OK;
}
static HRESULT WINAPI ts_seek(IStream *t, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    TestIStream *s = (TestIStream *)t;
    LONGLONG p = origin == STREAM_SEEK_SET ? move.QuadPart : (origin == STREAM_SEEK_CUR ? (LONGLONG)s->pos + move.QuadPart : (LONGLONG)sizeof(s->data) + move.QuadPart);
    if (p < 0) p = 0;
    if (p > (LONGLONG)sizeof(s->data)) p = (LONGLONG)sizeof(s->data);
    s->pos = (ULONG)p;
    if (np) np->QuadPart = s->pos;
    return S_OK;
}
static HRESULT WINAPI ts_setsize(IStream *t, ULARGE_INTEGER sz)
{
    TestIStream *s = (TestIStream *)t; (void)sz;
    if (InterlockedCompareExchange(&s->block_mode, 0, 0) == 4) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI ts_copyto(IStream *t, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)t;(void)d;(void)cb;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI ts_commit(IStream *t, DWORD fl)
{
    TestIStream *s = (TestIStream *)t; (void)fl;
    if (InterlockedCompareExchange(&s->block_mode, 0, 0) == 3) {
        SetEvent(s->ev_entered);
        Sleep(10000);
    }
    return S_OK;
}
static HRESULT WINAPI ts_revert(IStream *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ts_lock(IStream *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)t;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ts_unlock(IStream *t, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)t;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI ts_stat(IStream *t, STATSTG *st, DWORD fl)
{
    TestIStream *s = (TestIStream *)t; (void)fl;
    if (InterlockedCompareExchange(&s->block_mode, 0, 0) == 4) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    memset(st, 0, sizeof(*st));
    st->cbSize.QuadPart = sizeof(s->data);
    st->grfMode = STGM_READWRITE;
    return S_OK;
}
static HRESULT WINAPI ts_clone(IStream *t, IStream **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl g_ts_vtbl = {
    ts_qi, ts_ar, ts_rel, ts_read, ts_write, ts_seek, ts_setsize, ts_copyto, ts_commit, ts_revert, ts_lock, ts_unlock, ts_stat, ts_clone
};

typedef struct {
    IMFByteStream *bs;
    int op;
} BsKillCtx;

static DWORD WINAPI bs_kill_worker(LPVOID arg)
{
    BsKillCtx *c = (BsKillCtx *)arg;
    BYTE buf[16] = { 0x42 };
    ULONG n = 0;
    if (c->op == 1) IMFByteStream_Read(c->bs, buf, sizeof(buf), &n);
    else if (c->op == 2) IMFByteStream_Write(c->bs, buf, sizeof(buf), &n);
    else IMFByteStream_Flush(c->bs);
    return 0;
}

/* Longjmp out of try_local_bytestream_handlers -> IMFAttributes::GetString */
static jmp_buf g_mime_jmp;
typedef struct {
    IMFByteStream bs;
    IMFAttributes attrs;
    volatile LONG refs;
} LongjmpBs;

static LongjmpBs *lj_from_a(IMFAttributes *a) { return (LongjmpBs *)((BYTE *)a - offsetof(LongjmpBs, attrs)); }
static HRESULT WINAPI lj_bs_qi(IMFByteStream *t, REFIID r, void **o)
{
    LongjmpBs *b = (LongjmpBs *)t;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFByteStream)) { *o = &b->bs; InterlockedIncrement(&b->refs); return S_OK; }
    if (IsEqualIID(r, &IID_IMFAttributes)) { *o = &b->attrs; InterlockedIncrement(&b->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI lj_bs_ar(IMFByteStream *t) { return (ULONG)InterlockedIncrement(&((LongjmpBs *)t)->refs); }
static ULONG WINAPI lj_bs_rel(IMFByteStream *t) { return (ULONG)InterlockedDecrement(&((LongjmpBs *)t)->refs); }
static HRESULT WINAPI lj_bs_caps(IMFByteStream *t, DWORD *c) { (void)t; *c = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI lj_bs_len(IMFByteStream *t, QWORD *l) { (void)t; *l = 16; return S_OK; }
static HRESULT WINAPI lj_bs_slen(IMFByteStream *t, QWORD l) { (void)t;(void)l; return E_NOTIMPL; }
static HRESULT WINAPI lj_bs_gpos(IMFByteStream *t, QWORD *p) { (void)t; *p = 0; return S_OK; }
static HRESULT WINAPI lj_bs_spos(IMFByteStream *t, QWORD p) { (void)t;(void)p; return S_OK; }
static HRESULT WINAPI lj_bs_eos(IMFByteStream *t, BOOL *e) { (void)t; *e = FALSE; return S_OK; }
static HRESULT WINAPI lj_bs_rd(IMFByteStream *t, BYTE *b, ULONG c, ULONG *g) { (void)t;(void)b;(void)c; *g = 0; return S_OK; }
static HRESULT WINAPI lj_bs_brd(IMFByteStream *t, BYTE *b, ULONG c, IMFAsyncCallback *cb, IUnknown *st) { (void)t;(void)b;(void)c;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI lj_bs_erd(IMFByteStream *t, IMFAsyncResult *r, ULONG *g) { (void)t;(void)r;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI lj_bs_wr(IMFByteStream *t, const BYTE *b, ULONG c, ULONG *g) { (void)t;(void)b;(void)c;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI lj_bs_bwr(IMFByteStream *t, const BYTE *b, ULONG c, IMFAsyncCallback *cb, IUnknown *st) { (void)t;(void)b;(void)c;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI lj_bs_ewr(IMFByteStream *t, IMFAsyncResult *r, ULONG *g) { (void)t;(void)r;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI lj_bs_sk(IMFByteStream *t, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD fl, QWORD *p) { (void)t;(void)o;(void)off;(void)fl; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI lj_bs_fl(IMFByteStream *t) { (void)t; return S_OK; }
static HRESULT WINAPI lj_bs_cl(IMFByteStream *t) { (void)t; return S_OK; }
static IMFByteStreamVtbl g_lj_bs_vtbl = {
    lj_bs_qi, lj_bs_ar, lj_bs_rel, lj_bs_caps, lj_bs_len, lj_bs_slen, lj_bs_gpos, lj_bs_spos,
    lj_bs_eos, lj_bs_rd, lj_bs_brd, lj_bs_erd, lj_bs_wr, lj_bs_bwr, lj_bs_ewr, lj_bs_sk, lj_bs_fl, lj_bs_cl
};

static HRESULT WINAPI lj_a_qi(IMFAttributes *t, REFIID r, void **o) { return lj_bs_qi(&lj_from_a(t)->bs, r, o); }
static ULONG WINAPI lj_a_ar(IMFAttributes *t) { return (ULONG)InterlockedIncrement(&lj_from_a(t)->refs); }
static ULONG WINAPI lj_a_rel(IMFAttributes *t) { return (ULONG)InterlockedDecrement(&lj_from_a(t)->refs); }
static HRESULT WINAPI lj_a_ni(IMFAttributes *t, REFGUID k, void *p) { (void)t;(void)k;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI lj_a_gslen(IMFAttributes *t, REFGUID k, UINT32 *l) { (void)t;(void)k; *l = 16; return S_OK; }
static HRESULT WINAPI lj_a_gstr(IMFAttributes *t, REFGUID k, LPWSTR s, UINT32 sz, UINT32 *l)
{
    (void)t; (void)k; (void)s; (void)sz; (void)l;
    longjmp(g_mime_jmp, 1);
    return S_OK;
}
static HRESULT WINAPI lj_a_dummy0(IMFAttributes *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI lj_a_dummy1(IMFAttributes *t, void *a) { (void)t;(void)a; return E_NOTIMPL; }
static HRESULT WINAPI lj_a_dummy2(IMFAttributes *t, void *a, void *b) { (void)t;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT WINAPI lj_a_dummy3(IMFAttributes *t, void *a, void *b, void *c) { (void)t;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static IMFAttributesVtbl g_lj_a_vtbl = {
    lj_a_qi, lj_a_ar, lj_a_rel,
    (void *)lj_a_ni, (void *)lj_a_ni, (void *)lj_a_dummy3, (void *)lj_a_dummy3,
    (void *)lj_a_ni, (void *)lj_a_ni, (void *)lj_a_ni, (void *)lj_a_ni,
    lj_a_gslen, lj_a_gstr, (void *)lj_a_dummy3, (void *)lj_a_ni, (void *)lj_a_dummy3,
    (void *)lj_a_dummy3, (void *)lj_a_dummy3, (void *)lj_a_ni, (void *)lj_a_dummy1,
    (void *)lj_a_dummy0, (void *)lj_a_dummy2, (void *)lj_a_dummy2, (void *)lj_a_dummy2,
    (void *)lj_a_dummy2, (void *)lj_a_dummy2, (void *)lj_a_dummy3, (void *)lj_a_dummy2,
    (void *)lj_a_dummy0, (void *)lj_a_dummy0, (void *)lj_a_dummy1, (void *)lj_a_dummy3,
    (void *)lj_a_dummy1
};

static void test_stream_bytestream_and_boxvec(void)
{
    TestIStream st = { { &g_ts_vtbl }, 1, 0, CreateEventW(NULL, TRUE, FALSE, NULL), { 0 }, 0 };
    memset(st.data, 0x5A, sizeof(st.data));
    IMFByteStream *bs = NULL;
    CHECK_HR(pMFCreateMFByteStreamOnStream(&st.iface, &bs), S_OK);
    if (!bs) { CloseHandle(st.ev_entered); return; }

    /* TerminateThread during Read, Write, Flush -> io_ must unlock, no deadlock! */
    for (int op = 1; op <= 3; ++op) {
        ResetEvent(st.ev_entered);
        InterlockedExchange(&st.block_mode, op);
        BsKillCtx ctx = { bs, op };
        HANDLE th = CreateThread(NULL, 0, bs_kill_worker, &ctx, 0, NULL);
        CHECK(th != NULL);
        CHECK(WaitForSingleObject(st.ev_entered, 1500) == WAIT_OBJECT_0);
        CHECK(TerminateThread(th, 0xDEAD));
        CHECK(WaitForSingleObject(th, 1500) == WAIT_OBJECT_0);
        CloseHandle(th);
        InterlockedExchange(&st.block_mode, 0);

        /* Verify io_ is unlocked: subsequent Read/Write/Flush complete immediately */
        BYTE out[8] = { 0 };
        ULONG got = 0;
        CHECK_HR(IMFByteStream_SetCurrentPosition(bs, 0), S_OK);
        CHECK_HR(IMFByteStream_Write(bs, (const BYTE *)"ABCDEFGH", 8, &got), S_OK);
        CHECK(got == 8);
        CHECK_HR(IMFByteStream_SetCurrentPosition(bs, 0), S_OK);
        CHECK_HR(IMFByteStream_Read(bs, out, 8, &got), S_OK);
        CHECK(got == 8 && memcmp(out, "ABCDEFGH", 8) == 0);
        CHECK_HR(IMFByteStream_Flush(bs), S_OK);
    }

    /* SEH inside Stat / SetSize must not leak StreamByteStream self-ref */
    InterlockedExchange(&st.block_mode, 4);
    DWORD caps = 0; QWORD len = 0; BOOL eos = FALSE;
    EXPECT_SEH(TEST_SEH_CODE, IMFByteStream_GetCapabilities(bs, &caps));
    EXPECT_SEH(TEST_SEH_CODE, IMFByteStream_GetLength(bs, &len));
    EXPECT_SEH(TEST_SEH_CODE, IMFByteStream_SetLength(bs, 32));
    EXPECT_SEH(TEST_SEH_CODE, IMFByteStream_IsEndOfStream(bs, &eos));
    InterlockedExchange(&st.block_mode, 0);

    IMFByteStream_Release(bs);
    CloseHandle(st.ev_entered);

    /* BoxVec longjmp test in try_local_bytestream_handlers */
    IMFSourceResolver *res = NULL;
    CHECK_HR(pMFCreateSourceResolver(&res), S_OK);
    if (res) {
        LongjmpBs lj = { { &g_lj_bs_vtbl }, { &g_lj_a_vtbl }, 1 };
        MF_OBJECT_TYPE otype = MF_OBJECT_INVALID;
        IUnknown *obj = NULL;
        volatile int jumped = 0;
        if (!setjmp(g_mime_jmp)) {
            IMFSourceResolver_CreateObjectFromByteStream(res, &lj.bs, L"test.h23", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1);
        /* Clobber stack and trigger another resolver call so any stale stack UnwindUndo would crash */
        volatile char clobber[2048];
        memset((void *)clobber, 0xCC, sizeof(clobber));
        CHECK(FAILED(IMFSourceResolver_CreateObjectFromURL(res, L"nonexistent_h23.zzz", MF_RESOLUTION_MEDIASOURCE, NULL, &otype, &obj)));
        (void)clobber[0];
        IMFSourceResolver_Release(res);
    }
}

/* ============================================================================
 * Test 3: dshow_classes.cpp P0/P1 — DmoWrapperFilter Init probe + TerminateThread
 * ============================================================================ */
DEFINE_GUID(CLSID_DMOWrapperFilter_T, 0x94297043, 0xbd82, 0x4dfd, 0xb0,0xde, 0x81,0x77,0x73,0x9c,0x6d,0x20);
DEFINE_GUID(IID_IDMOWrapperFilter_T,  0x52d6f586, 0x9f0f, 0x4824, 0x8f,0xc8, 0xe3,0x2c,0xa0,0x49,0x30,0xc2);
DEFINE_GUID(IID_IMediaObject_T,       0xd8ad0f58, 0x5494, 0x4102, 0x97,0xc5, 0xec,0x79,0x8e,0x59,0xbc,0xf4);
DEFINE_GUID(CLSID_TestTruncDmo_T,     0x77230501, 0x1440, 0x4001, 0x90,0x01, 0x00,0x11,0x22,0x33,0x44,0x01);
DEFINE_GUID(CLSID_TestGoodDmo_T,      0x77230502, 0x1440, 0x4002, 0x90,0x02, 0x00,0x11,0x22,0x33,0x44,0x02);
DEFINE_GUID(DMOCAT_TEST_T,            0x4a69b442, 0x28be, 0x4991, 0x96,0x9c, 0xb5,0x00,0xad,0xf5,0xd8,0xa8);

typedef struct IDMOWrapperFilter_T IDMOWrapperFilter_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDMOWrapperFilter_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDMOWrapperFilter_T *);
    ULONG   (WINAPI *Release)(IDMOWrapperFilter_T *);
    HRESULT (WINAPI *Init)(IDMOWrapperFilter_T *, REFCLSID, REFCLSID);
} IDMOWrapperFilter_TVtbl;
struct IDMOWrapperFilter_T { const IDMOWrapperFilter_TVtbl *lpVtbl; };

/* Truncated DMO: only 4-slot vtable with slot 3 = NULL */
typedef struct {
    void **vtbl;
    volatile LONG refs;
} TruncDmo;
static HRESULT WINAPI tdmo_qi(void *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMediaObject_T)) { *o = t; InterlockedIncrement(&((TruncDmo *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tdmo_ar(void *t) { return (ULONG)InterlockedIncrement(&((TruncDmo *)t)->refs); }
static ULONG WINAPI tdmo_rel(void *t) { return (ULONG)InterlockedDecrement(&((TruncDmo *)t)->refs); }
static void *g_tdmo_vtbl[4] = { (void *)tdmo_qi, (void *)tdmo_ar, (void *)tdmo_rel, NULL };
static TruncDmo g_tdmo = { g_tdmo_vtbl, 1 };

/* Minimal valid mock IMediaObject (24 slots) */
typedef struct {
    void **vtbl;
    volatile LONG refs;
} GoodDmo;
static HRESULT WINAPI gdmo_qi(void *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMediaObject_T)) { *o = t; InterlockedIncrement(&((GoodDmo *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gdmo_ar(void *t) { return (ULONG)InterlockedIncrement(&((GoodDmo *)t)->refs); }
static ULONG WINAPI gdmo_rel(void *t) { return (ULONG)InterlockedDecrement(&((GoodDmo *)t)->refs); }
static HRESULT WINAPI gdmo_gsc(void *t, DWORD *in, DWORD *out) { (void)t; *in = 1; *out = 1; return S_OK; }
static HRESULT WINAPI gdmo_gsi(void *t, DWORD i, DWORD *f) { (void)t;(void)i; *f = 0; return S_OK; }
static HRESULT WINAPI gdmo_gtype(void *t, DWORD i, DWORD idx, AM_MEDIA_TYPE *mt)
{
    (void)t; (void)i;
    if (idx > 0) return (HRESULT)0x80040206; /* DMO_E_NO_MORE_ITEMS */
    memset(mt, 0, sizeof(*mt));
    mt->majortype = MEDIATYPE_Audio;
    mt->subtype = MEDIASUBTYPE_PCM;
    mt->formattype = FORMAT_None;
    mt->lSampleSize = 64;
    return S_OK;
}
static HRESULT WINAPI gdmo_stype(void *t, DWORD i, const AM_MEDIA_TYPE *mt, DWORD fl) { (void)t;(void)i;(void)mt;(void)fl; return S_OK; }
static HRESULT WINAPI gdmo_gcur(void *t, DWORD i, AM_MEDIA_TYPE *mt) { return gdmo_gtype(t, i, 0, mt); }
static HRESULT WINAPI gdmo_isize(void *t, DWORD i, DWORD *sz, DWORD *la, DWORD *al) { (void)t;(void)i; *sz = 64; *la = 0; *al = 1; return S_OK; }
static HRESULT WINAPI gdmo_osize(void *t, DWORD i, DWORD *sz, DWORD *al) { (void)t;(void)i; *sz = 64; *al = 1; return S_OK; }
static HRESULT WINAPI gdmo_ok0(void *t) { (void)t; return S_OK; }
static HRESULT WINAPI gdmo_ok1(void *t, DWORD a) { (void)t;(void)a; return S_OK; }
static HRESULT WINAPI gdmo_lat(void *t, DWORD a, REFERENCE_TIME *r) { (void)t;(void)a; *r = 0; return S_OK; }
static HRESULT WINAPI gdmo_slat(void *t, DWORD a, REFERENCE_TIME r) { (void)t;(void)a;(void)r; return S_OK; }
static HRESULT WINAPI gdmo_stat(void *t, DWORD a, DWORD *f) { (void)t;(void)a; *f = 1; return S_OK; }
static HRESULT WINAPI gdmo_pin(void *t, DWORD a, void *b, DWORD c, REFERENCE_TIME d, REFERENCE_TIME e) { (void)t;(void)a;(void)b;(void)c;(void)d;(void)e; return S_OK; }
static HRESULT WINAPI gdmo_pout(void *t, DWORD a, DWORD b, void *c, DWORD *d) { (void)t;(void)a;(void)b;(void)c; if (d) *d = 0; return S_FALSE; }
static HRESULT WINAPI gdmo_lock(void *t, LONG b) { (void)t;(void)b; return S_OK; }
static void *g_gdmo_vtbl[24] = {
    (void *)gdmo_qi, (void *)gdmo_ar, (void *)gdmo_rel,
    (void *)gdmo_gsc, (void *)gdmo_gsi, (void *)gdmo_gsi,
    (void *)gdmo_gtype, (void *)gdmo_gtype, (void *)gdmo_stype, (void *)gdmo_stype,
    (void *)gdmo_gcur, (void *)gdmo_gcur, (void *)gdmo_isize, (void *)gdmo_osize,
    (void *)gdmo_lat, (void *)gdmo_slat, (void *)gdmo_ok0, (void *)gdmo_ok1,
    (void *)gdmo_ok0, (void *)gdmo_ok0, (void *)gdmo_stat, (void *)gdmo_pin,
    (void *)gdmo_pout, (void *)gdmo_lock
};
static GoodDmo g_gdmo = { g_gdmo_vtbl, 1 };

typedef struct {
    IClassFactory iface;
    volatile LONG refs;
    void *obj;
} SimpleCF;

static HRESULT WINAPI scf_qi(IClassFactory *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IClassFactory)) { *o = t; InterlockedIncrement(&((SimpleCF *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI scf_ar(IClassFactory *t) { return (ULONG)InterlockedIncrement(&((SimpleCF *)t)->refs); }
static ULONG WINAPI scf_rel(IClassFactory *t) { return (ULONG)InterlockedDecrement(&((SimpleCF *)t)->refs); }
static HRESULT WINAPI scf_create(IClassFactory *t, IUnknown *outer, REFIID r, void **o)
{
    SimpleCF *cf = (SimpleCF *)t;
    if (outer) { *o = NULL; return CLASS_E_NOAGGREGATION; }
    return ((IUnknown *)cf->obj)->lpVtbl->QueryInterface((IUnknown *)cf->obj, r, o);
}
static HRESULT WINAPI scf_lock(IClassFactory *t, BOOL f) { (void)t;(void)f; return S_OK; }
static IClassFactoryVtbl g_scf_vtbl = { scf_qi, scf_ar, scf_rel, scf_create, scf_lock };

/* Downstream custom IPin + IMemInputPin that can block on AddRef, ReceiveConnection, or EndOfStream */
typedef struct {
    IPin pin;
    IMemInputPin mip;
    volatile LONG refs;
    volatile LONG block_addref;
    volatile LONG block_rc;
    volatile LONG block_eos;
    volatile LONG eos_count;
    HANDLE ev_entered;
} MockDownPin;

static MockDownPin *mdp_from_mip(IMemInputPin *m) { return (MockDownPin *)((BYTE *)m - offsetof(MockDownPin, mip)); }
static HRESULT WINAPI mdp_qi(IPin *t, REFIID r, void **o)
{
    MockDownPin *p = (MockDownPin *)t;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin)) { *o = &p->pin; InterlockedIncrement(&p->refs); return S_OK; }
    if (IsEqualIID(r, &IID_IMemInputPin)) { *o = &p->mip; InterlockedIncrement(&p->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mdp_ar(IPin *t)
{
    MockDownPin *p = (MockDownPin *)t;
    if (InterlockedCompareExchange(&p->block_addref, 0, 0)) {
        SetEvent(p->ev_entered);
        Sleep(10000);
    }
    return (ULONG)InterlockedIncrement(&p->refs);
}
static ULONG WINAPI mdp_rel(IPin *t) { return (ULONG)InterlockedDecrement(&((MockDownPin *)t)->refs); }
static HRESULT WINAPI mdp_conn(IPin *t, IPin *r, const AM_MEDIA_TYPE *m) { (void)t;(void)r;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI mdp_rc(IPin *t, IPin *c, const AM_MEDIA_TYPE *m)
{
    MockDownPin *p = (MockDownPin *)t; (void)c; (void)m;
    if (InterlockedCompareExchange(&p->block_rc, 0, 0)) {
        SetEvent(p->ev_entered);
        Sleep(10000);
    }
    return S_OK;
}
static HRESULT WINAPI mdp_disc(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI mdp_cto(IPin *t, IPin **o) { (void)t; *o = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mdp_cmt(IPin *t, AM_MEDIA_TYPE *m) { (void)t;(void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mdp_qpi(IPin *t, PIN_INFO *i) { (void)t; memset(i, 0, sizeof(*i)); i->dir = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI mdp_qdir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI mdp_qid(IPin *t, LPWSTR *i) { (void)t; *i = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdp_qa(IPin *t, const AM_MEDIA_TYPE *m) { (void)t;(void)m; return S_OK; }
static HRESULT WINAPI mdp_emt(IPin *t, IEnumMediaTypes **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mdp_qic(IPin *t, IPin **a, ULONG *n) { (void)t;(void)a; if (n) *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI mdp_eos(IPin *t)
{
    MockDownPin *p = (MockDownPin *)t;
    if (InterlockedCompareExchange(&p->block_eos, 0, 0)) {
        SetEvent(p->ev_entered);
        Sleep(10000);
    }
    InterlockedIncrement(&p->eos_count);
    return S_OK;
}
static HRESULT WINAPI mdp_bf(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI mdp_ef(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI mdp_ns(IPin *t, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)t;(void)a;(void)b;(void)r; return S_OK; }
static IPinVtbl g_mdp_pin_vtbl = {
    mdp_qi, mdp_ar, mdp_rel, mdp_conn, mdp_rc, mdp_disc, mdp_cto, mdp_cmt,
    mdp_qpi, mdp_qdir, mdp_qid, mdp_qa, mdp_emt, mdp_qic, mdp_eos, mdp_bf, mdp_ef, mdp_ns
};

static HRESULT WINAPI mdp_mip_qi(IMemInputPin *t, REFIID r, void **o) { return mdp_qi(&mdp_from_mip(t)->pin, r, o); }
static ULONG WINAPI mdp_mip_ar(IMemInputPin *t) { return (ULONG)InterlockedIncrement(&mdp_from_mip(t)->refs); }
static ULONG WINAPI mdp_mip_rel(IMemInputPin *t) { return (ULONG)InterlockedDecrement(&mdp_from_mip(t)->refs); }
static HRESULT WINAPI mdp_mip_ga(IMemInputPin *t, IMemAllocator **a) { (void)t; *a = NULL; return VFW_E_NO_ALLOCATOR; }
static HRESULT WINAPI mdp_mip_na(IMemInputPin *t, IMemAllocator *a, BOOL ro) { (void)t;(void)a;(void)ro; return S_OK; }
static HRESULT WINAPI mdp_mip_gar(IMemInputPin *t, ALLOCATOR_PROPERTIES *p) { (void)t; memset(p, 0, sizeof(*p)); p->cBuffers = 1; p->cbBuffer = 64; p->cbAlign = 1; return S_OK; }
static HRESULT WINAPI mdp_mip_rec(IMemInputPin *t, IMediaSample *s) { (void)t;(void)s; return S_OK; }
static HRESULT WINAPI mdp_mip_recm(IMemInputPin *t, IMediaSample **s, long n, long *p) { (void)t;(void)s;(void)n; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI mdp_mip_rcb(IMemInputPin *t) { (void)t; return S_FALSE; }
static IMemInputPinVtbl g_mdp_mip_vtbl = {
    mdp_mip_qi, mdp_mip_ar, mdp_mip_rel, mdp_mip_ga, mdp_mip_na, mdp_mip_gar, mdp_mip_rec, mdp_mip_recm, mdp_mip_rcb
};

static DWORD WINAPI pin_newseg_worker(LPVOID arg)
{
    IPin_NewSegment((IPin *)arg, 0, 1000, 1.0);
    return 0;
}
static DWORD WINAPI pin_eos_worker(LPVOID arg)
{
    IPin_EndOfStream((IPin *)arg);
    return 0;
}

static void test_dmo_wrapper_fixes(void)
{
    SimpleCF cf_trunc = { { &g_scf_vtbl }, 1, &g_tdmo };
    SimpleCF cf_good  = { { &g_scf_vtbl }, 1, &g_gdmo };
    DWORD ck1 = 0, ck2 = 0;
    CHECK_HR(CoRegisterClassObject(&CLSID_TestTruncDmo_T, (IUnknown *)&cf_trunc.iface, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck1), S_OK);
    CHECK_HR(CoRegisterClassObject(&CLSID_TestGoodDmo_T, (IUnknown *)&cf_good.iface, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck2), S_OK);

    /* P1: Truncated DMO vtable -> Init must fail cleanly with E_NOINTERFACE, not crash */
    {
        IDMOWrapperFilter_T *wrap = NULL;
        CHECK_HR(CoCreateInstance(&CLSID_DMOWrapperFilter_T, NULL, CLSCTX_INPROC_SERVER, &IID_IDMOWrapperFilter_T, (void **)&wrap), S_OK);
        if (wrap) {
            CHECK_HR(wrap->lpVtbl->Init(wrap, &CLSID_TestTruncDmo_T, &DMOCAT_TEST_T), E_NOINTERFACE);
            wrap->lpVtbl->Release(wrap);
        }
    }

    /* P0: snap_outputs & end_of_stream TerminateThread -> Disconnect must not hang and eos_ must unwind */
    {
        IBaseFilter *flt = NULL;
        IDMOWrapperFilter_T *wrap = NULL;
        CHECK_HR(CoCreateInstance(&CLSID_DMOWrapperFilter_T, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt), S_OK);
        if (flt && SUCCEEDED(IBaseFilter_QueryInterface(flt, &IID_IDMOWrapperFilter_T, (void **)&wrap))) {
            CHECK_HR(wrap->lpVtbl->Init(wrap, &CLSID_TestGoodDmo_T, &DMOCAT_TEST_T), S_OK);
            IPin *pin_in = NULL, *pin_out = NULL;
            CHECK_HR(IBaseFilter_FindPin(flt, L"in0", &pin_in), S_OK);
            CHECK_HR(IBaseFilter_FindPin(flt, L"out0", &pin_out), S_OK);

            MockDownPin down = { { &g_mdp_pin_vtbl }, { &g_mdp_mip_vtbl }, 1, 0, 0, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof(mt));
            mt.majortype = MEDIATYPE_Audio;
            mt.subtype = MEDIASUBTYPE_PCM;
            mt.formattype = FORMAT_None;
            mt.lSampleSize = 64;
            CHECK_HR(IPin_Connect(pin_out, &down.pin, &mt), S_OK);
            CHECK_HR(IBaseFilter_Pause(flt), S_OK);

            /* 1) TerminateThread inside snap_outputs (AddRef on downstream pin) -> Disconnect must not hang! */
            ResetEvent(down.ev_entered);
            InterlockedExchange(&down.block_addref, 1);
            HANDLE th = CreateThread(NULL, 0, pin_newseg_worker, pin_in, 0, NULL);
            CHECK(th != NULL);
            CHECK(WaitForSingleObject(down.ev_entered, 1500) == WAIT_OBJECT_0);
            CHECK(TerminateThread(th, 0xDEAD));
            CHECK(WaitForSingleObject(th, 1500) == WAIT_OBJECT_0);
            CloseHandle(th);
            InterlockedExchange(&down.block_addref, 0);

            /* 2) TerminateThread inside end_of_stream -> eos_ must reset to false! */
            ResetEvent(down.ev_entered);
            InterlockedExchange(&down.block_eos, 1);
            th = CreateThread(NULL, 0, pin_eos_worker, pin_in, 0, NULL);
            CHECK(th != NULL);
            CHECK(WaitForSingleObject(down.ev_entered, 1500) == WAIT_OBJECT_0);
            CHECK(TerminateThread(th, 0xDEAD));
            CHECK(WaitForSingleObject(th, 1500) == WAIT_OBJECT_0);
            CloseHandle(th);
            InterlockedExchange(&down.block_eos, 0);

            /* Subsequent EndOfStream must actually run (proving eos_ was unwound) */
            CHECK_HR(IPin_EndOfStream(pin_in), S_OK);
            CHECK(InterlockedCompareExchange(&down.eos_count, 0, 0) == 1);

            /* Stop + Disconnect must NOT hang on snap_inflight_ */
            CHECK_HR(IBaseFilter_Stop(flt), S_OK);
            CHECK_HR(IPin_Disconnect(pin_out), S_OK);

            CloseHandle(down.ev_entered);
            IPin_Release(pin_in);
            IPin_Release(pin_out);
            wrap->lpVtbl->Release(wrap);
        }
        if (flt) IBaseFilter_Release(flt);
    }

    if (ck1) CoRevokeClassObject(ck1);
    if (ck2) CoRevokeClassObject(ck2);
}

/* ============================================================================
 * Test 4: dshow_base.cpp P0/P1 — OutputPin::Connect TerminateThread + SetSink/Notify
 * ============================================================================ */
DEFINE_GUID(CLSID_SmartTee_T, 0xcc58e280, 0x8aa1, 0x11d1, 0xb3,0xf1, 0x00,0xaa,0x00,0x37,0x61,0xc5);

typedef struct {
    IPin *out_pin;
    IPin *down_pin;
    AM_MEDIA_TYPE mt;
} ConnCtx;

static DWORD WINAPI conn_worker(LPVOID arg)
{
    ConnCtx *c = (ConnCtx *)arg;
    IPin_Connect(c->out_pin, c->down_pin, &c->mt);
    return 0;
}

typedef struct {
    void **vtbl;
    volatile LONG refs;
    volatile LONG notified;
} MockQC;
static HRESULT WINAPI mqc_qi(void *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IQualityControl)) { *o = t; InterlockedIncrement(&((MockQC *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mqc_ar(void *t) { return (ULONG)InterlockedIncrement(&((MockQC *)t)->refs); }
static ULONG WINAPI mqc_rel(void *t) { return (ULONG)InterlockedDecrement(&((MockQC *)t)->refs); }
static HRESULT WINAPI mqc_notify(void *t, IBaseFilter *s, Quality q)
{
    (void)s; (void)q;
    InterlockedIncrement(&((MockQC *)t)->notified);
    return S_FALSE;
}
static HRESULT WINAPI mqc_setsink(void *t, IQualityControl *p) { (void)t;(void)p; return S_OK; }

static void *g_qc_bad_vtbl[5]  = { (void *)mqc_qi, (void *)mqc_ar, (void *)mqc_rel, NULL, (void *)mqc_setsink };
static void *g_qc_good_vtbl[5] = { (void *)mqc_qi, (void *)mqc_ar, (void *)mqc_rel, (void *)mqc_notify, (void *)mqc_setsink };

static void test_dshow_base_connect_and_qc(void)
{
    /* Use DmoWrapperFilter (which uses ds::OutputPin::Connect -> try_connect directly) for Connect TerminateThread */
    SimpleCF cf_good = { { &g_scf_vtbl }, 1, &g_gdmo };
    DWORD ck = 0;
    CHECK_HR(CoRegisterClassObject(&CLSID_TestGoodDmo_T, (IUnknown *)&cf_good.iface, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &ck), S_OK);
    IBaseFilter *flt = NULL;
    IDMOWrapperFilter_T *wrap = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_DMOWrapperFilter_T, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt), S_OK);
    if (!flt) { if (ck) CoRevokeClassObject(ck); return; }
    CHECK_HR(IBaseFilter_QueryInterface(flt, &IID_IDMOWrapperFilter_T, (void **)&wrap), S_OK);
    if (!wrap) { IBaseFilter_Release(flt); if (ck) CoRevokeClassObject(ck); return; }
    CHECK_HR(wrap->lpVtbl->Init(wrap, &CLSID_TestGoodDmo_T, &DMOCAT_TEST_T), S_OK);
    IPin *pin_out = NULL;
    CHECK_HR(IBaseFilter_FindPin(flt, L"out0", &pin_out), S_OK);
    if (!pin_out) { wrap->lpVtbl->Release(wrap); IBaseFilter_Release(flt); if (ck) CoRevokeClassObject(ck); return; }

    /* P0: TerminateThread while OutputPin::Connect is inside ReceiveConnection -> peer_ must be unwound! */
    MockDownPin down = { { &g_mdp_pin_vtbl }, { &g_mdp_mip_vtbl }, 1, 0, 1, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    ConnCtx cctx = { pin_out, &down.pin, { 0 } };
    cctx.mt.majortype = MEDIATYPE_Audio;
    cctx.mt.subtype = MEDIASUBTYPE_PCM;
    cctx.mt.formattype = FORMAT_None;
    cctx.mt.lSampleSize = 64;

    HANDLE th = CreateThread(NULL, 0, conn_worker, &cctx, 0, NULL);
    CHECK(th != NULL);
    CHECK(WaitForSingleObject(down.ev_entered, 1500) == WAIT_OBJECT_0);
    CHECK(TerminateThread(th, 0xDEAD));
    CHECK(WaitForSingleObject(th, 1500) == WAIT_OBJECT_0);
    CloseHandle(th);

    IPin *peer = (IPin *)(uintptr_t)0x1;
    CHECK_HR(IPin_ConnectedTo(pin_out, &peer), VFW_E_NOT_CONNECTED);
    CHECK(peer == NULL);

    /* Subsequent Connect must succeed (not VFW_E_ALREADY_CONNECTED) */
    InterlockedExchange(&down.block_rc, 0);
    CHECK_HR(IPin_Connect(pin_out, &down.pin, &cctx.mt), S_OK);
    CHECK_HR(IPin_Disconnect(pin_out), S_OK);

    /* P1: PinQualityControl::SetSink / Notify slot-3 probe */
    IPin *pin_in = NULL;
    CHECK_HR(IBaseFilter_FindPin(flt, L"in0", &pin_in), S_OK);
    if (pin_in) {
        IQualityControl *qc = NULL;
        CHECK_HR(IPin_QueryInterface(pin_in, &IID_IQualityControl, (void **)&qc), S_OK);
        if (qc) {
            MockQC bad_qc = { g_qc_bad_vtbl, 1, 0 };
            MockQC good_qc = { g_qc_good_vtbl, 1, 0 };
            CHECK_HR(IQualityControl_SetSink(qc, (IQualityControl *)&bad_qc), E_POINTER);
            CHECK_HR(IQualityControl_SetSink(qc, (IQualityControl *)&good_qc), S_OK);
            Quality q = { Famine, 1000, 0, 0 };
            CHECK_HR(IQualityControl_Notify(qc, flt, q), S_FALSE);
            CHECK(good_qc.notified == 1);
            CHECK_HR(IQualityControl_SetSink(qc, NULL), S_OK);
            IQualityControl_Release(qc);
        }
        IPin_Release(pin_in);
    }

    CloseHandle(down.ev_entered);
    IPin_Release(pin_out);
    wrap->lpVtbl->Release(wrap);
    IBaseFilter_Release(flt);
    if (ck) CoRevokeClassObject(ck);
}

/* ============================================================================
 * Test 5: mftransform.cpp & mfwriter.cpp P0/P1 — COM buffer/2D/finalizable probes
 * ============================================================================ */
DEFINE_GUID(CLSID_VideoProcessorMFT_T, 0x88753b26, 0x5b24, 0x49bd, 0xb2,0xe7, 0x0c,0x44,0x5c,0x78,0xc9,0x82);

/* Truncated IMFMediaBuffer (4-slot vtable with Lock=NULL) */
typedef struct { void **vtbl; volatile LONG refs; } TruncBuf;
static HRESULT WINAPI tbuf_qi(void *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaBuffer)) { *o = t; InterlockedIncrement(&((TruncBuf *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tbuf_ar(void *t) { return (ULONG)InterlockedIncrement(&((TruncBuf *)t)->refs); }
static ULONG WINAPI tbuf_rel(void *t) { return (ULONG)InterlockedDecrement(&((TruncBuf *)t)->refs); }
static void *g_tbuf_vtbl[4] = { (void *)tbuf_qi, (void *)tbuf_ar, (void *)tbuf_rel, NULL };

/* Truncated IMF2DBuffer (4-slot vtable with Lock2D=NULL) */
typedef struct { void **vtbl; volatile LONG refs; } Trunc2DBuf;
static HRESULT WINAPI t2d_qi(void *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMF2DBuffer)) { *o = t; InterlockedIncrement(&((Trunc2DBuf *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI t2d_ar(void *t) { return (ULONG)InterlockedIncrement(&((Trunc2DBuf *)t)->refs); }
static ULONG WINAPI t2d_rel(void *t) { return (ULONG)InterlockedDecrement(&((Trunc2DBuf *)t)->refs); }
static void *g_t2d_vtbl[4] = { (void *)t2d_qi, (void *)t2d_ar, (void *)t2d_rel, NULL };
static Trunc2DBuf g_t2d = { g_t2d_vtbl, 1 };

/* Valid IMFMediaBuffer whose QI(IMF2DBuffer) returns Trunc2DBuf and Lock() returns an unmapped pointer */
typedef struct {
    IMFMediaBuffer iface;
    volatile LONG refs;
    BYTE *bad_ptr;
    DWORD len;
} BadPtrBuf;
static HRESULT WINAPI bpb_qi(IMFMediaBuffer *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaBuffer)) { *o = t; InterlockedIncrement(&((BadPtrBuf *)t)->refs); return S_OK; }
    if (IsEqualIID(r, &IID_IMF2DBuffer)) { *o = &g_t2d; InterlockedIncrement(&g_t2d.refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bpb_ar(IMFMediaBuffer *t) { return (ULONG)InterlockedIncrement(&((BadPtrBuf *)t)->refs); }
static ULONG WINAPI bpb_rel(IMFMediaBuffer *t) { return (ULONG)InterlockedDecrement(&((BadPtrBuf *)t)->refs); }
static HRESULT WINAPI bpb_lock(IMFMediaBuffer *t, BYTE **p, DWORD *mx, DWORD *cur)
{
    BadPtrBuf *b = (BadPtrBuf *)t;
    *p = b->bad_ptr;
    if (mx) *mx = b->len;
    if (cur) *cur = b->len;
    return S_OK;
}
static HRESULT WINAPI bpb_unlock(IMFMediaBuffer *t) { (void)t; return S_OK; }
static HRESULT WINAPI bpb_gcur(IMFMediaBuffer *t, DWORD *l) { *l = ((BadPtrBuf *)t)->len; return S_OK; }
static HRESULT WINAPI bpb_scur(IMFMediaBuffer *t, DWORD l) { ((BadPtrBuf *)t)->len = l; return S_OK; }
static HRESULT WINAPI bpb_gmax(IMFMediaBuffer *t, DWORD *l) { *l = ((BadPtrBuf *)t)->len; return S_OK; }
static IMFMediaBufferVtbl g_bpb_vtbl = { bpb_qi, bpb_ar, bpb_rel, bpb_lock, bpb_unlock, bpb_gcur, bpb_scur, bpb_gmax };

/* Wrapper IMFSample returning a custom IMFMediaBuffer* from GetBufferByIndex & ConvertToContiguousBuffer */
typedef struct {
    IMFSample iface;
    volatile LONG refs;
    IMFMediaBuffer *buf;
    DWORD total_len;
} MockSample;

static HRESULT WINAPI ms_qi(IMFSample *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes) || IsEqualIID(r, &IID_IMFSample)) {
        *o = t; InterlockedIncrement(&((MockSample *)t)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_ar(IMFSample *t) { return (ULONG)InterlockedIncrement(&((MockSample *)t)->refs); }
static ULONG WINAPI ms_rel(IMFSample *t) { return (ULONG)InterlockedDecrement(&((MockSample *)t)->refs); }
static HRESULT WINAPI ms_nf0(IMFSample *t) { (void)t; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ms_nf1(IMFSample *t, void *a) { (void)t;(void)a; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ms_nf2(IMFSample *t, void *a, void *b) { (void)t;(void)a;(void)b; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ms_nf3(IMFSample *t, void *a, void *b, void *c) { (void)t;(void)a;(void)b;(void)c; return MF_E_ATTRIBUTENOTFOUND; }
static HRESULT WINAPI ms_gsf(IMFSample *t, DWORD *f) { (void)t; *f = 0; return S_OK; }
static HRESULT WINAPI ms_ssf(IMFSample *t, DWORD f) { (void)t;(void)f; return S_OK; }
static HRESULT WINAPI ms_gst(IMFSample *t, LONGLONG *ts) { (void)t; *ts = 0; return S_OK; }
static HRESULT WINAPI ms_sst(IMFSample *t, LONGLONG ts) { (void)t;(void)ts; return S_OK; }
static HRESULT WINAPI ms_gsd(IMFSample *t, LONGLONG *d) { (void)t; *d = 333333; return S_OK; }
static HRESULT WINAPI ms_ssd(IMFSample *t, LONGLONG d) { (void)t;(void)d; return S_OK; }
static HRESULT WINAPI ms_gbc(IMFSample *t, DWORD *n) { (void)t; *n = 1; return S_OK; }
static HRESULT WINAPI ms_gbi(IMFSample *t, DWORD i, IMFMediaBuffer **b)
{
    MockSample *s = (MockSample *)t; (void)i;
    *b = s->buf;
    ((IUnknown *)s->buf)->lpVtbl->AddRef((IUnknown *)s->buf);
    return S_OK;
}
static HRESULT WINAPI ms_conv(IMFSample *t, IMFMediaBuffer **b) { return ms_gbi(t, 0, b); }
static HRESULT WINAPI ms_add(IMFSample *t, IMFMediaBuffer *b) { (void)t;(void)b; return S_OK; }
static HRESULT WINAPI ms_rem(IMFSample *t, DWORD i) { (void)t;(void)i; return S_OK; }
static HRESULT WINAPI ms_rema(IMFSample *t) { (void)t; return S_OK; }
static HRESULT WINAPI ms_gtl(IMFSample *t, DWORD *l) { *l = ((MockSample *)t)->total_len; return S_OK; }
static HRESULT WINAPI ms_ctb(IMFSample *t, IMFMediaBuffer *b) { (void)t;(void)b; return E_NOTIMPL; }

static IMFSampleVtbl g_ms_vtbl = {
    ms_qi, ms_ar, ms_rel,
    (void *)ms_nf2, (void *)ms_nf2, (void *)ms_nf3, (void *)ms_nf3,
    (void *)ms_nf2, (void *)ms_nf2, (void *)ms_nf2, (void *)ms_nf2,
    (void *)ms_nf2, (void *)ms_nf3, (void *)ms_nf3, (void *)ms_nf2, (void *)ms_nf3,
    (void *)ms_nf3, (void *)ms_nf3, (void *)ms_nf2, (void *)ms_nf1,
    (void *)ms_nf0, (void *)ms_nf2, (void *)ms_nf2, (void *)ms_nf2,
    (void *)ms_nf2, (void *)ms_nf2, (void *)ms_nf3, (void *)ms_nf2,
    (void *)ms_nf0, (void *)ms_nf0, (void *)ms_nf1, (void *)ms_nf3, (void *)ms_nf1,
    ms_gsf, ms_ssf, ms_gst, ms_sst, ms_gsd, ms_ssd,
    ms_gbc, ms_gbi, ms_conv, ms_add, ms_rem, ms_rema, ms_gtl, ms_ctb
};

/* Minimal custom IMFMediaSink + IMFStreamSink + IMFMediaTypeHandler + truncated IMFFinalizableMediaSink */
typedef struct { void **vtbl; volatile LONG refs; } TruncFinSink;
static HRESULT WINAPI tfin_qi(void *t, REFIID r, void **o) { (void)t;(void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tfin_ar(void *t) { return (ULONG)InterlockedIncrement(&((TruncFinSink *)t)->refs); }
static ULONG WINAPI tfin_rel(void *t) { return (ULONG)InterlockedDecrement(&((TruncFinSink *)t)->refs); }
static void *g_tfin_vtbl[14] = {
    (void *)tfin_qi, (void *)tfin_ar, (void *)tfin_rel,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};
static TruncFinSink g_tfin = { g_tfin_vtbl, 1 };

typedef struct MockSink MockSink;
typedef struct {
    IMFMediaTypeHandler iface;
    MockSink *owner;
} MockMTH;
typedef struct {
    IMFStreamSink iface;
    MockSink *owner;
    IMFMediaType *cur_mt;
} MockStreamSink;
struct MockSink {
    IMFMediaSink iface;
    volatile LONG refs;
    MockStreamSink ss;
    MockMTH mth;
    IMFMediaEventQueue *eq;
    int expose_bad_fin;
};

static HRESULT WINAPI mmth_qi(IMFMediaTypeHandler *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaTypeHandler)) { *o = t; InterlockedIncrement(&((MockMTH *)t)->owner->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mmth_ar(IMFMediaTypeHandler *t) { return (ULONG)InterlockedIncrement(&((MockMTH *)t)->owner->refs); }
static ULONG WINAPI mmth_rel(IMFMediaTypeHandler *t) { return (ULONG)InterlockedDecrement(&((MockMTH *)t)->owner->refs); }
static HRESULT WINAPI mmth_sup(IMFMediaTypeHandler *t, IMFMediaType *mt, IMFMediaType **cl) { (void)t;(void)mt; if (cl) *cl = NULL; return S_OK; }
static HRESULT WINAPI mmth_cnt(IMFMediaTypeHandler *t, DWORD *n) { (void)t; *n = 0; return S_OK; }
static HRESULT WINAPI mmth_byi(IMFMediaTypeHandler *t, DWORD i, IMFMediaType **m) { (void)t;(void)i; *m = NULL; return MF_E_NO_MORE_TYPES; }
static HRESULT WINAPI mmth_set(IMFMediaTypeHandler *t, IMFMediaType *mt)
{
    MockStreamSink *ss = &((MockMTH *)t)->owner->ss;
    if (ss->cur_mt) IMFMediaType_Release(ss->cur_mt);
    ss->cur_mt = mt;
    if (mt) IMFMediaType_AddRef(mt);
    return S_OK;
}
static HRESULT WINAPI mmth_get(IMFMediaTypeHandler *t, IMFMediaType **mt)
{
    MockStreamSink *ss = &((MockMTH *)t)->owner->ss;
    if (!ss->cur_mt) { *mt = NULL; return MF_E_NOT_INITIALIZED; }
    *mt = ss->cur_mt; IMFMediaType_AddRef(ss->cur_mt); return S_OK;
}
static HRESULT WINAPI mmth_maj(IMFMediaTypeHandler *t, GUID *g) { (void)t; *g = MFMediaType_Video; return S_OK; }
static IMFMediaTypeHandlerVtbl g_mmth_vtbl = { mmth_qi, mmth_ar, mmth_rel, mmth_sup, mmth_cnt, mmth_byi, mmth_set, mmth_get, mmth_maj };

static HRESULT WINAPI mss_qi(IMFStreamSink *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFStreamSink)) {
        *o = t; InterlockedIncrement(&((MockStreamSink *)t)->owner->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mss_ar(IMFStreamSink *t) { return (ULONG)InterlockedIncrement(&((MockStreamSink *)t)->owner->refs); }
static ULONG WINAPI mss_rel(IMFStreamSink *t) { return (ULONG)InterlockedDecrement(&((MockStreamSink *)t)->owner->refs); }
static HRESULT WINAPI mss_gev(IMFStreamSink *t, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockStreamSink *)t)->owner->eq, f, e); }
static HRESULT WINAPI mss_bgev(IMFStreamSink *t, IMFAsyncCallback *c, IUnknown *s) { return IMFMediaEventQueue_BeginGetEvent(((MockStreamSink *)t)->owner->eq, c, s); }
static HRESULT WINAPI mss_egev(IMFStreamSink *t, IMFAsyncResult *r, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockStreamSink *)t)->owner->eq, r, e); }
static HRESULT WINAPI mss_qev(IMFStreamSink *t, MediaEventType m, REFGUID g, HRESULT h, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockStreamSink *)t)->owner->eq, m, g, h, v); }
static HRESULT WINAPI mss_gms(IMFStreamSink *t, IMFMediaSink **o) { *o = &((MockStreamSink *)t)->owner->iface; InterlockedIncrement(&((MockStreamSink *)t)->owner->refs); return S_OK; }
static HRESULT WINAPI mss_gid(IMFStreamSink *t, DWORD *id) { (void)t; *id = 0; return S_OK; }
static HRESULT WINAPI mss_gmth(IMFStreamSink *t, IMFMediaTypeHandler **o) { *o = &((MockStreamSink *)t)->owner->mth.iface; InterlockedIncrement(&((MockStreamSink *)t)->owner->refs); return S_OK; }
static HRESULT WINAPI mss_ps(IMFStreamSink *t, IMFSample *s) { (void)t;(void)s; return S_OK; }
static HRESULT WINAPI mss_pm(IMFStreamSink *t, MFSTREAMSINK_MARKER_TYPE m, const PROPVARIANT *mv, const PROPVARIANT *cv)
{
    static const GUID kNullGuid = { 0 };
    (void)m; (void)mv; (void)cv;
    return IMFMediaEventQueue_QueueEventParamVar(((MockStreamSink *)t)->owner->eq, MEStreamSinkMarker, &kNullGuid, S_OK, NULL);
}
static HRESULT WINAPI mss_fl(IMFStreamSink *t) { (void)t; return S_OK; }
static IMFStreamSinkVtbl g_mss_vtbl = { mss_qi, mss_ar, mss_rel, mss_gev, mss_bgev, mss_egev, mss_qev, mss_gms, mss_gid, mss_gmth, mss_ps, mss_pm, mss_fl };

static HRESULT WINAPI msink_qi(IMFMediaSink *t, REFIID r, void **o)
{
    MockSink *ms = (MockSink *)t;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaSink)) { *o = t; InterlockedIncrement(&ms->refs); return S_OK; }
    if (ms->expose_bad_fin && IsEqualIID(r, &IID_IMFFinalizableMediaSink)) { *o = &g_tfin; InterlockedIncrement(&g_tfin.refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msink_ar(IMFMediaSink *t) { return (ULONG)InterlockedIncrement(&((MockSink *)t)->refs); }
static ULONG WINAPI msink_rel(IMFMediaSink *t) { return (ULONG)InterlockedDecrement(&((MockSink *)t)->refs); }
static HRESULT WINAPI msink_gc(IMFMediaSink *t, DWORD *c) { (void)t; *c = 0; return S_OK; }
static HRESULT WINAPI msink_add(IMFMediaSink *t, DWORD id, IMFMediaType *mt, IMFStreamSink **o) { (void)t;(void)id;(void)mt; *o = NULL; return MF_E_STREAMSINKS_FIXED; }
static HRESULT WINAPI msink_rem(IMFMediaSink *t, DWORD id) { (void)t;(void)id; return MF_E_STREAMSINKS_FIXED; }
static HRESULT WINAPI msink_cnt(IMFMediaSink *t, DWORD *n) { (void)t; *n = 1; return S_OK; }
static HRESULT WINAPI msink_byi(IMFMediaSink *t, DWORD i, IMFStreamSink **o)
{
    if (i != 0) { *o = NULL; return MF_E_INVALIDINDEX; }
    *o = &((MockSink *)t)->ss.iface; InterlockedIncrement(&((MockSink *)t)->refs); return S_OK;
}
static HRESULT WINAPI msink_byid(IMFMediaSink *t, DWORD id, IMFStreamSink **o) { return msink_byi(t, id, o); }
static HRESULT WINAPI msink_spc(IMFMediaSink *t, IMFPresentationClock *c) { (void)t;(void)c; return S_OK; }
static HRESULT WINAPI msink_gpc(IMFMediaSink *t, IMFPresentationClock **c) { (void)t; *c = NULL; return MF_E_NO_CLOCK; }
static HRESULT WINAPI msink_sd(IMFMediaSink *t) { IMFMediaEventQueue_Shutdown(((MockSink *)t)->eq); return S_OK; }
static IMFMediaSinkVtbl g_msink_vtbl = { msink_qi, msink_ar, msink_rel, msink_gc, msink_add, msink_rem, msink_cnt, msink_byi, msink_byid, msink_spc, msink_gpc, msink_sd };

static HRESULT (WINAPI *pMFCreateEventQueue)(IMFMediaEventQueue **);

static IMFMediaType *make_vid_mt(const GUID *sub, UINT32 w, UINT32 h)
{
    IMFMediaType *mt = NULL;
    if (FAILED(pMFCreateMediaType(&mt)) || !mt) return NULL;
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)w << 32) | h);
    IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_RATE, ((UINT64)30 << 32) | 1);
    return mt;
}

static void test_mftransform_and_mfwriter(void)
{
    /* 1) VideoProcessorMFT: truncated IMFMediaBuffer vtable vs normal path */
    IMFTransform *vp = NULL;
    CHECK_HR(CoCreateInstance(&CLSID_VideoProcessorMFT_T, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&vp), S_OK);
    if (vp) {
        IMFMediaType *in_mt = make_vid_mt(&MFVideoFormat_RGB32, 4, 4);
        IMFMediaType *out_mt = make_vid_mt(&MFVideoFormat_RGB32, 4, 4);
        CHECK_HR(IMFTransform_SetInputType(vp, 0, in_mt, 0), S_OK);
        CHECK_HR(IMFTransform_SetOutputType(vp, 0, out_mt, 0), S_OK);

        TruncBuf tbuf = { g_tbuf_vtbl, 1 };
        MockSample bad_s = { { &g_ms_vtbl }, 1, (IMFMediaBuffer *)&tbuf, 64 };
        HRESULT phr = IMFTransform_ProcessInput(vp, 0, &bad_s.iface, 0);
        if (SUCCEEDED(phr)) {
            MFT_OUTPUT_DATA_BUFFER odb = { 0, NULL, 0, NULL };
            DWORD status = 0;
            HRESULT ohr = IMFTransform_ProcessOutput(vp, 0, 1, &odb, &status);
            CHECK(FAILED(ohr));
            if (odb.pSample) IMFSample_Release(odb.pSample);
            IMFTransform_ProcessMessage(vp, MFT_MESSAGE_COMMAND_FLUSH, 0);
        }

        /* Normal conversion path still succeeds */
        IMFSample *ok_s = NULL;
        IMFMediaBuffer *ok_b = NULL;
        CHECK_HR(pMFCreateSample(&ok_s), S_OK);
        CHECK_HR(pMFCreateMemoryBuffer(64, &ok_b), S_OK);
        BYTE *bp = NULL;
        CHECK_HR(IMFMediaBuffer_Lock(ok_b, &bp, NULL, NULL), S_OK);
        memset(bp, 0x33, 64);
        IMFMediaBuffer_Unlock(ok_b);
        IMFMediaBuffer_SetCurrentLength(ok_b, 64);
        IMFSample_AddBuffer(ok_s, ok_b);
        IMFSample_SetSampleTime(ok_s, 0);
        IMFSample_SetSampleDuration(ok_s, 333333);
        CHECK_HR(IMFTransform_ProcessInput(vp, 0, ok_s, 0), S_OK);
        MFT_OUTPUT_DATA_BUFFER odb = { 0, NULL, 0, NULL };
        DWORD status = 0;
        CHECK_HR(IMFTransform_ProcessOutput(vp, 0, 1, &odb, &status), S_OK);
        CHECK(odb.pSample != NULL);
        if (odb.pSample) IMFSample_Release(odb.pSample);
        IMFMediaBuffer_Release(ok_b);
        IMFSample_Release(ok_s);
        IMFMediaType_Release(in_mt);
        IMFMediaType_Release(out_mt);
        IMFTransform_Release(vp);
    }

    /* 2) SinkWriter: truncated IMFMediaBuffer, truncated IMF2DBuffer + unmapped Lock ptr, truncated IMFFinalizableMediaSink */
    HMODULE mfp = GetModuleHandleW(L"mfplat.dll");
    pMFCreateEventQueue = (void *)GetProcAddress(mfp, "MFCreateEventQueue");
    CHECK(pMFCreateEventQueue != NULL);
    if (!pMFCreateEventQueue) return;

    for (int mode = 0; mode < 3; ++mode) {
        MockSink ms;
        memset(&ms, 0, sizeof(ms));
        ms.iface.lpVtbl = &g_msink_vtbl;
        ms.refs = 1;
        ms.ss.iface.lpVtbl = &g_mss_vtbl;
        ms.ss.owner = &ms;
        ms.mth.iface.lpVtbl = &g_mmth_vtbl;
        ms.mth.owner = &ms;
        ms.expose_bad_fin = (mode == 2);
        CHECK_HR(pMFCreateEventQueue(&ms.eq), S_OK);
        IMFMediaType *tgt_mt = make_vid_mt(&MFVideoFormat_NV12, 4, 4);
        IMFMediaType *in_mt = make_vid_mt(&MFVideoFormat_RGB32, 4, 4);
        IMFMediaTypeHandler_SetCurrentMediaType(&ms.mth.iface, tgt_mt);

        IMFSinkWriter *sw = NULL;
        CHECK_HR(pMFCreateSinkWriterFromMediaSink(&ms.iface, NULL, &sw), S_OK);
        if (sw) {
            CHECK_HR(IMFSinkWriter_SetInputMediaType(sw, 0, in_mt, NULL), S_OK);
            CHECK_HR(IMFSinkWriter_BeginWriting(sw), S_OK);
            if (mode == 0) {
                /* Truncated IMFMediaBuffer (slot 3 Lock = NULL) */
                TruncBuf tbuf = { g_tbuf_vtbl, 1 };
                MockSample s = { { &g_ms_vtbl }, 1, (IMFMediaBuffer *)&tbuf, 64 };
                CHECK_HR(IMFSinkWriter_WriteSample(sw, 0, &s.iface), S_OK);
                CHECK(FAILED(IMFSinkWriter_Finalize(sw)));
            } else if (mode == 1) {
                /* Truncated IMF2DBuffer (slot 3 = NULL) + Lock returning unmapped pointer */
                void *unmapped = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
                BadPtrBuf bpb = { { &g_bpb_vtbl }, 1, (BYTE *)unmapped, 64 };
                MockSample s = { { &g_ms_vtbl }, 1, &bpb.iface, 64 };
                CHECK_HR(IMFSinkWriter_WriteSample(sw, 0, &s.iface), S_OK);
                CHECK(FAILED(IMFSinkWriter_Finalize(sw)));
                if (unmapped) VirtualFree(unmapped, 0, MEM_RELEASE);
            } else {
                /* Truncated IMFFinalizableMediaSink (slots 12/13 NULL) */
                CHECK_HR(IMFSinkWriter_Finalize(sw), E_INVALIDARG);
            }
            IMFSinkWriter_Release(sw);
        }
        if (ms.ss.cur_mt) IMFMediaType_Release(ms.ss.cur_mt);
        IMFMediaEventQueue_Shutdown(ms.eq);
        IMFMediaEventQueue_Release(ms.eq);
        IMFMediaType_Release(tgt_mt);
        IMFMediaType_Release(in_mt);
    }
}

int main(void)
{
    CHECK_HR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    CHECK(load_mf());
    if (!g_fails) {
        CHECK_HR(pMFStartup(MF_VERSION, MFSTARTUP_FULL), S_OK);
        test_mfengine_wic_overflow();
        test_stream_bytestream_and_boxvec();
        test_dmo_wrapper_fixes();
        test_dshow_base_connect_and_qc();
        test_mftransform_and_mfwriter();
        pMFShutdown();
    }
    CoUninitialize();
    if (g_fails) {
        printf("TEST_H23_S5_P0_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H23_S5_P0_1440 OK\n");
    return 0;
}
