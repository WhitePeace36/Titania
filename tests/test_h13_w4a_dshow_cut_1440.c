/*
 * Hunt-13 Wave 4A DirectShow Cutscenes & Capture Regression Test:
 *   - H13M-1  (P0): SplitOut::deliver_audio init p=NULL + GetPointer check + tt_mem_writable
 *   - H13M-2  (P0): Multi-stream DirectShow deadlock when one stream exits early
 *   - H13M-9  (P1): AudioRenderer::write_ds leaking IDirectSoundBuffer lock on guest sample fault
 *   - H13M-11 (P1): SplitOut::deliver_audio mid-stream audio rate/channel SwrContext recreation
 *   - H13M-17 (P2): BasicVideoImpl::GetCurrentImage guards + off-lock partial DIB; avicap32 WM_CAP_GRAB_FRAME
 *   - H13M-19 (P3): dshow_source tt_probe_com_slots + tt::AppCall on IAsyncReader & IPin
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <dshow.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE013040Au

DEFINE_GUID(T_CLSID_TtFFmpegSplitter,    0x7d1d4b62, 0x3c6e, 0x4f0a, 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01);
DEFINE_GUID(T_CLSID_DSoundRender,        0x79376820, 0x07d0, 0x11cf, 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67);
DEFINE_GUID(T_CLSID_VideoRenderer,       0x70e102b0, 0x5556, 0x11ce, 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEFINE_GUID(T_CLSID_VideoMixingRenderer9,0x51b4abf3, 0x748f, 0x4e3b, 0xa2, 0x76, 0xc8, 0x28, 0x33, 0x0e, 0x92, 0x6a);

static jmp_buf g_jmp;
static volatile LONG g_catch_armed = 0;
static volatile DWORD g_catch_tid = 0;
static volatile DWORD g_caught_code = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord &&
        GetCurrentThreadId() == g_catch_tid &&
        (ep->ExceptionRecord->ExceptionCode == TEST_EXC_CODE ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) &&
        InterlockedExchange(&g_catch_armed, 0)) {
        g_caught_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CATCH_EXC(stmt) ({ \
    volatile int caught_ = 1; \
    g_caught_code = 0; \
    g_catch_tid = GetCurrentThreadId(); \
    InterlockedExchange(&g_catch_armed, 1); \
    if (!setjmp(g_jmp)) { stmt; caught_ = 0; InterlockedExchange(&g_catch_armed, 0); } \
    caught_; \
})

/* ================================================================== Helpers: WAV / AVI / MP2 builders */

static void wr16(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static BYTE *make_wav(DWORD rate, WORD ch, WORD bits, DWORD frames, DWORD *out_len)
{
    DWORD align = (DWORD)ch * (bits / 8);
    DWORD data_sz = frames * align;
    DWORD total = 44 + data_sz;
    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return NULL;
    memcpy(b + 0, "RIFF", 4); wr32(b + 4, total - 8); memcpy(b + 8, "WAVE", 4);
    memcpy(b + 12, "fmt ", 4); wr32(b + 16, 16);
    wr16(b + 20, 1); wr16(b + 22, ch); wr32(b + 24, rate);
    wr32(b + 28, rate * align); wr16(b + 32, (WORD)align); wr16(b + 34, bits);
    memcpy(b + 36, "data", 4); wr32(b + 40, data_sz);
    *out_len = total;
    return b;
}

/* Build a minimal 2-stream uncompressed AVI:
 *   stream 0: 4x4 24-bit RGB video (48 bytes/frame), n_frames @ 30fps
 *   stream 1: 8000 Hz 8-bit mono PCM audio (16 bytes/chunk), n_frames chunks */
static BYTE *make_av_avi(DWORD n_frames, DWORD *out_len)
{
    const DWORD v_sz = 48;  /* 4x4x3 */
    const DWORD a_sz = 16;  /* 16 bytes @ 8000 Hz = 2 ms */
    /* strl0: 'strl'(4) + 'strh'(8+56) + 'strf'(8+40) = 116 */
    const DWORD strl0_body = 4 + (8 + 56) + (8 + 40);
    /* strl1: 'strl'(4) + 'strh'(8+56) + 'strf'(8+18) = 94 */
    const DWORD strl1_body = 4 + (8 + 56) + (8 + 18);
    /* hdrl: 'hdrl'(4) + 'avih'(8+56) + LIST(8+strl0) + LIST(8+strl1) */
    const DWORD hdrl_body = 4 + (8 + 56) + (8 + strl0_body) + (8 + strl1_body);
    /* movi: 'movi'(4) + n_frames * ((8+v_sz) + (8+a_sz)) */
    const DWORD movi_body = 4 + n_frames * ((8 + v_sz) + (8 + a_sz));
    const DWORD riff_body = 4 + (8 + hdrl_body) + (8 + movi_body);
    const DWORD total = 8 + riff_body;
    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return NULL;
    BYTE *p = b;

    memcpy(p, "RIFF", 4); wr32(p + 4, riff_body); memcpy(p + 8, "AVI ", 4); p += 12;

    memcpy(p, "LIST", 4); wr32(p + 4, hdrl_body); memcpy(p + 8, "hdrl", 4); p += 12;
    /* avih (56 bytes) */
    memcpy(p, "avih", 4); wr32(p + 4, 56); p += 8;
    wr32(p + 0, 33333);     /* dwMicroSecPerFrame */
    wr32(p + 16, n_frames); /* dwTotalFrames */
    wr32(p + 24, 2);        /* dwStreams */
    wr32(p + 28, v_sz);     /* dwSuggestedBufferSize */
    wr32(p + 32, 4);        /* dwWidth */
    wr32(p + 36, 4);        /* dwHeight */
    p += 56;

    /* strl 0 (video) */
    memcpy(p, "LIST", 4); wr32(p + 4, strl0_body); memcpy(p + 8, "strl", 4); p += 12;
    memcpy(p, "strh", 4); wr32(p + 4, 56); p += 8;
    memcpy(p + 0, "vids", 4);
    wr32(p + 20, 1);        /* dwScale */
    wr32(p + 24, 30);       /* dwRate */
    wr32(p + 32, n_frames); /* dwLength */
    wr32(p + 36, v_sz);     /* dwSuggestedBufferSize */
    p += 56;
    memcpy(p, "strf", 4); wr32(p + 4, 40); p += 8;
    wr32(p + 0, 40); wr32(p + 4, 4); wr32(p + 8, 4);
    wr16(p + 12, 1); wr16(p + 14, 24); wr32(p + 20, v_sz);
    p += 40;

    /* strl 1 (audio) */
    memcpy(p, "LIST", 4); wr32(p + 4, strl1_body); memcpy(p + 8, "strl", 4); p += 12;
    memcpy(p, "strh", 4); wr32(p + 4, 56); p += 8;
    memcpy(p + 0, "auds", 4);
    wr32(p + 20, 1);             /* dwScale */
    wr32(p + 24, 8000);          /* dwRate */
    wr32(p + 32, n_frames * a_sz); /* dwLength */
    wr32(p + 36, a_sz);          /* dwSuggestedBufferSize */
    wr32(p + 44, 1);             /* dwSampleSize */
    p += 56;
    memcpy(p, "strf", 4); wr32(p + 4, 18); p += 8;
    wr16(p + 0, 1); wr16(p + 2, 1); wr32(p + 4, 8000);
    wr32(p + 8, 8000); wr16(p + 12, 1); wr16(p + 14, 8); wr16(p + 16, 0);
    p += 18;

    /* movi */
    memcpy(p, "LIST", 4); wr32(p + 4, movi_body); memcpy(p + 8, "movi", 4); p += 12;
    for (DWORD i = 0; i < n_frames; i++) {
        memcpy(p, "00db", 4); wr32(p + 4, v_sz); p += 8;
        memset(p, (int)(i & 0xFF), v_sz); p += v_sz;
        memcpy(p, "01wb", 4); wr32(p + 4, a_sz); p += 8;
        memset(p, 0x80, a_sz); p += a_sz;
    }

    *out_len = total;
    return b;
}

/* Build a raw MPEG-1 Layer II stream that switches mid-stream (same 128 kbps so CBR duration matches):
 *   frames 0..11:  44100 Hz mono   (128 kbps -> 417 bytes/frame, 1152 samples each)
 *   frames 12..21: 32000 Hz stereo (128 kbps -> 576 bytes/frame, 1152 samples each) */
static BYTE *make_rate_change_mp2(DWORD *out_len)
{
    const DWORD n1 = 12, sz1 = 417;
    const DWORD n2 = 10, sz2 = 576;
    const DWORD total = n1 * sz1 + n2 * sz2;
    BYTE *b = (BYTE *)calloc(1, total);
    if (!b) return NULL;
    BYTE *p = b;
    for (DWORD i = 0; i < n1; i++) {
        p[0] = 0xFF; p[1] = 0xFD; p[2] = 0x80; p[3] = 0xC0;
        p += sz1;
    }
    for (DWORD i = 0; i < n2; i++) {
        p[0] = 0xFF; p[1] = 0xFD; p[2] = 0x88; p[3] = 0x00;
        p += sz2;
    }
    *out_len = total;
    return b;
}

/* ================================================================== Mock Source Pin (IPin + IAsyncReader) */

typedef struct {
    IPin pin;
    IAsyncReader reader;
    LONG ref;
    const BYTE *data;
    LONGLONG len;
    int bad_reader_mode; /* 0=normal, 1=bogus ptr, 2=null Length, 3=null SyncRead, 4=Length throws */
    IAsyncReader *custom_reader;
    IPin *peer;
} MockSrcPin;

#define MSP_FROM_READER(r) ((MockSrcPin *)((BYTE *)(r) - offsetof(MockSrcPin, reader)))

static HRESULT WINAPI msp_qi(IPin *s, REFIID iid, void **out)
{
    MockSrcPin *m = (MockSrcPin *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) {
        InterlockedIncrement(&m->ref); *out = &m->pin; return S_OK;
    }
    if (IsEqualIID(iid, &IID_IAsyncReader)) {
        if (m->bad_reader_mode == 1) { *out = (void *)(uintptr_t)0x1234; return S_OK; }
        if (m->custom_reader) {
            IUnknown_AddRef((IUnknown *)m->custom_reader);
            *out = m->custom_reader;
            return S_OK;
        }
        InterlockedIncrement(&m->ref); *out = &m->reader; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msp_addref(IPin *s) { return (ULONG)InterlockedIncrement(&((MockSrcPin *)s)->ref); }
static ULONG WINAPI msp_release(IPin *s) { return (ULONG)InterlockedDecrement(&((MockSrcPin *)s)->ref); }
static HRESULT WINAPI msp_connect(IPin *s, IPin *r, const AM_MEDIA_TYPE *m) { (void)s; (void)r; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI msp_recvconn(IPin *s, IPin *c, const AM_MEDIA_TYPE *m) { (void)s; (void)c; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI msp_disc(IPin *s) { ((MockSrcPin *)s)->peer = NULL; return S_OK; }
static HRESULT WINAPI msp_connto(IPin *s, IPin **p)
{
    MockSrcPin *m = (MockSrcPin *)s;
    if (!m->peer) { *p = NULL; return VFW_E_NOT_CONNECTED; }
    IPin_AddRef(m->peer); *p = m->peer; return S_OK;
}
static HRESULT WINAPI msp_connmt(IPin *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI msp_qinfo(IPin *s, PIN_INFO *i) { (void)s; memset(i, 0, sizeof *i); i->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI msp_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI msp_qid(IPin *s, LPWSTR *id) { (void)s; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msp_qacc(IPin *s, const AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI msp_enummt(IPin *s, IEnumMediaTypes **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msp_qic(IPin *s, IPin **p, ULONG *n) { (void)s; (void)p; *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI msp_eos(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI msp_bf(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI msp_ef(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI msp_ns(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }

static IPinVtbl g_msp_vtbl = {
    msp_qi, msp_addref, msp_release, msp_connect, msp_recvconn, msp_disc, msp_connto,
    msp_connmt, msp_qinfo, msp_qdir, msp_qid, msp_qacc, msp_enummt, msp_qic, msp_eos, msp_bf, msp_ef, msp_ns
};

static HRESULT WINAPI msr_qi(IAsyncReader *s, REFIID iid, void **out) { return msp_qi(&MSP_FROM_READER(s)->pin, iid, out); }
static ULONG WINAPI msr_addref(IAsyncReader *s) { return (ULONG)InterlockedIncrement(&MSP_FROM_READER(s)->ref); }
static ULONG WINAPI msr_release(IAsyncReader *s) { return (ULONG)InterlockedDecrement(&MSP_FROM_READER(s)->ref); }
static HRESULT WINAPI msr_reqalloc(IAsyncReader *s, IMemAllocator *p, ALLOCATOR_PROPERTIES *pr, IMemAllocator **a) { (void)s; (void)p; (void)pr; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI msr_req(IAsyncReader *s, IMediaSample *sm, DWORD_PTR u) { (void)s; (void)sm; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI msr_wait(IAsyncReader *s, DWORD t, IMediaSample **sm, DWORD_PTR *u) { (void)s; (void)t; (void)sm; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI msr_sra(IAsyncReader *s, IMediaSample *sm) { (void)s; (void)sm; return E_NOTIMPL; }
static HRESULT WINAPI msr_syncread(IAsyncReader *s, LONGLONG pos, LONG len, BYTE *buf)
{
    MockSrcPin *m = MSP_FROM_READER(s);
    if (pos < 0 || len < 0) return E_INVALIDARG;
    if (pos >= m->len) return S_FALSE;
    LONGLONG avail = m->len - pos;
    if ((LONGLONG)len > avail) {
        memcpy(buf, m->data + pos, (size_t)avail);
        return S_FALSE;
    }
    memcpy(buf, m->data + pos, (size_t)len);
    return S_OK;
}
static HRESULT WINAPI msr_length(IAsyncReader *s, LONGLONG *total, LONGLONG *avail)
{
    MockSrcPin *m = MSP_FROM_READER(s);
    if (m->bad_reader_mode == 4) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    if (total) *total = m->len;
    if (avail) *avail = m->len;
    return S_OK;
}
static HRESULT WINAPI msr_bf(IAsyncReader *s) { (void)s; return S_OK; }
static HRESULT WINAPI msr_ef(IAsyncReader *s) { (void)s; return S_OK; }

static IAsyncReaderVtbl g_msr_vtbl = {
    msr_qi, msr_addref, msr_release, msr_reqalloc, msr_req, msr_wait, msr_sra, msr_syncread, msr_length, msr_bf, msr_ef
};

static void init_mock_src(MockSrcPin *m, const BYTE *data, LONGLONG len)
{
    memset(m, 0, sizeof *m);
    m->pin.lpVtbl = &g_msp_vtbl;
    m->reader.lpVtbl = &g_msr_vtbl;
    m->ref = 1;
    m->data = data;
    m->len = len;
}

/* ================================================================== Mock Sample / Allocator / Sink Pin */

typedef struct {
    IMediaSample iface;
    LONG ref;
    BYTE *buf;
    LONG cap;
    LONG actual;
    int getptr_mode; /* 0=normal, 1=return E_FAIL without writing *p, 2=return S_OK with *p=NULL */
    LONG set_actual_calls;
} MockSample;

static HRESULT WINAPI msmp_qi(IMediaSample *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMediaSample)) {
        InterlockedIncrement(&((MockSample *)s)->ref); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msmp_addref(IMediaSample *s) { return (ULONG)InterlockedIncrement(&((MockSample *)s)->ref); }
static ULONG WINAPI msmp_release(IMediaSample *s) { return (ULONG)InterlockedDecrement(&((MockSample *)s)->ref); }
static HRESULT WINAPI msmp_getptr(IMediaSample *s, BYTE **pp)
{
    MockSample *m = (MockSample *)s;
    if (m->getptr_mode == 1) return E_FAIL; /* intentionally leave *pp untouched */
    if (m->getptr_mode == 2) { *pp = NULL; return S_OK; }
    *pp = m->buf;
    return S_OK;
}
static LONG WINAPI msmp_getsize(IMediaSample *s) { return ((MockSample *)s)->cap; }
static HRESULT WINAPI msmp_gettime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; (void)a; (void)b; return VFW_E_SAMPLE_TIME_NOT_SET; }
static HRESULT WINAPI msmp_settime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI msmp_issync(IMediaSample *s) { (void)s; return S_OK; }
static HRESULT WINAPI msmp_setsync(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI msmp_ispre(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI msmp_setpre(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static LONG WINAPI msmp_getactual(IMediaSample *s) { return ((MockSample *)s)->actual; }
static HRESULT WINAPI msmp_setactual(IMediaSample *s, LONG n)
{
    MockSample *m = (MockSample *)s;
    InterlockedIncrement(&m->set_actual_calls);
    m->actual = n;
    return S_OK;
}
static HRESULT WINAPI msmp_getmt(IMediaSample *s, AM_MEDIA_TYPE **mt) { (void)s; *mt = NULL; return S_FALSE; }
static HRESULT WINAPI msmp_setmt(IMediaSample *s, AM_MEDIA_TYPE *mt) { (void)s; (void)mt; return S_OK; }
static HRESULT WINAPI msmp_isdisc(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI msmp_setdisc(IMediaSample *s, BOOL v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI msmp_getmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI msmp_setmtime(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s; (void)a; (void)b; return S_OK; }

static IMediaSampleVtbl g_msmp_vtbl = {
    msmp_qi, msmp_addref, msmp_release, msmp_getptr, msmp_getsize, msmp_gettime, msmp_settime,
    msmp_issync, msmp_setsync, msmp_ispre, msmp_setpre, msmp_getactual, msmp_setactual,
    msmp_getmt, msmp_setmt, msmp_isdisc, msmp_setdisc, msmp_getmtime, msmp_setmtime
};

typedef struct {
    IMemAllocator iface;
    LONG ref;
    MockSample *sample;
    LONG getbuf_calls;
    LONG decommitted;
} MockAlloc;

static HRESULT WINAPI mal_qi(IMemAllocator *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMemAllocator)) {
        InterlockedIncrement(&((MockAlloc *)s)->ref); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mal_addref(IMemAllocator *s) { return (ULONG)InterlockedIncrement(&((MockAlloc *)s)->ref); }
static ULONG WINAPI mal_release(IMemAllocator *s) { return (ULONG)InterlockedDecrement(&((MockAlloc *)s)->ref); }
static HRESULT WINAPI mal_setprops(IMemAllocator *s, ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act)
{
    (void)s;
    if (act && req) *act = *req;
    return S_OK;
}
static HRESULT WINAPI mal_getprops(IMemAllocator *s, ALLOCATOR_PROPERTIES *p)
{
    MockAlloc *m = (MockAlloc *)s;
    if (p) { p->cBuffers = 2; p->cbBuffer = m->sample ? m->sample->cap : 4096; p->cbAlign = 1; p->cbPrefix = 0; }
    return S_OK;
}
static HRESULT WINAPI mal_commit(IMemAllocator *s) { InterlockedExchange(&((MockAlloc *)s)->decommitted, 0); return S_OK; }
static HRESULT WINAPI mal_decommit(IMemAllocator *s) { InterlockedExchange(&((MockAlloc *)s)->decommitted, 1); return S_OK; }
static HRESULT WINAPI mal_getbuf(IMemAllocator *s, IMediaSample **out, REFERENCE_TIME *a, REFERENCE_TIME *b, DWORD f)
{
    (void)a; (void)b; (void)f;
    MockAlloc *m = (MockAlloc *)s;
    if (InterlockedCompareExchange(&m->decommitted, 0, 0)) return VFW_E_NOT_COMMITTED;
    InterlockedIncrement(&m->getbuf_calls);
    IMediaSample_AddRef(&m->sample->iface);
    *out = &m->sample->iface;
    return S_OK;
}
static HRESULT WINAPI mal_relbuf(IMemAllocator *s, IMediaSample *sm) { (void)s; (void)sm; return S_OK; }

static IMemAllocatorVtbl g_mal_vtbl = {
    mal_qi, mal_addref, mal_release, mal_setprops, mal_getprops, mal_commit, mal_decommit, mal_getbuf, mal_relbuf
};

typedef struct {
    IPin pin;
    IMemInputPin mem;
    IPinVtbl pin_vtbl_copy;
    LONG ref;
    IPin *peer;
    MockAlloc *custom_alloc;
    HRESULT receive_hr;
    LONG recv_count;
    LONGLONG recv_bytes;
    LONG eos_count;
    LONG disc_calls;
    HANDLE ev_eos;
    HANDLE ev_first_recv;
    WORD block_align;
    DWORD sample_rate;
} MockSink;

#define MSINK_FROM_MEM(p) ((MockSink *)((BYTE *)(p) - offsetof(MockSink, mem)))

static HRESULT WINAPI msink_qi(IPin *s, REFIID iid, void **out)
{
    MockSink *m = (MockSink *)s;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) {
        InterlockedIncrement(&m->ref); *out = &m->pin; return S_OK;
    }
    if (IsEqualIID(iid, &IID_IMemInputPin)) {
        InterlockedIncrement(&m->ref); *out = &m->mem; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msink_addref(IPin *s) { return (ULONG)InterlockedIncrement(&((MockSink *)s)->ref); }
static ULONG WINAPI msink_release(IPin *s) { return (ULONG)InterlockedDecrement(&((MockSink *)s)->ref); }
static HRESULT WINAPI msink_connect(IPin *s, IPin *r, const AM_MEDIA_TYPE *m) { (void)s; (void)r; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI msink_recvconn(IPin *s, IPin *c, const AM_MEDIA_TYPE *mt)
{
    MockSink *m = (MockSink *)s;
    m->peer = c;
    if (mt && IsEqualGUID(&mt->formattype, &FORMAT_WaveFormatEx) && mt->pbFormat && mt->cbFormat >= 16) {
        const WAVEFORMATEX *wf = (const WAVEFORMATEX *)mt->pbFormat;
        m->block_align = wf->nBlockAlign;
        m->sample_rate = wf->nSamplesPerSec;
    }
    return S_OK;
}
static HRESULT WINAPI msink_disc(IPin *s)
{
    MockSink *m = (MockSink *)s;
    InterlockedIncrement(&m->disc_calls);
    m->peer = NULL;
    return S_OK;
}
static HRESULT WINAPI msink_connto(IPin *s, IPin **p)
{
    MockSink *m = (MockSink *)s;
    if (!m->peer) { *p = NULL; return VFW_E_NOT_CONNECTED; }
    IPin_AddRef(m->peer); *p = m->peer; return S_OK;
}
static HRESULT WINAPI msink_connmt(IPin *s, AM_MEDIA_TYPE *m) { (void)s; (void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI msink_qinfo(IPin *s, PIN_INFO *i) { (void)s; memset(i, 0, sizeof *i); i->dir = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI msink_qdir(IPin *s, PIN_DIRECTION *d) { (void)s; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI msink_qid(IPin *s, LPWSTR *id) { (void)s; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msink_qacc(IPin *s, const AM_MEDIA_TYPE *m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI msink_enummt(IPin *s, IEnumMediaTypes **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msink_qic(IPin *s, IPin **p, ULONG *n) { (void)s; (void)p; *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI msink_eos(IPin *s)
{
    MockSink *m = (MockSink *)s;
    InterlockedIncrement(&m->eos_count);
    if (m->ev_eos) SetEvent(m->ev_eos);
    return S_OK;
}
static HRESULT WINAPI msink_bf(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI msink_ef(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI msink_ns(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }

static IPinVtbl g_msink_pin_vtbl = {
    msink_qi, msink_addref, msink_release, msink_connect, msink_recvconn, msink_disc, msink_connto,
    msink_connmt, msink_qinfo, msink_qdir, msink_qid, msink_qacc, msink_enummt, msink_qic, msink_eos, msink_bf, msink_ef, msink_ns
};

static HRESULT WINAPI msmem_qi(IMemInputPin *s, REFIID iid, void **out) { return msink_qi(&MSINK_FROM_MEM(s)->pin, iid, out); }
static ULONG WINAPI msmem_addref(IMemInputPin *s) { return (ULONG)InterlockedIncrement(&MSINK_FROM_MEM(s)->ref); }
static ULONG WINAPI msmem_release(IMemInputPin *s) { return (ULONG)InterlockedDecrement(&MSINK_FROM_MEM(s)->ref); }
static HRESULT WINAPI msmem_getalloc(IMemInputPin *s, IMemAllocator **a)
{
    MockSink *m = MSINK_FROM_MEM(s);
    if (m->custom_alloc) {
        IMemAllocator_AddRef(&m->custom_alloc->iface);
        *a = &m->custom_alloc->iface;
        return S_OK;
    }
    *a = NULL;
    return VFW_E_NO_ALLOCATOR;
}
static HRESULT WINAPI msmem_notifyalloc(IMemInputPin *s, IMemAllocator *a, BOOL ro) { (void)s; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI msmem_getreq(IMemInputPin *s, ALLOCATOR_PROPERTIES *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT WINAPI msmem_receive(IMemInputPin *s, IMediaSample *smp)
{
    MockSink *m = MSINK_FROM_MEM(s);
    LONG len = IMediaSample_GetActualDataLength(smp);
    if (len > 0) InterlockedExchangeAdd64(&m->recv_bytes, len);
    if (InterlockedIncrement(&m->recv_count) == 1 && m->ev_first_recv) SetEvent(m->ev_first_recv);
    return m->receive_hr;
}
static HRESULT WINAPI msmem_recvmult(IMemInputPin *s, IMediaSample **smps, LONG n, LONG *done)
{
    LONG ok = 0;
    for (LONG i = 0; i < n; i++) {
        if (msmem_receive(s, smps[i]) != S_OK) break;
        ok++;
    }
    if (done) *done = ok;
    return ok == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI msmem_canblock(IMemInputPin *s) { (void)s; return S_FALSE; }

static IMemInputPinVtbl g_msink_mem_vtbl = {
    msmem_qi, msmem_addref, msmem_release, msmem_getalloc, msmem_notifyalloc, msmem_getreq, msmem_receive, msmem_recvmult, msmem_canblock
};

static void init_mock_sink(MockSink *m, MockAlloc *alloc, HRESULT recv_hr)
{
    memset(m, 0, sizeof *m);
    m->pin_vtbl_copy = g_msink_pin_vtbl;
    m->pin.lpVtbl = &m->pin_vtbl_copy;
    m->mem.lpVtbl = &g_msink_mem_vtbl;
    m->ref = 1;
    m->custom_alloc = alloc;
    m->receive_hr = recv_hr;
    m->ev_eos = CreateEventW(NULL, TRUE, FALSE, NULL);
    m->ev_first_recv = CreateEventW(NULL, TRUE, FALSE, NULL);
}

static void destroy_mock_sink(MockSink *m)
{
    if (m->ev_eos) CloseHandle(m->ev_eos);
    if (m->ev_first_recv) CloseHandle(m->ev_first_recv);
}

static IPin *find_pin(IBaseFilter *f, const WCHAR *id)
{
    IPin *p = NULL;
    if (SUCCEEDED(IBaseFilter_FindPin(f, id, &p))) return p;
    return NULL;
}

static HRESULT connect_splitter_source(IBaseFilter *splitter, MockSrcPin *src)
{
    IPin *in_pin = find_pin(splitter, L"Input");
    if (!in_pin) return E_FAIL;
    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Stream;
    mt.formattype = FORMAT_None;
    HRESULT hr = IPin_ReceiveConnection(in_pin, &src->pin, &mt);
    if (SUCCEEDED(hr)) src->peer = in_pin;
    IPin_Release(in_pin);
    return hr;
}

/* ================================================================== Test 1: H13M-1 (P0) */

static void test_h13m1_deliver_audio_getpointer(void)
{
    DWORD wav_len = 0;
    BYTE *wav = make_wav(44100, 1, 16, 4410, &wav_len); /* 100 ms */
    CHECK(wav != NULL, "H13M-1 alloc wav");
    if (!wav) return;

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "H13M-1 alloc ro_page");
    DWORD oldp = 0;
    VirtualProtect(ro_page, 65536, PAGE_READONLY, &oldp);

    for (int sub = 0; sub < 3; sub++) {
        IBaseFilter *spl = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
        CHECK(SUCCEEDED(hr) && spl, "H13M-1[%d] CoCreate Splitter: 0x%08lx", sub, (unsigned long)hr);
        if (!spl) continue;

        MockSrcPin src;
        init_mock_src(&src, wav, wav_len);
        hr = connect_splitter_source(spl, &src);
        CHECK(SUCCEEDED(hr), "H13M-1[%d] connect src: 0x%08lx", sub, (unsigned long)hr);

        MockSample smp;
        memset(&smp, 0, sizeof smp);
        smp.iface.lpVtbl = &g_msmp_vtbl;
        smp.ref = 1;
        smp.cap = 16384;
        if (sub == 0) { smp.getptr_mode = 1; smp.buf = NULL; }          /* GetPointer returns E_FAIL, *p untouched */
        else if (sub == 1) { smp.getptr_mode = 2; smp.buf = NULL; }     /* GetPointer returns S_OK, *p = NULL */
        else { smp.getptr_mode = 0; smp.buf = ro_page; }                /* GetPointer returns PAGE_READONLY */

        MockAlloc alloc;
        memset(&alloc, 0, sizeof alloc);
        alloc.iface.lpVtbl = &g_mal_vtbl;
        alloc.ref = 1;
        alloc.sample = &smp;

        MockSink sink;
        init_mock_sink(&sink, &alloc, S_OK);

        IPin *out = find_pin(spl, L"Audio");
        CHECK(out != NULL, "H13M-1[%d] find Audio pin", sub);
        if (out) {
            hr = IPin_Connect(out, &sink.pin, NULL);
            CHECK(SUCCEEDED(hr), "H13M-1[%d] connect Audio: 0x%08lx", sub, (unsigned long)hr);
            hr = IBaseFilter_Run(spl, 0);
            CHECK(SUCCEEDED(hr), "H13M-1[%d] Run: 0x%08lx", sub, (unsigned long)hr);

            /* Wait briefly for SplitOut::thread to call GetBuffer and bail cleanly */
            for (int i = 0; i < 100 && InterlockedCompareExchange(&alloc.getbuf_calls, 0, 0) == 0; i++)
                Sleep(5);
            Sleep(25);

            hr = IBaseFilter_Stop(spl);
            CHECK(SUCCEEDED(hr), "H13M-1[%d] Stop: 0x%08lx", sub, (unsigned long)hr);
            CHECK(alloc.getbuf_calls >= 1, "H13M-1[%d] GetBuffer called (%ld)", sub, (long)alloc.getbuf_calls);
            CHECK(smp.set_actual_calls == 0, "H13M-1[%d] SetActualDataLength not called (%ld)", sub, (long)smp.set_actual_calls);
            CHECK(sink.recv_count == 0, "H13M-1[%d] Receive not called (%ld)", sub, (long)sink.recv_count);
            CHECK(smp.ref == 1, "H13M-1[%d] sample refcount leaked (%ld)", sub, (long)smp.ref);
            IPin_Disconnect(out);
            IPin_Release(out);
        }
        destroy_mock_sink(&sink);
        IBaseFilter_Release(spl);
    }

    VirtualFree(ro_page, 0, MEM_RELEASE);
    free(wav);
}

/* ================================================================== Test 2: H13M-2 (P0) */

static void test_h13m2_multistream_deadlock(void)
{
    DWORD avi_len = 0;
    const DWORD N_FRAMES = 5000; /* > 4096 queue cap in Splitter::demux */
    BYTE *avi = make_av_avi(N_FRAMES, &avi_len);
    CHECK(avi != NULL, "H13M-2 alloc avi");
    if (!avi) return;

    IBaseFilter *spl = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
    CHECK(SUCCEEDED(hr) && spl, "H13M-2 CoCreate Splitter: 0x%08lx", (unsigned long)hr);
    if (!spl) { free(avi); return; }

    MockSrcPin src;
    init_mock_src(&src, avi, avi_len);
    hr = connect_splitter_source(spl, &src);
    CHECK(SUCCEEDED(hr), "H13M-2 connect src: 0x%08lx", (unsigned long)hr);

    IPin *vpin = find_pin(spl, L"Video");
    IPin *apin = find_pin(spl, L"Audio");
    CHECK(vpin && apin, "H13M-2 find Video & Audio pins");

    MockSink vsink, asink;
    init_mock_sink(&vsink, NULL, S_OK);
    init_mock_sink(&asink, NULL, S_FALSE); /* Audio stops immediately on sample 1 (res == 1) */

    if (vpin && apin) {
        CHECK(SUCCEEDED(IPin_Connect(vpin, &vsink.pin, NULL)), "H13M-2 connect Video");
        CHECK(SUCCEEDED(IPin_Connect(apin, &asink.pin, NULL)), "H13M-2 connect Audio");

        CHECK(SUCCEEDED(IBaseFilter_Run(spl, 0)), "H13M-2 Run");

        /* Without H13M-2 fix: demux deadlocks at total >= 4096 because Audio never sets eof_/clears q_.
         * With fix: all 5000 video frames + EOS complete in <200ms. */
        DWORD wr = WaitForSingleObject(vsink.ev_eos, 2000);
        CHECK(wr == WAIT_OBJECT_0, "H13M-2 Video EOS must not deadlock (wr=%lu, vframes=%ld, aframes=%ld)",
              (unsigned long)wr, (long)vsink.recv_count, (long)asink.recv_count);
        CHECK(vsink.recv_count == (LONG)N_FRAMES, "H13M-2 all %lu video frames delivered (got %ld)",
              (unsigned long)N_FRAMES, (long)vsink.recv_count);
        CHECK(asink.recv_count == 1, "H13M-2 audio stopped after first sample (got %ld)", (long)asink.recv_count);

        CHECK(SUCCEEDED(IBaseFilter_Stop(spl)), "H13M-2 Stop");

        /* Also test res == 2 (stop_ reached early) on multi-stream: seek stop = 0.5s (15 video frames, 4000 audio samples) */
        IMediaSeeking *ms = NULL;
        hr = IPin_QueryInterface(vpin, &IID_IMediaSeeking, (void **)&ms);
        CHECK(SUCCEEDED(hr) && ms, "H13M-2 QI IMediaSeeking");
        if (ms) {
            ResetEvent(vsink.ev_eos);
            ResetEvent(asink.ev_eos);
            vsink.recv_count = 0;
            asink.recv_count = 0;
            asink.receive_hr = S_OK;
            LONGLONG cur = 0, stp = 5000000LL; /* 0.5 s */
            hr = IMediaSeeking_SetPositions(ms, &cur, AM_SEEKING_AbsolutePositioning, &stp, AM_SEEKING_AbsolutePositioning);
            CHECK(SUCCEEDED(hr), "H13M-2 SetPositions stop=0.5s: 0x%08lx", (unsigned long)hr);
            CHECK(SUCCEEDED(IBaseFilter_Run(spl, 0)), "H13M-2 Run stop-pos");
            DWORD wr1 = WaitForSingleObject(vsink.ev_eos, 2000);
            DWORD wr2 = WaitForSingleObject(asink.ev_eos, 2000);
            CHECK(wr1 == WAIT_OBJECT_0 && wr2 == WAIT_OBJECT_0,
                  "H13M-2 stop-pos both EOS without deadlock (v=%lu a=%lu, vcnt=%ld acnt=%ld)",
                  (unsigned long)wr1, (unsigned long)wr2, (long)vsink.recv_count, (long)asink.recv_count);
            CHECK(SUCCEEDED(IBaseFilter_Stop(spl)), "H13M-2 Stop after stop-pos");
            IMediaSeeking_Release(ms);
        }

        IPin_Disconnect(vpin);
        IPin_Disconnect(apin);
    }
    if (vpin) IPin_Release(vpin);
    if (apin) IPin_Release(apin);
    destroy_mock_sink(&vsink);
    destroy_mock_sink(&asink);
    IBaseFilter_Release(spl);
    free(avi);
}

/* ================================================================== Test 3: H13M-11 (P1) */

static void test_h13m11_midstream_audio_rate_change(void)
{
    DWORD mp2_len = 0;
    BYTE *mp2 = make_rate_change_mp2(&mp2_len);
    CHECK(mp2 != NULL, "H13M-11 alloc mp2");
    if (!mp2) return;

    IBaseFilter *spl = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
    CHECK(SUCCEEDED(hr) && spl, "H13M-11 CoCreate Splitter: 0x%08lx", (unsigned long)hr);
    if (!spl) { free(mp2); return; }

    MockSrcPin src;
    init_mock_src(&src, mp2, mp2_len);
    hr = connect_splitter_source(spl, &src);
    CHECK(SUCCEEDED(hr), "H13M-11 connect mp2 src: 0x%08lx", (unsigned long)hr);

    IPin *apin = find_pin(spl, L"Audio");
    CHECK(apin != NULL, "H13M-11 find Audio pin");

    MockSink sink;
    init_mock_sink(&sink, NULL, S_OK);
    if (apin) {
        hr = IPin_Connect(apin, &sink.pin, NULL);
        CHECK(SUCCEEDED(hr), "H13M-11 connect Audio: 0x%08lx", (unsigned long)hr);
        CHECK(sink.block_align > 0, "H13M-11 block_align=%u", (unsigned)sink.block_align);

        CHECK(SUCCEEDED(IBaseFilter_Run(spl, 0)), "H13M-11 Run");
        DWORD wr = WaitForSingleObject(sink.ev_eos, 2000);
        CHECK(wr == WAIT_OBJECT_0, "H13M-11 Audio EOS (wr=%lu)", (unsigned long)wr);
        CHECK(SUCCEEDED(IBaseFilter_Stop(spl)), "H13M-11 Stop");

        LONGLONG out_samples = sink.block_align ? (sink.recv_bytes / sink.block_align) : 0;
        /* avformat_find_stream_info observes the 32000 Hz stereo tail so output pin negotiates 32000 Hz.
         * Frames 0..11 (44100 Hz mono -> 32000 Hz) = ~9683..10031 samples;
         * Frames 12..21 (32000 Hz stereo -> 32000 Hz, after swr_ recreate) = 11520 samples -> total ~21203.
         * Without H13M-11 fix, swr_ stays stuck at 44100->32000 and downsamples frames 12..21 again (<= 18390). */
        CHECK(sink.sample_rate == 32000, "H13M-11 negotiated rate=%lu (expected 32000)", (unsigned long)sink.sample_rate);
        CHECK(out_samples >= 20500 && out_samples <= 22000,
              "H13M-11 resampled mid-stream rate/ch change samples=%lld (expected ~21203)",
              (long long)out_samples);

        IPin_Disconnect(apin);
        IPin_Release(apin);
    }
    destroy_mock_sink(&sink);
    IBaseFilter_Release(spl);
    free(mp2);
}

/* ================================================================== Test 4: H13M-19 (P3) */

typedef struct {
    IAsyncReader iface;
    IAsyncReaderVtbl vtbl;
    LONG ref;
    int throw_on_addref;
    int null_rel_in_length;
    int fail_length;
    int throw_on_release;
} SparseReader;

static HRESULT WINAPI sr_qi(IAsyncReader *s, REFIID iid, void **out) { (void)s; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sr_addref(IAsyncReader *s)
{
    SparseReader *r = (SparseReader *)s;
    if (r->throw_on_addref && r->ref >= 2) {
        r->throw_on_addref = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedIncrement(&r->ref);
}
static ULONG WINAPI sr_release(IAsyncReader *s)
{
    SparseReader *r = (SparseReader *)s;
    if (r->throw_on_release) {
        r->throw_on_release = 0;
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedDecrement(&r->ref);
}
static HRESULT WINAPI sr_length_ok(IAsyncReader *s, LONGLONG *total, LONGLONG *avail)
{
    SparseReader *r = (SparseReader *)s;
    if (r->null_rel_in_length) {
        r->vtbl.Release = NULL;
        return E_FAIL;
    }
    if (r->fail_length) return E_FAIL;
    if (total) *total = 64;
    if (avail) *avail = 64;
    return S_OK;
}
static HRESULT WINAPI sr_syncread_fail(IAsyncReader *s, LONGLONG pos, LONG len, BYTE *buf)
{ (void)s; (void)pos; (void)len; (void)buf; return E_FAIL; }

static HRESULT WINAPI msink_disc_null_rel(IPin *s)
{
    MockSink *m = (MockSink *)s;
    InterlockedIncrement(&m->disc_calls);
    m->peer = NULL;
    m->pin_vtbl_copy.Release = NULL;
    return S_OK;
}

static void test_h13m19_dshow_source_com_probes(void)
{
    /* 4A-i: QI(IID_IAsyncReader) returns bogus unmapped pointer 0x1234 */
    {
        IBaseFilter *spl = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
        CHECK(SUCCEEDED(hr) && spl, "H13M-19a CoCreate");
        if (spl) {
            MockSrcPin src;
            init_mock_src(&src, NULL, 0);
            src.bad_reader_mode = 1;
            hr = connect_splitter_source(spl, &src);
            CHECK(FAILED(hr), "H13M-19a bogus IAsyncReader ptr rejected (hr=0x%08lx)", (unsigned long)hr);
            IBaseFilter_Release(spl);
        }
    }

    /* 4A-ii & iii: IAsyncReader with NULL Length (slot 8) or NULL SyncRead (slot 7) */
    for (int null_slot = 0; null_slot < 2; null_slot++) {
        IBaseFilter *spl = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
        if (!spl) continue;
        SparseReader sr;
        memset(&sr, 0, sizeof sr);
        sr.vtbl = g_msr_vtbl;
        sr.vtbl.QueryInterface = sr_qi;
        sr.vtbl.AddRef = sr_addref;
        sr.vtbl.Release = sr_release;
        if (null_slot == 0) sr.vtbl.Length = NULL;
        else sr.vtbl.SyncRead = NULL;
        sr.iface.lpVtbl = &sr.vtbl;
        sr.ref = 1;

        MockSrcPin src;
        init_mock_src(&src, NULL, 0);
        src.custom_reader = &sr.iface;
        hr = connect_splitter_source(spl, &src);
        CHECK(FAILED(hr), "H13M-19b[%d] null slot rejected (hr=0x%08lx)", null_slot, (unsigned long)hr);
        CHECK(sr.ref == 1, "H13M-19b[%d] reader released cleanly (ref=%ld)", null_slot, (long)sr.ref);
        IBaseFilter_Release(spl);
    }

    /* 4B: IAsyncReader::Length raises guest SEH exception -> AppCall + CallRefs unwinds cleanly */
    {
        IBaseFilter *spl = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
        if (spl) {
            MockSrcPin src;
            init_mock_src(&src, NULL, 0);
            src.bad_reader_mode = 4;
            int caught = CATCH_EXC(connect_splitter_source(spl, &src));
            CHECK(caught && g_caught_code == TEST_EXC_CODE,
                  "H13M-19c Length SEH caught via AppCall (caught=%d code=0x%08lx)", caught, (unsigned long)g_caught_code);
            CHECK(src.ref == 1, "H13M-19c reader ref released on unwind (ref=%ld)", (long)src.ref);
            IBaseFilter_Release(spl);
        }
    }

    /* 4C: Splitter::remove_outputs() with downstream IPin::Disconnect == NULL */
    {
        DWORD wav_len = 0;
        BYTE *wav = make_wav(44100, 1, 16, 441, &wav_len);
        IBaseFilter *spl = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
        if (wav && spl) {
            MockSrcPin src;
            init_mock_src(&src, wav, wav_len);
            CHECK(SUCCEEDED(connect_splitter_source(spl, &src)), "H13M-19d connect src");
            IPin *apin = find_pin(spl, L"Audio");
            IPin *ipin = find_pin(spl, L"Input");
            MockSink sink;
            init_mock_sink(&sink, NULL, S_OK);
            if (apin && ipin) {
                CHECK(SUCCEEDED(IPin_Connect(apin, &sink.pin, NULL)), "H13M-19d connect Audio");
                /* Corrupt downstream IPin::Disconnect (slot 5) before disconnecting Input pin */
                sink.pin_vtbl_copy.Disconnect = NULL;
                hr = IPin_Disconnect(ipin);
                CHECK(SUCCEEDED(hr), "H13M-19d remove_outputs survived NULL peer Disconnect (hr=0x%08lx)", (unsigned long)hr);
                CHECK(sink.ref == 1, "H13M-19d peer released cleanly (ref=%ld)", (long)sink.ref);
            }
            if (apin) IPin_Release(apin);
            if (ipin) IPin_Release(ipin);
            destroy_mock_sink(&sink);
            IBaseFilter_Release(spl);
        }
        free(wav);
    }

    /* 4D (R1 #1 / H85-DLK-05): Splitter::open stages off-lock and transfers on_connect's QI ref
     * only on success (no extra AddRef). When SyncRead fails, avformat_open_input fails cleanly
     * without retaining reader_, so CallRefs releases the QI ref and ~Splitter() does not over-release. */
    {
        IBaseFilter *spl = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
        if (spl) {
            SparseReader sr;
            memset(&sr, 0, sizeof sr);
            sr.vtbl = g_msr_vtbl;
            sr.vtbl.QueryInterface = sr_qi;
            sr.vtbl.AddRef = sr_addref;
            sr.vtbl.Release = sr_release;
            sr.vtbl.Length = sr_length_ok;
            sr.vtbl.SyncRead = sr_syncread_fail;
            sr.iface.lpVtbl = &sr.vtbl;
            sr.ref = 1;
            sr.throw_on_addref = 1;

            MockSrcPin src;
            init_mock_src(&src, NULL, 0);
            src.custom_reader = &sr.iface;
            HRESULT chr = S_OK;
            int caught = CATCH_EXC(chr = connect_splitter_source(spl, &src));
            CHECK(!caught && FAILED(chr),
                  "H13M-19e failed open transfers no extra AddRef (caught=%d hr=0x%08lx)", caught, (unsigned long)chr);
            CHECK(sr.ref == 1, "H13M-19e CallRefs released on_connect ref (ref=%ld)", (long)sr.ref);
            IBaseFilter_Release(spl);
            CHECK(sr.ref == 1, "H13M-19e ~Splitter must not over-release unretained reader_ (ref=%ld)", (long)sr.ref);
        }
    }

    /* 4E (R1 #2): CallRefs in SplitIn::on_connect uses com_release_safe (survives nulled Release & catches SEH) */
    {
        IBaseFilter *spl = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
        if (spl) {
            SparseReader sr;
            memset(&sr, 0, sizeof sr);
            sr.vtbl = g_msr_vtbl;
            sr.vtbl.QueryInterface = sr_qi;
            sr.vtbl.AddRef = sr_addref;
            sr.vtbl.Release = sr_release;
            sr.vtbl.Length = sr_length_ok;
            sr.vtbl.SyncRead = sr_syncread_fail;
            sr.iface.lpVtbl = &sr.vtbl;
            sr.ref = 1;
            sr.null_rel_in_length = 1;

            MockSrcPin src;
            init_mock_src(&src, NULL, 0);
            src.custom_reader = &sr.iface;
            hr = connect_splitter_source(spl, &src);
            CHECK(FAILED(hr), "H13M-19f CallRefs survived nulled IAsyncReader::Release (hr=0x%08lx)", (unsigned long)hr);

            /* Also test throwing Release() inside CallRefs destructor caught via com_release_safe AppCall */
            sr.vtbl.Release = sr_release;
            sr.null_rel_in_length = 0;
            sr.fail_length = 1;
            sr.throw_on_release = 1;
            int caught = CATCH_EXC(connect_splitter_source(spl, &src));
            CHECK(caught && g_caught_code == TEST_EXC_CODE,
                  "H13M-19f throwing IAsyncReader::Release caught via AppCall (caught=%d code=0x%08lx)",
                  caught, (unsigned long)g_caught_code);
            IBaseFilter_Release(spl);
        }
    }

    /* 4F (R1 #2): CallRefs in Splitter::remove_outputs uses com_release_safe (survives peer nulling Release in Disconnect) */
    {
        DWORD wav_len = 0;
        BYTE *wav = make_wav(44100, 1, 16, 441, &wav_len);
        IBaseFilter *spl = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&spl);
        if (wav && spl) {
            MockSrcPin src;
            init_mock_src(&src, wav, wav_len);
            CHECK(SUCCEEDED(connect_splitter_source(spl, &src)), "H13M-19g connect src");
            IPin *apin = find_pin(spl, L"Audio");
            IPin *ipin = find_pin(spl, L"Input");
            MockSink sink;
            init_mock_sink(&sink, NULL, S_OK);
            if (apin && ipin) {
                CHECK(SUCCEEDED(IPin_Connect(apin, &sink.pin, NULL)), "H13M-19g connect Audio");
                sink.pin_vtbl_copy.Disconnect = msink_disc_null_rel;
                hr = IPin_Disconnect(ipin);
                CHECK(SUCCEEDED(hr) && sink.disc_calls == 1,
                      "H13M-19g remove_outputs CallRefs survived nulled Release (hr=0x%08lx disc=%ld)",
                      (unsigned long)hr, (long)sink.disc_calls);
            }
            if (apin) IPin_Release(apin);
            if (ipin) IPin_Release(ipin);
            destroy_mock_sink(&sink);
            IBaseFilter_Release(spl);
        }
        free(wav);
    }
}

/* ================================================================== Test 5: H13M-9 (P1) */

typedef struct {
    IMemInputPin *mip;
    IMediaSample *smp;
    HRESULT hr;
} RecvArgs;

static DWORD WINAPI recv_thread_fn(void *arg)
{
    RecvArgs *a = (RecvArgs *)arg;
    a->hr = IMemInputPin_Receive(a->mip, a->smp);
    return 0;
}

static void test_h13m9_dsound_unlock_on_fault(void)
{
    IBaseFilter *ar = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ar);
    CHECK(SUCCEEDED(hr) && ar, "H13M-9 CoCreate DSoundRender: 0x%08lx", (unsigned long)hr);
    if (!ar) return;

    IEnumPins *ep = NULL;
    IPin *in_pin = NULL;
    if (SUCCEEDED(IBaseFilter_EnumPins(ar, &ep)) && ep) {
        ULONG got = 0;
        IEnumPins_Next(ep, 1, &in_pin, &got);
        IEnumPins_Release(ep);
    }
    CHECK(in_pin != NULL, "H13M-9 get input pin");
    if (!in_pin) { IBaseFilter_Release(ar); return; }

    MockSrcPin up;
    init_mock_src(&up, NULL, 0);
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof wf);
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 44100;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 176400;

    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Audio;
    mt.subtype = MEDIASUBTYPE_PCM;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 4;
    mt.formattype = FORMAT_WaveFormatEx;
    mt.cbFormat = sizeof wf;
    mt.pbFormat = (BYTE *)&wf;

    hr = IPin_ReceiveConnection(in_pin, &up.pin, &mt);
    CHECK(SUCCEEDED(hr), "H13M-9 ReceiveConnection: 0x%08lx", (unsigned long)hr);

    IMemInputPin *mip = NULL;
    hr = IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mip);
    CHECK(SUCCEEDED(hr) && mip, "H13M-9 QI IMemInputPin: 0x%08lx", (unsigned long)hr);

    if (mip) {
        CHECK(SUCCEEDED(IBaseFilter_Pause(ar)), "H13M-9 Pause");

        /* Faulting sample: PAGE_NOACCESS buffer -> raises AV inside AudioRenderer::write_ds */
        BYTE *bad_buf = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(bad_buf != NULL, "H13M-9 alloc PAGE_NOACCESS");
        MockSample bad_smp;
        memset(&bad_smp, 0, sizeof bad_smp);
        bad_smp.iface.lpVtbl = &g_msmp_vtbl;
        bad_smp.ref = 1;
        bad_smp.buf = bad_buf;
        bad_smp.cap = 4096;
        bad_smp.actual = 4096;

        int caught = CATCH_EXC(IMemInputPin_Receive(mip, &bad_smp.iface));
        CHECK(caught && g_caught_code == EXCEPTION_ACCESS_VIOLATION,
              "H13M-9 bad sample AV caught (caught=%d code=0x%08lx)", caught, (unsigned long)g_caught_code);

        /* Now deliver a valid >1s sample (220000 > 176400 bytes DS ring buffer) while still State_Paused.
         * If buf_ stayed locked from the fault (bug), buf_->Lock fails immediately and Receive returns in <5ms!
         * If fixed (buf_ unlocked / never locked on fault), write_ds fills 176400 bytes and blocks waiting for Run/Stop! */
        DWORD big_sz = 220000;
        BYTE *good_buf = (BYTE *)calloc(1, big_sz);
        MockSample good_smp;
        memset(&good_smp, 0, sizeof good_smp);
        good_smp.iface.lpVtbl = &g_msmp_vtbl;
        good_smp.ref = 1;
        good_smp.buf = good_buf;
        good_smp.cap = (LONG)big_sz;
        good_smp.actual = (LONG)big_sz;

        RecvArgs ra = { mip, &good_smp.iface, E_FAIL };
        HANDLE th = CreateThread(NULL, 0, recv_thread_fn, &ra, 0, NULL);
        CHECK(th != NULL, "H13M-9 spawn Receive thread");
        if (th) {
            DWORD wr = WaitForSingleObject(th, 150);
            CHECK(wr == WAIT_TIMEOUT,
                  "H13M-9 buf_ must accept valid audio after fault (wr=%lu; WAIT_OBJECT_0 means Lock failed/leaked)",
                  (unsigned long)wr);
            CHECK(SUCCEEDED(IBaseFilter_Stop(ar)), "H13M-9 Stop to unblock Receive");
            DWORD wr2 = WaitForSingleObject(th, 1500);
            CHECK(wr2 == WAIT_OBJECT_0, "H13M-9 Receive thread exited after Stop (wr2=%lu)", (unsigned long)wr2);
            CloseHandle(th);
        }
        free(good_buf);
        VirtualFree(bad_buf, 0, MEM_RELEASE);
        IMemInputPin_Release(mip);
    }

    IPin_Disconnect(in_pin);
    IPin_Release(in_pin);
    IBaseFilter_Release(ar);
}

/* ================================================================== Test 6: H13M-17 (P2) */

static void test_h13m17_getcurrentimage(void)
{
    /* 6A-i: VMR9 partial buffer GetCurrentImage + unwritable buffer + full DIB */
    {
        IBaseFilter *vmr = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr);
        CHECK(SUCCEEDED(hr) && vmr, "H13M-17a CoCreate VMR9: 0x%08lx", (unsigned long)hr);
        if (vmr) {
            IEnumPins *ep = NULL; IPin *in_pin = NULL;
            if (SUCCEEDED(IBaseFilter_EnumPins(vmr, &ep)) && ep) {
                ULONG got = 0; IEnumPins_Next(ep, 1, &in_pin, &got); IEnumPins_Release(ep);
            }
            IBasicVideo *bv = NULL;
            IMemInputPin *mip = NULL;
            if (in_pin) {
                IBaseFilter_QueryInterface(vmr, &IID_IBasicVideo, (void **)&bv);
                IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mip);
            }
            CHECK(in_pin && bv && mip, "H13M-17a VMR9 interfaces");
            if (in_pin && bv && mip) {
                MockSrcPin up;
                init_mock_src(&up, NULL, 0);
                VIDEOINFOHEADER vih;
                memset(&vih, 0, sizeof vih);
                vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                vih.bmiHeader.biWidth = 16;
                vih.bmiHeader.biHeight = 16; /* bottom-up */
                vih.bmiHeader.biPlanes = 1;
                vih.bmiHeader.biBitCount = 32;
                vih.bmiHeader.biSizeImage = 16 * 16 * 4;

                AM_MEDIA_TYPE mt;
                memset(&mt, 0, sizeof mt);
                mt.majortype = MEDIATYPE_Video;
                mt.subtype = MEDIASUBTYPE_RGB32;
                mt.bFixedSizeSamples = TRUE;
                mt.lSampleSize = 16 * 16 * 4;
                mt.formattype = FORMAT_VideoInfo;
                mt.cbFormat = sizeof vih;
                mt.pbFormat = (BYTE *)&vih;

                CHECK(SUCCEEDED(IPin_ReceiveConnection(in_pin, &up.pin, &mt)), "H13M-17a VMR9 connect");
                CHECK(SUCCEEDED(IBaseFilter_Run(vmr, 0)), "H13M-17a VMR9 Run");

                BYTE px[16 * 16 * 4];
                for (int y = 0; y < 16; y++)
                    for (int x = 0; x < 16; x++) {
                        int idx = (y * 16 + x) * 4;
                        px[idx + 0] = (BYTE)(y * 16 + x);
                        px[idx + 1] = (BYTE)y;
                        px[idx + 2] = (BYTE)x;
                        px[idx + 3] = 0xFF;
                    }
                MockSample smp;
                memset(&smp, 0, sizeof smp);
                smp.iface.lpVtbl = &g_msmp_vtbl;
                smp.ref = 1;
                smp.buf = px;
                smp.cap = sizeof px;
                smp.actual = sizeof px;
                CHECK(SUCCEEDED(IMemInputPin_Receive(mip, &smp.iface)), "H13M-17a VMR9 Receive");
                CHECK(SUCCEEDED(IBaseFilter_Pause(vmr)), "H13M-17a VMR9 Pause");

                /* Partial header + 32 bytes of bottom row */
                LONG sz = (LONG)(sizeof(BITMAPINFOHEADER) + 32);
                BYTE part[sizeof(BITMAPINFOHEADER) + 32];
                memset(part, 0xCC, sizeof part);
                hr = IBasicVideo_GetCurrentImage(bv, &sz, (LONG *)part);
                CHECK(hr == S_OK, "H13M-17a partial GetCurrentImage: 0x%08lx", (unsigned long)hr);
                BITMAPINFOHEADER got_bih;
                memcpy(&got_bih, part, sizeof got_bih);
                CHECK(got_bih.biWidth == 16 && got_bih.biHeight == 16 && got_bih.biBitCount == 32,
                      "H13M-17a partial BIH (%ldx%ld %ubpp)", (long)got_bih.biWidth, (long)got_bih.biHeight, (unsigned)got_bih.biBitCount);
                CHECK(memcmp(part + sizeof(BITMAPINFOHEADER), px, 32) == 0,
                      "H13M-17a partial bottom-row pixels match");

                /* Partial header only (20 bytes < sizeof(BITMAPINFOHEADER)) */
                sz = 20;
                BYTE tiny[20];
                memset(tiny, 0xCC, sizeof tiny);
                hr = IBasicVideo_GetCurrentImage(bv, &sz, (LONG *)tiny);
                CHECK(hr == S_OK && memcmp(tiny, &got_bih, 20) == 0,
                      "H13M-17a 20-byte partial GetCurrentImage: 0x%08lx", (unsigned long)hr);

                /* Unwritable destination buffer */
                BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
                sz = (LONG)(sizeof(BITMAPINFOHEADER) + 32);
                hr = IBasicVideo_GetCurrentImage(bv, &sz, (LONG *)ro);
                CHECK(hr == E_POINTER, "H13M-17a RO dest returns E_POINTER (0x%08lx)", (unsigned long)hr);
                VirtualFree(ro, 0, MEM_RELEASE);

                /* Full image */
                LONG full_sz = 0;
                hr = IBasicVideo_GetCurrentImage(bv, &full_sz, NULL);
                CHECK(hr == S_OK && full_sz == (LONG)(sizeof(BITMAPINFOHEADER) + sizeof px),
                      "H13M-17a full size query: hr=0x%08lx sz=%ld", (unsigned long)hr, (long)full_sz);
                BYTE *full = (BYTE *)calloc(1, (size_t)full_sz);
                hr = IBasicVideo_GetCurrentImage(bv, &full_sz, (LONG *)full);
                CHECK(hr == S_OK && memcmp(full + sizeof(BITMAPINFOHEADER), px, sizeof px) == 0,
                      "H13M-17a full DIB pixels match");
                free(full);

                IBaseFilter_Stop(vmr);
                IPin_Disconnect(in_pin);
            }
            if (mip) IMemInputPin_Release(mip);
            if (bv) IBasicVideo_Release(bv);
            if (in_pin) IPin_Release(in_pin);
            IBaseFilter_Release(vmr);
        }
    }

    /* 6A-ii: VideoRenderer (KIND_VR) GetCurrentImage bottom-up + top-down */
    {
        IBaseFilter *vr = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
        CHECK(SUCCEEDED(hr) && vr, "H13M-17b CoCreate VR: 0x%08lx", (unsigned long)hr);
        if (vr) {
            IEnumPins *ep = NULL; IPin *in_pin = NULL;
            if (SUCCEEDED(IBaseFilter_EnumPins(vr, &ep)) && ep) {
                ULONG got = 0; IEnumPins_Next(ep, 1, &in_pin, &got); IEnumPins_Release(ep);
            }
            IBasicVideo *bv = NULL;
            IMemInputPin *mip = NULL;
            if (in_pin) {
                IBaseFilter_QueryInterface(vr, &IID_IBasicVideo, (void **)&bv);
                IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mip);
            }
            if (in_pin && bv && mip) {
                MockSrcPin up;
                init_mock_src(&up, NULL, 0);
                VIDEOINFOHEADER vih;
                memset(&vih, 0, sizeof vih);
                vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                vih.bmiHeader.biWidth = 8;
                vih.bmiHeader.biHeight = 8;
                vih.bmiHeader.biPlanes = 1;
                vih.bmiHeader.biBitCount = 32;
                vih.bmiHeader.biSizeImage = 8 * 8 * 4;

                AM_MEDIA_TYPE mt;
                memset(&mt, 0, sizeof mt);
                mt.majortype = MEDIATYPE_Video;
                mt.subtype = MEDIASUBTYPE_RGB32;
                mt.bFixedSizeSamples = TRUE;
                mt.lSampleSize = 8 * 8 * 4;
                mt.formattype = FORMAT_VideoInfo;
                mt.cbFormat = sizeof vih;
                mt.pbFormat = (BYTE *)&vih;

                CHECK(SUCCEEDED(IPin_ReceiveConnection(in_pin, &up.pin, &mt)), "H13M-17b VR connect");
                CHECK(SUCCEEDED(IBaseFilter_Run(vr, 0)), "H13M-17b VR Run");

                BYTE px[8 * 8 * 4];
                for (int i = 0; i < (int)sizeof px; i++) px[i] = (BYTE)((i * 7 + 3) & 0xFF);
                MockSample smp;
                memset(&smp, 0, sizeof smp);
                smp.iface.lpVtbl = &g_msmp_vtbl;
                smp.ref = 1;
                smp.buf = px;
                smp.cap = sizeof px;
                smp.actual = sizeof px;
                CHECK(SUCCEEDED(IMemInputPin_Receive(mip, &smp.iface)), "H13M-17b VR Receive");
                CHECK(SUCCEEDED(IBaseFilter_Pause(vr)), "H13M-17b VR Pause");

                LONG sz = (LONG)(sizeof(BITMAPINFOHEADER) + sizeof px);
                BYTE out[sizeof(BITMAPINFOHEADER) + sizeof px];
                hr = IBasicVideo_GetCurrentImage(bv, &sz, (LONG *)out);
                CHECK(hr == S_OK && memcmp(out + sizeof(BITMAPINFOHEADER), px, sizeof px) == 0,
                      "H13M-17b VR GetCurrentImage roundtrip: hr=0x%08lx", (unsigned long)hr);

                IBaseFilter_Stop(vr);
                IPin_Disconnect(in_pin);
            }
            if (mip) IMemInputPin_Release(mip);
            if (bv) IBasicVideo_Release(bv);
            if (in_pin) IPin_Release(in_pin);
            IBaseFilter_Release(vr);
        }
    }
}

/* 6B: avicap32 WM_CAP_GRAB_FRAME (TryBuf/calloc + tt_code_callable + AppCall) */
typedef struct {
    BYTE *lpData;
    DWORD dwBufferLength;
    DWORD dwBytesUsed;
    DWORD dwTimeCaptured;
    DWORD_PTR dwUser;
    DWORD dwFlags;
    DWORD_PTR dwReserved[4];
} CAP_VIDEOHDR;

static volatile LONG g_cap_cb_calls = 0;
static volatile DWORD g_cap_cb_len = 0;
static volatile int g_cap_cb_zeroed = 0;

static LRESULT CALLBACK cap_frame_ok_cb(HWND hwnd, CAP_VIDEOHDR *vh)
{
    (void)hwnd;
    InterlockedIncrement(&g_cap_cb_calls);
    if (vh && vh->lpData && vh->dwBufferLength > 0) {
        g_cap_cb_len = vh->dwBufferLength;
        g_cap_cb_zeroed = (vh->lpData[0] == 0 && vh->lpData[vh->dwBufferLength - 1] == 0);
    }
    return TRUE;
}

static LRESULT CALLBACK cap_frame_throw_cb(HWND hwnd, CAP_VIDEOHDR *vh)
{
    (void)hwnd; (void)vh;
    RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return TRUE;
}

static void test_h13m17_avicap32_grab(void)
{
    HMODULE hm = LoadLibraryA("avicap32.dll");
    CHECK(hm != NULL, "H13M-17c LoadLibrary avicap32");
    if (!hm) return;

    typedef HWND (WINAPI *capCreateW_t)(LPCWSTR, DWORD, int, int, int, int, HWND, int);
    capCreateW_t pCreate = (capCreateW_t)GetProcAddress(hm, "capCreateCaptureWindowW");
    CHECK(pCreate != NULL, "H13M-17c GetProcAddress capCreateCaptureWindowW");
    if (!pCreate) { FreeLibrary(hm); return; }

    HWND hw = pCreate(L"CapTest", WS_POPUP, 0, 0, 64, 64, NULL, 0);
    CHECK(hw != NULL, "H13M-17c capCreateCaptureWindowW");
    if (!hw) { FreeLibrary(hm); return; }

    const UINT WM_CAP_SET_CALLBACK_FRAME = WM_USER + 5;
    const UINT WM_CAP_DRIVER_CONNECT     = WM_USER + 10;
    const UINT WM_CAP_DRIVER_DISCONNECT  = WM_USER + 11;
    const UINT WM_CAP_GRAB_FRAME         = WM_USER + 60;

    LRESULT conn = SendMessageW(hw, WM_CAP_DRIVER_CONNECT, 0, 0);
    CHECK(conn == TRUE, "H13M-17c WM_CAP_DRIVER_CONNECT(0) with test hook (res=%ld)", (long)conn);
    if (conn == TRUE) {
        /* Valid callback */
        g_cap_cb_calls = 0; g_cap_cb_len = 0; g_cap_cb_zeroed = 0;
        CHECK(SendMessageW(hw, WM_CAP_SET_CALLBACK_FRAME, 0, (LPARAM)cap_frame_ok_cb) == TRUE, "H13M-17c set ok cb");
        CHECK(SendMessageW(hw, WM_CAP_GRAB_FRAME, 0, 0) == TRUE, "H13M-17c grab ok");
        CHECK(g_cap_cb_calls == 1 && g_cap_cb_len > 0 && g_cap_cb_zeroed,
              "H13M-17c ok cb ran (calls=%ld len=%lu zeroed=%d)", (long)g_cap_cb_calls, (unsigned long)g_cap_cb_len, g_cap_cb_zeroed);

        /* Throwing callback -> AppCall + unwind frees frame buffer cleanly */
        CHECK(SendMessageW(hw, WM_CAP_SET_CALLBACK_FRAME, 0, (LPARAM)cap_frame_throw_cb) == TRUE, "H13M-17c set throw cb");
        int caught = CATCH_EXC(SendMessageW(hw, WM_CAP_GRAB_FRAME, 0, 0));
        CHECK(caught && g_caught_code == TEST_EXC_CODE,
              "H13M-17c throwing cb caught via AppCall (caught=%d code=0x%08lx)", caught, (unsigned long)g_caught_code);

        /* Non-executable stack data pointer -> tt_code_callable rejects cleanly */
        BYTE non_exec_data[64] = { 0xC3 };
        CHECK(SendMessageW(hw, WM_CAP_SET_CALLBACK_FRAME, 0, (LPARAM)non_exec_data) == TRUE, "H13M-17c set stack ptr cb");
        CHECK(SendMessageW(hw, WM_CAP_GRAB_FRAME, 0, 0) == FALSE, "H13M-17c non-exec stack cb rejected");

        /* Unmapped bogus pointer -> tt_code_callable rejects cleanly */
        CHECK(SendMessageW(hw, WM_CAP_SET_CALLBACK_FRAME, 0, (LPARAM)0x1234) == TRUE, "H13M-17c set bogus ptr cb");
        CHECK(SendMessageW(hw, WM_CAP_GRAB_FRAME, 0, 0) == FALSE, "H13M-17c unmapped cb rejected");

        SendMessageW(hw, WM_CAP_DRIVER_DISCONNECT, 0, 0);
    }

    DestroyWindow(hw);
    FreeLibrary(hm);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx: 0x%08lx", (unsigned long)hr);

    test_h13m1_deliver_audio_getpointer();
    test_h13m2_multistream_deadlock();
    test_h13m11_midstream_audio_rate_change();
    test_h13m19_dshow_source_com_probes();
    test_h13m9_dsound_unlock_on_fault();
    test_h13m17_getcurrentimage();
    test_h13m17_avicap32_grab();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        printf("TEST_H13_W4A_DSHOW_CUT_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H13_W4A_DSHOW_CUT_1440 OK (%d checks)\n", g_checks);
    return 0;
}
