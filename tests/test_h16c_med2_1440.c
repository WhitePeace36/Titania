/*
 * Hunt-16 P2A Media/DShow/WMVCore/DSoundFX/Quartz/MF-ASF Regression Tests:
 *   - SIB-H16STR-4: IndexerByteStream::Read unchecked read_n > n clamp
 *   - SIB-H15-14-MF-EXT-QUEUE: AsfStreamSink::shutdown() null-safe queue shutdown
 *   - H16C-3: dsound_fx DmoObject::ProcessInput & DmoPersistStream::Load SelfPin
 *   - H16C-9: Post-AppCall VirtualProtect(PAGE_READONLY) output writes (dsound_fx, mftransform, mfsource, wmvcore)
 *   - H16C-4: mftransform Transform::{ProcessMessage,ProcessOutput}, DmoTearOff::{ProcessInput,ProcessOutput},
 *             MftActivate::ActivateObject SelfPin
 *   - H16C-2: dshow_classes stack std::shared_ptr SEH unwind refcount leaks (WMP, AMMultiMediaStream, MediaStreamFilter)
 *   - SIB-H16SA-14: quartz FilterGraph UnwindLock spans (SetDefaultSyncSource, SetSyncSource, Render, RenderEx)
 *                   AppCall + vtable probe safety
 *   - SIB-H16SA-7: dshow_classes DmoWrapperFilter AppCall + vtable probe safety & vfw_mu_/acm_mu_ recursive locks
 *   - H16C-1: Functional verification of small-stack ByteStreamIStream::CopyTo, DmoState::run, wmp_probe_mp3_duration
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0161440u

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_code = 0;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == TEST_SEH_CODE || code == EXCEPTION_ACCESS_VIOLATION) {
        g_seh_code = code;
        InterlockedExchange(&g_seh_armed, 0);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define RUN_GUARDED(out_code, stmt) do { \
    g_seh_code = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    InterlockedExchange(&g_seh_armed, 1); \
    if (setjmp(g_seh_jmp) == 0) { \
        stmt; \
        InterlockedExchange(&g_seh_armed, 0); \
    } \
    (out_code) = g_seh_code; \
} while (0)

/* ---- Local GUIDs ---- */
static const GUID T_GUID_DSFX_ECHO = { 0xef3e932c, 0xd40b, 0x4f51, { 0x8c,0xcf,0x3f,0x98,0xf1,0xb2,0x9d,0x5d } };
static const GUID T_GUID_DSFX_I3DL2 = { 0xef985e71, 0xd5c7, 0x42d4, { 0xba,0x4d,0x2d,0x07,0x3e,0x2e,0x96,0xf4 } };
static const GUID T_CLSID_CResamplerMediaObject = { 0xf447b69e, 0x1884, 0x4a7e, { 0x80,0x55,0x34,0x6f,0x74,0xd6,0xed,0xb3 } };
static const GUID T_IID_IMediaObject = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97,0xc5,0xec,0x79,0x8e,0x59,0xbc,0xf4 } };
static const GUID T_IID_IMediaObjectInPlace = { 0x651b9ad0, 0x0fc7, 0x4aa9, { 0x95,0x38,0xd8,0x99,0x31,0x01,0x07,0x41 } };
static const GUID T_CLSID_CMSH264DecoderMFT = { 0x62ce7e72, 0x4c71, 0x4d20, { 0xb1,0x5d,0x45,0x28,0x31,0xa8,0x7d,0x9d } };
static const GUID T_CLSID_VideoProcessorMFT = { 0x88753b26, 0x5b24, 0x49bd, { 0xb2,0xe7,0x0c,0x44,0x5c,0x78,0xc9,0x82 } };
static const GUID T_CLSID_CMP3DecMediaObject = { 0xbbeea841, 0x0a63, 0x4f52, { 0xa7,0xab,0xa9,0xb3,0xa8,0x4e,0xd3,0x8a } };
static const GUID T_MFT_CATEGORY_AUDIO_EFFECT = { 0x11064c48, 0x3648, 0x4ed0, { 0x93,0x2e,0x05,0xce,0x8a,0xc8,0x11,0xb7 } };
static const GUID T_CLSID_WindowsMediaPlayer = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1,0x53,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
static const GUID T_CLSID_AMMultiMediaStream = { 0x49c47ce5, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_IID_IAMMultiMediaStream  = { 0xbebe595c, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_IID_IMediaStreamFilter   = { 0xbebe595e, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_IID_IAMMediaStream       = { 0xbebe595d, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_CLSID_MediaStreamFilter  = { 0x49c47ce0, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_CLSID_FilterGraph        = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_CLSID_DMOWrapperFilter   = { 0x94297043, 0xbd82, 0x4dfd, { 0xb0,0xde,0x81,0x77,0x73,0x9c,0x6d,0x20 } };
static const GUID T_IID_IDMOWrapperFilter    = { 0x52d6f586, 0x9f0f, 0x4824, { 0x8f,0xc8,0xe3,0x2c,0xa0,0x49,0x30,0xc2 } };
static const GUID T_IID_IWMPPlayer           = { 0x6c497d62, 0x8919, 0x413c, { 0x82,0xdb,0xe9,0x35,0xfb,0x3e,0xc5,0x84 } };
static const GUID T_IID_IWMPMedia            = { 0x94d55e95, 0x3fac, 0x11d3, { 0xb1,0x55,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
static const GUID T_IID_IOleInPlaceObject    = { 0x00000113, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_IOleInPlaceSite      = { 0x00000119, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_IPersistStreamInit   = { 0x7fd52380, 0x4e07, 0x101b, { 0xae,0x2d,0x08,0x00,0x2b,0x2e,0xc7,0x13 } };
static const GUID T_MEDIASUBTYPE_PCM         = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID T_MEDIATYPE_Audio          = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID T_FORMAT_WaveFormatEx      = { 0x05589f81, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };

/* ---- Minimal DMO / IMediaBuffer structs ---- */
typedef struct T_DMO_MT {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} T_DMO_MT;

typedef struct T_IMediaBuffer T_IMediaBuffer;
typedef struct T_IMediaBufferVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMediaBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaBuffer *);
    ULONG   (WINAPI *Release)(T_IMediaBuffer *);
    HRESULT (WINAPI *SetLength)(T_IMediaBuffer *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(T_IMediaBuffer *, DWORD *);
    HRESULT (WINAPI *GetBufferAndLength)(T_IMediaBuffer *, BYTE **, DWORD *);
} T_IMediaBufferVtbl;
struct T_IMediaBuffer { const T_IMediaBufferVtbl *lpVtbl; };

typedef struct T_DMO_OUT_BUF {
    T_IMediaBuffer *pBuffer;
    DWORD dwStatus;
    LONGLONG rtTimestamp;
    LONGLONG rtTimelength;
} T_DMO_OUT_BUF;

typedef struct T_IMediaObject T_IMediaObject;
typedef struct T_IMediaObjectVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMediaObject *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaObject *);
    ULONG   (WINAPI *Release)(T_IMediaObject *);
    HRESULT (WINAPI *GetStreamCount)(T_IMediaObject *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(T_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(T_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(T_IMediaObject *, DWORD, DWORD, T_DMO_MT *);
    HRESULT (WINAPI *GetOutputType)(T_IMediaObject *, DWORD, DWORD, T_DMO_MT *);
    HRESULT (WINAPI *SetInputType)(T_IMediaObject *, DWORD, const T_DMO_MT *, DWORD);
    HRESULT (WINAPI *SetOutputType)(T_IMediaObject *, DWORD, const T_DMO_MT *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(T_IMediaObject *, DWORD, T_DMO_MT *);
    HRESULT (WINAPI *GetOutputCurrentType)(T_IMediaObject *, DWORD, T_DMO_MT *);
    HRESULT (WINAPI *GetInputSizeInfo)(T_IMediaObject *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(T_IMediaObject *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(T_IMediaObject *, DWORD, LONGLONG *);
    HRESULT (WINAPI *SetInputMaxLatency)(T_IMediaObject *, DWORD, LONGLONG);
    HRESULT (WINAPI *Flush)(T_IMediaObject *);
    HRESULT (WINAPI *Discontinuity)(T_IMediaObject *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(T_IMediaObject *);
    HRESULT (WINAPI *FreeStreamingResources)(T_IMediaObject *);
    HRESULT (WINAPI *GetInputStatus)(T_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(T_IMediaObject *, DWORD, T_IMediaBuffer *, DWORD, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessOutput)(T_IMediaObject *, DWORD, DWORD, T_DMO_OUT_BUF *, DWORD *);
    HRESULT (WINAPI *Lock)(T_IMediaObject *, LONG);
} T_IMediaObjectVtbl;
struct T_IMediaObject { const T_IMediaObjectVtbl *lpVtbl; };

typedef struct T_IMediaObjectInPlace T_IMediaObjectInPlace;
typedef struct T_IMediaObjectInPlaceVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMediaObjectInPlace *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaObjectInPlace *);
    ULONG   (WINAPI *Release)(T_IMediaObjectInPlace *);
    HRESULT (WINAPI *Process)(T_IMediaObjectInPlace *, ULONG, BYTE *, LONGLONG, DWORD);
    HRESULT (WINAPI *Clone)(T_IMediaObjectInPlace *, T_IMediaObjectInPlace **);
    HRESULT (WINAPI *GetLatency)(T_IMediaObjectInPlace *, LONGLONG *);
} T_IMediaObjectInPlaceVtbl;
struct T_IMediaObjectInPlace { const T_IMediaObjectInPlaceVtbl *lpVtbl; };

/* ============================================================================
 * 1. SIB-H16STR-4: IndexerByteStream::Read unchecked read_n > n
 * ============================================================================ */
typedef struct MockBs {
    IMFByteStream iface;
    LONG refs;
    QWORD pos;
    QWORD len;
    const BYTE *data;
    ULONG bogus_add;
    void *protect_page;
} MockBs;

static HRESULT WINAPI mbs_QI(IMFByteStream *self, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFByteStream)) {
        InterlockedIncrement(&((MockBs *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mbs_AddRef(IMFByteStream *self) { return (ULONG)InterlockedIncrement(&((MockBs *)self)->refs); }
static ULONG WINAPI mbs_Release(IMFByteStream *self) { return (ULONG)InterlockedDecrement(&((MockBs *)self)->refs); }
static HRESULT WINAPI mbs_GetCaps(IMFByteStream *self, DWORD *caps) { (void)self; *caps = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE; return S_OK; }
static HRESULT WINAPI mbs_GetLen(IMFByteStream *self, QWORD *len) { *len = ((MockBs *)self)->len; return S_OK; }
static HRESULT WINAPI mbs_SetLen(IMFByteStream *self, QWORD len) { (void)self; (void)len; return E_NOTIMPL; }
static HRESULT WINAPI mbs_GetPos(IMFByteStream *self, QWORD *pos)
{
    MockBs *m = (MockBs *)self;
    *pos = m->pos;
    return S_OK;
}
static HRESULT WINAPI mbs_SetPos(IMFByteStream *self, QWORD pos) { ((MockBs *)self)->pos = pos; return S_OK; }
static HRESULT WINAPI mbs_IsEos(IMFByteStream *self, BOOL *eos) { MockBs *m = (MockBs *)self; *eos = m->pos >= m->len; return S_OK; }
static HRESULT WINAPI mbs_Read(IMFByteStream *self, BYTE *buf, ULONG n, ULONG *got)
{
    MockBs *m = (MockBs *)self;
    if (m->protect_page) {
        DWORD old = 0;
        VirtualProtect(m->protect_page, 4096, PAGE_READONLY, &old);
        m->protect_page = NULL;
    }
    ULONG avail = m->pos < m->len ? (ULONG)((m->len - m->pos) < n ? (m->len - m->pos) : n) : 0;
    if (avail && m->data) memcpy(buf, m->data + m->pos, avail);
    else if (avail) memset(buf, 0x5A, avail);
    m->pos += avail;
    *got = avail + m->bogus_add;
    return S_OK;
}
static HRESULT WINAPI mbs_BeginRead(IMFByteStream *s, BYTE *b, ULONG n, IMFAsyncCallback *c, IUnknown *st) { (void)s;(void)b;(void)n;(void)c;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_EndRead(IMFByteStream *s, IMFAsyncResult *r, ULONG *g) { (void)s;(void)r;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI mbs_Write(IMFByteStream *s, const BYTE *b, ULONG n, ULONG *w) { (void)s;(void)b;(void)n; *w = n; return S_OK; }
static HRESULT WINAPI mbs_BeginWrite(IMFByteStream *s, const BYTE *b, ULONG n, IMFAsyncCallback *c, IUnknown *st) { (void)s;(void)b;(void)n;(void)c;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_EndWrite(IMFByteStream *s, IMFAsyncResult *r, ULONG *w) { (void)s;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mbs_Seek(IMFByteStream *s, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *p) { (void)s;(void)o;(void)off;(void)f;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI mbs_Flush(IMFByteStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI mbs_Close(IMFByteStream *s) { (void)s; return S_OK; }

static IMFByteStreamVtbl g_mbs_vtbl = {
    mbs_QI, mbs_AddRef, mbs_Release, mbs_GetCaps, mbs_GetLen, mbs_SetLen,
    mbs_GetPos, mbs_SetPos, mbs_IsEos, mbs_Read, mbs_BeginRead, mbs_EndRead,
    mbs_Write, mbs_BeginWrite, mbs_EndWrite, mbs_Seek, mbs_Flush, mbs_Close
};

typedef HRESULT (WINAPI *pfn_MFCreateASFIndexerByteStream)(IMFByteStream *, QWORD, IMFByteStream **);
typedef HRESULT (WINAPI *pfn_MFCreateASFMediaSink)(IMFByteStream *, IMFMediaSink **);

static void test_sib_h16str_4_and_asf_sink(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL, "LoadLibrary(mf.dll)");
    if (!hmf) return;

    pfn_MFCreateASFIndexerByteStream fn_idx =
        (pfn_MFCreateASFIndexerByteStream)GetProcAddress(hmf, "MFCreateASFIndexerByteStream");
    CHECK(fn_idx != NULL, "MFCreateASFIndexerByteStream");
    if (fn_idx) {
        MockBs bs;
        memset(&bs, 0, sizeof(bs));
        bs.iface.lpVtbl = &g_mbs_vtbl;
        bs.refs = 1;
        bs.len = 65536;
        bs.bogus_add = 4096;

        IMFByteStream *idx_bs = NULL;
        HRESULT hr = fn_idx(&bs.iface, 128, &idx_bs);
        CHECK(hr == S_OK && idx_bs != NULL, "MFCreateASFIndexerByteStream hr=0x%lx", (unsigned long)hr);
        if (idx_bs) {
            BYTE buf[16];
            ULONG got = 0;
            hr = IMFByteStream_Read(idx_bs, buf, 16, &got);
            QWORD pos = 0;
            IMFByteStream_GetCurrentPosition(idx_bs, &pos);
            CHECK(hr == S_OK, "IndexerByteStream::Read hr=0x%lx", (unsigned long)hr);
            CHECK(got == 16, "SIB-H16STR-4: Read returned got=%lu (expected clamped 16)", (unsigned long)got);
            CHECK(pos == 16, "SIB-H16STR-4: pos=%llu (expected clamped 16)", (unsigned long long)pos);
            IMFByteStream_Release(idx_bs);
        }
        CHECK(bs.refs == 1, "MockBs refcount=%ld", (long)bs.refs);
    }

    pfn_MFCreateASFMediaSink fn_sink =
        (pfn_MFCreateASFMediaSink)GetProcAddress(hmf, "MFCreateASFMediaSink");
    CHECK(fn_sink != NULL, "MFCreateASFMediaSink");
    if (fn_sink) {
        MockBs bs;
        memset(&bs, 0, sizeof(bs));
        bs.iface.lpVtbl = &g_mbs_vtbl;
        bs.refs = 1;
        bs.len = 0;
        IMFMediaSink *sink = NULL;
        HRESULT hr = fn_sink(&bs.iface, &sink);
        CHECK(hr == S_OK && sink != NULL, "MFCreateASFMediaSink hr=0x%lx", (unsigned long)hr);
        if (sink) {
            IMFMediaType *mt = NULL;
            if (MFCreateMediaType(&mt) == S_OK && mt) {
                IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
                IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
                IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
                IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
                IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
                IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
                IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);
                IMFStreamSink *ss = NULL;
                if (IMFMediaSink_AddStreamSink(sink, 1, mt, &ss) == S_OK && ss)
                    IMFStreamSink_Release(ss);
                IMFMediaType_Release(mt);
            }
            hr = IMFMediaSink_Shutdown(sink);
            CHECK(hr == S_OK, "SIB-H15-14: AsfSink::Shutdown hr=0x%lx", (unsigned long)hr);
            IMFMediaSink_Release(sink);
        }
    }
}

/* ============================================================================
 * 2. H16C-3 & H16C-9 & H16C-1: dsound_fx SelfPin, post-CB poke, DmoState::run
 * ============================================================================ */
typedef struct MockMediaBuf {
    T_IMediaBuffer iface;
    LONG refs;
    BYTE data[1024];
    DWORD len;
    DWORD max_len;
    IUnknown *release_target;
    ULONG release_ret;
    int release_done;
    DWORD protect_mode;
    void *protect_page;
} MockMediaBuf;

static HRESULT WINAPI mmb_QI(T_IMediaBuffer *s, REFIID iid, void **out) { (void)iid; InterlockedIncrement(&((MockMediaBuf *)s)->refs); *out = s; return S_OK; }
static ULONG WINAPI mmb_AddRef(T_IMediaBuffer *s) { return (ULONG)InterlockedIncrement(&((MockMediaBuf *)s)->refs); }
static ULONG WINAPI mmb_Release(T_IMediaBuffer *s) { return (ULONG)InterlockedDecrement(&((MockMediaBuf *)s)->refs); }
static HRESULT WINAPI mmb_SetLen(T_IMediaBuffer *s, DWORD l) { ((MockMediaBuf *)s)->len = l; return S_OK; }
static HRESULT WINAPI mmb_GetMaxLen(T_IMediaBuffer *s, DWORD *m)
{
    MockMediaBuf *b = (MockMediaBuf *)s;
    if (b->release_target && !b->release_done) {
        b->release_done = 1;
        b->release_ret = IUnknown_Release(b->release_target);
    }
    if (b->protect_page) {
        DWORD old = 0;
        VirtualProtect(b->protect_page, 4096, b->protect_mode ? b->protect_mode : PAGE_READONLY, &old);
        b->protect_page = NULL;
    }
    *m = b->max_len;
    return S_OK;
}
static HRESULT WINAPI mmb_GetBufLen(T_IMediaBuffer *s, BYTE **p, DWORD *l)
{
    MockMediaBuf *b = (MockMediaBuf *)s;
    if (b->release_target && !b->release_done) {
        b->release_done = 1;
        b->release_ret = IUnknown_Release(b->release_target);
    }
    if (p) *p = b->data;
    if (l) *l = b->len;
    return S_OK;
}
static const T_IMediaBufferVtbl g_mmb_vtbl = { mmb_QI, mmb_AddRef, mmb_Release, mmb_SetLen, mmb_GetMaxLen, mmb_GetBufLen };

typedef struct MockPersistStm {
    IStream iface;
    LONG refs;
    IUnknown *release_target;
    ULONG release_ret;
    int release_done;
} MockPersistStm;

static HRESULT WINAPI mps_QI(IStream *s, REFIID i, void **o) { (void)i; InterlockedIncrement(&((MockPersistStm *)s)->refs); *o = s; return S_OK; }
static ULONG WINAPI mps_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((MockPersistStm *)s)->refs); }
static ULONG WINAPI mps_Release(IStream *s) { return (ULONG)InterlockedDecrement(&((MockPersistStm *)s)->refs); }
static HRESULT WINAPI mps_Read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockPersistStm *m = (MockPersistStm *)s;
    if (m->release_target && !m->release_done) {
        m->release_done = 1;
        m->release_ret = IUnknown_Release(m->release_target);
    }
    /* Valid DSFXEcho params: fWetDryMix=50, fFeedback=50, fLeftDelay=500, fRightDelay=500, lPanDelay=0 */
    float vals[5] = { 50.0f, 50.0f, 500.0f, 500.0f, 0.0f };
    LONG pan = 0;
    memcpy(&vals[4], &pan, 4);
    ULONG n = cb < sizeof(vals) ? cb : (ULONG)sizeof(vals);
    memcpy(pv, vals, n);
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT WINAPI mps_Write(IStream *s, const void *pv, ULONG cb, ULONG *pw) { (void)s;(void)pv;(void)cb;(void)pw; return E_NOTIMPL; }
static IStreamVtbl g_mps_vtbl = { mps_QI, mps_AddRef, mps_Release, mps_Read, mps_Write, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };

static void make_pcm_dmo_mt(T_DMO_MT *mt, WAVEFORMATEX *wfx)
{
    memset(wfx, 0, sizeof(*wfx));
    wfx->wFormatTag = 1;
    wfx->nChannels = 2;
    wfx->nSamplesPerSec = 44100;
    wfx->wBitsPerSample = 16;
    wfx->nBlockAlign = 4;
    wfx->nAvgBytesPerSec = 176400;
    memset(mt, 0, sizeof(*mt));
    mt->majortype = T_MEDIATYPE_Audio;
    mt->subtype = T_MEDIASUBTYPE_PCM;
    mt->bFixedSizeSamples = TRUE;
    mt->lSampleSize = 4;
    mt->formattype = T_FORMAT_WaveFormatEx;
    mt->cbFormat = sizeof(*wfx);
    mt->pbFormat = (BYTE *)wfx;
}

typedef struct MockAggOuter {
    IUnknown iface;
    LONG refs;
    LONG addref_calls;
} MockAggOuter;
static HRESULT WINAPI mao_QI(IUnknown *s, REFIID i, void **o) { (void)s;(void)i;*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI mao_AddRef(IUnknown *s)
{
    MockAggOuter *m = (MockAggOuter *)s;
    InterlockedIncrement(&m->addref_calls);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mao_Release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockAggOuter *)s)->refs); }
static IUnknownVtbl g_mao_vtbl = { mao_QI, mao_AddRef, mao_Release };

static void test_h16c3_i3dl2_agg_selfpin(void)
{
    MockAggOuter outer = { { &g_mao_vtbl }, 1, 0 };
    IUnknown *inner = NULL;
    HRESULT hr = CoCreateInstance(&T_GUID_DSFX_I3DL2, &outer.iface, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&inner);
    CHECK(hr == S_OK && inner != NULL, "Aggregated CoCreateInstance DSFX_I3DL2 hr=0x%lx", (unsigned long)hr);
    if (!inner) return;
    T_IMediaObject *mo = NULL;
    hr = IUnknown_QueryInterface(inner, &T_IID_IMediaObject, (void **)&mo);
    CHECK(hr == S_OK && mo != NULL, "Aggregated I3DL2 QI IMediaObject hr=0x%lx", (unsigned long)hr);
    if (mo) {
        WAVEFORMATEX wfx;
        T_DMO_MT mt;
        make_pcm_dmo_mt(&mt, &wfx);
        mo->lpVtbl->SetInputType(mo, 0, &mt, 0);
        mo->lpVtbl->SetOutputType(mo, 0, &mt, 0);
        LONG ar_before = outer.addref_calls;
        MockMediaBuf inb;
        memset(&inb, 0, sizeof(inb));
        inb.iface.lpVtbl = &g_mmb_vtbl;
        inb.refs = 1;
        inb.len = 64;
        inb.max_len = 64;
        inb.release_target = inner;
        inb.release_ret = 999;
        hr = mo->lpVtbl->ProcessInput(mo, 0, &inb.iface, 0, 0, 0);
        CHECK(hr == S_OK, "Aggregated I3DL2 ProcessInput hr=0x%lx", (unsigned long)hr);
        CHECK(inb.release_done == 1 && inb.release_ret >= 1,
              "R1 #1 I3DL2Obj inner SelfPin: release_ret=%lu (expected >=1)", (unsigned long)inb.release_ret);
        CHECK(outer.addref_calls == ar_before,
              "R1 #1 I3DL2Obj ProcessInput must pin inner_unknown, not outer (addref_calls %ld -> %ld)",
              (long)ar_before, (long)outer.addref_calls);
        /* inner already released by callback + ProcessInput unpin */
    } else {
        IUnknown_Release(inner);
    }
}

static void test_h16c3_h16c9_dsound_fx(void)
{
    test_h16c3_i3dl2_agg_selfpin();
    /* H16C-3a: DmoObject::ProcessInput SelfPin */
    T_IMediaObject *mo = NULL;
    HRESULT hr = CoCreateInstance(&T_GUID_DSFX_ECHO, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaObject, (void **)&mo);
    CHECK(hr == S_OK && mo != NULL, "CoCreateInstance DSFX_ECHO hr=0x%lx", (unsigned long)hr);
    if (mo) {
        WAVEFORMATEX wfx;
        T_DMO_MT mt;
        make_pcm_dmo_mt(&mt, &wfx);
        CHECK(mo->lpVtbl->SetInputType(mo, 0, &mt, 0) == S_OK, "DSFX SetInputType");
        CHECK(mo->lpVtbl->SetOutputType(mo, 0, &mt, 0) == S_OK, "DSFX SetOutputType");

        MockMediaBuf inb;
        memset(&inb, 0, sizeof(inb));
        inb.iface.lpVtbl = &g_mmb_vtbl;
        inb.refs = 1;
        inb.len = 64;
        inb.max_len = 64;
        inb.release_target = (IUnknown *)mo;
        inb.release_ret = 999;

        hr = mo->lpVtbl->ProcessInput(mo, 0, &inb.iface, 0, 0, 0);
        CHECK(hr == S_OK, "DSFX ProcessInput hr=0x%lx", (unsigned long)hr);
        CHECK(inb.release_done == 1 && inb.release_ret >= 1,
              "H16C-3 DmoObject::ProcessInput SelfPin: release_ret=%lu (expected >=1)", (unsigned long)inb.release_ret);
        /* mo was already released by callback + ProcessInput unpin */
    }

    /* H16C-3b: DmoPersistStream::Load SelfPin */
    IPersistStream *ps = NULL;
    hr = CoCreateInstance(&T_GUID_DSFX_ECHO, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ps);
    CHECK(hr == S_OK && ps != NULL, "CoCreateInstance DSFX IPersistStream hr=0x%lx", (unsigned long)hr);
    if (ps) {
        MockPersistStm stm;
        memset(&stm, 0, sizeof(stm));
        stm.iface.lpVtbl = &g_mps_vtbl;
        stm.refs = 1;
        stm.release_target = (IUnknown *)ps;
        stm.release_ret = 999;
        hr = IPersistStream_Load(ps, &stm.iface);
        CHECK(hr == S_OK, "DSFX IPersistStream::Load hr=0x%lx", (unsigned long)hr);
        CHECK(stm.release_done == 1 && stm.release_ret >= 1,
              "H16C-3 DmoPersistStream::Load SelfPin: release_ret=%lu (expected >=1)", (unsigned long)stm.release_ret);
    }

    /* H16C-9 + H16C-1: DmoObject::ProcessOutput post-AppCall PAGE_READONLY bufs[0].dwStatus + DmoState::run */
    mo = NULL;
    hr = CoCreateInstance(&T_GUID_DSFX_ECHO, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaObject, (void **)&mo);
    if (hr == S_OK && mo) {
        WAVEFORMATEX wfx;
        T_DMO_MT mt;
        make_pcm_dmo_mt(&mt, &wfx);
        mo->lpVtbl->SetInputType(mo, 0, &mt, 0);
        mo->lpVtbl->SetOutputType(mo, 0, &mt, 0);

        /* H16C-1 functional check on DmoState::run (> 64 frames = 512 frames = 2048 bytes) */
        T_IMediaObjectInPlace *mip = NULL;
        if (mo->lpVtbl->QueryInterface(mo, &T_IID_IMediaObjectInPlace, (void **)&mip) == S_OK && mip) {
            BYTE pcm[2048];
            for (size_t i = 0; i < sizeof(pcm); i++) pcm[i] = (BYTE)(i & 0x7F);
            hr = mip->lpVtbl->Process(mip, sizeof(pcm), pcm, 0, 0);
            CHECK(hr == S_OK, "H16C-1 DmoInPlace::Process hr=0x%lx", (unsigned long)hr);
            mip->lpVtbl->Release(mip);
        }

        MockMediaBuf inb;
        memset(&inb, 0, sizeof(inb));
        inb.iface.lpVtbl = &g_mmb_vtbl;
        inb.refs = 1;
        inb.len = 256;
        inb.max_len = 256;
        mo->lpVtbl->ProcessInput(mo, 0, &inb.iface, 0, 0, 0);

        T_DMO_OUT_BUF *bufs = (T_DMO_OUT_BUF *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(bufs != NULL, "VirtualAlloc bufs");
        if (bufs) {
            MockMediaBuf outb;
            memset(&outb, 0, sizeof(outb));
            outb.iface.lpVtbl = &g_mmb_vtbl;
            outb.refs = 1;
            outb.len = 0;
            outb.max_len = 16; /* smaller than 256 -> incomplete = true */
            outb.protect_page = bufs;
            bufs[0].pBuffer = &outb.iface;
            DWORD status = 0, seh = 0;
            RUN_GUARDED(seh, { hr = mo->lpVtbl->ProcessOutput(mo, 0, 1, bufs, &status); });
            CHECK(seh == 0 && hr == E_POINTER, "H16C-9 DSFX ProcessOutput post-CB poke: seh=0x%lx hr=0x%lx",
                  (unsigned long)seh, (unsigned long)hr);
            DWORD old = 0;
            VirtualProtect(bufs, 4096, PAGE_READWRITE, &old);
            VirtualFree(bufs, 0, MEM_RELEASE);
        }
        mo->lpVtbl->Release(mo);
    }
}

/* ============================================================================
 * 3. H16C-4 & H16C-9: mftransform SelfPin & post-AppCall pokes
 * ============================================================================ */
typedef struct MockPinUnk {
    IUnknown iface;
    LONG refs;
    IUnknown *release_target;
    ULONG release_ret;
    int release_done;
} MockPinUnk;

static HRESULT WINAPI mpu_QI(IUnknown *s, REFIID i, void **o)
{
    (void)i;
    MockPinUnk *m = (MockPinUnk *)s;
    if (m->release_target && !m->release_done) {
        m->release_done = 1;
        m->release_ret = IUnknown_Release(m->release_target);
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mpu_AddRef(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockPinUnk *)s)->refs); }
static ULONG WINAPI mpu_Release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockPinUnk *)s)->refs); }
static IUnknownVtbl g_mpu_vtbl = { mpu_QI, mpu_AddRef, mpu_Release };

/* Minimal IMFSample mock that releases target MFT in GetBufferByIndex (slot 36) */
typedef struct MockMftSample {
    IMFSample iface;
    LONG refs;
    IUnknown *release_target;
    ULONG release_ret;
    int release_done;
    void *protect_page;
} MockMftSample;

static HRESULT WINAPI mms_QI(IMFSample *s, REFIID i, void **o) { (void)i; InterlockedIncrement(&((MockMftSample *)s)->refs); *o = s; return S_OK; }
static ULONG WINAPI mms_AddRef(IMFSample *s) { return (ULONG)InterlockedIncrement(&((MockMftSample *)s)->refs); }
static ULONG WINAPI mms_Release(IMFSample *s) { return (ULONG)InterlockedDecrement(&((MockMftSample *)s)->refs); }
static HRESULT WINAPI mms_Stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI mms_GetBufByIdx(IMFSample *s, DWORD idx, IMFMediaBuffer **out)
{
    (void)idx;
    MockMftSample *m = (MockMftSample *)s;
    if (m->release_target && !m->release_done) {
        m->release_done = 1;
        m->release_ret = IUnknown_Release(m->release_target);
    }
    if (m->protect_page) {
        DWORD old = 0;
        VirtualProtect(m->protect_page, 4096, PAGE_READONLY, &old);
        m->protect_page = NULL;
    }
    *out = NULL;
    return E_FAIL;
}
static void *g_mms_vtbl[44];

static void init_mms_vtbl(void)
{
    for (int i = 0; i < 44; i++) g_mms_vtbl[i] = (void *)mms_Stub;
    g_mms_vtbl[0] = (void *)mms_QI;
    g_mms_vtbl[1] = (void *)mms_AddRef;
    g_mms_vtbl[2] = (void *)mms_Release;
    /* IMFAttributes: 3..32 (30 methods), IMFSample: 33=GetSampleFlags, 34=SetSampleFlags,
     * 35=GetSampleTime, 36=SetSampleTime, 37=GetSampleDuration, 38=SetSampleDuration,
     * 39=GetBufferCount, 40=GetBufferByIndex, 41=ConvertToContiguousBuffer */
    g_mms_vtbl[40] = (void *)mms_GetBufByIdx;
}

typedef HRESULT (WINAPI *pfn_MFTRegisterLocal)(IUnknown *, const GUID *, LPCWSTR, UINT32, UINT32, const void *, UINT32, const void *);
typedef HRESULT (WINAPI *pfn_MFTUnregisterLocal)(IUnknown *);

static void test_h16c4_h16c9_mftransform(void)
{
    init_mms_vtbl();

    /* H16C-4a: Transform::ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER) SelfPin */
    IMFTransform *mft = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_CMSH264DecoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance H264 MFT hr=0x%lx", (unsigned long)hr);
    if (mft) {
        MockPinUnk u = { { &g_mpu_vtbl }, 1, (IUnknown *)mft, 999, 0 };
        hr = IMFTransform_ProcessMessage(mft, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)&u.iface);
        CHECK(hr == E_NOINTERFACE, "H264 ProcessMessage hr=0x%lx", (unsigned long)hr);
        CHECK(u.release_done == 1 && u.release_ret >= 1,
              "H16C-4 Transform::ProcessMessage SelfPin: release_ret=%lu (expected >=1)", (unsigned long)u.release_ret);
    }

    /* H16C-4b: Transform::ProcessOutput SelfPin */
    mft = NULL;
    hr = CoCreateInstance(&T_CLSID_VideoProcessorMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance VideoProcessorMFT hr=0x%lx", (unsigned long)hr);
    if (mft) {
        IMFMediaType *mt = NULL;
        if (MFCreateMediaType(&mt) == S_OK && mt) {
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
            IMFMediaType_SetUINT64(mt, &MF_MT_FRAME_SIZE, ((UINT64)16 << 32) | 16);
            IMFTransform_SetInputType(mft, 0, mt, 0);
            IMFTransform_SetOutputType(mft, 0, mt, 0);
            IMFMediaType_Release(mt);
        }
        MockMftSample smp;
        memset(&smp, 0, sizeof(smp));
        smp.iface.lpVtbl = (IMFSampleVtbl *)g_mms_vtbl;
        smp.refs = 1;
        smp.release_target = (IUnknown *)mft;
        smp.release_ret = 999;

        MFT_OUTPUT_DATA_BUFFER ob = { 0, &smp.iface, 0, NULL };
        DWORD status = 0;
        hr = IMFTransform_ProcessOutput(mft, 0, 1, &ob, &status);
        CHECK(smp.release_done == 1 && smp.release_ret >= 1,
              "H16C-4 Transform::ProcessOutput SelfPin: release_ret=%lu (expected >=1)", (unsigned long)smp.release_ret);
    }

    /* H16C-4c: DmoTearOff::ProcessInput SelfPin */
    T_IMediaObject *dmo = NULL;
    hr = CoCreateInstance(&T_CLSID_CMP3DecMediaObject, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaObject, (void **)&dmo);
    CHECK(hr == S_OK && dmo != NULL, "CoCreateInstance MP3 DMO hr=0x%lx", (unsigned long)hr);
    if (dmo) {
        MockMediaBuf mb;
        memset(&mb, 0, sizeof(mb));
        mb.iface.lpVtbl = &g_mmb_vtbl;
        mb.refs = 1;
        mb.len = 16;
        mb.max_len = 16;
        mb.release_target = (IUnknown *)dmo;
        mb.release_ret = 999;
        dmo->lpVtbl->ProcessInput(dmo, 0, &mb.iface, 0, 0, 0);
        CHECK(mb.release_done == 1 && mb.release_ret >= 1,
              "H16C-4 DmoTearOff::ProcessInput SelfPin: release_ret=%lu (expected >=1)", (unsigned long)mb.release_ret);
    }

    /* R1 #2: DmoTearOff::ProcessOutput PAGE_NOACCESS on bufs after GetMaxLength must NOT fault on pBuffer->SetLength */
    dmo = NULL;
    hr = CoCreateInstance(&T_CLSID_CResamplerMediaObject, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaObject, (void **)&dmo);
    CHECK(hr == S_OK && dmo != NULL, "CoCreateInstance Resampler DMO hr=0x%lx", (unsigned long)hr);
    if (dmo) {
        WAVEFORMATEX wfx;
        T_DMO_MT mt;
        make_pcm_dmo_mt(&mt, &wfx);
        CHECK(dmo->lpVtbl->SetInputType(dmo, 0, &mt, 0) == S_OK, "Resampler SetInputType");
        CHECK(dmo->lpVtbl->SetOutputType(dmo, 0, &mt, 0) == S_OK, "Resampler SetOutputType");
        MockMediaBuf inb;
        memset(&inb, 0, sizeof(inb));
        inb.iface.lpVtbl = &g_mmb_vtbl;
        inb.refs = 1;
        inb.len = 256;
        inb.max_len = 256;
        CHECK(dmo->lpVtbl->ProcessInput(dmo, 0, &inb.iface, 0, 0, 0) == S_OK, "Resampler ProcessInput");

        T_DMO_OUT_BUF *bufs = (T_DMO_OUT_BUF *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(bufs != NULL, "VirtualAlloc resampler bufs");
        if (bufs) {
            MockMediaBuf outb;
            memset(&outb, 0, sizeof(outb));
            outb.iface.lpVtbl = &g_mmb_vtbl;
            outb.refs = 1;
            outb.len = 0;
            outb.max_len = 512;
            outb.protect_page = bufs;
            outb.protect_mode = PAGE_NOACCESS;
            bufs[0].pBuffer = &outb.iface;
            DWORD status = 0, seh = 0;
            RUN_GUARDED(seh, { hr = dmo->lpVtbl->ProcessOutput(dmo, 0, 1, bufs, &status); });
            CHECK(seh == 0 && hr == E_POINTER, "R1 #2 DmoTearOff::ProcessOutput PAGE_NOACCESS bufs: seh=0x%lx hr=0x%lx",
                  (unsigned long)seh, (unsigned long)hr);
            DWORD old = 0;
            VirtualProtect(bufs, 4096, PAGE_READWRITE, &old);
            VirtualFree(bufs, 0, MEM_RELEASE);
        }
        dmo->lpVtbl->Release(dmo);
    }

    /* H16C-4d: MftActivate::ActivateObject SelfPin */
    HMODULE hmfplat = GetModuleHandleA("mfplat.dll");
    pfn_MFTRegisterLocal fn_reg = hmfplat ? (pfn_MFTRegisterLocal)GetProcAddress(hmfplat, "MFTRegisterLocal") : NULL;
    pfn_MFTUnregisterLocal fn_unreg = hmfplat ? (pfn_MFTUnregisterLocal)GetProcAddress(hmfplat, "MFTUnregisterLocal") : NULL;
    if (fn_reg && fn_unreg) {
        MockPinUnk fac = { { &g_mpu_vtbl }, 1, NULL, 999, 0 };
        hr = fn_reg(&fac.iface, &T_MFT_CATEGORY_AUDIO_EFFECT, L"H16C4TestMft", 0, 0, NULL, 0, NULL);
        CHECK(hr == S_OK, "MFTRegisterLocal hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) {
            IMFActivate **acts = NULL;
            UINT32 count = 0;
            hr = MFTEnumEx(T_MFT_CATEGORY_AUDIO_EFFECT, MFT_ENUM_FLAG_LOCALMFT, NULL, NULL, &acts, &count);
            CHECK(hr == S_OK && count >= 1, "MFTEnumEx local hr=0x%lx count=%u", (unsigned long)hr, (unsigned)count);
            if (hr == S_OK && acts) {
                IMFActivate *target = NULL;
                for (UINT32 i = 0; i < count; i++) {
                    WCHAR nm[64] = {0};
                    UINT32 nlen = 0;
                    if (IMFActivate_GetString(acts[i], &MFT_FRIENDLY_NAME_Attribute, nm, 64, &nlen) == S_OK &&
                        wcscmp(nm, L"H16C4TestMft") == 0) {
                        target = acts[i];
                    } else {
                        IMFActivate_Release(acts[i]);
                    }
                }
                CoTaskMemFree(acts);
                CHECK(target != NULL, "Found H16C4TestMft activate");
                if (target) {
                    fac.release_target = (IUnknown *)target;
                    void *obj = NULL;
                    hr = IMFActivate_ActivateObject(target, &IID_IMFTransform, &obj);
                    CHECK(fac.release_done == 1 && fac.release_ret >= 1,
                          "H16C-4 MftActivate::ActivateObject SelfPin: release_ret=%lu (expected >=1)",
                          (unsigned long)fac.release_ret);
                }
            }
            fn_unreg(&fac.iface);
        }
    }
}

/* ============================================================================
 * 4. H16C-9 + H16C-1: mfsource CreateObjectFromByteStream poke & CopyTo
 * ============================================================================ */
static void test_h16c9_h16c1_mfsource(void)
{
    /* Minimal valid 44-byte RIFF/WAVE PCM buffer */
    BYTE wav[64];
    memset(wav, 0, sizeof(wav));
    memcpy(wav + 0, "RIFF", 4);
    *(DWORD *)(wav + 4) = 56;
    memcpy(wav + 8, "WAVEfmt ", 8);
    *(DWORD *)(wav + 16) = 16;
    *(WORD *)(wav + 20) = 1;
    *(WORD *)(wav + 22) = 1;
    *(DWORD *)(wav + 24) = 8000;
    *(DWORD *)(wav + 28) = 16000;
    *(WORD *)(wav + 32) = 2;
    *(WORD *)(wav + 34) = 16;
    memcpy(wav + 36, "data", 4);
    *(DWORD *)(wav + 40) = 20;

    /* H16C-1: ByteStreamIStream::CopyTo functional check */
    MockBs bs;
    memset(&bs, 0, sizeof(bs));
    bs.iface.lpVtbl = &g_mbs_vtbl;
    bs.refs = 1;
    bs.len = sizeof(wav);
    bs.data = wav;
    IStream *istm = NULL;
    typedef HRESULT (WINAPI *pfn_MFCreateStreamOnMFByteStream)(IMFByteStream *, IStream **);
    HMODULE hmfplat = GetModuleHandleA("mfplat.dll");
    pfn_MFCreateStreamOnMFByteStream fn_cs = hmfplat ? (pfn_MFCreateStreamOnMFByteStream)GetProcAddress(hmfplat, "MFCreateStreamOnMFByteStream") : NULL;
    HRESULT hr = fn_cs ? fn_cs(&bs.iface, &istm) : E_FAIL;
    CHECK(hr == S_OK && istm != NULL, "MFCreateStreamOnMFByteStream hr=0x%lx", (unsigned long)hr);
    if (istm) {
        IStream *dst = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &dst);
        if (dst) {
            ULARGE_INTEGER cb, rd, wr;
            cb.QuadPart = sizeof(wav);
            rd.QuadPart = wr.QuadPart = 0;
            hr = IStream_CopyTo(istm, dst, cb, &rd, &wr);
            CHECK(hr == S_OK && rd.QuadPart == sizeof(wav) && wr.QuadPart == sizeof(wav),
                  "H16C-1 ByteStreamIStream::CopyTo hr=0x%lx rd=%llu wr=%llu",
                  (unsigned long)hr, (unsigned long long)rd.QuadPart, (unsigned long long)wr.QuadPart);
            IStream_Release(dst);
        }
        IStream_Release(istm);
    }

    /* H16C-9: SourceResolver::CreateObjectFromByteStream PAGE_READONLY out ptr */
    IMFSourceResolver *sr = NULL;
    hr = MFCreateSourceResolver(&sr);
    CHECK(hr == S_OK && sr != NULL, "MFCreateSourceResolver hr=0x%lx", (unsigned long)hr);
    if (sr) {
        BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc sr out page");
        if (page) {
            MF_OBJECT_TYPE *otype = (MF_OBJECT_TYPE *)page;
            IUnknown **out_obj = (IUnknown **)(page + 16);
            MockBs bs2;
            memset(&bs2, 0, sizeof(bs2));
            bs2.iface.lpVtbl = &g_mbs_vtbl;
            bs2.refs = 1;
            bs2.len = sizeof(wav);
            bs2.data = wav;
            bs2.protect_page = page;
            DWORD seh = 0;
            RUN_GUARDED(seh, {
                hr = IMFSourceResolver_CreateObjectFromByteStream(sr, &bs2.iface, L"test.wav",
                                                                  MF_RESOLUTION_MEDIASOURCE, NULL, otype, out_obj);
            });
            CHECK(seh == 0 && hr == E_POINTER, "H16C-9 CreateObjectFromByteStream post-CB poke: seh=0x%lx hr=0x%lx",
                  (unsigned long)seh, (unsigned long)hr);
            DWORD old = 0;
            VirtualProtect(page, 4096, PAGE_READWRITE, &old);
            VirtualFree(page, 0, MEM_RELEASE);
        }
        IMFSourceResolver_Release(sr);
    }
}

/* ============================================================================
 * 5. H16C-2: dshow_classes stack std::shared_ptr SEH unwind leaks
 * ============================================================================ */
typedef struct MockSehSite {
    IUnknown iface;
    LONG refs;
    int throw_on_qi;
    int throw_on_release;
} MockSehSite;

static HRESULT WINAPI mss_QI(IUnknown *s, REFIID iid, void **out)
{
    (void)iid;
    MockSehSite *m = (MockSehSite *)s;
    *out = NULL;
    if (m->throw_on_qi) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI mss_AddRef(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockSehSite *)s)->refs); }
static ULONG WINAPI mss_Release(IUnknown *s)
{
    MockSehSite *m = (MockSehSite *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->throw_on_release) {
        m->throw_on_release = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static IUnknownVtbl g_mss_vtbl = { mss_QI, mss_AddRef, mss_Release };

/* Mock IAMMediaStream whose JoinFilter (slot 12) raises TEST_SEH_CODE */
typedef struct MockAmStream {
    IUnknown iface;
    LONG refs;
} MockAmStream;
static HRESULT WINAPI mas_QI(IUnknown *s, REFIID i, void **o) { (void)s;(void)i;*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI mas_AddRef(IUnknown *s) { return (ULONG)InterlockedIncrement(&((MockAmStream *)s)->refs); }
static ULONG WINAPI mas_Release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((MockAmStream *)s)->refs); }
static HRESULT WINAPI mas_Stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI mas_JoinFilter(IUnknown *s, void *f) { (void)s; if (f) RaiseException(TEST_SEH_CODE, 0, 0, NULL); return S_OK; }
static void *g_mas_vtbl[16];

/* Mock IReferenceClock whose GetTime (slot 3) raises TEST_SEH_CODE */
typedef struct MockSehClock {
    IReferenceClock iface;
    LONG refs;
} MockSehClock;
static HRESULT WINAPI msc_QI(IReferenceClock *s, REFIID i, void **o) { (void)s;(void)i;*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI msc_AddRef(IReferenceClock *s) { return (ULONG)InterlockedIncrement(&((MockSehClock *)s)->refs); }
static ULONG WINAPI msc_Release(IReferenceClock *s) { return (ULONG)InterlockedDecrement(&((MockSehClock *)s)->refs); }
static HRESULT WINAPI msc_GetTime(IReferenceClock *s, REFERENCE_TIME *t) { (void)s;(void)t; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return S_OK; }
static HRESULT WINAPI msc_AdviseTime(IReferenceClock *s, REFERENCE_TIME a, REFERENCE_TIME b, HEVENT e, DWORD_PTR *c) { (void)s;(void)a;(void)b;(void)e;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI msc_AdvisePer(IReferenceClock *s, REFERENCE_TIME a, REFERENCE_TIME b, HSEMAPHORE e, DWORD_PTR *c) { (void)s;(void)a;(void)b;(void)e;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI msc_Unadvise(IReferenceClock *s, DWORD_PTR c) { (void)s;(void)c; return S_OK; }
static IReferenceClockVtbl g_msc_vtbl = { msc_QI, msc_AddRef, msc_Release, msc_GetTime, msc_AdviseTime, msc_AdvisePer, msc_Unadvise };

typedef struct T_IMediaStreamFilter T_IMediaStreamFilter;
typedef struct T_IMediaStreamFilterVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMediaStreamFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaStreamFilter *);
    ULONG   (WINAPI *Release)(T_IMediaStreamFilter *);
    HRESULT (WINAPI *GetClassID)(T_IMediaStreamFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(T_IMediaStreamFilter *);
    HRESULT (WINAPI *Pause)(T_IMediaStreamFilter *);
    HRESULT (WINAPI *Run)(T_IMediaStreamFilter *, REFERENCE_TIME);
    HRESULT (WINAPI *GetState)(T_IMediaStreamFilter *, DWORD, FILTER_STATE *);
    HRESULT (WINAPI *SetSyncSource)(T_IMediaStreamFilter *, IReferenceClock *);
    HRESULT (WINAPI *GetSyncSource)(T_IMediaStreamFilter *, IReferenceClock **);
    HRESULT (WINAPI *EnumPins)(T_IMediaStreamFilter *, IEnumPins **);
    HRESULT (WINAPI *FindPin)(T_IMediaStreamFilter *, LPCWSTR, IPin **);
    HRESULT (WINAPI *QueryFilterInfo)(T_IMediaStreamFilter *, FILTER_INFO *);
    HRESULT (WINAPI *JoinFilterGraph)(T_IMediaStreamFilter *, IFilterGraph *, LPCWSTR);
    HRESULT (WINAPI *QueryVendorInfo)(T_IMediaStreamFilter *, LPWSTR *);
    HRESULT (WINAPI *AddMediaStream)(T_IMediaStreamFilter *, IUnknown *);
    HRESULT (WINAPI *GetMediaStream)(T_IMediaStreamFilter *, REFCLSID, IUnknown **);
    HRESULT (WINAPI *EnumMediaStreams)(T_IMediaStreamFilter *, LONG, IUnknown **);
    HRESULT (WINAPI *SupportSeeking)(T_IMediaStreamFilter *, BOOL);
    HRESULT (WINAPI *ReferenceTimeToStreamTime)(T_IMediaStreamFilter *, REFERENCE_TIME *);
    HRESULT (WINAPI *GetCurrentStreamTime)(T_IMediaStreamFilter *, REFERENCE_TIME *);
    HRESULT (WINAPI *WaitUntil)(T_IMediaStreamFilter *, REFERENCE_TIME);
} T_IMediaStreamFilterVtbl;
struct T_IMediaStreamFilter { const T_IMediaStreamFilterVtbl *lpVtbl; };

/* Mock IPin whose AddRef raises TEST_SEH_CODE (pins AMStreamPin::ReceiveConnection mt_box SEH order) */
typedef struct MockSehPin {
    IPin iface;
    LONG refs;
    int throw_on_addref;
} MockSehPin;
static HRESULT WINAPI mspin_QI(IPin *s, REFIID i, void **o) { (void)s;(void)i;*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI mspin_AddRef(IPin *s)
{
    MockSehPin *m = (MockSehPin *)s;
    if (m->throw_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mspin_Release(IPin *s) { return (ULONG)InterlockedDecrement(&((MockSehPin *)s)->refs); }
static HRESULT WINAPI mspin_Stub(void) { return S_OK; }
static void *g_mspin_vtbl[18];

static void test_h16c2_dshow_seh_leaks(void)
{
    /* WMP SetClientSite & InitNew SEH unwind refcount conservation */
    IOleObject *ole = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&ole);
    CHECK(hr == S_OK && ole != NULL, "CoCreateInstance WMP IOleObject hr=0x%lx", (unsigned long)hr);
    if (ole) {
        MockSehSite site = { { &g_mss_vtbl }, 1, 1, 0 };
        DWORD seh = 0;
        RUN_GUARDED(seh, { IOleObject_SetClientSite(ole, (IOleClientSite *)&site.iface); });
        CHECK(seh == TEST_SEH_CODE, "WMP SetClientSite raised seh=0x%lx", (unsigned long)seh);
        /* Clear client site; if SetClientSite's stack `next` leaked, refs will be 2 instead of 1! */
        site.throw_on_qi = 0;
        IOleObject_SetClientSite(ole, NULL);
        CHECK(site.refs == 1, "H16C-2 WMP SetClientSite SEH leak: site.refs=%ld (expected 1)", (long)site.refs);

        /* R1 #3: Replacing an existing site whose Release() raises SEH must NOT leak new site2's stack `next` */
        IOleObject_SetClientSite(ole, (IOleClientSite *)&site.iface);
        CHECK(site.refs == 2, "WMP SetClientSite pre-replace refs=%ld", (long)site.refs);
        MockSehSite site2 = { { &g_mss_vtbl }, 1, 0, 0 };
        site.throw_on_release = 1;
        RUN_GUARDED(seh, { IOleObject_SetClientSite(ole, (IOleClientSite *)&site2.iface); });
        CHECK(seh == TEST_SEH_CODE, "R1 #3 WMP SetClientSite old->Release SEH=0x%lx", (unsigned long)seh);
        IOleObject_SetClientSite(ole, NULL);
        CHECK(site2.refs == 1, "R1 #3 WMP SetClientSite old->Release leaked new site2: refs=%ld (expected 1)", (long)site2.refs);

        /* Set site cleanly, then trigger SEH in IPersistStreamInit::InitNew */
        IOleObject_SetClientSite(ole, (IOleClientSite *)&site.iface);
        CHECK(site.refs == 2, "WMP SetClientSite normal refs=%ld", (long)site.refs);
        IPersistStreamInit *psi = NULL;
        if (IOleObject_QueryInterface(ole, &T_IID_IPersistStreamInit, (void **)&psi) == S_OK && psi) {
            site.throw_on_qi = 1;
            RUN_GUARDED(seh, { IPersistStreamInit_InitNew(psi); });
            CHECK(seh == TEST_SEH_CODE, "WMP InitNew raised seh=0x%lx", (unsigned long)seh);
            CHECK(site.refs == 2, "H16C-2 WMP InitNew SEH leak: site.refs=%ld (expected 2)", (long)site.refs);
            IPersistStreamInit_Release(psi);
        }
        site.throw_on_qi = 0;
        IOleObject_SetClientSite(ole, NULL);
        IOleObject_Release(ole);
    }

    /* MediaStreamFilter::AddMediaStream & GetCurrentStreamTime SEH unwind leak */
    for (int i = 0; i < 16; i++) g_mas_vtbl[i] = (void *)mas_Stub;
    g_mas_vtbl[0] = (void *)mas_QI;
    g_mas_vtbl[1] = (void *)mas_AddRef;
    g_mas_vtbl[2] = (void *)mas_Release;
    g_mas_vtbl[12] = (void *)mas_JoinFilter;

    T_IMediaStreamFilter *msf = NULL;
    hr = CoCreateInstance(&T_CLSID_MediaStreamFilter, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaStreamFilter, (void **)&msf);
    CHECK(hr == S_OK && msf != NULL, "CoCreateInstance MediaStreamFilter hr=0x%lx", (unsigned long)hr);
    if (msf) {
        MockAmStream ams = { { (IUnknownVtbl *)g_mas_vtbl }, 1 };
        DWORD seh = 0;
        RUN_GUARDED(seh, { msf->lpVtbl->AddMediaStream(msf, &ams.iface); });
        CHECK(seh == TEST_SEH_CODE, "AddMediaStream raised seh=0x%lx", (unsigned long)seh);
        /* ams is stored in streams_ (1 ref) + local (1 ref) = 2; if stack `sp` leaked, refs == 3! */
        CHECK(ams.refs == 2, "H16C-2 AddMediaStream SEH leak: ams.refs=%ld (expected 2)", (long)ams.refs);

        MockSehClock clk = { { &g_msc_vtbl }, 1 };
        msf->lpVtbl->SetSyncSource(msf, &clk.iface);
        msf->lpVtbl->Run(msf, 0);
        REFERENCE_TIME cur = 0;
        RUN_GUARDED(seh, { msf->lpVtbl->GetCurrentStreamTime(msf, &cur); });
        CHECK(seh == TEST_SEH_CODE, "GetCurrentStreamTime raised seh=0x%lx", (unsigned long)seh);
        /* clk is stored in clock_ (1 ref) + local (1 ref) = 2; if stack `c` leaked, refs == 3! */
        CHECK(clk.refs == 2, "H16C-2 GetCurrentStreamTime SEH leak: clk.refs=%ld (expected 2)", (long)clk.refs);
        msf->lpVtbl->SetSyncSource(msf, NULL);
        msf->lpVtbl->Release(msf);
        CHECK(ams.refs == 1, "H16C-2 AddMediaStream final ams.refs=%ld (expected 1)", (long)ams.refs);
        CHECK(clk.refs == 1, "H16C-2 GetCurrentStreamTime final clk.refs=%ld (expected 1)", (long)clk.refs);
    }

    /* R1 #3b: AMStreamPin::ReceiveConnection where conn->AddRef() raises SEH must NOT leak mt_box / pUnk */
    for (int i = 0; i < 18; i++) g_mspin_vtbl[i] = (void *)mspin_Stub;
    g_mspin_vtbl[0] = (void *)mspin_QI;
    g_mspin_vtbl[1] = (void *)mspin_AddRef;
    g_mspin_vtbl[2] = (void *)mspin_Release;
    static const GUID kCLSID_AMDirectDrawStream = { 0x49c47ce4, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
    IPin *ddpin = NULL;
    hr = CoCreateInstance(&kCLSID_AMDirectDrawStream, NULL, CLSCTX_INPROC_SERVER, &IID_IPin, (void **)&ddpin);
    if (hr == S_OK && ddpin) {
        MockSehSite mt_unk = { { &g_mss_vtbl }, 1, 0, 0 };
        MockSehPin conn = { { (IPinVtbl *)g_mspin_vtbl }, 1, 1 };
        struct {
            RECT rcSource, rcTarget;
            DWORD dwBitRate, dwBitErrorRate;
            REFERENCE_TIME AvgTimePerFrame;
            BITMAPINFOHEADER bmiHeader;
        } vih;
        memset(&vih, 0, sizeof(vih));
        vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        vih.bmiHeader.biWidth = 16;
        vih.bmiHeader.biHeight = -16; /* top-down: skips QueryAccept, goes straight to make_com_shared(conn) */
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 32;
        vih.bmiHeader.biSizeImage = 16 * 16 * 4;
        AM_MEDIA_TYPE vmt;
        memset(&vmt, 0, sizeof(vmt));
        vmt.majortype = MEDIATYPE_Video;
        vmt.subtype = MEDIASUBTYPE_RGB32;
        vmt.bFixedSizeSamples = TRUE;
        vmt.lSampleSize = 16 * 16 * 4;
        vmt.formattype = FORMAT_VideoInfo;
        vmt.pUnk = &mt_unk.iface;
        vmt.cbFormat = sizeof(vih);
        vmt.pbFormat = (BYTE *)&vih;
        DWORD seh = 0;
        RUN_GUARDED(seh, { IPin_ReceiveConnection(ddpin, &conn.iface, &vmt); });
        CHECK(seh == TEST_SEH_CODE, "R1 #3b ReceiveConnection AddRef SEH=0x%lx", (unsigned long)seh);
        CHECK(mt_unk.refs == 1, "R1 #3b ReceiveConnection AddRef SEH leaked mt_box pUnk: refs=%ld (expected 1)", (long)mt_unk.refs);
        IPin_Release(ddpin);
    }
}

/* ============================================================================
 * 6. SIB-H16SA-14: quartz FilterGraph UnwindLock spans AppCall + vtable probe
 * ============================================================================ */
typedef struct MockBadFilter {
    IBaseFilter iface;
    LONG refs;
    int throw_sync;
    int throw_join;
} MockBadFilter;

static HRESULT WINAPI mbf_QI(IBaseFilter *s, REFIID i, void **o)
{
    if (IsEqualIID(i, &IID_IUnknown) || IsEqualIID(i, &IID_IBaseFilter) || IsEqualIID(i, &IID_IMediaFilter)) {
        InterlockedIncrement(&((MockBadFilter *)s)->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mbf_AddRef(IBaseFilter *s) { return (ULONG)InterlockedIncrement(&((MockBadFilter *)s)->refs); }
static ULONG WINAPI mbf_Release(IBaseFilter *s) { return (ULONG)InterlockedDecrement(&((MockBadFilter *)s)->refs); }
static HRESULT WINAPI mbf_GetClassID(IBaseFilter *s, CLSID *c) { (void)s; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI mbf_Stop(IBaseFilter *s) { (void)s; return S_OK; }
static HRESULT WINAPI mbf_Pause(IBaseFilter *s) { (void)s; return S_OK; }
static HRESULT WINAPI mbf_Run(IBaseFilter *s, REFERENCE_TIME t) { (void)s;(void)t; return S_OK; }
static HRESULT WINAPI mbf_GetState(IBaseFilter *s, DWORD ms, FILTER_STATE *st) { (void)s;(void)ms; *st = State_Stopped; return S_OK; }
static HRESULT WINAPI mbf_SetSyncSource(IBaseFilter *s, IReferenceClock *c)
{
    (void)c;
    if (((MockBadFilter *)s)->throw_sync) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mbf_GetSyncSource(IBaseFilter *s, IReferenceClock **c) { (void)s; *c = NULL; return S_OK; }
static HRESULT WINAPI mbf_EnumPins(IBaseFilter *s, IEnumPins **e) { (void)s; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mbf_FindPin(IBaseFilter *s, LPCWSTR id, IPin **p) { (void)s;(void)id; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mbf_QueryFilterInfo(IBaseFilter *s, FILTER_INFO *i) { (void)s; memset(i, 0, sizeof(*i)); return S_OK; }
static HRESULT WINAPI mbf_JoinFilterGraph(IBaseFilter *s, IFilterGraph *g, LPCWSTR n)
{
    (void)g;(void)n;
    if (((MockBadFilter *)s)->throw_join) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mbf_QueryVendorInfo(IBaseFilter *s, LPWSTR *v) { (void)s; *v = NULL; return E_NOTIMPL; }

static IBaseFilterVtbl g_mbf_vtbl = {
    mbf_QI, mbf_AddRef, mbf_Release, mbf_GetClassID, mbf_Stop, mbf_Pause, mbf_Run,
    mbf_GetState, mbf_SetSyncSource, mbf_GetSyncSource, mbf_EnumPins, mbf_FindPin,
    mbf_QueryFilterInfo, mbf_JoinFilterGraph, mbf_QueryVendorInfo
};

static void test_sib_h16sa_14_quartz(void)
{
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    CHECK(hr == S_OK && gb != NULL, "CoCreateInstance FilterGraph hr=0x%lx", (unsigned long)hr);
    if (!gb) return;

    /* Non-executable SetSyncSource slot in a guest filter must NOT crash SetDefaultSyncSource */
    BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc nx page");
    if (nx) {
        IBaseFilterVtbl nx_vtbl = g_mbf_vtbl;
        nx_vtbl.SetSyncSource = (HRESULT (WINAPI *)(IBaseFilter *, IReferenceClock *))(void *)nx;
        MockBadFilter bf = { { &nx_vtbl }, 1, 0, 0 };
        hr = IGraphBuilder_AddFilter(gb, &bf.iface, L"NxFilter");
        CHECK(hr == S_OK, "AddFilter NxFilter hr=0x%lx", (unsigned long)hr);
        DWORD seh = 0;
        RUN_GUARDED(seh, { hr = IGraphBuilder_SetDefaultSyncSource(gb); });
        CHECK(seh == 0, "SIB-H16SA-14 SetDefaultSyncSource with NX SetSyncSource slot: seh=0x%lx", (unsigned long)seh);
        IGraphBuilder_RemoveFilter(gb, &bf.iface);

        /* R1 #4: AddFilter with NX JoinFilterGraph (slot 13) must fail cleanly without crashing */
        IBaseFilterVtbl nx_join_vtbl = g_mbf_vtbl;
        nx_join_vtbl.JoinFilterGraph = (HRESULT (WINAPI *)(IBaseFilter *, IFilterGraph *, LPCWSTR))(void *)nx;
        MockBadFilter jbf = { { &nx_join_vtbl }, 1, 0, 0 };
        RUN_GUARDED(seh, { hr = IGraphBuilder_AddFilter(gb, &jbf.iface, L"NxJoin"); });
        CHECK(seh == 0 && hr == E_POINTER, "R1 #4 AddFilter NX JoinFilterGraph: seh=0x%lx hr=0x%lx",
              (unsigned long)seh, (unsigned long)hr);

        /* Non-executable IPin::QueryDirection slot in Render() must NOT crash */
        IPinVtbl nx_pin_vtbl;
        memset(&nx_pin_vtbl, 0, sizeof(nx_pin_vtbl));
        nx_pin_vtbl.QueryInterface = (HRESULT (WINAPI *)(IPin *, REFIID, void **))mbf_QI;
        nx_pin_vtbl.AddRef = (ULONG (WINAPI *)(IPin *))mbf_AddRef;
        nx_pin_vtbl.Release = (ULONG (WINAPI *)(IPin *))mbf_Release;
        nx_pin_vtbl.QueryDirection = (HRESULT (WINAPI *)(IPin *, PIN_DIRECTION *))(void *)nx;
        nx_pin_vtbl.QueryPinInfo = (HRESULT (WINAPI *)(IPin *, PIN_INFO *))(void *)nx;
        IPin fake_pin = { &nx_pin_vtbl };
        RUN_GUARDED(seh, { hr = IGraphBuilder_Render(gb, &fake_pin); });
        CHECK(seh == 0 && FAILED(hr), "SIB-H16SA-14 Render with NX IPin slot: seh=0x%lx hr=0x%lx",
              (unsigned long)seh, (unsigned long)hr);

        IFilterGraph2 *fg2 = NULL;
        if (IGraphBuilder_QueryInterface(gb, &IID_IFilterGraph2, (void **)&fg2) == S_OK && fg2) {
            RUN_GUARDED(seh, { hr = IFilterGraph2_RenderEx(fg2, &fake_pin, 1 /* AM_RENDEREX_RENDERTOEXISTINGRENDERERS */, NULL); });
            CHECK(seh == 0 && FAILED(hr), "SIB-H16SA-14 RenderEx with NX IPin slot: seh=0x%lx hr=0x%lx",
                  (unsigned long)seh, (unsigned long)hr);
            IFilterGraph2_Release(fg2);
        }
        VirtualFree(nx, 0, MEM_RELEASE);
    }

    /* SEH inside guest SetSyncSource under SetDefaultSyncSource & JoinFilterGraph must unwind cleanly */
    MockBadFilter sf = { { &g_mbf_vtbl }, 1, 0, 0 };
    if (IGraphBuilder_AddFilter(gb, &sf.iface, L"SehFilter") == S_OK) {
        DWORD seh = 0;
        sf.throw_sync = 1;
        RUN_GUARDED(seh, { IGraphBuilder_SetDefaultSyncSource(gb); });
        sf.throw_sync = 0;
        CHECK(seh == TEST_SEH_CODE, "SIB-H16SA-14 SetDefaultSyncSource SEH=0x%lx", (unsigned long)seh);
        IMediaFilter *mf = NULL;
        if (IGraphBuilder_QueryInterface(gb, &IID_IMediaFilter, (void **)&mf) == S_OK && mf) {
            IReferenceClock *clk = NULL;
            hr = IMediaFilter_GetSyncSource(mf, &clk);
            CHECK(SUCCEEDED(hr), "SIB-H16SA-14 GetSyncSource after SEH hr=0x%lx", (unsigned long)hr);
            if (clk) IReferenceClock_Release(clk);
            IMediaFilter_Release(mf);
        }
        sf.throw_join = 1;
        RUN_GUARDED(seh, { IGraphBuilder_RemoveFilter(gb, &sf.iface); });
        sf.throw_join = 0;
        CHECK(seh == TEST_SEH_CODE, "R1 #4 RemoveFilter JoinFilterGraph SEH=0x%lx", (unsigned long)seh);
        IGraphBuilder_RemoveFilter(gb, &sf.iface);
    }
    IGraphBuilder_Release(gb);
}

/* ============================================================================
 * 7. SIB-H16SA-7: DmoWrapperFilter AppCall & vtable probe
 * ============================================================================ */
typedef struct T_IDMOWrapperFilter T_IDMOWrapperFilter;
typedef struct T_IDMOWrapperFilterVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IDMOWrapperFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDMOWrapperFilter *);
    ULONG   (WINAPI *Release)(T_IDMOWrapperFilter *);
    HRESULT (WINAPI *Init)(T_IDMOWrapperFilter *, REFCLSID, REFCLSID);
} T_IDMOWrapperFilterVtbl;
struct T_IDMOWrapperFilter { const T_IDMOWrapperFilterVtbl *lpVtbl; };

static void test_sib_h16sa_7_dmo_wrapper(void)
{
    IBaseFilter *bf = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&bf);
    CHECK(hr == S_OK && bf != NULL, "CoCreateInstance DMOWrapperFilter hr=0x%lx", (unsigned long)hr);
    if (!bf) return;

    T_IDMOWrapperFilter *dwf = NULL;
    hr = IBaseFilter_QueryInterface(bf, &T_IID_IDMOWrapperFilter, (void **)&dwf);
    CHECK(hr == S_OK && dwf != NULL, "QI IDMOWrapperFilter hr=0x%lx", (unsigned long)hr);
    if (dwf) {
        static const GUID kDMOCATEGORY_AUDIO_EFFECT = { 0xf3602b3f, 0x0592, 0x48df, { 0xa4,0xcd,0x67,0x47,0x21,0xe7,0xeb,0xeb } };
        hr = dwf->lpVtbl->Init(dwf, &T_GUID_DSFX_ECHO, &kDMOCATEGORY_AUDIO_EFFECT);
        CHECK(hr == S_OK, "IDMOWrapperFilter::Init(DSFX_ECHO) hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) {
            CHECK(IBaseFilter_Pause(bf) == S_OK, "DmoWrapperFilter::Pause");
            CHECK(IBaseFilter_Run(bf, 0) == S_OK, "DmoWrapperFilter::Run");
            CHECK(IBaseFilter_Stop(bf) == S_OK, "DmoWrapperFilter::Stop");
        }
        dwf->lpVtbl->Release(dwf);
    }
    IBaseFilter_Release(bf);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    test_sib_h16str_4_and_asf_sink();
    test_h16c3_h16c9_dsound_fx();
    test_h16c4_h16c9_mftransform();
    test_h16c9_h16c1_mfsource();
    test_h16c2_dshow_seh_leaks();
    test_sib_h16sa_14_quartz();
    test_sib_h16sa_7_dmo_wrapper();

    MFShutdown();
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H16C_MED2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16C_MED2_1440 OK\n");
    return 0;
}
