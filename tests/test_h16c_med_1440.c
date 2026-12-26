/*
 * Hunt-16 P2A Video/Cutscene Media Regression Tests (free MF/DShow/QEdit files):
 *   - H16C-1  (mfreader.cpp):     WavSourceReader::open >= 8 KiB stack frame skipping 4 KiB guard page
 *   - H16C-4  (mfdxgi/mfreader/dshow_base/qedit): Missing unwind-safe SelfPin across guest AppCalls
 *   - H16C-6  (mfav/mf_dxva_ifaces/dshow_base/qedit): Unprobed COM vtables, missing AppCall, SEH leaks
 *   - H16C-9  (mfdxgi/mfreader):  Post-AppCall unprobed raw guest output writes + object leaks on fault
 *   - H16C-13 (mfdxgi.cpp):       tt_mf_d3d11_write unprobed m.pData + missing Unmap on fault
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mftransform.h>
#include <mferror.h>
#include <d3d11.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ---- Watchdog ---- */
static volatile LONG g_wd_done = 0;
static const char * volatile g_wd_stage = "init";
static HANDLE g_wd_ev = NULL;

static DWORD WINAPI watchdog_thread(void *arg)
{
    DWORD ms = (DWORD)(uintptr_t)arg;
    if (WaitForSingleObject(g_wd_ev, ms) == WAIT_TIMEOUT && !InterlockedCompareExchange(&g_wd_done, 0, 0)) {
        printf("FAIL: watchdog expired (%lu ms) at stage '%s'\n", (unsigned long)ms, g_wd_stage);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 2);
    }
    return 0;
}

/* ---- Thread-local VEH + setjmp helper ---- */
#define TEST_SEH_CODE 0xE016C001u
static DWORD g_seh_tls = TLS_OUT_OF_INDEXES;

typedef struct {
    jmp_buf jb;
    volatile LONG armed;
    volatile int catch_av;
    volatile DWORD caught;
} SehCtx;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (g_seh_tls == TLS_OUT_OF_INDEXES) return EXCEPTION_CONTINUE_SEARCH;
    SehCtx *ctx = (SehCtx *)TlsGetValue(g_seh_tls);
    if (!ctx || !InterlockedCompareExchange(&ctx->armed, 0, 0) || !ep || !ep->ExceptionRecord)
        return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == TEST_SEH_CODE || (ctx->catch_av && code == EXCEPTION_ACCESS_VIOLATION)) {
        ctx->caught = code;
        InterlockedExchange(&ctx->armed, 0);
        longjmp(ctx->jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* Non-executable data buffer used as an invalid/NX COM vtable entry */
static BYTE *g_nx_page = NULL;

/* ---- Local GUIDs & Interfaces ---- */
static const GUID T_CLSID_NullRenderer          = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37 } };
static const GUID T_CLSID_SampleGrabber         = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37 } };
static const GUID T_IID_ISampleGrabber          = { 0x6b652fff, 0x11fe, 0x4fce, { 0x92,0xad,0x02,0x66,0xb5,0xd7,0xc7,0x8f } };
static const GUID T_IID_ISampleGrabberCB        = { 0x0579154a, 0x2b53, 0x4994, { 0xb0,0xd0,0xe7,0x73,0x14,0x8e,0xff,0x85 } };
static const GUID T_IID_IMFSourceReaderEx       = { 0x7b981cf0, 0x560e, 0x4116, { 0x98,0x75,0xb0,0x99,0x89,0x5f,0x23,0xd7 } };
static const GUID T_IID_IMFDXGIDeviceManager    = { 0xeb533d5d, 0x2db6, 0x40f8, { 0x97,0xa9,0x49,0x46,0x92,0x01,0x4f,0x07 } };
static const GUID T_IID_IMFDXGIBuffer           = { 0xe7174cfa, 0x1c9e, 0x48b1, { 0x88,0x66,0x62,0x62,0x26,0xbf,0xc2,0x58 } };
static const GUID T_IID_IMF2DBuffer2            = { 0x33ae5ea6, 0x4316, 0x436f, { 0x8d,0xdd,0xd7,0x3d,0x22,0xf8,0x29,0xec } };
static const GUID T_IID_ID3D11Device            = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82,0x53,0x81,0x9d,0xf9,0xbb,0xf1,0x40 } };
static const GUID T_IID_ID3D11Texture2D         = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a,0xb4,0x48,0x95,0x35,0xd3,0x4f,0x9c } };
static const GUID T_MF_SOURCE_READER_D3D_MGR    = { 0xec822da2, 0xe1e9, 0x4b29, { 0xa0,0xd8,0x56,0x3c,0x71,0x9f,0x52,0x69 } };
static const GUID T_TEST_KEY                    = { 0x16161616, 0x1440, 0x4000, { 0x80,0x01,0x02,0x03,0x04,0x05,0x06,0x07 } };

typedef struct ISampleGrabberCB_ ISampleGrabberCB_;
typedef struct ISampleGrabberCBVtbl_ {
    HRESULT (WINAPI *QueryInterface)(ISampleGrabberCB_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISampleGrabberCB_ *);
    ULONG   (WINAPI *Release)(ISampleGrabberCB_ *);
    HRESULT (WINAPI *SampleCB)(ISampleGrabberCB_ *, double, IMediaSample *);
    HRESULT (WINAPI *BufferCB)(ISampleGrabberCB_ *, double, BYTE *, LONG);
} ISampleGrabberCBVtbl_;
struct ISampleGrabberCB_ { ISampleGrabberCBVtbl_ *lpVtbl; };

typedef struct ISampleGrabber_ ISampleGrabber_;
typedef struct ISampleGrabberVtbl_ {
    HRESULT (WINAPI *QueryInterface)(ISampleGrabber_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISampleGrabber_ *);
    ULONG   (WINAPI *Release)(ISampleGrabber_ *);
    HRESULT (WINAPI *SetOneShot)(ISampleGrabber_ *, BOOL);
    HRESULT (WINAPI *SetMediaType)(ISampleGrabber_ *, const AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetConnectedMediaType)(ISampleGrabber_ *, AM_MEDIA_TYPE *);
    HRESULT (WINAPI *SetBufferSamples)(ISampleGrabber_ *, BOOL);
    HRESULT (WINAPI *GetCurrentBuffer)(ISampleGrabber_ *, LONG *, LONG *);
    HRESULT (WINAPI *GetCurrentSample)(ISampleGrabber_ *, IMediaSample **);
    HRESULT (WINAPI *SetCallback)(ISampleGrabber_ *, ISampleGrabberCB_ *, LONG);
} ISampleGrabberVtbl_;
struct ISampleGrabber_ { ISampleGrabberVtbl_ *lpVtbl; };

typedef struct IMFSourceReaderEx_ IMFSourceReaderEx_;
typedef struct IMFSourceReaderExVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IMFSourceReaderEx_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFSourceReaderEx_ *);
    ULONG   (WINAPI *Release)(IMFSourceReaderEx_ *);
    HRESULT (WINAPI *GetStreamSelection)(IMFSourceReaderEx_ *, DWORD, BOOL *);
    HRESULT (WINAPI *SetStreamSelection)(IMFSourceReaderEx_ *, DWORD, BOOL);
    HRESULT (WINAPI *GetNativeMediaType)(IMFSourceReaderEx_ *, DWORD, DWORD, IMFMediaType **);
    HRESULT (WINAPI *GetCurrentMediaType)(IMFSourceReaderEx_ *, DWORD, IMFMediaType **);
    HRESULT (WINAPI *SetCurrentMediaType)(IMFSourceReaderEx_ *, DWORD, DWORD *, IMFMediaType *);
    HRESULT (WINAPI *SetCurrentPosition)(IMFSourceReaderEx_ *, REFGUID, REFPROPVARIANT);
    HRESULT (WINAPI *ReadSample)(IMFSourceReaderEx_ *, DWORD, DWORD, DWORD *, DWORD *, LONGLONG *, IMFSample **);
    HRESULT (WINAPI *Flush)(IMFSourceReaderEx_ *, DWORD);
    HRESULT (WINAPI *GetServiceForStream)(IMFSourceReaderEx_ *, DWORD, REFGUID, REFIID, void **);
    HRESULT (WINAPI *GetPresentationAttribute)(IMFSourceReaderEx_ *, DWORD, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *SetNativeMediaType)(IMFSourceReaderEx_ *, DWORD, IMFMediaType *, DWORD *);
    HRESULT (WINAPI *AddTransformForStream)(IMFSourceReaderEx_ *, DWORD, IUnknown *);
    HRESULT (WINAPI *RemoveAllTransformsForStream)(IMFSourceReaderEx_ *, DWORD);
    HRESULT (WINAPI *GetTransformForStream)(IMFSourceReaderEx_ *, DWORD, DWORD, GUID *, IMFTransform **);
} IMFSourceReaderExVtbl_;
struct IMFSourceReaderEx_ { IMFSourceReaderExVtbl_ *lpVtbl; };

typedef HRESULT (WINAPI *PFN_MFCreateDXGIDeviceManager)(UINT *, IMFDXGIDeviceManager **);
typedef HRESULT (WINAPI *PFN_MFCreateDXGISurfaceBuffer)(REFIID, IUnknown *, UINT, BOOL, IMFMediaBuffer **);
static PFN_MFCreateDXGIDeviceManager pMFCreateDXGIDeviceManager = NULL;
static PFN_MFCreateDXGISurfaceBuffer pMFCreateDXGISurfaceBuffer = NULL;

static void put_le16(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put_le32(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

/* Minimal 4x4 32-bit BI_RGB uncompressed AVI (1 frame) */
static size_t build_raw_avi(BYTE *buf)
{
    memset(buf, 0, 512);
    BYTE *p = buf;
    memcpy(p, "RIFF", 4); p += 8; memcpy(p, "AVI ", 4); p += 4;
    BYTE *hdrl = p; memcpy(p, "LIST", 4); p += 8; memcpy(p, "hdrl", 4); p += 4;
    memcpy(p, "avih", 4); put_le32(p + 4, 56); p += 8;
    put_le32(p + 0, 33333);
    put_le32(p + 16, 1);
    put_le32(p + 24, 1);
    put_le32(p + 32, 4);
    put_le32(p + 36, 4);
    p += 56;
    BYTE *strl = p; memcpy(p, "LIST", 4); p += 8; memcpy(p, "strl", 4); p += 4;
    memcpy(p, "strh", 4); put_le32(p + 4, 56); p += 8;
    memcpy(p + 0, "vids", 4);
    put_le32(p + 20, 1); put_le32(p + 24, 30);
    put_le32(p + 32, 1);
    p += 56;
    memcpy(p, "strf", 4); put_le32(p + 4, 40); p += 8;
    put_le32(p + 0, 40); put_le32(p + 4, 4); put_le32(p + 8, 4);
    put_le16(p + 12, 1); put_le16(p + 14, 32); put_le32(p + 16, 0);
    put_le32(p + 20, 64);
    p += 40;
    put_le32(strl + 4, (uint32_t)(p - strl - 8));
    put_le32(hdrl + 4, (uint32_t)(p - hdrl - 8));
    BYTE *movi = p; memcpy(p, "LIST", 4); p += 8; memcpy(p, "movi", 4); p += 4;
    memcpy(p, "00db", 4); put_le32(p + 4, 64); p += 8;
    memset(p, 0x5A, 64); p += 64;
    put_le32(movi + 4, (uint32_t)(p - movi - 8));
    put_le32(buf + 4, (uint32_t)(p - buf - 8));
    return (size_t)(p - buf);
}

/* Minimal PCM WAV (16-bit mono 8000 Hz, 16 bytes of PCM) */
static size_t build_pcm_wav(BYTE *buf)
{
    memset(buf, 0, 64);
    memcpy(buf + 0, "RIFF", 4); put_le32(buf + 4, 52); memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4); put_le32(buf + 16, 16);
    put_le16(buf + 20, 1); put_le16(buf + 22, 1);
    put_le32(buf + 24, 8000); put_le32(buf + 28, 16000);
    put_le16(buf + 32, 2); put_le16(buf + 34, 16);
    memcpy(buf + 36, "data", 4); put_le32(buf + 40, 16);
    return 60;
}

/* ================================================================== Mock IMFByteStream */
typedef struct MemBS {
    IMFByteStream iface;
    IMFByteStreamVtbl vtbl;
    volatile LONG refs;
    const BYTE *data;
    size_t len;
    size_t pos;
    int av_in_caps;
    int av_in_read;
    int fail_len;
    IUnknown *drop_in_seek;
    int drop_in_seek_count;
    void *ro_page_in_read;
    DWORD_PTR record_sp_in_setpos;
} MemBS;

static HRESULT WINAPI mbs_qi(IMFByteStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFByteStream)) {
        *o = s; s->lpVtbl->AddRef(s); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mbs_ar(IMFByteStream *s) { return (ULONG)InterlockedIncrement(&((MemBS *)s)->refs); }
static ULONG WINAPI mbs_rel(IMFByteStream *s) { return (ULONG)InterlockedDecrement(&((MemBS *)s)->refs); }
static HRESULT WINAPI mbs_caps(IMFByteStream *s, DWORD *c)
{
    MemBS *b = (MemBS *)s;
    if (b->av_in_caps) { *(volatile int *)0 = 1; }
    *c = MFBYTESTREAM_IS_READABLE | MFBYTESTREAM_IS_SEEKABLE;
    return S_OK;
}
static HRESULT WINAPI mbs_len(IMFByteStream *s, QWORD *l)
{
    MemBS *b = (MemBS *)s;
    if (b->drop_in_seek && b->drop_in_seek_count == 0) {
        b->drop_in_seek_count++;
        IUnknown *u = b->drop_in_seek;
        b->drop_in_seek = NULL;
        u->lpVtbl->Release(u);
    }
    if (b->ro_page_in_read) {
        DWORD old = 0;
        VirtualProtect(b->ro_page_in_read, 4096, PAGE_READONLY, &old);
    }
    if (b->fail_len) return E_FAIL;
    *l = b->len;
    return S_OK;
}
static HRESULT WINAPI mbs_setlen(IMFByteStream *s, QWORD l) { (void)s; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI mbs_getpos(IMFByteStream *s, QWORD *p) { *p = ((MemBS *)s)->pos; return S_OK; }
static HRESULT WINAPI mbs_setpos(IMFByteStream *s, QWORD p)
{
    MemBS *b = (MemBS *)s;
    volatile BYTE local_probe = 0;
    b->record_sp_in_setpos = (DWORD_PTR)&local_probe;
    b->pos = (size_t)p;
    if (b->drop_in_seek && b->drop_in_seek_count == 0) {
        b->drop_in_seek_count++;
        IUnknown *u = b->drop_in_seek;
        b->drop_in_seek = NULL;
        u->lpVtbl->Release(u);
    }
    if (b->ro_page_in_read) {
        DWORD old = 0;
        VirtualProtect(b->ro_page_in_read, 4096, PAGE_READONLY, &old);
    }
    return S_OK;
}
static HRESULT WINAPI mbs_eos(IMFByteStream *s, BOOL *e) { MemBS *b = (MemBS *)s; *e = b->pos >= b->len; return S_OK; }
static HRESULT WINAPI mbs_read(IMFByteStream *s, BYTE *pb, ULONG cb, ULONG *got)
{
    MemBS *b = (MemBS *)s;
    if (b->av_in_read) { *(volatile int *)0 = 1; }
    if (b->drop_in_seek && b->drop_in_seek_count == 0) {
        b->drop_in_seek_count++;
        IUnknown *u = b->drop_in_seek;
        b->drop_in_seek = NULL;
        u->lpVtbl->Release(u);
    }
    if (b->ro_page_in_read) {
        DWORD old = 0;
        VirtualProtect(b->ro_page_in_read, 4096, PAGE_READONLY, &old);
    }
    size_t rem = b->pos < b->len ? b->len - b->pos : 0;
    ULONG n = (ULONG)(rem < cb ? rem : cb);
    if (n) memcpy(pb, b->data + b->pos, n);
    b->pos += n;
    *got = n;
    return S_OK;
}
static HRESULT WINAPI mbs_bread(IMFByteStream *s, BYTE *p, ULONG c, IMFAsyncCallback *cb, IUnknown *st) { (void)s;(void)p;(void)c;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_eread(IMFByteStream *s, IMFAsyncResult *r, ULONG *g) { (void)s;(void)r;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI mbs_write(IMFByteStream *s, const BYTE *p, ULONG c, ULONG *w) { (void)s;(void)p;(void)c;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mbs_bwrite(IMFByteStream *s, const BYTE *p, ULONG c, IMFAsyncCallback *cb, IUnknown *st) { (void)s;(void)p;(void)c;(void)cb;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mbs_ewrite(IMFByteStream *s, IMFAsyncResult *r, ULONG *w) { (void)s;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mbs_seek(IMFByteStream *s, MFBYTESTREAM_SEEK_ORIGIN o, LONGLONG off, DWORD f, QWORD *p)
{
    (void)f; MemBS *b = (MemBS *)s;
    LONGLONG np = (o == msoCurrent) ? (LONGLONG)b->pos + off : off;
    if (np < 0) np = 0;
    b->pos = (size_t)np;
    if (p) *p = b->pos;
    return S_OK;
}
static HRESULT WINAPI mbs_flush(IMFByteStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI mbs_close(IMFByteStream *s) { (void)s; return S_OK; }

static void mbs_init(MemBS *b, const BYTE *data, size_t len)
{
    memset(b, 0, sizeof(*b));
    b->vtbl.QueryInterface = mbs_qi;
    b->vtbl.AddRef = mbs_ar;
    b->vtbl.Release = mbs_rel;
    b->vtbl.GetCapabilities = mbs_caps;
    b->vtbl.GetLength = mbs_len;
    b->vtbl.SetLength = mbs_setlen;
    b->vtbl.GetCurrentPosition = mbs_getpos;
    b->vtbl.SetCurrentPosition = mbs_setpos;
    b->vtbl.IsEndOfStream = mbs_eos;
    b->vtbl.Read = mbs_read;
    b->vtbl.BeginRead = mbs_bread;
    b->vtbl.EndRead = mbs_eread;
    b->vtbl.Write = mbs_write;
    b->vtbl.BeginWrite = mbs_bwrite;
    b->vtbl.EndWrite = mbs_ewrite;
    b->vtbl.Seek = mbs_seek;
    b->vtbl.Flush = mbs_flush;
    b->vtbl.Close = mbs_close;
    b->iface.lpVtbl = &b->vtbl;
    b->refs = 1;
    b->data = data;
    b->len = len;
}

/* ================================================================== T1: H16C-1 WavSourceReader stack guard */
static DWORD_PTR current_stack_limit(void)
{
#if defined(_M_X64) || defined(__x86_64__)
    DWORD_PTR lim;
    __asm__ volatile("movq %%gs:0x10, %0" : "=r"(lim));
    return lim;
#else
    DWORD_PTR lim;
    __asm__ volatile("movl %%fs:0x08, %0" : "=r"(lim));
    return lim;
#endif
}

static volatile LONG g_wav_stack_ok = 0;
static volatile DWORD_PTR g_wav_stack_delta = 0;

__attribute__((noinline))
static void wav_stack_descend(MemBS *bs, int depth)
{
    volatile BYTE pad[256];
    pad[0] = (BYTE)depth;
    DWORD_PTR lim = current_stack_limit();
    DWORD_PTR sp = (DWORD_PTR)&pad[0];
    if (sp > lim + 2048 && depth < 1024) {
        wav_stack_descend(bs, depth + 1);
        return;
    }
    bs->record_sp_in_setpos = 0;
    IMFSourceReader *sr = NULL;
    HRESULT hr = MFCreateSourceReaderFromByteStream(&bs->iface, NULL, &sr);
    if (SUCCEEDED(hr) && sr) {
        DWORD_PTR used = (bs->record_sp_in_setpos && sp > bs->record_sp_in_setpos)
                         ? (sp - bs->record_sp_in_setpos) : 0xFFFFu;
        g_wav_stack_delta = used;
        /* Golden WavSourceReader::open has two 8 KiB stack arrays (>16 KiB delta); fixed has one 2 KiB array (< 6 KiB total delta) */
        if (used > 0 && used < 6144) InterlockedExchange(&g_wav_stack_ok, 1);
        IMFSourceReader_Release(sr);
    }
}

static LPVOID g_main_fiber = NULL;
static void WINAPI wav_stack_fiber(void *arg)
{
    MemBS *bs = (MemBS *)arg;
    wav_stack_descend(bs, 0);
    SwitchToFiber(g_main_fiber);
}

static int run_wav_stack_child(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);
    BYTE wav[64];
    size_t wlen = build_pcm_wav(wav);
    MemBS bs;
    mbs_init(&bs, wav, wlen);
    /* Warm up MF/libs_once on main thread first so fiber StackLimit stays untouched */
    IMFSourceReader *warm = NULL;
    MFCreateSourceReaderFromByteStream(&bs.iface, NULL, &warm);
    if (warm) IMFSourceReader_Release(warm);
    bs.pos = 0;
    /* Fiber stack has real MEM_RESERVE below its guard pages; a >= 16 KiB unprobed frame skips right over them */
    g_main_fiber = ConvertThreadToFiber(NULL);
    LPVOID f = g_main_fiber ? CreateFiberEx(4096, 131072, 0, wav_stack_fiber, &bs) : NULL;
    if (!f) return 11;
    SwitchToFiber(f);
    DeleteFiber(f);
    MFShutdown();
    CoUninitialize();
    if (InterlockedCompareExchange(&g_wav_stack_ok, 0, 0)) {
        printf("TEST_H16C_MED_1440 WAV_STACK OK (stack_delta=%lu)\n", (unsigned long)g_wav_stack_delta);
        return 0;
    }
    printf("FAIL: H16C-1 WavSourceReader::open stack_delta=%lu (>= 6144 bytes!)\n", (unsigned long)g_wav_stack_delta);
    return 12;
}

/* ================================================================== Mock D3D11 Device / Context / Texture */
struct FakeD3D11Dev;
struct FakeD3D11Ctx;
struct FakeD3D11Tex;

typedef struct FakeD3D11Ctx {
    void *lpVtbl;
    volatile LONG refs;
    void *map_pdata;
    UINT map_pitch;
    LONG map_count;
    LONG unmap_count;
    void *ro_page_in_map;
    LONG copy_region_count;
} FakeD3D11Ctx;

typedef struct FakeD3D11Tex {
    void *lpVtbl;
    volatile LONG refs;
    struct FakeD3D11Dev *dev;
    D3D11_TEXTURE2D_DESC desc;
    void *ro_page_in_qi;
} FakeD3D11Tex;

typedef struct FakeD3D11Dev {
    void *lpVtbl;
    volatile LONG refs;
    FakeD3D11Ctx *ctx;
    FakeD3D11Tex *ret_tex;
    IUnknown *drop_in_qi;
} FakeD3D11Dev;

static HRESULT WINAPI fd_qi(void *s, REFIID r, void **o)
{
    FakeD3D11Dev *d = (FakeD3D11Dev *)s;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_ID3D11Device)) {
        *o = s;
        InterlockedIncrement(&d->refs);
        if (d->drop_in_qi) {
            IUnknown *u = d->drop_in_qi;
            d->drop_in_qi = NULL;
            u->lpVtbl->Release(u);
        }
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fd_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeD3D11Dev *)s)->refs); }
static ULONG WINAPI fd_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeD3D11Dev *)s)->refs); }
static HRESULT WINAPI fd_create_tex2d(void *s, const D3D11_TEXTURE2D_DESC *desc, const void *init, void **out)
{
    (void)desc; (void)init;
    FakeD3D11Dev *d = (FakeD3D11Dev *)s;
    if (!d->ret_tex) { *out = NULL; return E_FAIL; }
    InterlockedIncrement(&d->ret_tex->refs);
    *out = d->ret_tex;
    return S_OK;
}
static void WINAPI fd_imm_ctx(void *s, void **out)
{
    FakeD3D11Dev *d = (FakeD3D11Dev *)s;
    InterlockedIncrement(&d->ctx->refs);
    *out = d->ctx;
}
static void *g_fd_vtbl[48];

static HRESULT WINAPI fc_qi(void *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&((FakeD3D11Ctx *)s)->refs); return S_OK; }
static ULONG WINAPI fc_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeD3D11Ctx *)s)->refs); }
static ULONG WINAPI fc_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeD3D11Ctx *)s)->refs); }
static HRESULT WINAPI fc_map(void *s, void *res, UINT sub, UINT mt, UINT fl, D3D11_MAPPED_SUBRESOURCE *m)
{
    (void)res; (void)sub; (void)mt; (void)fl;
    FakeD3D11Ctx *c = (FakeD3D11Ctx *)s;
    c->map_count++;
    m->pData = c->map_pdata;
    m->RowPitch = c->map_pitch;
    m->DepthPitch = c->map_pitch * 4;
    if (c->ro_page_in_map) {
        DWORD old = 0;
        VirtualProtect(c->ro_page_in_map, 4096, PAGE_READONLY, &old);
    }
    return S_OK;
}
static void WINAPI fc_unmap(void *s, void *res, UINT sub)
{
    (void)res; (void)sub;
    ((FakeD3D11Ctx *)s)->unmap_count++;
}
static void WINAPI fc_copy_reg(void *s, void *a, UINT b, UINT c, UINT d, UINT e, void *f, UINT g, const void *h)
{
    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;(void)h;
    ((FakeD3D11Ctx *)s)->copy_region_count++;
}
static void WINAPI fc_update(void *s, void *a, UINT b, const void *c, const void *d, UINT e, UINT f)
{
    (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;
}
static void *g_fc_vtbl[56];

static HRESULT WINAPI ft_qi(void *s, REFIID r, void **o)
{
    FakeD3D11Tex *t = (FakeD3D11Tex *)s;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_ID3D11Texture2D)) {
        *o = s;
        InterlockedIncrement(&t->refs);
        if (t->ro_page_in_qi) {
            DWORD old = 0;
            VirtualProtect(t->ro_page_in_qi, 4096, PAGE_READONLY, &old);
        }
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ft_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeD3D11Tex *)s)->refs); }
static ULONG WINAPI ft_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeD3D11Tex *)s)->refs); }
static void WINAPI ft_get_dev(void *s, void **out)
{
    FakeD3D11Tex *t = (FakeD3D11Tex *)s;
    InterlockedIncrement(&t->dev->refs);
    *out = t->dev;
}
static void WINAPI ft_get_desc(void *s, D3D11_TEXTURE2D_DESC *d) { *d = ((FakeD3D11Tex *)s)->desc; }
static void *g_ft_vtbl[16];

static void init_fake_d3d_vtbls(void)
{
    memset(g_fd_vtbl, 0, sizeof g_fd_vtbl);
    g_fd_vtbl[0] = (void *)fd_qi; g_fd_vtbl[1] = (void *)fd_ar; g_fd_vtbl[2] = (void *)fd_rel;
    g_fd_vtbl[5] = (void *)fd_create_tex2d;
    g_fd_vtbl[40] = (void *)fd_imm_ctx;

    memset(g_fc_vtbl, 0, sizeof g_fc_vtbl);
    g_fc_vtbl[0] = (void *)fc_qi; g_fc_vtbl[1] = (void *)fc_ar; g_fc_vtbl[2] = (void *)fc_rel;
    g_fc_vtbl[14] = (void *)fc_map; g_fc_vtbl[15] = (void *)fc_unmap;
    g_fc_vtbl[46] = (void *)fc_copy_reg; g_fc_vtbl[48] = (void *)fc_update;

    memset(g_ft_vtbl, 0, sizeof g_ft_vtbl);
    g_ft_vtbl[0] = (void *)ft_qi; g_ft_vtbl[1] = (void *)ft_ar; g_ft_vtbl[2] = (void *)ft_rel;
    g_ft_vtbl[3] = (void *)ft_get_dev; g_ft_vtbl[10] = (void *)ft_get_desc;
}

/* Mock IUnknown that drops a target COM object inside AddRef */
typedef struct DropUnk {
    IUnknown iface;
    volatile LONG refs;
    IUnknown *drop_in_ar;
} DropUnk;
static HRESULT WINAPI du_qi(IUnknown *s, REFIID r, void **o) { if (IsEqualIID(r, &IID_IUnknown)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI du_ar(IUnknown *s)
{
    DropUnk *u = (DropUnk *)s;
    ULONG r = (ULONG)InterlockedIncrement(&u->refs);
    if (u->drop_in_ar) {
        IUnknown *t = u->drop_in_ar;
        u->drop_in_ar = NULL;
        t->lpVtbl->Release(t);
    }
    return r;
}
static ULONG WINAPI du_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DropUnk *)s)->refs); }
static IUnknownVtbl g_du_vtbl = { du_qi, du_ar, du_rel };

/* Mock IMF2DBuffer2 for TwoD::Copy2DTo SelfPin test */
typedef struct Fake2DBuf2 {
    void *lpVtbl;
    volatile LONG refs;
    BYTE buf[64];
    IUnknown *drop_in_lock2dsize;
    FakeD3D11Tex *watch_tex;
    LONG tex_refs_in_unlock;
} Fake2DBuf2;
static HRESULT WINAPI f2d_qi(void *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&((Fake2DBuf2 *)s)->refs); return S_OK; }
static ULONG WINAPI f2d_ar(void *s) { return (ULONG)InterlockedIncrement(&((Fake2DBuf2 *)s)->refs); }
static ULONG WINAPI f2d_rel(void *s) { return (ULONG)InterlockedDecrement(&((Fake2DBuf2 *)s)->refs); }
static HRESULT WINAPI f2d_lock2d(void *s, BYTE **p, LONG *pt) { *p = ((Fake2DBuf2 *)s)->buf; *pt = 16; return S_OK; }
static HRESULT WINAPI f2d_unlock2d(void *s)
{
    Fake2DBuf2 *b = (Fake2DBuf2 *)s;
    if (b->watch_tex) b->tex_refs_in_unlock = b->watch_tex->refs;
    return S_OK;
}
static HRESULT WINAPI f2d_stub_ok(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI f2d_lock2dsize(void *s, DWORD fl, BYTE **sc, LONG *pt, BYTE **st, DWORD *len)
{
    (void)fl;
    Fake2DBuf2 *b = (Fake2DBuf2 *)s;
    if (b->drop_in_lock2dsize) {
        IUnknown *u = b->drop_in_lock2dsize;
        b->drop_in_lock2dsize = NULL;
        u->lpVtbl->Release(u);
    }
    *sc = b->buf; *pt = 16; *st = b->buf; *len = 64;
    return S_OK;
}
static void *g_f2d_vtbl[12];

/* ================================================================== T2, T3, T4: mfdxgi.cpp */
static void test_t2_t3_t4_mfdxgi(void)
{
    g_wd_stage = "T2_mfdxgi_selfpin";
    if (!pMFCreateDXGIDeviceManager || !pMFCreateDXGISurfaceBuffer) {
        CHECK(0, "MFCreateDXGIDeviceManager/SurfaceBuffer missing");
        return;
    }

    /* T2a: DeviceManager::ResetDevice SelfPin */
    {
        UINT tok = 0;
        IMFDXGIDeviceManager *mgr = NULL;
        HRESULT hr = pMFCreateDXGIDeviceManager(&tok, &mgr);
        CHECK(SUCCEEDED(hr) && mgr, "T2a MFCreateDXGIDeviceManager hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mgr) {
            FakeD3D11Ctx ctx = { g_fc_vtbl, 1, NULL, 16, 0, 0, NULL };
            FakeD3D11Dev dev = { g_fd_vtbl, 1, &ctx, NULL, (IUnknown *)mgr };
            hr = IMFDXGIDeviceManager_ResetDevice(mgr, (IUnknown *)&dev, tok);
            CHECK(hr == S_OK, "T2a ResetDevice SelfPin hr=0x%08lx", (unsigned long)hr);
            /* On golden, ~DeviceManager ran before h_.reset(d), leaking dev (refs==2). Fixed -> refs==1. */
            CHECK(dev.refs == 1, "H16C-4 DeviceManager::ResetDevice SelfPin leaked dev refs=%ld (want 1)", (long)dev.refs);
        }
    }

    /* T2b: DxgiIface::SetUnknown SelfPin */
    {
        BYTE px[64]; memset(px, 0x33, sizeof px);
        FakeD3D11Ctx ctx = { g_fc_vtbl, 1, px, 16, 0, 0, NULL };
        FakeD3D11Dev dev = { g_fd_vtbl, 1, &ctx, NULL, NULL };
        FakeD3D11Tex tex = { g_ft_vtbl, 1, &dev, { 4, 4, 1, 1, 87, 1, 0, D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ | D3D11_CPU_ACCESS_WRITE, 0 }, NULL };
        IMFMediaBuffer *mb = NULL;
        HRESULT hr = pMFCreateDXGISurfaceBuffer(&T_IID_ID3D11Texture2D, (IUnknown *)&tex, 0, FALSE, &mb);
        CHECK(SUCCEEDED(hr) && mb, "T2b MFCreateDXGISurfaceBuffer hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mb) {
            IMFDXGIBuffer *db = NULL;
            hr = IMFMediaBuffer_QueryInterface(mb, &T_IID_IMFDXGIBuffer, (void **)&db);
            IMFMediaBuffer_Release(mb); /* db holds the sole ref on DxgiBuffer */
            CHECK(SUCCEEDED(hr) && db, "T2b QI IMFDXGIBuffer hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && db) {
                DropUnk unk = { { &g_du_vtbl }, 1, (IUnknown *)db };
                hr = IMFDXGIBuffer_SetUnknown(db, &T_TEST_KEY, &unk.iface);
                CHECK(hr == S_OK, "T2b SetUnknown SelfPin hr=0x%08lx", (unsigned long)hr);
                /* On golden, ~DxgiBuffer ran inside unk->AddRef, then SetUnknown pushed into freed private_, leaking unk (refs==2). */
                CHECK(unk.refs == 1, "H16C-4 DxgiIface::SetUnknown SelfPin leaked unk refs=%ld (want 1)", (long)unk.refs);
                CHECK(tex.refs == 1, "T2b tex refs=%ld (want 1)", (long)tex.refs);
            }
        }
    }

    /* T2c: TwoD::Copy2DTo SelfPin */
    {
        memset(g_f2d_vtbl, 0, sizeof g_f2d_vtbl);
        g_f2d_vtbl[0] = (void *)f2d_qi; g_f2d_vtbl[1] = (void *)f2d_ar; g_f2d_vtbl[2] = (void *)f2d_rel;
        g_f2d_vtbl[3] = (void *)f2d_lock2d; g_f2d_vtbl[4] = (void *)f2d_unlock2d;
        for (int i = 5; i < 11; i++) g_f2d_vtbl[i] = (void *)f2d_stub_ok;
        g_f2d_vtbl[10] = (void *)f2d_lock2dsize;

        BYTE px[64]; memset(px, 0x44, sizeof px);
        FakeD3D11Ctx ctx = { g_fc_vtbl, 1, px, 16, 0, 0, NULL };
        FakeD3D11Dev dev = { g_fd_vtbl, 1, &ctx, NULL, NULL };
        FakeD3D11Tex tex = { g_ft_vtbl, 1, &dev, { 4, 4, 1, 1, 87, 1, 0, D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ | D3D11_CPU_ACCESS_WRITE, 0 }, NULL };
        IMFMediaBuffer *mb = NULL;
        HRESULT hr = pMFCreateDXGISurfaceBuffer(&T_IID_ID3D11Texture2D, (IUnknown *)&tex, 0, FALSE, &mb);
        if (SUCCEEDED(hr) && mb) {
            IMF2DBuffer2 *twod = NULL;
            hr = IMFMediaBuffer_QueryInterface(mb, &T_IID_IMF2DBuffer2, (void **)&twod);
            IMFMediaBuffer_Release(mb); /* twod holds the sole ref */
            if (SUCCEEDED(hr) && twod) {
                Fake2DBuf2 dst;
                memset(&dst, 0, sizeof dst);
                dst.lpVtbl = g_f2d_vtbl;
                dst.refs = 1;
                dst.drop_in_lock2dsize = (IUnknown *)twod;
                dst.watch_tex = &tex;
                hr = IMF2DBuffer2_Copy2DTo(twod, (IMF2DBuffer2 *)&dst);
                CHECK(hr == S_OK, "T2c Copy2DTo SelfPin hr=0x%08lx", (unsigned long)hr);
                /* tex must still be alive (>=2) during dst->Unlock2D(), then dropped to 1 after Copy2DTo returns */
                CHECK(dst.tex_refs_in_unlock >= 2, "H16C-4 TwoD::Copy2DTo freed src before Unlock2D! tex_refs=%ld", (long)dst.tex_refs_in_unlock);
                CHECK(tex.refs == 1, "T2c tex refs=%ld (want 1)", (long)tex.refs);
                CHECK(ctx.unmap_count == 1, "T2c unmap_count=%ld (want 1)", (long)ctx.unmap_count);
            }
        }
    }

    /* T3: H16C-13 tt_mf_d3d11_write unprobed m.pData + missing unmap */
    g_wd_stage = "T3_d3d11_write";
    {
        BYTE avi[512];
        size_t alen = build_raw_avi(avi);
        MemBS bs;
        mbs_init(&bs, avi, alen);

        /* Allocate a PAGE_READONLY page as m.pData for a DYNAMIC texture so tt_mf_d3d11_write tries to write it */
        BYTE *ro_map = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro_map != NULL, "T3 VirtualAlloc ro_map");
        FakeD3D11Ctx ctx = { g_fc_vtbl, 1, ro_map, 16, 0, 0, NULL };
        FakeD3D11Dev dev = { g_fd_vtbl, 1, &ctx, NULL, NULL };
        FakeD3D11Tex tex = { g_ft_vtbl, 1, &dev, { 4, 4, 1, 1, 87, 1, 0, D3D11_USAGE_DYNAMIC, D3D11_BIND_SHADER_RESOURCE, D3D11_CPU_ACCESS_WRITE, 0 }, NULL };
        dev.ret_tex = &tex;

        UINT tok = 0;
        IMFDXGIDeviceManager *mgr = NULL;
        HRESULT hr = pMFCreateDXGIDeviceManager(&tok, &mgr);
        if (SUCCEEDED(hr) && mgr) {
            IMFDXGIDeviceManager_ResetDevice(mgr, (IUnknown *)&dev, tok);
            IMFAttributes *attrs = NULL;
            MFCreateAttributes(&attrs, 1);
            IMFAttributes_SetUnknown(attrs, &T_MF_SOURCE_READER_D3D_MGR, (IUnknown *)mgr);
            IMFSourceReader *sr = NULL;
            hr = MFCreateSourceReaderFromByteStream(&bs.iface, attrs, &sr);
            IMFAttributes_Release(attrs);
            CHECK(SUCCEEDED(hr) && sr, "T3 MFCreateSourceReader hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && sr) {
                IMFMediaType *vmt = NULL;
                MFCreateMediaType(&vmt);
                IMFMediaType_SetGUID(vmt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
                IMFMediaType_SetGUID(vmt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
                IMFSourceReader_SetCurrentMediaType(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, NULL, vmt);
                IMFMediaType_Release(vmt);

                DWORD idx = 0, fl = 0; LONGLONG ts = 0; IMFSample *smp = NULL;
                SehCtx sc = {};
                TlsSetValue(g_seh_tls, &sc);
                sc.catch_av = 1;
                InterlockedExchange(&sc.armed, 1);
                if (setjmp(sc.jb) == 0) {
                    hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_VIDEO_STREAM, 0, &idx, &fl, &ts, &smp);
                }
                InterlockedExchange(&sc.armed, 0);
                TlsSetValue(g_seh_tls, NULL);
                if (smp) IMFSample_Release(smp);
                /* On golden, copy_rows crashes writing PAGE_READONLY m.pData and skips unmap! */
                CHECK(sc.caught == 0, "H16C-13 tt_mf_d3d11_write faulted! code=0x%08lx", (unsigned long)sc.caught);
                CHECK(ctx.map_count >= 1, "T3 expected Map called, got %ld", (long)ctx.map_count);
                CHECK(ctx.unmap_count == ctx.map_count, "H16C-13 tt_mf_d3d11_write skipped Unmap! map=%ld unmap=%ld", (long)ctx.map_count, (long)ctx.unmap_count);
                IMFSourceReader_Release(sr);
            }
            IMFDXGIDeviceManager_Release(mgr);
        }
        if (ro_map) VirtualFree(ro_map, 0, MEM_RELEASE);
    }

    /* T4: H16C-9 mfdxgi post-AppCall raw writes */
    g_wd_stage = "T4_mfdxgi_postcb";
    {
        /* T4a: MFCreateDXGISurfaceBuffer out page flipped to PAGE_READONLY during QI */
        IMFMediaBuffer **out_pg = (IMFMediaBuffer **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FakeD3D11Ctx ctx = { g_fc_vtbl, 1, NULL, 16, 0, 0, NULL };
        FakeD3D11Dev dev = { g_fd_vtbl, 1, &ctx, NULL, NULL };
        FakeD3D11Tex tex = { g_ft_vtbl, 1, &dev, { 4, 4, 1, 1, 87, 1, 0, D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ | D3D11_CPU_ACCESS_WRITE, 0 }, out_pg };
        HRESULT hr = pMFCreateDXGISurfaceBuffer(&T_IID_ID3D11Texture2D, (IUnknown *)&tex, 0, FALSE, out_pg);
        CHECK(hr == E_POINTER, "H16C-9 MFCreateDXGISurfaceBuffer RO out hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
        CHECK(tex.refs == 1, "H16C-9 MFCreateDXGISurfaceBuffer leaked DxgiBuffer/tex refs=%ld", (long)tex.refs);
        VirtualFree(out_pg, 0, MEM_RELEASE);

        /* T4b: DxgiBuffer::Lock2D & Lock out page flipped to PAGE_READONLY during Map */
        BYTE px[64]; memset(px, 0x22, sizeof px);
        BYTE **scan_pg = (BYTE **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FakeD3D11Ctx ctx2 = { g_fc_vtbl, 1, px, 16, 0, 0, scan_pg };
        FakeD3D11Dev dev2 = { g_fd_vtbl, 1, &ctx2, NULL, NULL };
        FakeD3D11Tex tex2 = { g_ft_vtbl, 1, &dev2, { 4, 4, 1, 1, 87, 1, 0, D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ | D3D11_CPU_ACCESS_WRITE, 0 }, NULL };
        IMFMediaBuffer *mb = NULL;
        hr = pMFCreateDXGISurfaceBuffer(&T_IID_ID3D11Texture2D, (IUnknown *)&tex2, 0, FALSE, &mb);
        if (SUCCEEDED(hr) && mb) {
            IMF2DBuffer2 *twod = NULL;
            IMFMediaBuffer_QueryInterface(mb, &T_IID_IMF2DBuffer2, (void **)&twod);
            if (twod) {
                LONG pitch = 0;
                hr = IMF2DBuffer2_Lock2D(twod, scan_pg, &pitch);
                CHECK(hr == E_POINTER, "H16C-9 Lock2D RO scan0 hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
                CHECK(ctx2.unmap_count == ctx2.map_count && ctx2.map_count == 1,
                      "H16C-9 Lock2D RO scan0 did not rollback unmap (map=%ld unmap=%ld)", (long)ctx2.map_count, (long)ctx2.unmap_count);
                IMF2DBuffer2_Release(twod);
            }
            DWORD old = 0;
            VirtualProtect(scan_pg, 4096, PAGE_READWRITE, &old);
            hr = IMFMediaBuffer_Lock(mb, scan_pg, NULL, NULL);
            CHECK(hr == E_POINTER, "H16C-9 Lock RO data hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
            CHECK(ctx2.unmap_count == ctx2.map_count && ctx2.map_count == 2,
                  "H16C-9 Lock RO data did not rollback unmap (map=%ld unmap=%ld)", (long)ctx2.map_count, (long)ctx2.unmap_count);
            IMFMediaBuffer_Release(mb);
        }
        /* T4c (review #2): Lock2DSize(LOCK_WRITE) on DEFAULT texture with RO scan0 must unmap(0) without CopySubresourceRegion */
        DWORD old2 = 0;
        VirtualProtect(scan_pg, 4096, PAGE_READWRITE, &old2);
        FakeD3D11Ctx ctx3 = { g_fc_vtbl, 1, px, 16, 0, 0, scan_pg, 0 };
        FakeD3D11Dev dev3 = { g_fd_vtbl, 1, &ctx3, NULL, NULL };
        FakeD3D11Tex stg3 = { g_ft_vtbl, 1, &dev3, { 4, 4, 1, 1, 87, 1, 0, D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ | D3D11_CPU_ACCESS_WRITE, 0 }, NULL };
        FakeD3D11Tex tex3 = { g_ft_vtbl, 1, &dev3, { 4, 4, 1, 1, 87, 1, 0, D3D11_USAGE_DEFAULT, D3D11_BIND_SHADER_RESOURCE, 0, 0 }, NULL };
        dev3.ret_tex = &stg3;
        IMFMediaBuffer *mb3 = NULL;
        hr = pMFCreateDXGISurfaceBuffer(&T_IID_ID3D11Texture2D, (IUnknown *)&tex3, 0, FALSE, &mb3);
        if (SUCCEEDED(hr) && mb3) {
            IMF2DBuffer2 *twod3 = NULL;
            IMFMediaBuffer_QueryInterface(mb3, &T_IID_IMF2DBuffer2, (void **)&twod3);
            if (twod3) {
                LONG pitch3 = 0; BYTE *start3 = NULL; DWORD len3 = 0;
                hr = IMF2DBuffer2_Lock2DSize(twod3, 2 /* LOCK_WRITE */, scan_pg, &pitch3, &start3, &len3);
                CHECK(hr == E_POINTER, "T4c Lock2DSize(LOCK_WRITE) RO scan0 hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
                CHECK(ctx3.unmap_count == 1 && ctx3.copy_region_count == 0,
                      "T4c Lock2DSize(LOCK_WRITE) failed poke must NOT CopySubresourceRegion! unmap=%ld copy=%ld",
                      (long)ctx3.unmap_count, (long)ctx3.copy_region_count);
                IMF2DBuffer2_Release(twod3);
            }
            IMFMediaBuffer_Release(mb3);
        }
        VirtualFree(scan_pg, 0, MEM_RELEASE);
    }
}

/* ================================================================== T5: H16C-6 mfav.cpp */
static void test_t5_mfav(void)
{
    g_wd_stage = "T5_mfav";
    IMFSourceResolver *res = NULL;
    HRESULT hr = MFCreateSourceResolver(&res);
    CHECK(SUCCEEDED(hr) && res, "T5 MFCreateSourceResolver hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !res) return;

    BYTE avi[512];
    size_t alen = build_raw_avi(avi);

    /* T5a: NX GetCapabilities slot in IMFByteStream */
    {
        MemBS bs;
        mbs_init(&bs, avi, alen);
        bs.vtbl.GetCapabilities = (HRESULT (WINAPI *)(IMFByteStream *, DWORD *))(void *)g_nx_page;
        MF_OBJECT_TYPE ot = MF_OBJECT_INVALID;
        IUnknown *obj = NULL;
        hr = IMFSourceResolver_CreateObjectFromByteStream(res, &bs.iface, L"test.avi", MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &obj);
        CHECK(FAILED(hr) && !obj, "H16C-6 mfav NX GetCapabilities hr=0x%08lx", (unsigned long)hr);
        if (obj) IUnknown_Release(obj);
    }

    /* T5b: AV inside IMFByteStream::Read via SourceResolver (no outer AppCall in mfsource.cpp:1700) */
    {
        MemBS bs;
        mbs_init(&bs, avi, alen);
        bs.av_in_read = 1;
        MF_OBJECT_TYPE ot = MF_OBJECT_INVALID;
        IUnknown *obj = NULL;
        SehCtx sc = {};
        TlsSetValue(g_seh_tls, &sc);
        sc.catch_av = 1;
        InterlockedExchange(&sc.armed, 1);
        if (setjmp(sc.jb) == 0) {
            IMFSourceResolver_CreateObjectFromByteStream(res, &bs.iface, L"test.avi", MF_RESOLUTION_MEDIASOURCE, NULL, &ot, &obj);
        }
        InterlockedExchange(&sc.armed, 0);
        TlsSetValue(g_seh_tls, NULL);
        if (obj) IUnknown_Release(obj);
        CHECK(sc.caught == EXCEPTION_ACCESS_VIOLATION, "H16C-6 mfav io_read AV caught=0x%08lx (want AV)", (unsigned long)sc.caught);
    }

    IMFSourceResolver_Release(res);
}

/* ================================================================== T6 & T7: mf_dxva_ifaces.h & mfreader.cpp */
typedef struct FakeMft {
    void *lpVtbl;
    volatile LONG refs;
    int av_in_release;
    IUnknown *drop_in_qi;
} FakeMft;
static HRESULT WINAPI fmft_qi(void *s, REFIID r, void **o)
{
    FakeMft *m = (FakeMft *)s;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFTransform)) {
        *o = s;
        InterlockedIncrement(&m->refs);
        if (m->drop_in_qi) {
            IUnknown *u = m->drop_in_qi;
            m->drop_in_qi = NULL;
            u->lpVtbl->Release(u);
        }
        return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fmft_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeMft *)s)->refs); }
static ULONG WINAPI fmft_rel(void *s)
{
    FakeMft *m = (FakeMft *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (m->av_in_release) { *(volatile int *)0 = 1; }
    return r;
}
static HRESULT WINAPI fmft_stub(void *s) { (void)s; return E_NOTIMPL; }
static void *g_fmft_vtbl[32];

/* Mock IMFMediaType that drops a COM target inside GetGUID */
typedef struct DropMt {
    void *lpVtbl;
    volatile LONG refs;
    IUnknown *drop_in_getguid;
} DropMt;
static HRESULT WINAPI dmt_qi(void *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&((DropMt *)s)->refs); return S_OK; }
static ULONG WINAPI dmt_ar(void *s) { return (ULONG)InterlockedIncrement(&((DropMt *)s)->refs); }
static ULONG WINAPI dmt_rel(void *s) { return (ULONG)InterlockedDecrement(&((DropMt *)s)->refs); }
static HRESULT WINAPI dmt_getguid(void *s, REFGUID k, GUID *v)
{
    DropMt *m = (DropMt *)s;
    if (m->drop_in_getguid) {
        IUnknown *u = m->drop_in_getguid;
        m->drop_in_getguid = NULL;
        u->lpVtbl->Release(u);
    }
    if (IsEqualGUID(k, &MF_MT_MAJOR_TYPE)) { *v = MFMediaType_Video; return S_OK; }
    if (IsEqualGUID(k, &MF_MT_SUBTYPE)) { *v = MFVideoFormat_RGB32; return S_OK; }
    return MF_E_ATTRIBUTENOTFOUND;
}
static HRESULT WINAPI dmt_copyall(void *s, IMFAttributes *dst) { (void)s; (void)dst; return S_OK; }
static HRESULT WINAPI dmt_stub(void *s) { (void)s; return MF_E_ATTRIBUTENOTFOUND; }
static void *g_dmt_vtbl[36];

/* Mock IMFMediaSource whose CreatePresentationDescriptor write-protects out_pg */
typedef struct FakeMediaSrc {
    void *lpVtbl;
    volatile LONG refs;
    void *ro_page_in_cpd;
    IMFPresentationDescriptor *pd;
} FakeMediaSrc;
static HRESULT WINAPI fms_qi(void *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaSource) || IsEqualIID(r, &IID_IMFMediaEventGenerator)) {
        *o = s; InterlockedIncrement(&((FakeMediaSrc *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fms_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeMediaSrc *)s)->refs); }
static ULONG WINAPI fms_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeMediaSrc *)s)->refs); }
static HRESULT WINAPI fms_chars(void *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI fms_cpd(void *s, IMFPresentationDescriptor **out)
{
    FakeMediaSrc *m = (FakeMediaSrc *)s;
    if (m->ro_page_in_cpd) {
        DWORD old = 0;
        VirtualProtect(m->ro_page_in_cpd, 4096, PAGE_READONLY, &old);
    }
    IMFPresentationDescriptor_AddRef(m->pd);
    *out = m->pd;
    return S_OK;
}
static HRESULT WINAPI fms_ok(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI fms_bge(void *s, IMFAsyncCallback *cb, IUnknown *st) { (void)s;(void)cb;(void)st; return S_OK; }
static void *g_fms_vtbl[16];

static void test_t6_t7_mfreader_comref(void)
{
    g_wd_stage = "T6_comref_drop";
    for (int i = 0; i < 32; i++) g_fmft_vtbl[i] = (void *)fmft_stub;
    g_fmft_vtbl[0] = (void *)fmft_qi; g_fmft_vtbl[1] = (void *)fmft_ar; g_fmft_vtbl[2] = (void *)fmft_rel;

    for (int i = 0; i < 36; i++) g_dmt_vtbl[i] = (void *)dmt_stub;
    g_dmt_vtbl[0] = (void *)dmt_qi; g_dmt_vtbl[1] = (void *)dmt_ar; g_dmt_vtbl[2] = (void *)dmt_rel;
    g_dmt_vtbl[10] = (void *)dmt_getguid; g_dmt_vtbl[32] = (void *)dmt_copyall;

    BYTE avi[512];
    size_t alen = build_raw_avi(avi);

    /* T6a: ComRef::drop() AV inside Release() must be caught via AppCall, not tt_host_fault_fatal */
    {
        MemBS bs; mbs_init(&bs, avi, alen);
        IMFSourceReader *sr = NULL;
        HRESULT hr = MFCreateSourceReaderFromByteStream(&bs.iface, NULL, &sr);
        CHECK(SUCCEEDED(hr) && sr, "T6a create sr hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && sr) {
            IMFSourceReaderEx_ *ex = NULL;
            hr = IMFSourceReader_QueryInterface(sr, &T_IID_IMFSourceReaderEx, (void **)&ex);
            if (SUCCEEDED(hr) && ex) {
                FakeMft mft = { g_fmft_vtbl, 1, 1, NULL };
                hr = ex->lpVtbl->AddTransformForStream(ex, MF_SOURCE_READER_FIRST_VIDEO_STREAM, (IUnknown *)&mft);
                CHECK(hr == S_OK, "T6a AddTransformForStream hr=0x%08lx", (unsigned long)hr);
                SehCtx sc = {};
                TlsSetValue(g_seh_tls, &sc);
                sc.catch_av = 1;
                InterlockedExchange(&sc.armed, 1);
                if (setjmp(sc.jb) == 0) {
                    ex->lpVtbl->RemoveAllTransformsForStream(ex, MF_SOURCE_READER_FIRST_VIDEO_STREAM);
                }
                InterlockedExchange(&sc.armed, 0);
                TlsSetValue(g_seh_tls, NULL);
                CHECK(sc.caught == EXCEPTION_ACCESS_VIOLATION, "H16C-6 ComRef::drop AV caught=0x%08lx (want AV)", (unsigned long)sc.caught);
                ex->lpVtbl->Release(ex);
            }
            IMFSourceReader_Release(sr);
        }
    }

    /* T7a: SourceReader::AddTransformForStream SelfPin */
    g_wd_stage = "T7_mfreader_selfpin";
    {
        MemBS bs; mbs_init(&bs, avi, alen);
        IMFSourceReader *sr = NULL;
        if (SUCCEEDED(MFCreateSourceReaderFromByteStream(&bs.iface, NULL, &sr)) && sr) {
            IMFSourceReaderEx_ *ex = NULL;
            IMFSourceReader_QueryInterface(sr, &T_IID_IMFSourceReaderEx, (void **)&ex);
            IMFSourceReader_Release(sr); /* ex holds the sole ref */
            if (ex) {
                FakeMft mft = { g_fmft_vtbl, 1, 0, (IUnknown *)ex };
                HRESULT hr = ex->lpVtbl->AddTransformForStream(ex, MF_SOURCE_READER_FIRST_VIDEO_STREAM, (IUnknown *)&mft);
                CHECK(hr == S_OK, "T7a AddTransformForStream SelfPin hr=0x%08lx", (unsigned long)hr);
                CHECK(mft.refs == 1, "H16C-4 SourceReader::AddTransformForStream SelfPin leaked mft refs=%ld (want 1)", (long)mft.refs);
                CHECK(bs.refs == 1, "T7a bs refs=%ld (want 1)", (long)bs.refs);
            }
        }
    }

    /* T7b: SourceReader::SetNativeMediaType SelfPin */
    {
        MemBS bs; mbs_init(&bs, avi, alen);
        IMFSourceReader *sr = NULL;
        if (SUCCEEDED(MFCreateSourceReaderFromByteStream(&bs.iface, NULL, &sr)) && sr) {
            IMFSourceReaderEx_ *ex = NULL;
            IMFSourceReader_QueryInterface(sr, &T_IID_IMFSourceReaderEx, (void **)&ex);
            IMFSourceReader_Release(sr);
            if (ex) {
                DropMt dmt = { g_dmt_vtbl, 1, (IUnknown *)ex };
                HRESULT hr = ex->lpVtbl->SetNativeMediaType(ex, MF_SOURCE_READER_FIRST_VIDEO_STREAM, (IMFMediaType *)&dmt, NULL);
                CHECK(hr == S_OK, "T7b SetNativeMediaType SelfPin hr=0x%08lx", (unsigned long)hr);
                CHECK(bs.refs == 1, "H16C-4 SourceReader::SetNativeMediaType SelfPin bs refs=%ld (want 1)", (long)bs.refs);
            }
        }
    }

    /* T7c: SourceReader::SetCurrentPosition SelfPin (unindexed MP3 so av_seek_frame invokes bs->GetLength/SetCurrentPosition/Read) */
    {
        size_t nframes = 800, flen = 417, mlen = nframes * flen;
        BYTE *mbuf = (BYTE *)calloc(1, mlen);
        CHECK(mbuf != NULL, "T7c calloc mp3");
        if (mbuf) {
            for (size_t i = 0; i < nframes; i++) {
                BYTE *f = mbuf + i * flen;
                f[0] = 0xFF; f[1] = 0xFB; f[2] = 0x90; f[3] = 0x00; /* MPEG-1 L3 128kbps 44.1kHz stereo */
            }
            MemBS bs; mbs_init(&bs, mbuf, mlen);
            IMFSourceReader *sr = NULL;
            if (SUCCEEDED(MFCreateSourceReaderFromByteStream(&bs.iface, NULL, &sr)) && sr) {
                bs.drop_in_seek = (IUnknown *)sr;
                PROPVARIANT pv;
                memset(&pv, 0, sizeof pv);
                pv.vt = VT_I8;
                pv.hVal.QuadPart = 150000000LL; /* 15s -> past 256 KiB AvIo block cache */
                static const GUID zguid = { 0 };
                HRESULT hr = IMFSourceReader_SetCurrentPosition(sr, &zguid, &pv);
                CHECK(SUCCEEDED(hr) || hr == E_FAIL, "T7c SetCurrentPosition SelfPin hr=0x%08lx", (unsigned long)hr);
                CHECK(bs.drop_in_seek_count == 1, "T7c SetCurrentPosition did not fire drop_in_seek (%d)", bs.drop_in_seek_count);
                CHECK(bs.refs == 1, "H16C-4 SourceReader::SetCurrentPosition SelfPin bs refs=%ld (want 1)", (long)bs.refs);
            }
            free(mbuf);
        }
    }

    /* T7e (review #1): SourceReader::ReadSample RO ts page must leave *sample == NULL (no dangling freed sample) */
    {
        size_t nframes = 800, flen = 417, mlen = nframes * flen;
        BYTE *mbuf = (BYTE *)calloc(1, mlen);
        LONGLONG *ts_pg = (LONGLONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (mbuf && ts_pg) {
            for (size_t i = 0; i < nframes; i++) {
                BYTE *f = mbuf + i * flen;
                f[0] = 0xFF; f[1] = 0xFB; f[2] = 0x90; f[3] = 0x00;
            }
            MemBS bs; mbs_init(&bs, mbuf, mlen);
            bs.fail_len = 1; /* bypass AvIo 256 KiB cache so ReadSample invokes bs->Read */
            IMFSourceReader *sr = NULL;
            if (SUCCEEDED(MFCreateSourceReaderFromByteStream(&bs.iface, NULL, &sr)) && sr) {
                bs.ro_page_in_read = ts_pg;
                DWORD actual = 0, sf = 0;
                IMFSample *smp = (IMFSample *)(uintptr_t)0x1234;
                /* Advance past initial 64 KiB AVIO buffer until ReadSample triggers bs->Read and write-protects ts_pg */
                HRESULT hr = S_OK;
                for (int k = 0; k < 256 && hr == S_OK; k++) {
                    smp = (IMFSample *)(uintptr_t)0x1234;
                    hr = IMFSourceReader_ReadSample(sr, MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &actual, &sf, ts_pg, &smp);
                    if (hr == S_OK && smp) { IMFSample_Release(smp); smp = NULL; }
                }
                CHECK(hr == E_POINTER, "T7e ReadSample RO ts hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
                CHECK(smp == NULL, "T7e ReadSample RO ts left dangling *sample=%p (want NULL)", (void *)smp);
                IMFSourceReader_Release(sr);
            }
        }
        if (ts_pg) VirtualFree(ts_pg, 0, MEM_RELEASE);
        free(mbuf);
    }

    /* T7d: MFCreateSourceReaderFromMediaSource post-AppCall raw write (H16C-9) + GenericSourceReader::SetCurrentMediaType SelfPin */
    g_wd_stage = "T7d_generic_reader";
    {
        for (int i = 0; i < 16; i++) g_fms_vtbl[i] = (void *)fms_ok;
        g_fms_vtbl[0] = (void *)fms_qi; g_fms_vtbl[1] = (void *)fms_ar; g_fms_vtbl[2] = (void *)fms_rel;
        g_fms_vtbl[4] = (void *)fms_bge; g_fms_vtbl[7] = (void *)fms_chars; g_fms_vtbl[8] = (void *)fms_cpd;

        IMFMediaType *mt = NULL;
        MFCreateMediaType(&mt);
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFVideoFormat_RGB32);
        IMFStreamDescriptor *sd = NULL;
        MFCreateStreamDescriptor(0, 1, &mt, &sd);
        IMFPresentationDescriptor *pd = NULL;
        MFCreatePresentationDescriptor(1, &sd, &pd);
        IMFStreamDescriptor_Release(sd);
        IMFMediaType_Release(mt);

        IMFSourceReader **out_pg = (IMFSourceReader **)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        FakeMediaSrc ms = { g_fms_vtbl, 1, out_pg, pd };
        HRESULT hr = MFCreateSourceReaderFromMediaSource((IMFMediaSource *)&ms, NULL, out_pg);
        CHECK(hr == E_POINTER, "H16C-9 MFCreateSourceReaderFromMediaSource RO out hr=0x%08lx (want E_POINTER)", (unsigned long)hr);
        CHECK(ms.refs == 1, "H16C-9 MFCreateSourceReaderFromMediaSource leaked ms refs=%ld (want 1)", (long)ms.refs);
        VirtualFree(out_pg, 0, MEM_RELEASE);

        /* GenericSourceReader::SetCurrentMediaType SelfPin */
        ms.ro_page_in_cpd = NULL;
        IMFSourceReader *gsr = NULL;
        hr = MFCreateSourceReaderFromMediaSource((IMFMediaSource *)&ms, NULL, &gsr);
        CHECK(SUCCEEDED(hr) && gsr, "T7d GenericSourceReader create hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && gsr) {
            DropMt dmt = { g_dmt_vtbl, 1, (IUnknown *)gsr };
            hr = IMFSourceReader_SetCurrentMediaType(gsr, 0, NULL, (IMFMediaType *)&dmt);
            CHECK(hr == S_OK, "T7d GenericSourceReader::SetCurrentMediaType SelfPin hr=0x%08lx", (unsigned long)hr);
            CHECK(ms.refs == 1, "H16C-4 GenericSourceReader::SetCurrentMediaType SelfPin leaked ms refs=%ld (want 1)", (long)ms.refs);
        }
        IMFPresentationDescriptor_Release(pd);
    }
}

/* ================================================================== DShow / QEdit Mocks */
typedef struct FakePin {
    IPin iface;
    IPinVtbl vtbl;
    volatile LONG refs;
    PIN_DIRECTION dir;
    IUnknown *drop_in_qdir;
    IEnumMediaTypes *ret_enum;
    int av_in_enum;
} FakePin;
static HRESULT WINAPI fp_qi(IPin *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fp_ar(IPin *s) { return (ULONG)InterlockedIncrement(&((FakePin *)s)->refs); }
static ULONG WINAPI fp_rel(IPin *s) { return (ULONG)InterlockedDecrement(&((FakePin *)s)->refs); }
static HRESULT WINAPI fp_conn(IPin *s, IPin *p, const AM_MEDIA_TYPE *m) { (void)s;(void)p;(void)m; return E_NOTIMPL; }
static HRESULT WINAPI fp_rconn(IPin *s, IPin *p, const AM_MEDIA_TYPE *m) { (void)s;(void)p;(void)m; return E_FAIL; }
static HRESULT WINAPI fp_disc(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_cto(IPin *s, IPin **o) { (void)s; *o = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI fp_cmt(IPin *s, AM_MEDIA_TYPE *m) { (void)s;(void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI fp_qpi(IPin *s, PIN_INFO *i) { (void)s; memset(i, 0, sizeof *i); return S_OK; }
static HRESULT WINAPI fp_qdir(IPin *s, PIN_DIRECTION *d)
{
    FakePin *p = (FakePin *)s;
    if (p->drop_in_qdir) {
        IUnknown *u = p->drop_in_qdir;
        p->drop_in_qdir = NULL;
        u->lpVtbl->Release(u);
    }
    *d = p->dir;
    return S_OK;
}
static HRESULT WINAPI fp_qid(IPin *s, LPWSTR *id) { (void)s; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fp_qa(IPin *s, const AM_MEDIA_TYPE *m) { (void)s;(void)m; return S_OK; }
static HRESULT WINAPI fp_enum(IPin *s, IEnumMediaTypes **o)
{
    FakePin *p = (FakePin *)s;
    if (p->av_in_enum) { *(volatile int *)0 = 1; }
    if (!p->ret_enum) { *o = NULL; return E_NOTIMPL; }
    p->ret_enum->lpVtbl->AddRef(p->ret_enum);
    *o = p->ret_enum;
    return S_OK;
}
static HRESULT WINAPI fp_qic(IPin *s, IPin **p, ULONG *n) { (void)s;(void)p;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI fp_eos(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_bf(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_ef(IPin *s) { (void)s; return S_OK; }
static HRESULT WINAPI fp_ns(IPin *s, REFERENCE_TIME a, REFERENCE_TIME b, double c) { (void)s;(void)a;(void)b;(void)c; return S_OK; }

static void fpin_init(FakePin *p, PIN_DIRECTION dir)
{
    memset(p, 0, sizeof *p);
    p->vtbl.QueryInterface = fp_qi; p->vtbl.AddRef = fp_ar; p->vtbl.Release = fp_rel;
    p->vtbl.Connect = fp_conn; p->vtbl.ReceiveConnection = fp_rconn; p->vtbl.Disconnect = fp_disc;
    p->vtbl.ConnectedTo = fp_cto; p->vtbl.ConnectionMediaType = fp_cmt; p->vtbl.QueryPinInfo = fp_qpi;
    p->vtbl.QueryDirection = fp_qdir; p->vtbl.QueryId = fp_qid; p->vtbl.QueryAccept = fp_qa;
    p->vtbl.EnumMediaTypes = fp_enum; p->vtbl.QueryInternalConnections = fp_qic;
    p->vtbl.EndOfStream = fp_eos; p->vtbl.BeginFlush = fp_bf; p->vtbl.EndFlush = fp_ef; p->vtbl.NewSegment = fp_ns;
    p->iface.lpVtbl = &p->vtbl;
    p->refs = 1;
    p->dir = dir;
}

typedef struct ThrowEnumMt {
    IEnumMediaTypes iface;
    volatile LONG refs;
} ThrowEnumMt;
static HRESULT WINAPI tem_qi(IEnumMediaTypes *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&((ThrowEnumMt *)s)->refs); return S_OK; }
static ULONG WINAPI tem_ar(IEnumMediaTypes *s) { return (ULONG)InterlockedIncrement(&((ThrowEnumMt *)s)->refs); }
static ULONG WINAPI tem_rel(IEnumMediaTypes *s) { return (ULONG)InterlockedDecrement(&((ThrowEnumMt *)s)->refs); }
static HRESULT WINAPI tem_next(IEnumMediaTypes *s, ULONG c, AM_MEDIA_TYPE **m, ULONG *g) { (void)s;(void)c;(void)m;(void)g; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return S_FALSE; }
static HRESULT WINAPI tem_skip(IEnumMediaTypes *s, ULONG c) { (void)s;(void)c; return S_OK; }
static HRESULT WINAPI tem_reset(IEnumMediaTypes *s) { (void)s; return S_OK; }
static HRESULT WINAPI tem_clone(IEnumMediaTypes *s, IEnumMediaTypes **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static IEnumMediaTypesVtbl g_tem_vtbl = { tem_qi, tem_ar, tem_rel, tem_next, tem_skip, tem_reset, tem_clone };

/* Mock IMemAllocator */
typedef struct FakeAlloc {
    IMemAllocator iface;
    IMemAllocatorVtbl vtbl;
    volatile LONG refs;
    int av_in_ar;
    IUnknown *drop_in_commit;
} FakeAlloc;
static HRESULT WINAPI fa_qi(IMemAllocator *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMemAllocator)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fa_ar(IMemAllocator *s)
{
    FakeAlloc *a = (FakeAlloc *)s;
    if (a->av_in_ar) { *(volatile int *)0 = 1; }
    return (ULONG)InterlockedIncrement(&a->refs);
}
static ULONG WINAPI fa_rel(IMemAllocator *s) { return (ULONG)InterlockedDecrement(&((FakeAlloc *)s)->refs); }
static HRESULT WINAPI fa_setp(IMemAllocator *s, ALLOCATOR_PROPERTIES *r, ALLOCATOR_PROPERTIES *a) { (void)s; *a = *r; return S_OK; }
static HRESULT WINAPI fa_getp(IMemAllocator *s, ALLOCATOR_PROPERTIES *p) { (void)s; memset(p, 0, sizeof *p); p->cBuffers = 1; p->cbBuffer = 64; p->cbAlign = 1; return S_OK; }
static HRESULT WINAPI fa_commit(IMemAllocator *s)
{
    FakeAlloc *a = (FakeAlloc *)s;
    if (a->drop_in_commit) {
        IUnknown *u = a->drop_in_commit;
        a->drop_in_commit = NULL;
        u->lpVtbl->Release(u);
    }
    return S_OK;
}
static HRESULT WINAPI fa_decommit(IMemAllocator *s) { (void)s; return S_OK; }
static HRESULT WINAPI fa_getbuf(IMemAllocator *s, IMediaSample **m, REFERENCE_TIME *a, REFERENCE_TIME *b, DWORD f) { (void)s;(void)m;(void)a;(void)b;(void)f; return E_FAIL; }
static HRESULT WINAPI fa_relbuf(IMemAllocator *s, IMediaSample *m) { (void)s;(void)m; return S_OK; }
static void falloc_init(FakeAlloc *a)
{
    memset(a, 0, sizeof *a);
    a->vtbl.QueryInterface = fa_qi; a->vtbl.AddRef = fa_ar; a->vtbl.Release = fa_rel;
    a->vtbl.SetProperties = fa_setp; a->vtbl.GetProperties = fa_getp;
    a->vtbl.Commit = fa_commit; a->vtbl.Decommit = fa_decommit;
    a->vtbl.GetBuffer = fa_getbuf; a->vtbl.ReleaseBuffer = fa_relbuf;
    a->iface.lpVtbl = &a->vtbl;
    a->refs = 1;
}

/* Mock IMediaSample */
typedef struct FakeSample {
    IMediaSample iface;
    IMediaSampleVtbl vtbl;
    volatile LONG refs;
    BYTE buf[16];
    int av_in_gettime;
    IUnknown *drop_in_gettime;
} FakeSample;
static HRESULT WINAPI fs_qi(IMediaSample *s, REFIID r, void **o) { (void)r; *o = s; InterlockedIncrement(&((FakeSample *)s)->refs); return S_OK; }
static ULONG WINAPI fs_ar(IMediaSample *s) { return (ULONG)InterlockedIncrement(&((FakeSample *)s)->refs); }
static ULONG WINAPI fs_rel(IMediaSample *s) { return (ULONG)InterlockedDecrement(&((FakeSample *)s)->refs); }
static HRESULT WINAPI fs_ptr(IMediaSample *s, BYTE **p) { *p = ((FakeSample *)s)->buf; return S_OK; }
static LONG WINAPI fs_size(IMediaSample *s) { (void)s; return 16; }
static HRESULT WINAPI fs_gettime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b)
{
    FakeSample *fs = (FakeSample *)s;
    if (fs->av_in_gettime) { *(volatile int *)0 = 1; }
    if (fs->drop_in_gettime) {
        IUnknown *u = fs->drop_in_gettime;
        fs->drop_in_gettime = NULL;
        u->lpVtbl->Release(u);
    }
    *a = 0; *b = 10000;
    return S_OK;
}
static HRESULT WINAPI fs_settime(IMediaSample *s, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)s;(void)a;(void)b; return S_OK; }
static HRESULT WINAPI fs_sync(IMediaSample *s) { (void)s; return S_OK; }
static HRESULT WINAPI fs_setsync(IMediaSample *s, BOOL v) { (void)s;(void)v; return S_OK; }
static HRESULT WINAPI fs_pre(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI fs_setpre(IMediaSample *s, BOOL v) { (void)s;(void)v; return S_OK; }
static LONG WINAPI fs_alen(IMediaSample *s) { (void)s; return 16; }
static HRESULT WINAPI fs_salen(IMediaSample *s, LONG n) { (void)s;(void)n; return S_OK; }
static HRESULT WINAPI fs_gmt(IMediaSample *s, AM_MEDIA_TYPE **m) { (void)s; *m = NULL; return S_FALSE; }
static HRESULT WINAPI fs_smt(IMediaSample *s, AM_MEDIA_TYPE *m) { (void)s;(void)m; return S_OK; }
static HRESULT WINAPI fs_disc(IMediaSample *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI fs_setdisc(IMediaSample *s, BOOL v) { (void)s;(void)v; return S_OK; }
static HRESULT WINAPI fs_gmti(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s;(void)a;(void)b; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI fs_smti(IMediaSample *s, LONGLONG *a, LONGLONG *b) { (void)s;(void)a;(void)b; return S_OK; }
static void fsample_init(FakeSample *fs)
{
    memset(fs, 0, sizeof *fs);
    fs->vtbl.QueryInterface = fs_qi; fs->vtbl.AddRef = fs_ar; fs->vtbl.Release = fs_rel;
    fs->vtbl.GetPointer = fs_ptr; fs->vtbl.GetSize = fs_size; fs->vtbl.GetTime = fs_gettime;
    fs->vtbl.SetTime = fs_settime; fs->vtbl.IsSyncPoint = fs_sync; fs->vtbl.SetSyncPoint = fs_setsync;
    fs->vtbl.IsPreroll = fs_pre; fs->vtbl.SetPreroll = fs_setpre; fs->vtbl.GetActualDataLength = fs_alen;
    fs->vtbl.SetActualDataLength = fs_salen; fs->vtbl.GetMediaType = fs_gmt; fs->vtbl.SetMediaType = fs_smt;
    fs->vtbl.IsDiscontinuity = fs_disc; fs->vtbl.SetDiscontinuity = fs_setdisc;
    fs->vtbl.GetMediaTime = fs_gmti; fs->vtbl.SetMediaTime = fs_smti;
    fs->iface.lpVtbl = &fs->vtbl;
    fs->refs = 1;
}

/* Mock ISampleGrabberCB */
typedef struct FakeGrabCB {
    ISampleGrabberCB_ iface;
    volatile LONG refs;
    IUnknown *drop_in_ar;
    IUnknown *drop_in_bufcb;
    int bufcb_called;
} FakeGrabCB;
static HRESULT WINAPI fcb_qi(ISampleGrabberCB_ *s, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_ISampleGrabberCB)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fcb_ar(ISampleGrabberCB_ *s)
{
    FakeGrabCB *c = (FakeGrabCB *)s;
    ULONG r = (ULONG)InterlockedIncrement(&c->refs);
    if (c->drop_in_ar) {
        IUnknown *u = c->drop_in_ar;
        c->drop_in_ar = NULL;
        u->lpVtbl->Release(u);
    }
    return r;
}
static ULONG WINAPI fcb_rel(ISampleGrabberCB_ *s) { return (ULONG)InterlockedDecrement(&((FakeGrabCB *)s)->refs); }
static HRESULT WINAPI fcb_sample(ISampleGrabberCB_ *s, double t, IMediaSample *m) { (void)s;(void)t;(void)m; return S_OK; }
static HRESULT WINAPI fcb_buf(ISampleGrabberCB_ *s, double t, BYTE *p, LONG n)
{
    (void)t;(void)p;(void)n;
    FakeGrabCB *c = (FakeGrabCB *)s;
    c->bufcb_called++;
    if (c->drop_in_bufcb) {
        IUnknown *u = c->drop_in_bufcb;
        c->drop_in_bufcb = NULL;
        u->lpVtbl->Release(u);
    }
    return S_OK;
}
static ISampleGrabberCBVtbl_ g_fcb_vtbl = { fcb_qi, fcb_ar, fcb_rel, fcb_sample, fcb_buf };

/* Mock IUnknown that raises TEST_SEH_CODE on Release (when armed) */
typedef struct ThrowRelUnk {
    IUnknown iface;
    volatile LONG refs;
    int throw_on_rel;
} ThrowRelUnk;
static HRESULT WINAPI tru_qi(IUnknown *s, REFIID r, void **o) { if (IsEqualIID(r, &IID_IUnknown)) { *o = s; s->lpVtbl->AddRef(s); return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tru_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((ThrowRelUnk *)s)->refs); }
static ULONG WINAPI tru_rel(IUnknown *s)
{
    ThrowRelUnk *u = (ThrowRelUnk *)s;
    ULONG r = (ULONG)InterlockedDecrement(&u->refs);
    if (u->throw_on_rel) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return r;
}
static IUnknownVtbl g_tru_vtbl = { tru_qi, tru_ar, tru_rel };

/* Mock IFilterGraph for JoinFilterGraph SelfPin */
typedef struct FakeGraph {
    IUnknown iface;
    volatile LONG refs;
    IUnknown *drop_in_qi;
} FakeGraph;
static HRESULT WINAPI fg_qi(IUnknown *s, REFIID r, void **o)
{
    (void)r;
    FakeGraph *g = (FakeGraph *)s;
    if (g->drop_in_qi) {
        IUnknown *u = g->drop_in_qi;
        g->drop_in_qi = NULL;
        u->lpVtbl->Release(u);
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fg_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((FakeGraph *)s)->refs); }
static ULONG WINAPI fg_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((FakeGraph *)s)->refs); }
static IUnknownVtbl g_fg_vtbl = { fg_qi, fg_ar, fg_rel };

/* ================================================================== T8: dshow_base.cpp */
static void test_t8_dshow_base(void)
{
    g_wd_stage = "T8_dshow_base";
    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Video;
    mt.subtype = MEDIASUBTYPE_RGB32;
    mt.formattype = FORMAT_None;

    /* T8a: InputPin::ReceiveConnection SelfPin */
    {
        IBaseFilter *nr = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr);
        CHECK(SUCCEEDED(hr) && nr, "T8a CoCreate NullRenderer hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && nr) {
            IPin *in_pin = NULL;
            hr = IBaseFilter_FindPin(nr, L"In", &in_pin);
            IBaseFilter_Release(nr); /* in_pin holds the sole ref on NullRenderer */
            CHECK(SUCCEEDED(hr) && in_pin, "T8a FindPin hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && in_pin) {
                FakePin outp;
                fpin_init(&outp, PINDIR_OUTPUT);
                outp.drop_in_qdir = (IUnknown *)in_pin;
                hr = IPin_ReceiveConnection(in_pin, &outp.iface, &mt);
                CHECK(hr == S_OK, "T8a ReceiveConnection SelfPin hr=0x%08lx", (unsigned long)hr);
                /* On golden, NullRenderer died during QueryDirection, then ReceiveConnection stored outp into freed pin -> leaked! */
                CHECK(outp.refs == 1, "H16C-4 InputPin::ReceiveConnection SelfPin leaked outp refs=%ld (want 1)", (long)outp.refs);
            }
        }
    }

    /* T8b: BaseFilter::JoinFilterGraph SelfPin */
    {
        IBaseFilter *nr = NULL;
        if (SUCCEEDED(CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr)) && nr) {
            FakeGraph fg = { { &g_fg_vtbl }, 1, (IUnknown *)nr };
            HRESULT hr = IBaseFilter_JoinFilterGraph(nr, (IFilterGraph *)&fg.iface, L"N");
            CHECK(hr == S_OK, "H16C-4 JoinFilterGraph SelfPin hr=0x%08lx", (unsigned long)hr);
        }
    }

    /* T8c: Renderer::receive unprobed GetTime (NX + AV + SelfPin) & MemInput::NotifyAllocator (NX + AV) */
    {
        IBaseFilter *nr = NULL;
        if (SUCCEEDED(CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr)) && nr) {
            IPin *in_pin = NULL;
            IBaseFilter_FindPin(nr, L"In", &in_pin);
            FakePin outp; fpin_init(&outp, PINDIR_OUTPUT);
            IPin_ReceiveConnection(in_pin, &outp.iface, &mt);
            IMemInputPin *mip = NULL;
            IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mip);

            /* NotifyAllocator with NX AddRef */
            FakeAlloc a_nx; falloc_init(&a_nx);
            a_nx.vtbl.AddRef = (ULONG (WINAPI *)(IMemAllocator *))(void *)g_nx_page;
            HRESULT hr = IMemInputPin_NotifyAllocator(mip, &a_nx.iface, FALSE);
            CHECK(hr == E_POINTER, "H16C-6 NotifyAllocator NX AddRef hr=0x%08lx (want E_POINTER)", (unsigned long)hr);

            /* NotifyAllocator with AV inside AddRef */
            FakeAlloc a_av; falloc_init(&a_av);
            a_av.av_in_ar = 1;
            SehCtx sc = {};
            TlsSetValue(g_seh_tls, &sc);
            sc.catch_av = 1;
            InterlockedExchange(&sc.armed, 1);
            if (setjmp(sc.jb) == 0) {
                IMemInputPin_NotifyAllocator(mip, &a_av.iface, FALSE);
            }
            InterlockedExchange(&sc.armed, 0);
            TlsSetValue(g_seh_tls, NULL);
            CHECK(sc.caught == EXCEPTION_ACCESS_VIOLATION, "H16C-6 NotifyAllocator AV caught=0x%08lx", (unsigned long)sc.caught);

            /* Renderer::receive with NX GetTime */
            IBaseFilter_Run(nr, 0);
            FakeSample s_nx; fsample_init(&s_nx);
            s_nx.vtbl.GetTime = (HRESULT (WINAPI *)(IMediaSample *, REFERENCE_TIME *, REFERENCE_TIME *))(void *)g_nx_page;
            hr = IMemInputPin_Receive(mip, &s_nx.iface);
            CHECK(hr == E_POINTER, "H16C-6 Renderer::receive NX GetTime hr=0x%08lx (want E_POINTER)", (unsigned long)hr);

            /* Renderer::receive with AV inside GetTime */
            FakeSample s_av; fsample_init(&s_av);
            s_av.av_in_gettime = 1;
            memset(&sc, 0, sizeof sc);
            TlsSetValue(g_seh_tls, &sc);
            sc.catch_av = 1;
            InterlockedExchange(&sc.armed, 1);
            if (setjmp(sc.jb) == 0) {
                IMemInputPin_Receive(mip, &s_av.iface);
            }
            InterlockedExchange(&sc.armed, 0);
            TlsSetValue(g_seh_tls, NULL);
            CHECK(sc.caught == EXCEPTION_ACCESS_VIOLATION, "H16C-6 Renderer::receive AV caught=0x%08lx", (unsigned long)sc.caught);

            /* Renderer::receive SelfPin: drop last ref on NullRenderer inside GetTime */
            IPin_Release(in_pin);
            IBaseFilter_Release(nr); /* mip holds the sole ref on NullRenderer */
            FakeSample s_drop; fsample_init(&s_drop);
            s_drop.drop_in_gettime = (IUnknown *)mip;
            hr = IMemInputPin_Receive(mip, &s_drop.iface);
            CHECK(SUCCEEDED(hr), "H16C-4 Renderer::receive SelfPin hr=0x%08lx", (unsigned long)hr);
            CHECK(outp.refs == 1, "T8c outp refs=%ld (want 1)", (long)outp.refs);
        }
    }

    /* T8d: BaseFilter::Pause SelfPin (alloc->Commit drops last ref on filter) */
    {
        IBaseFilter *sg = NULL;
        if (SUCCEEDED(CoCreateInstance(&T_CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&sg)) && sg) {
            IPin *in_pin = NULL;
            IBaseFilter_FindPin(sg, L"In", &in_pin);
            IMemInputPin *mip = NULL;
            IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mip);
            FakeAlloc a_drop; falloc_init(&a_drop);
            a_drop.drop_in_commit = (IUnknown *)sg;
            IMemInputPin_NotifyAllocator(mip, &a_drop.iface, FALSE);
            IMemInputPin_Release(mip);
            IPin_Release(in_pin); /* sg holds the sole ref on SampleGrabber */
            HRESULT hr = IBaseFilter_Pause(sg);
            CHECK(hr == S_OK, "H16C-4 BaseFilter::Pause SelfPin hr=0x%08lx", (unsigned long)hr);
            CHECK(a_drop.refs == 1, "H16C-4 BaseFilter::Pause SelfPin leaked alloc refs=%ld (want 1)", (long)a_drop.refs);
        }
    }
}

/* ================================================================== T9: qedit.cpp */
static void test_t9_qedit(void)
{
    g_wd_stage = "T9_qedit";
    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Video;
    mt.subtype = MEDIASUBTYPE_RGB32;
    mt.formattype = FORMAT_None;

    /* T9a: GrabberImpl::SetCallback SelfPin */
    {
        ISampleGrabber_ *sg = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &T_IID_ISampleGrabber, (void **)&sg);
        CHECK(SUCCEEDED(hr) && sg, "T9a CoCreate SampleGrabber hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && sg) {
            FakeGrabCB cb = { { &g_fcb_vtbl }, 1, (IUnknown *)sg, NULL, 0 };
            hr = sg->lpVtbl->SetCallback(sg, &cb.iface, 1);
            CHECK(hr == S_OK, "T9a SetCallback SelfPin hr=0x%08lx", (unsigned long)hr);
            /* On golden, ~Grabber ran inside cb->AddRef(), then SetCallback wrote nb into freed g->cb_ -> leaked cb! */
            CHECK(cb.refs == 1, "H16C-4 GrabberImpl::SetCallback SelfPin leaked cb refs=%ld (want 1)", (long)cb.refs);
        }
    }

    /* T9b: Grabber::receive SelfPin (one-shot BufferCB releases last ref on SampleGrabber) */
    {
        IBaseFilter *bf = NULL;
        if (SUCCEEDED(CoCreateInstance(&T_CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&bf)) && bf) {
            ISampleGrabber_ *sg = NULL;
            IBaseFilter_QueryInterface(bf, &T_IID_ISampleGrabber, (void **)&sg);
            IPin *in_pin = NULL;
            IBaseFilter_FindPin(bf, L"In", &in_pin);
            IMemInputPin *mip = NULL;
            IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mip);
            FakeGrabCB cb = { { &g_fcb_vtbl }, 1, NULL, (IUnknown *)mip, 0 };
            sg->lpVtbl->SetOneShot(sg, TRUE);
            sg->lpVtbl->SetCallback(sg, &cb.iface, 1);
            sg->lpVtbl->Release(sg);
            IPin_Release(in_pin);
            IBaseFilter_Release(bf); /* mip holds the sole ref on SampleGrabber */

            FakeSample smp; fsample_init(&smp);
            HRESULT hr = IMemInputPin_Receive(mip, &smp.iface);
            CHECK(hr == S_FALSE, "H16C-4 Grabber::receive one-shot SelfPin hr=0x%08lx (want S_FALSE)", (unsigned long)hr);
            CHECK(cb.bufcb_called == 1 && cb.refs == 1, "H16C-4 Grabber::receive SelfPin cb called=%d refs=%ld", cb.bufcb_called, (long)cb.refs);
        }
    }

    /* T9c: GrabOut::Connect NX QueryDirection + SEH leak in receiver->EnumMediaTypes()->Next() */
    {
        IBaseFilter *bf = NULL;
        if (SUCCEEDED(CoCreateInstance(&T_CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&bf)) && bf) {
            IPin *out_pin = NULL;
            IBaseFilter_FindPin(bf, L"Out", &out_pin);
            FakePin rx_nx; fpin_init(&rx_nx, PINDIR_INPUT);
            rx_nx.vtbl.QueryDirection = (HRESULT (WINAPI *)(IPin *, PIN_DIRECTION *))(void *)g_nx_page;
            HRESULT hr = IPin_Connect(out_pin, &rx_nx.iface, &mt);
            CHECK(hr == E_POINTER, "H16C-6 GrabOut::Connect NX QueryDirection hr=0x%08lx (want E_POINTER)", (unsigned long)hr);

            ThrowEnumMt tem = { { &g_tem_vtbl }, 1 };
            FakePin rx_seh; fpin_init(&rx_seh, PINDIR_INPUT);
            rx_seh.ret_enum = &tem.iface;
            SehCtx sc = {};
            TlsSetValue(g_seh_tls, &sc);
            sc.catch_av = 0;
            InterlockedExchange(&sc.armed, 1);
            if (setjmp(sc.jb) == 0) {
                IPin_Connect(out_pin, &rx_seh.iface, NULL);
            }
            InterlockedExchange(&sc.armed, 0);
            TlsSetValue(g_seh_tls, NULL);
            CHECK(sc.caught == TEST_SEH_CODE, "H16C-6 GrabOut::Connect SEH caught=0x%08lx", (unsigned long)sc.caught);
            /* On golden, e->Release() is skipped on SEH unwind -> tem.refs stays 2! */
            CHECK(tem.refs == 1, "H16C-6 GrabOut::Connect leaked IEnumMediaTypes on SEH refs=%ld (want 1)", (long)tem.refs);

            /* T9d: GrabOut::EnumMediaTypes AV inside in_peer->EnumMediaTypes (missing AppCall + leak of in_peer) */
            IPin *in_pin = NULL;
            IBaseFilter_FindPin(bf, L"In", &in_pin);
            FakePin up; fpin_init(&up, PINDIR_OUTPUT);
            up.av_in_enum = 1;
            IPin_ReceiveConnection(in_pin, &up.iface, &mt);
            LONG refs_before = up.refs;
            IEnumMediaTypes *eout = NULL;
            memset(&sc, 0, sizeof sc);
            TlsSetValue(g_seh_tls, &sc);
            sc.catch_av = 1;
            InterlockedExchange(&sc.armed, 1);
            if (setjmp(sc.jb) == 0) {
                IPin_EnumMediaTypes(out_pin, &eout);
            }
            InterlockedExchange(&sc.armed, 0);
            TlsSetValue(g_seh_tls, NULL);
            CHECK(sc.caught == EXCEPTION_ACCESS_VIOLATION, "H16C-6 GrabOut::EnumMediaTypes AV caught=0x%08lx", (unsigned long)sc.caught);
            CHECK(up.refs == refs_before, "H16C-6 GrabOut::EnumMediaTypes leaked in_peer refs=%ld (want %ld)", (long)up.refs, (long)refs_before);

            IPin_Disconnect(in_pin);
            IPin_Release(in_pin);
            IPin_Release(out_pin);
            IBaseFilter_Release(bf);
        }
    }

    /* T9e (review #3): GrabOut::Connect free_mt_box SEH inside AM_MEDIA_TYPE::pUnk->Release() must not leak in_peer or out_mt/in_mt box */
    {
        IBaseFilter *bf = NULL;
        IBaseFilter *nr = NULL;
        if (SUCCEEDED(CoCreateInstance(&T_CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&bf)) && bf &&
            SUCCEEDED(CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nr)) && nr) {
            IPin *in_pin = NULL, *out_pin = NULL, *nr_in = NULL;
            IBaseFilter_FindPin(bf, L"In", &in_pin);
            IBaseFilter_FindPin(bf, L"Out", &out_pin);
            IBaseFilter_FindPin(nr, L"In", &nr_in);
            ThrowRelUnk tru = { { &g_tru_vtbl }, 1, 0 };
            AM_MEDIA_TYPE mt_in = mt;
            mt_in.pUnk = &tru.iface;
            FakePin up; fpin_init(&up, PINDIR_OUTPUT);
            IPin_ReceiveConnection(in_pin, &up.iface, &mt_in);
            LONG up_before = up.refs;
            tru.throw_on_rel = 1; /* free_mt_box triggers SEH inside pUnk->Release() after out_mt/in_mt are deleted */
            SehCtx sc = {};
            TlsSetValue(g_seh_tls, &sc);
            sc.catch_av = 0;
            InterlockedExchange(&sc.armed, 1);
            if (setjmp(sc.jb) == 0) {
                IPin_Connect(out_pin, nr_in, &mt);
            }
            InterlockedExchange(&sc.armed, 0);
            TlsSetValue(g_seh_tls, NULL);
            tru.throw_on_rel = 0;
            CHECK(sc.caught == TEST_SEH_CODE, "T9e GrabOut::Connect free_mt_box SEH caught=0x%08lx", (unsigned long)sc.caught);
            CHECK(up.refs == up_before, "T9e GrabOut::Connect leaked in_peer refs=%ld (want %ld)", (long)up.refs, (long)up_before);
            IPin_Disconnect(out_pin);
            IPin_Disconnect(nr_in);
            IPin_Disconnect(in_pin);
            IPin_Release(nr_in);
            IPin_Release(out_pin);
            IPin_Release(in_pin);
            IBaseFilter_Release(nr);
            IBaseFilter_Release(bf);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "wav_stack") == 0)
        return run_wav_stack_child();

    g_wd_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_thread, (void *)(uintptr_t)15000, 0, NULL);

    g_seh_tls = TlsAlloc();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    g_nx_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_nx_page) memset(g_nx_page, 0xC3, 4096);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    HMODULE hmf = GetModuleHandleW(L"mfplat.dll");
    if (!hmf) hmf = LoadLibraryW(L"mfplat.dll");
    if (hmf) {
        pMFCreateDXGIDeviceManager = (PFN_MFCreateDXGIDeviceManager)(void *)GetProcAddress(hmf, "MFCreateDXGIDeviceManager");
        pMFCreateDXGISurfaceBuffer = (PFN_MFCreateDXGISurfaceBuffer)(void *)GetProcAddress(hmf, "MFCreateDXGISurfaceBuffer");
    }
    init_fake_d3d_vtbls();

    test_t2_t3_t4_mfdxgi();
    test_t5_mfav();
    test_t6_t7_mfreader_comref();
    test_t8_dshow_base();
    test_t9_qedit();

    MFShutdown();
    CoUninitialize();
    if (g_nx_page) VirtualFree(g_nx_page, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_seh_tls != TLS_OUT_OF_INDEXES) TlsFree(g_seh_tls);

    InterlockedExchange(&g_wd_done, 1);
    SetEvent(g_wd_ev);
    if (wd) { WaitForSingleObject(wd, 2000); CloseHandle(wd); }
    CloseHandle(g_wd_ev);

    if (g_fail == 0) {
        printf("TEST_H16C_MED_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H16C_MED_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
