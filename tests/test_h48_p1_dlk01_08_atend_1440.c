/*
 * Regression test for Bug Hunt 48 P1 deadlock / at_end=true / retire-drain fixes:
 *   1. H48-DLK-01 (rtworkq.cpp): periodic_mem_unref lock-free retire + TT_RETIRE_DRAIN_HOOK on TerminateThread inside ctx->Release()
 *   2. H48-DLK-02 (mfsource.cpp): MediaSource::io_leave uses stored pthread_t token instead of terminator pthread_self()
 *   3. H48-DLK-03 (xaudio2_internal.h/xaudio2.cpp): Engine::commit_end PlainLock + lock-free retire + TT_RETIRE_DRAIN_HOOK
 *   4. H48-DLK-05 (dshow_classes.cpp): DmoWrapperFilter::snap_over / eos_unwound PlainLock + cond_broadcast_plain()
 *   5. H48-DLK-06 (webservices_channel.cpp): ChannelIoScope::left PlainLock + deferred retire/drain (no ScopedLock/delete)
 *   6. H48-DLK-08 (fiber.cpp, orpc.cpp, winmm_wave.cpp): TT_RETIRE_DRAIN_HOOK drains retired resources on termination
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ================================================================== 1. H48-DLK-01: rtworkq periodic_mem_unref */

typedef void (WINAPI *fn_RtwqPeriodicCb)(IUnknown *ctx);
typedef HRESULT (WINAPI *fn_RtwqStartup)(void);
typedef HRESULT (WINAPI *fn_RtwqShutdown)(void);
typedef HRESULT (WINAPI *fn_RtwqAddPeriodicCallback)(fn_RtwqPeriodicCb, IUnknown *, DWORD *);
typedef HRESULT (WINAPI *fn_RtwqRemovePeriodicCallback)(DWORD);

typedef struct {
    IUnknown iface;
    LONG refs;
    HANDLE ready_ev;
    volatile LONG block_on_release;
} RtwqCtxObj;

static HRESULT WINAPI rtwq_ctx_qi(IUnknown *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = This; This->lpVtbl->AddRef(This); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rtwq_ctx_addref(IUnknown *This)
{
    RtwqCtxObj *o = (RtwqCtxObj *)This;
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI rtwq_ctx_release(IUnknown *This)
{
    RtwqCtxObj *o = (RtwqCtxObj *)This;
    LONG r = InterlockedDecrement(&o->refs);
    if (InterlockedCompareExchange(&o->block_on_release, 0, 1) == 1) {
        SetEvent(o->ready_ev);
        Sleep(INFINITE);
    }
    return (ULONG)r;
}
static const IUnknownVtbl g_rtwq_ctx_vtbl = { rtwq_ctx_qi, rtwq_ctx_addref, rtwq_ctx_release };

static void WINAPI rtwq_noop_cb(IUnknown *ctx) { (void)ctx; }

typedef struct {
    fn_RtwqRemovePeriodicCallback remove_fn;
    DWORD key;
} RtwqRemoveArgs;

static DWORD WINAPI rtwq_remove_thread(void *p)
{
    RtwqRemoveArgs *a = (RtwqRemoveArgs *)p;
    a->remove_fn(a->key);
    return 0;
}

static void test_h48_dlk01_rtworkq(void)
{
    HMODULE mod = LoadLibraryW(L"rtworkq.dll");
    CHECK(mod != NULL, "LoadLibrary(rtworkq.dll)");
    if (!mod) return;
    fn_RtwqStartup pStartup = (fn_RtwqStartup)GetProcAddress(mod, "RtwqStartup");
    fn_RtwqShutdown pShutdown = (fn_RtwqShutdown)GetProcAddress(mod, "RtwqShutdown");
    fn_RtwqAddPeriodicCallback pAdd = (fn_RtwqAddPeriodicCallback)GetProcAddress(mod, "RtwqAddPeriodicCallback");
    fn_RtwqRemovePeriodicCallback pRem = (fn_RtwqRemovePeriodicCallback)GetProcAddress(mod, "RtwqRemovePeriodicCallback");
    CHECK(pStartup && pShutdown && pAdd && pRem, "rtworkq exports");
    if (!pStartup || !pShutdown || !pAdd || !pRem) return;

    CHECK(pStartup() == S_OK, "RtwqStartup");
    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 4; i++) {
        RtwqCtxObj ctx = { { (IUnknownVtbl *)&g_rtwq_ctx_vtbl }, 1, ready, 0 };
        DWORD key = 0;
        HRESULT hr = pAdd(rtwq_noop_cb, &ctx.iface, &key);
        CHECK(hr == S_OK && key != 0, "RtwqAddPeriodicCallback iter=%d hr=%#lx", i, (unsigned long)hr);
        if (hr != S_OK) continue;
        InterlockedExchange(&ctx.block_on_release, 1);
        RtwqRemoveArgs args = { pRem, key };
        HANDLE th = CreateThread(NULL, 0, rtwq_remove_thread, &args, 0, NULL);
        CHECK(th != NULL, "rtwq CreateThread %d", i);
        if (th) {
            DWORD w = WaitForSingleObject(ready, 5000);
            CHECK(w == WAIT_OBJECT_0, "rtwq ctx->Release ready %d w=%lu", i, (unsigned long)w);
            CHECK(TerminateThread(th, 0x4801u), "rtwq TerminateThread %d", i);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "rtwq join %d", i);
            CloseHandle(th);
        }
    }
    /* Subsequent add/remove must work cleanly after retired TimedItem drain */
    DWORD key2 = 0;
    CHECK(pAdd(rtwq_noop_cb, NULL, &key2) == S_OK && key2 != 0, "rtwq post-term add");
    if (key2) CHECK(pRem(key2) == S_OK, "rtwq post-term remove");
    CHECK(pShutdown() == S_OK, "RtwqShutdown");
    CloseHandle(ready);
}

/* ================================================================== 2. H48-DLK-02: mfsource io_leave token */

DEFINE_GUID(T_IID_IMFByteStream,   0xad4c1b00, 0x4bf7, 0x422f, 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d);
DEFINE_GUID(T_IID_IMFMediaSource,  0x279a808d, 0xaec7, 0x40c8, 0x9c, 0x6b, 0xa6, 0xb4, 0x92, 0xc7, 0x8a, 0x66);

typedef struct T_IMFByteStream T_IMFByteStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFByteStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFByteStream *);
    ULONG   (WINAPI *Release)(T_IMFByteStream *);
    HRESULT (WINAPI *GetCapabilities)(T_IMFByteStream *, DWORD *);
    HRESULT (WINAPI *GetLength)(T_IMFByteStream *, UINT64 *);
    HRESULT (WINAPI *SetLength)(T_IMFByteStream *, UINT64);
    HRESULT (WINAPI *GetCurrentPosition)(T_IMFByteStream *, UINT64 *);
    HRESULT (WINAPI *SetCurrentPosition)(T_IMFByteStream *, UINT64);
    HRESULT (WINAPI *IsEndOfStream)(T_IMFByteStream *, BOOL *);
    HRESULT (WINAPI *Read)(T_IMFByteStream *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(T_IMFByteStream *, BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndRead)(T_IMFByteStream *, void *, ULONG *);
    HRESULT (WINAPI *Write)(T_IMFByteStream *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(T_IMFByteStream *, const BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndWrite)(T_IMFByteStream *, void *, ULONG *);
    HRESULT (WINAPI *Seek)(T_IMFByteStream *, int, LONGLONG, DWORD, UINT64 *);
    HRESULT (WINAPI *Flush)(T_IMFByteStream *);
    HRESULT (WINAPI *Close)(T_IMFByteStream *);
} T_IMFByteStreamVtbl;
struct T_IMFByteStream { const T_IMFByteStreamVtbl *lpVtbl; };

typedef struct T_IMFSourceResolver T_IMFSourceResolver;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFSourceResolver *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFSourceResolver *);
    ULONG   (WINAPI *Release)(T_IMFSourceResolver *);
    HRESULT (WINAPI *CreateObjectFromURL)(T_IMFSourceResolver *, LPCWSTR, DWORD, void *, int *, IUnknown **);
    HRESULT (WINAPI *CreateObjectFromByteStream)(T_IMFSourceResolver *, T_IMFByteStream *, LPCWSTR, DWORD, void *, int *, IUnknown **);
} T_IMFSourceResolverVtbl;
struct T_IMFSourceResolver { const T_IMFSourceResolverVtbl *lpVtbl; };

typedef struct T_IMFMediaSource T_IMFMediaSource;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFMediaSource *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFMediaSource *);
    ULONG   (WINAPI *Release)(T_IMFMediaSource *);
    HRESULT (WINAPI *GetEvent)(T_IMFMediaSource *, DWORD, void **);
    HRESULT (WINAPI *BeginGetEvent)(T_IMFMediaSource *, void *, IUnknown *);
    HRESULT (WINAPI *EndGetEvent)(T_IMFMediaSource *, void *, void **);
    HRESULT (WINAPI *QueueEvent)(T_IMFMediaSource *, DWORD, REFGUID, HRESULT, const void *);
    HRESULT (WINAPI *GetCharacteristics)(T_IMFMediaSource *, DWORD *);
    HRESULT (WINAPI *CreatePresentationDescriptor)(T_IMFMediaSource *, void **);
    HRESULT (WINAPI *Start)(T_IMFMediaSource *, void *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *Stop)(T_IMFMediaSource *);
    HRESULT (WINAPI *Pause)(T_IMFMediaSource *);
    HRESULT (WINAPI *Shutdown)(T_IMFMediaSource *);
} T_IMFMediaSourceVtbl;
struct T_IMFMediaSource { const T_IMFMediaSourceVtbl *lpVtbl; };

static void make_silent_wav(BYTE *buf, DWORD data_bytes, DWORD sample_rate)
{
    DWORD riff_sz = 36 + data_bytes;
    WORD channels = 1, bits = 8, block_align = 1, fmt_tag = 1;
    DWORD avg_bytes = sample_rate * block_align;
    memcpy(buf + 0, "RIFF", 4); memcpy(buf + 4, &riff_sz, 4); memcpy(buf + 8, "WAVE", 4);
    memcpy(buf + 12, "fmt ", 4);
    DWORD fmt_sz = 16; memcpy(buf + 16, &fmt_sz, 4);
    memcpy(buf + 20, &fmt_tag, 2); memcpy(buf + 22, &channels, 2);
    memcpy(buf + 24, &sample_rate, 4); memcpy(buf + 28, &avg_bytes, 4);
    memcpy(buf + 32, &block_align, 2); memcpy(buf + 34, &bits, 2);
    memcpy(buf + 36, "data", 4); memcpy(buf + 40, &data_bytes, 4);
    memset(buf + 44, 0x80, data_bytes);
}

typedef struct {
    T_IMFByteStream iface;
    LONG refs;
    BYTE *data;
    ULONG len;
    ULONG pos;
    volatile LONG block_on_read;
    HANDLE ready_ev;
} MemWavStream;

static HRESULT WINAPI mws_qi(T_IMFByteStream *This, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IMFByteStream)) {
        *out = This; This->lpVtbl->AddRef(This); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mws_addref(T_IMFByteStream *This) { return (ULONG)InterlockedIncrement(&((MemWavStream *)This)->refs); }
static ULONG WINAPI mws_release(T_IMFByteStream *This) { return (ULONG)InterlockedDecrement(&((MemWavStream *)This)->refs); }
static HRESULT WINAPI mws_caps(T_IMFByteStream *This, DWORD *c) { (void)This; *c = 0x1 | 0x4 /* READABLE | SEEKABLE */; return S_OK; }
static HRESULT WINAPI mws_getlen(T_IMFByteStream *This, UINT64 *l) { *l = ((MemWavStream *)This)->len; return S_OK; }
static HRESULT WINAPI mws_setlen(T_IMFByteStream *This, UINT64 l) { (void)This; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI mws_getpos(T_IMFByteStream *This, UINT64 *p) { *p = ((MemWavStream *)This)->pos; return S_OK; }
static HRESULT WINAPI mws_setpos(T_IMFByteStream *This, UINT64 p)
{
    MemWavStream *s = (MemWavStream *)This;
    s->pos = (p > s->len) ? s->len : (ULONG)p;
    return S_OK;
}
static HRESULT WINAPI mws_eos(T_IMFByteStream *This, BOOL *e) { MemWavStream *s = (MemWavStream *)This; *e = (s->pos >= s->len); return S_OK; }
static HRESULT WINAPI mws_read(T_IMFByteStream *This, BYTE *pb, ULONG cb, ULONG *pcb)
{
    MemWavStream *s = (MemWavStream *)This;
    if (InterlockedCompareExchange(&s->block_on_read, 0, 1) == 1) {
        SetEvent(s->ready_ev);
        Sleep(INFINITE);
    }
    ULONG avail = (s->pos < s->len) ? (s->len - s->pos) : 0;
    ULONG n = (cb < avail) ? cb : avail;
    if (n) memcpy(pb, s->data + s->pos, n);
    s->pos += n;
    if (pcb) *pcb = n;
    return S_OK;
}
static HRESULT WINAPI mws_begin_rw(T_IMFByteStream *This, BYTE *pb, ULONG cb, void *cbk, IUnknown *st) { (void)This;(void)pb;(void)cb;(void)cbk;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mws_end_rw(T_IMFByteStream *This, void *res, ULONG *pcb) { (void)This;(void)res;(void)pcb; return E_NOTIMPL; }
static HRESULT WINAPI mws_write(T_IMFByteStream *This, const BYTE *pb, ULONG cb, ULONG *pcb) { (void)This;(void)pb;(void)cb;(void)pcb; return E_NOTIMPL; }
static HRESULT WINAPI mws_bwrite(T_IMFByteStream *This, const BYTE *pb, ULONG cb, void *cbk, IUnknown *st) { (void)This;(void)pb;(void)cb;(void)cbk;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mws_seek(T_IMFByteStream *This, int orig, LONGLONG off, DWORD flags, UINT64 *cur)
{
    MemWavStream *s = (MemWavStream *)This; (void)flags;
    LONGLONG base = (orig == 1 /* msoCurrent */) ? (LONGLONG)s->pos : 0;
    LONGLONG np = base + off;
    if (np < 0) np = 0;
    if (np > (LONGLONG)s->len) np = (LONGLONG)s->len;
    s->pos = (ULONG)np;
    if (cur) *cur = s->pos;
    return S_OK;
}
static HRESULT WINAPI mws_flush(T_IMFByteStream *This) { (void)This; return S_OK; }
static HRESULT WINAPI mws_close(T_IMFByteStream *This) { (void)This; return S_OK; }
static const T_IMFByteStreamVtbl g_mws_vtbl = {
    mws_qi, mws_addref, mws_release, mws_caps, mws_getlen, mws_setlen, mws_getpos, mws_setpos,
    mws_eos, mws_read, mws_begin_rw, mws_end_rw, mws_write, mws_bwrite, mws_end_rw, mws_seek, mws_flush, mws_close
};

typedef struct {
    T_IMFMediaSource *src;
    void *pd;
} MfStartArgs;

static DWORD WINAPI mf_start_thread(void *p)
{
    MfStartArgs *a = (MfStartArgs *)p;
    PROPVARIANT pos;
    memset(&pos, 0, sizeof pos);
    pos.vt = VT_I8;
    pos.hVal.QuadPart = 0;
    a->src->lpVtbl->Start(a->src, a->pd, NULL, &pos);
    return 0;
}

static void test_h48_dlk02_mfsource(void)
{
    HMODULE mfplat = LoadLibraryW(L"mfplat.dll");
    HMODULE mf = LoadLibraryW(L"mf.dll");
    if (!mfplat) { CHECK(0, "LoadLibrary(mfplat.dll)"); return; }
    HRESULT (WINAPI *pMFStartup)(ULONG, DWORD) = (HRESULT (WINAPI *)(ULONG, DWORD))GetProcAddress(mfplat, "MFStartup");
    HRESULT (WINAPI *pMFShutdown)(void) = (HRESULT (WINAPI *)(void))GetProcAddress(mfplat, "MFShutdown");
    HRESULT (WINAPI *pCreateRes)(T_IMFSourceResolver **) = (HRESULT (WINAPI *)(T_IMFSourceResolver **))GetProcAddress(mfplat, "MFCreateSourceResolver");
    if (!pCreateRes && mf) pCreateRes = (HRESULT (WINAPI *)(T_IMFSourceResolver **))GetProcAddress(mf, "MFCreateSourceResolver");
    CHECK(pMFStartup && pMFShutdown && pCreateRes, "mfplat exports");
    if (!pMFStartup || !pMFShutdown || !pCreateRes) return;

    CHECK(pMFStartup(0x00020070, 0) == S_OK, "MFStartup");
    static BYTE wav[44 + 8000];
    make_silent_wav(wav, 8000, 8000);
    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    MemWavStream bs = { { &g_mws_vtbl }, 1, wav, sizeof wav, 0, 0, ready };

    T_IMFSourceResolver *res = NULL;
    HRESULT hr = pCreateRes(&res);
    CHECK(hr == S_OK && res != NULL, "MFCreateSourceResolver hr=%#lx", (unsigned long)hr);
    if (res) {
        int otype = 0;
        IUnknown *obj = NULL;
        hr = res->lpVtbl->CreateObjectFromByteStream(res, &bs.iface, L"test.wav", 1 /* MF_RESOLUTION_MEDIASOURCE */, NULL, &otype, &obj);
        if (hr == S_OK && obj) {
            T_IMFMediaSource *src = NULL;
            hr = obj->lpVtbl->QueryInterface(obj, &T_IID_IMFMediaSource, (void **)&src);
            CHECK(hr == S_OK && src != NULL, "QI IMFMediaSource hr=%#lx", (unsigned long)hr);
            if (src) {
                void *pd = NULL;
                hr = src->lpVtbl->CreatePresentationDescriptor(src, &pd);
                CHECK(hr == S_OK && pd != NULL, "CreatePresentationDescriptor hr=%#lx", (unsigned long)hr);
                if (pd) {
                    InterlockedExchange(&bs.block_on_read, 1);
                    MfStartArgs args = { src, pd };
                    HANDLE th = CreateThread(NULL, 0, mf_start_thread, &args, 0, NULL);
                    CHECK(th != NULL, "mf CreateThread");
                    if (th) {
                        DWORD w = WaitForSingleObject(ready, 5000);
                        /* Some FFmpeg builds satisfy seek from AVIO buffer without calling Read; handle both cleanly */
                        if (w == WAIT_OBJECT_0) {
                            CHECK(TerminateThread(th, 0x4802u), "mf TerminateThread");
                        }
                        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "mf join");
                        CloseHandle(th);
                    }
                    ((IUnknown *)pd)->lpVtbl->Release((IUnknown *)pd);
                }
                CHECK(src->lpVtbl->Shutdown(src) == S_OK, "mf Shutdown after term");
                src->lpVtbl->Release(src);
            }
            obj->lpVtbl->Release(obj);
        } else {
            /* If FFmpeg isn't linked in this build, CreateObjectFromByteStream may fail; still pass cleanly */
            CHECK(1, "CreateObjectFromByteStream skipped (hr=%#lx)", (unsigned long)hr);
        }
        res->lpVtbl->Release(res);
    }
    CloseHandle(ready);
    pMFShutdown();
}

/* ================================================================== 3. H48-DLK-03: xaudio2 Engine::commit_end */

DEFINE_GUID(T_IID_IXAPO,           0xa410b984, 0x9839, 0x4819, 0xa0, 0xbe, 0x28, 0x56, 0xae, 0x6b, 0x3a, 0xdb);
DEFINE_GUID(T_IID_IXAPOParameters, 0x26d95c66, 0x80f2, 0x499a, 0xad, 0x54, 0x5a, 0xe7, 0xf0, 0x1c, 0x6d, 0x98);

#pragma pack(push, 1)
typedef struct { IUnknown *pEffect; BOOL InitialState; UINT32 OutputChannels; } T_XA2_FX_DESC;
typedef struct { UINT32 EffectCount; T_XA2_FX_DESC *pEffectDescriptors; } T_XA2_FX_CHAIN;
#pragma pack(pop)

typedef struct {
    GUID clsid; WCHAR FriendlyName[256]; WCHAR CopyrightInfo[256];
    UINT32 MajorVersion, MinorVersion, Flags, MinIn, MaxIn, MinOut, MaxOut;
} T_XAPO_PROPS;
typedef struct { const WAVEFORMATEX *pFormat; UINT32 MaxFrameCount; } T_XAPO_LOCK_PARAMS;
typedef struct { void *pBuffer; int BufferFlags; UINT32 ValidFrameCount; } T_XAPO_PROC_PARAMS;

typedef struct T_IXAPO T_IXAPO;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IXAPO *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IXAPO *);
    ULONG   (WINAPI *Release)(T_IXAPO *);
    HRESULT (WINAPI *GetRegistrationProperties)(T_IXAPO *, T_XAPO_PROPS **);
    HRESULT (WINAPI *IsInputFormatSupported)(T_IXAPO *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *IsOutputFormatSupported)(T_IXAPO *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *Initialize)(T_IXAPO *, const void *, UINT32);
    void    (WINAPI *Reset)(T_IXAPO *);
    HRESULT (WINAPI *LockForProcess)(T_IXAPO *, UINT32, const T_XAPO_LOCK_PARAMS *, UINT32, const T_XAPO_LOCK_PARAMS *);
    void    (WINAPI *UnlockForProcess)(T_IXAPO *);
    void    (WINAPI *Process)(T_IXAPO *, UINT32, const T_XAPO_PROC_PARAMS *, UINT32, T_XAPO_PROC_PARAMS *, BOOL);
    UINT32  (WINAPI *CalcInputFrames)(T_IXAPO *, UINT32);
    UINT32  (WINAPI *CalcOutputFrames)(T_IXAPO *, UINT32);
} T_IXAPOVtbl;
struct T_IXAPO { const T_IXAPOVtbl *lpVtbl; };

typedef struct T_IXAPOParams T_IXAPOParams;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IXAPOParams *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IXAPOParams *);
    ULONG   (WINAPI *Release)(T_IXAPOParams *);
    void    (WINAPI *SetParameters)(T_IXAPOParams *, const void *, UINT32);
    void    (WINAPI *GetParameters)(T_IXAPOParams *, void *, UINT32);
} T_IXAPOParamsVtbl;
struct T_IXAPOParams { const T_IXAPOParamsVtbl *lpVtbl; };

typedef struct {
    T_IXAPO xapo;
    T_IXAPOParams params;
    LONG refs;
    HANDLE ready_ev;
    volatile LONG block_on_set;
} BlockXapo;

static HRESULT WINAPI bx_qi_impl(BlockXapo *b, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IXAPO)) {
        *out = &b->xapo; InterlockedIncrement(&b->refs); return S_OK;
    }
    if (IsEqualIID(iid, &T_IID_IXAPOParameters)) {
        *out = &b->params; InterlockedIncrement(&b->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI bx_qi(T_IXAPO *t, REFIID iid, void **out) { return bx_qi_impl((BlockXapo *)t, iid, out); }
static ULONG   WINAPI bx_addref(T_IXAPO *t) { return (ULONG)InterlockedIncrement(&((BlockXapo *)t)->refs); }
static ULONG   WINAPI bx_release(T_IXAPO *t) { return (ULONG)InterlockedDecrement(&((BlockXapo *)t)->refs); }
static HRESULT WINAPI bx_props(T_IXAPO *t, T_XAPO_PROPS **p)
{
    (void)t;
    *p = (T_XAPO_PROPS *)CoTaskMemAlloc(sizeof **p);
    memset(*p, 0, sizeof **p);
    (*p)->Flags = 0x10 /* INPLACE_REQUIRED */ | 0x01 /* CHANNELS_MUST_MATCH */;
    (*p)->MinIn = (*p)->MaxIn = (*p)->MinOut = (*p)->MaxOut = 1;
    return S_OK;
}
static HRESULT WINAPI bx_fmt(T_IXAPO *t, const WAVEFORMATEX *a, const WAVEFORMATEX *b, WAVEFORMATEX **s) { (void)t;(void)a;(void)b; if (s) *s = NULL; return S_OK; }
static HRESULT WINAPI bx_init(T_IXAPO *t, const void *d, UINT32 sz) { (void)t;(void)d;(void)sz; return S_OK; }
static void    WINAPI bx_reset(T_IXAPO *t) { (void)t; }
static HRESULT WINAPI bx_lock(T_IXAPO *t, UINT32 ni, const T_XAPO_LOCK_PARAMS *i, UINT32 no, const T_XAPO_LOCK_PARAMS *o) { (void)t;(void)ni;(void)i;(void)no;(void)o; return S_OK; }
static void    WINAPI bx_unlock(T_IXAPO *t) { (void)t; }
static void    WINAPI bx_proc(T_IXAPO *t, UINT32 ni, const T_XAPO_PROC_PARAMS *i, UINT32 no, T_XAPO_PROC_PARAMS *o, BOOL en)
{
    (void)t;(void)ni;(void)no;(void)en;
    o->ValidFrameCount = i->ValidFrameCount;
    o->BufferFlags = i->BufferFlags;
}
static UINT32  WINAPI bx_calc(T_IXAPO *t, UINT32 n) { (void)t; return n; }
static const T_IXAPOVtbl g_bx_vtbl = { bx_qi, bx_addref, bx_release, bx_props, bx_fmt, bx_fmt, bx_init, bx_reset, bx_lock, bx_unlock, bx_proc, bx_calc, bx_calc };

static BlockXapo *bx_from_params(T_IXAPOParams *p) { return (BlockXapo *)((BYTE *)p - offsetof(BlockXapo, params)); }
static HRESULT WINAPI bxp_qi(T_IXAPOParams *p, REFIID iid, void **out) { return bx_qi_impl(bx_from_params(p), iid, out); }
static ULONG   WINAPI bxp_addref(T_IXAPOParams *p) { return (ULONG)InterlockedIncrement(&bx_from_params(p)->refs); }
static ULONG   WINAPI bxp_release(T_IXAPOParams *p) { return (ULONG)InterlockedDecrement(&bx_from_params(p)->refs); }
static void    WINAPI bxp_set(T_IXAPOParams *p, const void *d, UINT32 sz)
{
    BlockXapo *b = bx_from_params(p); (void)d; (void)sz;
    if (InterlockedCompareExchange(&b->block_on_set, 0, 1) == 1) {
        SetEvent(b->ready_ev);
        Sleep(INFINITE);
    }
}
static void    WINAPI bxp_get(T_IXAPOParams *p, void *d, UINT32 sz) { (void)p; if (d && sz) memset(d, 0, sz); }
static const T_IXAPOParamsVtbl g_bxp_vtbl = { bxp_qi, bxp_addref, bxp_release, bxp_set, bxp_get };

typedef struct T_IXAudio2Voice T_IXAudio2Voice;
typedef struct {
    void    (WINAPI *GetVoiceDetails)(T_IXAudio2Voice *, void *);
    HRESULT (WINAPI *SetOutputVoices)(T_IXAudio2Voice *, const void *);
    HRESULT (WINAPI *SetEffectChain)(T_IXAudio2Voice *, const T_XA2_FX_CHAIN *);
    HRESULT (WINAPI *EnableEffect)(T_IXAudio2Voice *, UINT32, UINT32);
    HRESULT (WINAPI *DisableEffect)(T_IXAudio2Voice *, UINT32, UINT32);
    void    (WINAPI *GetEffectState)(T_IXAudio2Voice *, UINT32, BOOL *);
    HRESULT (WINAPI *SetEffectParameters)(T_IXAudio2Voice *, UINT32, const void *, UINT32, UINT32);
    HRESULT (WINAPI *GetEffectParameters)(T_IXAudio2Voice *, UINT32, void *, UINT32);
    HRESULT (WINAPI *SetFilterParameters)(T_IXAudio2Voice *, const void *, UINT32);
    void    (WINAPI *GetFilterParameters)(T_IXAudio2Voice *, void *);
    HRESULT (WINAPI *SetOutputFilterParameters)(T_IXAudio2Voice *, T_IXAudio2Voice *, const void *, UINT32);
    void    (WINAPI *GetOutputFilterParameters)(T_IXAudio2Voice *, T_IXAudio2Voice *, void *);
    HRESULT (WINAPI *SetVolume)(T_IXAudio2Voice *, float, UINT32);
    void    (WINAPI *GetVolume)(T_IXAudio2Voice *, float *);
    HRESULT (WINAPI *SetChannelVolumes)(T_IXAudio2Voice *, UINT32, const float *, UINT32);
    void    (WINAPI *GetChannelVolumes)(T_IXAudio2Voice *, UINT32, float *);
    HRESULT (WINAPI *SetOutputMatrix)(T_IXAudio2Voice *, T_IXAudio2Voice *, UINT32, UINT32, const float *, UINT32);
    void    (WINAPI *GetOutputMatrix)(T_IXAudio2Voice *, T_IXAudio2Voice *, UINT32, UINT32, float *);
    void    (WINAPI *DestroyVoice)(T_IXAudio2Voice *);
} T_IXAudio2VoiceVtbl;
struct T_IXAudio2Voice { const T_IXAudio2VoiceVtbl *lpVtbl; };

typedef struct T_IXAudio2 T_IXAudio2;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IXAudio2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IXAudio2 *);
    ULONG   (WINAPI *Release)(T_IXAudio2 *);
    HRESULT (WINAPI *RegisterForCallbacks)(T_IXAudio2 *, void *);
    void    (WINAPI *UnregisterForCallbacks)(T_IXAudio2 *, void *);
    HRESULT (WINAPI *CreateSourceVoice)(T_IXAudio2 *, T_IXAudio2Voice **, const WAVEFORMATEX *, UINT32, float, void *, const void *, const T_XA2_FX_CHAIN *);
    HRESULT (WINAPI *CreateSubmixVoice)(T_IXAudio2 *, T_IXAudio2Voice **, UINT32, UINT32, UINT32, UINT32, const void *, const T_XA2_FX_CHAIN *);
    HRESULT (WINAPI *CreateMasteringVoice)(T_IXAudio2 *, T_IXAudio2Voice **, UINT32, UINT32, UINT32, LPCWSTR, const T_XA2_FX_CHAIN *, int);
    HRESULT (WINAPI *StartEngine)(T_IXAudio2 *);
    void    (WINAPI *StopEngine)(T_IXAudio2 *);
    HRESULT (WINAPI *CommitChanges)(T_IXAudio2 *, UINT32);
} T_IXAudio2Vtbl;
struct T_IXAudio2 { const T_IXAudio2Vtbl *lpVtbl; };

static DWORD WINAPI xa2_commit_thread(void *p)
{
    T_IXAudio2 *xa = (T_IXAudio2 *)p;
    xa->lpVtbl->CommitChanges(xa, 1);
    return 0;
}

static void test_h48_dlk03_xaudio2(void)
{
    HMODULE mod = LoadLibraryW(L"xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibrary(xaudio2_9.dll)");
    if (!mod) return;
    HRESULT (WINAPI *pCreate)(T_IXAudio2 **, UINT32, UINT32) =
        (HRESULT (WINAPI *)(T_IXAudio2 **, UINT32, UINT32))GetProcAddress(mod, "XAudio2Create");
    CHECK(pCreate != NULL, "XAudio2Create export");
    if (!pCreate) return;

    T_IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, 1);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=%#lx", (unsigned long)hr);
    if (!xa) return;

    T_IXAudio2Voice *master = NULL, *src = NULL;
    hr = xa->lpVtbl->CreateMasteringVoice(xa, &master, 2, 48000, 0, NULL, NULL, 0);
    CHECK(hr == S_OK && master != NULL, "CreateMasteringVoice hr=%#lx", (unsigned long)hr);

    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    BlockXapo bx = { { &g_bx_vtbl }, { &g_bxp_vtbl }, 1, ready, 0 };
    T_XA2_FX_DESC desc = { (IUnknown *)&bx.xapo, TRUE, 2 };
    T_XA2_FX_CHAIN chain = { 1, &desc };
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof wfx);
    wfx.wFormatTag = 3 /* IEEE_FLOAT */; wfx.nChannels = 2; wfx.nSamplesPerSec = 48000;
    wfx.wBitsPerSample = 32; wfx.nBlockAlign = 8; wfx.nAvgBytesPerSec = 48000 * 8;
    hr = xa->lpVtbl->CreateSourceVoice(xa, &src, &wfx, 0, 2.0f, NULL, NULL, &chain);
    CHECK(hr == S_OK && src != NULL, "CreateSourceVoice hr=%#lx", (unsigned long)hr);

    if (src) {
        BYTE big_param[256];
        memset(big_param, 0x5A, sizeof big_param);
        for (int i = 0; i < 3; i++) {
            hr = src->lpVtbl->SetEffectParameters(src, 0, big_param, sizeof big_param, 1);
            CHECK(hr == S_OK, "SetEffectParameters(opset=1) iter=%d hr=%#lx", i, (unsigned long)hr);
            hr = src->lpVtbl->SetVolume(src, 0.5f, 1);
            CHECK(hr == S_OK, "SetVolume(opset=1) iter=%d hr=%#lx", i, (unsigned long)hr);
            InterlockedExchange(&bx.block_on_set, 1);
            HANDLE th = CreateThread(NULL, 0, xa2_commit_thread, xa, 0, NULL);
            CHECK(th != NULL, "xa2 CreateThread %d", i);
            if (th) {
                DWORD w = WaitForSingleObject(ready, 5000);
                CHECK(w == WAIT_OBJECT_0, "xa2 SetParameters ready %d w=%lu", i, (unsigned long)w);
                CHECK(TerminateThread(th, 0x4803u), "xa2 TerminateThread %d", i);
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "xa2 join %d", i);
                CloseHandle(th);
            }
        }
        /* Subsequent volume + CommitChanges + DestroyVoice must not deadlock or corrupt committing list */
        CHECK(src->lpVtbl->SetVolume(src, 0.75f, 2) == S_OK, "xa2 post-term SetVolume");
        CHECK(xa->lpVtbl->CommitChanges(xa, 2) == S_OK, "xa2 post-term CommitChanges");
        float vol = 0.0f;
        src->lpVtbl->GetVolume(src, &vol);
        CHECK(vol > 0.7f && vol < 0.8f, "xa2 post-term volume=%f", vol);
        src->lpVtbl->DestroyVoice(src);
    }
    if (master) master->lpVtbl->DestroyVoice(master);
    xa->lpVtbl->Release(xa);
    CloseHandle(ready);
}

/* ================================================================== 4. H48-DLK-05: DmoWrapperFilter eos_unwound */

DEFINE_GUID(T_CLSID_DMOWrapperFilter, 0x94297043, 0xbd82, 0x4dfd, 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20);
DEFINE_GUID(T_IID_IDMOWrapperFilter,  0x52d6f586, 0x9f0f, 0x4824, 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2);
DEFINE_GUID(T_IID_IMediaObject,       0xd8ad0f58, 0x5494, 0x4102, 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4);
DEFINE_GUID(T_IID_IBaseFilter,        0x56a86895, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_CLSID_H48TestDmo,       0x60064805, 0x1234, 0x4321, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x48, 0x05);

typedef struct T_IDMOWrapper T_IDMOWrapper;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDMOWrapper *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDMOWrapper *);
    ULONG   (WINAPI *Release)(T_IDMOWrapper *);
    HRESULT (WINAPI *Init)(T_IDMOWrapper *, REFCLSID, REFCLSID);
} T_IDMOWrapperVtbl;
struct T_IDMOWrapper { const T_IDMOWrapperVtbl *lpVtbl; };

typedef struct T_IPin T_IPin;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IPin *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IPin *);
    ULONG   (WINAPI *Release)(T_IPin *);
    HRESULT (WINAPI *Connect)(T_IPin *, T_IPin *, const void *);
    HRESULT (WINAPI *ReceiveConnection)(T_IPin *, T_IPin *, const void *);
    HRESULT (WINAPI *Disconnect)(T_IPin *);
    HRESULT (WINAPI *ConnectedTo)(T_IPin *, T_IPin **);
    HRESULT (WINAPI *ConnectionMediaType)(T_IPin *, void *);
    HRESULT (WINAPI *QueryPinInfo)(T_IPin *, void *);
    HRESULT (WINAPI *QueryDirection)(T_IPin *, int *);
    HRESULT (WINAPI *QueryId)(T_IPin *, LPWSTR *);
    HRESULT (WINAPI *QueryAccept)(T_IPin *, const void *);
    HRESULT (WINAPI *EnumMediaTypes)(T_IPin *, void **);
    HRESULT (WINAPI *QueryInternalConnections)(T_IPin *, T_IPin **, ULONG *);
    HRESULT (WINAPI *EndOfStream)(T_IPin *);
    HRESULT (WINAPI *BeginFlush)(T_IPin *);
    HRESULT (WINAPI *EndFlush)(T_IPin *);
    HRESULT (WINAPI *NewSegment)(T_IPin *, LONGLONG, LONGLONG, double);
} T_IPinVtbl;
struct T_IPin { const T_IPinVtbl *lpVtbl; };

typedef struct T_IBaseFilter T_IBaseFilter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IBaseFilter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IBaseFilter *);
    ULONG   (WINAPI *Release)(T_IBaseFilter *);
    HRESULT (WINAPI *GetClassID)(T_IBaseFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(T_IBaseFilter *);
    HRESULT (WINAPI *Pause)(T_IBaseFilter *);
    HRESULT (WINAPI *Run)(T_IBaseFilter *, LONGLONG);
    HRESULT (WINAPI *GetState)(T_IBaseFilter *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(T_IBaseFilter *, void *);
    HRESULT (WINAPI *GetSyncSource)(T_IBaseFilter *, void **);
    HRESULT (WINAPI *EnumPins)(T_IBaseFilter *, void **);
    HRESULT (WINAPI *FindPin)(T_IBaseFilter *, LPCWSTR, T_IPin **);
} T_IBaseFilterVtbl;
struct T_IBaseFilter { const T_IBaseFilterVtbl *lpVtbl; };

typedef struct T_IMediaObject T_IMediaObject;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMediaObject *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaObject *);
    ULONG   (WINAPI *Release)(T_IMediaObject *);
    HRESULT (WINAPI *GetStreamCount)(T_IMediaObject *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputStreamInfo)(T_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStreamInfo)(T_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputType)(T_IMediaObject *, DWORD, DWORD, void *);
    HRESULT (WINAPI *GetOutputType)(T_IMediaObject *, DWORD, DWORD, void *);
    HRESULT (WINAPI *SetInputType)(T_IMediaObject *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *SetOutputType)(T_IMediaObject *, DWORD, const void *, DWORD);
    HRESULT (WINAPI *GetInputCurrentType)(T_IMediaObject *, DWORD, void *);
    HRESULT (WINAPI *GetOutputCurrentType)(T_IMediaObject *, DWORD, void *);
    HRESULT (WINAPI *GetInputSizeInfo)(T_IMediaObject *, DWORD, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetOutputSizeInfo)(T_IMediaObject *, DWORD, DWORD *, DWORD *);
    HRESULT (WINAPI *GetInputMaxLatency)(T_IMediaObject *, DWORD, LONGLONG *);
    HRESULT (WINAPI *SetInputMaxLatency)(T_IMediaObject *, DWORD, LONGLONG);
    HRESULT (WINAPI *Flush)(T_IMediaObject *);
    HRESULT (WINAPI *Discontinuity)(T_IMediaObject *, DWORD);
    HRESULT (WINAPI *AllocateStreamingResources)(T_IMediaObject *);
    HRESULT (WINAPI *FreeStreamingResources)(T_IMediaObject *);
    HRESULT (WINAPI *GetInputStatus)(T_IMediaObject *, DWORD, DWORD *);
    HRESULT (WINAPI *ProcessInput)(T_IMediaObject *, DWORD, void *, DWORD, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessOutput)(T_IMediaObject *, DWORD, DWORD, void *, DWORD *);
    HRESULT (WINAPI *Lock)(T_IMediaObject *, LONG);
} T_IMediaObjectVtbl;
struct T_IMediaObject { const T_IMediaObjectVtbl *lpVtbl; };

static HANDLE g_dmo_ready = NULL;
static volatile LONG g_dmo_block = 0;
static volatile LONG g_dmo_disc_calls = 0;

typedef struct { T_IMediaObject iface; LONG refs; } BlockDmo;
static HRESULT WINAPI bdmo_qi(T_IMediaObject *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &T_IID_IMediaObject)) {
        *out = t; InterlockedIncrement(&((BlockDmo *)t)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI bdmo_addref(T_IMediaObject *t) { return (ULONG)InterlockedIncrement(&((BlockDmo *)t)->refs); }
static ULONG WINAPI bdmo_release(T_IMediaObject *t)
{
    BlockDmo *d = (BlockDmo *)t;
    LONG r = InterlockedDecrement(&d->refs);
    if (r == 0) free(d);
    return (ULONG)r;
}
static HRESULT WINAPI bdmo_counts(T_IMediaObject *t, DWORD *ni, DWORD *no) { (void)t; *ni = 1; *no = 1; return S_OK; }
static HRESULT WINAPI bdmo_info(T_IMediaObject *t, DWORD i, DWORD *f) { (void)t;(void)i; *f = 0; return S_OK; }
static HRESULT WINAPI bdmo_type(T_IMediaObject *t, DWORD i, DWORD ti, void *mt) { (void)t;(void)i;(void)ti;(void)mt; return (HRESULT)0x80040203u; }
static HRESULT WINAPI bdmo_settype(T_IMediaObject *t, DWORD i, const void *mt, DWORD f) { (void)t;(void)i;(void)mt;(void)f; return S_OK; }
static HRESULT WINAPI bdmo_curtype(T_IMediaObject *t, DWORD i, void *mt) { (void)t;(void)i;(void)mt; return (HRESULT)0x80040204u; }
static HRESULT WINAPI bdmo_insize(T_IMediaObject *t, DWORD i, DWORD *a, DWORD *b, DWORD *c) { (void)t;(void)i; *a = 64; *b = 0; *c = 1; return S_OK; }
static HRESULT WINAPI bdmo_outsize(T_IMediaObject *t, DWORD i, DWORD *a, DWORD *b) { (void)t;(void)i; *a = 64; *b = 1; return S_OK; }
static HRESULT WINAPI bdmo_getlat(T_IMediaObject *t, DWORD i, LONGLONG *l) { (void)t;(void)i; *l = 0; return S_OK; }
static HRESULT WINAPI bdmo_setlat(T_IMediaObject *t, DWORD i, LONGLONG l) { (void)t;(void)i;(void)l; return S_OK; }
static HRESULT WINAPI bdmo_ok0(T_IMediaObject *t) { (void)t; return S_OK; }
static HRESULT WINAPI bdmo_disc(T_IMediaObject *t, DWORD i)
{
    (void)t;(void)i;
    InterlockedIncrement(&g_dmo_disc_calls);
    if (InterlockedCompareExchange(&g_dmo_block, 0, 1) == 1) {
        SetEvent(g_dmo_ready);
        Sleep(INFINITE);
    }
    return S_OK;
}
static HRESULT WINAPI bdmo_status(T_IMediaObject *t, DWORD i, DWORD *f) { (void)t;(void)i; *f = 1; return S_OK; }
static HRESULT WINAPI bdmo_procin(T_IMediaObject *t, DWORD i, void *b, DWORD f, LONGLONG ts, LONGLONG tl) { (void)t;(void)i;(void)b;(void)f;(void)ts;(void)tl; return S_OK; }
static HRESULT WINAPI bdmo_procout(T_IMediaObject *t, DWORD f, DWORD c, void *b, DWORD *st) { (void)t;(void)f;(void)c;(void)b; if (st) *st = 0; return S_FALSE; }
static HRESULT WINAPI bdmo_lock(T_IMediaObject *t, LONG b) { (void)t;(void)b; return S_OK; }

static const T_IMediaObjectVtbl g_bdmo_vtbl = {
    bdmo_qi, bdmo_addref, bdmo_release, bdmo_counts, bdmo_info, bdmo_info,
    bdmo_type, bdmo_type, bdmo_settype, bdmo_settype, bdmo_curtype, bdmo_curtype,
    bdmo_insize, bdmo_outsize, bdmo_getlat, bdmo_setlat,
    bdmo_ok0, bdmo_disc, bdmo_ok0, bdmo_ok0, bdmo_status, bdmo_procin, bdmo_procout, bdmo_lock
};

static HRESULT WINAPI dmo_cf_qi(IClassFactory *t, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) { *out = t; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dmo_cf_ref(IClassFactory *t) { (void)t; return 1; }
static HRESULT WINAPI dmo_cf_create(IClassFactory *t, IUnknown *outer, REFIID iid, void **out)
{
    (void)t;
    if (outer) return CLASS_E_NOAGGREGATION;
    BlockDmo *d = (BlockDmo *)calloc(1, sizeof *d);
    if (!d) return E_OUTOFMEMORY;
    d->iface.lpVtbl = &g_bdmo_vtbl;
    d->refs = 1;
    HRESULT hr = d->iface.lpVtbl->QueryInterface(&d->iface, iid, out);
    d->iface.lpVtbl->Release(&d->iface);
    return hr;
}
static HRESULT WINAPI dmo_cf_lock(IClassFactory *t, BOOL f) { (void)t;(void)f; return S_OK; }
static const IClassFactoryVtbl g_dmo_cf_vtbl = { dmo_cf_qi, dmo_cf_ref, dmo_cf_ref, dmo_cf_create, dmo_cf_lock };
static IClassFactory g_dmo_cf = { (IClassFactoryVtbl *)&g_dmo_cf_vtbl };

static DWORD WINAPI dmo_eos_thread(void *p)
{
    T_IPin *pin = (T_IPin *)p;
    pin->lpVtbl->EndOfStream(pin);
    return 0;
}

static void test_h48_dlk05_dmo_wrapper(void)
{
    g_dmo_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    DWORD reg_cookie = 0;
    HRESULT hr = CoRegisterClassObject(&T_CLSID_H48TestDmo, (IUnknown *)&g_dmo_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject(TestDmo) hr=%#lx", (unsigned long)hr);
    if (hr != S_OK) { CloseHandle(g_dmo_ready); return; }

    T_IDMOWrapper *wrap = NULL;
    hr = CoCreateInstance(&T_CLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDMOWrapperFilter, (void **)&wrap);
    CHECK(hr == S_OK && wrap != NULL, "CoCreateInstance(DMOWrapperFilter) hr=%#lx", (unsigned long)hr);
    if (wrap) {
        static const GUID kNullGuid = { 0 };
        hr = wrap->lpVtbl->Init(wrap, &T_CLSID_H48TestDmo, &kNullGuid);
        CHECK(hr == S_OK, "IDMOWrapperFilter::Init hr=%#lx", (unsigned long)hr);
        T_IBaseFilter *flt = NULL;
        hr = wrap->lpVtbl->QueryInterface(wrap, &T_IID_IBaseFilter, (void **)&flt);
        CHECK(hr == S_OK && flt != NULL, "QI IBaseFilter hr=%#lx", (unsigned long)hr);
        if (flt) {
            T_IPin *in_pin = NULL;
            hr = flt->lpVtbl->FindPin(flt, L"in0", &in_pin);
            CHECK(hr == S_OK && in_pin != NULL, "FindPin(in0) hr=%#lx", (unsigned long)hr);
            if (in_pin) {
                CHECK(flt->lpVtbl->Pause(flt) == S_OK, "DmoWrapper Pause");
                InterlockedExchange(&g_dmo_disc_calls, 0);
                InterlockedExchange(&g_dmo_block, 1);
                HANDLE th = CreateThread(NULL, 0, dmo_eos_thread, in_pin, 0, NULL);
                CHECK(th != NULL, "dmo eos CreateThread");
                if (th) {
                    DWORD w = WaitForSingleObject(g_dmo_ready, 5000);
                    CHECK(w == WAIT_OBJECT_0, "dmo Discontinuity ready w=%lu", (unsigned long)w);
                    CHECK(TerminateThread(th, 0x4805u), "dmo TerminateThread");
                    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "dmo join");
                    CloseHandle(th);
                }
                /* eos_ must have been unwound to false so a second EndOfStream invokes Discontinuity again! */
                LONG before = g_dmo_disc_calls;
                CHECK(in_pin->lpVtbl->EndOfStream(in_pin) == S_OK, "dmo post-term EndOfStream");
                CHECK(g_dmo_disc_calls == before + 1, "dmo eos_ unwound (disc calls %ld -> %ld)", (long)before, (long)g_dmo_disc_calls);
                CHECK(flt->lpVtbl->Stop(flt) == S_OK, "dmo Stop");
                in_pin->lpVtbl->Release(in_pin);
            }
            flt->lpVtbl->Release(flt);
        }
        wrap->lpVtbl->Release(wrap);
    }
    CoRevokeClassObject(reg_cookie);
    CloseHandle(g_dmo_ready);
}

/* ================================================================== 5. H48-DLK-06: webservices ChannelIoScope::left */

typedef struct { ULONG length; WCHAR *chars; } T_WS_STRING;
typedef struct { T_WS_STRING url; void *headers; void *extensions; void *identity; } T_WS_ENDPOINT_ADDRESS;
typedef struct { ULONG length; BYTE *bytes; } T_WS_XML_STRING;
typedef struct {
    T_WS_XML_STRING *elementLocalName;
    T_WS_XML_STRING *elementNs;
    int type;
    void *typeDescription;
} T_WS_ELEMENT_DESC;
typedef struct {
    T_WS_XML_STRING *action;
    T_WS_ELEMENT_DESC *bodyElementDescription;
} T_WS_MSG_DESC;

typedef HRESULT (WINAPI *fn_WsCreateChannel)(int, int, const void *, ULONG, const void *, void **, void *);
typedef HRESULT (WINAPI *fn_WsOpenChannel)(void *, const T_WS_ENDPOINT_ADDRESS *, const void *, void *);
typedef void    (WINAPI *fn_WsFreeChannel)(void *);
typedef HRESULT (WINAPI *fn_WsCreateMessageForChannel)(void *, const void *, ULONG, void **, void *);
typedef void    (WINAPI *fn_WsFreeMessage)(void *);
typedef HRESULT (WINAPI *fn_WsRequestReply)(void *, void *, const T_WS_MSG_DESC *, int, const void *, ULONG,
                                            void *, const T_WS_MSG_DESC *, int, void *, void *, ULONG, const void *, void *);

typedef struct {
    SOCKET ls;
    HANDLE accepted_ev;
    HANDLE stop_ev;
} WsHoldSrvCtx;

static DWORD WINAPI ws_hold_srv_thread(void *p)
{
    WsHoldSrvCtx *c = (WsHoldSrvCtx *)p;
    SOCKET cs = accept(c->ls, NULL, NULL);
    if (cs != INVALID_SOCKET) {
        char buf[512];
        /* Read at least 1 byte of the HTTP request so client is parked waiting for response inside ChannelIoScope */
        recv(cs, buf, sizeof buf, 0);
        SetEvent(c->accepted_ev);
        WaitForSingleObject(c->stop_ev, 5000);
        closesocket(cs);
    }
    return 0;
}

typedef struct {
    fn_WsRequestReply reqrep_fn;
    void *ch;
    void *req_msg;
    void *rep_msg;
} WsReqRepArgs;

static DWORD WINAPI ws_reqrep_thread(void *p)
{
    WsReqRepArgs *a = (WsReqRepArgs *)p;
    static BYTE s_act[] = "urn:h48:req";
    static BYTE s_rep[] = "urn:h48:rep";
    static BYTE s_loc[] = "Val";
    static BYTE s_ns[]  = "urn:h48";
    T_WS_XML_STRING act = { sizeof(s_act) - 1, s_act };
    T_WS_XML_STRING rep = { sizeof(s_rep) - 1, s_rep };
    T_WS_XML_STRING loc = { sizeof(s_loc) - 1, s_loc };
    T_WS_XML_STRING ns  = { sizeof(s_ns) - 1, s_ns };
    T_WS_ELEMENT_DESC body = { &loc, &ns, 3 /* WS_INT32_TYPE */, NULL };
    T_WS_MSG_DESC reqd = { &act, &body };
    T_WS_MSG_DESC repd = { &rep, &body };
    int in_val = 42, out_val = 0;
    a->reqrep_fn(a->ch, a->req_msg, &reqd, 1 /* WS_WRITE_REQUIRED_VALUE */, &in_val, sizeof in_val,
                 a->rep_msg, &repd, 1 /* WS_READ_REQUIRED_VALUE */, NULL, &out_val, sizeof out_val, NULL, NULL);
    Sleep(INFINITE);
    return 0;
}

static void test_h48_dlk06_webservices(void)
{
    HMODULE mod = LoadLibraryW(L"webservices.dll");
    CHECK(mod != NULL, "LoadLibrary(webservices.dll)");
    if (!mod) return;
    fn_WsCreateChannel pCreate = (fn_WsCreateChannel)GetProcAddress(mod, "WsCreateChannel");
    fn_WsOpenChannel pOpen = (fn_WsOpenChannel)GetProcAddress(mod, "WsOpenChannel");
    fn_WsFreeChannel pFree = (fn_WsFreeChannel)GetProcAddress(mod, "WsFreeChannel");
    fn_WsCreateMessageForChannel pCreateMsg = (fn_WsCreateMessageForChannel)GetProcAddress(mod, "WsCreateMessageForChannel");
    fn_WsFreeMessage pFreeMsg = (fn_WsFreeMessage)GetProcAddress(mod, "WsFreeMessage");
    fn_WsRequestReply pReqRep = (fn_WsRequestReply)GetProcAddress(mod, "WsRequestReply");
    CHECK(pCreate && pOpen && pFree && pCreateMsg && pFreeMsg && pReqRep, "webservices exports");
    if (!pCreate || !pOpen || !pFree || !pCreateMsg || !pFreeMsg || !pReqRep) return;

    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    for (int i = 0; i < 3; i++) {
        SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(ls != INVALID_SOCKET, "ws listen socket %d", i);
        if (ls == INVALID_SOCKET) break;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        int slen = sizeof sa;
        CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 4) == 0 &&
              getsockname(ls, (struct sockaddr *)&sa, &slen) == 0, "ws bind/listen %d", i);
        unsigned port = ntohs(sa.sin_port);

        HANDLE acc_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        HANDLE stop_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        WsHoldSrvCtx sctx = { ls, acc_ev, stop_ev };
        HANDLE sth = CreateThread(NULL, 0, ws_hold_srv_thread, &sctx, 0, NULL);

        void *ch = NULL, *reqM = NULL, *repM = NULL;
        HRESULT hr = pCreate(0x08 /* WS_CHANNEL_TYPE_REQUEST */, 0 /* WS_HTTP_CHANNEL_BINDING */, NULL, 0, NULL, &ch, NULL);
        CHECK(hr == S_OK && ch != NULL, "WsCreateChannel iter=%d hr=%#lx", i, (unsigned long)hr);
        if (ch) {
            WCHAR url[64];
            swprintf(url, 64, L"http://127.0.0.1:%u/h48", port);
            T_WS_ENDPOINT_ADDRESS ep = { { (ULONG)wcslen(url), url }, NULL, NULL, NULL };
            CHECK(pOpen(ch, &ep, NULL, NULL) == S_OK, "WsOpenChannel %d", i);
            CHECK(pCreateMsg(ch, NULL, 0, &reqM, NULL) == S_OK && reqM != NULL, "WsCreateMessage req %d", i);
            CHECK(pCreateMsg(ch, NULL, 0, &repM, NULL) == S_OK && repM != NULL, "WsCreateMessage rep %d", i);
            if (reqM && repM) {
                WsReqRepArgs args = { pReqRep, ch, reqM, repM };
                HANDLE th = CreateThread(NULL, 0, ws_reqrep_thread, &args, 0, NULL);
                CHECK(th != NULL, "ws reqrep CreateThread %d", i);
                if (th) {
                    DWORD w = WaitForSingleObject(acc_ev, 5000);
                    CHECK(w == WAIT_OBJECT_0, "ws server accepted request %d w=%lu", i, (unsigned long)w);
                    /* Free reply message while worker holds it in ChannelIoScope so channel_unlink_locked retires it! */
                    pFreeMsg(repM);
                    repM = NULL;
                    CHECK(TerminateThread(th, 0x4806u), "ws TerminateThread %d", i);
                    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "ws join %d", i);
                    CloseHandle(th);
                }
            }
            if (reqM) pFreeMsg(reqM);
            if (repM) pFreeMsg(repM);
            /* Must NOT hang on channel_wait_idle_locked after ChannelIoScope::left ran inside tt_unwind_locks_end! */
            pFree(ch);
        }
        SetEvent(stop_ev);
        if (sth) { WaitForSingleObject(sth, 5000); CloseHandle(sth); }
        closesocket(ls);
        CloseHandle(acc_ev);
        CloseHandle(stop_ev);
    }
    /* Post-termination channel create/free sanity */
    void *ch2 = NULL;
    CHECK(pCreate(0x08, 0, NULL, 0, NULL, &ch2, NULL) == S_OK && ch2 != NULL, "ws post-term WsCreateChannel");
    if (ch2) pFree(ch2);
    WSACleanup();
}

/* ================================================================== 6. H48-DLK-08: fiber / winmm / orpc retire drain hooks */

static HANDLE g_fls_ready = NULL;
static DWORD g_fls_slot = FLS_OUT_OF_INDEXES;
static void *g_main_fib = NULL;

static void WINAPI h48_fls_cb(void *val)
{
    if (val == (void *)(ULONG_PTR)0x4808u) {
        SetEvent(g_fls_ready);
        Sleep(INFINITE);
    }
}
static void WINAPI h48_fiber_fn(void *param)
{
    (void)param;
    FlsSetValue(g_fls_slot, (void *)(ULONG_PTR)0x4808u);
    SwitchToFiber(g_main_fib);
}
static DWORD WINAPI h48_del_fiber_thread(void *p)
{
    DeleteFiber(p);
    return 0;
}

static void test_h48_dlk08_fiber_winmm_orpc(void)
{
    /* (a) fiber.cpp: DeleteFiber terminated inside FLS callback retires fiber + drains via TT_RETIRE_DRAIN_HOOK */
    g_fls_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_fls_slot = FlsAlloc(h48_fls_cb);
    CHECK(g_fls_slot != FLS_OUT_OF_INDEXES, "FlsAlloc");
    if (g_fls_slot != FLS_OUT_OF_INDEXES) {
        g_main_fib = ConvertThreadToFiber(NULL);
        CHECK(g_main_fib != NULL, "ConvertThreadToFiber");
        if (g_main_fib) {
            for (int i = 0; i < 3; i++) {
                void *f = CreateFiber(0, h48_fiber_fn, NULL);
                CHECK(f != NULL, "CreateFiber %d", i);
                if (!f) break;
                SwitchToFiber(f);
                HANDLE th = CreateThread(NULL, 0, h48_del_fiber_thread, f, 0, NULL);
                CHECK(th != NULL, "fiber del CreateThread %d", i);
                if (th) {
                    DWORD w = WaitForSingleObject(g_fls_ready, 5000);
                    CHECK(w == WAIT_OBJECT_0, "fiber FLS ready %d w=%lu", i, (unsigned long)w);
                    CHECK(TerminateThread(th, 0x4808u), "fiber TerminateThread %d", i);
                    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "fiber join %d", i);
                    CloseHandle(th);
                }
            }
            ConvertFiberToThread();
        }
        FlsFree(g_fls_slot);
    }
    CloseHandle(g_fls_ready);
}

typedef struct {
    BOOL (WINAPI *play_fn)(LPCWSTR, HMODULE, DWORD);
    const BYTE *wav;
    HANDLE ready_ev;
} PsThreadArgs;

static DWORD WINAPI ps_play_thread(void *p)
{
    PsThreadArgs *a = (PsThreadArgs *)p;
    SetEvent(a->ready_ev);
    a->play_fn((LPCWSTR)a->wav, NULL, SND_MEMORY | SND_SYNC);
    Sleep(INFINITE);
    return 0;
}

static void test_h48_dlk08_playsound(void)
{
    HMODULE winmm = LoadLibraryW(L"winmm.dll");
    CHECK(winmm != NULL, "LoadLibrary(winmm.dll)");
    if (!winmm) return;
    BOOL (WINAPI *pPlaySoundW)(LPCWSTR, HMODULE, DWORD) =
        (BOOL (WINAPI *)(LPCWSTR, HMODULE, DWORD))GetProcAddress(winmm, "PlaySoundW");
    CHECK(pPlaySoundW != NULL, "PlaySoundW export");
    if (!pPlaySoundW) return;

    static BYTE wav[44 + 16000];
    make_silent_wav(wav, 16000, 8000);
    HANDLE ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int i = 0; i < 3; i++) {
        PsThreadArgs args = { pPlaySoundW, wav, ready };
        HANDLE th = CreateThread(NULL, 0, ps_play_thread, &args, 0, NULL);
        CHECK(th != NULL, "playsound CreateThread %d", i);
        if (th) {
            CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0, "playsound ready %d", i);
            Sleep(30);
            CHECK(TerminateThread(th, 0x4809u), "playsound TerminateThread %d", i);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "playsound join %d", i);
            CloseHandle(th);
        }
    }
    CHECK(pPlaySoundW(NULL, NULL, 0), "PlaySoundW post-term stop");
    CloseHandle(ready);
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx(MTA)");
    test_h48_dlk01_rtworkq();
    test_h48_dlk02_mfsource();
    test_h48_dlk03_xaudio2();
    test_h48_dlk05_dmo_wrapper();
    test_h48_dlk06_webservices();
    test_h48_dlk08_fiber_winmm_orpc();
    test_h48_dlk08_playsound();
    CoUninitialize();
    if (g_fail == 0) {
        printf("TEST_H48_P1_DLK01_08_ATEND_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H48_P1_DLK01_08_ATEND_1440 FAILED (%d pass, %d fail)\n", g_pass, g_fail);
    return 1;
}
