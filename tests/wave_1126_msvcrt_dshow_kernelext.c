/*
 * Wave 1126: tracked-fixes-1 regression test:
 *  1. msvcrt.dll vs ucrtbase.dll _wcstombs_l / wcstombs / wcsrtombs in the "C" locale
 *     (Win11 26100 sweep90 crt_ucrt_math rows 023, 172, 102, 158, 191):
 *     - msvcrt._wcstombs_l(NULL, L"a\x00ff\x0100", 0, c_loc) returns 3 without EILSEQ;
 *       cnt=2 succeeds (2, errno=0), cnt=32 fails (-1, EILSEQ=42).
 *     - ucrtbase._wcstombs_l(NULL, L"a\x00ff\x0100", 0, c_loc) validates and fails (-1, EILSEQ=42).
 *  2. DirectShow AudioRenderer (CLSID_DSoundRender & CLSID_AudioRender):
 *     - samples delivered while paused are buffered/cued (not dropped) and played on Run,
 *     - DirectSound 1 s buffer fills and backpressures >1 s while paused (proving bytes are buffered),
 *     - Stop and BeginFlush cleanly unblock paused writes and flush cued audio with no IMediaSample ref leaks.
 *  3. MultiByteToWideChar(CP_UTF8) partial surrogate split (Win11 26100 parity, tests/kernelext.c:277,308):
 *     - writes the high surrogate when 1 WCHAR remains before ERROR_INSUFFICIENT_BUFFER.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <errno.h>
#include <locale.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <dshow.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

/* ================================================================== 1. msvcrt vs ucrtbase _wcstombs_l */

static void test_crt_wcstombs_l(void)
{
    typedef int *(__cdecl *pfn_errno)(void);
    typedef void *(__cdecl *pfn_create_locale)(int, const char *);
    typedef void (__cdecl *pfn_free_locale)(void *);
    typedef size_t (__cdecl *pfn_wcstombs_l)(char *, const wchar_t *, size_t, void *);
    typedef size_t (__cdecl *pfn_wcstombs)(char *, const wchar_t *, size_t);
    typedef size_t (__cdecl *pfn_mbstowcs_l)(wchar_t *, const char *, size_t, void *);
    typedef size_t (__cdecl *pfn_wcsrtombs)(char *, const wchar_t **, size_t, void *);

    static const wchar_t kOver[] = { L'a', 0x00ff, 0x0100, 0 };
    static const wchar_t kCjk[]  = { 0x4e2d, 0 };
    static const char *const kDlls[2] = { "msvcrt.dll", "ucrtbase.dll" };

    for (int u = 0; u < 2; u++) {
        HMODULE m = LoadLibraryA(kDlls[u]);
        CHECK(m != NULL);
        if (!m) continue;
        pfn_errno errp = (pfn_errno)(void *)GetProcAddress(m, "_errno");
        pfn_create_locale cloc = (pfn_create_locale)(void *)GetProcAddress(m, "_create_locale");
        pfn_free_locale floc = (pfn_free_locale)(void *)GetProcAddress(m, "_free_locale");
        pfn_wcstombs_l wc2mb_l = (pfn_wcstombs_l)(void *)GetProcAddress(m, "_wcstombs_l");
        pfn_wcstombs wc2mb = (pfn_wcstombs)(void *)GetProcAddress(m, "wcstombs");
        pfn_mbstowcs_l mb2wc_l = (pfn_mbstowcs_l)(void *)GetProcAddress(m, "_mbstowcs_l");
        pfn_wcsrtombs wcsrtombs_fn = (pfn_wcsrtombs)(void *)GetProcAddress(m, "wcsrtombs");
        CHECK(errp && cloc && floc && wc2mb_l && wc2mb && mb2wc_l);
        if (!errp || !cloc || !floc || !wc2mb_l || !wc2mb || !mb2wc_l) { FreeLibrary(m); continue; }

        void *loc = cloc(LC_ALL, "C");
        CHECK(loc != NULL);
        if (!loc) { FreeLibrary(m); continue; }

        char nb[40];
        size_t r0, r;

        /* Row 023 (msvcrt) / 158,191 (ucrt): L"a\x00ff\x0100", cnt=32 */
        memset(nb, '#', sizeof nb);
        *errp() = 0;
        r0 = wc2mb_l(NULL, kOver, 0, loc);
        if (!u) {
            CHECK(r0 == 3 && *errp() == 0);
        } else {
            CHECK(r0 == (size_t)-1 && *errp() == 42);
        }
        r = wc2mb_l(nb, kOver, 32, loc);
        CHECK(r == (size_t)-1 && *errp() == 42);
        CHECK((unsigned char)nb[0] == 0x61 && (unsigned char)nb[1] == 0xFF && (unsigned char)nb[2] == '#');

        /* Row 172 (msvcrt): L"a\x00ff\x0100", cnt=2 -> msvcrt r0=3, r=2, errno=0 */
        memset(nb, '#', sizeof nb);
        *errp() = 0;
        r0 = wc2mb_l(NULL, kOver, 0, loc);
        r = wc2mb_l(nb, kOver, 2, loc);
        if (!u) {
            CHECK(r0 == 3 && r == 2 && *errp() == 0);
        } else {
            CHECK(r0 == (size_t)-1 && r == 2 && *errp() == 42);
            *errp() = 0;
            CHECK(wc2mb_l(nb, kOver, 2, loc) == 2 && *errp() == 0);
        }
        CHECK((unsigned char)nb[0] == 0x61 && (unsigned char)nb[1] == 0xFF && (unsigned char)nb[2] == '#');

        /* Row 102 (ucrt): L"\x4e2d", cnt=32 */
        memset(nb, '#', sizeof nb);
        *errp() = 0;
        r0 = wc2mb_l(NULL, kCjk, 0, loc);
        CHECK(r0 == (u ? (size_t)-1 : 1));
        CHECK(*errp() == (u ? 42 : 0));
        r = wc2mb_l(nb, kCjk, 32, loc);
        CHECK(r == (size_t)-1 && *errp() == 42 && nb[0] == '#');

        /* Sibling wcstombs in default "C" locale */
        *errp() = 0;
        r0 = wc2mb(NULL, kOver, 0);
        CHECK(r0 == (u ? (size_t)-1 : 3));
        CHECK(*errp() == (u ? 42 : 0));
        memset(nb, '#', sizeof nb);
        *errp() = 0;
        CHECK(wc2mb(nb, kOver, 2) == 2 && *errp() == 0 && (unsigned char)nb[1] == 0xFF && nb[2] == '#');

        /* Sibling wcsrtombs(NULL, ...) keeps strict validation */
        if (wcsrtombs_fn) {
            const wchar_t *wp = kOver;
            *errp() = 0;
            CHECK(wcsrtombs_fn(NULL, &wp, 0, NULL) == (size_t)-1 && *errp() == 42 && wp == kOver);
        }

        /* Sibling _mbstowcs_l in "C" locale */
        wchar_t wb[16];
        for (int i = 0; i < 16; i++) wb[i] = '#';
        *errp() = 0;
        CHECK(mb2wc_l(NULL, "\xe9t\xe9", 0, loc) == 3 && *errp() == 0);
        CHECK(mb2wc_l(wb, "\xe9t\xe9", 2, loc) == 2 && *errp() == 0 && wb[0] == 0x00e9 && wb[1] == L't' && wb[2] == L'#');

        floc(loc);
        FreeLibrary(m);
    }
}

/* ================================================================== 2. DirectShow AudioRenderer paused buffering */

/* Minimal output pin stub */
static HRESULT WINAPI op_qi(IPin *p, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPin)) { *out = p; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI op_addref(IPin *p) { (void)p; return 2; }
static ULONG WINAPI op_release(IPin *p) { (void)p; return 1; }
static HRESULT WINAPI op_connect(IPin *p, IPin *r, const AM_MEDIA_TYPE *mt) { (void)p; (void)r; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI op_recvconn(IPin *p, IPin *r, const AM_MEDIA_TYPE *mt) { (void)p; (void)r; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI op_disconnect(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI op_connectedto(IPin *p, IPin **r) { (void)p; *r = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI op_connmt(IPin *p, AM_MEDIA_TYPE *mt) { (void)p; (void)mt; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI op_pininfo(IPin *p, PIN_INFO *pi) { (void)p; pi->pFilter = NULL; pi->dir = PINDIR_OUTPUT; lstrcpyW(pi->achName, L"Out"); return S_OK; }
static HRESULT WINAPI op_dir(IPin *p, PIN_DIRECTION *d) { (void)p; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI op_id(IPin *p, LPWSTR *id) { (void)p; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI op_accept(IPin *p, const AM_MEDIA_TYPE *mt) { (void)p; (void)mt; return S_OK; }
static HRESULT WINAPI op_enummt(IPin *p, IEnumMediaTypes **e) { (void)p; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI op_internal(IPin *p, IPin **a, ULONG *n) { (void)p; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI op_void(IPin *p) { (void)p; return S_OK; }
static HRESULT WINAPI op_segment(IPin *p, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)p; (void)s; (void)e; (void)r; return S_OK; }
static const IPinVtbl op_vtbl = { op_qi, op_addref, op_release, op_connect, op_recvconn, op_disconnect, op_connectedto,
    op_connmt, op_pininfo, op_dir, op_id, op_accept, op_enummt, op_internal, op_void, op_void, op_void, op_segment };
static IPin g_out_pin = { (IPinVtbl *)&op_vtbl };

/* Minimal IFilterGraph + IMediaEventSink to observe EC_COMPLETE directly */
typedef struct {
    IFilterGraph fg;
    IMediaEventSink sink;
    HANDLE eos_ev;
    volatile LONG eos_count;
} GraphSink;

static HRESULT WINAPI gs_fg_qi(IFilterGraph *p, REFIID iid, void **out)
{
    GraphSink *g = (GraphSink *)p;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IFilterGraph)) { *out = &g->fg; return S_OK; }
    if (IsEqualGUID(iid, &IID_IMediaEventSink)) { *out = &g->sink; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gs_fg_addref(IFilterGraph *p) { (void)p; return 2; }
static ULONG WINAPI gs_fg_release(IFilterGraph *p) { (void)p; return 1; }
static HRESULT WINAPI gs_fg_add(IFilterGraph *p, IBaseFilter *f, LPCWSTR n) { (void)p; (void)f; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI gs_fg_rem(IFilterGraph *p, IBaseFilter *f) { (void)p; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI gs_fg_enum(IFilterGraph *p, IEnumFilters **e) { (void)p; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gs_fg_find(IFilterGraph *p, LPCWSTR n, IBaseFilter **f) { (void)p; (void)n; *f = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gs_fg_conn(IFilterGraph *p, IPin *a, IPin *b, const AM_MEDIA_TYPE *mt) { (void)p; (void)a; (void)b; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI gs_fg_reconn(IFilterGraph *p, IPin *a) { (void)p; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI gs_fg_disconn(IFilterGraph *p, IPin *a) { (void)p; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI gs_fg_defsync(IFilterGraph *p) { (void)p; return S_OK; }
static const IFilterGraphVtbl gs_fg_vtbl = { gs_fg_qi, gs_fg_addref, gs_fg_release, gs_fg_add, gs_fg_rem, gs_fg_enum, gs_fg_find, gs_fg_conn, gs_fg_reconn, gs_fg_disconn, gs_fg_defsync };

static HRESULT WINAPI gs_sink_qi(IMediaEventSink *p, REFIID iid, void **out)
{
    GraphSink *g = (GraphSink *)((char *)p - offsetof(GraphSink, sink));
    return gs_fg_qi(&g->fg, iid, out);
}
static ULONG WINAPI gs_sink_addref(IMediaEventSink *p) { (void)p; return 2; }
static ULONG WINAPI gs_sink_release(IMediaEventSink *p) { (void)p; return 1; }
static HRESULT WINAPI gs_sink_notify(IMediaEventSink *p, long code, LONG_PTR p1, LONG_PTR p2)
{
    GraphSink *g = (GraphSink *)((char *)p - offsetof(GraphSink, sink));
    (void)p1; (void)p2;
    if (code == EC_COMPLETE) {
        InterlockedIncrement(&g->eos_count);
        SetEvent(g->eos_ev);
    }
    return S_OK;
}
static const IMediaEventSinkVtbl gs_sink_vtbl = { gs_sink_qi, gs_sink_addref, gs_sink_release, gs_sink_notify };

typedef struct {
    IBaseFilter *f;
    IPin *pin;
    IMemInputPin *mip;
    IMemAllocator *alloc;
    IReferenceClock *clk;
    GraphSink gs;
} AudioRend;

static ULONG sample_refs(IMediaSample *s) { IMediaSample_AddRef(s); return IMediaSample_Release(s); }

static BOOL open_audio_rend(AudioRend *r, REFCLSID clsid)
{
    memset(r, 0, sizeof *r);
    r->gs.fg.lpVtbl = (IFilterGraphVtbl *)&gs_fg_vtbl;
    r->gs.sink.lpVtbl = (IMediaEventSinkVtbl *)&gs_sink_vtbl;
    r->gs.eos_ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    HRESULT hr = CoCreateInstance(clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&r->f);
    CHECK(hr == S_OK && r->f);
    if (!r->f) return FALSE;
    hr = CoCreateInstance(&CLSID_SystemClock, NULL, CLSCTX_INPROC_SERVER, &IID_IReferenceClock, (void **)&r->clk);
    CHECK(hr == S_OK && r->clk);
    if (!r->clk) return FALSE;

    CHECK_HR(IBaseFilter_JoinFilterGraph(r->f, &r->gs.fg, L"Audio"), S_OK);
    CHECK_HR(IBaseFilter_SetSyncSource(r->f, r->clk), S_OK);

    IEnumPins *ep = NULL;
    if (IBaseFilter_EnumPins(r->f, &ep) == S_OK) { IEnumPins_Next(ep, 1, &r->pin, NULL); IEnumPins_Release(ep); }
    CHECK(r->pin != NULL);
    if (!r->pin) return FALSE;

    WAVEFORMATEX wf = { 0 };
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 1;
    wf.nSamplesPerSec = 8000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 2;
    wf.nAvgBytesPerSec = 16000;

    AM_MEDIA_TYPE mt = { 0 };
    mt.majortype = MEDIATYPE_Audio;
    mt.subtype = MEDIASUBTYPE_PCM;
    mt.formattype = FORMAT_WaveFormatEx;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 2;
    mt.cbFormat = sizeof wf;
    mt.pbFormat = (BYTE *)&wf;

    CHECK_HR(IPin_ReceiveConnection(r->pin, &g_out_pin, &mt), S_OK);
    CHECK_HR(IPin_QueryInterface(r->pin, &IID_IMemInputPin, (void **)&r->mip), S_OK);
    CHECK_HR(IMemInputPin_GetAllocator(r->mip, &r->alloc), S_OK);
    if (!r->alloc) return FALSE;

    ALLOCATOR_PROPERTIES req = { 4, 16000, 2, 0 }, got;
    CHECK_HR(IMemAllocator_SetProperties(r->alloc, &req, &got), S_OK);
    CHECK_HR(IMemInputPin_NotifyAllocator(r->mip, r->alloc, FALSE), S_OK);
    CHECK_HR(IMemAllocator_Commit(r->alloc), S_OK);
    return TRUE;
}

static void close_audio_rend(AudioRend *r)
{
    if (r->f) {
        IBaseFilter_Stop(r->f);
        IBaseFilter_SetSyncSource(r->f, NULL);
        IBaseFilter_JoinFilterGraph(r->f, NULL, NULL);
    }
    if (r->alloc) { IMemAllocator_Decommit(r->alloc); IMemAllocator_Release(r->alloc); }
    if (r->pin) { IPin_Disconnect(r->pin); IPin_Release(r->pin); }
    if (r->mip) IMemInputPin_Release(r->mip);
    if (r->f) IBaseFilter_Release(r->f);
    if (r->clk) IReferenceClock_Release(r->clk);
    if (r->gs.eos_ev) CloseHandle(r->gs.eos_ev);
    memset(r, 0, sizeof *r);
}

static IMediaSample *make_pcm(AudioRend *r, DWORD bytes, REFERENCE_TIME st, REFERENCE_TIME en)
{
    IMediaSample *s = NULL;
    BYTE *p = NULL;
    if (IMemAllocator_GetBuffer(r->alloc, &s, NULL, NULL, AM_GBF_NOWAIT) != S_OK || !s) { CHECK(0); return NULL; }
    IMediaSample_GetPointer(s, &p);
    memset(p, 0x22, bytes);
    IMediaSample_SetActualDataLength(s, (LONG)bytes);
    IMediaSample_SetTime(s, &st, &en);
    return s;
}

struct push_ctx {
    IMemInputPin *mip;
    IMediaSample *s;
    HANDLE entered;
    HRESULT hr;
    ULONG refs_after;
};
static DWORD WINAPI push_thread(void *arg)
{
    struct push_ctx *c = (struct push_ctx *)arg;
    SetEvent(c->entered);
    c->hr = IMemInputPin_Receive(c->mip, c->s);
    c->refs_after = sample_refs(c->s);
    return 0;
}

static void test_dshow_audio_paused(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));

    /* --- CLSID_DSoundRender --- */
    AudioRend r;
    if (open_audio_rend(&r, &CLSID_DSoundRender)) {
        FILTER_STATE st;
        REFERENCE_TIME now = 0;

        /* A. 0.5 s paused cueing (dshow.wav pattern): non-blocking, no ref leak, full duration on Run */
        ResetEvent(r.gs.eos_ev);
        r.gs.eos_count = 0;
        CHECK(SUCCEEDED(IBaseFilter_Pause(r.f)));
        CHECK(IBaseFilter_GetState(r.f, 0, &st) == VFW_S_STATE_INTERMEDIATE && st == State_Paused);
        IMediaSample *s1 = make_pcm(&r, 8000, 0, 5000000);
        if (s1) {
            CHECK_HR(IMemInputPin_Receive(r.mip, s1), S_OK);
            CHECK(sample_refs(s1) == 1);
            IMediaSample_Release(s1);
        }
        CHECK(IBaseFilter_GetState(r.f, 0, &st) == S_OK && st == State_Paused);
        CHECK_HR(IPin_EndOfStream(r.pin), S_OK);
        CHECK(WaitForSingleObject(r.gs.eos_ev, 50) == WAIT_TIMEOUT);
        IReferenceClock_GetTime(r.clk, &now);
        DWORD t0 = GetTickCount();
        CHECK_HR(IBaseFilter_Run(r.f, now), S_OK);
        CHECK(WaitForSingleObject(r.gs.eos_ev, 3000) == WAIT_OBJECT_0);
        DWORD el = GetTickCount() - t0;
        CHECK(el >= 300 && el <= 2500);
        CHECK_HR(IBaseFilter_Stop(r.f), S_OK);

        /* B. Paused backpressure (> 1.0 s buffer): proves PCM bytes are written into DirectSound buffer,
         * not dropped, and Run starts playback + unblocks the queued writer cleanly */
        ResetEvent(r.gs.eos_ev);
        CHECK(SUCCEEDED(IBaseFilter_Pause(r.f)));
        IMediaSample *a1 = make_pcm(&r, 9600, 0, 6000000);       /* 0.6 s: fits in 1.0 s buf */
        IMediaSample *a2 = make_pcm(&r, 9600, 6000000, 12000000); /* +0.6 s = 1.2 s: overflows buf */
        if (a1 && a2) {
            CHECK_HR(IMemInputPin_Receive(r.mip, a1), S_OK);
            CHECK(sample_refs(a1) == 1);
            IMediaSample_Release(a1);

            struct push_ctx ctx = { r.mip, a2, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, 0 };
            HANDLE th = CreateThread(NULL, 0, push_thread, &ctx, 0, NULL);
            CHECK(th != NULL);
            if (th) {
                WaitForSingleObject(ctx.entered, 1000);
                /* Must stay blocked while paused because 1.0 s DS buffer is full (old buggy code dropped & returned instantly) */
                CHECK(WaitForSingleObject(th, 150) == WAIT_TIMEOUT);
                IReferenceClock_GetTime(r.clk, &now);
                CHECK_HR(IBaseFilter_Run(r.f, now), S_OK);
                CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0);
                CHECK_HR(ctx.hr, S_OK);
                CHECK(ctx.refs_after == 1);
                CloseHandle(th);
            }
            CloseHandle(ctx.entered);
            IMediaSample_Release(a2);
        } else {
            if (a1) IMediaSample_Release(a1);
            if (a2) IMediaSample_Release(a2);
        }
        CHECK_HR(IBaseFilter_Stop(r.f), S_OK);

        /* C. Stop() while paused with blocked > 1.0 s write: unblocks cleanly, no ref leak */
        CHECK(SUCCEEDED(IBaseFilter_Pause(r.f)));
        IMediaSample *b1 = make_pcm(&r, 9600, 0, 6000000);
        IMediaSample *b2 = make_pcm(&r, 9600, 6000000, 12000000);
        if (b1 && b2) {
            CHECK_HR(IMemInputPin_Receive(r.mip, b1), S_OK);
            IMediaSample_Release(b1);
            struct push_ctx ctx = { r.mip, b2, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, 0 };
            HANDLE th = CreateThread(NULL, 0, push_thread, &ctx, 0, NULL);
            CHECK(th != NULL);
            if (th) {
                WaitForSingleObject(ctx.entered, 1000);
                CHECK(WaitForSingleObject(th, 120) == WAIT_TIMEOUT);
                CHECK_HR(IBaseFilter_Stop(r.f), S_OK);
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0);
                CHECK_HR(ctx.hr, S_OK);
                CHECK(ctx.refs_after == 1);
                CloseHandle(th);
            }
            CloseHandle(ctx.entered);
            /* Stopped filter rejects new samples */
            CHECK_HR(IMemInputPin_Receive(r.mip, b2), VFW_E_WRONG_STATE);
            CHECK(sample_refs(b2) == 1);
            IMediaSample_Release(b2);
        } else {
            if (b1) IMediaSample_Release(b1);
            if (b2) IMediaSample_Release(b2);
        }

        /* D. BeginFlush()/EndFlush() while paused: unblocks blocked write and discards cued audio */
        ResetEvent(r.gs.eos_ev);
        CHECK(SUCCEEDED(IBaseFilter_Pause(r.f)));
        IMediaSample *c1 = make_pcm(&r, 9600, 0, 6000000);
        IMediaSample *c2 = make_pcm(&r, 9600, 6000000, 12000000);
        if (c1 && c2) {
            CHECK_HR(IMemInputPin_Receive(r.mip, c1), S_OK);
            IMediaSample_Release(c1);
            struct push_ctx ctx = { r.mip, c2, CreateEventW(NULL, TRUE, FALSE, NULL), E_FAIL, 0 };
            HANDLE th = CreateThread(NULL, 0, push_thread, &ctx, 0, NULL);
            CHECK(th != NULL);
            if (th) {
                WaitForSingleObject(ctx.entered, 1000);
                CHECK(WaitForSingleObject(th, 120) == WAIT_TIMEOUT);
                CHECK_HR(IPin_BeginFlush(r.pin), S_OK);
                CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0);
                CHECK_HR(ctx.hr, S_OK);
                CHECK(ctx.refs_after == 1);
                CloseHandle(th);
            }
            CloseHandle(ctx.entered);
            IMediaSample_Release(c2);
        } else {
            if (c1) IMediaSample_Release(c1);
            if (c2) IMediaSample_Release(c2);
        }
        CHECK_HR(IPin_EndFlush(r.pin), S_OK);
        CHECK_HR(IPin_EndOfStream(r.pin), S_OK);
        IReferenceClock_GetTime(r.clk, &now);
        t0 = GetTickCount();
        CHECK_HR(IBaseFilter_Run(r.f, now), S_OK);
        CHECK(WaitForSingleObject(r.gs.eos_ev, 1000) == WAIT_OBJECT_0);
        el = GetTickCount() - t0;
        CHECK(el < 250); /* flushed audio must not delay EC_COMPLETE */
        CHECK_HR(IBaseFilter_Stop(r.f), S_OK);
    }
    close_audio_rend(&r);

    /* --- CLSID_AudioRender (WaveOut) --- */
    if (open_audio_rend(&r, &CLSID_AudioRender)) {
        FILTER_STATE st;
        REFERENCE_TIME now = 0;

        ResetEvent(r.gs.eos_ev);
        CHECK(SUCCEEDED(IBaseFilter_Pause(r.f)));
        IMediaSample *w1 = make_pcm(&r, 6400, 0, 4000000); /* 0.4 s */
        if (w1) {
            CHECK_HR(IMemInputPin_Receive(r.mip, w1), S_OK);
            CHECK(sample_refs(w1) == 1);
            IMediaSample_Release(w1);
        }
        CHECK(IBaseFilter_GetState(r.f, 0, &st) == S_OK && st == State_Paused);
        CHECK_HR(IPin_EndOfStream(r.pin), S_OK);
        IReferenceClock_GetTime(r.clk, &now);
        DWORD t0 = GetTickCount();
        CHECK_HR(IBaseFilter_Run(r.f, now), S_OK);
        CHECK(WaitForSingleObject(r.gs.eos_ev, 3000) == WAIT_OBJECT_0);
        DWORD el = GetTickCount() - t0;
        CHECK(el >= 250 && el <= 2500);
        CHECK_HR(IBaseFilter_Stop(r.f), S_OK);

        /* WaveOut BeginFlush discards paused audio */
        ResetEvent(r.gs.eos_ev);
        CHECK(SUCCEEDED(IBaseFilter_Pause(r.f)));
        IMediaSample *w2 = make_pcm(&r, 6400, 0, 4000000);
        if (w2) {
            CHECK_HR(IMemInputPin_Receive(r.mip, w2), S_OK);
            CHECK(sample_refs(w2) == 1);
            IMediaSample_Release(w2);
        }
        CHECK_HR(IPin_BeginFlush(r.pin), S_OK);
        CHECK_HR(IPin_EndFlush(r.pin), S_OK);
        CHECK_HR(IPin_EndOfStream(r.pin), S_OK);
        IReferenceClock_GetTime(r.clk, &now);
        t0 = GetTickCount();
        CHECK_HR(IBaseFilter_Run(r.f, now), S_OK);
        CHECK(WaitForSingleObject(r.gs.eos_ev, 1000) == WAIT_OBJECT_0);
        el = GetTickCount() - t0;
        CHECK(el < 250);
        CHECK_HR(IBaseFilter_Stop(r.f), S_OK);
    }
    close_audio_rend(&r);

    CoUninitialize();
}

/* ================================================================== 3. UTF-8 partial surrogate split */

static void test_utf8_surrogate_split(void)
{
    WCHAR wb[16];
    memset(wb, 0x55, sizeof wb);
    SetLastError(0xdeadbeef);
    CHECK(MultiByteToWideChar(CP_UTF8, 0, "a\xF0\x9F\x98\x80", 5, wb, 2) == 0 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && wb[0] == L'a' && wb[1] == 0xd83d && wb[2] == 0x5555);

    for (int q = 0; q < 21; q++) {
        WCHAR w[24]; char want[48]; int wn = 0, an = 0, ends[24];
        for (int i = 0; i < 21; i++) {
            if (i == q) { w[wn++] = 0x20ac; want[an++] = (char)0xE2; want[an++] = (char)0x82; want[an++] = (char)0xAC; }
            else if (i == 20 - q && q != 10) { w[wn++] = 0xd83d; w[wn++] = 0xde00; memcpy(want + an, "\xF0\x9F\x98\x80", 4); an += 4; }
            else { w[wn++] = (WCHAR)('a' + i); want[an++] = (char)('a' + i); }
            ends[i] = an;
        }
        for (int lim = 1; lim < wn; lim++) {
            WCHAR o[48]; memset(o, 0x55, sizeof o);
            SetLastError(0xdeadbeef);
            int r = MultiByteToWideChar(CP_UTF8, 0, want, an, o, lim);
            CHECK(!r && GetLastError() == ERROR_INSUFFICIENT_BUFFER && !memcmp(o, w, (size_t)lim * 2) && o[lim] == 0x5555);
        }
        for (int lim = 1; lim < an; lim++) {
            char o[48]; memset(o, 'x', sizeof o);
            SetLastError(0xdeadbeef);
            int r = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, wn, o, lim, NULL, NULL);
            int fit = 0;
            for (int i = 0; i < 21; i++) if (ends[i] <= lim) fit = ends[i];
            CHECK(!r && GetLastError() == ERROR_INSUFFICIENT_BUFFER && !memcmp(o, want, (size_t)fit) && o[fit] == 'x');
        }
    }
}

int main(void)
{
    test_crt_wcstombs_l();
    test_dshow_audio_paused();
    test_utf8_surrogate_split();
    if (fails) { printf("WAVE_1126 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_1126 OK\n");
    return 0;
}
