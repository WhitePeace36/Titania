/*
 * sweep61_oracle.c - Sweep Pack 61: DirectShow/MMIO/CryptExt/URL/CompoundFile Fuzzer #27
 *
 * Five stateful domains x 200 steps = 1,000 rows:
 *   1. fuzz.dshow_g   quartz/qedit: CLSID_FilterGraph (IGraphBuilder, IMediaControl, IMediaSeeking,
 *                     IMediaEventEx, IBasicAudio, IBasicVideo), CLSID_SampleGrabber (ISampleGrabber),
 *                     CLSID_NullRenderer, CLSID_MemoryAllocator: Add/Remove/FindFilterByName,
 *                     Stop/Pause/Run on a graph of unconnected filters, seeking, events, allocator.
 *   2. fuzz.xaudio_mm winmm: waveOutOpen(WAVE_MAPPER, WAVE_FORMAT_QUERY) format matrix (no-device
 *                     results collapsed to "nodev"), MMIO_MEMORY RIFF/WAVE build + parse round trip,
 *                     mmioSeek/Read misuse, timeGetDevCaps, timeBegin/EndPeriod edge periods.
 *   3. fuzz.crypt_ext crypt32: CryptBinaryToString/CryptStringToBinary A/W (base64 padded + unpadded,
 *                     header, hex variants, short buffers 0..3), X509_NAME + X509_BASIC_CONSTRAINTS2
 *                     encode/decode round trips, CertStrToNameW/CertNameToStrW.
 *   4. fuzz.sh_prop   shlwapi Url* / PathCreateFromUrlW, kernelbase PathCch*, urlmon
 *                     CoInternetParseUrl/CoInternetCombineUrl/FindMimeFromData.
 *   5. fuzz.stg_cfb   ole32 compound files on ILockBytes: nested storages/streams, stream I/O,
 *                     CopyTo(NULL), Clone, EnumElements, property sets, reopen round trip.
 *
 * Static imports: kernel32 + CRT only (everything else via LoadLibraryA/GetProcAddress).
 * Every step reseeds from (domain seed, step) and draws its random inputs into R[] before any API
 * call. Each step runs under an exception guard (MSVC __try, MinGW unhandled-exception filter +
 * longjmp) so a fault logs "exc:CODE" for that row. Only status codes, GLE, sizes and content hashes
 * are logged (no pointers, handles, PIDs, times or host device counts).
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <mmsystem.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ---------------- shared scaffolding ---------------- */
static uint64_t g_rng;
static uint32_t R[8];   /* per-step random inputs, drawn before the step body runs */

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t fnv(const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t fnvw(const WCHAR *s) { return s ? fnv(s, wcslen(s) * sizeof(WCHAR)) : 0; }

typedef void (*VFN)(void);
static VFN gp(HMODULE m, const char *n) { return m ? (VFN)GetProcAddress(m, n) : NULL; }

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_V)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_C)(void *, const void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CC)(void *, const void *, const void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_L)(void *, LONG);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LC)(void *, LONG, const void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
#define H(x) ((unsigned long)(x))

/* Exception guard: one unexpected fault becomes that step's row instead of killing the pack. */
typedef void (*STEP_FN)(char *val, size_t n);
#ifndef _MSC_VER
static jmp_buf g_jb;
static volatile LONG g_armed;
static volatile DWORD g_exc;
static DWORD g_main_tid;
static LONG WINAPI guard_filter(EXCEPTION_POINTERS *ep)
{
    if (g_armed && GetCurrentThreadId() == g_main_tid) {
        g_armed = 0;
        g_exc = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

static DWORD run_guarded(STEP_FN fn, char *val, size_t n)
{
#ifdef _MSC_VER
    __try { fn(val, n); } __except (EXCEPTION_EXECUTE_HANDLER) { return GetExceptionCode(); }
    return 0;
#else
    if (setjmp(g_jb)) return g_exc;
    g_armed = 1;
    fn(val, n);
    g_armed = 0;
    return 0;
#endif
}

/* Reseeding per step keeps later inputs independent of earlier results that differ from Windows. */
static void run_domain(const char *dom, uint64_t seed, STEP_FN fn)
{
    for (int step = 0; step < 200; step++) {
        char key[48], val[320];
        g_rng = seed ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
        if (!g_rng) g_rng = 1;
        (void)rng_next();
        for (int i = 0; i < 8; i++) R[i] = (uint32_t)(rng_next() >> 32);
        snprintf(key, sizeof(key), "fuzz.%s.%03d", dom, step);
        val[0] = 0;
        DWORD exc = run_guarded(fn, val, sizeof(val));
        if (exc) snprintf(val, sizeof(val), "exc:%08lX", H(exc));
        printf("%s\t%s\t0\t-\n", key, val);
    }
}

static HRESULT (WINAPI *p_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
static void (WINAPI *p_CoTaskMemFree)(void *);
static HRESULT (WINAPI *p_PropVariantClear)(PROPVARIANT *);

/* =========================================================================
 * DOMAIN 1: DirectShow filter graph (quartz.dll / qedit.dll)
 * ========================================================================= */
static const GUID G_CLSID_FilterGraph =
    { 0xE436EBB3u, 0x524Fu, 0x11CEu, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_CLSID_SampleGrabber =
    { 0xC1F400A0u, 0x3F08u, 0x11D3u, { 0x9F, 0x0B, 0x00, 0x60, 0x08, 0x03, 0x9E, 0x37 } };
static const GUID G_CLSID_NullRenderer =
    { 0xC1F400A4u, 0x3F08u, 0x11D3u, { 0x9F, 0x0B, 0x00, 0x60, 0x08, 0x03, 0x9E, 0x37 } };
static const GUID G_CLSID_MemoryAllocator =
    { 0x1E651CC0u, 0xB199u, 0x11D0u, { 0x82, 0x12, 0x00, 0xC0, 0x4F, 0xC3, 0x2C, 0x45 } };
static const GUID G_IID_IGraphBuilder =
    { 0x56A868A9u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_IMediaControl =
    { 0x56A868B1u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_IMediaSeeking =
    { 0x36B73880u, 0xC2C8u, 0x11CFu, { 0x8B, 0x46, 0x00, 0x80, 0x5F, 0x6C, 0xEF, 0x60 } };
static const GUID G_IID_IMediaEventEx =
    { 0x56A868C0u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_IBasicAudio =
    { 0x56A868B3u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_IBasicVideo =
    { 0x56A868B5u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_IBaseFilter =
    { 0x56A86895u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_IID_ISampleGrabber =
    { 0x6B652FFFu, 0x11FEu, 0x4FCEu, { 0x92, 0xAD, 0x02, 0x66, 0xB5, 0xD7, 0xC7, 0x8F } };
static const GUID G_IID_IMemAllocator =
    { 0x56A8689Cu, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_TIME_FORMAT_MEDIA_TIME =
    { 0x7B785574u, 0x8C82u, 0x11CFu, { 0xBC, 0x0C, 0x00, 0xAA, 0x00, 0xAC, 0x74, 0xF6 } };
static const GUID G_TIME_FORMAT_FRAME =
    { 0x7B785570u, 0x8C82u, 0x11CFu, { 0xBC, 0x0C, 0x00, 0xAA, 0x00, 0xAC, 0x74, 0xF6 } };
static const GUID G_MEDIATYPE_Video =
    { 0x73646976u, 0x0000u, 0x0010u, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID G_MEDIATYPE_Audio =
    { 0x73647561u, 0x0000u, 0x0010u, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID G_MEDIASUBTYPE_RGB24 =
    { 0xE436EB7Du, 0x524Fu, 0x11CEu, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID G_MEDIASUBTYPE_PCM =
    { 0x00000001u, 0x0000u, 0x0010u, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID G_GUID_Bogus =
    { 0x5357A061u, 0x1111u, 0x2222u, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} SW_MT;
typedef struct { LONG cBuffers, cbBuffer, cbAlign, cbPrefix; } SW_APROPS;
typedef struct { WCHAR achName[128]; void *pGraph; } SW_FINFO;

static struct {
    void *gb, *mc, *ms, *me, *ba, *bv, *sg, *f[2], *alloc;
    int in_graph[2];
} g_ds;

static const WCHAR *const kDsNames[5] = { L"grab", L"null", L"", NULL, L"sweep61 filter with a rather long name" };

/* IFilterGraph/IGraphBuilder: 3 AddFilter 4 RemoveFilter 6 FindFilterByName 11 Connect 12 Render
 * 13 RenderFile 14 AddSourceFilter 16 Abort 17 ShouldOperationContinue. IMediaControl: 7 Run 8 Pause
 * 9 Stop 10 GetState 15 StopWhenReady. IMediaSeeking: 3 GetCapabilities 4 CheckCapabilities
 * 5 IsFormatSupported 7 GetTimeFormat 8 IsUsingTimeFormat 9 SetTimeFormat 10 GetDuration
 * 11 GetStopPosition 13 ConvertTimeFormat 14 SetPositions 17 SetRate 18 GetRate 19 GetPreroll.
 * IMediaEventEx: 7 GetEventHandle 8 GetEvent 10 CancelDefaultHandling 11 RestoreDefaultHandling
 * 12 FreeEventParams 13 SetNotifyWindow 14 SetNotifyFlags 15 GetNotifyFlags. IBasicAudio: 7 put_Volume
 * 8 get_Volume 9 put_Balance 10 get_Balance. IBasicVideo: 7 get_AvgTimePerFrame 10 get_VideoWidth
 * 11 get_VideoHeight 34 GetVideoSize. IBaseFilter: 7 GetState 10 EnumPins 11 FindPin
 * 12 QueryFilterInfo. ISampleGrabber: 3 SetOneShot 4 SetMediaType 5 GetConnectedMediaType
 * 6 SetBufferSamples 7 GetCurrentBuffer 8 GetCurrentSample 9 SetCallback. IMemAllocator:
 * 3 SetProperties 4 GetProperties 5 Commit 6 Decommit 7 GetBuffer. */
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetPos)(void *, LONGLONG *, DWORD, LONGLONG *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Conv)(void *, LONGLONG *, const GUID *, LONGLONG, const GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D)(void *, double);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetEv)(void *, LONG *, LONG_PTR *, LONG_PTR *, LONG);
typedef HRESULT (STDMETHODCALLTYPE *PFN_FreeEv)(void *, LONG, LONG_PTR, LONG_PTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_NotifyWnd)(void *, LONG_PTR, LONG, LONG_PTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetCb)(void *, void *, LONG);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBuf)(void *, void **, LONGLONG *, LONGLONG *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Next)(void *, ULONG, void **, ULONG *);

static int ds_idx_of(void *f)
{
    for (int i = 0; i < 2; i++) if (f && f == g_ds.f[i]) return i;
    return f ? 9 : -1;
}

/* S_FALSE from a state change only means "transition still in progress" (timing); fold it into S_OK. */
static unsigned long ds_st(HRESULT hr) { return H(hr == S_FALSE ? S_OK : hr); }

static void ds_step(char *val, size_t n)
{
    uint32_t op = R[0] % 13, a = R[1], b = R[2], c = R[3];
    if (!g_ds.gb) { snprintf(val, n, "noapi"); return; }
    void *gb = g_ds.gb;
    if (op == 0) {
        uint32_t fi = a % 3, ni = b % 5;
        void *f = fi < 2 ? g_ds.f[fi] : NULL;
        if (fi < 2 && !f) { snprintf(val, n, "add:nofilter:%u", fi); return; }
        HRESULT hr = VCALL(gb, 3, PFN_CC)(gb, f, kDsNames[ni]);
        if (SUCCEEDED(hr) && fi < 2) g_ds.in_graph[fi] = 1;
        uint32_t nh = 0;
        if (SUCCEEDED(hr) && f) {
            SW_FINFO fi2;
            memset(&fi2, 0, sizeof(fi2));
            if (SUCCEEDED(VCALL(f, 12, PFN_C)(f, &fi2))) { nh = fnvw(fi2.achName); com_rel(fi2.pGraph); }
        }
        snprintf(val, n, "add:%u:%u:%08lX:%08X", fi, ni, H(hr), nh);
    } else if (op == 1) {
        uint32_t fi = a % 3;
        void *f = fi < 2 ? g_ds.f[fi] : NULL;
        if (fi < 2 && !f) { snprintf(val, n, "rem:nofilter:%u", fi); return; }
        HRESULT hr = VCALL(gb, 4, PFN_C)(gb, f);
        if (SUCCEEDED(hr) && fi < 2) g_ds.in_graph[fi] = 0;
        snprintf(val, n, "rem:%u:%08lX:%d:%d", fi, H(hr), g_ds.in_graph[0], g_ds.in_graph[1]);
    } else if (op == 2) {
        uint32_t ni = a % 5, nul = b % 4;
        void *f = NULL;
        HRESULT hr = VCALL(gb, 6, PFN_CC)(gb, kDsNames[ni], nul ? (void *)&f : NULL);
        snprintf(val, n, "find:%u:%d:%08lX:%d", ni, !nul, H(hr), ds_idx_of(f));
        com_rel(f);
    } else if (op == 3) {
        if (!g_ds.mc) { snprintf(val, n, "mc:noiface"); return; }
        uint32_t act = a % 4;
        HRESULT hr = act < 3 ? VCALL(g_ds.mc, 7 + act, PFN_V)(g_ds.mc) : VCALL(g_ds.mc, 15, PFN_V)(g_ds.mc);
        LONG st = -1;
        HRESULT hs = VCALL(g_ds.mc, 10, PFN_LC)(g_ds.mc, 0, &st);
        HRESULT hn = VCALL(g_ds.mc, 10, PFN_LC)(g_ds.mc, 0, NULL);
        snprintf(val, n, "mc:%u:%08lX:%d:%ld:%08lX", act, ds_st(hr), SUCCEEDED(hs), (long)st, H(hn));
    } else if (op == 4) {
        void *ms = g_ds.ms;
        if (!ms) { snprintf(val, n, "ms:noiface"); return; }
        const GUID *fmts[4] = { &G_TIME_FORMAT_MEDIA_TIME, &G_TIME_FORMAT_FRAME, &G_GUID_Bogus, NULL };
        uint32_t fi = a % 4;
        DWORD caps = 0, chk = b & 0x1FF;
        LONGLONG dur = -1, stop = -1, pre = -1;
        GUID tf;
        memset(&tf, 0, sizeof(tf));
        HRESULT h1 = VCALL(ms, 3, PFN_C)(ms, &caps);
        HRESULT h2 = VCALL(ms, 4, PFN_C)(ms, &chk);
        HRESULT h3 = VCALL(ms, 5, PFN_C)(ms, fmts[fi]);
        HRESULT h4 = VCALL(ms, 9, PFN_C)(ms, fmts[fi]);
        HRESULT h5 = VCALL(ms, 7, PFN_C)(ms, &tf);
        HRESULT h6 = VCALL(ms, 8, PFN_C)(ms, &G_TIME_FORMAT_MEDIA_TIME);
        HRESULT h7 = VCALL(ms, 10, PFN_C)(ms, &dur);
        HRESULT h8 = VCALL(ms, 11, PFN_C)(ms, &stop);
        HRESULT h9 = VCALL(ms, 19, PFN_C)(ms, &pre);
        HRESULT h10 = VCALL(ms, 10, PFN_C)(ms, NULL);
        snprintf(val, n, "seek:%u:%08lX:%lX:%08lX:%lX:%08lX:%08lX:%08lX:%08X:%08lX:%08lX:%lld:%08lX:%lld:%08lX:%08lX",
                 fi, H(h1), (unsigned long)caps, H(h2), (unsigned long)chk, H(h3), H(h4), H(h5), fnv(&tf, sizeof(tf)),
                 H(h6), H(h7), (long long)dur, H(h8), (long long)stop, H(h9), H(h10));
        (void)pre;
    } else if (op == 5) {
        void *ms = g_ds.ms;
        if (!ms) { snprintf(val, n, "setpos:noiface"); return; }
        static const LONGLONG kPos[5] = { 0, 10000000, -1, 0x7FFFFFFFFFFFFFFFLL, 5 };
        static const DWORD kFl[6] = { 0, 1, 2, 3, 4 | 1, 0x80 | 1 };
        LONGLONG cur = kPos[a % 5], st = kPos[b % 5];
        DWORD cf = kFl[c % 6], sf = kFl[(c >> 8) % 6];
        HRESULT h1 = VCALL(ms, 14, PFN_SetPos)(ms, &cur, cf, &st, sf);
        HRESULT h2 = VCALL(ms, 14, PFN_SetPos)(ms, NULL, 1, NULL, 0);
        LONGLONG tgt = -7;
        HRESULT h3 = VCALL(ms, 13, PFN_Conv)(ms, &tgt, &G_TIME_FORMAT_MEDIA_TIME, 12345, (R[4] & 1) ? &G_TIME_FORMAT_FRAME : NULL);
        snprintf(val, n, "setpos:%u:%u:%lX:%lX:%08lX:%08lX:%08lX:%lld", a % 5, b % 5, (unsigned long)cf,
                 (unsigned long)sf, H(h1), H(h2), H(h3), (long long)tgt);
    } else if (op == 6) {
        void *ms = g_ds.ms;
        if (!ms) { snprintf(val, n, "rate:noiface"); return; }
        static const double kRates[6] = { 1.0, 0.0, -1.0, 2.0, 0.5, 1e9 };
        uint32_t ri = a % 6;
        double got = -99.0;
        HRESULT h1 = VCALL(ms, 17, PFN_D)(ms, kRates[ri]);
        HRESULT h2 = VCALL(ms, 18, PFN_C)(ms, &got);
        HRESULT h3 = VCALL(ms, 18, PFN_C)(ms, NULL);
        snprintf(val, n, "rate:%u:%08lX:%08lX:%ld:%08lX", ri, H(h1), H(h2), (long)(got * 1000.0), H(h3));
    } else if (op == 7) {
        void *me = g_ds.me;
        if (!me) { snprintf(val, n, "ev:noiface"); return; }
        static const LONG kEc[4] = { 0x01 /* EC_COMPLETE */, 0x0D /* EC_CLOCK_CHANGED */, 0x0E, 0x7FFF };
        LONG_PTR hev = 0;   /* OAEVENT */
        LONG fl = -1, code = 0;
        LONG_PTR p1 = 0, p2 = 0;
        HRESULT h1 = VCALL(me, 7, PFN_C)(me, &hev);
        HRESULT h2 = VCALL(me, 14, PFN_L)(me, (LONG)(a % 3));
        HRESULT h3 = VCALL(me, 15, PFN_C)(me, &fl);
        HRESULT h4 = VCALL(me, (b & 1) ? 10 : 11, PFN_L)(me, kEc[c % 4]);
        HRESULT h5 = VCALL(me, 8, PFN_GetEv)(me, NULL, NULL, NULL, 0);
        HRESULT h6 = VCALL(me, 13, PFN_NotifyWnd)(me, 0, 0x8000 + (LONG)(a % 16), 0);
        HRESULT h7 = VCALL(me, 15, PFN_C)(me, NULL);
        /* Drain without logging: which events are queued depends on transition timing. */
        for (int i = 0; i < 32 && VCALL(me, 8, PFN_GetEv)(me, &code, &p1, &p2, 0) == S_OK; i++)
            VCALL(me, 12, PFN_FreeEv)(me, code, p1, p2);
        snprintf(val, n, "ev:%08lX:%d:%08lX:%08lX:%ld:%08lX:%08lX:%08lX:%08lX", H(h1), hev != 0, H(h2), H(h3), (long)fl,
                 H(h4), H(h5), H(h6), H(h7));
    } else if (op == 8) {
        void *ba = g_ds.ba, *bv = g_ds.bv;
        if (!ba || !bv) { snprintf(val, n, "basic:noiface"); return; }
        static const LONG kVol[5] = { 0, -10000, -10001, 1, -5000 };
        static const LONG kBal[4] = { 0, 10000, -10001, 10001 };
        LONG v = 1, bl = 1, w = -1, ht = -1;
        double atpf = -1.0;
        HRESULT h1 = VCALL(ba, 7, PFN_L)(ba, kVol[a % 5]);
        HRESULT h2 = VCALL(ba, 8, PFN_C)(ba, &v);
        HRESULT h3 = VCALL(ba, 9, PFN_L)(ba, kBal[b % 4]);
        HRESULT h4 = VCALL(ba, 10, PFN_C)(ba, &bl);
        HRESULT h5 = VCALL(bv, 10, PFN_C)(bv, &w);
        HRESULT h6 = VCALL(bv, 11, PFN_C)(bv, &ht);
        HRESULT h7 = VCALL(bv, 7, PFN_C)(bv, &atpf);
        HRESULT h8 = VCALL(bv, 34, PFN_CC)(bv, &w, &ht);
        snprintf(val, n, "basic:%u:%u:%08lX:%08lX:%ld:%08lX:%08lX:%ld:%08lX:%08lX:%08lX:%08lX", a % 5, b % 4, H(h1),
                 H(h2), (long)v, H(h3), H(h4), (long)bl, H(h5), H(h6), H(h7), H(h8));
    } else if (op == 9) {
        void *sg = g_ds.sg;
        if (!sg) { snprintf(val, n, "sg:noiface"); return; }
        SW_MT mt;
        memset(&mt, 0, sizeof(mt));
        uint32_t ti = a % 4;
        if (ti == 0) { mt.majortype = G_MEDIATYPE_Video; mt.subtype = G_MEDIASUBTYPE_RGB24; }
        else if (ti == 1) { mt.majortype = G_MEDIATYPE_Audio; mt.subtype = G_MEDIASUBTYPE_PCM; }
        else if (ti == 2) mt.majortype = G_GUID_Bogus;
        SW_MT got;
        memset(&got, 0, sizeof(got));
        LONG sz = 0;
        BYTE buf[16];
        HRESULT h1 = VCALL(sg, 4, PFN_C)(sg, ti < 3 ? (const void *)&mt : NULL);
        HRESULT h2 = VCALL(sg, 5, PFN_C)(sg, &got);
        HRESULT h3 = VCALL(sg, 6, PFN_L)(sg, (LONG)(b & 1));
        HRESULT h4 = VCALL(sg, 3, PFN_L)(sg, (LONG)((b >> 1) & 1));
        HRESULT h5 = VCALL(sg, 7, PFN_CC)(sg, &sz, NULL);
        sz = (LONG)sizeof(buf);
        HRESULT h6 = VCALL(sg, 7, PFN_CC)(sg, &sz, buf);
        HRESULT h7 = VCALL(sg, 8, PFN_C)(sg, NULL);
        HRESULT h8 = VCALL(sg, 9, PFN_SetCb)(sg, NULL, (LONG)(c % 3));
        if (got.pbFormat && p_CoTaskMemFree) p_CoTaskMemFree(got.pbFormat);
        com_rel(got.pUnk);
        snprintf(val, n, "sg:%u:%08lX:%08lX:%08lX:%08lX:%08lX:%08lX:%08lX:%08lX", ti, H(h1), H(h2), H(h3), H(h4), H(h5),
                 H(h6), H(h7), H(h8));
    } else if (op == 10) {
        void *al = g_ds.alloc;
        if (!al) { snprintf(val, n, "alloc:noiface"); return; }
        static const LONG kAlign[4] = { 1, 16, 3, 0 };
        uint32_t act = a % 4;
        if (act == 0) {
            SW_APROPS req = { (LONG)(b % 4), (LONG)(c % 9000), kAlign[R[4] % 4], (LONG)((R[5] % 2) * 16) }, got;
            memset(&got, 0xFF, sizeof(got));
            HRESULT hr = VCALL(al, 3, PFN_CC)(al, &req, &got);
            snprintf(val, n, "alloc:set:%ld:%ld:%ld:%ld:%08lX:%ld:%ld:%ld:%ld", (long)req.cBuffers, (long)req.cbBuffer,
                     (long)req.cbAlign, (long)req.cbPrefix, H(hr), (long)got.cBuffers, (long)got.cbBuffer,
                     (long)got.cbAlign, (long)got.cbPrefix);
        } else if (act == 1) {
            SW_APROPS got;
            memset(&got, 0, sizeof(got));
            HRESULT hr = VCALL(al, 4, PFN_C)(al, &got);
            snprintf(val, n, "alloc:get:%08lX:%ld:%ld:%ld:%ld", H(hr), (long)got.cBuffers, (long)got.cbBuffer,
                     (long)got.cbAlign, (long)got.cbPrefix);
        } else if (act == 2) {
            HRESULT hr = VCALL(al, (b & 1) ? 5 : 6, PFN_V)(al);
            snprintf(val, n, "alloc:%s:%08lX", (b & 1) ? "commit" : "decommit", H(hr));
        } else {
            void *s = NULL;
            HRESULT hr = VCALL(al, 7, PFN_GetBuf)(al, &s, NULL, NULL, 4 /* AM_GBF_NOWAIT */);
            int got = s != NULL;
            com_rel(s);
            snprintf(val, n, "alloc:getbuf:%08lX:%d", H(hr), got);
        }
    } else if (op == 11) {
        uint32_t fi = a % 2;
        void *f = g_ds.f[fi];
        if (!f) { snprintf(val, n, "filt:nofilter:%u", fi); return; }
        static const WCHAR *const kPins[5] = { L"In", L"Input", L"Out", L"Output", L"sweep61" };
        LONG st = -1;
        HRESULT h1 = VCALL(f, 7, PFN_LC)(f, 0, &st);
        void *en = NULL, *pin = NULL;
        ULONG pins = 0;
        HRESULT h2 = VCALL(f, 10, PFN_C)(f, &en);
        if (SUCCEEDED(h2) && en) {
            void *p = NULL;
            ULONG got = 0;
            while (pins < 16 && VCALL(en, 3, PFN_Next)(en, 1, &p, &got) == S_OK) { com_rel(p); p = NULL; pins++; }
            com_rel(en);
        }
        uint32_t pi = b % 5;
        HRESULT h3 = VCALL(f, 11, PFN_CC)(f, kPins[pi], &pin);
        com_rel(pin);
        SW_FINFO fin;
        memset(&fin, 0, sizeof(fin));
        HRESULT h4 = VCALL(f, 12, PFN_C)(f, &fin);
        int ing = fin.pGraph != NULL;
        com_rel(fin.pGraph);
        snprintf(val, n, "filt:%u:%08lX:%ld:%08lX:%lu:%u:%08lX:%08lX:%08X:%d", fi, H(h1), (long)st, H(h2),
                 (unsigned long)pins, pi, H(h3), H(h4), fnvw(fin.achName), ing);
    } else {
        uint32_t act = a % 4;
        HRESULT hr;
        if (act == 0) hr = VCALL(gb, 11, PFN_CC)(gb, NULL, NULL);
        else if (act == 1) hr = VCALL(gb, 12, PFN_C)(gb, NULL);
        else if (act == 2) hr = VCALL(gb, 13, PFN_CC)(gb, (b & 1) ? L"sweep61_missing.avi" : L"", NULL);
        else hr = VCALL(gb, 16, PFN_V)(gb);
        HRESULT h2 = VCALL(gb, 17, PFN_V)(gb);
        snprintf(val, n, "gb:%u:%08lX:%08lX", act, H(hr), H(h2));
    }
}

static void fuzz_dshow_g(void)
{
    memset(&g_ds, 0, sizeof(g_ds));
    HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL, h3 = E_NOTIMPL, h4 = E_NOTIMPL;
    if (p_CoCreateInstance) {
        h1 = p_CoCreateInstance(&G_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &G_IID_IGraphBuilder, &g_ds.gb);
        h2 = p_CoCreateInstance(&G_CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &G_IID_IBaseFilter, &g_ds.f[0]);
        h3 = p_CoCreateInstance(&G_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &G_IID_IBaseFilter, &g_ds.f[1]);
        h4 = p_CoCreateInstance(&G_CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &G_IID_IMemAllocator, &g_ds.alloc);
    }
    if (g_ds.gb) {
        VCALL(g_ds.gb, 0, PFN_QI)(g_ds.gb, &G_IID_IMediaControl, &g_ds.mc);
        VCALL(g_ds.gb, 0, PFN_QI)(g_ds.gb, &G_IID_IMediaSeeking, &g_ds.ms);
        VCALL(g_ds.gb, 0, PFN_QI)(g_ds.gb, &G_IID_IMediaEventEx, &g_ds.me);
        VCALL(g_ds.gb, 0, PFN_QI)(g_ds.gb, &G_IID_IBasicAudio, &g_ds.ba);
        VCALL(g_ds.gb, 0, PFN_QI)(g_ds.gb, &G_IID_IBasicVideo, &g_ds.bv);
    }
    if (g_ds.f[0]) VCALL(g_ds.f[0], 0, PFN_QI)(g_ds.f[0], &G_IID_ISampleGrabber, &g_ds.sg);
    printf("# dshow_g: graph=%08lX grabber=%08lX null=%08lX alloc=%08lX\n", H(h1), H(h2), H(h3), H(h4));
    run_domain("dshow_g", 0x445348474F573631ULL, ds_step);
    if (g_ds.mc) VCALL(g_ds.mc, 9, PFN_V)(g_ds.mc);
    if (g_ds.alloc) VCALL(g_ds.alloc, 6, PFN_V)(g_ds.alloc);
    for (int i = 0; i < 2; i++)
        if (g_ds.gb && g_ds.f[i] && g_ds.in_graph[i]) VCALL(g_ds.gb, 4, PFN_C)(g_ds.gb, g_ds.f[i]);
    com_rel(g_ds.sg); com_rel(g_ds.f[0]); com_rel(g_ds.f[1]); com_rel(g_ds.alloc);
    com_rel(g_ds.mc); com_rel(g_ds.ms); com_rel(g_ds.me); com_rel(g_ds.ba); com_rel(g_ds.bv); com_rel(g_ds.gb);
}

/* =========================================================================
 * DOMAIN 2: winmm wave format query, MMIO memory files, multimedia timer caps
 * ========================================================================= */
static struct {
    HMMIO (WINAPI *Open)(LPWSTR, MMIOINFO *, DWORD);
    MMRESULT (WINAPI *Close)(HMMIO, UINT);
    LONG (WINAPI *Read)(HMMIO, HPSTR, LONG);
    LONG (WINAPI *Write)(HMMIO, const char *, LONG);
    LONG (WINAPI *Seek)(HMMIO, LONG, int);
    MMRESULT (WINAPI *Descend)(HMMIO, MMCKINFO *, const MMCKINFO *, UINT);
    MMRESULT (WINAPI *Ascend)(HMMIO, MMCKINFO *, UINT);
    MMRESULT (WINAPI *Create)(HMMIO, MMCKINFO *, UINT);
    FOURCC (WINAPI *ToFourcc)(LPCWSTR, UINT);
    MMRESULT (WINAPI *WaveOpen)(HWAVEOUT *, UINT, const WAVEFORMATEX *, DWORD_PTR, DWORD_PTR, DWORD);
    MMRESULT (WINAPI *WaveErr)(MMRESULT, LPWSTR, UINT);
    MMRESULT (WINAPI *DevCaps)(TIMECAPS *, UINT);
    MMRESULT (WINAPI *Begin)(UINT);
    MMRESULT (WINAPI *End)(UINT);
    HMMIO hm;
    BYTE ro[64];
} g_mm;

#define FCC(a, b, c, d) ((FOURCC)(BYTE)(a) | ((FOURCC)(BYTE)(b) << 8) | ((FOURCC)(BYTE)(c) << 16) | ((FOURCC)(BYTE)(d) << 24))

/* MMSYSERR_BADDEVICEID / MMSYSERR_NODRIVER only say the host has no wave device. */
static const char *mm_code(MMRESULT r, char *b, size_t n)
{
    if (r == MMSYSERR_BADDEVICEID || r == MMSYSERR_NODRIVER) return "nodev";
    snprintf(b, n, "%u", (unsigned)r);
    return b;
}

static void mm_build(char *val, size_t n)
{
    static const LONG kInit[3] = { 0, 64, 1024 };
    static const LONG kGrow[2] = { 0, 256 };
    MMIOINFO mi;
    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = FOURCC_MEM;
    mi.cchBuffer = kInit[R[1] % 3];
    mi.adwInfo[0] = (DWORD)kGrow[R[2] % 2];
    if (g_mm.hm) { g_mm.Close(g_mm.hm, 0); g_mm.hm = NULL; }
    g_mm.hm = g_mm.Open(NULL, &mi, MMIO_READWRITE | MMIO_CREATE);
    if (!g_mm.hm) { snprintf(val, n, "build:%ld:%lu:open:%u", (long)mi.cchBuffer, (unsigned long)mi.adwInfo[0], (unsigned)mi.wErrorRet); return; }
    MMCKINFO riff, fmt, data;
    memset(&riff, 0, sizeof(riff)); memset(&fmt, 0, sizeof(fmt)); memset(&data, 0, sizeof(data));
    riff.fccType = FCC('W', 'A', 'V', 'E');
    MMRESULT r1 = g_mm.Create(g_mm.hm, &riff, MMIO_CREATERIFF);
    fmt.ckid = FCC('f', 'm', 't', ' ');
    MMRESULT r2 = g_mm.Create(g_mm.hm, &fmt, 0);
    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = (WORD)(1 + R[3] % 2);
    wf.nSamplesPerSec = 8000u * (1 + R[3] % 6);
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = (WORD)(wf.nChannels * 2);
    wf.nAvgBytesPerSec = wf.nSamplesPerSec * wf.nBlockAlign;
    LONG w1 = g_mm.Write(g_mm.hm, (const char *)&wf, 16);
    MMRESULT r3 = g_mm.Ascend(g_mm.hm, &fmt, 0);
    data.ckid = FCC('d', 'a', 't', 'a');
    MMRESULT r4 = g_mm.Create(g_mm.hm, &data, 0);
    char pcm[701];
    LONG len = (LONG)(R[4] % 701);
    for (LONG i = 0; i < len; i++) pcm[i] = (char)(i * 7 + (R[5] & 0xFF));
    LONG w2 = g_mm.Write(g_mm.hm, pcm, len);
    MMRESULT r5 = g_mm.Ascend(g_mm.hm, &data, 0);
    MMRESULT r6 = g_mm.Ascend(g_mm.hm, &riff, 0);
    LONG end = g_mm.Seek(g_mm.hm, 0, SEEK_CUR);
    snprintf(val, n, "build:%ld:%lu:%u:%u:%ld:%u:%u:%ld:%ld:%u:%u:%ld:%lu:%lu:%lu", (long)mi.cchBuffer,
             (unsigned long)mi.adwInfo[0], r1, r2, (long)w1, r3, r4, (long)len, (long)w2, r5, r6, (long)end,
             (unsigned long)riff.cksize, (unsigned long)fmt.cksize, (unsigned long)data.cksize);
}

/* Parse RIFF/WAVE back: fmt + data chunk sizes, offsets and FNV of their payloads. */
static void mm_parse(HMMIO h, const char *tag, char *val, size_t n)
{
    char buf[1024];
    MMCKINFO riff, fmt, data;
    memset(&riff, 0, sizeof(riff)); memset(&fmt, 0, sizeof(fmt)); memset(&data, 0, sizeof(data));
    LONG s0 = g_mm.Seek(h, 0, SEEK_SET);
    riff.fccType = FCC('W', 'A', 'V', 'E');
    MMRESULT r1 = g_mm.Descend(h, &riff, NULL, MMIO_FINDRIFF);
    fmt.ckid = FCC('f', 'm', 't', ' ');
    MMRESULT r2 = g_mm.Descend(h, &fmt, &riff, MMIO_FINDCHUNK);
    LONG n1 = r2 ? -2 : g_mm.Read(h, buf, (LONG)(fmt.cksize < sizeof(buf) ? fmt.cksize : sizeof(buf)));
    uint32_t hf = n1 > 0 ? fnv(buf, (size_t)n1) : 0;
    MMRESULT r3 = g_mm.Ascend(h, &fmt, 0);
    data.ckid = FCC('d', 'a', 't', 'a');
    MMRESULT r4 = g_mm.Descend(h, &data, &riff, MMIO_FINDCHUNK);
    LONG n2 = r4 ? -2 : g_mm.Read(h, buf, (LONG)(data.cksize < sizeof(buf) ? data.cksize : sizeof(buf)));
    uint32_t hd = n2 > 0 ? fnv(buf, (size_t)n2) : 0;
    snprintf(val, n, "%s:%ld:%u:%lu:%u:%lu:%lu:%ld:%08X:%u:%u:%lu:%lu:%ld:%08X", tag, (long)s0, r1,
             (unsigned long)riff.cksize, r2, (unsigned long)fmt.cksize, (unsigned long)fmt.dwDataOffset, (long)n1, hf,
             r3, r4, (unsigned long)data.cksize, (unsigned long)data.dwDataOffset, (long)n2, hd);
}

static void mm_step(char *val, size_t n)
{
    uint32_t op = R[0] % 10, a = R[1], b = R[2];
    char cb[16];
    if (!g_mm.Open || !g_mm.WaveOpen || !g_mm.DevCaps) { snprintf(val, n, "noapi"); return; }
    if (op <= 4 && !g_mm.hm) op = 0;
    if (op == 0) {
        mm_build(val, n);
    } else if (op == 1) {
        mm_parse(g_mm.hm, "parse", val, n);
    } else if (op == 2) {
        static const UINT kFl[3] = { MMIO_FINDRIFF, MMIO_FINDCHUNK, MMIO_FINDLIST };
        static const char kId[3][5] = { "AVI ", "junk", "LIST" };
        uint32_t fi = a % 3, ii = b % 3;
        MMCKINFO ck;
        memset(&ck, 0, sizeof(ck));
        LONG s = g_mm.Seek(g_mm.hm, 0, SEEK_SET);
        FOURCC id = FCC(kId[ii][0], kId[ii][1], kId[ii][2], kId[ii][3]);
        if (kFl[fi] == MMIO_FINDCHUNK) ck.ckid = id; else ck.fccType = id;
        MMRESULT r = g_mm.Descend(g_mm.hm, &ck, NULL, kFl[fi]);
        LONG pos = g_mm.Seek(g_mm.hm, 0, SEEK_CUR);
        snprintf(val, n, "miss:%u:%u:%ld:%u:%ld", fi, ii, (long)s, r, (long)pos);
    } else if (op == 3) {
        static const LONG kOff[5] = { -5, 0, 12, 100000, -100000 };
        static const int kOrg[4] = { SEEK_SET, SEEK_CUR, SEEK_END, 7 };
        uint32_t oi = a % 5, gi = b % 4;
        LONG r = g_mm.Seek(g_mm.hm, kOff[oi], kOrg[gi]);
        LONG cur = g_mm.Seek(g_mm.hm, 0, SEEK_CUR);
        snprintf(val, n, "seek:%u:%u:%ld:%ld", oi, gi, (long)r, (long)cur);
    } else if (op == 4) {
        char buf[512];
        LONG off = (LONG)(a % 900), len = (LONG)(b % 513);
        if (R[3] % 5 == 0) len = -1 - (LONG)(R[4] % 4);
        LONG s = g_mm.Seek(g_mm.hm, off, SEEK_SET);
        LONG r = g_mm.Read(g_mm.hm, buf, len);
        snprintf(val, n, "read:%ld:%ld:%ld:%ld:%08X", (long)off, (long)len, (long)s, (long)r,
                 r > 0 ? fnv(buf, (size_t)r) : 0);
    } else if (op == 5) {
        LONG r1 = g_mm.Read(NULL, (HPSTR)cb, 4);
        LONG r2 = g_mm.Write(NULL, cb, 4);
        LONG r3 = g_mm.Seek(NULL, 0, SEEK_SET);
        MMRESULT r4 = g_mm.Close(NULL, 0);
        snprintf(val, n, "null:%ld:%ld:%ld:%u", (long)r1, (long)r2, (long)r3, r4);
    } else if (op == 6) {
        uint32_t act = a % 3;
        MMIOINFO mi;
        memset(&mi, 0, sizeof(mi));
        if (act == 0) {
            HMMIO h = g_mm.Open((LPWSTR)L"sweep61_missing.wav", &mi, MMIO_READ);
            if (h) g_mm.Close(h, 0);
            snprintf(val, n, "open:missing:%d:%u", h != NULL, (unsigned)mi.wErrorRet);
        } else if (act == 1) {
            /* Read-only user buffer holding a prebuilt RIFF/WAVE: parse succeeds, writes fail. */
            mi.fccIOProc = FOURCC_MEM;
            mi.pchBuffer = (HPSTR)g_mm.ro;
            mi.cchBuffer = (LONG)sizeof(g_mm.ro);
            HMMIO h = g_mm.Open(NULL, &mi, MMIO_READ);
            if (!h) { snprintf(val, n, "open:ro:fail:%u", (unsigned)mi.wErrorRet); return; }
            char sub[200];
            mm_parse(h, "ro", sub, sizeof(sub));
            LONG s = g_mm.Seek(h, 0, SEEK_SET);
            LONG w = g_mm.Write(h, "zz", 2);
            MMRESULT c = g_mm.Close(h, 0);
            snprintf(val, n, "%s:%ld:%ld:%u", sub, (long)s, (long)w, c);
        } else {
            HMMIO h = g_mm.Open(NULL, NULL, MMIO_READ);
            if (h) g_mm.Close(h, 0);
            mi.fccIOProc = FCC('Z', 'Z', 'Z', 'Z');
            HMMIO h2 = g_mm.Open(NULL, &mi, MMIO_READ);
            if (h2) g_mm.Close(h2, 0);
            snprintf(val, n, "open:bad:%d:%d:%u", h != NULL, h2 != NULL, (unsigned)mi.wErrorRet);
        }
    } else if (op == 7) {
        static const WORD kTag[4] = { WAVE_FORMAT_PCM, 3 /* IEEE_FLOAT */, 0, 0xFFFE };
        static const WORD kCh[4] = { 0, 1, 2, 8 };
        static const DWORD kRate[6] = { 0, 8000, 44100, 48000, 192000, 1 };
        static const WORD kBits[5] = { 8, 16, 24, 32, 7 };
        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof(wf));
        wf.wFormatTag = kTag[a % 4];
        wf.nChannels = kCh[(a >> 4) % 4];
        wf.nSamplesPerSec = kRate[b % 6];
        wf.wBitsPerSample = kBits[(b >> 4) % 5];
        wf.nBlockAlign = (WORD)(wf.nChannels * wf.wBitsPerSample / 8);
        if (R[3] % 4 == 0) wf.nBlockAlign++;
        wf.nAvgBytesPerSec = wf.nSamplesPerSec * wf.nBlockAlign;
        uint32_t mode = R[4] % 4;
        MMRESULT r;
        /* Always pick host-independent error cases (NULL fmt, invalid dev ID, bad flags, NULL phwo w/o QUERY). */
        if (mode == 3) r = g_mm.WaveOpen(NULL, WAVE_MAPPER, NULL, 0, 0, WAVE_FORMAT_QUERY);
        else if (mode == 0) r = g_mm.WaveOpen(NULL, WAVE_MAPPER, &wf, 0, 0, 0);
        else r = g_mm.WaveOpen(NULL, mode == 2 ? 0xFFFF0000u : 0xFFFF0001u, &wf, 0, 0,
                               WAVE_FORMAT_QUERY | (mode == 1 ? 0x00700000u : 0));
        snprintf(val, n, "wfq:%u:%u:%lu:%u:%u:%u:%s", wf.wFormatTag, wf.nChannels, (unsigned long)wf.nSamplesPerSec,
                 wf.wBitsPerSample, wf.nBlockAlign, mode, mm_code(r, cb, sizeof(cb)));
    } else if (op == 8) {
        static const UINT kCb[5] = { 0, 4, 7, 8, 12 };
        static const UINT kPer[6] = { 0, 1, 5, 0xFFFFFFFFu, 1000000u, 1000001u };
        TIMECAPS tc;
        memset(&tc, 0, sizeof(tc));
        uint32_t ci = a % 5, pi = b % 6;
        MMRESULT r1 = g_mm.DevCaps(&tc, kCb[ci]);
        MMRESULT r2 = g_mm.DevCaps(NULL, sizeof(tc));
        MMRESULT r3 = g_mm.Begin(kPer[pi]);
        MMRESULT r4 = g_mm.End(kPer[pi]);
        snprintf(val, n, "tcaps:%u:%u:%u:%u:%u:%u:%u:%u", ci, r1, r1 == 0 && kCb[ci] >= 4 ? tc.wPeriodMin : 0,
                 r1 == 0 && kCb[ci] >= 8 ? tc.wPeriodMax : 0, r2, pi, r3, r4);
    } else {
        static const MMRESULT kErr[6] = { 0, 2, 6, 11, 32, 999 };
        static const UINT kCch[4] = { 0, 1, 8, 256 };
        WCHAR buf[256];
        wmemset(buf, L'#', 256);
        uint32_t ei = a % 6, ci = b % 4;
        MMRESULT r = g_mm.WaveErr(kErr[ei], kCch[ci] ? buf : NULL, kCch[ci]);
        buf[255] = 0;
        FOURCC f1 = g_mm.ToFourcc ? g_mm.ToFourcc(L"wave", MMIO_TOUPPER) : 0;
        FOURCC f2 = g_mm.ToFourcc ? g_mm.ToFourcc(L"ab", 0) : 0;
        snprintf(val, n, "errtxt:%u:%u:%u:%08X:%08lX:%08lX", ei, ci, r, kCch[ci] ? fnvw(buf) : 0, (unsigned long)f1,
                 (unsigned long)f2);
    }
}

static void fuzz_xaudio_mm(void)
{
    HMODULE h = LoadLibraryA("winmm.dll");
    memset(&g_mm, 0, sizeof(g_mm));
    g_mm.Open = (HMMIO (WINAPI *)(LPWSTR, MMIOINFO *, DWORD))gp(h, "mmioOpenW");
    g_mm.Close = (MMRESULT (WINAPI *)(HMMIO, UINT))gp(h, "mmioClose");
    g_mm.Read = (LONG (WINAPI *)(HMMIO, HPSTR, LONG))gp(h, "mmioRead");
    g_mm.Write = (LONG (WINAPI *)(HMMIO, const char *, LONG))gp(h, "mmioWrite");
    g_mm.Seek = (LONG (WINAPI *)(HMMIO, LONG, int))gp(h, "mmioSeek");
    g_mm.Descend = (MMRESULT (WINAPI *)(HMMIO, MMCKINFO *, const MMCKINFO *, UINT))gp(h, "mmioDescend");
    g_mm.Ascend = (MMRESULT (WINAPI *)(HMMIO, MMCKINFO *, UINT))gp(h, "mmioAscend");
    g_mm.Create = (MMRESULT (WINAPI *)(HMMIO, MMCKINFO *, UINT))gp(h, "mmioCreateChunk");
    g_mm.ToFourcc = (FOURCC (WINAPI *)(LPCWSTR, UINT))gp(h, "mmioStringToFOURCCW");
    g_mm.WaveOpen = (MMRESULT (WINAPI *)(HWAVEOUT *, UINT, const WAVEFORMATEX *, DWORD_PTR, DWORD_PTR, DWORD))gp(h, "waveOutOpen");
    g_mm.WaveErr = (MMRESULT (WINAPI *)(MMRESULT, LPWSTR, UINT))gp(h, "waveOutGetErrorTextW");
    g_mm.DevCaps = (MMRESULT (WINAPI *)(TIMECAPS *, UINT))gp(h, "timeGetDevCaps");
    g_mm.Begin = (MMRESULT (WINAPI *)(UINT))gp(h, "timeBeginPeriod");
    g_mm.End = (MMRESULT (WINAPI *)(UINT))gp(h, "timeEndPeriod");
    if (!g_mm.Close || !g_mm.Read || !g_mm.Write || !g_mm.Seek || !g_mm.Descend || !g_mm.Ascend || !g_mm.Create ||
        !g_mm.WaveErr || !g_mm.Begin || !g_mm.End)
        g_mm.Open = NULL;
    /* Prebuilt read-only RIFF: "RIFF" 56 "WAVE" "fmt " 16 <pcm fmt> "data" 20 <20 bytes>. */
    static const BYTE hdr[] = { 'R', 'I', 'F', 'F', 56, 0, 0, 0, 'W', 'A', 'V', 'E', 'f', 'm', 't', ' ', 16, 0, 0, 0,
                                1, 0, 1, 0, 0x40, 0x1F, 0, 0, 0x80, 0x3E, 0, 0, 2, 0, 16, 0, 'd', 'a', 't', 'a', 20, 0, 0, 0 };
    memcpy(g_mm.ro, hdr, sizeof(hdr));
    for (size_t i = sizeof(hdr); i < sizeof(g_mm.ro); i++) g_mm.ro[i] = (BYTE)(i * 13);
    run_domain("xaudio_mm", 0x584155444D4D3631ULL, mm_step);
    if (g_mm.hm) g_mm.Close(g_mm.hm, 0);
    g_mm.hm = NULL;
}

/* =========================================================================
 * DOMAIN 3: crypt32 string codecs, ASN.1 encode/decode, X.500 names
 * ========================================================================= */
static struct {
    BOOL (WINAPI *B2SA)(const BYTE *, DWORD, DWORD, LPSTR, DWORD *);
    BOOL (WINAPI *B2SW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
    BOOL (WINAPI *S2BA)(LPCSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
    BOOL (WINAPI *S2BW)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
    BOOL (WINAPI *Enc)(DWORD, LPCSTR, const void *, DWORD, void *, void *, DWORD *);
    BOOL (WINAPI *Dec)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);
    BOOL (WINAPI *StrToName)(DWORD, LPCWSTR, DWORD, void *, BYTE *, DWORD *, LPCWSTR *);
    DWORD (WINAPI *NameToStr)(DWORD, CERT_NAME_BLOB *, DWORD, LPWSTR, DWORD);
    BYTE name[512];
    DWORD name_len;
} g_cr;

static const DWORD kB2SFlags[8] = { CRYPT_STRING_BASE64, CRYPT_STRING_BASE64HEADER, CRYPT_STRING_HEX,
                                    CRYPT_STRING_HEXASCII, 0x0000000C /* HEXRAW */,
                                    CRYPT_STRING_BASE64 | 0x40000000 /* NOCRLF */, 0x0000000B /* HEXASCIIADDR */,
                                    0x00000009 /* invalid */ };
static const DWORD kS2BFlags[8] = { CRYPT_STRING_BASE64, CRYPT_STRING_BASE64HEADER, CRYPT_STRING_HEX,
                                    0x0000000C /* HEXRAW */, CRYPT_STRING_ANY, CRYPT_STRING_HEX_ANY,
                                    CRYPT_STRING_BASE64_ANY, 0x0000000A /* HEXADDR */ };
static const char *const kS2BIn[12] = {
    "QUJD", "QUI=", "QQ==", "QUI", "QQ", "QUJDRA", "Q", "QU=I",
    "-----BEGIN CERTIFICATE-----\r\nQUJDRA==\r\n-----END CERTIFICATE-----\r\n",
    "41 42 43 44", "414243", "zz!!" };

static void cr_fill(BYTE *p, DWORD len, uint32_t seed)
{
    for (DWORD i = 0; i < len; i++) p[i] = (BYTE)(seed + i * 31u + (i >> 2));
}

static void cr_b2s(char *val, size_t n, int wide)
{
    BYTE data[48];
    DWORD len = R[1] % 49, fi = R[2] % 8;
    static const DWORD kSmall[6] = { 0, 1, 2, 3, 4, 7 };
    DWORD cap_small = kSmall[R[3] % 6];
    cr_fill(data, len, R[4]);
    WCHAR wb[400];
    char ab[400];
    DWORD c1 = 0, c2, c3 = cap_small;
    SetLastError(0);
    BOOL r1 = wide ? g_cr.B2SW(data, len, kB2SFlags[fi], NULL, &c1) : g_cr.B2SA(data, len, kB2SFlags[fi], NULL, &c1);
    DWORD e1 = r1 ? 0 : GetLastError();
    c2 = c1 < 400 ? c1 : 400;
    SetLastError(0);
    BOOL r2 = wide ? g_cr.B2SW(data, len, kB2SFlags[fi], wb, &c2) : g_cr.B2SA(data, len, kB2SFlags[fi], ab, &c2);
    DWORD e2 = r2 ? 0 : GetLastError();
    uint32_t hh = r2 ? (wide ? fnv(wb, c2 * sizeof(WCHAR)) : fnv(ab, c2)) : 0;
    SetLastError(0);
    BOOL r3 = wide ? g_cr.B2SW(data, len, kB2SFlags[fi], wb, &c3) : g_cr.B2SA(data, len, kB2SFlags[fi], ab, &c3);
    DWORD e3 = r3 ? 0 : GetLastError();
    snprintf(val, n, "b2s%c:%lu:%lu:%d:%lu:%lu:%d:%lu:%lu:%08X:%lu:%d:%lu:%lu", wide ? 'w' : 'a', (unsigned long)len,
             (unsigned long)fi, r1, H(e1), (unsigned long)c1, r2, H(e2), (unsigned long)c2, hh, (unsigned long)cap_small, r3,
             H(e3), (unsigned long)c3);
}

static void cr_s2b(char *val, size_t n, int wide)
{
    uint32_t si = R[1] % 12, fi = R[2] % 8;
    static const DWORD kSmall[6] = { 0, 1, 2, 3, 4, 64 };
    DWORD cap_small = kSmall[R[3] % 6];
    int with_len = R[4] & 1;
    const char *s = kS2BIn[si];
    WCHAR ws[128];
    size_t sl = strlen(s);
    for (size_t i = 0; i <= sl; i++) ws[i] = (WCHAR)(unsigned char)s[i];
    DWORD cch = with_len ? (DWORD)sl : 0;
    BYTE out[64];
    DWORD c1 = 0, skip1 = 99, fl1 = 99, c2 = cap_small, skip2 = 99, fl2 = 99;
    SetLastError(0);
    BOOL r1 = wide ? g_cr.S2BW(ws, cch, kS2BFlags[fi], NULL, &c1, &skip1, &fl1)
                   : g_cr.S2BA(s, cch, kS2BFlags[fi], NULL, &c1, &skip1, &fl1);
    DWORD e1 = r1 ? 0 : GetLastError();
    memset(out, 0xEE, sizeof(out));
    SetLastError(0);
    BOOL r2 = wide ? g_cr.S2BW(ws, cch, kS2BFlags[fi], out, &c2, &skip2, &fl2)
                   : g_cr.S2BA(s, cch, kS2BFlags[fi], out, &c2, &skip2, &fl2);
    DWORD e2 = r2 ? 0 : GetLastError();
    snprintf(val, n, "s2b%c:%u:%u:%d:%d:%lu:%lu:%lu:%lu:%lu:%d:%lu:%lu:%lu:%lu:%08X", wide ? 'w' : 'a', si, fi, with_len,
             r1, H(e1), (unsigned long)c1, (unsigned long)skip1, (unsigned long)fl1, (unsigned long)cap_small, r2, H(e2),
             (unsigned long)c2, (unsigned long)skip2, (unsigned long)fl2,
             r2 ? fnv(out, c2 <= sizeof(out) ? c2 : sizeof(out)) : 0);
}

static void cr_step(char *val, size_t n)
{
    uint32_t op = R[0] % 10;
    if (!g_cr.B2SA || !g_cr.Enc) { snprintf(val, n, "noapi"); return; }
    if (op <= 1) { cr_b2s(val, n, op == 1); return; }
    if (op <= 3) { cr_s2b(val, n, op == 3); return; }
    if (op == 4) {
        BYTE data[40], back[64];
        DWORD len = R[1] % 41, fi = R[2] % 5;
        static const DWORD kRt[5] = { CRYPT_STRING_BASE64, CRYPT_STRING_BASE64HEADER, CRYPT_STRING_HEX,
                                      0x0000000C, CRYPT_STRING_HEXASCII };
        cr_fill(data, len, R[3]);
        WCHAR wb[400];
        DWORD c = 400, cb = sizeof(back), skip = 0, fl = 0;
        BOOL r1 = g_cr.B2SW(data, len, kRt[fi], wb, &c);
        BOOL r2 = r1 ? g_cr.S2BW(wb, 0, kRt[fi] == CRYPT_STRING_HEXASCII ? 0x0000000A : kRt[fi], back, &cb, &skip, &fl) : FALSE;
        DWORD e2 = r2 ? 0 : GetLastError();
        snprintf(val, n, "rt:%lu:%lu:%d:%lu:%d:%lu:%lu:%d", (unsigned long)len, (unsigned long)fi, r1, (unsigned long)c,
                 r2, H(r1 && !r2 ? e2 : 0), (unsigned long)cb, r2 && cb == len && memcmp(back, data, len) == 0);
        return;
    }
    if (op == 5) {
        CERT_BASIC_CONSTRAINTS2_INFO bc, *out;
        ULONG_PTR dbuf[16];
        BYTE enc[64];
        bc.fCA = (BOOL)(R[1] & 1);
        bc.fPathLenConstraint = (BOOL)((R[1] >> 1) & 1);
        bc.dwPathLenConstraint = R[2] % 3 == 0 ? 0xFFFFFFFFu : R[2] % 300;
        DWORD c0 = 0, c1 = sizeof(enc), c2 = sizeof(dbuf), c3 = 4;
        SetLastError(0);
        BOOL r0 = g_cr.Enc(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, 0, NULL, NULL, &c0);
        BOOL r1 = g_cr.Enc(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, 0, NULL, enc, &c1);
        DWORD cut = r1 && (R[3] & 1) && c1 ? c1 - 1 : c1;
        SetLastError(0);
        BOOL r2 = r1 ? g_cr.Dec(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, enc, cut, 0, NULL, dbuf, &c2) : FALSE;
        DWORD e2 = r2 ? 0 : GetLastError();
        out = (CERT_BASIC_CONSTRAINTS2_INFO *)dbuf;
        SetLastError(0);
        BOOL r3 = r1 ? g_cr.Dec(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, enc, c1, 0, NULL, dbuf, &c3) : FALSE;
        DWORD e3 = r3 ? 0 : GetLastError();
        snprintf(val, n, "bc:%d:%d:%lu:%d:%lu:%d:%lu:%08X:%lu:%d:%lu:%d:%d:%lu:%d:%lu", bc.fCA, bc.fPathLenConstraint,
                 (unsigned long)bc.dwPathLenConstraint, r0, (unsigned long)c0, r1, (unsigned long)c1,
                 r1 ? fnv(enc, c1) : 0, (unsigned long)cut, r2, H(e2), r2 ? out->fCA : -1,
                 r2 ? out->fPathLenConstraint : -1, r2 ? (unsigned long)out->dwPathLenConstraint : 0, r3, H(e3));
        return;
    }
    if (op == 6) {
        static const WCHAR *const kNames[8] = {
            L"CN=Sweep, O=Titania, C=US", L"CN=\"a, b\"; OU=x", L"E=a@b.c, L=Here, S=There", L"CN=",
            L"XX=foo", L"CN", L"1.2.3.4=#0403414243", L"CN=multi + O=rdn" };
        static const DWORD kTy[4] = { CERT_X500_NAME_STR, CERT_X500_NAME_STR | CERT_NAME_STR_SEMICOLON_FLAG,
                                      CERT_OID_NAME_STR, CERT_SIMPLE_NAME_STR };
        uint32_t ni = R[1] % 8, ti = R[2] % 4;
        BYTE buf[512];
        DWORD c0 = 0, c1 = sizeof(buf);
        LPCWSTR err = NULL;
        SetLastError(0);
        BOOL r0 = g_cr.StrToName(X509_ASN_ENCODING, kNames[ni], kTy[ti], NULL, NULL, &c0, &err);
        DWORD e0 = r0 ? 0 : GetLastError();
        long eo = err ? (long)(err - kNames[ni]) : -1;
        BOOL r1 = g_cr.StrToName(X509_ASN_ENCODING, kNames[ni], kTy[ti], NULL, buf, &c1, NULL);
        if (r1 && c1 <= sizeof(g_cr.name)) { memcpy(g_cr.name, buf, c1); g_cr.name_len = c1; }
        snprintf(val, n, "s2n:%u:%u:%d:%lu:%lu:%ld:%d:%lu:%08X", ni, ti, r0, H(e0), (unsigned long)c0, eo, r1,
                 (unsigned long)c1, r1 ? fnv(buf, c1) : 0);
        return;
    }
    if (!g_cr.name_len) { snprintf(val, n, "noname"); return; }
    CERT_NAME_BLOB blob;
    blob.cbData = g_cr.name_len;
    blob.pbData = g_cr.name;
    if (op == 7) {
        static const DWORD kTy[5] = { CERT_SIMPLE_NAME_STR, CERT_OID_NAME_STR, CERT_X500_NAME_STR,
                                      CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                                      CERT_X500_NAME_STR | CERT_NAME_STR_CRLF_FLAG };
        static const DWORD kCch[4] = { 0, 1, 5, 256 };
        uint32_t ti = R[1] % 5, ci = R[2] % 4;
        WCHAR buf[256];
        wmemset(buf, L'#', 256);
        DWORD r0 = g_cr.NameToStr(X509_ASN_ENCODING, &blob, kTy[ti], NULL, 0);
        DWORD r1 = g_cr.NameToStr(X509_ASN_ENCODING, &blob, kTy[ti], kCch[ci] ? buf : NULL, kCch[ci]);
        buf[255] = 0;
        snprintf(val, n, "n2s:%u:%u:%lu:%lu:%08X", ti, ci, (unsigned long)r0, (unsigned long)r1,
                 kCch[ci] ? fnv(buf, (r1 && r1 <= 256 ? r1 : 1) * sizeof(WCHAR)) : 0);
    } else if (op == 8) {
        ULONG_PTR dbuf[256];
        BYTE enc[512];
        DWORD cd = sizeof(dbuf), ce = sizeof(enc), cs = 8;
        SetLastError(0);
        BOOL r1 = g_cr.Dec(X509_ASN_ENCODING, X509_NAME, blob.pbData, blob.cbData, 0, NULL, dbuf, &cd);
        DWORD e1 = r1 ? 0 : GetLastError();
        CERT_NAME_INFO *ni = (CERT_NAME_INFO *)dbuf;
        DWORD attrs = 0;
        if (r1) for (DWORD i = 0; i < ni->cRDN; i++) attrs += ni->rgRDN[i].cRDNAttr;
        BOOL r2 = r1 ? g_cr.Enc(X509_ASN_ENCODING, X509_NAME, ni, 0, NULL, enc, &ce) : FALSE;
        SetLastError(0);
        BOOL r3 = g_cr.Dec(X509_ASN_ENCODING, X509_NAME, blob.pbData, blob.cbData, 0, NULL, dbuf, &cs);
        DWORD e3 = r3 ? 0 : GetLastError();
        snprintf(val, n, "name_rt:%d:%lu:%lu:%lu:%d:%d:%d:%lu:%lu", r1, H(e1), r1 ? (unsigned long)ni->cRDN : 0,
                 (unsigned long)attrs, r2, r2 && ce == blob.cbData && memcmp(enc, blob.pbData, ce) == 0, r3, H(e3),
                 (unsigned long)cs);
    } else {
        static const LPCSTR kTypes[3] = { X509_NAME, X509_BASIC_CONSTRAINTS2, (LPCSTR)(ULONG_PTR)9999 };
        uint32_t ti = R[1] % 3, mode = R[2] % 4;
        BYTE junk[32];
        cr_fill(junk, sizeof(junk), R[3]);
        if (mode == 1) junk[0] = 0x30;
        const BYTE *src = mode == 2 ? g_cr.name : junk;
        DWORD len = mode == 2 ? g_cr.name_len / 2 : (mode == 3 ? 0 : 1 + R[4] % 32);
        ULONG_PTR dbuf[64];
        DWORD cd = sizeof(dbuf);
        SetLastError(0);
        BOOL r1 = g_cr.Dec(X509_ASN_ENCODING, kTypes[ti], src, len, 0, NULL, dbuf, &cd);
        DWORD e1 = r1 ? 0 : GetLastError();
        DWORD ce = 0;
        SetLastError(0);
        BOOL r2 = g_cr.Enc(R[5] & 1 ? 0 : X509_ASN_ENCODING, kTypes[ti], NULL, 0, NULL, NULL, &ce);
        DWORD e2 = r2 ? 0 : GetLastError();
        snprintf(val, n, "bad:%u:%u:%lu:%d:%lu:%d:%lu", ti, mode, (unsigned long)len, r1, H(e1), r2, H(e2));
    }
}

static void fuzz_crypt_ext(void)
{
    HMODULE h = LoadLibraryA("crypt32.dll");
    memset(&g_cr, 0, sizeof(g_cr));
    g_cr.B2SA = (BOOL (WINAPI *)(const BYTE *, DWORD, DWORD, LPSTR, DWORD *))gp(h, "CryptBinaryToStringA");
    g_cr.B2SW = (BOOL (WINAPI *)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *))gp(h, "CryptBinaryToStringW");
    g_cr.S2BA = (BOOL (WINAPI *)(LPCSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *))gp(h, "CryptStringToBinaryA");
    g_cr.S2BW = (BOOL (WINAPI *)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *))gp(h, "CryptStringToBinaryW");
    g_cr.Enc = (BOOL (WINAPI *)(DWORD, LPCSTR, const void *, DWORD, void *, void *, DWORD *))gp(h, "CryptEncodeObjectEx");
    g_cr.Dec = (BOOL (WINAPI *)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, void *, DWORD *))gp(h, "CryptDecodeObjectEx");
    g_cr.StrToName = (BOOL (WINAPI *)(DWORD, LPCWSTR, DWORD, void *, BYTE *, DWORD *, LPCWSTR *))gp(h, "CertStrToNameW");
    g_cr.NameToStr = (DWORD (WINAPI *)(DWORD, CERT_NAME_BLOB *, DWORD, LPWSTR, DWORD))gp(h, "CertNameToStrW");
    if (!g_cr.B2SW || !g_cr.S2BA || !g_cr.S2BW || !g_cr.Dec || !g_cr.StrToName || !g_cr.NameToStr) g_cr.B2SA = NULL;
    run_domain("crypt_ext", 0x4352595054583631ULL, cr_step);
}

/* =========================================================================
 * DOMAIN 4: shlwapi URLs, kernelbase PathCch, urlmon parse/combine/MIME sniffing
 * ========================================================================= */
static struct {
    HRESULT (WINAPI *Canon)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    HRESULT (WINAPI *Combine)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *, DWORD);
    HRESULT (WINAPI *GetPart)(LPCWSTR, LPWSTR, DWORD *, DWORD, DWORD);
    BOOL (WINAPI *Is)(LPCWSTR, int);
    HRESULT (WINAPI *FromPath)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    HRESULT (WINAPI *ToPath)(LPCWSTR, LPWSTR, DWORD *, DWORD);
    HRESULT (WINAPI *CchCanon)(PWSTR, size_t, PCWSTR, ULONG);
    HRESULT (WINAPI *CchCombine)(PWSTR, size_t, PCWSTR, PCWSTR, ULONG);
    HRESULT (WINAPI *CchRemove)(PWSTR, size_t);
    HRESULT (WINAPI *Parse)(LPCWSTR, int, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *ICombine)(LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD *, DWORD);
    HRESULT (WINAPI *Mime)(void *, LPCWSTR, void *, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
    WCHAR cur[256];
} g_sh;

static const WCHAR *const kUrls[12] = {
    L"http://example.com/a/b/../c/./d.html?q=1#frag", L"HTTP://User:Pw@Example.COM:8080/%7Euser/",
    L"file:///C:/dir/sub/../file.txt", L"file://server/share/x y.txt", L"mailto:someone@example.com",
    L"res://shdoclet.dll/blank.htm", L"about:blank", L"ftp://ftp.example.org/pub/../readme",
    L"http://example.com", L"not a url", L"", L"https://[::1]:443/p%20q?x=%41#y" };
static const WCHAR *const kRel[6] = { L"../x/y.png", L"/root.css", L"?q=2", L"#top", L"//other.host/z",
                                      L"https://abs.example/" };
static const WCHAR *const kPaths[8] = { L"C:\\a\\b\\..\\c\\.\\d.txt", L"C:\\", L"\\\\server\\share\\dir\\..\\f",
                                        L"C:\\a\\..\\..\\b", L"relative\\path", L"\\\\?\\C:\\x\\..\\y", L"",
                                        L"C:\\a\\b\\c\\" };

static void sh_set_cur(const WCHAR *s)
{
    if (s && wcslen(s) < 200) wcscpy(g_sh.cur, s);
}

static void sh_step(char *val, size_t n)
{
    uint32_t op = R[0] % 11, a = R[1], b = R[2], c = R[3];
    static const DWORD kSmall[5] = { 0, 1, 4, 16, 256 };
    WCHAR out[256];
    DWORD cch = kSmall[c % 5];
    wmemset(out, L'#', 256);
    if (!g_sh.Canon) { snprintf(val, n, "noapi"); return; }
    const WCHAR *u = (a & 7) == 0 ? g_sh.cur : kUrls[a % 12];
    if (op == 0) {
        static const DWORD kFl[6] = { 0, 0x10000000 /* URL_UNESCAPE */, 0x20000000 /* URL_ESCAPE_UNSAFE */,
                                      0x08000000 /* URL_DONT_SIMPLIFY */, 0x00001000 /* URL_ESCAPE_PERCENT */,
                                      0x00040000 /* URL_WININET_COMPATIBILITY */ };
        DWORD fl = kFl[b % 6];
        HRESULT hr = g_sh.Canon(u, out, &cch, fl);
        if (hr == S_OK) sh_set_cur(out);
        snprintf(val, n, "canon:%u:%lX:%08lX:%lu:%08X", a % 12, (unsigned long)fl, H(hr), (unsigned long)cch,
                 hr == S_OK ? fnvw(out) : 0);
    } else if (op == 1) {
        static const DWORD kFl[3] = { 0, 0x08000000, 0x10000000 };
        HRESULT hr = g_sh.Combine(u, kRel[b % 6], out, &cch, kFl[(b >> 4) % 3]);
        if (hr == S_OK) sh_set_cur(out);
        snprintf(val, n, "comb:%u:%u:%08lX:%lu:%08X", a % 12, b % 6, H(hr), (unsigned long)cch, hr == S_OK ? fnvw(out) : 0);
    } else if (op == 2) {
        uint32_t part = 1 + b % 7;
        DWORD fl = (b >> 4) & 1;   /* URL_PARTFLAG_KEEPSCHEME */
        HRESULT hr = g_sh.GetPart(u, out, &cch, part, fl);
        snprintf(val, n, "part:%u:%u:%lu:%08lX:%lu:%08X", a % 12, part, (unsigned long)fl, H(hr), (unsigned long)cch,
                 hr == S_OK ? fnvw(out) : 0);
    } else if (op == 3) {
        uint32_t m = 0;
        for (int k = 0; k < 8; k++) m |= (uint32_t)(g_sh.Is(u, k) != 0) << k;
        snprintf(val, n, "is:%u:%02X", a % 12, m);
    } else if (op == 4) {
        const WCHAR *p = kPaths[b % 8];
        HRESULT hr = g_sh.FromPath(p, out, &cch, 0);
        uint32_t h1 = hr == S_OK ? fnvw(out) : 0;
        WCHAR back[256];
        DWORD cb = 256;
        HRESULT h2 = hr == S_OK ? g_sh.ToPath(out, back, &cb, 0) : E_FAIL;
        snprintf(val, n, "path:%u:%08lX:%lu:%08X:%08lX:%lu:%08X", b % 8, H(hr), (unsigned long)cch, h1, H(h2),
                 (unsigned long)cb, h2 == S_OK ? fnvw(back) : 0);
    } else if (op == 5) {
        HRESULT hr = g_sh.ToPath(u, out, &cch, 0);
        snprintf(val, n, "topath:%u:%08lX:%lu:%08X", a % 12, H(hr), (unsigned long)cch, hr == S_OK ? fnvw(out) : 0);
    } else if (op == 6) {
        if (!g_sh.CchCanon) { snprintf(val, n, "cch:noapi"); return; }
        static const ULONG kFl[6] = { 0, 1, 8, 0x20, 2 | 4, 0x10 };
        static const size_t kCch[4] = { 0, 3, 16, 256 };
        size_t cc = kCch[c % 4];
        ULONG fl = kFl[b % 6];
        HRESULT hr = g_sh.CchCanon(out, cc, kPaths[a % 8], fl);
        HRESULT h2 = E_FAIL;
        WCHAR spec[256];
        if (hr == S_OK) { wcscpy(spec, out); h2 = g_sh.CchRemove(spec, 256); }
        snprintf(val, n, "cchcanon:%u:%lu:%u:%08lX:%08X:%08lX:%08X", a % 8, (unsigned long)fl, (unsigned)cc, H(hr),
                 hr == S_OK ? fnvw(out) : 0, H(h2), h2 == S_OK || h2 == S_FALSE ? fnvw(spec) : 0);
    } else if (op == 7) {
        if (!g_sh.CchCombine) { snprintf(val, n, "cch:noapi"); return; }
        static const WCHAR *const kMore[5] = { L"x\\y.txt", L"\\abs", L"..\\up", L"D:\\other", NULL };
        static const size_t kCch[3] = { 2, 12, 256 };
        HRESULT hr = g_sh.CchCombine(out, kCch[c % 3], kPaths[a % 8], kMore[b % 5], (b >> 4) % 3 == 0 ? 0x20 : 0);
        snprintf(val, n, "cchcomb:%u:%u:%u:%08lX:%08X", a % 8, b % 5, (unsigned)kCch[c % 3], H(hr),
                 hr == S_OK ? fnvw(out) : 0);
    } else if (op == 8) {
        if (!g_sh.Parse) { snprintf(val, n, "inet:noapi"); return; }
        static const int kAct[10] = { 1, 4, 5, 6, 9, 11, 12, 13, 14, 15 };
        int act = kAct[b % 10];
        DWORD res = 0xFFFF;
        HRESULT hr = g_sh.Parse(u, act, 0, out, cch, &res, 0);
        snprintf(val, n, "iparse:%u:%d:%lu:%08lX:%lu:%08X", a % 12, act, (unsigned long)cch, H(hr), (unsigned long)res,
                 hr == S_OK ? fnvw(out) : 0);
    } else if (op == 9) {
        if (!g_sh.ICombine) { snprintf(val, n, "inet:noapi"); return; }
        DWORD res = 0xFFFF;
        HRESULT hr = g_sh.ICombine(u, kRel[b % 6], 0, out, cch, &res, 0);
        if (hr == S_OK) sh_set_cur(out);
        snprintf(val, n, "icomb:%u:%u:%lu:%08lX:%lu:%08X", a % 12, b % 6, (unsigned long)cch, H(hr), (unsigned long)res,
                 hr == S_OK ? fnvw(out) : 0);
    } else {
        if (!g_sh.Mime) { snprintf(val, n, "mime:noapi"); return; }
        static const char *const kData[7] = { "<html><body>hi</body></html>", "{\"a\": [1, 2, 3]}",
                                              "\x89PNG\r\n\x1a\n\0\0\0\rIHDR", "GIF89a\x01\0\x01\0\x80\0\0",
                                              "\x00\x01\x02\x03\xFF\xFE\xFD", "plain text only", "%PDF-1.4\n%" };
        static const WCHAR *const kUrlHint[4] = { NULL, L"http://x/a.json", L"file.png", L"x.unknownext" };
        static const DWORD kFl[4] = { 0, 1, 2, 0x20 };
        uint32_t di = a % 7, ui = b % 4, fi = c % 4;
        const char *d = kData[di];
        DWORD len = di == 2 ? 16 : di == 3 ? 13 : di == 4 ? 7 : (DWORD)strlen(d);
        LPWSTR mime = NULL;
        HRESULT hr = g_sh.Mime(NULL, kUrlHint[ui], (void *)d, (R[4] & 3) == 0 ? 0 : len, (R[5] & 1) ? L"text/plain" : NULL,
                               kFl[fi], &mime, 0);
        uint32_t mh = fnvw(mime);
        if (mime && p_CoTaskMemFree) p_CoTaskMemFree(mime);
        snprintf(val, n, "mime:%u:%u:%u:%u:%u:%08lX:%08X", di, ui, fi, (R[4] & 3) == 0, R[5] & 1, H(hr), mh);
    }
}

static void fuzz_sh_prop(void)
{
    HMODULE hs = LoadLibraryA("shlwapi.dll"), hk = LoadLibraryA("kernelbase.dll"), hu = LoadLibraryA("urlmon.dll");
    memset(&g_sh, 0, sizeof(g_sh));
    g_sh.Canon = (HRESULT (WINAPI *)(LPCWSTR, LPWSTR, DWORD *, DWORD))gp(hs, "UrlCanonicalizeW");
    g_sh.Combine = (HRESULT (WINAPI *)(LPCWSTR, LPCWSTR, LPWSTR, DWORD *, DWORD))gp(hs, "UrlCombineW");
    g_sh.GetPart = (HRESULT (WINAPI *)(LPCWSTR, LPWSTR, DWORD *, DWORD, DWORD))gp(hs, "UrlGetPartW");
    g_sh.Is = (BOOL (WINAPI *)(LPCWSTR, int))gp(hs, "UrlIsW");
    g_sh.FromPath = (HRESULT (WINAPI *)(LPCWSTR, LPWSTR, DWORD *, DWORD))gp(hs, "UrlCreateFromPathW");
    g_sh.ToPath = (HRESULT (WINAPI *)(LPCWSTR, LPWSTR, DWORD *, DWORD))gp(hs, "PathCreateFromUrlW");
    if (!gp(hk, "PathCchCanonicalizeEx")) hk = LoadLibraryA("api-ms-win-core-path-l1-1-0.dll");
    g_sh.CchCanon = (HRESULT (WINAPI *)(PWSTR, size_t, PCWSTR, ULONG))gp(hk, "PathCchCanonicalizeEx");
    g_sh.CchCombine = (HRESULT (WINAPI *)(PWSTR, size_t, PCWSTR, PCWSTR, ULONG))gp(hk, "PathCchCombineEx");
    g_sh.CchRemove = (HRESULT (WINAPI *)(PWSTR, size_t))gp(hk, "PathCchRemoveFileSpec");
    if (!g_sh.CchRemove) g_sh.CchCanon = NULL;
    g_sh.Parse = (HRESULT (WINAPI *)(LPCWSTR, int, DWORD, LPWSTR, DWORD, DWORD *, DWORD))gp(hu, "CoInternetParseUrl");
    g_sh.ICombine = (HRESULT (WINAPI *)(LPCWSTR, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD *, DWORD))gp(hu, "CoInternetCombineUrl");
    g_sh.Mime = (HRESULT (WINAPI *)(void *, LPCWSTR, void *, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD))gp(hu, "FindMimeFromData");
    if (!g_sh.Combine || !g_sh.GetPart || !g_sh.Is || !g_sh.FromPath || !g_sh.ToPath) g_sh.Canon = NULL;
    wcscpy(g_sh.cur, L"http://example.com/a/b/c.html");
    run_domain("sh_prop", 0x534850524F503631ULL, sh_step);
}

/* =========================================================================
 * DOMAIN 5: ole32 compound files on ILockBytes
 * ========================================================================= */
static const GUID G_IID_IPropertySetStorage =
    { 0x0000013Au, 0x0000u, 0x0000u, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID G_FMTID_A =
    { 0x5357A061u, 0xAAAAu, 0x1111u, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
static const GUID G_FMTID_SummaryInformation =
    { 0xF29F85E0u, 0x4FF9u, 0x1068u, { 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9 } };

#define STG_RW (STGM_READWRITE | STGM_SHARE_EXCLUSIVE)

static struct {
    HRESULT (WINAPI *CreateLB)(HGLOBAL, BOOL, void **);
    HRESULT (WINAPI *CreateDoc)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *OpenDoc)(void *, void *, DWORD, void *, DWORD, void **);
    void *lb, *root, *sub[2], *st[4], *pss, *ps;
} g_sg;

static const WCHAR *const kStNames[4] = { L"S0", L"S1", L"Stream Two", L"\x0005Odd" };
static const WCHAR *const kSubNames[2] = { L"D0", L"Sub Storage" };

/* IStorage: 3 CreateStream 4 OpenStream 5 CreateStorage 6 OpenStorage 9 Commit 11 EnumElements
 * 12 DestroyElement 13 RenameElement 17 Stat. IStream: 3 Read 4 Write 5 Seek 6 SetSize 7 CopyTo
 * 12 Stat 13 Clone. IEnumSTATSTG: 3 Next 4 Skip 5 Reset. IPropertySetStorage: 3 Create 4 Open 5 Delete.
 * IPropertyStorage: 3 ReadMultiple 4 WriteMultiple 5 DeleteMultiple 9 Commit 14 Stat. */
typedef HRESULT (STDMETHODCALLTYPE *PFN_StgCreate)(void *, LPCWSTR, DWORD, DWORD, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StgOpenSt)(void *, LPCWSTR, void *, DWORD, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StgOpenStg)(void *, LPCWSTR, void *, DWORD, void *, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StgEnum)(void *, DWORD, void *, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StgRen)(void *, LPCWSTR, LPCWSTR);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Stat)(void *, STATSTG *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RW)(void *, void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Seek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetSize)(void *, ULARGE_INTEGER);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_EnumNext)(void *, ULONG, STATSTG *, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PssCreate)(void *, const GUID *, const GUID *, DWORD, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PssOpen)(void *, const GUID *, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsRead)(void *, ULONG, const PROPSPEC *, PROPVARIANT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsWrite)(void *, ULONG, const PROPSPEC *, const PROPVARIANT *, PROPID);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PsDel)(void *, ULONG, const PROPSPEC *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Commit)(void *, DWORD);

static void *sg_container(int c) { return c == 0 ? g_sg.root : g_sg.sub[c - 1]; }

static void sg_close_all(void)
{
    for (int i = 0; i < 4; i++) { com_rel(g_sg.st[i]); g_sg.st[i] = NULL; }
    com_rel(g_sg.ps); g_sg.ps = NULL;
    com_rel(g_sg.pss); g_sg.pss = NULL;
    for (int i = 0; i < 2; i++) { com_rel(g_sg.sub[i]); g_sg.sub[i] = NULL; }
}

/* Order-independent digest of one storage level: count + sum of per-element hashes. */
static void sg_enum(void *stg, char *val, size_t n, const char *tag)
{
    void *en = NULL;
    HRESULT hr = VCALL(stg, 11, PFN_StgEnum)(stg, 0, NULL, 0, &en);
    ULONG cnt = 0;
    uint32_t sum = 0;
    HRESULT hs = E_FAIL, hn0 = E_FAIL;
    if (SUCCEEDED(hr) && en) {
        STATSTG s;
        ULONG got = 0;
        while (cnt < 64 && VCALL(en, 3, PFN_EnumNext)(en, 1, &s, &got) == S_OK && got == 1) {
            uint32_t eh[3] = { fnvw(s.pwcsName), s.type, s.cbSize.LowPart };
            sum += fnv(eh, sizeof(eh));
            if (p_CoTaskMemFree) p_CoTaskMemFree(s.pwcsName);
            cnt++;
        }
        hs = VCALL(en, 5, PFN_V)(en);
        hn0 = VCALL(en, 4, PFN_L)(en, 1000);
        com_rel(en);
    }
    snprintf(val, n, "%s:%08lX:%lu:%08X:%08lX:%08lX", tag, H(hr), (unsigned long)cnt, sum, H(hs), H(hn0));
}

static void sg_step(char *val, size_t n)
{
    uint32_t op = R[0] % 16, a = R[1], b = R[2], c = R[3];
    if (!g_sg.root) { snprintf(val, n, "noroot"); return; }
    uint32_t si = a % 4;
    void *s = g_sg.st[si];
    if (op == 0 || op == 1) {
        uint32_t ci = b % 3, ni = c % 6, mi = R[4] % 4;
        if (!sg_container((int)ci)) ci = 0;
        void *cont = sg_container((int)ci);
        static const DWORD kMode[4] = { STG_RW | STGM_CREATE, STG_RW, STGM_READ | STGM_SHARE_EXCLUSIVE,
                                        STGM_READWRITE | STGM_SHARE_DENY_NONE };
        WCHAR longname[40];
        wmemset(longname, L'L', 39);
        longname[39] = 0;
        const WCHAR *nm = ni < 4 ? kStNames[si] : ni == 4 ? L"bad/name" : longname;
        void *ns = NULL;
        HRESULT hr = op == 0 ? VCALL(cont, 3, PFN_StgCreate)(cont, nm, kMode[mi], 0, 0, &ns)
                             : VCALL(cont, 4, PFN_StgOpenSt)(cont, nm, NULL, kMode[mi], 0, &ns);
        if (SUCCEEDED(hr) && ns) {
            com_rel(g_sg.st[si]);
            g_sg.st[si] = ns;
        }
        snprintf(val, n, "st%s:%u:%u:%u:%u:%08lX", op ? "open" : "new", si, ci, ni, mi, H(hr));
        return;
    }
    if (op == 9 || op == 10) {
        uint32_t k = a % 2, ci = b % 3;
        void *parent = ci == 2 ? g_sg.sub[0] : g_sg.root;
        if (ci == 2 && k == 0) parent = g_sg.root;  /* sub[0] cannot contain itself */
        if (!parent) { snprintf(val, n, "sub:noparent"); return; }
        void *ns = NULL;
        HRESULT hr = op == 9 ? VCALL(parent, 5, PFN_StgCreate)(parent, kSubNames[k], c & 1 ? STG_RW : STG_RW | STGM_CREATE, 0, 0, &ns)
                             : VCALL(parent, 6, PFN_StgOpenStg)(parent, kSubNames[k], NULL, STG_RW, NULL, 0, &ns);
        if (SUCCEEDED(hr) && ns) {
            com_rel(g_sg.sub[k]);
            g_sg.sub[k] = ns;
        }
        snprintf(val, n, "sub%s:%u:%u:%u:%08lX", op == 9 ? "new" : "open", k, ci, c & 1, H(hr));
        return;
    }
    if (op == 14 && a % 4 == 0) {
        /* Commit, drop everything, reopen the docfile from the same ILockBytes and verify S0. */
        HRESULT h1 = VCALL(g_sg.root, 9, PFN_Commit)(g_sg.root, 0);
        sg_close_all();
        com_rel(g_sg.root);
        g_sg.root = NULL;
        HRESULT h2 = g_sg.OpenDoc(g_sg.lb, NULL, STG_RW, NULL, 0, &g_sg.root);
        char sub[96] = "-";
        if (g_sg.root) sg_enum(g_sg.root, sub, sizeof(sub), "e");
        snprintf(val, n, "reopen:%08lX:%08lX:%s", H(h1), H(h2), sub);
        return;
    }
    if (op == 11 || op == 14) {
        uint32_t act = op == 14 ? 4 : a % 5;
        if (act == 0) {
            uint32_t k = b % 2;
            com_rel(g_sg.sub[k]);
            g_sg.sub[k] = NULL;
            snprintf(val, n, "subclose:%u", k);
        } else if (act == 1 || act == 2) {
            static const WCHAR *const kDel[5] = { L"S0", L"S1", L"D0", L"missing", L"Sub Storage" };
            const WCHAR *nm = kDel[b % 5];
            HRESULT hr = act == 1 ? VCALL(g_sg.root, 12, PFN_C)(g_sg.root, nm)
                                  : VCALL(g_sg.root, 13, PFN_StgRen)(g_sg.root, nm, (c & 1) ? L"S1" : L"Renamed");
            snprintf(val, n, "%s:%u:%08lX", act == 1 ? "destroy" : "rename", b % 5, H(hr));
        } else if (act == 3) {
            HRESULT hr = VCALL(g_sg.root, 9, PFN_Commit)(g_sg.root, b % 3 == 2 ? 0x80 : 0);
            STATSTG st;
            memset(&st, 0, sizeof(st));
            HRESULT h2 = VCALL(g_sg.root, 17, PFN_Stat)(g_sg.root, &st, STATFLAG_NONAME);
            snprintf(val, n, "commit:%u:%08lX:%08lX:%lu:%lX", b % 3, H(hr), H(h2), (unsigned long)st.type,
                     (unsigned long)st.grfMode);
        } else {
            uint32_t k = b % 3;
            void *stg = k == 0 || !g_sg.sub[k - 1] ? g_sg.root : g_sg.sub[k - 1];
            sg_enum(stg, val, n, stg == g_sg.root ? "enum:root" : "enum:sub");
        }
        return;
    }
    if (op == 12 || op == 13) {
        if (!g_sg.pss) VCALL(g_sg.root, 0, PFN_QI)(g_sg.root, &G_IID_IPropertySetStorage, &g_sg.pss);
        if (!g_sg.pss) { snprintf(val, n, "pss:noiface"); return; }
        const GUID *fmt = (a & 1) ? &G_FMTID_SummaryInformation : &G_FMTID_A;
        uint32_t act = b % 5;
        if (!g_sg.ps || (op == 12 && c % 4 == 0)) {
            void *np = NULL;
            HRESULT hr;
            if (act <= 1) hr = VCALL(g_sg.pss, 3, PFN_PssCreate)(g_sg.pss, fmt, NULL, act ? 1 /* NONSIMPLE */ : 0,
                                                                  STG_RW | STGM_CREATE, &np);
            else if (act == 2) hr = VCALL(g_sg.pss, 4, PFN_PssOpen)(g_sg.pss, fmt, STG_RW, &np);
            else if (act == 3) hr = VCALL(g_sg.pss, 3, PFN_PssCreate)(g_sg.pss, fmt, NULL, 0, STGM_READ, &np);
            else {
                com_rel(g_sg.ps);
                g_sg.ps = NULL;
                hr = VCALL(g_sg.pss, 5, PFN_C)(g_sg.pss, fmt);
            }
            if (SUCCEEDED(hr) && np) { com_rel(g_sg.ps); g_sg.ps = np; }
            snprintf(val, n, "pset:%u:%u:%08lX", a & 1, act, H(hr));
            return;
        }
        void *ps = g_sg.ps;
        PROPSPEC sp[3];
        PROPVARIANT pv[3];
        memset(pv, 0, sizeof(pv));
        static const WCHAR *const kPn[3] = { L"SweepName", L"other", L"" };
        static char s_a[] = "ansi-61";
        static WCHAR s_w[] = L"wide-61";
        for (int i = 0; i < 3; i++) {
            uint32_t r = R[4 + i];
            if (r % 4 == 3) { sp[i].ulKind = PRSPEC_LPWSTR; sp[i].lpwstr = (LPOLESTR)kPn[r % 3]; }
            else { sp[i].ulKind = PRSPEC_PROPID; sp[i].propid = 2 + (r >> 8) % 6; }
            uint32_t ty = (r >> 4) % 5;
            if (ty == 0) { pv[i].vt = VT_I4; pv[i].lVal = (LONG)(r >> 12); }
            else if (ty == 1) { pv[i].vt = VT_LPSTR; pv[i].pszVal = s_a; }
            else if (ty == 2) { pv[i].vt = VT_LPWSTR; pv[i].pwszVal = s_w; }
            else if (ty == 3) { pv[i].vt = VT_BOOL; pv[i].boolVal = (r & 1) ? VARIANT_TRUE : VARIANT_FALSE; }
            else { pv[i].vt = VT_UI8; pv[i].uhVal.QuadPart = (ULONGLONG)r << 20; }
        }
        ULONG cnt = 1 + c % 3;
        if (act <= 1) {
            HRESULT hr = VCALL(ps, 4, PFN_PsWrite)(ps, cnt, sp, pv, 2 + (c >> 4) % 300);
            snprintf(val, n, "pw:%lu:%08lX", (unsigned long)cnt, H(hr));
        } else if (act == 2) {
            PROPVARIANT rv[3];
            memset(rv, 0, sizeof(rv));
            HRESULT hr = VCALL(ps, 3, PFN_PsRead)(ps, cnt, sp, rv);
            uint32_t hv = 0;
            for (ULONG i = 0; i < cnt; i++) {
                uint32_t e[2] = { rv[i].vt, 0 };
                if (rv[i].vt == VT_I4) e[1] = (uint32_t)rv[i].lVal;
                else if (rv[i].vt == VT_LPSTR && rv[i].pszVal) e[1] = fnv(rv[i].pszVal, strlen(rv[i].pszVal));
                else if (rv[i].vt == VT_LPWSTR) e[1] = fnvw(rv[i].pwszVal);
                else if (rv[i].vt == VT_BOOL) e[1] = (uint32_t)(USHORT)rv[i].boolVal;
                else if (rv[i].vt == VT_UI8) e[1] = (uint32_t)(rv[i].uhVal.QuadPart >> 20);
                hv = hv * 31u + fnv(e, sizeof(e));
                if (p_PropVariantClear) p_PropVariantClear(&rv[i]);
            }
            snprintf(val, n, "pr:%lu:%08lX:%08X", (unsigned long)cnt, H(hr), hv);
        } else if (act == 3) {
            HRESULT hr = VCALL(ps, 5, PFN_PsDel)(ps, cnt, sp);
            snprintf(val, n, "pd:%lu:%08lX", (unsigned long)cnt, H(hr));
        } else {
            HRESULT hr = VCALL(ps, 9, PFN_Commit)(ps, 0);
            HRESULT h2 = VCALL(ps, 3, PFN_PsRead)(ps, 0, NULL, NULL);
            snprintf(val, n, "pc:%08lX:%08lX", H(hr), H(h2));
        }
        return;
    }
    if (op == 15) {
        uint32_t act = a % 3;
        HRESULT hr;
        void *ns = NULL;
        if (act == 0) hr = VCALL(g_sg.root, 3, PFN_StgCreate)(g_sg.root, L"S0", STG_RW, 0, 0, NULL);
        else if (act == 1) hr = VCALL(g_sg.root, 4, PFN_StgOpenSt)(g_sg.root, NULL, NULL, STG_RW, 0, &ns);
        else hr = VCALL(g_sg.root, 6, PFN_StgOpenStg)(g_sg.root, L"S0", NULL, STG_RW, NULL, 0, &ns);
        com_rel(ns);
        snprintf(val, n, "misuse:%u:%08lX", act, H(hr));
        return;
    }
    if (!s) {
        /* Stream ops on a closed slot create it in the root first so most steps reach real I/O. */
        HRESULT hr = VCALL(g_sg.root, 3, PFN_StgCreate)(g_sg.root, kStNames[si], STG_RW | STGM_CREATE, 0, 0, &g_sg.st[si]);
        snprintf(val, n, "autonew:%u:%u:%08lX", si, op, H(hr));
        return;
    }
    if (op == 2) {
        BYTE buf[600];
        ULONG len = a % 2 ? b % 600 : b % 40, wr = 0xFFFF;
        for (ULONG i = 0; i < len; i++) buf[i] = (BYTE)(c + i * 3);
        HRESULT hr = VCALL(s, 4, PFN_RW)(s, buf, len, &wr);
        snprintf(val, n, "write:%u:%lu:%08lX:%lu", si, (unsigned long)len, H(hr), (unsigned long)wr);
    } else if (op == 3) {
        BYTE buf[700];
        LARGE_INTEGER off;
        off.QuadPart = b % 3 ? (LONGLONG)(b % 700) : 0;
        ULONG len = c % 700, rd = 0xFFFF;
        HRESULT h1 = VCALL(s, 5, PFN_Seek)(s, off, STREAM_SEEK_SET, NULL);
        HRESULT h2 = VCALL(s, 3, PFN_RW)(s, buf, len, &rd);
        snprintf(val, n, "read:%u:%ld:%lu:%08lX:%08lX:%lu:%08X", si, (long)off.QuadPart, (unsigned long)len, H(h1),
                 H(h2), (unsigned long)rd, SUCCEEDED(h2) && rd <= len ? fnv(buf, rd) : 0);
    } else if (op == 4) {
        static const LONGLONG kOff[5] = { 0, 7, -1, -100000, 0x100000000LL };
        static const DWORD kOrg[4] = { STREAM_SEEK_SET, STREAM_SEEK_CUR, STREAM_SEEK_END, 5 };
        LARGE_INTEGER off;
        off.QuadPart = kOff[b % 5];
        ULARGE_INTEGER np;
        np.QuadPart = 0xABCDu;
        HRESULT hr = VCALL(s, 5, PFN_Seek)(s, off, kOrg[c % 4], &np);
        snprintf(val, n, "seek:%u:%u:%u:%08lX:%llu", si, b % 5, c % 4, H(hr), (unsigned long long)np.QuadPart);
    } else if (op == 5) {
        static const ULONGLONG kSz[5] = { 0, 1, 4095, 4096, 5000 };
        ULARGE_INTEGER sz;
        sz.QuadPart = kSz[b % 5];
        HRESULT h1 = VCALL(s, 6, PFN_SetSize)(s, sz);
        STATSTG st;
        memset(&st, 0, sizeof(st));
        HRESULT h2 = VCALL(s, 12, PFN_Stat)(s, &st, STATFLAG_NONAME);
        HRESULT h3 = VCALL(s, 12, PFN_Stat)(s, &st, 7);
        snprintf(val, n, "setsize:%u:%llu:%08lX:%08lX:%lu:%llu:%lX:%08lX", si, (unsigned long long)sz.QuadPart, H(h1),
                 H(h2), (unsigned long)st.type, (unsigned long long)st.cbSize.QuadPart, (unsigned long)st.grfMode, H(h3));
    } else if (op == 6) {
        uint32_t di = b % 5;
        void *dst = di < 4 && di != si ? g_sg.st[di] : NULL;
        ULARGE_INTEGER cb, rd, wr;
        cb.QuadPart = c % 3 == 0 ? ~0ULL : (ULONGLONG)(c % 900);
        rd.QuadPart = 0xAAAA;
        wr.QuadPart = 0xBBBB;
        LARGE_INTEGER z;
        z.QuadPart = 0;
        if (R[4] & 1) VCALL(s, 5, PFN_Seek)(s, z, STREAM_SEEK_SET, NULL);
        HRESULT hr = VCALL(s, 7, PFN_CopyTo)(s, dst, cb, &rd, &wr);
        snprintf(val, n, "copyto:%u:%u:%d:%d:%08lX:%llu:%llu", si, di, dst != NULL, (R[4] & 1) != 0, H(hr),
                 (unsigned long long)rd.QuadPart, (unsigned long long)wr.QuadPart);
    } else if (op == 7) {
        void *cl = NULL;
        HRESULT h1 = VCALL(s, 13, PFN_C)(s, &cl);
        ULARGE_INTEGER p1, p2;
        p1.QuadPart = p2.QuadPart = 0xFFFF;
        LARGE_INTEGER z;
        z.QuadPart = 0;
        BYTE buf[32];
        ULONG rd = 0;
        HRESULT h2 = E_FAIL, h3 = E_FAIL;
        VCALL(s, 5, PFN_Seek)(s, z, STREAM_SEEK_CUR, &p1);
        if (cl) {
            h2 = VCALL(cl, 5, PFN_Seek)(cl, z, STREAM_SEEK_CUR, &p2);
            h3 = VCALL(cl, 3, PFN_RW)(cl, buf, sizeof(buf), &rd);
            com_rel(cl);
        }
        HRESULT h4 = VCALL(s, 13, PFN_C)(s, NULL);
        snprintf(val, n, "clone:%u:%08lX:%08lX:%d:%08lX:%lu:%08X:%08lX", si, H(h1), H(h2), p1.QuadPart == p2.QuadPart,
                 H(h3), (unsigned long)rd, SUCCEEDED(h3) && rd <= sizeof(buf) ? fnv(buf, rd) : 0, H(h4));
    } else {
        HRESULT h1 = VCALL(s, 8, PFN_Commit)(s, 0);
        HRESULT h2 = VCALL(s, 3, PFN_RW)(s, NULL, 4, NULL);
        HRESULT h3 = VCALL(s, 12, PFN_Stat)(s, NULL, STATFLAG_NONAME);
        com_rel(g_sg.st[si]);
        g_sg.st[si] = NULL;
        snprintf(val, n, "stclose:%u:%08lX:%08lX:%08lX", si, H(h1), H(h2), H(h3));
    }
}

static void fuzz_stg_cfb(void)
{
    HMODULE h = LoadLibraryA("ole32.dll");
    memset(&g_sg, 0, sizeof(g_sg));
    g_sg.CreateLB = (HRESULT (WINAPI *)(HGLOBAL, BOOL, void **))gp(h, "CreateILockBytesOnHGlobal");
    g_sg.CreateDoc = (HRESULT (WINAPI *)(void *, DWORD, DWORD, void **))gp(h, "StgCreateDocfileOnILockBytes");
    g_sg.OpenDoc = (HRESULT (WINAPI *)(void *, void *, DWORD, void *, DWORD, void **))gp(h, "StgOpenStorageOnILockBytes");
    HRESULT h1 = E_NOTIMPL, h2 = E_NOTIMPL;
    if (g_sg.CreateLB && g_sg.CreateDoc && g_sg.OpenDoc) {
        h1 = g_sg.CreateLB(NULL, TRUE, &g_sg.lb);
        if (g_sg.lb) h2 = g_sg.CreateDoc(g_sg.lb, STGM_CREATE | STG_RW, 0, &g_sg.root);
    }
    printf("# stg_cfb: lockbytes=%08lX docfile=%08lX\n", H(h1), H(h2));
    run_domain("stg_cfb", 0x5354474346423631ULL, sg_step);
    sg_close_all();
    com_rel(g_sg.root);
    com_rel(g_sg.lb);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    SetUnhandledExceptionFilter(guard_filter);
#endif
    HMODULE ole = LoadLibraryA("ole32.dll");
    HRESULT (WINAPI *pInit)(void *, DWORD) = (HRESULT (WINAPI *)(void *, DWORD))gp(ole, "CoInitializeEx");
    void (WINAPI *pUninit)(void) = (void (WINAPI *)(void))gp(ole, "CoUninitialize");
    p_CoCreateInstance = (HRESULT (WINAPI *)(const GUID *, void *, DWORD, const GUID *, void **))gp(ole, "CoCreateInstance");
    p_CoTaskMemFree = (void (WINAPI *)(void *))gp(ole, "CoTaskMemFree");
    p_PropVariantClear = (HRESULT (WINAPI *)(PROPVARIANT *))gp(ole, "PropVariantClear");
    if (pInit) pInit(NULL, COINIT_APARTMENTTHREADED);

    printf("# sweep61_oracle: 5 stateful fuzzers x 200 steps = 1000 transitions\n");
    fuzz_dshow_g();
    fuzz_xaudio_mm();
    fuzz_crypt_ext();
    fuzz_sh_prop();
    fuzz_stg_cfb();

    if (pUninit) pUninit();
    return 0;
}
