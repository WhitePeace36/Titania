/*
 * Bug Hunt 35 + 36 P2 MF/Shell/MSI Contention, Scaling & Durability regression test:
 *   1. mftransform.cpp (H36-SC-07): MFTRegisterLocalByCLSID / MFTUnregisterLocalByCLSID / MFClearLocalMFTs O(N) compaction
 *   2. mfengine.cpp    (H36-CONT-12): single-consumer cond_ + dedicated done_cond_ shutdown handshake
 *   3. mfwriter.cpp    (H36-CONT-12): worker_cond_ + per-stream throttle_cond under throttling, Flush, and Finalize
 *   4. shell_ext.cpp   (H35-SC-07, H36-CONT-11, H36-UNIFY-01):
 *        - AccSetRunningUtilityState / AccGetRunningUtilityState dead-window compaction
 *        - BeginBufferedAnimation / EndBufferedAnimation / BufferedPaintStopAllAnimations compaction
 *        - concurrent LresultFromObject / ObjectFromLresult off-lock I/O roundtrips
 *        - SHCreateProcessAsUserW bad-pointer probing & uncapped (>32768 WCHAR) string probe
 *   5. shobj.cpp       (H36-SC-08, H36-CIO-07):
 *        - CreateBoundaryDescriptorW / AddSIDToBoundaryDescriptor past 1 MiB + PrivateNamespace roundtrip
 *        - named shared object creation through hardened alive_open() (O_NOFOLLOW | O_NONBLOCK | S_ISREG)
 *   6. msi_ext.cpp     (H36-CIO-05): MsiDatabaseExportW Binary stream export durability
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <oleacc.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <mftransform.h>
#include <mfmediaengine.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- 1. mftransform.cpp (H36-SC-07) ---- */
static void test_mftransform(void)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL);
    if (!mfp) return;
    typedef HRESULT (WINAPI *reg_t)(const GUID *, const GUID *, LPCWSTR, UINT32, UINT32, const MFT_REGISTER_TYPE_INFO *, UINT32, const MFT_REGISTER_TYPE_INFO *);
    typedef HRESULT (WINAPI *unreg_t)(GUID);
    typedef HRESULT (WINAPI *clear_t)(void);
    typedef HRESULT (WINAPI *enum_t)(GUID, UINT32, const MFT_REGISTER_TYPE_INFO *, const MFT_REGISTER_TYPE_INFO *, IMFActivate ***, UINT32 *);
    reg_t pReg = (reg_t)(void *)GetProcAddress(mfp, "MFTRegisterLocalByCLSID");
    unreg_t pUnreg = (unreg_t)(void *)GetProcAddress(mfp, "MFTUnregisterLocalByCLSID");
    clear_t pClear = (clear_t)(void *)GetProcAddress(mfp, "MFClearLocalMFTs");
    enum_t pEnum = (enum_t)(void *)GetProcAddress(mfp, "MFTEnumEx");
    CHECK(pReg && pUnreg && pClear && pEnum);
    if (!pReg || !pUnreg || !pClear || !pEnum) return;

    const GUID cat = { 0x36363636, 0x1440, 0x4001, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
    enum { N = 128 };
    for (UINT32 i = 0; i < N; i++) {
        GUID id = { 0x77000000u + i, 0x1440, 0x4002, { 0x81, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
        CHECK(pReg(&id, &cat, L"h36_mft", MFT_ENUM_FLAG_SYNCMFT, 0, NULL, 0, NULL) == S_OK);
    }
    for (UINT32 i = 0; i < N; i += 2) {
        GUID id = { 0x77000000u + i, 0x1440, 0x4002, { 0x81, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
        CHECK(pUnreg(id) == S_OK);
    }
    GUID gone0 = { 0x77000000u, 0x1440, 0x4002, { 0x81, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
    CHECK(pUnreg(gone0) == (HRESULT)0x80070490);

    IMFActivate **acts = NULL;
    UINT32 cnt = 0;
    CHECK(pEnum(cat, MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_SYNCMFT, NULL, NULL, &acts, &cnt) == S_OK);
    CHECK(cnt == N / 2);
    if (acts) {
        for (UINT32 i = 0; i < cnt; i++) {
            GUID got = { 0 };
            CHECK(IMFActivate_GetGUID(acts[i], &MFT_TRANSFORM_CLSID_Attribute, &got) == S_OK);
            CHECK(got.Data1 == 0x77000000u + (i * 2u + 1u));
            IMFActivate_Release(acts[i]);
        }
        CoTaskMemFree(acts);
    }
    CHECK(pClear() == S_OK);
    GUID odd1 = { 0x77000001u, 0x1440, 0x4002, { 0x81, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
    CHECK(pUnreg(odd1) == (HRESULT)0x80070490);
}

/* ---- 2. mfengine.cpp (H36-CONT-12) ---- */
typedef struct {
    IMFMediaEngineNotify iface;
    LONG ref;
    LONG events;
} EngNotify;
static HRESULT WINAPI en_qi(IMFMediaEngineNotify *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaEngineNotify)) { *out = i; IMFMediaEngineNotify_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI en_addref(IMFMediaEngineNotify *i) { return InterlockedIncrement(&((EngNotify *)i)->ref); }
static ULONG WINAPI en_release(IMFMediaEngineNotify *i) { return InterlockedDecrement(&((EngNotify *)i)->ref); }
static HRESULT WINAPI en_ev(IMFMediaEngineNotify *i, DWORD ev, DWORD_PTR p1, DWORD p2)
{
    (void)ev; (void)p1; (void)p2;
    InterlockedIncrement(&((EngNotify *)i)->events);
    return S_OK;
}
static IMFMediaEngineNotifyVtbl en_vtbl = { en_qi, en_addref, en_release, en_ev };

static void test_mfengine(void)
{
    IMFMediaEngineClassFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL);
    if (hr != S_OK || !fac) return;
    EngNotify cb = { { &en_vtbl }, 1, 0 };
    IMFAttributes *attrs = NULL;
    CHECK(MFCreateAttributes(&attrs, 2) == S_OK && attrs);
    if (attrs) {
        CHECK(IMFAttributes_SetUnknown(attrs, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&cb.iface) == S_OK);
        IMFMediaEngine *eng = NULL;
        hr = IMFMediaEngineClassFactory_CreateInstance(fac, MF_MEDIA_ENGINE_AUDIOONLY, attrs, &eng);
        CHECK(hr == S_OK && eng != NULL);
        if (eng) {
            CHECK(IMFMediaEngine_SetVolume(eng, 0.5) == S_OK);
            CHECK(IMFMediaEngine_SetMuted(eng, TRUE) == S_OK);
            CHECK(IMFMediaEngine_SetMuted(eng, FALSE) == S_OK);
            CHECK(IMFMediaEngine_SetPlaybackRate(eng, 1.5) == S_OK);
            CHECK(IMFMediaEngine_SetDefaultPlaybackRate(eng, 1.25) == S_OK);
            CHECK(IMFMediaEngine_Play(eng) == S_OK);
            CHECK(IMFMediaEngine_Pause(eng) == S_OK);
            CHECK(IMFMediaEngine_SetCurrentTime(eng, 0.0) == S_OK);
            CHECK(IMFMediaEngine_SetSource(eng, NULL) == S_OK);
            CHECK(IMFMediaEngine_GetVolume(eng) == 0.5);
            CHECK(IMFMediaEngine_GetMuted(eng) == FALSE);
            CHECK(IMFMediaEngine_GetPlaybackRate(eng) == 1.5);
            CHECK(IMFMediaEngine_GetDefaultPlaybackRate(eng) == 1.25);
            CHECK(IMFMediaEngine_Shutdown(eng) == S_OK);
            IMFMediaEngine_Release(eng);
        }
        IMFAttributes_Release(attrs);
    }
    IMFMediaEngineClassFactory_Release(fac);
}

/* ---- 3. mfwriter.cpp (H36-CONT-12) ---- */
typedef struct {
    IMFSampleGrabberSinkCallback iface;
    LONG ref, samples;
} PcmGrabber;
static HRESULT WINAPI pg_qi(IMFSampleGrabberSinkCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFClockStateSink) || IsEqualGUID(iid, &IID_IMFSampleGrabberSinkCallback)) {
        *out = i; IMFSampleGrabberSinkCallback_AddRef(i); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pg_addref(IMFSampleGrabberSinkCallback *i) { return InterlockedIncrement(&((PcmGrabber *)i)->ref); }
static ULONG WINAPI pg_release(IMFSampleGrabberSinkCallback *i) { return InterlockedDecrement(&((PcmGrabber *)i)->ref); }
static HRESULT WINAPI pg_start(IMFSampleGrabberSinkCallback *i, MFTIME s, LONGLONG o) { (void)i; (void)s; (void)o; return S_OK; }
static HRESULT WINAPI pg_stop(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI pg_pause(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI pg_restart(IMFSampleGrabberSinkCallback *i, MFTIME s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI pg_rate(IMFSampleGrabberSinkCallback *i, MFTIME s, float r) { (void)i; (void)s; (void)r; return S_OK; }
static HRESULT WINAPI pg_setclock(IMFSampleGrabberSinkCallback *i, IMFPresentationClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI pg_sample(IMFSampleGrabberSinkCallback *i, REFGUID m, DWORD f, LONGLONG t, LONGLONG d, const BYTE *b, DWORD sz)
{
    (void)m; (void)f; (void)t; (void)d; (void)b; (void)sz;
    LONG n = InterlockedIncrement(&((PcmGrabber *)i)->samples);
    if (n <= 8) Sleep(2); /* force producer throttling onto throttle_cond */
    return S_OK;
}
static HRESULT WINAPI pg_shutdown(IMFSampleGrabberSinkCallback *i) { (void)i; return S_OK; }
static IMFSampleGrabberSinkCallbackVtbl pg_vtbl = { pg_qi, pg_addref, pg_release, pg_start, pg_stop, pg_pause, pg_restart, pg_rate, pg_setclock, pg_sample, pg_shutdown };

static IMFSample *make_pcm_sample(LONGLONG ts)
{
    IMFSample *s = NULL;
    IMFMediaBuffer *b = NULL;
    if (MFCreateSample(&s) != S_OK) return NULL;
    if (MFCreateMemoryBuffer(1764, &b) != S_OK) { IMFSample_Release(s); return NULL; }
    BYTE *p = NULL;
    if (IMFMediaBuffer_Lock(b, &p, NULL, NULL) == S_OK) {
        memset(p, 0x22, 1764);
        IMFMediaBuffer_Unlock(b);
    }
    IMFMediaBuffer_SetCurrentLength(b, 1764);
    IMFSample_AddBuffer(s, b);
    IMFSample_SetSampleTime(s, ts);
    IMFSample_SetSampleDuration(s, 100000);
    IMFMediaBuffer_Release(b);
    return s;
}

typedef struct {
    IMFSinkWriter *w;
    LONG written;
    LONG failed;
    int tid_idx;
} MfwProdArg;

static DWORD WINAPI mfw_producer(LPVOID arg)
{
    MfwProdArg *a = (MfwProdArg *)arg;
    for (int k = 0; k < 10; k++) {
        IMFSample *s = make_pcm_sample((LONGLONG)(a->tid_idx * 100 + k) * 100000);
        if (!s) { InterlockedIncrement(&a->failed); break; }
        HRESULT hr = IMFSinkWriter_WriteSample(a->w, 0, s);
        IMFSample_Release(s);
        if (hr == S_OK) InterlockedIncrement(&a->written);
        else { InterlockedIncrement(&a->failed); break; }
    }
    return 0;
}

static void test_mfwriter(void)
{
    PcmGrabber g = { { &pg_vtbl }, 1, 0 };
    IMFMediaType *pcm = NULL;
    CHECK(MFCreateMediaType(&pcm) == S_OK && pcm);
    if (!pcm) return;
    IMFMediaType_SetGUID(pcm, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(pcm, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(pcm, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);

    IMFActivate *act = NULL;
    IMFMediaSink *sink = NULL;
    IMFSinkWriter *w = NULL;
    CHECK(MFCreateSampleGrabberSinkActivate(pcm, &g.iface, &act) == S_OK && act);
    if (act) {
        IMFActivate_SetUINT32(act, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, TRUE);
        CHECK(IMFActivate_ActivateObject(act, &IID_IMFMediaSink, (void **)&sink) == S_OK && sink);
        if (sink) {
            CHECK(MFCreateSinkWriterFromMediaSink(sink, NULL, &w) == S_OK && w);
            if (w) {
                CHECK(IMFSinkWriter_SetInputMediaType(w, 0, pcm, NULL) == S_OK);
                CHECK(IMFSinkWriter_BeginWriting(w) == S_OK);
                /* 6 concurrent producers exceed THROTTLE on stream 0 simultaneously */
                MfwProdArg pa[6];
                HANDLE pth[6] = { 0 };
                for (int i = 0; i < 6; i++) {
                    pa[i].w = w; pa[i].written = 0; pa[i].failed = 0; pa[i].tid_idx = i;
                    pth[i] = CreateThread(NULL, 0, mfw_producer, &pa[i], 0, NULL);
                }
                Sleep(4);
                CHECK(IMFSinkWriter_Flush(w, 0) == S_OK);
                CHECK(WaitForMultipleObjects(6, pth, TRUE, 15000) == WAIT_OBJECT_0);
                LONG total_wr = 0;
                for (int i = 0; i < 6; i++) {
                    if (pth[i]) CloseHandle(pth[i]);
                    total_wr += pa[i].written;
                    CHECK(pa[i].failed == 0);
                }
                CHECK(total_wr == 60);
                for (int k = 60; k < 72; k++) {
                    IMFSample *s = make_pcm_sample((LONGLONG)k * 100000);
                    CHECK(s && IMFSinkWriter_WriteSample(w, 0, s) == S_OK);
                    if (s) IMFSample_Release(s);
                }
                CHECK(IMFSinkWriter_Finalize(w) == S_OK);
                CHECK(g.samples >= 12);
                IMFSinkWriter_Release(w);
            }
            IMFMediaSink_Shutdown(sink);
            IMFMediaSink_Release(sink);
        }
        IMFActivate_Release(act);
    }
    IMFMediaType_Release(pcm);
}

/* ---- 4. shell_ext.cpp (H35-SC-07, H36-CONT-11, H36-UNIFY-01) ---- */
typedef struct {
    HWND hwnd;
    LONG ok_count;
} LresThreadArg;

static DWORD WINAPI lres_worker(LPVOID arg)
{
    LresThreadArg *a = (LresThreadArg *)arg;
    HMODULE acc = LoadLibraryA("oleacc.dll");
    if (!acc) return 1;
    typedef HRESULT (WINAPI *csao_t)(HWND, LONG, REFIID, void **);
    typedef LRESULT (WINAPI *lfo_t)(REFIID, WPARAM, LPUNKNOWN);
    typedef HRESULT (WINAPI *ofl_t)(LRESULT, REFIID, WPARAM, void **);
    csao_t pCsao = (csao_t)(void *)GetProcAddress(acc, "CreateStdAccessibleObject");
    lfo_t pLfo = (lfo_t)(void *)GetProcAddress(acc, "LresultFromObject");
    ofl_t pOfl = (ofl_t)(void *)GetProcAddress(acc, "ObjectFromLresult");
    if (!pCsao || !pLfo || !pOfl) return 2;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 16; i++) {
        IUnknown *u1 = NULL, *u2 = NULL;
        if (pCsao(a->hwnd, (LONG)OBJID_CLIENT, &IID_IAccessible, (void **)&u1) == S_OK && u1) {
            LRESULT lr = pLfo(&IID_IAccessible, 0, u1);
            IUnknown_Release(u1);
            if (lr > 0 && pOfl(lr, &IID_IAccessible, 0, (void **)&u2) == S_OK && u2) {
                IUnknown_Release(u2);
                InterlockedIncrement(&a->ok_count);
            }
        }
    }
    CoUninitialize();
    return 0;
}

typedef struct {
    DWORD cbSize;
    DWORD dwFlags;
    int style;
    DWORD dwDuration;
} BP_ANIM_PARAMS_;

typedef struct {
    DWORD cbSize;
    ULONG fMask;
    HWND hwnd;
    LPCWSTR pszFile;
    LPCWSTR pszParameters;
    LPCWSTR pszCurrentDirectory;
    HANDLE hUserToken;
    void *lpProcessAttributes;
    void *lpThreadAttributes;
    BOOL bInheritHandles;
    DWORD dwCreationFlags;
    void *lpStartupInfo;
    void *lpProcessInformation;
} SHCPIW_;

static void test_shell_ext(void)
{
    /* H35-SC-07: AccSetRunningUtilityState / AccGetRunningUtilityState compaction */
    HMODULE acc = LoadLibraryA("oleacc.dll");
    CHECK(acc != NULL);
    if (acc) {
        typedef HRESULT (WINAPI *set_t)(HWND, DWORD, DWORD);
        typedef HRESULT (WINAPI *get_t)(HWND, DWORD, DWORD *);
        set_t pSet = (set_t)(void *)GetProcAddress(acc, "AccSetRunningUtilityState");
        get_t pGet = (get_t)(void *)GetProcAddress(acc, "AccGetRunningUtilityState");
        CHECK(pSet && pGet);
        if (pSet && pGet) {
            HWND wins[48];
            for (int i = 0; i < 48; i++) {
                wins[i] = CreateWindowExW(0, L"STATIC", L"acc", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
                CHECK(wins[i] != NULL);
                CHECK(pSet(wins[i], 0x3u, (DWORD)((i % 3) + 1)) == S_OK);
            }
            for (int i = 1; i < 48; i += 2) { DestroyWindow(wins[i]); wins[i] = NULL; }
            for (int i = 0; i < 48; i += 2) {
                DWORD st = 0;
                CHECK(pGet(wins[i], 0x3u, &st) == S_OK && st == (DWORD)((i % 3) + 1));
            }
            CHECK(pSet(wins[0], 0x3u, 0x2u) == S_OK);
            DWORD st0 = 0;
            CHECK(pGet(wins[0], 0x3u, &st0) == S_OK && st0 == 0x2u);
            for (int i = 0; i < 48; i += 2) DestroyWindow(wins[i]);
        }
    }

    /* H35-SC-07: BufferedPaint animation compaction */
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL);
    if (ux) {
        typedef HRESULT (WINAPI *init_t)(void);
        typedef HANDLE (WINAPI *begin_t)(HWND, HDC, const RECT *, int, const void *, const void *, HDC *, HDC *);
        typedef HRESULT (WINAPI *end_t)(HANDLE, BOOL);
        typedef HRESULT (WINAPI *stop_t)(HWND);
        init_t pInit = (init_t)(void *)GetProcAddress(ux, "BufferedPaintInit");
        init_t pUninit = (init_t)(void *)GetProcAddress(ux, "BufferedPaintUnInit");
        begin_t pBegin = (begin_t)(void *)GetProcAddress(ux, "BeginBufferedAnimation");
        end_t pEnd = (end_t)(void *)GetProcAddress(ux, "EndBufferedAnimation");
        stop_t pStop = (stop_t)(void *)GetProcAddress(ux, "BufferedPaintStopAllAnimations");
        CHECK(pInit && pUninit && pBegin && pEnd && pStop);
        if (pInit && pUninit && pBegin && pEnd && pStop) {
            CHECK(pInit() == S_OK);
            HWND w1 = CreateWindowExW(0, L"STATIC", L"bp1", 0, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
            HWND w2 = CreateWindowExW(0, L"STATIC", L"bp2", 0, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
            HDC mdc = CreateCompatibleDC(NULL);
            HBITMAP bmp = CreateCompatibleBitmap(mdc, 32, 32);
            HGDIOBJ old = SelectObject(mdc, bmp);
            RECT rc = { 0, 0, 16, 16 };
            BP_ANIM_PARAMS_ ap = { sizeof(ap), 0, 1 /* BPAS_LINEAR */, 5000 };
            HANDLE hs[8] = { 0 };
            for (int i = 0; i < 8; i++) {
                HDC fdc = NULL, tdc = NULL;
                hs[i] = pBegin(i < 6 ? w1 : w2, mdc, &rc, 0, NULL, &ap, &fdc, &tdc);
                CHECK(hs[i] != NULL);
            }
            for (int i = 0; i < 4; i++) CHECK(pEnd(hs[i], TRUE) == S_OK);
            DestroyWindow(w2);
            HDC fdc = NULL, tdc = NULL;
            HANDLE hmore = pBegin(w1, mdc, &rc, 0, NULL, &ap, &fdc, &tdc);
            CHECK(hmore != NULL);
            CHECK(pStop(w1) == S_OK);
            CHECK(pEnd(hs[4], FALSE) == S_OK);
            CHECK(pEnd(hs[5], FALSE) == S_OK);
            if (hmore) CHECK(pEnd(hmore, FALSE) == S_OK);
            SelectObject(mdc, old);
            DeleteObject(bmp);
            DeleteDC(mdc);
            DestroyWindow(w1);
            CHECK(pUninit() == S_OK);
        }
    }

    /* H36-CONT-11: concurrent LresultFromObject / ObjectFromLresult */
    HWND lw = CreateWindowExW(0, L"STATIC", L"lres", 0, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(lw != NULL);
    if (lw) {
        LresThreadArg arg = { lw, 0 };
        HANDLE th[4] = { 0 };
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, lres_worker, &arg, 0, NULL);
        WaitForMultipleObjects(4, th, TRUE, 15000);
        for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
        CHECK(arg.ok_count == 64);
        DestroyWindow(lw);
    }

    /* H36-UNIFY-01: SHCreateProcessAsUserW fault-safe & uncapped string probing */
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL);
    if (sh) {
        typedef BOOL (WINAPI *shcpau_t)(SHCPIW_ *);
        shcpau_t pSh = (shcpau_t)(void *)GetProcAddress(sh, "SHCreateProcessAsUserW");
        CHECK(pSh != NULL);
        if (pSh) {
            SHCPIW_ info;
            memset(&info, 0, sizeof(info));
            info.cbSize = sizeof(info);
            info.pszFile = (LPCWSTR)(ULONG_PTR)0x1000;
            SetLastError(0);
            CHECK(!pSh(&info) && GetLastError() == ERROR_INVALID_PARAMETER);

            memset(&info, 0, sizeof(info));
            info.cbSize = sizeof(info);
            SetLastError(0);
            CHECK(!pSh(&info) && GetLastError() == ERROR_INVALID_PARAMETER);

            /* >32768 WCHAR pszParameters: must NOT fail the old 32768 cap with ERROR_INVALID_PARAMETER */
            size_t big_n = 36000;
            WCHAR *big_params = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (big_n + 1) * sizeof(WCHAR));
            CHECK(big_params != NULL);
            if (big_params) {
                for (size_t i = 0; i < big_n; i++) big_params[i] = L'x';
                big_params[big_n] = 0;
                STARTUPINFOW si;
                PROCESS_INFORMATION pi;
                memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
                memset(&pi, 0, sizeof(pi));
                memset(&info, 0, sizeof(info));
                info.cbSize = sizeof(info);
                info.pszFile = L"Z:\\nonexistent_h36_p2_probe_only.exe";
                info.pszParameters = big_params;
                info.lpStartupInfo = &si;
                info.lpProcessInformation = &pi;
                SetLastError(0);
                BOOL r = pSh(&info);
                DWORD err = GetLastError();
                CHECK(!r && err != ERROR_INVALID_PARAMETER);
                HeapFree(GetProcessHeap(), 0, big_params);
            }
        }
    }
}

/* ---- 5. shobj.cpp (H36-SC-08, H36-CIO-07) ---- */
static void test_shobj(void)
{
    /* H36-SC-08: Boundary descriptor > 1 MiB (old BD_MAX_TOTAL = 1 << 20) */
    HANDLE bd = CreateBoundaryDescriptorW(L"h36_big_bd", 0);
    CHECK(bd != NULL);
    if (bd) {
        BYTE sid_mem[68];
        memset(sid_mem, 0, sizeof(sid_mem));
        sid_mem[0] = 1;  /* Revision */
        sid_mem[1] = 15; /* 15 subauthorities -> 8 + 60 = 68 bytes (+ 8 header = 76 bytes/entry) */
        sid_mem[7] = 5;  /* SECURITY_NT_AUTHORITY */
        BOOL all_ok = TRUE;
        for (DWORD i = 0; i < 15500; i++) {
            memcpy(sid_mem + 8, &i, sizeof(i));
            if (!AddSIDToBoundaryDescriptor(&bd, sid_mem)) { all_ok = FALSE; break; }
        }
        CHECK(all_ok);
        HANDLE ns = CreatePrivateNamespaceW(NULL, bd, L"h36big");
        CHECK(ns != NULL);
        if (ns) CHECK(ClosePrivateNamespace(ns, PRIVATE_NAMESPACE_FLAG_DESTROY));
        DeleteBoundaryDescriptor(bd);
    }

    /* H36-CIO-07: named shared object creation exercises hardened alive_open() */
    HANDLE m1 = CreateMutexW(NULL, FALSE, L"Local\\h36_p2_alive_mutex_1440");
    CHECK(m1 != NULL);
    HANDLE m2 = OpenMutexW(SYNCHRONIZE, FALSE, L"Local\\h36_p2_alive_mutex_1440");
    CHECK(m2 != NULL);
    if (m2) CloseHandle(m2);
    if (m1) CloseHandle(m1);
}

/* ---- 6. msi_ext.cpp (H36-CIO-05) ---- */
static void test_msi_export(void)
{
    HMODULE msi = LoadLibraryA("msi.dll");
    CHECK(msi != NULL);
    if (!msi) return;
    typedef UINT (WINAPI *open_t)(LPCWSTR, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *view_t)(DWORD, LPCWSTR, DWORD *);
    typedef UINT (WINAPI *exec_t)(DWORD, DWORD);
    typedef UINT (WINAPI *close_t)(DWORD);
    typedef DWORD (WINAPI *crec_t)(UINT);
    typedef UINT (WINAPI *setstr_t)(DWORD, UINT, LPCWSTR);
    typedef UINT (WINAPI *setstm_t)(DWORD, UINT, LPCWSTR);
    typedef UINT (WINAPI *exp_t)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR);
    open_t pOpen = (open_t)(void *)GetProcAddress(msi, "MsiOpenDatabaseW");
    view_t pView = (view_t)(void *)GetProcAddress(msi, "MsiDatabaseOpenViewW");
    exec_t pExec = (exec_t)(void *)GetProcAddress(msi, "MsiViewExecute");
    close_t pClose = (close_t)(void *)GetProcAddress(msi, "MsiCloseHandle");
    crec_t pCRec = (crec_t)(void *)GetProcAddress(msi, "MsiCreateRecord");
    setstr_t pSetStr = (setstr_t)(void *)GetProcAddress(msi, "MsiRecordSetStringW");
    setstm_t pSetStm = (setstm_t)(void *)GetProcAddress(msi, "MsiRecordSetStreamW");
    exp_t pExp = (exp_t)(void *)GetProcAddress(msi, "MsiDatabaseExportW");
    CHECK(pOpen && pView && pExec && pClose && pCRec && pSetStr && pSetStm && pExp);
    if (!pOpen || !pView || !pExec || !pClose || !pCRec || !pSetStr || !pSetStm || !pExp) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], dbp[MAX_PATH], srcp[MAX_PATH], outp[MAX_PATH], idtp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 64);
    swprintf(dir, MAX_PATH, L"%sh36_msi_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(dbp, MAX_PATH, L"%s\\t.msi", dir);
    swprintf(srcp, MAX_PATH, L"%s\\src.bin", dir);
    swprintf(idtp, MAX_PATH, L"%s\\Binary.idt", dir);
    swprintf(outp, MAX_PATH, L"%s\\Binary\\Pay.ibd", dir);

    HANDLE hf = CreateFileW(srcp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE buf[4096];
        for (int i = 0; i < (int)sizeof(buf); i++) buf[i] = (BYTE)(i ^ 0x5Au);
        DWORD wr = 0;
        CHECK(WriteFile(hf, buf, sizeof(buf), &wr, NULL) && wr == sizeof(buf));
        CloseHandle(hf);
    }

    DWORD hdb = 0, hv = 0;
    CHECK(pOpen(dbp, (LPCWSTR)(ULONG_PTR)4 /* MSIDBOPEN_CREATEDIRECT */, &hdb) == ERROR_SUCCESS && hdb);
    if (hdb) {
        CHECK(pView(hdb, L"CREATE TABLE `Binary` (`Name` CHAR(72) NOT NULL, `Data` OBJECT PRIMARY KEY `Name`)", &hv) == ERROR_SUCCESS);
        if (hv) { CHECK(pExec(hv, 0) == ERROR_SUCCESS); pClose(hv); hv = 0; }
        CHECK(pView(hdb, L"INSERT INTO `Binary` (`Name`, `Data`) VALUES (?, ?)", &hv) == ERROR_SUCCESS);
        if (hv) {
            DWORD rec = pCRec(2);
            CHECK(rec != 0);
            if (rec) {
                CHECK(pSetStr(rec, 1, L"Pay") == ERROR_SUCCESS);
                CHECK(pSetStm(rec, 2, srcp) == ERROR_SUCCESS);
                CHECK(pExec(hv, rec) == ERROR_SUCCESS);
                pClose(rec);
            }
            pClose(hv);
        }
        CHECK(pExp(hdb, L"Binary", dir, L"Binary.idt") == ERROR_SUCCESS);
        pClose(hdb);
    }
    HANDLE ho = CreateFileW(outp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ho != INVALID_HANDLE_VALUE);
    if (ho != INVALID_HANDLE_VALUE) {
        BYTE got[4096];
        DWORD rd = 0;
        CHECK(ReadFile(ho, got, sizeof(got), &rd, NULL) && rd == sizeof(got));
        CHECK(got[0] == 0x5Au && got[123] == (BYTE)(123 ^ 0x5Au) && got[4095] == (BYTE)(4095 ^ 0x5Au));
        CloseHandle(ho);
    }
    DeleteFileW(outp);
    DeleteFileW(idtp);
    DeleteFileW(srcp);
    DeleteFileW(dbp);
    WCHAR bindir[MAX_PATH];
    swprintf(bindir, MAX_PATH, L"%s\\Binary", dir);
    RemoveDirectoryW(bindir);
    RemoveDirectoryW(dir);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(MFStartup(MF_VERSION, 0) == S_OK);
    test_mftransform();
    test_mfengine();
    test_mfwriter();
    test_shell_ext();
    test_shobj();
    test_msi_export();
    MFShutdown();
    CoUninitialize();
    if (fails) { printf("TEST_H36_P2_MF_SHELL_IO_1440 FAIL (%d)\n", fails); return 1; }
    printf("TEST_H36_P2_MF_SHELL_IO_1440 OK\n");
    return 0;
}
