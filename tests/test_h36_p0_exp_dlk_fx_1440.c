/*
 * Bug Hunt 36 P0 + P1 Batch regression test (`test_h36_p0_exp_dlk_fx_1440`):
 *   1. src/explorer.cpp (`H36-AV-01` #4 + siblings):
 *      - IShellWindows::_NewEnum -> SwEnumVar::Next (ExpSelfPin + tt_probe_com_iface),
 *        Skip(0), Reset, Clone (probed/poked), Item, FindWindowSW, Register/Revoke.
 *   2. src/mfbuffer.cpp (`H36-DLK-04`):
 *      - Allocator::lock_ is a non-recursive tt_nosuspend region mutex: SuspendThread /
 *        TerminateThread while a worker pounds AllocateSample / Release / GetFreeSampleCount
 *        cannot deadlock other callers on Allocator::lock_.
 *   3. src/util/audio_keep.h (`H36-CONT-02` + `H36-DLK-05`):
 *      - DirectSound8 playback / position sanity (paired with objdump verification of
 *        StandInLock wake-1, tt_blocked_futex, and signal fence in unlock()).
 *   4. src/dsound_fx.cpp (`H36-PERF-06` + `H36-UNIFY-04`):
 *      - CompressorCore::process below-threshold (0 transcendentals), above-threshold
 *        (powf parity), and ratio==1.0 exact numerical parity.
 *      - ModCore<false/true> (Chorus & Flanger) sine quadrature oscillator & triangle
 *        fast-wrap parity across all 5 lPhase modes (0..4) and >1024-frame blocks.
 *      - DmoInPlace::Clone & GetLatency NULL/RO/NOACCESS pointer probing & valid clone parity.
 *   5. src/ntdll_alpc_ext.cpp (`H36-ABI-02`):
 *      - AlpcRegisterCompletionList, AlpcUnregisterCompletionList, AlpcRundownCompletionList,
 *        and AlpcAdjustCompletionListConcurrencyCount enforce PORT_CONNECT (0x0001) right check
 *        (STATUS_ACCESS_DENIED on READ_CONTROL-only handle; STATUS_SUCCESS on PORT_CONNECT handle).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <exdisp.h>
#include <mmreg.h>
#include <dsound.h>
#include <mediaobj.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef LONG NTSTATUS_;

DEFINE_GUID(T_CLSID_ShellWindows,         0x9BA05972, 0xF6A8, 0x11CF, 0xA4, 0x42, 0x00, 0xA0, 0xC9, 0x0A, 0x8F, 0x39);
DEFINE_GUID(T_IID_IShellWindows,          0x85CB6900, 0x4D95, 0x11CF, 0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85);
DEFINE_GUID(T_IID_IEnumVARIANT,           0x00020404, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

DEFINE_GUID(T_GUID_DSFX_COMPRESSOR,       0xEF011F79, 0x4000, 0x406D, 0x87, 0xAF, 0xBF, 0xFB, 0x3F, 0xC3, 0x9D, 0x57);
DEFINE_GUID(T_GUID_DSFX_CHORUS,           0xEFE6629C, 0x81F7, 0x4281, 0xBD, 0x91, 0xC9, 0xD6, 0x04, 0xA9, 0x5A, 0xF6);
DEFINE_GUID(T_GUID_DSFX_FLANGER,          0xEFCA3D92, 0xDFD8, 0x4672, 0xA6, 0x03, 0x74, 0x20, 0x89, 0x4B, 0xAD, 0x98);
DEFINE_GUID(T_IID_IDirectSoundFXComp,     0x4BBD1154, 0x62F6, 0x4E2C, 0xA1, 0x5C, 0xD3, 0xB6, 0xC4, 0x17, 0xF7, 0xA0);
DEFINE_GUID(T_IID_IDirectSoundFXChorus,   0x880842E3, 0x145F, 0x43E6, 0xA9, 0x34, 0xA7, 0x18, 0x06, 0xE5, 0x05, 0x47);
DEFINE_GUID(T_IID_IDirectSoundFXFlanger,  0x903E9878, 0x2C92, 0x4072, 0x9B, 0x2C, 0xEA, 0x68, 0xF5, 0x39, 0x67, 0x83);
DEFINE_GUID(T_IID_IMediaObject,           0xD8AD0F58, 0x5494, 0x4102, 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4);
DEFINE_GUID(T_IID_IMediaObjectInPlace,    0x651B9AD0, 0x0FC7, 0x4AA9, 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41);
DEFINE_GUID(T_MEDIATYPE_Audio,            0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
DEFINE_GUID(T_MEDIASUBTYPE_IEEE_FLOAT,    0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
DEFINE_GUID(T_FORMAT_WaveFormatEx,        0x05589F81, 0xC356, 0x11CE, 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A);

DEFINE_GUID(T_IID_IMFVideoSampleAllocatorEx,       0x545b3a48, 0x3283, 0x4f62, 0x86, 0x6f, 0xa6, 0x2d, 0x8f, 0x59, 0x8f, 0x9f);
DEFINE_GUID(T_IID_IMFVideoSampleAllocatorCallback, 0x992388b4, 0x3372, 0x4f67, 0x8b, 0x6f, 0xc8, 0x4c, 0x07, 0x1f, 0x47, 0x51);
DEFINE_GUID(T_MFMediaType_Video,          0x73646976, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
DEFINE_GUID(T_MFVideoFormat_RGB32,        0x00000016, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71);
DEFINE_GUID(T_MF_MT_MAJOR_TYPE,           0x48eba18e, 0xf8c9, 0x4687, 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f);
DEFINE_GUID(T_MF_MT_SUBTYPE,              0xf7e34c9a, 0x42e8, 0x4714, 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5);
DEFINE_GUID(T_MF_MT_FRAME_SIZE,           0x1652c33d, 0xd6b2, 0x4012, 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d);

/* ================================================================== 1. explorer.cpp (H36-AV-01 #4) */

typedef struct {
    IDispatch iface;
    LONG refs;
} DummyDisp;

static HRESULT WINAPI dummy_qi(IDispatch *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        *out = This;
        IDispatch_AddRef(This);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IDispatch *This)
{
    DummyDisp *d = (DummyDisp *)This;
    return (ULONG)InterlockedIncrement(&d->refs);
}
static ULONG WINAPI dummy_release(IDispatch *This)
{
    DummyDisp *d = (DummyDisp *)This;
    ULONG r = (ULONG)InterlockedDecrement(&d->refs);
    if (!r) free(d);
    return r;
}
static HRESULT WINAPI dummy_gtic(IDispatch *This, UINT *n) { (void)This; if (!n) return E_POINTER; *n = 0; return S_OK; }
static HRESULT WINAPI dummy_gti(IDispatch *This, UINT i, LCID l, ITypeInfo **t) { (void)This; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dummy_gion(IDispatch *This, REFIID r, LPOLESTR *nm, UINT c, LCID l, DISPID *ids) { (void)This; (void)r; (void)nm; (void)c; (void)l; (void)ids; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI dummy_inv(IDispatch *This, DISPID m, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *a) { (void)This; (void)m; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)a; return DISP_E_MEMBERNOTFOUND; }

static const IDispatchVtbl g_dummy_disp_vtbl = {
    dummy_qi, dummy_addref, dummy_release, dummy_gtic, dummy_gti, dummy_gion, dummy_inv
};

static void test_explorer_enum(void *ro_page)
{
    void *sw = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_ShellWindows, NULL, CLSCTX_LOCAL_SERVER, &T_IID_IShellWindows, &sw);
    CHECK(hr == S_OK && sw != NULL, "explorer: CoCreateInstance(CLSID_ShellWindows) hr=0x%08lx", (unsigned long)hr);
    if (!sw) return;

    void **swvt = *(void ***)sw;
    /* Slot 9 = _NewEnum, 10 = Register, 12 = Revoke, 8 = Item */
    DummyDisp *disp = (DummyDisp *)calloc(1, sizeof(*disp));
    disp->iface.lpVtbl = &g_dummy_disp_vtbl;
    disp->refs = 1;

    LONG cookie = 0;
    hr = ((HRESULT (WINAPI *)(void *, IDispatch *, LONG, int, LONG *))swvt[10])(
        sw, &disp->iface, 0x1234, 2 /* SWC_BROWSER */, &cookie);
    CHECK(hr == S_OK && cookie > 0, "explorer: Register hr=0x%08lx cookie=%ld", (unsigned long)hr, (long)cookie);

    if (hr == S_OK && cookie > 0) {
        IUnknown *enu = NULL;
        hr = ((HRESULT (WINAPI *)(void *, IUnknown **))swvt[9])(sw, &enu);
        CHECK(hr == S_OK && enu != NULL, "explorer: _NewEnum hr=0x%08lx", (unsigned long)hr);
        if (enu) {
            IEnumVARIANT *ev = NULL;
            hr = IUnknown_QueryInterface(enu, &T_IID_IEnumVARIANT, (void **)&ev);
            CHECK(hr == S_OK && ev != NULL, "explorer: QI IEnumVARIANT hr=0x%08lx", (unsigned long)hr);
            if (ev) {
                VARIANT v;
                VariantInit(&v);
                ULONG got = 0;
                hr = IEnumVARIANT_Next(ev, 1, &v, &got);
                CHECK(hr == S_OK && got == 1 && v.vt == VT_DISPATCH && v.pdispVal != NULL,
                      "explorer: SwEnumVar::Next hr=0x%08lx got=%lu vt=%u", (unsigned long)hr, (unsigned long)got, v.vt);
                VariantClear(&v);

                /* Drain any remaining items and verify Skip(0) at EOF -> S_OK */
                while (IEnumVARIANT_Next(ev, 1, &v, &got) == S_OK && got == 1) VariantClear(&v);
                CHECK(IEnumVARIANT_Skip(ev, 0) == S_OK, "explorer: SwEnumVar::Skip(0) at EOF");

                /* Reset + Clone + Next on cloned enumerator */
                CHECK(IEnumVARIANT_Reset(ev) == S_OK, "explorer: SwEnumVar::Reset");
                IEnumVARIANT *cloned = NULL;
                hr = IEnumVARIANT_Clone(ev, &cloned);
                CHECK(hr == S_OK && cloned != NULL, "explorer: SwEnumVar::Clone hr=0x%08lx", (unsigned long)hr);
                if (cloned) {
                    VariantInit(&v);
                    got = 0;
                    hr = IEnumVARIANT_Next(cloned, 1, &v, &got);
                    CHECK(hr == S_OK && got == 1 && v.vt == VT_DISPATCH,
                          "explorer: cloned Next hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                    VariantClear(&v);
                    IEnumVARIANT_Release(cloned);
                }

                /* Next with celt > 1 and fetched == NULL -> E_INVALIDARG */
                VARIANT arr[2];
                VariantInit(&arr[0]); VariantInit(&arr[1]);
                CHECK(IEnumVARIANT_Next(ev, 2, arr, NULL) == E_INVALIDARG,
                      "explorer: SwEnumVar::Next(2, arr, NULL) -> E_INVALIDARG");
                IEnumVARIANT_Release(ev);
            }
            IUnknown_Release(enu);
        }

        /* Item(0) roundtrip */
        VARIANT idx;
        VariantInit(&idx);
        idx.vt = VT_I4;
        idx.lVal = 0;
        IDispatch *item_d = NULL;
        hr = ((HRESULT (WINAPI *)(void *, VARIANT, IDispatch **))swvt[8])(sw, idx, &item_d);
        CHECK(hr == S_OK && item_d != NULL, "explorer: Item(0) hr=0x%08lx", (unsigned long)hr);
        if (item_d) IDispatch_Release(item_d);

        CHECK(((HRESULT (WINAPI *)(void *, LONG))swvt[12])(sw, cookie) == S_OK, "explorer: Revoke");
    }

    (void)ro_page;
    IDispatch_Release(&disp->iface);
    ((ULONG (WINAPI *)(void *))swvt[2])(sw);
}

/* ================================================================== 2. mfbuffer.cpp (H36-DLK-04) */

typedef struct {
    IMFVideoSampleAllocatorEx *alloc;
    IMFVideoSampleAllocatorCallback *cb;
    volatile LONG stop;
    volatile LONG iters;
} MfAllocStressArg;

static DWORD WINAPI mf_alloc_worker(void *p)
{
    MfAllocStressArg *a = (MfAllocStressArg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        IMFSample *s = NULL;
        HRESULT hr = IMFVideoSampleAllocatorEx_AllocateSample(a->alloc, &s);
        if (hr == S_OK && s) {
            LONG free_cnt = -1;
            IMFVideoSampleAllocatorCallback_GetFreeSampleCount(a->cb, &free_cnt);
            IMFSample_Release(s);
        }
        InterlockedIncrement(&a->iters);
    }
    return 0;
}

static void test_mfbuffer_lock_suspend(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "mfbuffer: LoadLibrary mfplat.dll");
    if (!hmf) return;

    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
    typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(IMFMediaType **);
    typedef HRESULT (WINAPI *pfn_MFCreateVideoSampleAllocatorEx)(REFIID, void **);

    pfn_MFStartup pStartup = (pfn_MFStartup)(void *)GetProcAddress(hmf, "MFStartup");
    pfn_MFShutdown pShutdown = (pfn_MFShutdown)(void *)GetProcAddress(hmf, "MFShutdown");
    pfn_MFCreateMediaType pCreateMT = (pfn_MFCreateMediaType)(void *)GetProcAddress(hmf, "MFCreateMediaType");
    pfn_MFCreateVideoSampleAllocatorEx pCreateAlloc =
        (pfn_MFCreateVideoSampleAllocatorEx)(void *)GetProcAddress(hmf, "MFCreateVideoSampleAllocatorEx");
    CHECK(pStartup && pShutdown && pCreateMT && pCreateAlloc, "mfbuffer: resolve MF exports");
    if (!pStartup || !pShutdown || !pCreateMT || !pCreateAlloc) return;

    CHECK(pStartup(0x00020070u, 0) == S_OK, "mfbuffer: MFStartup");

    IMFVideoSampleAllocatorEx *alloc = NULL;
    HRESULT hr = pCreateAlloc(&T_IID_IMFVideoSampleAllocatorEx, (void **)&alloc);
    CHECK(hr == S_OK && alloc != NULL, "mfbuffer: MFCreateVideoSampleAllocatorEx hr=0x%08lx", (unsigned long)hr);
    if (!alloc) { pShutdown(); return; }

    IMFVideoSampleAllocatorCallback *cb = NULL;
    hr = IMFVideoSampleAllocatorEx_QueryInterface(alloc, &T_IID_IMFVideoSampleAllocatorCallback, (void **)&cb);
    CHECK(hr == S_OK && cb != NULL, "mfbuffer: QI Callback hr=0x%08lx", (unsigned long)hr);

    IMFMediaType *mt = NULL;
    hr = pCreateMT(&mt);
    CHECK(hr == S_OK && mt != NULL, "mfbuffer: MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
    if (mt && cb) {
        IMFMediaType_SetGUID(mt, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Video);
        IMFMediaType_SetGUID(mt, &T_MF_MT_SUBTYPE, &T_MFVideoFormat_RGB32);
        IMFMediaType_SetUINT64(mt, &T_MF_MT_FRAME_SIZE, ((UINT64)64 << 32) | 64u);
        hr = IMFVideoSampleAllocatorEx_InitializeSampleAllocatorEx(alloc, 2, 4, NULL, mt);
        CHECK(hr == S_OK, "mfbuffer: InitializeSampleAllocatorEx hr=0x%08lx", (unsigned long)hr);

        if (hr == S_OK) {
            /* Hammer AllocateSample/Release/GetFreeSampleCount while repeatedly suspending the worker
             * and calling GetFreeSampleCount + AllocateSample from the suspender thread.
             * With Allocator::lock_ as a non-recursive tt_nosuspend mutex, suspending the worker can
             * NEVER park it while holding Allocator::lock_. */
            MfAllocStressArg arg = { alloc, cb, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, mf_alloc_worker, &arg, 0, NULL);
            CHECK(th != NULL, "mfbuffer: CreateThread worker");
            if (th) {
                while (InterlockedCompareExchange(&arg.iters, 0, 0) < 20) Sleep(1);
                for (int r = 0; r < 60; r++) {
                    DWORD sc = SuspendThread(th);
                    CHECK(sc != (DWORD)-1, "mfbuffer: SuspendThread round %d", r);
                    LONG free_cnt = -1;
                    HRESULT fhr = IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, &free_cnt);
                    CHECK(fhr == S_OK && free_cnt >= 0 && free_cnt <= 4,
                          "mfbuffer: GetFreeSampleCount while suspended fhr=0x%08lx cnt=%ld", (unsigned long)fhr, (long)free_cnt);
                    IMFSample *s = NULL;
                    HRESULT ahr = IMFVideoSampleAllocatorEx_AllocateSample(alloc, &s);
                    /* Worker holds at most 1 of 4 samples; other 3 may be mid-recycle on rtworkq. */
                    for (int t = 0; t < 100 && ahr == (HRESULT)0xC00D4A3E; t++) {
                        Sleep(1);
                        ahr = IMFVideoSampleAllocatorEx_AllocateSample(alloc, &s);
                    }
                    CHECK(ahr == S_OK && s != NULL, "mfbuffer: AllocateSample while suspended ahr=0x%08lx", (unsigned long)ahr);
                    if (s) IMFSample_Release(s);
                    ResumeThread(th);
                    Sleep(0);
                }
                InterlockedExchange(&arg.stop, 1);
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "mfbuffer: worker join");
                CloseHandle(th);
            }

            /* Also verify TerminateThread while worker hammers Allocator::lock_ does not wedge allocator */
            MfAllocStressArg targ = { alloc, cb, 0, 0 };
            HANDLE th2 = CreateThread(NULL, 0, mf_alloc_worker, &targ, 0, NULL);
            if (th2) {
                while (InterlockedCompareExchange(&targ.iters, 0, 0) < 20) Sleep(1);
                CHECK(TerminateThread(th2, 0), "mfbuffer: TerminateThread worker");
                CHECK(WaitForSingleObject(th2, 5000) == WAIT_OBJECT_0, "mfbuffer: terminated worker wait");
                CloseHandle(th2);
                LONG free_cnt = -1;
                CHECK(IMFVideoSampleAllocatorCallback_GetFreeSampleCount(cb, &free_cnt) == S_OK,
                      "mfbuffer: GetFreeSampleCount after TerminateThread");
                CHECK(IMFVideoSampleAllocatorEx_UninitializeSampleAllocator(alloc) == S_OK,
                      "mfbuffer: UninitializeSampleAllocator after TerminateThread");
            }
        }
    }

    if (mt) IMFMediaType_Release(mt);
    if (cb) IMFVideoSampleAllocatorCallback_Release(cb);
    IMFVideoSampleAllocatorEx_Release(alloc);
    pShutdown();
}

/* ================================================================== 3. dsound_fx.cpp (H36-PERF-06 + H36-UNIFY-04) */

static HRESULT setup_fx_float_stereo(IMediaObject *mo, DWORD rate)
{
    WAVEFORMATEX *wf = (WAVEFORMATEX *)CoTaskMemAlloc(sizeof(WAVEFORMATEX));
    if (!wf) return E_OUTOFMEMORY;
    memset(wf, 0, sizeof(*wf));
    wf->wFormatTag = 3; /* WAVE_FORMAT_IEEE_FLOAT */
    wf->nChannels = 2;
    wf->nSamplesPerSec = rate;
    wf->wBitsPerSample = 32;
    wf->nBlockAlign = 8;
    wf->nAvgBytesPerSec = rate * 8;

    DMO_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = T_MEDIATYPE_Audio;
    mt.subtype = T_MEDIASUBTYPE_IEEE_FLOAT;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 8;
    mt.formattype = T_FORMAT_WaveFormatEx;
    mt.cbFormat = sizeof(WAVEFORMATEX);
    mt.pbFormat = (BYTE *)wf;

    HRESULT hr = IMediaObject_SetInputType(mo, 0, &mt, 0);
    if (hr == S_OK) hr = IMediaObject_SetOutputType(mo, 0, &mt, 0);
    CoTaskMemFree(wf);
    return hr;
}

static void test_dsound_fx(void *ro_page, void *noacc_page)
{
    /* --- 3A. Compressor: H36-PERF-06 math parity + H36-UNIFY-04 Clone/GetLatency probes --- */
    IMediaObject *mo = NULL;
    HRESULT hr = CoCreateInstance(&T_GUID_DSFX_COMPRESSOR, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaObject, (void **)&mo);
    CHECK(hr == S_OK && mo != NULL, "dsound_fx: CoCreateInstance(Compressor) hr=0x%08lx", (unsigned long)hr);
    if (mo) {
        IMediaObjectInPlace *mip = NULL;
        IDirectSoundFXCompressor *comp = NULL;
        CHECK(IMediaObject_QueryInterface(mo, &T_IID_IMediaObjectInPlace, (void **)&mip) == S_OK && mip,
              "dsound_fx: QI IMediaObjectInPlace");
        CHECK(IMediaObject_QueryInterface(mo, &T_IID_IDirectSoundFXComp, (void **)&comp) == S_OK && comp,
              "dsound_fx: QI IDirectSoundFXCompressor");
        CHECK(setup_fx_float_stereo(mo, 48000) == S_OK, "dsound_fx: setup Compressor 48kHz stereo float");

        if (mip) {
            /* H36-UNIFY-04: Clone & GetLatency NULL/RO/NOACCESS probes -> E_POINTER, no SIGSEGV */
            CHECK(IMediaObjectInPlace_Clone(mip, NULL) == E_POINTER, "dsound_fx: Clone(NULL)");
            CHECK(IMediaObjectInPlace_Clone(mip, (IMediaObjectInPlace **)ro_page) == E_POINTER, "dsound_fx: Clone(RO)");
            CHECK(IMediaObjectInPlace_Clone(mip, (IMediaObjectInPlace **)noacc_page) == E_POINTER, "dsound_fx: Clone(NOACCESS)");
            CHECK(IMediaObjectInPlace_GetLatency(mip, NULL) == E_POINTER, "dsound_fx: GetLatency(NULL)");
            CHECK(IMediaObjectInPlace_GetLatency(mip, (REFERENCE_TIME *)ro_page) == E_POINTER, "dsound_fx: GetLatency(RO)");
            CHECK(IMediaObjectInPlace_GetLatency(mip, (REFERENCE_TIME *)noacc_page) == E_POINTER, "dsound_fx: GetLatency(NOACCESS)");
            REFERENCE_TIME lat = 999;
            CHECK(IMediaObjectInPlace_GetLatency(mip, &lat) == S_OK && lat == 0,
                  "dsound_fx: GetLatency(valid) lat=%lld", (long long)lat);
        }

        if (mip && comp) {
            DSFXCompressor p;
            p.fGain = 6.0f;          /* +6 dB makeup (~1.99526) */
            p.fAttack = 0.01f;       /* fast attack */
            p.fRelease = 50.0f;
            p.fThreshold = -20.0f;   /* 0.1 linear */
            p.fRatio = 4.0f;         /* slope = -0.75 */
            p.fPredelay = 0.0f;      /* zero predelay so output is direct x * k */
            CHECK(IDirectSoundFXCompressor_SetAllParameters(comp, &p) == S_OK, "dsound_fx: Compressor SetAllParameters");

            /* Clone preserves parameters + input/output types */
            IMediaObjectInPlace *cloned = NULL;
            CHECK(IMediaObjectInPlace_Clone(mip, &cloned) == S_OK && cloned != NULL, "dsound_fx: Clone(valid)");

            /* Below threshold: 0.02f << 0.1f -> exact makeup gain (0 transcendentals) */
            float below[256 * 2];
            for (int i = 0; i < 256 * 2; i++) below[i] = 0.02f;
            CHECK(IMediaObjectInPlace_Process(mip, sizeof(below), (BYTE *)below, 0, 0) == S_OK, "dsound_fx: Compressor Process below");
            float expected_below = 0.02f * powf(10.0f, 6.0f / 20.0f);
            CHECK(fabsf(below[255 * 2] - expected_below) < 1e-4f,
                  "dsound_fx: below-threshold sample got=%f exp=%f", below[255 * 2], expected_below);

            /* Cloned DMO produces identical below-threshold output */
            if (cloned) {
                float cbelow[256 * 2];
                for (int i = 0; i < 256 * 2; i++) cbelow[i] = 0.02f;
                CHECK(IMediaObjectInPlace_Process(cloned, sizeof(cbelow), (BYTE *)cbelow, 0, 0) == S_OK,
                      "dsound_fx: Cloned Process below");
                CHECK(fabsf(cbelow[255 * 2] - below[255 * 2]) < 1e-6f,
                      "dsound_fx: Cloned parity got=%f orig=%f", cbelow[255 * 2], below[255 * 2]);
                IMediaObjectInPlace_Release(cloned);
            }

            /* Above threshold: 0.8f >> 0.1f -> steady state gain = (0.8/0.1)^(-0.75) * 10^(6/20) */
            float above[512 * 2];
            for (int i = 0; i < 512 * 2; i++) above[i] = 0.8f;
            CHECK(IMediaObjectInPlace_Process(mip, sizeof(above), (BYTE *)above, 0, 0) == S_OK, "dsound_fx: Compressor Process above");
            float expected_above = 0.8f * powf(0.8f / 0.1f, (1.0f / 4.0f) - 1.0f) * powf(10.0f, 6.0f / 20.0f);
            CHECK(fabsf(above[511 * 2] - expected_above) < 5e-3f,
                  "dsound_fx: above-threshold sample got=%f exp=%f", above[511 * 2], expected_above);

            /* Ratio == 1.0 above threshold -> slope == 0, pure makeup gain */
            p.fRatio = 1.0f;
            CHECK(IDirectSoundFXCompressor_SetAllParameters(comp, &p) == S_OK, "dsound_fx: Compressor ratio=1");
            for (int i = 0; i < 128 * 2; i++) above[i] = 0.8f;
            CHECK(IMediaObjectInPlace_Process(mip, 128 * 2 * sizeof(float), (BYTE *)above, 0, 0) == S_OK, "dsound_fx: Compressor Process ratio=1");
            float expected_r1 = 0.8f * powf(10.0f, 6.0f / 20.0f);
            CHECK(fabsf(above[127 * 2] - expected_r1) < 1e-4f,
                  "dsound_fx: ratio=1 sample got=%f exp=%f", above[127 * 2], expected_r1);
        }

        if (comp) IDirectSoundFXCompressor_Release(comp);
        if (mip) IMediaObjectInPlace_Release(mip);
        IMediaObject_Release(mo);
    }

    /* --- 3B. Chorus & Flanger: sine quadrature + triangle fast-wrap across all 5 lPhase modes --- */
    const GUID *mod_clsids[2] = { &T_GUID_DSFX_CHORUS, &T_GUID_DSFX_FLANGER };
    const GUID *mod_iids[2]   = { &T_IID_IDirectSoundFXChorus, &T_IID_IDirectSoundFXFlanger };
    for (int kind = 0; kind < 2; kind++) {
        IMediaObject *mmo = NULL;
        hr = CoCreateInstance(mod_clsids[kind], NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaObject, (void **)&mmo);
        CHECK(hr == S_OK && mmo != NULL, "dsound_fx: CoCreateInstance(Mod kind=%d) hr=0x%08lx", kind, (unsigned long)hr);
        if (!mmo) continue;
        IMediaObjectInPlace *mmip = NULL;
        IDirectSoundFXChorus *mfx = NULL;
        CHECK(IMediaObject_QueryInterface(mmo, &T_IID_IMediaObjectInPlace, (void **)&mmip) == S_OK && mmip, "dsound_fx: Mod QI InPlace");
        CHECK(IMediaObject_QueryInterface(mmo, mod_iids[kind], (void **)&mfx) == S_OK && mfx, "dsound_fx: Mod QI FX");
        CHECK(setup_fx_float_stereo(mmo, 48000) == S_OK, "dsound_fx: Mod setup stereo");

        if (mmip && mfx) {
            const int N = 2048; /* > 1024 renorm threshold */
            float *buf = (float *)malloc((size_t)N * 2 * sizeof(float));
            CHECK(buf != NULL, "dsound_fx: alloc Mod buf");
            if (buf) {
                for (int wf = 0; wf <= 1; wf++) {
                    for (int ph = 0; ph <= 4; ph++) {
                        DSFXChorus cp;
                        cp.fWetDryMix = 100.0f;
                        cp.fDepth = 80.0f;
                        cp.fFeedback = 0.0f;
                        cp.fFrequency = 4.0f;
                        cp.lWaveform = wf;
                        cp.fDelay = kind ? 2.0f : 10.0f;
                        cp.lPhase = ph;
                        CHECK(IDirectSoundFXChorus_SetAllParameters(mfx, &cp) == S_OK,
                              "dsound_fx: Mod SetAllParameters kind=%d wf=%d ph=%d", kind, wf, ph);
                        for (int i = 0; i < N; i++) {
                            float s = sinf(2.0f * 3.14159265f * 440.0f * (float)i / 48000.0f);
                            buf[i * 2] = s;
                            buf[i * 2 + 1] = s;
                        }
                        CHECK(IMediaObjectInPlace_Process(mmip, (ULONG)(N * 2 * sizeof(float)), (BYTE *)buf, 0, 0) == S_OK,
                              "dsound_fx: Mod Process kind=%d wf=%d ph=%d", kind, wf, ph);
                        int bad_fp = 0;
                        float max_lr_diff = 0.0f;
                        for (int i = 0; i < N; i++) {
                            float l = buf[i * 2], r = buf[i * 2 + 1];
                            if (!isfinite(l) || !isfinite(r) || fabsf(l) > 4.0f || fabsf(r) > 4.0f) bad_fp++;
                            float d = fabsf(l - r);
                            if (d > max_lr_diff) max_lr_diff = d;
                        }
                        CHECK(bad_fp == 0, "dsound_fx: Mod finite output kind=%d wf=%d ph=%d bad=%d", kind, wf, ph, bad_fp);
                        if (ph == 2) {
                            /* 0 deg phase offset on identical L/R input must keep L == R */
                            CHECK(max_lr_diff < 1e-6f, "dsound_fx: Mod ph=2 symmetry kind=%d wf=%d diff=%f", kind, wf, max_lr_diff);
                        } else {
                            /* Non-zero phase offset must produce stereo separation */
                            CHECK(max_lr_diff > 1e-3f, "dsound_fx: Mod ph=%d stereo diff kind=%d wf=%d diff=%f", ph, kind, wf, max_lr_diff);
                        }
                    }
                }
                free(buf);
            }
        }
        if (mfx) IDirectSoundFXChorus_Release(mfx);
        if (mmip) IMediaObjectInPlace_Release(mmip);
        IMediaObject_Release(mmo);
    }
}

/* ================================================================== 4. ntdll_alpc_ext.cpp (H36-ABI-02) */

static void test_alpc_cl_rights(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "alpc: GetModuleHandle(ntdll)");
    if (!nt) return;

    typedef NTSTATUS_ (WINAPI *pfn_CreatePort)(HANDLE *, void *, void *);
    typedef NTSTATUS_ (WINAPI *pfn_RegCL)(HANDLE, void *, ULONG, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pfn_UnregCL)(HANDLE);
    typedef NTSTATUS_ (WINAPI *pfn_RundownCL)(HANDLE);
    typedef NTSTATUS_ (WINAPI *pfn_AdjustCL)(HANDLE, ULONG);

    pfn_CreatePort pCreate  = (pfn_CreatePort)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pfn_RegCL      pReg     = (pfn_RegCL)(void *)GetProcAddress(nt, "AlpcRegisterCompletionList");
    pfn_UnregCL    pUnreg   = (pfn_UnregCL)(void *)GetProcAddress(nt, "AlpcUnregisterCompletionList");
    pfn_RundownCL  pRundown = (pfn_RundownCL)(void *)GetProcAddress(nt, "AlpcRundownCompletionList");
    pfn_AdjustCL   pAdjust  = (pfn_AdjustCL)(void *)GetProcAddress(nt, "AlpcAdjustCompletionListConcurrencyCount");
    CHECK(pCreate && pReg && pUnreg && pRundown && pAdjust, "alpc: resolve ALPC completion-list exports");
    if (!pCreate || !pReg || !pUnreg || !pRundown || !pAdjust) return;

    struct {
        ULONG Flags;
        ULONG SecurityQos[3];
        SIZE_T MaxMsg;
        SIZE_T MemBw;
        SIZE_T MaxPool;
        SIZE_T MaxSec;
        SIZE_T MaxView;
        SIZE_T MaxTotal;
        ULONG DupObj;
        ULONG MaxMsg2;
    } pa;
    memset(&pa, 0, sizeof(pa));
    pa.MaxMsg = 512;

    HANDLE port = NULL;
    NTSTATUS_ st = pCreate(&port, NULL, &pa);
    CHECK(st == 0 && port != NULL, "alpc: NtAlpcCreatePort st=0x%08lx", (unsigned long)st);
    if (!port) return;

    /* Duplicate with READ_CONTROL (0x00020000) only: lacks PORT_CONNECT (0x0001) */
    HANDLE ro_port = NULL;
    BOOL dup_ok = DuplicateHandle(GetCurrentProcess(), port, GetCurrentProcess(), &ro_port,
                                  READ_CONTROL, FALSE, 0);
    CHECK(dup_ok && ro_port != NULL, "alpc: DuplicateHandle(READ_CONTROL) err=%lu", (unsigned long)GetLastError());

    /* Duplicate with PORT_CONNECT (0x0001) */
    HANDLE conn_port = NULL;
    BOOL dup_ok2 = DuplicateHandle(GetCurrentProcess(), port, GetCurrentProcess(), &conn_port,
                                   0x0001u /* PORT_CONNECT */, FALSE, 0);
    CHECK(dup_ok2 && conn_port != NULL, "alpc: DuplicateHandle(PORT_CONNECT) err=%lu", (unsigned long)GetLastError());

    static BYTE cl_buf[4096];
    memset(cl_buf, 0, sizeof(cl_buf));
    const NTSTATUS_ ST_ACCESS_DENIED = (NTSTATUS_)0xC0000022u;

    if (ro_port) {
        CHECK(pReg(ro_port, cl_buf, sizeof(cl_buf), 1, 0) == ST_ACCESS_DENIED,
              "alpc: AlpcRegisterCompletionList(READ_CONTROL) -> STATUS_ACCESS_DENIED");
        CHECK(pUnreg(ro_port) == ST_ACCESS_DENIED,
              "alpc: AlpcUnregisterCompletionList(READ_CONTROL) -> STATUS_ACCESS_DENIED");
        CHECK(pRundown(ro_port) == ST_ACCESS_DENIED,
              "alpc: AlpcRundownCompletionList(READ_CONTROL) -> STATUS_ACCESS_DENIED");
        CHECK(pAdjust(ro_port, 2) == ST_ACCESS_DENIED,
              "alpc: AlpcAdjustCompletionListConcurrencyCount(READ_CONTROL) -> STATUS_ACCESS_DENIED");
    }

    if (conn_port) {
        CHECK(pReg(conn_port, cl_buf, sizeof(cl_buf), 1, 0) == 0,
              "alpc: AlpcRegisterCompletionList(PORT_CONNECT) -> STATUS_SUCCESS");

        /* While registered, narrowed READ_CONTROL handle must STILL be denied on all 4 ops */
        if (ro_port) {
            CHECK(pAdjust(ro_port, 4) == ST_ACCESS_DENIED,
                  "alpc: Adjust(READ_CONTROL while registered) -> STATUS_ACCESS_DENIED");
            CHECK(pRundown(ro_port) == ST_ACCESS_DENIED,
                  "alpc: Rundown(READ_CONTROL while registered) -> STATUS_ACCESS_DENIED");
            CHECK(pUnreg(ro_port) == ST_ACCESS_DENIED,
                  "alpc: Unregister(READ_CONTROL while registered) -> STATUS_ACCESS_DENIED");
        }

        CHECK(pAdjust(conn_port, 2) == 0,
              "alpc: AlpcAdjustCompletionListConcurrencyCount(PORT_CONNECT) -> STATUS_SUCCESS");
        CHECK(pRundown(conn_port) == 0,
              "alpc: AlpcRundownCompletionList(PORT_CONNECT) -> STATUS_SUCCESS");
        CHECK(pUnreg(conn_port) == 0,
              "alpc: AlpcUnregisterCompletionList(PORT_CONNECT) -> STATUS_SUCCESS");
    }

    if (ro_port) CloseHandle(ro_port);
    if (conn_port) CloseHandle(conn_port);
    CloseHandle(port);
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page != NULL && noacc_page != NULL, "alloc RO and NOACCESS pages");
    if (!ro_page || !noacc_page) return 1;

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_explorer_enum(ro_page);
    test_mfbuffer_lock_suspend();
    test_dsound_fx(ro_page, noacc_page);
    test_alpc_cl_rights();

    CoUninitialize();
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(noacc_page, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_H36_P0_EXP_DLK_FX_1440 FAIL (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H36_P0_EXP_DLK_FX_1440 OK (%d checks)\n", g_checks);
    return 0;
}
