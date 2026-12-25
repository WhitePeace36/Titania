/* Hunt-13 Wave 6C-3 regression tests (H13X-9, H13X-11, H13X-14, H13X-18, H13X-19, H13X-23, H13X-24):
 *  - H13X-9:  DSound/FX DmoState::run() 32-bit int PCM WAVEFORMATEXTENSIBLE must not be treated as float;
 *             DmoPersistStream::Load/Save & DmoObject::ProcessInput probe invalid COM pointers;
 *             guest app DMO COM calls (app_dmo_create/discontinuity/process/GetObjectInPath/Release)
 *             use AppCall + COM slot probes + CallRefs SEH unwind cleanup.
 *  - H13X-11: OpenCL clEnqueueReadBufferRect/WriteBufferRect/ReadImage/WriteImage probe host ptr & region;
 *             clEnqueueNativeKernel validates mem_list elements and user_func.
 *  - H13X-14: DSound FX SetAllParameters/GetAllParameters/DmoParams/I3DL2/GetInputStatus round-trips.
 *  - H13X-18: NVCUDA cuModuleLoadDataEx probes CU_JIT_INFO_LOG_BUFFER/ERROR_LOG_BUFFER & output optionValues.
 *  - H13X-23: GameInputCreate/GameInputInitialize probe out pointer before writing *out = NULL when redist fails.
 *  - H13X-24: DirectSoundBufferConfig nothrow creation path works cleanly.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <ks.h>
#include <ksmedia.h>
#include <dsound.h>
#include <mediaobj.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static jmp_buf g_jb;
static volatile LONG g_veh_armed;
static DWORD g_veh_tid;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != 0xE0130001u)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_veh_tid || !InterlockedCompareExchange(&g_veh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_veh_armed, 0);
    longjmp(g_jb, 1);
}

#define CATCH_EXC(expr) __extension__({ \
    int caught_ = 0; \
    g_veh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_jb)) { InterlockedExchange(&g_veh_armed, 1); (void)(expr); } \
    else caught_ = 1; \
    InterlockedExchange(&g_veh_armed, 0); \
    caught_; \
})

/* Explicit GUIDs to avoid extra link libraries */
static const GUID MY_IID_IUnknown             = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IClassFactory        = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IPersistStream       = { 0x00000109, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IDirectSoundBuffer8  = { 0x6825a449, 0x7524, 0x4d82, { 0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e } };
static const GUID MY_IID_IMediaObject         = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID MY_IID_IMediaObjectInPlace  = { 0x651B9AD0, 0x0FC7, 0x4AA9, { 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID MY_IID_IMediaParams         = { 0x6D6CBB61, 0xA223, 0x44AA, { 0x84, 0x2F, 0xA2, 0xF0, 0x67, 0x50, 0xBE, 0x6E } };
static const GUID MY_GUID_DSFX_GARGLE         = { 0xDAFD8210, 0x5711, 0x4B91, { 0x9F, 0xE3, 0xF7, 0x5B, 0x7A, 0xE2, 0x79, 0xBF } };
static const GUID MY_GUID_DSFX_PARAMEQ        = { 0x120CED89, 0x3BF4, 0x4173, { 0xA1, 0x32, 0x3C, 0xB4, 0x06, 0xCF, 0x32, 0x31 } };
static const GUID MY_GUID_DSFX_I3DL2REVERB    = { 0xEF985E71, 0xD5C7, 0x42D4, { 0xBA, 0x4D, 0x2D, 0x07, 0x3E, 0x2E, 0x96, 0xF4 } };
static const GUID MY_IID_IDirectSoundFXGargle = { 0xD616F352, 0xD622, 0x11CE, { 0xAA, 0xC5, 0x00, 0x20, 0xAF, 0x0B, 0x99, 0xA3 } };
static const GUID MY_IID_IDirectSoundFXParamEq= { 0xC03CA9FE, 0xFE90, 0x4204, { 0x80, 0x78, 0x82, 0x33, 0x4C, 0xD1, 0x77, 0xDA } };
static const GUID MY_IID_IDirectSoundFXI3DL2  = { 0x4B166A6A, 0x0D66, 0x43F3, { 0x80, 0xE3, 0xEE, 0x62, 0x80, 0xDE, 0xE1, 0xA4 } };
static const GUID MY_CLSID_DSBufferConfig     = { 0xb2f586d4, 0x5558, 0x49d1, { 0xa0, 0x7b, 0x32, 0x49, 0xdb, 0xbb, 0x33, 0xc2 } };
static const GUID MY_MEDIATYPE_Audio          = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID MY_MEDIASUBTYPE_PCM         = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID MY_MEDIASUBTYPE_IEEE_FLOAT  = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID MY_FORMAT_WaveFormatEx      = { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };
static const GUID MY_GUID_ALL_OBJECTS         = { 0xaa114de5, 0xc262, 0x4169, { 0xa1, 0xc8, 0x23, 0xd6, 0x98, 0xcc, 0x73, 0xb5 } };

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(const GUID *, IUnknown *, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *pfn_CoRegisterClassObject)(const GUID *, IUnknown *, DWORD, DWORD, DWORD *);
typedef HRESULT (WINAPI *pfn_CoRevokeClassObject)(DWORD);
typedef HRESULT (WINAPI *pfn_DirectSoundCreate8)(const GUID *, IDirectSound8 **, IUnknown *);

static pfn_CoInitializeEx pCoInitializeEx;
static pfn_CoUninitialize pCoUninitialize;
static pfn_CoCreateInstance pCoCreateInstance;
static pfn_CoRegisterClassObject pCoRegisterClassObject;
static pfn_CoRevokeClassObject pCoRevokeClassObject;
static pfn_DirectSoundCreate8 pDirectSoundCreate8;

/* Minimal IMediaParams vtable */
typedef struct IMediaParams_t IMediaParams_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMediaParams_t *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMediaParams_t *);
    ULONG   (WINAPI *Release)(IMediaParams_t *);
    HRESULT (WINAPI *GetParam)(IMediaParams_t *, DWORD, float *);
    HRESULT (WINAPI *SetParam)(IMediaParams_t *, DWORD, float);
} IMediaParams_vtbl;
struct IMediaParams_t { const IMediaParams_vtbl *lpVtbl; };

/* ================================================================== H13X-9c: Custom Guest App DMO */
static const GUID MY_CLSID_APP_DMO = { 0x77130009, 0x1440, 0x4c63, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x09 } };

typedef struct CustomDmo CustomDmo;
typedef struct {
    const IMediaObjectInPlaceVtbl *lpVtbl;
    CustomDmo *parent;
} CustomDmoInPlace;

struct CustomDmo {
    const IMediaObjectVtbl *lpVtbl;
    CustomDmoInPlace ip;
    LONG refs;
    int mode; /* 0=normal, 1=raise SEH in SetInputType, 2=return bogus IP ptr */
};

static volatile LONG g_dmo_alive;
static volatile LONG g_dmo_set_in_calls;
static volatile LONG g_dmo_disc_calls;
static volatile LONG g_dmo_proc_calls;
static volatile LONG g_dmo_qi_calls;
static volatile LONG g_dmo_rel_calls;
static int g_dmo_mode;

static ULONG WINAPI cdmo_addref(IMediaObject *iface)
{
    CustomDmo *self = (CustomDmo *)iface;
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI cdmo_release(IMediaObject *iface)
{
    CustomDmo *self = (CustomDmo *)iface;
    InterlockedIncrement(&g_dmo_rel_calls);
    (void)GetCurrentThreadId();
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    if (r == 0) {
        InterlockedDecrement(&g_dmo_alive);
        free(self);
    }
    return r;
}
static HRESULT WINAPI cdmo_qi(IMediaObject *iface, REFIID iid, void **out)
{
    CustomDmo *self = (CustomDmo *)iface;
    InterlockedIncrement(&g_dmo_qi_calls);
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &MY_IID_IUnknown) || IsEqualGUID(iid, &MY_IID_IMediaObject)) {
        cdmo_addref(iface);
        *out = iface;
        return S_OK;
    }
    if (IsEqualGUID(iid, &MY_IID_IMediaObjectInPlace)) {
        if (self->mode == 2) {
            *out = (void *)(uintptr_t)0x1000;
            return S_OK;
        }
        cdmo_addref(iface);
        *out = &self->ip;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI cdmo_set_in(IMediaObject *iface, DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags)
{
    CustomDmo *self = (CustomDmo *)iface;
    (void)i; (void)mt; (void)flags;
    InterlockedIncrement(&g_dmo_set_in_calls);
    (void)GetTickCount();
    if (self->mode == 1)
        RaiseException(0xE0130001u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI cdmo_set_out(IMediaObject *iface, DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags)
{
    (void)iface; (void)i; (void)mt; (void)flags;
    return S_OK;
}
static HRESULT WINAPI cdmo_disc(IMediaObject *iface, DWORD i)
{
    CustomDmo *self = (CustomDmo *)iface;
    (void)i;
    InterlockedIncrement(&g_dmo_disc_calls);
    (void)GetCurrentThreadId();
    if (self->mode == 3)
        RaiseException(0xE0130001u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI cdmo_stub_hr(IMediaObject *iface) { (void)iface; return E_NOTIMPL; }

static HRESULT WINAPI cdmo_ip_qi(IMediaObjectInPlace *iface, REFIID iid, void **out)
{
    CustomDmoInPlace *ip = (CustomDmoInPlace *)iface;
    return cdmo_qi((IMediaObject *)ip->parent, iid, out);
}
static ULONG WINAPI cdmo_ip_addref(IMediaObjectInPlace *iface)
{
    CustomDmoInPlace *ip = (CustomDmoInPlace *)iface;
    return cdmo_addref((IMediaObject *)ip->parent);
}
static ULONG WINAPI cdmo_ip_release(IMediaObjectInPlace *iface)
{
    CustomDmoInPlace *ip = (CustomDmoInPlace *)iface;
    return cdmo_release((IMediaObject *)ip->parent);
}
static HRESULT WINAPI cdmo_ip_process(IMediaObjectInPlace *iface, ULONG size, BYTE *data, REFERENCE_TIME start, DWORD flags)
{
    (void)iface; (void)size; (void)data; (void)start; (void)flags;
    InterlockedIncrement(&g_dmo_proc_calls);
    (void)GetCurrentThreadId();
    return S_OK;
}
static HRESULT WINAPI cdmo_ip_clone(IMediaObjectInPlace *iface, IMediaObjectInPlace **out)
{
    (void)iface; (void)out;
    return E_NOTIMPL;
}
static HRESULT WINAPI cdmo_ip_latency(IMediaObjectInPlace *iface, REFERENCE_TIME *lat)
{
    (void)iface;
    if (lat) *lat = 0;
    return S_OK;
}

static const IMediaObjectInPlaceVtbl g_cdmo_ip_vtbl = {
    cdmo_ip_qi, cdmo_ip_addref, cdmo_ip_release,
    cdmo_ip_process, cdmo_ip_clone, cdmo_ip_latency
};

static const IMediaObjectVtbl g_cdmo_vtbl = {
    cdmo_qi, cdmo_addref, cdmo_release,
    (void *)cdmo_stub_hr, (void *)cdmo_stub_hr, (void *)cdmo_stub_hr,
    (void *)cdmo_stub_hr, (void *)cdmo_stub_hr,
    cdmo_set_in, cdmo_set_out,
    (void *)cdmo_stub_hr, (void *)cdmo_stub_hr, (void *)cdmo_stub_hr,
    (void *)cdmo_stub_hr, (void *)cdmo_stub_hr, (void *)cdmo_stub_hr,
    (void *)cdmo_stub_hr, cdmo_disc,
    (void *)cdmo_stub_hr, (void *)cdmo_stub_hr, (void *)cdmo_stub_hr,
    (void *)cdmo_stub_hr, (void *)cdmo_stub_hr, (void *)cdmo_stub_hr
};

typedef struct {
    const IClassFactoryVtbl *lpVtbl;
    LONG refs;
} CustomDmoCF;

static HRESULT WINAPI cf_qi(IClassFactory *iface, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(iid, &MY_IID_IUnknown) || IsEqualGUID(iid, &MY_IID_IClassFactory)) {
        InterlockedIncrement(&((CustomDmoCF *)iface)->refs);
        *out = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *iface) { return (ULONG)InterlockedIncrement(&((CustomDmoCF *)iface)->refs); }
static ULONG WINAPI cf_release(IClassFactory *iface) { return (ULONG)InterlockedDecrement(&((CustomDmoCF *)iface)->refs); }
static HRESULT WINAPI cf_create(IClassFactory *iface, IUnknown *outer, REFIID iid, void **out)
{
    (void)iface;
    if (outer) return CLASS_E_NOAGGREGATION;
    CustomDmo *d = (CustomDmo *)calloc(1, sizeof(*d));
    if (!d) return E_OUTOFMEMORY;
    d->lpVtbl = &g_cdmo_vtbl;
    d->ip.lpVtbl = &g_cdmo_ip_vtbl;
    d->ip.parent = d;
    d->refs = 1;
    d->mode = g_dmo_mode;
    InterlockedIncrement(&g_dmo_alive);
    HRESULT hr = cdmo_qi((IMediaObject *)d, iid, out);
    cdmo_release((IMediaObject *)d);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *iface, BOOL f) { (void)iface; (void)f; return S_OK; }

static const IClassFactoryVtbl g_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static CustomDmoCF g_cf = { &g_cf_vtbl, 1 };

static void test_h13x9_h13x14_h13x24_dsound(void)
{
    /* H13X-9b: DmoPersistStream::Load/Save & DmoObject::ProcessInput invalid COM pointer probes */
    IMediaObject *mo = NULL;
    HRESULT hr = pCoCreateInstance(&MY_GUID_DSFX_PARAMEQ, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IMediaObject, (void **)&mo);
    CHECK(hr == S_OK && mo != NULL, "CoCreateInstance ParamEq DMO hr=0x%lx", (unsigned long)hr);
    if (mo) {
        IPersistStream *ps = NULL;
        hr = IMediaObject_QueryInterface(mo, &MY_IID_IPersistStream, (void **)&ps);
        CHECK(hr == S_OK && ps != NULL, "QI IPersistStream hr=0x%lx", (unsigned long)hr);
        if (ps) {
            CHECK(IPersistStream_Load(ps, NULL) == E_INVALIDARG, "Load(NULL)");
            CHECK(IPersistStream_Save(ps, NULL, FALSE) == E_INVALIDARG, "Save(NULL)");
            HRESULT lhr = S_OK, shr = S_OK;
            int lfault = CATCH_EXC(lhr = IPersistStream_Load(ps, (IStream *)(uintptr_t)0x1000));
            CHECK(!lfault && lhr == E_POINTER, "Load(0x1000) fault=%d hr=0x%lx", lfault, (unsigned long)lhr);
            int sfault = CATCH_EXC(shr = IPersistStream_Save(ps, (IStream *)(uintptr_t)0x1000, FALSE));
            CHECK(!sfault && shr == E_POINTER, "Save(0x1000) fault=%d hr=0x%lx", sfault, (unsigned long)shr);
            IPersistStream_Release(ps);
        }

        /* Set valid 16-bit PCM types so ProcessInput reaches buf probing */
        WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
        DMO_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MY_MEDIATYPE_Audio;
        mt.subtype = MY_MEDIASUBTYPE_PCM;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = wf.nBlockAlign;
        mt.formattype = MY_FORMAT_WaveFormatEx;
        mt.cbFormat = sizeof(wf);
        mt.pbFormat = (BYTE *)&wf;
        CHECK(IMediaObject_SetInputType(mo, 0, &mt, 0) == S_OK, "SetInputType");
        CHECK(IMediaObject_SetOutputType(mo, 0, &mt, 0) == S_OK, "SetOutputType");

        DWORD st_flags = 0;
        CHECK(IMediaObject_GetInputStatus(mo, 0, &st_flags) == S_OK && st_flags == 1, "GetInputStatus=%lu", (unsigned long)st_flags);
        HRESULT phr = S_OK;
        int pfault = CATCH_EXC(phr = IMediaObject_ProcessInput(mo, 0, (IMediaBuffer *)(uintptr_t)0x1000, 0, 0, 0));
        CHECK(!pfault && phr == E_POINTER, "ProcessInput(0x1000) fault=%d hr=0x%lx", pfault, (unsigned long)phr);

        /* H13X-14: DmoParams & SetAllParameters/GetAllParameters round-trips */
        IDirectSoundFXParamEq *peq = NULL;
        IMediaParams_t *mp = NULL;
        CHECK(IMediaObject_QueryInterface(mo, &MY_IID_IDirectSoundFXParamEq, (void **)&peq) == S_OK, "QI ParamEq");
        CHECK(IMediaObject_QueryInterface(mo, &MY_IID_IMediaParams, (void **)&mp) == S_OK, "QI IMediaParams");
        if (peq && mp) {
            DSFXParamEq p = { 1000.0f, 12.0f, 6.0f }, got = { 0 };
            CHECK(IDirectSoundFXParamEq_SetAllParameters(peq, &p) == S_OK, "SetAllParameters");
            CHECK(IDirectSoundFXParamEq_GetAllParameters(peq, &got) == S_OK, "GetAllParameters");
            CHECK(got.fCenter == 1000.0f && got.fBandwidth == 12.0f && got.fGain == 6.0f, "ParamEq mismatch");
            CHECK(mp->lpVtbl->SetParam(mp, 2, -3.5f) == S_OK, "SetParam gain");
            float v = 0.0f;
            CHECK(mp->lpVtbl->GetParam(mp, 2, &v) == S_OK && v == -3.5f, "GetParam gain=%f", v);
            CHECK(IDirectSoundFXParamEq_GetAllParameters(peq, &got) == S_OK && got.fGain == -3.5f, "GetAllParameters after SetParam");
        }
        if (mp) mp->lpVtbl->Release(mp);
        if (peq) IDirectSoundFXParamEq_Release(peq);
        IMediaObject_Release(mo);
    }

    /* H13X-14: I3DL2 SetPreset/GetPreset/SetAllParameters/GetAllParameters */
    IDirectSoundFXI3DL2Reverb *rev = NULL;
    hr = pCoCreateInstance(&MY_GUID_DSFX_I3DL2REVERB, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IDirectSoundFXI3DL2, (void **)&rev);
    CHECK(hr == S_OK && rev != NULL, "CoCreateInstance I3DL2 hr=0x%lx", (unsigned long)hr);
    if (rev) {
        CHECK(IDirectSoundFXI3DL2Reverb_SetPreset(rev, 5) == S_OK, "I3DL2 SetPreset");
        DWORD pr = 0;
        CHECK(IDirectSoundFXI3DL2Reverb_GetPreset(rev, &pr) == S_OK && pr == 5, "I3DL2 GetPreset=%lu", (unsigned long)pr);
        DSFXI3DL2Reverb rp;
        CHECK(IDirectSoundFXI3DL2Reverb_GetAllParameters(rev, &rp) == S_OK, "I3DL2 GetAllParameters");
        rp.lRoom = -500;
        CHECK(IDirectSoundFXI3DL2Reverb_SetAllParameters(rev, &rp) == S_OK, "I3DL2 SetAllParameters");
        DSFXI3DL2Reverb rp2;
        CHECK(IDirectSoundFXI3DL2Reverb_GetAllParameters(rev, &rp2) == S_OK && rp2.lRoom == -500, "I3DL2 roundtrip");
        IDirectSoundFXI3DL2Reverb_Release(rev);
    }

    /* H13X-24: DirectSoundBufferConfig CoCreateInstance */
    IPersistStream *cfg = NULL;
    hr = pCoCreateInstance(&MY_CLSID_DSBufferConfig, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IPersistStream, (void **)&cfg);
    CHECK(hr == S_OK && cfg != NULL, "CoCreateInstance DirectSoundBufferConfig hr=0x%lx", (unsigned long)hr);
    if (cfg) IPersistStream_Release(cfg);

    /* H13X-9a: 32-bit int PCM WAVEFORMATEXTENSIBLE vs 32-bit IEEE float WAVEFORMATEXTENSIBLE */
    IDirectSound8 *ds = NULL;
    hr = pDirectSoundCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%lx", (unsigned long)hr);
    if (!ds) return;
    CHECK(IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY) == DS_OK, "SetCooperativeLevel");

    /* 1) 32-bit INTEGER PCM WAVEFORMATEXTENSIBLE: must NOT be processed as float */
    {
        WAVEFORMATEXTENSIBLE wfe;
        memset(&wfe, 0, sizeof(wfe));
        wfe.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
        wfe.Format.nChannels = 2;
        wfe.Format.nSamplesPerSec = 48000;
        wfe.Format.wBitsPerSample = 32;
        wfe.Format.nBlockAlign = 8;
        wfe.Format.nAvgBytesPerSec = 48000 * 8;
        wfe.Format.cbSize = 22;
        wfe.Samples.wValidBitsPerSample = 32;
        wfe.dwChannelMask = 3;
        wfe.SubFormat = MY_MEDIASUBTYPE_PCM;

        DSBUFFERDESC bd;
        memset(&bd, 0, sizeof(bd));
        bd.dwSize = sizeof(bd);
        bd.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
        bd.dwBufferBytes = 48000 * 8;
        bd.lpwfxFormat = &wfe.Format;

        IDirectSoundBuffer *sb = NULL;
        IDirectSoundBuffer8 *sb8 = NULL;
        hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &sb, NULL);
        CHECK(hr == DS_OK && sb != NULL, "CreateSoundBuffer 32-bit int PCM ext hr=0x%lx", (unsigned long)hr);
        if (sb) {
            hr = IDirectSoundBuffer_QueryInterface(sb, &MY_IID_IDirectSoundBuffer8, (void **)&sb8);
            CHECK(hr == S_OK && sb8 != NULL, "QI DSB8 hr=0x%lx", (unsigned long)hr);
            IDirectSoundBuffer_Release(sb);
        }
        if (sb8) {
            DSEFFECTDESC ed;
            memset(&ed, 0, sizeof(ed));
            ed.dwSize = sizeof(ed);
            ed.guidDSFXClass = MY_GUID_DSFX_GARGLE;
            DWORD res = 0;
            hr = IDirectSoundBuffer8_SetFX(sb8, 1, &ed, &res);
            CHECK(hr == DS_OK, "SetFX Gargle on 32-bit int PCM ext hr=0x%lx", (unsigned long)hr);
            IDirectSoundFXGargle *gargle = NULL;
            IMediaObjectInPlace *mip = NULL;
            if (IDirectSoundBuffer8_GetObjectInPath(sb8, &MY_GUID_DSFX_GARGLE, 0, &MY_IID_IDirectSoundFXGargle, (void **)&gargle) == S_OK) {
                DSFXGargle gp = { 1000, 1 }; /* 1000 Hz square wave: zeroes frames 24..47 */
                IDirectSoundFXGargle_SetAllParameters(gargle, &gp);
                IDirectSoundFXGargle_Release(gargle);
            }
            hr = IDirectSoundBuffer8_GetObjectInPath(sb8, &MY_GUID_DSFX_GARGLE, 0, &MY_IID_IMediaObjectInPlace, (void **)&mip);
            CHECK(hr == S_OK && mip != NULL, "GetObjectInPath IMediaObjectInPlace hr=0x%lx", (unsigned long)hr);
            if (mip) {
                uint32_t pcm[96]; /* 48 stereo frames */
                for (int i = 0; i < 96; i++) pcm[i] = 0x40000000u; /* 2.0f if misread as float */
                hr = IMediaObjectInPlace_Process(mip, sizeof(pcm), (BYTE *)pcm, 0, 0);
                CHECK(hr == S_OK, "Process 32-bit int PCM hr=0x%lx", (unsigned long)hr);
                int corrupted = 0;
                for (int i = 0; i < 96; i++) if (pcm[i] != 0x40000000u) corrupted++;
                CHECK(corrupted == 0, "32-bit int PCM WAVEFORMATEXTENSIBLE corrupted as float! (%d/96 words changed, pcm[60]=0x%08x)", corrupted, pcm[60]);
                IMediaObjectInPlace_Release(mip);
            }
            IDirectSoundBuffer8_Release(sb8);
        }
    }

    /* 2) 32-bit IEEE FLOAT WAVEFORMATEXTENSIBLE: MUST still be processed as float */
    {
        WAVEFORMATEXTENSIBLE wfe;
        memset(&wfe, 0, sizeof(wfe));
        wfe.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
        wfe.Format.nChannels = 2;
        wfe.Format.nSamplesPerSec = 48000;
        wfe.Format.wBitsPerSample = 32;
        wfe.Format.nBlockAlign = 8;
        wfe.Format.nAvgBytesPerSec = 48000 * 8;
        wfe.Format.cbSize = 22;
        wfe.Samples.wValidBitsPerSample = 32;
        wfe.dwChannelMask = 3;
        wfe.SubFormat = MY_MEDIASUBTYPE_IEEE_FLOAT;

        DSBUFFERDESC bd;
        memset(&bd, 0, sizeof(bd));
        bd.dwSize = sizeof(bd);
        bd.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
        bd.dwBufferBytes = 48000 * 8;
        bd.lpwfxFormat = &wfe.Format;

        IDirectSoundBuffer *sb = NULL;
        IDirectSoundBuffer8 *sb8 = NULL;
        hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &sb, NULL);
        CHECK(hr == DS_OK && sb != NULL, "CreateSoundBuffer 32-bit float ext hr=0x%lx", (unsigned long)hr);
        if (sb) {
            IDirectSoundBuffer_QueryInterface(sb, &MY_IID_IDirectSoundBuffer8, (void **)&sb8);
            IDirectSoundBuffer_Release(sb);
        }
        if (sb8) {
            DSEFFECTDESC ed;
            memset(&ed, 0, sizeof(ed));
            ed.dwSize = sizeof(ed);
            ed.guidDSFXClass = MY_GUID_DSFX_GARGLE;
            DWORD res = 0;
            CHECK(IDirectSoundBuffer8_SetFX(sb8, 1, &ed, &res) == DS_OK, "SetFX Gargle on 32-bit float ext");
            IDirectSoundFXGargle *gargle = NULL;
            IMediaObjectInPlace *mip = NULL;
            if (IDirectSoundBuffer8_GetObjectInPath(sb8, &MY_GUID_DSFX_GARGLE, 0, &MY_IID_IDirectSoundFXGargle, (void **)&gargle) == S_OK) {
                DSFXGargle gp = { 1000, 1 };
                IDirectSoundFXGargle_SetAllParameters(gargle, &gp);
                IDirectSoundFXGargle_Release(gargle);
            }
            if (IDirectSoundBuffer8_GetObjectInPath(sb8, &MY_GUID_DSFX_GARGLE, 0, &MY_IID_IMediaObjectInPlace, (void **)&mip) == S_OK) {
                float flt[96];
                for (int i = 0; i < 96; i++) flt[i] = 0.5f;
                CHECK(IMediaObjectInPlace_Process(mip, sizeof(flt), (BYTE *)flt, 0, 0) == S_OK, "Process 32-bit float ext");
                CHECK(flt[0] == 0.5f && flt[60] == 0.0f, "32-bit float ext not processed: flt[0]=%f flt[60]=%f", flt[0], flt[60]);
                IMediaObjectInPlace_Release(mip);
            }
            IDirectSoundBuffer8_Release(sb8);
        }
    }

    /* H13X-9c: Custom guest app DMO lifecycle (AppCall, probes, SEH unwind ref cleanup) */
    {
        DWORD cookie = 0;
        hr = pCoRegisterClassObject(&MY_CLSID_APP_DMO, (IUnknown *)&g_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
        CHECK(hr == S_OK, "CoRegisterClassObject custom DMO hr=0x%lx", (unsigned long)hr);
        if (hr == S_OK) {
            WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 48000, 48000 * 4, 4, 16, 0 };
            DSBUFFERDESC bd;
            memset(&bd, 0, sizeof(bd));
            bd.dwSize = sizeof(bd);
            bd.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
            bd.dwBufferBytes = 48000 * 4;
            bd.lpwfxFormat = &wf;

            IDirectSoundBuffer *sb = NULL;
            IDirectSoundBuffer8 *sb8 = NULL;
            hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &sb, NULL);
            CHECK(hr == DS_OK && sb != NULL, "CreateSoundBuffer custom DMO hr=0x%lx", (unsigned long)hr);
            if (hr == DS_OK && sb) {
                IDirectSoundBuffer_QueryInterface(sb, &MY_IID_IDirectSoundBuffer8, (void **)&sb8);
                IDirectSoundBuffer_Release(sb);
            }
            if (sb8) {
                DSEFFECTDESC ed;
                memset(&ed, 0, sizeof(ed));
                ed.dwSize = sizeof(ed);
                ed.guidDSFXClass = MY_CLSID_APP_DMO;
                DWORD res = 0;

                /* Case 1: Normal guest DMO */
                g_dmo_mode = 0;
                g_dmo_alive = g_dmo_set_in_calls = g_dmo_disc_calls = g_dmo_qi_calls = g_dmo_rel_calls = 0;
                hr = IDirectSoundBuffer8_SetFX(sb8, 1, &ed, &res);
                CHECK(hr == DS_OK && g_dmo_alive == 1 && g_dmo_set_in_calls == 1, "SetFX custom DMO hr=0x%lx alive=%ld", (unsigned long)hr, (long)g_dmo_alive);
                IUnknown *unk = NULL;
                hr = IDirectSoundBuffer8_GetObjectInPath(sb8, &MY_GUID_ALL_OBJECTS, 0, &MY_IID_IUnknown, (void **)&unk);
                CHECK(hr == S_OK && unk != NULL, "GetObjectInPath custom DMO hr=0x%lx", (unsigned long)hr);
                if (unk) IUnknown_Release(unk);
                CHECK(IDirectSoundBuffer8_Play(sb8, 0, 0, 0) == DS_OK, "Play custom DMO");
                CHECK(g_dmo_disc_calls >= 1, "Discontinuity called (%ld)", (long)g_dmo_disc_calls);
                IDirectSoundBuffer8_Stop(sb8);
                CHECK(IDirectSoundBuffer8_SetFX(sb8, 0, NULL, NULL) == DS_OK, "SetFX(0) clear custom DMO");
                CHECK(g_dmo_alive == 0, "custom DMO leaked after SetFX(0): alive=%ld", (long)g_dmo_alive);

                /* Case 2: SEH exception inside guest SetInputType must release mo (no leak) */
                g_dmo_mode = 1;
                g_dmo_alive = 0;
                int caught = CATCH_EXC(IDirectSoundBuffer8_SetFX(sb8, 1, &ed, &res));
                CHECK(caught == 1, "SEH in SetInputType not propagated (caught=%d)", caught);
                CHECK(g_dmo_alive == 0, "custom DMO leaked on SEH in SetInputType! alive=%ld", (long)g_dmo_alive);

                /* Case 3: Bogus IMediaObjectInPlace returned by guest QI must fail cleanly without fault */
                g_dmo_mode = 2;
                g_dmo_alive = 0;
                HRESULT bhr = S_OK;
                int bfault = CATCH_EXC(bhr = IDirectSoundBuffer8_SetFX(sb8, 1, &ed, &res));
                CHECK(!bfault && FAILED(bhr), "Bogus IP in app_dmo_create fault=%d hr=0x%lx", bfault, (unsigned long)bhr);
                CHECK(g_dmo_alive == 0, "custom DMO leaked on bogus IP! alive=%ld", (long)g_dmo_alive);

                /* Case 4: SEH in Discontinuity() on Play must NOT leak FxBox pins (review F3b) */
                g_dmo_mode = 3;
                g_dmo_alive = 0;
                CHECK(IDirectSoundBuffer8_SetFX(sb8, 1, &ed, &res) == DS_OK && g_dmo_alive == 1, "SetFX mode=3");
                int disc_caught = CATCH_EXC(IDirectSoundBuffer8_Play(sb8, 0, 0, 0));
                CHECK(disc_caught == 1, "SEH in Discontinuity not propagated (caught=%d)", disc_caught);
                IDirectSoundBuffer8_Stop(sb8);
                CHECK(IDirectSoundBuffer8_SetFX(sb8, 0, NULL, NULL) == DS_OK, "SetFX(0) after Discontinuity SEH");
                CHECK(g_dmo_alive == 0, "custom DMO leaked after SEH in Discontinuity! alive=%ld", (long)g_dmo_alive);

                /* Case 5: Direct Buffer::Release without SetFX(0) releases guest DMO cleanly under AppCall (review F3a) */
                g_dmo_mode = 0;
                g_dmo_alive = 0;
                CHECK(IDirectSoundBuffer8_SetFX(sb8, 1, &ed, &res) == DS_OK && g_dmo_alive == 1, "SetFX for direct Release");
                IDirectSoundBuffer8_Release(sb8);
                sb8 = NULL;
                CHECK(g_dmo_alive == 0, "custom DMO not released on direct Buffer::Release! alive=%ld", (long)g_dmo_alive);
            }
            pCoRevokeClassObject(cookie);
        }
    }

    IDirectSound8_Release(ds);
}

/* ================================================================== H13X-11: OpenCL */
typedef int32_t  cl_int_t;
typedef uint32_t cl_uint_t;
typedef uint32_t cl_bool_t;
typedef void    *cl_command_queue_t;
typedef void    *cl_mem_t;
typedef void    *cl_event_t;
typedef void    *cl_platform_id_t;
typedef void (WINAPI *cl_native_fn_t)(void *);

typedef cl_int_t (WINAPI *pfn_clEnqueueReadBufferRect)(cl_command_queue_t, cl_mem_t, cl_bool_t,
    const size_t *, const size_t *, const size_t *, size_t, size_t, size_t, size_t, void *, cl_uint_t, const cl_event_t *, cl_event_t *);
typedef cl_int_t (WINAPI *pfn_clEnqueueWriteBufferRect)(cl_command_queue_t, cl_mem_t, cl_bool_t,
    const size_t *, const size_t *, const size_t *, size_t, size_t, size_t, size_t, const void *, cl_uint_t, const cl_event_t *, cl_event_t *);
typedef cl_int_t (WINAPI *pfn_clEnqueueReadImage)(cl_command_queue_t, cl_mem_t, cl_bool_t,
    const size_t *, const size_t *, size_t, size_t, void *, cl_uint_t, const cl_event_t *, cl_event_t *);
typedef cl_int_t (WINAPI *pfn_clEnqueueWriteImage)(cl_command_queue_t, cl_mem_t, cl_bool_t,
    const size_t *, const size_t *, size_t, size_t, const void *, cl_uint_t, const cl_event_t *, cl_event_t *);
typedef cl_int_t (WINAPI *pfn_clEnqueueNativeKernel)(cl_command_queue_t, cl_native_fn_t, void *, size_t,
    cl_uint_t, const cl_mem_t *, const void **, cl_uint_t, const cl_event_t *, cl_event_t *);
typedef cl_int_t (WINAPI *pfn_clGetPlatformIDs)(cl_uint_t, cl_platform_id_t *, cl_uint_t *);
typedef void *(WINAPI *pfn_clGetExtForPlat)(cl_platform_id_t, const char *);

static void WINAPI dummy_native_kernel(void *args) { (void)args; }

static void test_h13x11_opencl(void)
{
    HMODULE m = LoadLibraryA("opencl.dll");
    CHECK(m != NULL, "LoadLibrary(opencl.dll) failed err=%lu", (unsigned long)GetLastError());
    if (!m) return;

    pfn_clEnqueueReadBufferRect  pReadRect  = (pfn_clEnqueueReadBufferRect)GetProcAddress(m, "clEnqueueReadBufferRect");
    pfn_clEnqueueWriteBufferRect pWriteRect = (pfn_clEnqueueWriteBufferRect)GetProcAddress(m, "clEnqueueWriteBufferRect");
    pfn_clEnqueueReadImage       pReadImg   = (pfn_clEnqueueReadImage)GetProcAddress(m, "clEnqueueReadImage");
    pfn_clEnqueueWriteImage      pWriteImg  = (pfn_clEnqueueWriteImage)GetProcAddress(m, "clEnqueueWriteImage");
    pfn_clEnqueueNativeKernel    pNative    = (pfn_clEnqueueNativeKernel)GetProcAddress(m, "clEnqueueNativeKernel");
    CHECK(pReadRect && pWriteRect && pReadImg && pWriteImg && pNative, "missing OpenCL exports");
    if (!pReadRect || !pWriteRect || !pReadImg || !pWriteImg || !pNative) return;

    const size_t zero3[3] = { 0, 0, 0 };
    const size_t reg3[3]  = { 16, 2, 1 };
    const size_t zreg[3]  = { 0, 2, 1 };
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO page");

    /* Invalid non-null ptr (0x1000) MUST return CL_INVALID_VALUE (-30) before queue/mem checks */
    cl_int_t r;
    r = pReadRect((cl_command_queue_t)(uintptr_t)0x1, (cl_mem_t)(uintptr_t)0x1, 1, zero3, zero3, reg3, 0, 0, 0, 0, (void *)(uintptr_t)0x1000, 0, NULL, NULL);
    CHECK(r == -30, "clEnqueueReadBufferRect(0x1000) got %d expected -30", r);

    r = pWriteRect((cl_command_queue_t)(uintptr_t)0x1, (cl_mem_t)(uintptr_t)0x1, 1, zero3, zero3, reg3, 0, 0, 0, 0, (const void *)(uintptr_t)0x1000, 0, NULL, NULL);
    CHECK(r == -30, "clEnqueueWriteBufferRect(0x1000) got %d expected -30", r);

    r = pReadImg((cl_command_queue_t)(uintptr_t)0x1, (cl_mem_t)(uintptr_t)0x1, 1, zero3, reg3, 0, 0, (void *)(uintptr_t)0x1000, 0, NULL, NULL);
    CHECK(r == -30, "clEnqueueReadImage(0x1000) got %d expected -30", r);

    r = pWriteImg((cl_command_queue_t)(uintptr_t)0x1, (cl_mem_t)(uintptr_t)0x1, 1, zero3, reg3, 0, 0, (const void *)(uintptr_t)0x1000, 0, NULL, NULL);
    CHECK(r == -30, "clEnqueueWriteImage(0x1000) got %d expected -30", r);

    /* Read into PAGE_READONLY must fail with CL_INVALID_VALUE (-30) */
    if (ro_page) {
        r = pReadRect((cl_command_queue_t)(uintptr_t)0x1, (cl_mem_t)(uintptr_t)0x1, 1, zero3, zero3, reg3, 0, 0, 0, 0, ro_page, 0, NULL, NULL);
        CHECK(r == -30, "clEnqueueReadBufferRect(RO) got %d expected -30", r);
        r = pReadImg((cl_command_queue_t)(uintptr_t)0x1, (cl_mem_t)(uintptr_t)0x1, 1, zero3, reg3, 0, 0, ro_page, 0, NULL, NULL);
        CHECK(r == -30, "clEnqueueReadImage(RO) got %d expected -30", r);
    }

    /* Zero region & host_row_pitch < region[0] must fail with CL_INVALID_VALUE (-30) */
    BYTE rwbuf[64] = { 0 };
    r = pReadRect((cl_command_queue_t)(uintptr_t)0x1, (cl_mem_t)(uintptr_t)0x1, 1, zero3, zero3, zreg, 0, 0, 0, 0, rwbuf, 0, NULL, NULL);
    CHECK(r == -30, "clEnqueueReadBufferRect(zero reg) got %d expected -30", r);
    r = pWriteRect((cl_command_queue_t)(uintptr_t)0x1, (cl_mem_t)(uintptr_t)0x1, 1, zero3, zero3, reg3, 0, 0, 8, 0, rwbuf, 0, NULL, NULL);
    CHECK(r == -30, "clEnqueueWriteBufferRect(pitch<width) got %d expected -30", r);

    /* clEnqueueNativeKernel: bogus cl_mem element in mem_list MUST return CL_INVALID_MEM_OBJECT (-38) */
    void *args_buf[2] = { NULL, NULL };
    cl_mem_t bad_mem = (cl_mem_t)(uintptr_t)0x1000;
    const void *mem_loc = &args_buf[0];
    r = pNative((cl_command_queue_t)(uintptr_t)0x1, dummy_native_kernel, args_buf, sizeof(args_buf), 1, &bad_mem, &mem_loc, 0, NULL, NULL);
    CHECK(r == -38, "clEnqueueNativeKernel(bad mem_list[0]) got %d expected -38", r);

    /* clEnqueueNativeKernel: bogus user_func MUST return CL_INVALID_VALUE (-30) */
    r = pNative((cl_command_queue_t)(uintptr_t)0x1, (cl_native_fn_t)(uintptr_t)0x1000, args_buf, sizeof(args_buf), 0, NULL, NULL, 0, NULL, NULL);
    CHECK(r == -30, "clEnqueueNativeKernel(bad user_func) got %d expected -30", r);

    /* If host OpenCL has platforms, verify clGetExtensionFunctionAddressForPlatform works cleanly */
    pfn_clGetPlatformIDs pGetPlats = (pfn_clGetPlatformIDs)GetProcAddress(m, "clGetPlatformIDs");
    pfn_clGetExtForPlat pGetExt = (pfn_clGetExtForPlat)GetProcAddress(m, "clGetExtensionFunctionAddressForPlatform");
    if (pGetPlats && pGetExt) {
        cl_platform_id_t plats[4] = { NULL };
        cl_uint_t n = 0;
        if (pGetPlats(4, plats, &n) == 0 && n > 0) {
            void *fn = pGetExt(plats[0], "clIcdGetPlatformIDsKHR");
            CHECK(fn != NULL, "clGetExtensionFunctionAddressForPlatform(clIcdGetPlatformIDsKHR)");
        }
    }

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
}

/* ================================================================== H13X-18: NVCUDA */
typedef int (WINAPI *pfn_cuModuleLoadDataEx)(void **, const void *, unsigned int, int *, void **);
typedef int (WINAPI *pfn_cuModuleGetGlobal)(uint32_t *, uint32_t *, void *, const char *);

static void test_h13x18_nvcuda(void)
{
    HMODULE m = LoadLibraryA("nvcuda.dll");
    CHECK(m != NULL, "LoadLibrary(nvcuda.dll) failed err=%lu", (unsigned long)GetLastError());
    if (!m) return;

    pfn_cuModuleLoadDataEx pLoadEx = (pfn_cuModuleLoadDataEx)GetProcAddress(m, "cuModuleLoadDataEx");
    pfn_cuModuleGetGlobal  pGetGlob = (pfn_cuModuleGetGlobal)GetProcAddress(m, "cuModuleGetGlobal");
    CHECK(pLoadEx != NULL && pGetGlob != NULL, "missing nvcuda exports");
    if (!pLoadEx || !pGetGlob) return;

    void *mod = NULL;
    const char img[16] = "FAKEPTXIMAGE123";

    /* CU_JIT_INFO_LOG_BUFFER (3) = unmapped 0x1000 -> CUDA_ERROR_INVALID_VALUE (1) */
    int opts1[2] = { 3, 4 };
    void *vals1[2] = { (void *)(uintptr_t)0x1000, (void *)(uintptr_t)256 };
    int r = pLoadEx(&mod, img, 2, opts1, vals1);
    CHECK(r == 1, "cuModuleLoadDataEx(INFO_LOG=0x1000) got %d expected 1", r);

    /* CU_JIT_ERROR_LOG_BUFFER (5) = unmapped 0x1000 -> CUDA_ERROR_INVALID_VALUE (1) */
    int opts2[2] = { 5, 6 };
    void *vals2[2] = { (void *)(uintptr_t)0x1000, (void *)(uintptr_t)256 };
    r = pLoadEx(&mod, img, 2, opts2, vals2);
    CHECK(r == 1, "cuModuleLoadDataEx(ERROR_LOG=0x1000) got %d expected 1", r);

    /* Read-only log buffer -> CUDA_ERROR_INVALID_VALUE (1) */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO page");
    if (ro_page) {
        void *vals3[2] = { ro_page, (void *)(uintptr_t)256 };
        r = pLoadEx(&mod, img, 2, opts1, vals3);
        CHECK(r == 1, "cuModuleLoadDataEx(INFO_LOG=RO) got %d expected 1", r);

        /* Output option CU_JIT_WALL_TIME (2) with read-only optionValues array -> CUDA_ERROR_INVALID_VALUE (1) */
        int opt_wt = 2;
        r = pLoadEx(&mod, img, 1, &opt_wt, (void **)ro_page);
        CHECK(r == 1, "cuModuleLoadDataEx(WALL_TIME with RO optionValues) got %d expected 1", r);

        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* Excessive numOptions (>1024) -> CUDA_ERROR_INVALID_VALUE (1) */
    r = pLoadEx(&mod, img, 2000, opts1, vals1);
    CHECK(r == 1, "cuModuleLoadDataEx(numOptions=2000) got %d expected 1", r);

    /* Review F4a: CU_JIT_GLOBAL_SYMBOL_NAMES[0] = unmapped 0x1000 -> CUDA_ERROR_INVALID_VALUE (1) */
    {
        const char *bad_names[1] = { (const char *)(uintptr_t)0x1000 };
        int sopts[2] = { 17, 19 };
        void *svals[2] = { (void *)bad_names, (void *)(uintptr_t)1 };
        r = pLoadEx(&mod, img, 2, sopts, svals);
        CHECK(r == 1, "cuModuleLoadDataEx(GLOBAL_SYMBOL_NAMES[0]=0x1000) got %d expected 1", r);
    }

#ifdef _WIN64
    /* Review F4b: 32-bit unsigned int size packed into 64-bit optionValues with dirty upper 32 bits must pass probe */
    {
        char logbuf[256] = { 0 };
        int uopts[2] = { 3, 4 };
        void *uvals[2] = { logbuf, (void *)((uintptr_t)0xdeadbeef00000000ULL | 256u) };
        r = pLoadEx(&mod, img, 2, uopts, uvals);
        CHECK(r != 1, "cuModuleLoadDataEx(dirty upper32 size) falsely returned CUDA_ERROR_INVALID_VALUE (1)");
    }
#endif

    /* cuModuleGetGlobal invalid out pointer -> CUDA_ERROR_INVALID_VALUE (1) */
    r = pGetGlob((uint32_t *)(uintptr_t)0x1000, NULL, (void *)(uintptr_t)0x1, "sym");
    CHECK(r == 1, "cuModuleGetGlobal(dptr=0x1000) got %d expected 1", r);
}

/* ================================================================== H13X-23: GameInput */
typedef HRESULT (WINAPI *pfn_GameInputCreate)(void **);
typedef HRESULT (WINAPI *pfn_GameInputInitialize)(const GUID *, void **);

static void test_h13x23_gameinput(void)
{
    const char *dir1 = "C:\\Program Files\\Microsoft GameInput";
#ifdef _WIN64
    const char *dir2 = "C:\\Program Files\\Microsoft GameInput\\x64";
    const char *dll  = "C:\\Program Files\\Microsoft GameInput\\x64\\GameInputRedist.dll";
#else
    const char *dir2 = "C:\\Program Files\\Microsoft GameInput\\x86";
    const char *dll  = "C:\\Program Files\\Microsoft GameInput\\x86\\GameInputRedist.dll";
#endif
    int created_dll = 0, created_dir2 = 0, created_dir1 = 0;
    if (GetFileAttributesA(dll) == INVALID_FILE_ATTRIBUTES) {
        if (CreateDirectoryA(dir1, NULL)) created_dir1 = 1;
        if (CreateDirectoryA(dir2, NULL)) created_dir2 = 1;
        HANDLE hf = CreateFileA(dll, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            CloseHandle(hf);
            created_dll = 1;
        }
    }

    HMODULE m = LoadLibraryA("gameinput.dll");
    CHECK(m != NULL, "LoadLibrary(gameinput.dll) failed err=%lu", (unsigned long)GetLastError());
    if (m) {
        pfn_GameInputCreate pCreate = (pfn_GameInputCreate)GetProcAddress(m, "GameInputCreate");
        pfn_GameInputInitialize pInit = (pfn_GameInputInitialize)GetProcAddress(m, "GameInputInitialize");
        CHECK(pCreate != NULL && pInit != NULL, "missing GameInput exports");
        if (pCreate && pInit) {
            HRESULT hr1 = S_OK, hr2 = S_OK;
            int f1 = CATCH_EXC(hr1 = pCreate((void **)(uintptr_t)0x1000));
            CHECK(!f1 && hr1 == E_POINTER, "GameInputCreate(0x1000) fault=%d hr=0x%lx", f1, (unsigned long)hr1);

            int f2 = CATCH_EXC(hr2 = pInit(&MY_IID_IUnknown, (void **)(uintptr_t)0x1000));
            CHECK(!f2 && hr2 == E_POINTER, "GameInputInitialize(0x1000) fault=%d hr=0x%lx", f2, (unsigned long)hr2);

            void *out = (void *)(uintptr_t)0xdeadbeef;
            HRESULT hr3 = pCreate(&out);
            CHECK(FAILED(hr3) && out == NULL, "GameInputCreate(&out) hr=0x%lx out=%p", (unsigned long)hr3, out);
        }
        FreeLibrary(m);
    }

    if (created_dll) DeleteFileA(dll);
    if (created_dir2) RemoveDirectoryA(dir2);
    if (created_dir1) RemoveDirectoryA(dir1);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    HMODULE ole = LoadLibraryA("ole32.dll");
    HMODULE ds  = LoadLibraryA("dsound.dll");
    pCoInitializeEx        = (pfn_CoInitializeEx)GetProcAddress(ole, "CoInitializeEx");
    pCoUninitialize        = (pfn_CoUninitialize)GetProcAddress(ole, "CoUninitialize");
    pCoCreateInstance      = (pfn_CoCreateInstance)GetProcAddress(ole, "CoCreateInstance");
    pCoRegisterClassObject = (pfn_CoRegisterClassObject)GetProcAddress(ole, "CoRegisterClassObject");
    pCoRevokeClassObject   = (pfn_CoRevokeClassObject)GetProcAddress(ole, "CoRevokeClassObject");
    pDirectSoundCreate8    = (pfn_DirectSoundCreate8)GetProcAddress(ds, "DirectSoundCreate8");

    CHECK(pCoInitializeEx && pCoCreateInstance && pCoRegisterClassObject && pDirectSoundCreate8, "resolve COM/DSound");
    if (pCoInitializeEx) pCoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h13x9_h13x14_h13x24_dsound();
    test_h13x11_opencl();
    test_h13x18_nvcuda();
    test_h13x23_gameinput();

    if (pCoUninitialize) pCoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        printf("TEST_H13_W6C3_DSND_OCL_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W6C3_DSND_OCL_1440 OK\n");
    return 0;
}
