/* Hunt-14 Wave 2A (dsound / audio_pw / mmdevapi) regression test:
 *  - H14C-4  [P1] DirectSound unprobed lpwfxFormat, unbounded IEEE_FLOAT cbSize OOB, SetFormat & CreateCaptureBuffer
 *  - H14C-5  [P1] PipeWire capture process() publishes w_ after clock_.got() (valid first-packet QPC timestamp)
 *  - H14C-8  [P1] mmdevapi drv_midi_cb checks tt_code_callable (rejects readable non-executable CALLBACK_FUNCTION)
 *  - H14C-9  [P2] mmdevapi/audioses DllGetClassObject probes, ActivateAudioInterfaceAsync handler/unwind safety,
 *                 MediaDevice add_DefaultAudioRenderDeviceChanged token/handler probes
 *  - H14C-10 [P2] mmdevapi MODM_CLOSE / MIDM_CLOSE re-entrant & concurrent double-free protection
 *  - H14C-12 [P2] DirectSound Buffer::SetFX probes, dwSize, count cap, SEH unwind COM leak
 *  - H14C-13 [P2] DirectSound enumerate & PrivateProps::Get AppCall/tt_code_callable, probes, unaligned GUID, unwind
 *  - H14C-16 [P2] DirectSoundCapture CaptureBuffer::GetFormat rejects size < need with DSERR_INVALIDPARAM & probes
 *  - H14C-19 [P3] DmoState::run() multi-slice processing (8/16/float + DMO_INPLACE_ZERO) without scratch bloat
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <ks.h>
#include <ksmedia.h>
#include <dsound.h>
#include <mediaobj.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.media.devices.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
static int g_checks;
#define CHECK(c, ...) do { g_checks++; if (!(c)) { g_fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define NEED(c, ...) do { int ok_ = !!(c); CHECK(ok_, __VA_ARGS__); if (!ok_) return; } while (0)

static jmp_buf g_jb;
static volatile LONG g_veh_armed;
static DWORD g_veh_tid;
static DWORD g_last_exc;

#define EXC_H14C_SEH 0xE014C001u

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != EXC_H14C_SEH)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_veh_tid || !InterlockedCompareExchange(&g_veh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    g_last_exc = code;
    InterlockedExchange(&g_veh_armed, 0);
    longjmp(g_jb, 1);
}

#define CATCH_EXC(stmt) __extension__({ \
    int caught_ = 0; \
    g_last_exc = 0; \
    g_veh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_jb)) { InterlockedExchange(&g_veh_armed, 1); stmt; } \
    else caught_ = 1; \
    InterlockedExchange(&g_veh_armed, 0); \
    caught_; \
})

/* Guarded 2-page memory: [g_rw_page (PAGE_READWRITE)][g_noaccess (PAGE_NOACCESS)] */
static BYTE *g_rw_page;
static BYTE *g_noaccess;

static const GUID MY_IID_IUnknown             = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IClassFactory        = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IDirectSoundBuffer8  = { 0x6825a449, 0x7524, 0x4d82, { 0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e } };
static const GUID MY_IID_IKsPropertySet       = { 0x31efac30, 0x515c, 0x11d0, { 0xa9, 0xaa, 0x00, 0xaa, 0x00, 0x61, 0xbe, 0x93 } };
static const GUID MY_CLSID_DirectSoundPrivate = { 0x11AB3EC0, 0x25EC, 0x11D1, { 0xA4, 0xD8, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA } };
static const GUID MY_DSPROPSETID_DSDevice     = { 0x84624F82, 0x25EC, 0x11D1, { 0xA4, 0xD8, 0x00, 0xC0, 0x4F, 0xC2, 0x8A, 0xCA } };
static const GUID MY_KSDATAFORMAT_PCM         = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID MY_GUID_DSFX_GARGLE         = { 0xDAFD8210, 0x5711, 0x4B91, { 0x9F, 0xE3, 0xF7, 0x5B, 0x7A, 0xE2, 0x79, 0xBF } };
static const GUID MY_MEDIATYPE_Audio          = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID MY_MEDIASUBTYPE_PCM         = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID MY_MEDIASUBTYPE_IEEE_FLOAT  = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID MY_FORMAT_WaveFormatEx      = { 0x05589F81, 0xC356, 0x11CE, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };
static const GUID MY_IID_IMediaObject         = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID MY_IID_IMediaObjectInPlace  = { 0x651B9AD0, 0x0FC7, 0x4AA9, { 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID MY_CLSID_H14C_DMO           = { 0x77140012, 0x1440, 0x4c12, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x12 } };
static const GUID MY_IID_IMediaDeviceStatics  = { 0xAA2D9A40, 0x909F, 0x4BBA, { 0xBF, 0x8B, 0x0C, 0x0D, 0x29, 0x6F, 0x14, 0xF0 } };

typedef HRESULT (WINAPI *pfn_DirectSoundCreate8)(const GUID *, IDirectSound8 **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectSoundCaptureCreate8)(const GUID *, IDirectSoundCapture **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectSoundEnumerateW)(LPDSENUMCALLBACKW, LPVOID);
typedef HRESULT (WINAPI *pfn_DirectSoundEnumerateA)(LPDSENUMCALLBACKA, LPVOID);
typedef HRESULT (WINAPI *pfn_DirectSoundCaptureEnumerateW)(LPDSENUMCALLBACKW, LPVOID);
typedef HRESULT (WINAPI *pfn_DirectSoundCaptureEnumerateA)(LPDSENUMCALLBACKA, LPVOID);
typedef HRESULT (WINAPI *pfn_DllGetClassObject)(REFCLSID, REFIID, LPVOID *);
typedef DWORD   (WINAPI *pfn_modMessage)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
typedef DWORD   (WINAPI *pfn_midMessage)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
typedef HRESULT (WINAPI *pfn_ActivateAudioInterfaceAsync)(LPCWSTR, REFIID, PROPVARIANT *, IActivateAudioInterfaceCompletionHandler *, IActivateAudioInterfaceAsyncOperation **);
typedef HRESULT (WINAPI *pfn_RoGetActivationFactory)(HSTRING, REFIID, void **);
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING);

static pfn_DirectSoundCreate8 pDirectSoundCreate8;
static pfn_DirectSoundCaptureCreate8 pDirectSoundCaptureCreate8;
static pfn_DirectSoundEnumerateW pDirectSoundEnumerateW;
static pfn_DirectSoundEnumerateA pDirectSoundEnumerateA;
static pfn_DirectSoundCaptureEnumerateW pDirectSoundCaptureEnumerateW;
static pfn_DirectSoundCaptureEnumerateA pDirectSoundCaptureEnumerateA;
static pfn_DllGetClassObject pDsDllGetClassObject;
static pfn_DllGetClassObject pMmDllGetClassObject;
static pfn_DllGetClassObject pAsDllGetClassObject;
static pfn_modMessage pModMessage;
static pfn_midMessage pMidMessage;
static pfn_ActivateAudioInterfaceAsync pActivateAudioInterfaceAsync;

static void make_wfx(WAVEFORMATEX *w, WORD tag, DWORD rate, WORD bits, WORD ch)
{
    memset(w, 0, sizeof(*w));
    w->wFormatTag = tag;
    w->nChannels = ch;
    w->nSamplesPerSec = rate;
    w->wBitsPerSample = bits;
    w->nBlockAlign = (WORD)(ch * bits / 8);
    w->nAvgBytesPerSec = rate * w->nBlockAlign;
}

/* ================================================================== Custom DMO for H14C-12 unwind leak test */

typedef struct H14Dmo H14Dmo;
typedef struct {
    const IMediaObjectInPlaceVtbl *lpVtbl;
    H14Dmo *parent;
} H14DmoIP;

struct H14Dmo {
    const IMediaObjectVtbl *lpVtbl;
    H14DmoIP ip;
    LONG refs;
    int raise_in_settype;
    int raise_in_release;
};

static volatile LONG g_dmo_alive;
static volatile LONG g_dmo_created;
static volatile LONG g_dmo_mode; /* 0: idx==2 raises in SetInputType; 1: raises in final Release */

static ULONG WINAPI dmo_addref(IMediaObject *This)
{
    H14Dmo *d = (H14Dmo *)This;
    return (ULONG)InterlockedIncrement(&d->refs);
}
static ULONG WINAPI dmo_release(IMediaObject *This)
{
    H14Dmo *d = (H14Dmo *)This;
    ULONG r = (ULONG)InterlockedDecrement(&d->refs);
    if (!r) {
        int do_raise = d->raise_in_release;
        InterlockedDecrement(&g_dmo_alive);
        free(d);
        if (do_raise)
            RaiseException(EXC_H14C_SEH, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI dmo_qi(IMediaObject *This, REFIID riid, void **out)
{
    H14Dmo *d = (H14Dmo *)This;
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &MY_IID_IUnknown) || IsEqualGUID(riid, &MY_IID_IMediaObject)) {
        dmo_addref(This);
        *out = This;
        return S_OK;
    }
    if (IsEqualGUID(riid, &MY_IID_IMediaObjectInPlace)) {
        dmo_addref(This);
        *out = &d->ip;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI dmo_set_in_type(IMediaObject *This, DWORD idx, const DMO_MEDIA_TYPE *mt, DWORD flags)
{
    H14Dmo *d = (H14Dmo *)This;
    (void)idx; (void)mt; (void)flags;
    if (d->raise_in_settype)
        RaiseException(EXC_H14C_SEH, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI dmo_set_out_type(IMediaObject *This, DWORD idx, const DMO_MEDIA_TYPE *mt, DWORD flags)
{
    (void)This; (void)idx; (void)mt; (void)flags;
    return S_OK;
}
static HRESULT WINAPI dmo_notimpl(void) { return E_NOTIMPL; }

static HRESULT WINAPI dmoip_qi(IMediaObjectInPlace *This, REFIID riid, void **out)
{
    H14DmoIP *ip = (H14DmoIP *)This;
    return dmo_qi((IMediaObject *)ip->parent, riid, out);
}
static ULONG WINAPI dmoip_addref(IMediaObjectInPlace *This)
{
    H14DmoIP *ip = (H14DmoIP *)This;
    return dmo_addref((IMediaObject *)ip->parent);
}
static ULONG WINAPI dmoip_release(IMediaObjectInPlace *This)
{
    H14DmoIP *ip = (H14DmoIP *)This;
    return dmo_release((IMediaObject *)ip->parent);
}
static HRESULT WINAPI dmoip_process(IMediaObjectInPlace *This, ULONG sz, BYTE *data, REFERENCE_TIME start, DWORD flags)
{
    (void)This; (void)sz; (void)data; (void)start; (void)flags;
    return S_OK;
}
static HRESULT WINAPI dmoip_clone(IMediaObjectInPlace *This, IMediaObjectInPlace **out)
{
    (void)This; if (out) *out = NULL; return E_NOTIMPL;
}
static HRESULT WINAPI dmoip_latency(IMediaObjectInPlace *This, REFERENCE_TIME *lat)
{
    (void)This; if (lat) *lat = 0; return S_OK;
}

static const IMediaObjectInPlaceVtbl g_dmoip_vtbl = {
    dmoip_qi, dmoip_addref, dmoip_release, dmoip_process, dmoip_clone, dmoip_latency
};
static const IMediaObjectVtbl g_dmo_vtbl = {
    dmo_qi, dmo_addref, dmo_release,
    (void *)dmo_notimpl, (void *)dmo_notimpl, (void *)dmo_notimpl, (void *)dmo_notimpl, (void *)dmo_notimpl,
    dmo_set_in_type, dmo_set_out_type,
    (void *)dmo_notimpl, (void *)dmo_notimpl, (void *)dmo_notimpl, (void *)dmo_notimpl, (void *)dmo_notimpl,
    (void *)dmo_notimpl, (void *)dmo_notimpl, (void *)dmo_notimpl, (void *)dmo_notimpl, (void *)dmo_notimpl,
    (void *)dmo_notimpl, (void *)dmo_notimpl, (void *)dmo_notimpl
};

typedef struct {
    const IClassFactoryVtbl *lpVtbl;
} H14DmoCF;
static HRESULT WINAPI cf_qi(IClassFactory *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &MY_IID_IUnknown) || IsEqualGUID(riid, &MY_IID_IClassFactory)) { *out = This; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *This) { (void)This; return 2; }
static ULONG WINAPI cf_release(IClassFactory *This) { (void)This; return 1; }
static HRESULT WINAPI cf_create(IClassFactory *This, IUnknown *outer, REFIID riid, void **out)
{
    (void)This;
    if (outer) return CLASS_E_NOAGGREGATION;
    H14Dmo *d = (H14Dmo *)calloc(1, sizeof(*d));
    if (!d) return E_OUTOFMEMORY;
    d->lpVtbl = &g_dmo_vtbl;
    d->ip.lpVtbl = &g_dmoip_vtbl;
    d->ip.parent = d;
    d->refs = 1;
    LONG idx = InterlockedIncrement(&g_dmo_created);
    LONG mode = InterlockedCompareExchange(&g_dmo_mode, 0, 0);
    d->raise_in_settype = (mode == 0 && idx == 2); /* 2nd instance unwinds via SEH */
    d->raise_in_release = (mode == 1);             /* unwinds via SEH on final Release */
    InterlockedIncrement(&g_dmo_alive);
    HRESULT hr = dmo_qi((IMediaObject *)d, riid, out);
    dmo_release((IMediaObject *)d);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *This, BOOL lock) { (void)This; (void)lock; return S_OK; }
static const IClassFactoryVtbl g_dmo_cf_vtbl = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static H14DmoCF g_dmo_cf = { &g_dmo_cf_vtbl };

/* ================================================================== H14C-4 & H14C-16: Format probing, OOB cbSize, CaptureBuffer::GetFormat */

static void test_h14c4_and_16_formats(void)
{
    IDirectSound8 *ds = NULL;
    HRESULT hr = pDirectSoundCreate8(NULL, &ds, NULL);
    NEED(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);

    HWND hwnd = GetDesktopWindow();
    hr = IDirectSound8_SetCooperativeLevel(ds, hwnd, DSSCL_PRIORITY);
    CHECK(hr == DS_OK, "SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);

    /* 4a: CreateSoundBuffer with unprobed PAGE_NOACCESS lpwfxFormat */
    DSBUFFERDESC d;
    memset(&d, 0, sizeof(d));
    d.dwSize = sizeof(d);
    d.dwBufferBytes = 4096;
    d.lpwfxFormat = (WAVEFORMATEX *)g_noaccess;
    IDirectSoundBuffer *b = (IDirectSoundBuffer *)1;
    int caught = CATCH_EXC(hr = IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-4a: CreateSoundBuffer(NOACCESS lpwfxFormat) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    /* 4b: WAVE_FORMAT_IEEE_FLOAT with cbSize=60000 right at the end of g_rw_page (18 bytes before PAGE_NOACCESS) */
    WAVEFORMATEX *edge_wf = (WAVEFORMATEX *)(g_noaccess - sizeof(WAVEFORMATEX));
    make_wfx(edge_wf, WAVE_FORMAT_IEEE_FLOAT, 48000, 32, 2);
    edge_wf->cbSize = 60000;
    d.lpwfxFormat = edge_wf;
    d.dwBufferBytes = 8192;
    b = NULL;
    caught = CATCH_EXC(hr = IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL));
    CHECK(!caught && hr == DS_OK && b != NULL, "H14C-4b: CreateSoundBuffer(IEEE_FLOAT cbSize=60000 at page edge) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
    if (b) {
        WAVEFORMATEX got;
        DWORD written = 0;
        hr = IDirectSoundBuffer_GetFormat(b, &got, sizeof(got), &written);
        CHECK(hr == DS_OK && written == sizeof(WAVEFORMATEX) && got.cbSize == 0,
              "H14C-4b: GetFormat hr=0x%08lx written=%lu cbSize=%u", (unsigned long)hr, (unsigned long)written, got.cbSize);
        /* Also check Buffer::GetFormat unwritable pointers */
        caught = CATCH_EXC(hr = IDirectSoundBuffer_GetFormat(b, (WAVEFORMATEX *)g_noaccess, sizeof(got), &written));
        CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-4b: Buffer::GetFormat(NOACCESS out) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
        caught = CATCH_EXC(hr = IDirectSoundBuffer_GetFormat(b, NULL, 0, (DWORD *)g_noaccess));
        CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-4b: Buffer::GetFormat(NOACCESS written) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
        IDirectSoundBuffer_Release(b);
    }

    /* 4c: WAVE_FORMAT_EXTENSIBLE with cbSize=22 where extra 22 bytes fall in PAGE_NOACCESS */
    make_wfx(edge_wf, WAVE_FORMAT_EXTENSIBLE, 48000, 16, 2);
    edge_wf->cbSize = 22;
    d.lpwfxFormat = edge_wf;
    b = NULL;
    caught = CATCH_EXC(hr = IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-4c: CreateSoundBuffer(EXTENSIBLE truncated at page edge) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    /* 4d: WAVE_FORMAT_EXTENSIBLE with cbSize=sizeof(WAVEFORMATEXTENSIBLE) (40) placed exactly 40 bytes before PAGE_NOACCESS */
    WAVEFORMATEXTENSIBLE *edge_ext = (WAVEFORMATEXTENSIBLE *)(g_noaccess - sizeof(WAVEFORMATEXTENSIBLE));
    memset(edge_ext, 0, sizeof(*edge_ext));
    make_wfx(&edge_ext->Format, WAVE_FORMAT_EXTENSIBLE, 48000, 16, 2);
    edge_ext->Format.cbSize = sizeof(WAVEFORMATEXTENSIBLE);
    edge_ext->Samples.wValidBitsPerSample = 16;
    edge_ext->dwChannelMask = 0x3;
    edge_ext->SubFormat = MY_KSDATAFORMAT_PCM;
    d.lpwfxFormat = &edge_ext->Format;
    b = NULL;
    caught = CATCH_EXC(hr = IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL));
    CHECK(!caught && hr == DS_OK && b != NULL, "H14C-4d: CreateSoundBuffer(EXTENSIBLE cbSize=40 at 40B page edge) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
    if (b) {
        WAVEFORMATEXTENSIBLE got_ext;
        DWORD written = 0;
        hr = IDirectSoundBuffer_GetFormat(b, &got_ext.Format, sizeof(got_ext), &written);
        CHECK(hr == DS_OK && written == sizeof(WAVEFORMATEXTENSIBLE) && got_ext.Format.cbSize == 22,
              "H14C-4d: GetFormat hr=0x%08lx written=%lu cbSize=%u", (unsigned long)hr, (unsigned long)written, got_ext.Format.cbSize);
        IDirectSoundBuffer_Release(b);
    }

    /* 4e: Primary Buffer::SetFormat probes and edge IEEE_FLOAT cbSize */
    DSBUFFERDESC pd;
    memset(&pd, 0, sizeof(pd));
    pd.dwSize = sizeof(pd);
    pd.dwFlags = DSBCAPS_PRIMARYBUFFER;
    IDirectSoundBuffer *prim = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &pd, &prim, NULL);
    CHECK(hr == DS_OK && prim != NULL, "CreateSoundBuffer(primary) hr=0x%08lx", (unsigned long)hr);
    if (prim) {
        caught = CATCH_EXC(hr = IDirectSoundBuffer_SetFormat(prim, (const WAVEFORMATEX *)g_noaccess));
        CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-4e: SetFormat(NOACCESS) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

        make_wfx(edge_wf, WAVE_FORMAT_IEEE_FLOAT, 48000, 32, 2);
        edge_wf->cbSize = 60000;
        caught = CATCH_EXC(hr = IDirectSoundBuffer_SetFormat(prim, edge_wf));
        CHECK(!caught && hr == DS_OK, "H14C-4e: SetFormat(IEEE_FLOAT cbSize=60000 at page edge) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

        make_wfx(edge_wf, WAVE_FORMAT_ALAW, 8000, 8, 1);
        edge_wf->cbSize = 100;
        caught = CATCH_EXC(hr = IDirectSoundBuffer_SetFormat(prim, edge_wf));
        CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-4e: SetFormat(ALAW cbSize=100 at page edge) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

        IDirectSoundBuffer_Release(prim);
    }

    IDirectSound8_Release(ds);

    /* 4f + H14C-16: DirectSoundCapture CreateCaptureBuffer & CaptureBuffer::GetFormat */
    IDirectSoundCapture *dsc = NULL;
    hr = pDirectSoundCaptureCreate8(NULL, &dsc, NULL);
    NEED(hr == DS_OK && dsc != NULL, "DirectSoundCaptureCreate8 hr=0x%08lx", (unsigned long)hr);

    IDirectSoundCaptureBuffer *cb = NULL;
    caught = CATCH_EXC(hr = IDirectSoundCapture_CreateCaptureBuffer(dsc, (const DSCBUFFERDESC *)g_noaccess, &cb, NULL));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-4f: CreateCaptureBuffer(NOACCESS desc) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    DSCBUFFERDESC cd;
    memset(&cd, 0, sizeof(cd));
    cd.dwSize = sizeof(cd);
    cd.dwBufferBytes = 4096;
    cd.lpwfxFormat = (WAVEFORMATEX *)g_noaccess;
    caught = CATCH_EXC(hr = IDirectSoundCapture_CreateCaptureBuffer(dsc, &cd, &cb, NULL));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-4f: CreateCaptureBuffer(NOACCESS lpwfxFormat) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    make_wfx(edge_wf, WAVE_FORMAT_IEEE_FLOAT, 48000, 32, 2);
    edge_wf->cbSize = 60000;
    cd.lpwfxFormat = edge_wf;
    cd.dwBufferBytes = 8192;
    cb = NULL;
    caught = CATCH_EXC(hr = IDirectSoundCapture_CreateCaptureBuffer(dsc, &cd, &cb, NULL));
    CHECK(!caught && hr == DS_OK && cb != NULL, "H14C-4f: CreateCaptureBuffer(IEEE_FLOAT cbSize=60000 at page edge) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
    if (cb) {
        WAVEFORMATEX got;
        DWORD written = 0xdeadbeef;
        /* H14C-16: size < need must return DSERR_INVALIDPARAM (not truncate with DS_OK) */
        hr = IDirectSoundCaptureBuffer_GetFormat(cb, &got, 4, &written);
        CHECK(hr == DSERR_INVALIDPARAM && written == 0,
              "H14C-16: CaptureBuffer::GetFormat(size=4) hr=0x%08lx written=%lu", (unsigned long)hr, (unsigned long)written);

        /* H14C-16: unwritable out / written probes */
        caught = CATCH_EXC(hr = IDirectSoundCaptureBuffer_GetFormat(cb, (WAVEFORMATEX *)g_noaccess, sizeof(got), &written));
        CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-16: CaptureBuffer::GetFormat(NOACCESS out) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

        caught = CATCH_EXC(hr = IDirectSoundCaptureBuffer_GetFormat(cb, NULL, 0, (DWORD *)g_noaccess));
        CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-16: CaptureBuffer::GetFormat(NOACCESS written) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

        /* Normal full GetFormat */
        written = 0;
        hr = IDirectSoundCaptureBuffer_GetFormat(cb, &got, sizeof(got), &written);
        CHECK(hr == DS_OK && written == sizeof(WAVEFORMATEX) && got.cbSize == 0,
              "H14C-16: CaptureBuffer::GetFormat(full) hr=0x%08lx written=%lu cbSize=%u", (unsigned long)hr, (unsigned long)written, got.cbSize);

        IDirectSoundCaptureBuffer_Release(cb);
    }
    IDirectSoundCapture_Release(dsc);
}

/* ================================================================== H14C-12: Buffer::SetFX probes, dwSize, count, SEH unwind leak */

static void test_h14c12_setfx(void)
{
    IDirectSound8 *ds = NULL;
    HRESULT hr = pDirectSoundCreate8(NULL, &ds, NULL);
    NEED(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    IDirectSound8_SetCooperativeLevel(ds, GetDesktopWindow(), DSSCL_PRIORITY);

    WAVEFORMATEX wf;
    make_wfx(&wf, WAVE_FORMAT_PCM, 48000, 16, 2);
    DSBUFFERDESC d;
    memset(&d, 0, sizeof(d));
    d.dwSize = sizeof(d);
    d.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_LOCSOFTWARE;
    d.dwBufferBytes = wf.nAvgBytesPerSec / 2; /* 500 ms */
    d.lpwfxFormat = &wf;

    IDirectSoundBuffer *b = NULL;
    IDirectSoundBuffer8 *b8 = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &d, &b, NULL);
    NEED(hr == DS_OK && b != NULL, "CreateSoundBuffer(CTRLFX) hr=0x%08lx", (unsigned long)hr);
    hr = IDirectSoundBuffer_QueryInterface(b, &MY_IID_IDirectSoundBuffer8, (void **)&b8);
    IDirectSoundBuffer_Release(b);
    NEED(hr == DS_OK && b8 != NULL, "QI IDirectSoundBuffer8 hr=0x%08lx", (unsigned long)hr);

    DSEFFECTDESC ed;
    memset(&ed, 0, sizeof(ed));
    ed.dwSize = sizeof(ed);
    ed.guidDSFXClass = MY_GUID_DSFX_GARGLE;
    DWORD res = 0;

    /* Unprobed desc */
    int caught = CATCH_EXC(hr = IDirectSoundBuffer8_SetFX(b8, 1, (DSEFFECTDESC *)g_noaccess, NULL));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-12: SetFX(NOACCESS desc) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    /* Unprobed results */
    caught = CATCH_EXC(hr = IDirectSoundBuffer8_SetFX(b8, 1, &ed, (DWORD *)g_noaccess));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-12: SetFX(NOACCESS results) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    /* Invalid dwSize */
    DSEFFECTDESC bad_sz = ed;
    bad_sz.dwSize = 4;
    hr = IDirectSoundBuffer8_SetFX(b8, 1, &bad_sz, &res);
    CHECK(hr == DSERR_INVALIDPARAM, "H14C-12: SetFX(dwSize=4) hr=0x%08lx", (unsigned long)hr);

    /* Overflowing / excessive count */
    hr = IDirectSoundBuffer8_SetFX(b8, 0x40000001u, &ed, NULL);
    CHECK(hr == DSERR_INVALIDPARAM, "H14C-12: SetFX(huge count) hr=0x%08lx", (unsigned long)hr);

    /* SEH unwind COM leak test: 2 custom guest DMOs; #1 succeeds, #2 raises SEH in SetInputType */
    DWORD reg_cookie = 0;
    hr = CoRegisterClassObject(&MY_CLSID_H14C_DMO, (IUnknown *)&g_dmo_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg_cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK) {
        DSEFFECTDESC two[2];
        DWORD two_res[2] = { 0, 0 };
        memset(two, 0, sizeof(two));
        two[0].dwSize = two[1].dwSize = sizeof(DSEFFECTDESC);
        two[0].guidDSFXClass = MY_CLSID_H14C_DMO;
        two[1].guidDSFXClass = MY_CLSID_H14C_DMO;
        InterlockedExchange(&g_dmo_alive, 0);
        InterlockedExchange(&g_dmo_created, 0);
        InterlockedExchange(&g_dmo_mode, 0);

        caught = CATCH_EXC(IDirectSoundBuffer8_SetFX(b8, 2, two, two_res));
        CHECK(caught && g_last_exc == EXC_H14C_SEH, "H14C-12: SetFX SEH unwind caught=%d exc=0x%08lx", caught, (unsigned long)g_last_exc);
        CHECK(InterlockedCompareExchange(&g_dmo_alive, 0, 0) == 0,
              "H14C-12: SetFX SEH unwind leaked DMO COM ref (alive=%ld)", (long)g_dmo_alive);

        /* Failure-cleanup SEH unwind: effect #0 raises SEH in Release when effect #1 is unknown CLSID */
        two[1].guidDSFXClass = GUID_NULL;
        two_res[0] = two_res[1] = 0;
        InterlockedExchange(&g_dmo_alive, 0);
        InterlockedExchange(&g_dmo_created, 0);
        InterlockedExchange(&g_dmo_mode, 1);
        caught = CATCH_EXC(IDirectSoundBuffer8_SetFX(b8, 2, two, two_res));
        CHECK(caught && g_last_exc == EXC_H14C_SEH && two_res[0] == DSFXR_PRESENT && two_res[1] == DSFXR_UNKNOWN,
              "H14C-12: SetFX failure-cleanup Release SEH caught=%d exc=0x%08lx r0=%lu r1=%lu",
              caught, (unsigned long)g_last_exc, (unsigned long)two_res[0], (unsigned long)two_res[1]);
        CHECK(InterlockedCompareExchange(&g_dmo_alive, 0, 0) == 0,
              "H14C-12: SetFX failure-cleanup alive=%ld", (long)g_dmo_alive);
        InterlockedExchange(&g_dmo_mode, 0);
        CoRevokeClassObject(reg_cookie);
    }

    /* AcquireResources probes & i386 count*sizeof(DWORD) overflow guard on LOCDEFER buffer */
    DSBUFFERDESC ld = d;
    ld.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_LOCDEFER;
    IDirectSoundBuffer *lb = NULL;
    IDirectSoundBuffer8 *lb8 = NULL;
    if (IDirectSound8_CreateSoundBuffer(ds, &ld, &lb, NULL) == DS_OK && lb) {
        if (IDirectSoundBuffer_QueryInterface(lb, &MY_IID_IDirectSoundBuffer8, (void **)&lb8) == DS_OK && lb8) {
            CHECK(IDirectSoundBuffer8_SetFX(lb8, 1, &ed, &res) == DS_OK, "H14C-12: LOCDEFER SetFX");
            caught = CATCH_EXC(hr = IDirectSoundBuffer8_AcquireResources(lb8, 0, 1, (DWORD *)g_noaccess));
            CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-12: AcquireResources(NOACCESS results) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
            hr = IDirectSoundBuffer8_AcquireResources(lb8, 0, 0x40000001u, &res);
            CHECK(hr == DSERR_INVALIDPARAM, "H14C-12: AcquireResources(overflow count) hr=0x%08lx", (unsigned long)hr);
            IDirectSoundBuffer8_Release(lb8);
        }
        IDirectSoundBuffer_Release(lb);
    }

    IDirectSoundBuffer8_Release(b8);
    IDirectSound8_Release(ds);
}

/* ================================================================== H14C-13: enumerate & PrivateProps::Get */

static BOOL CALLBACK enum_raise_w(LPGUID g, LPCWSTR desc, LPCWSTR mod, LPVOID ctx)
{
    (void)g; (void)desc; (void)mod; (void)ctx;
    RaiseException(EXC_H14C_SEH, 0, 0, NULL);
    return TRUE;
}
static BOOL CALLBACK enum_count_w(LPGUID g, LPCWSTR desc, LPCWSTR mod, LPVOID ctx)
{
    (void)g; (void)desc; (void)mod;
    (*(int *)ctx)++;
    return TRUE;
}
static BOOL WINAPI priv_enum_raise(void *desc, void *ctx)
{
    (void)desc; (void)ctx;
    RaiseException(EXC_H14C_SEH, 0, 0, NULL);
    return TRUE;
}

typedef struct { char *DeviceName; int DataFlow; GUID DeviceId; } H14WaveMapA;
typedef struct { WCHAR *DeviceName; int DataFlow; GUID DeviceId; } H14WaveMapW;
typedef struct { int Type, DataFlow; GUID DeviceId; WCHAR *Description, *Module, *Interface; ULONG WaveDeviceId; } H14DescW;
typedef struct { void *Callback; void *Context; } H14EnumData;

static void test_h14c13_enum_and_privprops(void)
{
    /* Readable, non-executable callback page */
    memset(g_rw_page, 0xC3, 64);

    HRESULT hr = S_OK;
    int caught = CATCH_EXC(hr = pDirectSoundEnumerateW((LPDSENUMCALLBACKW)g_rw_page, NULL));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-13: DirectSoundEnumerateW(NX cb) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    caught = CATCH_EXC(hr = pDirectSoundEnumerateA((LPDSENUMCALLBACKA)g_rw_page, NULL));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-13: DirectSoundEnumerateA(NX cb) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    caught = CATCH_EXC(hr = pDirectSoundCaptureEnumerateW((LPDSENUMCALLBACKW)g_rw_page, NULL));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-13: DirectSoundCaptureEnumerateW(NX cb) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    caught = CATCH_EXC(hr = pDirectSoundCaptureEnumerateA((LPDSENUMCALLBACKA)g_rw_page, NULL));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-13: DirectSoundCaptureEnumerateA(NX cb) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    /* DirectSoundEnumerateW SEH unwind under AppCall */
    caught = CATCH_EXC(pDirectSoundEnumerateW(enum_raise_w, NULL));
    CHECK(caught && g_last_exc == EXC_H14C_SEH, "H14C-13: DirectSoundEnumerateW SEH unwind caught=%d exc=0x%08lx", caught, (unsigned long)g_last_exc);

    int cnt = 0;
    hr = pDirectSoundEnumerateW(enum_count_w, &cnt);
    CHECK(hr == DS_OK && cnt >= 1, "H14C-13: DirectSoundEnumerateW post-unwind hr=0x%08lx cnt=%d", (unsigned long)hr, cnt);

    /* PrivateProps::Get */
    IClassFactory *cf = NULL;
    hr = pDsDllGetClassObject(&MY_CLSID_DirectSoundPrivate, &MY_IID_IClassFactory, (void **)&cf);
    NEED(hr == S_OK && cf != NULL, "dsound DllGetClassObject(DirectSoundPrivate) hr=0x%08lx", (unsigned long)hr);
    IKsPropertySet *ps = NULL;
    hr = IClassFactory_CreateInstance(cf, NULL, &MY_IID_IKsPropertySet, (void **)&ps);
    IClassFactory_Release(cf);
    NEED(hr == S_OK && ps != NULL, "CreateInstance(PrivateProps) hr=0x%08lx", (unsigned long)hr);

    /* Unprobed ret */
    H14DescW dw;
    memset(&dw, 0, sizeof(dw));
    caught = CATCH_EXC(hr = IKsPropertySet_Get(ps, &MY_DSPROPSETID_DSDevice, 6, NULL, 0, &dw, sizeof(dw), (ULONG *)g_noaccess));
    CHECK(!caught && hr == E_POINTER, "H14C-13: PrivateProps::Get(NOACCESS ret) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    /* Unprobed data */
    caught = CATCH_EXC(hr = IKsPropertySet_Get(ps, &MY_DSPROPSETID_DSDevice, 6, NULL, 0, g_noaccess, sizeof(dw), NULL));
    CHECK(!caught && (hr == E_INVALIDARG || hr == E_POINTER), "H14C-13: PrivateProps::Get(NOACCESS data) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    /* Unprobed DeviceName in WAVEDEVICEMAPPING_A / W */
    H14WaveMapA wma = { (char *)g_noaccess, 0, { 0 } };
    caught = CATCH_EXC(hr = IKsPropertySet_Get(ps, &MY_DSPROPSETID_DSDevice, 1, NULL, 0, &wma, sizeof(wma), NULL));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-13: PrivateProps::Get(WAVEMAP_A NOACCESS name) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    H14WaveMapW wmw = { (WCHAR *)g_noaccess, 0, { 0 } };
    caught = CATCH_EXC(hr = IKsPropertySet_Get(ps, &MY_DSPROPSETID_DSDevice, 4, NULL, 0, &wmw, sizeof(wmw), NULL));
    CHECK(!caught && hr == DSERR_INVALIDPARAM, "H14C-13: PrivateProps::Get(WAVEMAP_W NOACCESS name) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    /* Non-executable callback in ENUMERATE_W */
    H14EnumData ed = { g_rw_page, NULL };
    caught = CATCH_EXC(hr = IKsPropertySet_Get(ps, &MY_DSPROPSETID_DSDevice, 8, NULL, 0, &ed, sizeof(ed), NULL));
    CHECK(!caught && hr == E_INVALIDARG, "H14C-13: PrivateProps::Get(ENUMERATE_W NX cb) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

    /* SEH unwind inside ENUMERATE_W callback */
    ed.Callback = (void *)priv_enum_raise;
    caught = CATCH_EXC(IKsPropertySet_Get(ps, &MY_DSPROPSETID_DSDevice, 8, NULL, 0, &ed, sizeof(ed), NULL));
    CHECK(caught && g_last_exc == EXC_H14C_SEH, "H14C-13: PrivateProps::Get(ENUMERATE_W SEH) caught=%d exc=0x%08lx", caught, (unsigned long)g_last_exc);

    /* Unaligned DESCRIPTION_W buffer */
    BYTE unal[sizeof(H14DescW) + 8];
    memset(unal, 0, sizeof(unal));
    ULONG ret = 0;
    hr = IKsPropertySet_Get(ps, &MY_DSPROPSETID_DSDevice, 6, NULL, 0, unal + 1, sizeof(H14DescW), &ret);
    CHECK(hr == S_OK && ret == sizeof(H14DescW), "H14C-13: PrivateProps::Get(unaligned DESCRIPTION_W) hr=0x%08lx ret=%lu", (unsigned long)hr, (unsigned long)ret);

    IKsPropertySet_Release(ps);
}

/* ================================================================== H14C-8 & H14C-10: mmdevapi modMessage NX callback + re-entrant MODM_CLOSE */

typedef struct { HANDLE hMidi; DWORD_PTR callback, instance, devnode; } H14MidiOpenDesc;
enum { H14_MODM_OPEN = 3, H14_MODM_CLOSE = 4, H14_MIDM_OPEN = 55, H14_MIDM_CLOSE = 56 };

static volatile DWORD_PTR g_reent_user;
static volatile DWORD g_reent_close_res;
static volatile int g_reent_called;

static void CALLBACK reent_modm_cb(HANDLE h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p1; (void)p2;
    if (msg == MOM_CLOSE && !g_reent_called) {
        g_reent_called = 1;
        g_reent_close_res = pModMessage(0, H14_MODM_CLOSE, g_reent_user, 0, 0);
    }
}

static void test_h14c8_and_10_modmessage(void)
{
    NEED(pModMessage != NULL, "mmdevapi!modMessage export");
    if (midiOutGetNumDevs() == 0) {
        CHECK(0, "expected >= 1 midiOut device");
        return;
    }

    /* H14C-8: CALLBACK_FUNCTION pointing to readable non-executable data page must NOT fault */
    memset(g_rw_page, 0xC3, 64);
    DWORD_PTR user = 0;
    H14MidiOpenDesc desc = { (HANDLE)0x1234, (DWORD_PTR)g_rw_page, 0, 0 };
    DWORD r = 0;
    int caught = CATCH_EXC(r = pModMessage(0, H14_MODM_OPEN, (DWORD_PTR)&user, (DWORD_PTR)&desc, CALLBACK_FUNCTION));
    CHECK(!caught && r == MMSYSERR_NOERROR && user != 0,
          "H14C-8: modMessage(MODM_OPEN, NX cb) caught=%d r=%lu user=%p", caught, (unsigned long)r, (void *)user);
    if (user) {
        caught = CATCH_EXC(r = pModMessage(0, H14_MODM_CLOSE, user, 0, 0));
        CHECK(!caught && r == MMSYSERR_NOERROR, "H14C-8: modMessage(MODM_CLOSE, NX cb) caught=%d r=%lu", caught, (unsigned long)r);
    }

    /* H14C-10: Re-entrant MODM_CLOSE inside MOM_CLOSE callback must fail with MMSYSERR_INVALHANDLE (no double-free) */
    user = 0;
    g_reent_called = 0;
    g_reent_close_res = 0xdeadbeef;
    desc.callback = (DWORD_PTR)reent_modm_cb;
    r = pModMessage(0, H14_MODM_OPEN, (DWORD_PTR)&user, (DWORD_PTR)&desc, CALLBACK_FUNCTION);
    NEED(r == MMSYSERR_NOERROR && user != 0, "H14C-10: MODM_OPEN r=%lu", (unsigned long)r);
    g_reent_user = user;
    r = pModMessage(0, H14_MODM_CLOSE, user, 0, 0);
    CHECK(r == MMSYSERR_NOERROR, "H14C-10: outer MODM_CLOSE r=%lu", (unsigned long)r);
    CHECK(g_reent_called == 1 && g_reent_close_res == MMSYSERR_INVALHANDLE,
          "H14C-10: re-entrant MODM_CLOSE called=%d res=%lu (want %u)",
          g_reent_called, (unsigned long)g_reent_close_res, (unsigned)MMSYSERR_INVALHANDLE);
}

/* ================================================================== H14C-9: mmdevapi/audioses DllGetClassObject, ActivateAudioInterfaceAsync, MediaDevice */

typedef struct {
    const IActivateAudioInterfaceCompletionHandlerVtbl *lpVtbl;
    LONG refs;
    HANDLE ev;
    int mode; /* 0=normal, 1=raise in AddRef, 2=raise in Release */
    HRESULT sta_hr;
} H14ActHandler;

static HRESULT WINAPI ah_qi(IActivateAudioInterfaceCompletionHandler *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &MY_IID_IUnknown) || IsEqualGUID(riid, &IID_IActivateAudioInterfaceCompletionHandler)) {
        This->lpVtbl->AddRef(This);
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ah_addref(IActivateAudioInterfaceCompletionHandler *This)
{
    H14ActHandler *h = (H14ActHandler *)This;
    if (h->mode == 1) RaiseException(EXC_H14C_SEH, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&h->refs);
}
static ULONG WINAPI ah_release(IActivateAudioInterfaceCompletionHandler *This)
{
    H14ActHandler *h = (H14ActHandler *)This;
    ULONG r = (ULONG)InterlockedDecrement(&h->refs);
    if (h->mode == 2 && r == 1) RaiseException(EXC_H14C_SEH, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI ah_completed(IActivateAudioInterfaceCompletionHandler *This, IActivateAudioInterfaceAsyncOperation *op)
{
    H14ActHandler *h = (H14ActHandler *)This;
    (void)op;
    /* Verify MTA on worker thread */
    h->sta_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(h->sta_hr)) CoUninitialize();
    if (h->ev) SetEvent(h->ev);
    return S_OK;
}
static const IActivateAudioInterfaceCompletionHandlerVtbl g_ah_vtbl = { ah_qi, ah_addref, ah_release, ah_completed };

typedef struct {
    void *vtbl[4];
} H14BadVtbl;
typedef struct {
    H14BadVtbl *lpVtbl;
} H14BadObj;

typedef struct H14EvHandler H14EvHandler;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(H14EvHandler *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(H14EvHandler *);
    ULONG   (WINAPI *Release)(H14EvHandler *);
    HRESULT (WINAPI *Invoke)(H14EvHandler *, void *, void *);
} H14EvHandlerVtbl;
struct H14EvHandler {
    const H14EvHandlerVtbl *lpVtbl;
    LONG refs;
};
static HRESULT WINAPI evh_qi(H14EvHandler *This, REFIID riid, void **out)
{
    (void)riid; if (!out) return E_POINTER; *out = This; InterlockedIncrement(&This->refs); return S_OK;
}
static ULONG WINAPI evh_addref(H14EvHandler *This) { return (ULONG)InterlockedIncrement(&This->refs); }
static ULONG WINAPI evh_release(H14EvHandler *This) { return (ULONG)InterlockedDecrement(&This->refs); }
static HRESULT WINAPI evh_invoke(H14EvHandler *This, void *s, void *a) { (void)This; (void)s; (void)a; return S_OK; }
static const H14EvHandlerVtbl g_evh_vtbl = { evh_qi, evh_addref, evh_release, evh_invoke };

static void test_h14c9_mmdevapi(void)
{
    /* DllGetClassObject probes on mmdevapi.dll & audioses.dll */
    void *out = NULL;
    HRESULT hr = S_OK;
    int caught;
    if (pMmDllGetClassObject) {
        caught = CATCH_EXC(hr = pMmDllGetClassObject((REFCLSID)g_noaccess, &MY_IID_IClassFactory, &out));
        CHECK(!caught && hr == E_POINTER, "H14C-9: mmdevapi DllGetClassObject(NOACCESS clsid) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
        caught = CATCH_EXC(hr = pMmDllGetClassObject(&CLSID_MMDeviceEnumerator, (REFIID)g_noaccess, &out));
        CHECK(!caught && hr == E_POINTER, "H14C-9: mmdevapi DllGetClassObject(NOACCESS iid) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
        caught = CATCH_EXC(hr = pMmDllGetClassObject(&CLSID_MMDeviceEnumerator, &MY_IID_IClassFactory, (void **)g_noaccess));
        CHECK(!caught && hr == E_POINTER, "H14C-9: mmdevapi DllGetClassObject(NOACCESS out) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
    }
    if (pAsDllGetClassObject) {
        caught = CATCH_EXC(hr = pAsDllGetClassObject((REFCLSID)g_noaccess, &MY_IID_IClassFactory, &out));
        CHECK(!caught && hr == E_POINTER, "H14C-9: audioses DllGetClassObject(NOACCESS clsid) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
        caught = CATCH_EXC(hr = pAsDllGetClassObject(&IID_IAudioClient, (REFIID)g_noaccess, &out));
        CHECK(!caught && hr == E_POINTER, "H14C-9: audioses DllGetClassObject(NOACCESS iid) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
        caught = CATCH_EXC(hr = pAsDllGetClassObject(&IID_IAudioClient, &MY_IID_IClassFactory, (void **)g_noaccess));
        CHECK(!caught && hr == E_POINTER, "H14C-9: audioses DllGetClassObject(NOACCESS out) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
    }

    /* ActivateAudioInterfaceAsync with non-executable handler vtable slot */
    static const WCHAR render_iface[] = L"{e6327cad-dcec-4949-ae8a-991e976a79d2}";
    if (pActivateAudioInterfaceAsync) {
        H14BadVtbl bad_v = { { g_rw_page, g_rw_page, g_rw_page, g_rw_page } };
        H14BadObj bad_h = { &bad_v };
        IActivateAudioInterfaceAsyncOperation *op = NULL;
        caught = CATCH_EXC(hr = pActivateAudioInterfaceAsync(render_iface, &IID_IAudioClient, NULL,
                                                             (IActivateAudioInterfaceCompletionHandler *)&bad_h, &op));
        CHECK(!caught && hr == E_POINTER && op == NULL,
              "H14C-9: ActivateAudioInterfaceAsync(NX handler vtbl) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

        /* SEH unwind in handler->AddRef under AppCall */
        H14ActHandler ah = { &g_ah_vtbl, 1, NULL, 1, S_OK };
        op = NULL;
        caught = CATCH_EXC(pActivateAudioInterfaceAsync(render_iface, &IID_IAudioClient, NULL,
                                                        (IActivateAudioInterfaceCompletionHandler *)&ah, &op));
        CHECK(caught && g_last_exc == EXC_H14C_SEH, "H14C-9: ActivateAudioInterfaceAsync(AddRef SEH) caught=%d exc=0x%08lx", caught, (unsigned long)g_last_exc);

        /* Normal activation + MTA check + Release SEH unwind under AppCall */
        ah.mode = 0;
        ah.refs = 1;
        ah.ev = CreateEventW(NULL, FALSE, FALSE, NULL);
        op = NULL;
        hr = pActivateAudioInterfaceAsync(render_iface, &IID_IAudioClient, NULL,
                                          (IActivateAudioInterfaceCompletionHandler *)&ah, &op);
        CHECK(hr == S_OK && op != NULL, "H14C-9: ActivateAudioInterfaceAsync(normal) hr=0x%08lx", (unsigned long)hr);
        if (op) {
            DWORD w = WaitForSingleObject(ah.ev, 3000);
            CHECK(w == WAIT_OBJECT_0, "H14C-9: ActivateCompleted wait=%lu", (unsigned long)w);
            CHECK(ah.sta_hr == RPC_E_CHANGED_MODE, "H14C-9: worker apartment sta_hr=0x%08lx", (unsigned long)ah.sta_hr);
            /* Unwritable GetActivateResult out pointers */
            HRESULT r2 = S_OK; IUnknown *u2 = NULL;
            caught = CATCH_EXC(hr = IActivateAudioInterfaceAsyncOperation_GetActivateResult(op, (HRESULT *)g_noaccess, &u2));
            CHECK(!caught && hr == E_POINTER, "H14C-9: GetActivateResult(NOACCESS hr) caught=%d hr=0x%08lx", caught, (unsigned long)hr);
            caught = CATCH_EXC(hr = IActivateAudioInterfaceAsyncOperation_GetActivateResult(op, &r2, (IUnknown **)g_noaccess));
            CHECK(!caught && hr == E_POINTER, "H14C-9: GetActivateResult(NOACCESS out) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

            /* Wait until worker thread drops its reference on op (op refcount reaches 1) before arming mode=2 */
            for (int i = 0; i < 200; i++) {
                IActivateAudioInterfaceAsyncOperation_AddRef(op);
                if (IActivateAudioInterfaceAsyncOperation_Release(op) == 1) break;
                Sleep(5);
            }
            ah.mode = 2; /* Raise SEH when Release drops ah.refs from 2 -> 1 */
            caught = CATCH_EXC(IActivateAudioInterfaceAsyncOperation_Release(op));
            CHECK(caught && g_last_exc == EXC_H14C_SEH && ah.refs == 1,
                  "H14C-9: AsyncOp::Release(handler SEH) caught=%d exc=0x%08lx refs=%ld",
                  caught, (unsigned long)g_last_exc, (long)ah.refs);
        }
        if (ah.ev) CloseHandle(ah.ev);
    }

    /* MediaDevice add_DefaultAudioRenderDeviceChanged token & handler probes */
    HMODULE combase = LoadLibraryA("combase.dll");
    if (combase) {
        pfn_RoGetActivationFactory pRoGet = (pfn_RoGetActivationFactory)GetProcAddress(combase, "RoGetActivationFactory");
        pfn_WindowsCreateString pWcs = (pfn_WindowsCreateString)GetProcAddress(combase, "WindowsCreateString");
        pfn_WindowsDeleteString pWds = (pfn_WindowsDeleteString)GetProcAddress(combase, "WindowsDeleteString");
        if (pRoGet && pWcs && pWds) {
            HSTRING hs = NULL;
            static const WCHAR cls[] = L"Windows.Media.Devices.MediaDevice";
            if (pWcs(cls, (UINT32)wcslen(cls), &hs) == S_OK) {
                __x_ABI_CWindows_CMedia_CDevices_CIMediaDeviceStatics *st = NULL;
                hr = pRoGet(hs, &MY_IID_IMediaDeviceStatics, (void **)&st);
                pWds(hs);
                CHECK(hr == S_OK && st != NULL, "H14C-9: RoGetActivationFactory(MediaDevice) hr=0x%08lx", (unsigned long)hr);
                if (st) {
                    /* Unwritable EventRegistrationToken* must NOT fault and must NOT leak AddRef on handler */
                    H14EvHandler evh = { &g_evh_vtbl, 1 };
                    caught = CATCH_EXC(hr = st->lpVtbl->add_DefaultAudioRenderDeviceChanged(st, (void *)&evh, (EventRegistrationToken *)g_noaccess));
                    CHECK(!caught && hr == E_POINTER && evh.refs == 1,
                          "H14C-9: add_DefaultAudioRenderDeviceChanged(NOACCESS token) caught=%d hr=0x%08lx refs=%ld",
                          caught, (unsigned long)hr, (long)evh.refs);

                    /* Non-executable handler vtable must fail with E_POINTER without DEP fault */
                    H14BadVtbl bad_v = { { g_rw_page, g_rw_page, g_rw_page, g_rw_page } };
                    H14BadObj bad_h = { &bad_v };
                    EventRegistrationToken tok = { 0 };
                    caught = CATCH_EXC(hr = st->lpVtbl->add_DefaultAudioRenderDeviceChanged(st, (void *)&bad_h, &tok));
                    CHECK(!caught && hr == E_POINTER && tok.value == 0,
                          "H14C-9: add_DefaultAudioRenderDeviceChanged(NX handler) caught=%d hr=0x%08lx", caught, (unsigned long)hr);

                    st->lpVtbl->Release(st);
                }
            }
        }
    }
}

/* ================================================================== H14C-19: DmoState::run multi-slice processing */

static void test_h14c19_dmo_slices(void)
{
    IMediaObject *dmo = NULL;
    HRESULT hr = CoCreateInstance(&MY_GUID_DSFX_GARGLE, NULL, CLSCTX_INPROC_SERVER, &MY_IID_IMediaObject, (void **)&dmo);
    NEED(hr == S_OK && dmo != NULL, "CoCreateInstance(DSFX_GARGLE) hr=0x%08lx", (unsigned long)hr);

    IMediaObjectInPlace *ip = NULL;
    hr = IMediaObject_QueryInterface(dmo, &MY_IID_IMediaObjectInPlace, (void **)&ip);
    NEED(hr == S_OK && ip != NULL, "QI IMediaObjectInPlace hr=0x%08lx", (unsigned long)hr);

    /* Test 16-bit PCM, 8-bit PCM, and 32-bit float across 2048 frames (8 x 256-frame slices) */
    const WORD tags[3] = { WAVE_FORMAT_PCM, WAVE_FORMAT_PCM, WAVE_FORMAT_IEEE_FLOAT };
    const WORD bits[3] = { 16, 8, 32 };
    for (int t = 0; t < 3; t++) {
        WAVEFORMATEX wf;
        make_wfx(&wf, tags[t], 48000, bits[t], 2);
        DMO_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MY_MEDIATYPE_Audio;
        mt.subtype = (tags[t] == WAVE_FORMAT_IEEE_FLOAT) ? MY_MEDIASUBTYPE_IEEE_FLOAT : MY_MEDIASUBTYPE_PCM;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = wf.nBlockAlign;
        mt.formattype = MY_FORMAT_WaveFormatEx;
        mt.cbFormat = sizeof(wf);
        mt.pbFormat = (BYTE *)&wf;

        hr = IMediaObject_SetInputType(dmo, 0, &mt, 0);
        CHECK(hr == S_OK, "H14C-19: SetInputType(t=%d) hr=0x%08lx", t, (unsigned long)hr);
        hr = IMediaObject_SetOutputType(dmo, 0, &mt, 0);
        CHECK(hr == S_OK, "H14C-19: SetOutputType(t=%d) hr=0x%08lx", t, (unsigned long)hr);

        DWORD nframes = 2048; /* 8 slices of 256 */
        DWORD nbytes = nframes * wf.nBlockAlign;
        BYTE *buf = (BYTE *)malloc(nbytes);
        NEED(buf != NULL, "malloc");
        if (bits[t] == 8) memset(buf, 0xC0, nbytes);
        else if (bits[t] == 16) {
            int16_t *p = (int16_t *)buf;
            for (DWORD i = 0; i < nframes * 2; i++) p[i] = 16000;
        } else {
            float *p = (float *)buf;
            for (DWORD i = 0; i < nframes * 2; i++) p[i] = 0.5f;
        }
        hr = IMediaObjectInPlace_Process(ip, nbytes, buf, 0, 0);
        CHECK(hr == S_OK, "H14C-19: Process(t=%d) hr=0x%08lx", t, (unsigned long)hr);

        /* Also test DMO_INPLACE_ZERO across multiple slices: output must be silent (0x80 for 8-bit, 0 for 16/float) */
        memset(buf, 0x55, nbytes);
        hr = IMediaObjectInPlace_Process(ip, nbytes, buf, 0, DMO_INPLACE_ZERO);
        CHECK(hr == S_OK, "H14C-19: Process(t=%d, ZERO) hr=0x%08lx", t, (unsigned long)hr);
        BYTE want = (bits[t] == 8) ? 0x80 : 0x00;
        int ok_zero = 1;
        for (DWORD i = 0; i < nbytes; i++) if (buf[i] != want) { ok_zero = 0; break; }
        CHECK(ok_zero, "H14C-19: Process(t=%d, ZERO) output not silent", t);
        free(buf);
    }

    IMediaObjectInPlace_Release(ip);
    IMediaObject_Release(dmo);
}

/* ================================================================== H14C-5: PipeWire capture first-packet QPC timestamp */

static void test_h14c5_pw_capture_qpc(void)
{
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    NEED(hr == S_OK && en != NULL, "H14C-5: CoCreateInstance(MMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);

    IMMDevice *dev = NULL;
    hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
    IMMDeviceEnumerator_Release(en);
    NEED(hr == S_OK && dev != NULL, "H14C-5: GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);

    IAudioClient *ac = NULL;
    hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
    IMMDevice_Release(dev);
    NEED(hr == S_OK && ac != NULL, "H14C-5: Activate(IAudioClient) hr=0x%08lx", (unsigned long)hr);

    WAVEFORMATEX *mix = NULL;
    hr = IAudioClient_GetMixFormat(ac, &mix);
    NEED(hr == S_OK && mix != NULL, "H14C-5: GetMixFormat hr=0x%08lx", (unsigned long)hr);

    hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 1000000, 0, mix, NULL);
    CoTaskMemFree(mix);
    NEED(hr == S_OK, "H14C-5: Initialize(LOOPBACK) hr=0x%08lx", (unsigned long)hr);

    IAudioCaptureClient *cap = NULL;
    hr = IAudioClient_GetService(ac, &IID_IAudioCaptureClient, (void **)&cap);
    NEED(hr == S_OK && cap != NULL, "H14C-5: GetService(IAudioCaptureClient) hr=0x%08lx", (unsigned long)hr);

    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    hr = IAudioClient_Start(ac);
    NEED(hr == S_OK, "H14C-5: Start hr=0x%08lx", (unsigned long)hr);

    /* Tight-poll for the very first captured packets so any w_ before clock_.got() race shows up */
    int got_packets = 0;
    int bad_qpc = 0;
    ULONGLONG deadline = GetTickCount64() + 1500;
    while (got_packets < 5 && GetTickCount64() < deadline) {
        BYTE *data = NULL;
        UINT32 nframes = 0;
        DWORD flags = 0;
        UINT64 dev_pos = 0, qpc_pos = 0;
        hr = IAudioCaptureClient_GetBuffer(cap, &data, &nframes, &flags, &dev_pos, &qpc_pos);
        if (hr == S_OK) {
            QueryPerformanceCounter(&t1);
            /* qpc_pos is in 100ns units; convert t0/t1 to 100ns */
            UINT64 t0_100ns = (UINT64)((double)t0.QuadPart * 10000000.0 / (double)freq.QuadPart);
            UINT64 t1_100ns = (UINT64)((double)t1.QuadPart * 10000000.0 / (double)freq.QuadPart);
            if (qpc_pos + 20000000ULL < t0_100ns || qpc_pos > t1_100ns + 20000000ULL) {
                bad_qpc++;
                printf("H14C-5 bad qpc_pos=%llu (t0=%llu t1=%llu pkt=%d)\n",
                       (unsigned long long)qpc_pos, (unsigned long long)t0_100ns, (unsigned long long)t1_100ns, got_packets);
            }
            IAudioCaptureClient_ReleaseBuffer(cap, nframes);
            got_packets++;
        } else if (hr == AUDCLNT_S_BUFFER_EMPTY) {
            YieldProcessor();
        } else {
            break;
        }
    }
    IAudioClient_Stop(ac);
    IAudioCaptureClient_Release(cap);
    IAudioClient_Release(ac);

    CHECK(got_packets >= 1, "H14C-5: expected >= 1 PipeWire capture packet, got %d", got_packets);
    CHECK(bad_qpc == 0, "H14C-5: %d capture packets had bogus QPC timestamps", bad_qpc);
}

int main(int argc, char **argv)
{
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    if (argc >= 2 && strcmp(argv[1], "pw_capture") == 0) {
        test_h14c5_pw_capture_qpc();
        CoUninitialize();
        RemoveVectoredExceptionHandler(vh);
        if (g_fails) {
            printf("TEST_H14C_PW_CAPTURE FAILED (%d fails / %d checks)\n", g_fails, g_checks);
            return 1;
        }
        printf("TEST_H14C_PW_CAPTURE OK (%d checks)\n", g_checks);
        return 0;
    }

    /* Allocate 2 adjacent pages: page 0 RW, page 1 NOACCESS */
    g_rw_page = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_rw_page) { printf("FAIL: VirtualAlloc\n"); return 1; }
    g_noaccess = g_rw_page + 4096;
    DWORD old_prot = 0;
    VirtualProtect(g_noaccess, 4096, PAGE_NOACCESS, &old_prot);

    HMODULE ds_mod = LoadLibraryA("dsound.dll");
    HMODULE mm_mod = LoadLibraryA("mmdevapi.dll");
    HMODULE as_mod = LoadLibraryA("audioses.dll");
    if (ds_mod) {
        pDirectSoundCreate8 = (pfn_DirectSoundCreate8)GetProcAddress(ds_mod, "DirectSoundCreate8");
        pDirectSoundCaptureCreate8 = (pfn_DirectSoundCaptureCreate8)GetProcAddress(ds_mod, "DirectSoundCaptureCreate8");
        pDirectSoundEnumerateW = (pfn_DirectSoundEnumerateW)GetProcAddress(ds_mod, "DirectSoundEnumerateW");
        pDirectSoundEnumerateA = (pfn_DirectSoundEnumerateA)GetProcAddress(ds_mod, "DirectSoundEnumerateA");
        pDirectSoundCaptureEnumerateW = (pfn_DirectSoundCaptureEnumerateW)GetProcAddress(ds_mod, "DirectSoundCaptureEnumerateW");
        pDirectSoundCaptureEnumerateA = (pfn_DirectSoundCaptureEnumerateA)GetProcAddress(ds_mod, "DirectSoundCaptureEnumerateA");
        pDsDllGetClassObject = (pfn_DllGetClassObject)GetProcAddress(ds_mod, "DllGetClassObject");
    }
    if (mm_mod) {
        pMmDllGetClassObject = (pfn_DllGetClassObject)GetProcAddress(mm_mod, "DllGetClassObject");
        pModMessage = (pfn_modMessage)GetProcAddress(mm_mod, "modMessage");
        pMidMessage = (pfn_midMessage)GetProcAddress(mm_mod, "midMessage");
        pActivateAudioInterfaceAsync = (pfn_ActivateAudioInterfaceAsync)GetProcAddress(mm_mod, "ActivateAudioInterfaceAsync");
    }
    if (as_mod) {
        pAsDllGetClassObject = (pfn_DllGetClassObject)GetProcAddress(as_mod, "DllGetClassObject");
    }

    test_h14c4_and_16_formats();
    test_h14c12_setfx();
    test_h14c13_enum_and_privprops();
    test_h14c8_and_10_modmessage();
    test_h14c9_mmdevapi();
    test_h14c19_dmo_slices();

    VirtualFree(g_rw_page, 0, MEM_RELEASE);
    CoUninitialize();
    RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        printf("TEST_H14C_DSOUND_1440 FAILED (%d fails / %d checks)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H14C_DSOUND_1440 OK (%d checks)\n", g_checks);
    return 0;
}
