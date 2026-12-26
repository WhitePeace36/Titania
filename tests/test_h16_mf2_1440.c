/*
 * Hunt-16 Systemic Siblings Regression Tests (mfsession, wmvcore, mfsource, dshow_classes):
 *   - SIB-H16CB-6:  mfsession.cpp missing SelfPin (9 COM methods)
 *   - SIB-H16CB-25: mfsession.cpp unwrapped stack ComRef SEH unwind refcount leaks
 *   - SIB-H16IO-25: mfsession.cpp & mfsource.cpp post-AppCall raw output writes
 *   - SIB-H16CB-9:  wmvcore.cpp missing SelfPin (7 COM methods)
 *   - SIB-H16IO-13: wmvcore.cpp RefClockStub/AsyncState condwait exiter/teardown
 *   - SIB-H16CB-7:  mfsource.cpp TypeHandler::SetCurrentMediaType SelfPin
 *   - SIB-H16CB-27: mfsource.cpp unwrapped stack ComRef SEH unwind refcount leaks
 *   - SIB-H16CB-10: dshow_classes.cpp missing SelfPin (AMStreamPin::receive_audio,
 *                   AviMux PropertyBag::Write, WmpEnumConnectionsImpl::Next, WmpConnectionPoint::Advise)
 *   - SIB-H16CB-28: dshow_classes.cpp unwrapped stack DsRefPtr SEH unwind leaks
 *   - SIB-H16IO-26: dshow_classes.cpp post-AppCall raw output writes (FindPin, WmpConnPoint::Advise, WmpEnumConnections::Next)
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <ocidl.h>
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

#define TEST_SEH_CODE 0xE0161441u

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
static const GUID T_IID_IMFTimer             = { 0xe56e4cbd, 0x8f70, 0x49d8, { 0xa0,0xf8,0xed,0xb3,0xd6,0xab,0x9b,0xf2 } };
static const GUID T_IID_IMFSequencerSource   = { 0x197cd219, 0x19cb, 0x4de1, { 0xa6,0x4c,0xac,0xf2,0xed,0xcf,0xe5,0x9e } };
static const GUID T_IID_IWMProfileManager    = { 0xd16679f2, 0x6ca0, 0x472d, { 0x8d,0x31,0x2f,0x5d,0x55,0xae,0xee,0xe7 } };
static const GUID T_IID_IWMProfile3          = { 0x00ef96cc, 0xa461, 0x4546, { 0x8b,0xcd,0xc9,0xa2,0x8f,0x0e,0x06,0xf5 } };
static const GUID T_IID_IWMSyncReader        = { 0x9397f121, 0x7705, 0x4dc9, { 0xb0,0x49,0x98,0xb6,0x98,0x18,0x84,0x14 } };
static const GUID T_IID_IWMWriter            = { 0x96406bd4, 0x2b2b, 0x11d3, { 0xb3,0x6b,0x00,0xc0,0x4f,0x61,0x08,0xff } };
static const GUID T_IID_IWMReader            = { 0x96406bd6, 0x2b2b, 0x11d3, { 0xb3,0x6b,0x00,0xc0,0x4f,0x61,0x08,0xff } };
static const GUID T_CLSID_AviDest            = { 0xe2510970, 0xf137, 0x11ce, { 0x8b,0x67,0x00,0xaa,0x00,0xa3,0xf1,0xa6 } };
static const GUID T_CLSID_CaptureGraphBuilder2 = { 0xbf87b6e1, 0x8c27, 0x11d0, { 0xb3,0xf0,0x00,0xaa,0x00,0x37,0x61,0xc5 } };
static const GUID T_CLSID_WindowsMediaPlayer = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1,0x53,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
static const GUID T_IID__WMPOCXEvents        = { 0x6bf52a51, 0x394a, 0x11d3, { 0xb1,0x53,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };
static const GUID T_CLSID_AMMultiMediaStream = { 0x49c47ce5, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID T_IID_IAMMultiMediaStream  = { 0xbebe595c, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID T_MSPID_PrimaryAudio       = { 0xa35ff56b, 0x9fda, 0x11d0, { 0x8f,0xdf,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };

/* ---- Generic fat mock COM object (64 slots, covers IUnknown/IMFMediaType/IMFSample/IMFTopology/IWMProfile/etc.) ---- */
typedef struct FatMock FatMock;
typedef HRESULT (WINAPI *generic_fn_t)(FatMock *);

struct FatMock {
    const void *const *lpVtbl;
    LONG refs;
    IUnknown *release_on_addref;
    ULONG rel_ret;
    int release_done;
    int raise_on_addref;
    int raise_on_slot;
    int raise_on_qi;
    IUnknown *release_on_qi;
    void *protect_on_addref;
    void *protect_on_slot;
    void *protect_on_qi;
    DWORD protect_old;
    IMFAsyncResult *wrap_res;
    IPin *pin_to_return;
    int enum_sent;
    int get_node_count_zero;
    int reject_clock_sink_qi;
    int raise_on_release_after_clone;
    int clone_called;
    LONG release_calls;
    const void *const *swap_vtbl_on_caps;
    IMFPresentationDescriptor *clone_pd_ret;
};

static HRESULT WINAPI fm_QI(FatMock *self, REFIID iid, void **out)
{
    if (self->protect_on_qi) {
        VirtualProtect(self->protect_on_qi, 4096, PAGE_READONLY, &self->protect_old);
        self->protect_on_qi = NULL;
    }
    if (self->release_on_qi && !self->release_done) {
        self->release_done = 1;
        IUnknown *t = self->release_on_qi;
        self->release_on_qi = NULL;
        self->rel_ret = IUnknown_Release(t);
    }
    if (self->raise_on_qi) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    if (!out) return E_POINTER;
    if (self->reject_clock_sink_qi && IsEqualIID(iid, &IID_IMFClockStateSink)) {
        *out = NULL;
        return E_NOINTERFACE;
    }
    InterlockedIncrement(&self->refs);
    *out = self;
    return S_OK;
}

static ULONG WINAPI fm_AddRef(FatMock *self)
{
    LONG r = InterlockedIncrement(&self->refs);
    if (self->protect_on_addref) {
        VirtualProtect(self->protect_on_addref, 4096, PAGE_READONLY, &self->protect_old);
        self->protect_on_addref = NULL;
    }
    if (self->release_on_addref && !self->release_done) {
        self->release_done = 1;
        IUnknown *t = self->release_on_addref;
        self->release_on_addref = NULL;
        self->rel_ret = IUnknown_Release(t);
    }
    if (self->raise_on_addref) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}

static ULONG WINAPI fm_Release(FatMock *self)
{
    InterlockedIncrement(&self->release_calls);
    LONG r = InterlockedDecrement(&self->refs);
    if (self->raise_on_release_after_clone && self->clone_called) {
        self->raise_on_release_after_clone = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return (ULONG)r;
}

static HRESULT WINAPI fm_stub_ok(FatMock *self)
{
    if (self->protect_on_slot) {
        VirtualProtect(self->protect_on_slot, 4096, PAGE_READONLY, &self->protect_old);
        self->protect_on_slot = NULL;
    }
    if (self->raise_on_slot) {
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return S_OK;
}

/* Specific stdcall-safe method thunks matching exact arity for i386 */
static HRESULT WINAPI fm_1ptr(FatMock *self, void *a)
{
    (void)a;
    return fm_stub_ok(self);
}
static HRESULT WINAPI fm_2ptr(FatMock *self, void *a, void *b)
{
    (void)a; (void)b;
    return fm_stub_ok(self);
}
static HRESULT WINAPI fm_3ptr(FatMock *self, void *a, void *b, void *c)
{
    (void)a; (void)b; (void)c;
    return fm_stub_ok(self);
}
static HRESULT WINAPI fm_get_clock_caps(FatMock *self, DWORD *caps)
{
    if (self->swap_vtbl_on_caps) {
        self->lpVtbl = self->swap_vtbl_on_caps;
        self->swap_vtbl_on_caps = NULL;
    }
    if (self->raise_on_slot) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (caps) *caps = 0;
    return S_OK;
}
static HRESULT WINAPI fm_get_corr_time(FatMock *self, DWORD res, LONGLONG *clk, LONGLONG *sys)
{
    (void)res;
    if (self->raise_on_slot) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (clk) *clk = 0;
    if (sys) *sys = 0;
    return S_OK;
}
static HRESULT WINAPI fm_get_props(FatMock *self, MFCLOCK_PROPERTIES *p)
{
    if (self->raise_on_slot) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (p) memset(p, 0, sizeof(*p));
    return S_OK;
}
static HRESULT WINAPI fm_on_clock_start(FatMock *self, LONGLONG s, LONGLONG o)
{
    (void)s; (void)o;
    if (self->raise_on_slot) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI fm_on_clock_stop(FatMock *self, LONGLONG s)
{
    (void)s;
    if (self->raise_on_slot) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI fm_on_clock_rate(FatMock *self, LONGLONG s, float r)
{
    (void)s; (void)r;
    if (self->raise_on_slot) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI fm_get_node_count(FatMock *self, WORD *n)
{
    if (self->protect_on_slot) {
        VirtualProtect(self->protect_on_slot, 4096, PAGE_READONLY, &self->protect_old);
        self->protect_on_slot = NULL;
    }
    if (self->raise_on_slot) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (n) *n = 0;
    return S_OK;
}
static HRESULT WINAPI fm_pd_clone(FatMock *self, IMFPresentationDescriptor **out)
{
    self->clone_called = 1;
    if (self->protect_on_slot) {
        VirtualProtect(self->protect_on_slot, 4096, PAGE_READONLY, &self->protect_old);
        self->protect_on_slot = NULL;
    }
    if (self->raise_on_slot) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (self->clone_pd_ret) {
        IMFPresentationDescriptor_AddRef(self->clone_pd_ret);
        *out = self->clone_pd_ret;
        return S_OK;
    }
    *out = NULL;
    return E_FAIL;
}
static HRESULT WINAPI fm_get_guid(FatMock *self, REFGUID key, GUID *out)
{
    if (self->raise_on_slot) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (out) {
        if (IsEqualGUID(key, &MF_MT_MAJOR_TYPE)) *out = MFMediaType_Audio;
        else if (IsEqualGUID(key, &MF_MT_SUBTYPE)) *out = MFAudioFormat_PCM;
        else memset(out, 0, sizeof(*out));
    }
    return S_OK;
}
static HRESULT WINAPI fm_is_equal(FatMock *self, IMFMediaType *other, DWORD *flags)
{
    (void)other;
    if (self->raise_on_slot) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (flags) *flags = 7;
    return S_OK;
}
static HRESULT WINAPI fm_ms_get_ptr(FatMock *self, BYTE **pp)
{
    static BYTE dummy_buf[64];
    (void)self;
    if (pp) *pp = dummy_buf;
    return S_OK;
}
static LONG WINAPI fm_ms_get_size(FatMock *self) { (void)self; return 64; }
static HRESULT WINAPI fm_ms_get_time(FatMock *self, REFERENCE_TIME *s, REFERENCE_TIME *e)
{
    (void)self;
    if (s) *s = 0;
    if (e) *e = 10000;
    return S_OK;
}

static void init_mock(FatMock *m, const void *const *vtbl)
{
    memset(m, 0, sizeof(*m));
    m->lpVtbl = vtbl;
    m->refs = 1;
    m->rel_ret = 0xFFFFFFFFu;
}

/* Generic 56-slot vtable with safe default slots */
static const void *const kGenericVtbl[56] = {
    (const void *)fm_QI,
    (const void *)fm_AddRef,
    (const void *)fm_Release,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr, (const void *)fm_1ptr,
    (const void *)fm_1ptr,
};

/* Time source vtable (IMFPresentationTimeSource: 9 slots) */
static const void *const kTimeSourceVtbl[10] = {
    (const void *)fm_QI,
    (const void *)fm_AddRef,
    (const void *)fm_Release,
    (const void *)fm_get_clock_caps, /* 3: GetClockCharacteristics */
    (const void *)fm_get_corr_time,  /* 4: GetCorrelatedTime */
    (const void *)fm_1ptr,           /* 5: GetContinuityKey */
    (const void *)fm_2ptr,           /* 6: GetState */
    (const void *)fm_get_props,      /* 7: GetProperties */
    (const void *)fm_1ptr,           /* 8: GetUnderlyingClock */
    (const void *)fm_1ptr,
};

/* Clock state sink vtable (IMFClockStateSink: 8 slots) */
static const void *const kClockSinkVtbl[8] = {
    (const void *)fm_QI,
    (const void *)fm_AddRef,
    (const void *)fm_Release,
    (const void *)fm_on_clock_start, /* 3: OnClockStart */
    (const void *)fm_on_clock_stop,  /* 4: OnClockStop */
    (const void *)fm_on_clock_stop,  /* 5: OnClockPause */
    (const void *)fm_on_clock_stop,  /* 6: OnClockRestart */
    (const void *)fm_on_clock_rate,  /* 7: OnClockSetRate */
};

/* IMFMediaType vtable (37 slots: slot 10 = GetGUID, slot 33 = GetMajorType, slot 35 = IsEqual) */
static const void *kMediaTypeVtbl[38];

/* IMFTopology vtable (39 slots: slot 35 = GetNodeCount) */
static const void *kTopologyVtbl[40];

/* IMFPresentationDescriptor vtable (39 slots: slot 37 = Clone) */
static const void *kPresDescVtbl[40];

/* IMediaSample vtable (16 slots: 3=GetPointer, 4=GetSize, 5=GetTime, 11=GetActualDataLength) */
static const void *const kMediaSampleVtbl[16] = {
    (const void *)fm_QI,
    (const void *)fm_AddRef,
    (const void *)fm_Release,
    (const void *)fm_ms_get_ptr,  /* 3: GetPointer */
    (const void *)fm_ms_get_size, /* 4: GetSize */
    (const void *)fm_ms_get_time, /* 5: GetTime */
    (const void *)fm_2ptr,        /* 6: SetTime */
    (const void *)fm_stub_ok,     /* 7: IsSyncPoint */
    (const void *)fm_1ptr,        /* 8: SetSyncPoint */
    (const void *)fm_stub_ok,     /* 9: IsPreroll */
    (const void *)fm_1ptr,        /* 10: SetPreroll */
    (const void *)fm_ms_get_size, /* 11: GetActualDataLength */
    (const void *)fm_1ptr,        /* 12: SetActualDataLength */
    (const void *)fm_1ptr,        /* 13: GetMediaType */
    (const void *)fm_1ptr,        /* 14: SetMediaType */
    (const void *)fm_stub_ok,     /* 15: IsDiscontinuity */
};

static void init_dynamic_vtables(void)
{
    for (int i = 0; i < 38; i++) kMediaTypeVtbl[i] = kGenericVtbl[i];
    kMediaTypeVtbl[10] = (const void *)fm_get_guid; /* GetGUID */
    kMediaTypeVtbl[33] = (const void *)fm_1ptr;     /* GetMajorType */
    kMediaTypeVtbl[35] = (const void *)fm_is_equal; /* IsEqual */

    for (int i = 0; i < 40; i++) kTopologyVtbl[i] = kGenericVtbl[i];
    kTopologyVtbl[35] = (const void *)fm_get_node_count; /* GetNodeCount */

    for (int i = 0; i < 40; i++) kPresDescVtbl[i] = kGenericVtbl[i];
    kPresDescVtbl[37] = (const void *)fm_pd_clone; /* Clone */
}

/* ---- Minimal WMVCore vtables ---- */
typedef struct T_IWMProfile T_IWMProfile;
typedef struct T_IWMProfileVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IWMProfile *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMProfile *);
    ULONG   (WINAPI *Release)(T_IWMProfile *);
    HRESULT (WINAPI *GetVersion)(T_IWMProfile *, DWORD *);
    HRESULT (WINAPI *GetName)(T_IWMProfile *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetName)(T_IWMProfile *, const WCHAR *);
    HRESULT (WINAPI *GetDescription)(T_IWMProfile *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetDescription)(T_IWMProfile *, const WCHAR *);
    HRESULT (WINAPI *GetStreamCount)(T_IWMProfile *, DWORD *);
    HRESULT (WINAPI *GetStream)(T_IWMProfile *, DWORD, void **);
    HRESULT (WINAPI *GetStreamByNumber)(T_IWMProfile *, WORD, void **);
    HRESULT (WINAPI *RemoveStream)(T_IWMProfile *, void *);
    HRESULT (WINAPI *RemoveStreamByNumber)(T_IWMProfile *, WORD);
    HRESULT (WINAPI *AddStream)(T_IWMProfile *, void *);
    HRESULT (WINAPI *ReconfigStream)(T_IWMProfile *, void *);
    HRESULT (WINAPI *CreateNewStream)(T_IWMProfile *, REFGUID, void **);
    HRESULT (WINAPI *GetMutualExclusionCount)(T_IWMProfile *, DWORD *);
    HRESULT (WINAPI *GetMutualExclusion)(T_IWMProfile *, DWORD, void **);
    HRESULT (WINAPI *RemoveMutualExclusion)(T_IWMProfile *, void *);
    HRESULT (WINAPI *AddMutualExclusion)(T_IWMProfile *, void *);
    HRESULT (WINAPI *CreateNewMutualExclusion)(T_IWMProfile *, void **);
    /* IWMProfile2 */
    HRESULT (WINAPI *GetProfileID)(T_IWMProfile *, GUID *);
    /* IWMProfile3 */
    HRESULT (WINAPI *GetStorageFormat)(T_IWMProfile *, DWORD *);
    HRESULT (WINAPI *SetStorageFormat)(T_IWMProfile *, DWORD);
    HRESULT (WINAPI *GetBandwidthSharingCount)(T_IWMProfile *, DWORD *);
    HRESULT (WINAPI *GetBandwidthSharing)(T_IWMProfile *, DWORD, void **);
    HRESULT (WINAPI *RemoveBandwidthSharing)(T_IWMProfile *, void *);
    HRESULT (WINAPI *AddBandwidthSharing)(T_IWMProfile *, void *);
    HRESULT (WINAPI *CreateNewBandwidthSharing)(T_IWMProfile *, void **);
    HRESULT (WINAPI *GetStreamPrioritization)(T_IWMProfile *, void **);
    HRESULT (WINAPI *SetStreamPrioritization)(T_IWMProfile *, void *);
    HRESULT (WINAPI *RemoveStreamPrioritization)(T_IWMProfile *);
    HRESULT (WINAPI *CreateNewStreamPrioritization)(T_IWMProfile *, void **);
} T_IWMProfileVtbl;
struct T_IWMProfile { const T_IWMProfileVtbl *lpVtbl; };

typedef struct T_IWMProfileManager T_IWMProfileManager;
typedef struct T_IWMProfileManagerVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IWMProfileManager *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMProfileManager *);
    ULONG   (WINAPI *Release)(T_IWMProfileManager *);
    HRESULT (WINAPI *CreateEmptyProfile)(T_IWMProfileManager *, DWORD, T_IWMProfile **);
    HRESULT (WINAPI *LoadProfileByID)(T_IWMProfileManager *, REFGUID, T_IWMProfile **);
    HRESULT (WINAPI *LoadProfileByData)(T_IWMProfileManager *, const WCHAR *, T_IWMProfile **);
} T_IWMProfileManagerVtbl;
struct T_IWMProfileManager { const T_IWMProfileManagerVtbl *lpVtbl; };

typedef struct T_IWMSyncReader T_IWMSyncReader;
typedef struct T_IWMSyncReaderVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IWMSyncReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMSyncReader *);
    ULONG   (WINAPI *Release)(T_IWMSyncReader *);
    HRESULT (WINAPI *Open)(T_IWMSyncReader *, const WCHAR *);
    HRESULT (WINAPI *Close)(T_IWMSyncReader *);
    HRESULT (WINAPI *SetRange)(T_IWMSyncReader *, QWORD, LONGLONG);
    HRESULT (WINAPI *SetRangeByFrame)(T_IWMSyncReader *, WORD, QWORD, LONGLONG);
    HRESULT (WINAPI *GetNextSample)(T_IWMSyncReader *, WORD, void **, QWORD *, QWORD *, DWORD *, DWORD *, WORD *);
    HRESULT (WINAPI *SetStreamsSelected)(T_IWMSyncReader *, WORD, WORD *, int *);
    HRESULT (WINAPI *GetStreamSelected)(T_IWMSyncReader *, WORD, int *);
    HRESULT (WINAPI *SetReadStreamSamples)(T_IWMSyncReader *, WORD, BOOL);
    HRESULT (WINAPI *GetReadStreamSamples)(T_IWMSyncReader *, WORD, BOOL *);
    HRESULT (WINAPI *GetOutputSetting)(T_IWMSyncReader *, DWORD, const WCHAR *, int *, BYTE *, WORD *);
    HRESULT (WINAPI *SetOutputSetting)(T_IWMSyncReader *, DWORD, const WCHAR *, int, const BYTE *, WORD);
    HRESULT (WINAPI *GetOutputCount)(T_IWMSyncReader *, DWORD *);
    HRESULT (WINAPI *GetOutputProps)(T_IWMSyncReader *, DWORD, void **);
    HRESULT (WINAPI *SetOutputProps)(T_IWMSyncReader *, DWORD, void *);
    HRESULT (WINAPI *GetOutputFormatCount)(T_IWMSyncReader *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputFormat)(T_IWMSyncReader *, DWORD, DWORD, void **);
    HRESULT (WINAPI *GetOutputNumberForStream)(T_IWMSyncReader *, WORD, DWORD *);
    HRESULT (WINAPI *GetStreamNumberForOutput)(T_IWMSyncReader *, DWORD, WORD *);
    HRESULT (WINAPI *GetMaxOutputSampleSize)(T_IWMSyncReader *, DWORD, DWORD *);
    HRESULT (WINAPI *GetMaxStreamSampleSize)(T_IWMSyncReader *, WORD, DWORD *);
    HRESULT (WINAPI *OpenStream)(T_IWMSyncReader *, IStream *);
    /* IWMSyncReader2 */
    HRESULT (WINAPI *SetRangeByTimecode)(T_IWMSyncReader *, WORD, void *, void *);
    HRESULT (WINAPI *SetRangeByFrameEx)(T_IWMSyncReader *, WORD, QWORD, LONGLONG, QWORD *);
    HRESULT (WINAPI *SetAllocateForOutput)(T_IWMSyncReader *, DWORD, void *);
    HRESULT (WINAPI *GetAllocateForOutput)(T_IWMSyncReader *, DWORD, void **);
    HRESULT (WINAPI *SetAllocateForStream)(T_IWMSyncReader *, DWORD, void *);
    HRESULT (WINAPI *GetAllocateForStream)(T_IWMSyncReader *, DWORD, void **);
} T_IWMSyncReaderVtbl;
struct T_IWMSyncReader { const T_IWMSyncReaderVtbl *lpVtbl; };

typedef struct T_IWMWriter T_IWMWriter;
typedef struct T_IWMWriterVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IWMWriter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMWriter *);
    ULONG   (WINAPI *Release)(T_IWMWriter *);
    HRESULT (WINAPI *SetProfileByID)(T_IWMWriter *, REFGUID);
    HRESULT (WINAPI *SetProfile)(T_IWMWriter *, void *);
} T_IWMWriterVtbl;
struct T_IWMWriter { const T_IWMWriterVtbl *lpVtbl; };

typedef struct T_IMFTimer T_IMFTimer;
typedef struct T_IMFTimerVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFTimer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFTimer *);
    ULONG   (WINAPI *Release)(T_IMFTimer *);
    HRESULT (WINAPI *SetTimer)(T_IMFTimer *, DWORD, LONGLONG, IMFAsyncCallback *, IUnknown *, IUnknown **);
    HRESULT (WINAPI *CancelTimer)(T_IMFTimer *, IUnknown *);
} T_IMFTimerVtbl;
struct T_IMFTimer { const T_IMFTimerVtbl *lpVtbl; };

typedef struct T_IMFSequencerSource T_IMFSequencerSource;
typedef struct T_IMFSequencerSourceVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IMFSequencerSource *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMFSequencerSource *);
    ULONG   (WINAPI *Release)(T_IMFSequencerSource *);
    HRESULT (WINAPI *AppendTopology)(T_IMFSequencerSource *, IMFTopology *, DWORD, DWORD *);
    HRESULT (WINAPI *DeleteTopology)(T_IMFSequencerSource *, DWORD);
    HRESULT (WINAPI *GetPresentationContext)(T_IMFSequencerSource *, IMFPresentationDescriptor *, DWORD *, IMFTopology **);
    HRESULT (WINAPI *UpdateTopology)(T_IMFSequencerSource *, DWORD, IMFTopology *);
    HRESULT (WINAPI *UpdateTopologyFlags)(T_IMFSequencerSource *, DWORD, DWORD);
} T_IMFSequencerSourceVtbl;
struct T_IMFSequencerSource { const T_IMFSequencerSourceVtbl *lpVtbl; };

typedef struct T_IAMMultiMediaStream T_IAMMultiMediaStream;
typedef struct T_IAMMultiMediaStreamVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IAMMultiMediaStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IAMMultiMediaStream *);
    ULONG   (WINAPI *Release)(T_IAMMultiMediaStream *);
    HRESULT (WINAPI *GetInformation)(T_IAMMultiMediaStream *, DWORD *, int *);
    HRESULT (WINAPI *GetMediaStream)(T_IAMMultiMediaStream *, REFGUID, void **);
    HRESULT (WINAPI *EnumMediaStreams)(T_IAMMultiMediaStream *, long, void **);
    HRESULT (WINAPI *GetState)(T_IAMMultiMediaStream *, int *);
    HRESULT (WINAPI *SetState)(T_IAMMultiMediaStream *, int);
    HRESULT (WINAPI *GetTime)(T_IAMMultiMediaStream *, LONGLONG *);
    HRESULT (WINAPI *GetDuration)(T_IAMMultiMediaStream *, LONGLONG *);
    HRESULT (WINAPI *Seek)(T_IAMMultiMediaStream *, LONGLONG);
    HRESULT (WINAPI *GetEndOfStreamEventHandle)(T_IAMMultiMediaStream *, HANDLE *);
    HRESULT (WINAPI *Initialize)(T_IAMMultiMediaStream *, int, DWORD, IGraphBuilder *);
    HRESULT (WINAPI *GetFilterGraph)(T_IAMMultiMediaStream *, IGraphBuilder **);
    HRESULT (WINAPI *GetFilter)(T_IAMMultiMediaStream *, void **);
    HRESULT (WINAPI *AddMediaStream)(T_IAMMultiMediaStream *, IUnknown *, REFGUID, DWORD, void **);
} T_IAMMultiMediaStreamVtbl;
struct T_IAMMultiMediaStream { const T_IAMMultiMediaStreamVtbl *lpVtbl; };

/* ============================================================================
 * 1. SIB-H16CB-6: mfsession.cpp missing SelfPin (9 COM methods)
 * ============================================================================ */
static void test_mfsession_selfpin(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmf != NULL, "LoadLibrary(mf.dll)");
    if (!hmf) return;

    typedef HRESULT (WINAPI *fn_copier_t)(IMFTransform **);
    typedef HRESULT (WINAPI *fn_seq_t)(IUnknown *, T_IMFSequencerSource **);
    fn_copier_t pMFCreateSampleCopierMFT = (fn_copier_t)GetProcAddress(hmf, "MFCreateSampleCopierMFT");
    fn_seq_t pMFCreateSequencerSource = (fn_seq_t)GetProcAddress(hmf, "MFCreateSequencerSource");

    /* 1a. TopologyNode::SetObject */
    {
        IMFTopologyNode *node = NULL;
        HRESULT hr = MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &node);
        CHECK(SUCCEEDED(hr) && node, "MFCreateTopologyNode hr=%lx", (unsigned long)hr);
        if (node) {
            FatMock m; init_mock(&m, kGenericVtbl);
            m.release_on_addref = (IUnknown *)node;
            hr = IMFTopologyNode_SetObject(node, (IUnknown *)&m);
            CHECK(SUCCEEDED(hr), "Node::SetObject hr=%lx", (unsigned long)hr);
            CHECK(m.rel_ret >= 1 && m.rel_ret != 0xFFFFFFFFu, "Node::SetObject SelfPin rel_ret=%lu", (unsigned long)m.rel_ret);
            CHECK(m.refs == 1, "Node::SetObject mock refs=%ld (expected 1)", (long)m.refs);
        }
    }

    /* 1b. TopologyNode::SetInputPrefType & SetOutputPrefType */
    for (int is_out = 0; is_out < 2; is_out++) {
        IMFTopologyNode *node = NULL;
        HRESULT hr = MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &node);
        CHECK(SUCCEEDED(hr) && node, "MFCreateTopologyNode pref hr=%lx", (unsigned long)hr);
        if (node) {
            FatMock m; init_mock(&m, kMediaTypeVtbl);
            m.release_on_addref = (IUnknown *)node;
            hr = is_out ? IMFTopologyNode_SetOutputPrefType(node, 0, (IMFMediaType *)&m)
                        : IMFTopologyNode_SetInputPrefType(node, 0, (IMFMediaType *)&m);
            CHECK(SUCCEEDED(hr), "Node::Set%sPrefType hr=%lx", is_out ? "Output" : "Input", (unsigned long)hr);
            CHECK(m.rel_ret >= 1 && m.rel_ret != 0xFFFFFFFFu, "Node::Set%sPrefType SelfPin rel_ret=%lu", is_out ? "Output" : "Input", (unsigned long)m.rel_ret);
            CHECK(m.refs == 1, "Node::Set%sPrefType mock refs=%ld", is_out ? "Output" : "Input", (long)m.refs);
        }
    }

    /* 1c. PresentationClock::SetTimeSource */
    {
        IMFPresentationClock *clk = NULL;
        HRESULT hr = MFCreatePresentationClock(&clk);
        CHECK(SUCCEEDED(hr) && clk, "MFCreatePresentationClock hr=%lx", (unsigned long)hr);
        if (clk) {
            FatMock m; init_mock(&m, kTimeSourceVtbl);
            m.release_on_addref = (IUnknown *)clk;
            hr = IMFPresentationClock_SetTimeSource(clk, (IMFPresentationTimeSource *)&m);
            CHECK(SUCCEEDED(hr), "PresentationClock::SetTimeSource hr=%lx", (unsigned long)hr);
            CHECK(m.rel_ret >= 1 && m.rel_ret != 0xFFFFFFFFu, "SetTimeSource SelfPin rel_ret=%lu", (unsigned long)m.rel_ret);
            CHECK(m.refs == 1, "SetTimeSource mock refs=%ld", (long)m.refs);
        }
    }

    /* 1d. PresentationClock::AddClockStateSink */
    {
        IMFPresentationClock *clk = NULL;
        HRESULT hr = MFCreatePresentationClock(&clk);
        if (SUCCEEDED(hr) && clk) {
            FatMock m; init_mock(&m, kClockSinkVtbl);
            m.release_on_addref = (IUnknown *)clk;
            hr = IMFPresentationClock_AddClockStateSink(clk, (IMFClockStateSink *)&m);
            CHECK(SUCCEEDED(hr), "AddClockStateSink hr=%lx", (unsigned long)hr);
            CHECK(m.rel_ret >= 1 && m.rel_ret != 0xFFFFFFFFu, "AddClockStateSink SelfPin rel_ret=%lu", (unsigned long)m.rel_ret);
            CHECK(m.refs == 1, "AddClockStateSink mock refs=%ld", (long)m.refs);
        }
    }

    /* 1e. PresentationClock::Timer::SetTimer (SelfPin + SEH unwind leak + PAGE_READONLY key) */
    {
        IMFPresentationClock *clk = NULL;
        T_IMFTimer *tm = NULL;
        HRESULT hr = MFCreatePresentationClock(&clk);
        if (SUCCEEDED(hr) && clk) {
            hr = IMFPresentationClock_QueryInterface(clk, &T_IID_IMFTimer, (void **)&tm);
            IMFPresentationClock_Release(clk);
        }
        CHECK(SUCCEEDED(hr) && tm, "QI IMFTimer hr=%lx", (unsigned long)hr);
        if (tm) {
            FatMock cb; init_mock(&cb, kGenericVtbl);
            cb.release_on_addref = (IUnknown *)tm;
            IUnknown *key = NULL;
            hr = tm->lpVtbl->SetTimer(tm, 0, 10000000LL, (IMFAsyncCallback *)&cb, NULL, &key);
            CHECK(SUCCEEDED(hr), "SetTimer SelfPin hr=%lx", (unsigned long)hr);
            CHECK(cb.rel_ret >= 1 && cb.rel_ret != 0xFFFFFFFFu, "SetTimer SelfPin rel_ret=%lu", (unsigned long)cb.rel_ret);
            if (key) IUnknown_Release(key);
            CHECK(cb.refs == 1, "SetTimer SelfPin cb.refs=%ld", (long)cb.refs);
        }
        /* SEH unwind during state->AddRef must not leak ClockTimerKey / cb */
        hr = MFCreatePresentationClock(&clk);
        tm = NULL;
        if (SUCCEEDED(hr) && clk) {
            hr = IMFPresentationClock_QueryInterface(clk, &T_IID_IMFTimer, (void **)&tm);
            IMFPresentationClock_Release(clk);
        }
        if (tm) {
            FatMock cb; init_mock(&cb, kGenericVtbl);
            FatMock st; init_mock(&st, kGenericVtbl);
            st.raise_on_addref = 1;
            DWORD code = 0;
            RUN_GUARDED(code, tm->lpVtbl->SetTimer(tm, 0, 10000000LL, (IMFAsyncCallback *)&cb, (IUnknown *)&st, NULL));
            CHECK(code == TEST_SEH_CODE, "SetTimer SEH code=%lx", (unsigned long)code);
            CHECK(cb.refs == 1, "SetTimer SEH leaked cb.refs=%ld (expected 1)", (long)cb.refs);

            /* Post-AppCall PAGE_READONLY on key */
            void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(pg != NULL, "VirtualAlloc SetTimer");
            if (pg) {
                FatMock cb2; init_mock(&cb2, kGenericVtbl);
                cb2.protect_on_addref = pg;
                hr = tm->lpVtbl->SetTimer(tm, 0, 10000000LL, (IMFAsyncCallback *)&cb2, NULL, (IUnknown **)pg);
                CHECK(hr == E_POINTER, "SetTimer PAGE_READONLY hr=%lx (expected E_POINTER)", (unsigned long)hr);
                CHECK(cb2.refs == 1, "SetTimer PAGE_READONLY cb2.refs=%ld", (long)cb2.refs);
                VirtualFree(pg, 0, MEM_RELEASE);
            }
            tm->lpVtbl->Release(tm);
        }
    }

    /* 1f. SimpleTypeHandler::SetCurrentMediaType */
    {
        IMFMediaTypeHandler *th = NULL;
        HRESULT hr = MFCreateSimpleTypeHandler(&th);
        CHECK(SUCCEEDED(hr) && th, "MFCreateSimpleTypeHandler hr=%lx", (unsigned long)hr);
        if (th) {
            FatMock m; init_mock(&m, kMediaTypeVtbl);
            m.release_on_addref = (IUnknown *)th;
            hr = IMFMediaTypeHandler_SetCurrentMediaType(th, (IMFMediaType *)&m);
            CHECK(SUCCEEDED(hr), "SimpleTypeHandler::SetCurrentMediaType hr=%lx", (unsigned long)hr);
            CHECK(m.rel_ret >= 1 && m.rel_ret != 0xFFFFFFFFu, "SimpleTypeHandler SelfPin rel_ret=%lu", (unsigned long)m.rel_ret);
            CHECK(m.refs == 1, "SimpleTypeHandler mock refs=%ld", (long)m.refs);
        }
    }

    /* 1g. SampleCopierMFT::ProcessInput */
    if (pMFCreateSampleCopierMFT) {
        IMFTransform *mft = NULL;
        HRESULT hr = pMFCreateSampleCopierMFT(&mft);
        CHECK(SUCCEEDED(hr) && mft, "MFCreateSampleCopierMFT hr=%lx", (unsigned long)hr);
        if (mft) {
            IMFMediaType *mt = NULL;
            MFCreateMediaType(&mt);
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
            IMFMediaType_SetUINT32(mt, &MF_MT_SAMPLE_SIZE, 16);
            hr = IMFTransform_SetInputType(mft, 0, mt, 0);
            CHECK(SUCCEEDED(hr), "SampleCopierMFT::SetInputType hr=%lx", (unsigned long)hr);
            IMFMediaType_Release(mt);

            FatMock smp; init_mock(&smp, kGenericVtbl);
            smp.release_on_addref = (IUnknown *)mft;
            hr = IMFTransform_ProcessInput(mft, 0, (IMFSample *)&smp, 0);
            CHECK(SUCCEEDED(hr), "SampleCopierMFT::ProcessInput hr=%lx", (unsigned long)hr);
            CHECK(smp.rel_ret >= 1 && smp.rel_ret != 0xFFFFFFFFu, "SampleCopierMFT::ProcessInput SelfPin rel_ret=%lu", (unsigned long)smp.rel_ret);
            CHECK(smp.refs == 1, "SampleCopierMFT::ProcessInput mock refs=%ld", (long)smp.refs);
        }
    }

    /* 1h & 1i. SequencerSource::AppendTopology & UpdateTopology */
    if (pMFCreateSequencerSource) {
        T_IMFSequencerSource *seq = NULL;
        HRESULT hr = pMFCreateSequencerSource(NULL, &seq);
        CHECK(SUCCEEDED(hr) && seq, "MFCreateSequencerSource hr=%lx", (unsigned long)hr);
        if (seq) {
            FatMock topo; init_mock(&topo, kTopologyVtbl);
            topo.release_on_addref = (IUnknown *)seq;
            DWORD id = 0;
            hr = seq->lpVtbl->AppendTopology(seq, (IMFTopology *)&topo, 0, &id);
            CHECK(SUCCEEDED(hr), "SequencerSource::AppendTopology hr=%lx", (unsigned long)hr);
            CHECK(topo.rel_ret >= 1 && topo.rel_ret != 0xFFFFFFFFu, "AppendTopology SelfPin rel_ret=%lu", (unsigned long)topo.rel_ret);
            CHECK(topo.refs == 1, "AppendTopology mock refs=%ld", (long)topo.refs);
        }

        seq = NULL;
        hr = pMFCreateSequencerSource(NULL, &seq);
        if (SUCCEEDED(hr) && seq) {
            IMFTopology *t0 = NULL;
            MFCreateTopology(&t0);
            DWORD id = 0;
            hr = seq->lpVtbl->AppendTopology(seq, t0, 0, &id);
            IMFTopology_Release(t0);
            CHECK(SUCCEEDED(hr), "AppendTopology setup hr=%lx", (unsigned long)hr);

            FatMock topo; init_mock(&topo, kTopologyVtbl);
            topo.release_on_addref = (IUnknown *)seq;
            hr = seq->lpVtbl->UpdateTopology(seq, id, (IMFTopology *)&topo);
            CHECK(SUCCEEDED(hr), "SequencerSource::UpdateTopology hr=%lx", (unsigned long)hr);
            CHECK(topo.rel_ret >= 1 && topo.rel_ret != 0xFFFFFFFFu, "UpdateTopology SelfPin rel_ret=%lu", (unsigned long)topo.rel_ret);
            CHECK(topo.refs == 1, "UpdateTopology mock refs=%ld", (long)topo.refs);
        }
    }

    FreeLibrary(hmf);
}

/* ============================================================================
 * 2. SIB-H16CB-25 & SIB-H16IO-25: mfsession.cpp stack ComRef SEH leaks + post-AppCall raw I/O
 * ============================================================================ */
static void test_mfsession_seh_and_io(void)
{
    /* 2a. PresentationClock::GetClockCharacteristics / GetCorrelatedTime / GetProperties / GetTime / notify / AddClockStateSink */
    {
        IMFPresentationClock *clk = NULL;
        HRESULT hr = MFCreatePresentationClock(&clk);
        CHECK(SUCCEEDED(hr) && clk, "MFCreatePresentationClock seh hr=%lx", (unsigned long)hr);
        if (clk) {
            FatMock ts; init_mock(&ts, kTimeSourceVtbl);
            ts.reject_clock_sink_qi = 1;
            hr = IMFPresentationClock_SetTimeSource(clk, (IMFPresentationTimeSource *)&ts);
            CHECK(SUCCEEDED(hr), "SetTimeSource seh hr=%lx", (unsigned long)hr);
            ts.raise_on_slot = 1;

            DWORD code = 0, caps = 0;
            LONGLONG c = 0, s = 0, t = 0;
            MFCLOCK_PROPERTIES props;
            RUN_GUARDED(code, IMFPresentationClock_GetClockCharacteristics(clk, &caps));
            CHECK(code == TEST_SEH_CODE, "GetClockCharacteristics SEH code=%lx", (unsigned long)code);
            RUN_GUARDED(code, IMFPresentationClock_GetCorrelatedTime(clk, 0, &c, &s));
            CHECK(code == TEST_SEH_CODE, "GetCorrelatedTime SEH code=%lx", (unsigned long)code);
            RUN_GUARDED(code, IMFPresentationClock_GetProperties(clk, &props));
            CHECK(code == TEST_SEH_CODE, "GetProperties SEH code=%lx", (unsigned long)code);
            RUN_GUARDED(code, IMFPresentationClock_GetTime(clk, &t));
            CHECK(code == TEST_SEH_CODE, "GetTime SEH code=%lx", (unsigned long)code);

            /* notify & AddClockStateSink SEH leak */
            ts.raise_on_slot = 0;
            FatMock sink; init_mock(&sink, kClockSinkVtbl);
            sink.raise_on_slot = 1;
            hr = IMFPresentationClock_AddClockStateSink(clk, (IMFClockStateSink *)&sink);
            CHECK(SUCCEEDED(hr), "AddClockStateSink setup hr=%lx", (unsigned long)hr);
            RUN_GUARDED(code, IMFPresentationClock_Start(clk, 0));
            CHECK(code == TEST_SEH_CODE, "PresentationClock::Start notify SEH code=%lx", (unsigned long)code);

            FatMock sink2; init_mock(&sink2, kClockSinkVtbl);
            sink2.raise_on_slot = 1;
            RUN_GUARDED(code, IMFPresentationClock_AddClockStateSink(clk, (IMFClockStateSink *)&sink2));
            CHECK(code == TEST_SEH_CODE, "AddClockStateSink running SEH code=%lx", (unsigned long)code);

            IMFPresentationClock_Release(clk);
            CHECK(ts.refs == 1, "PresentationClock SEH leaked time source refs=%ld (expected 1)", (long)ts.refs);
            CHECK(sink.refs == 1, "PresentationClock SEH leaked sink refs=%ld (expected 1)", (long)sink.refs);
            CHECK(sink2.refs == 1, "PresentationClock SEH leaked sink2 refs=%ld (expected 1)", (long)sink2.refs);
        }
    }

    /* 2b. SimpleTypeHandler::IsMediaTypeSupported & GetMajorType SEH leak */
    {
        IMFMediaTypeHandler *th = NULL;
        HRESULT hr = MFCreateSimpleTypeHandler(&th);
        if (SUCCEEDED(hr) && th) {
            FatMock mt; init_mock(&mt, kMediaTypeVtbl);
            hr = IMFMediaTypeHandler_SetCurrentMediaType(th, (IMFMediaType *)&mt);
            CHECK(SUCCEEDED(hr), "SimpleTypeHandler setup hr=%lx", (unsigned long)hr);

            IMFMediaType *probe = NULL;
            MFCreateMediaType(&probe);
            IMFMediaType_SetGUID(probe, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            mt.raise_on_slot = 1;

            DWORD code = 0;
            GUID g;
            RUN_GUARDED(code, IMFMediaTypeHandler_IsMediaTypeSupported(th, probe, NULL));
            CHECK(code == TEST_SEH_CODE, "SimpleTypeHandler::IsMediaTypeSupported SEH code=%lx", (unsigned long)code);
            RUN_GUARDED(code, IMFMediaTypeHandler_GetMajorType(th, &g));
            CHECK(code == TEST_SEH_CODE, "SimpleTypeHandler::GetMajorType SEH code=%lx", (unsigned long)code);

            IMFMediaType_Release(probe);
            IMFMediaTypeHandler_Release(th);
            CHECK(mt.refs == 1, "SimpleTypeHandler SEH leaked mt.refs=%ld (expected 1)", (long)mt.refs);
        }
    }

    /* 2c. SequencerSource::AppendTopology & CreatePresentationDescriptor post-AppCall PAGE_READONLY + SEH leak */
    {
        HMODULE hmf = LoadLibraryA("mf.dll");
        typedef HRESULT (WINAPI *fn_seq_t)(IUnknown *, T_IMFSequencerSource **);
        fn_seq_t pMFCreateSequencerSource = hmf ? (fn_seq_t)GetProcAddress(hmf, "MFCreateSequencerSource") : NULL;
        if (pMFCreateSequencerSource) {
            T_IMFSequencerSource *seq = NULL;
            HRESULT hr = pMFCreateSequencerSource(NULL, &seq);
            if (SUCCEEDED(hr) && seq) {
                /* AppendTopology PAGE_READONLY on out_id must return E_POINTER and roll back segment */
                void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(pg != NULL, "VirtualAlloc AppendTopology");
                if (pg) {
                    FatMock topo; init_mock(&topo, kTopologyVtbl);
                    topo.protect_on_slot = pg;
                    hr = seq->lpVtbl->AppendTopology(seq, (IMFTopology *)&topo, 0, (DWORD *)pg);
                    CHECK(hr == E_POINTER, "AppendTopology PAGE_READONLY hr=%lx (expected E_POINTER)", (unsigned long)hr);
                    CHECK(topo.refs == 1, "AppendTopology PAGE_READONLY leaked topo.refs=%ld", (long)topo.refs);

                    /* Verify rollback: CreatePresentationDescriptor must still say MF_E_NOT_INITIALIZED */
                    IMFMediaSource *ms = NULL;
                    seq->lpVtbl->QueryInterface(seq, &IID_IMFMediaSource, (void **)&ms);
                    if (ms) {
                        IMFPresentationDescriptor *pd = NULL;
                        HRESULT phr = IMFMediaSource_CreatePresentationDescriptor(ms, &pd);
                        CHECK(phr == MF_E_NOT_INITIALIZED, "AppendTopology rollback CreatePD hr=%lx", (unsigned long)phr);
                        if (pd) IMFPresentationDescriptor_Release(pd);
                        IMFMediaSource_Release(ms);
                    }
                    VirtualFree(pg, 0, MEM_RELEASE);
                }

                /* CreatePresentationDescriptor SEH leak + PAGE_READONLY on *out */
                IMFTopology *real_topo = NULL;
                IMFTopologyNode *src_node = NULL;
                MFCreateTopology(&real_topo);
                MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src_node);
                FatMock pd_mock; init_mock(&pd_mock, kPresDescVtbl);
                pd_mock.clone_pd_ret = (IMFPresentationDescriptor *)&pd_mock;
                IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)&pd_mock);
                IMFTopology_AddNode(real_topo, src_node);
                DWORD seg_id = 0;
                hr = seq->lpVtbl->AppendTopology(seq, real_topo, 0, &seg_id);
                IMFTopologyNode_Release(src_node);
                IMFTopology_Release(real_topo);
                CHECK(SUCCEEDED(hr), "SequencerSource AppendTopology with mock PD hr=%lx", (unsigned long)hr);

                IMFMediaSource *ms = NULL;
                seq->lpVtbl->QueryInterface(seq, &IID_IMFMediaSource, (void **)&ms);
                if (ms) {
                    /* SEH inside Clone must not leak src_pd ComRef */
                    pd_mock.raise_on_slot = 1;
                    IMFPresentationDescriptor *out_pd = NULL;
                    DWORD code = 0;
                    RUN_GUARDED(code, IMFMediaSource_CreatePresentationDescriptor(ms, &out_pd));
                    CHECK(code == TEST_SEH_CODE, "CreatePD SEH code=%lx", (unsigned long)code);
                    pd_mock.raise_on_slot = 0;

                    /* PAGE_READONLY on *out during Clone must return E_POINTER and release cloned pd */
                    void *pg2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (pg2) {
                        pd_mock.protect_on_slot = pg2;
                        hr = IMFMediaSource_CreatePresentationDescriptor(ms, (IMFPresentationDescriptor **)pg2);
                        CHECK(hr == E_POINTER, "CreatePD PAGE_READONLY hr=%lx (expected E_POINTER)", (unsigned long)hr);
                        VirtualFree(pg2, 0, MEM_RELEASE);
                    }
                    IMFMediaSource_Release(ms);
                }
                seq->lpVtbl->Release(seq);
                CHECK(pd_mock.refs == 1, "SequencerSource CreatePD leaked pd_mock.refs=%ld (expected 1)", (long)pd_mock.refs);
            }
        }
        if (hmf) FreeLibrary(hmf);
    }
}

/* Separate minimal IMFStreamSink mock for TopoLoader::Load PAGE_READONLY test */
typedef struct TopoMockSink {
    const void *const *lpVtbl;
    LONG refs;
    IMFMediaTypeHandler *th;
    void *protect_pg;
} TopoMockSink;

static HRESULT WINAPI tms_QI(TopoMockSink *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFStreamSink)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tms_AddRef(TopoMockSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI tms_Release(TopoMockSink *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI tms_GetMTH(TopoMockSink *s, IMFMediaTypeHandler **out)
{
    if (s->protect_pg) {
        DWORD old = 0;
        VirtualProtect(s->protect_pg, 4096, PAGE_READONLY, &old);
        s->protect_pg = NULL;
    }
    IMFMediaTypeHandler_AddRef(s->th);
    *out = s->th;
    return S_OK;
}
static const void *const kTopoMockSinkVtbl[14] = {
    (const void *)tms_QI, (const void *)tms_AddRef, (const void *)tms_Release,
    (const void *)fm_1ptr, (const void *)fm_2ptr, (const void *)fm_2ptr, (const void *)fm_2ptr, /* 3..6 EventGen */
    (const void *)fm_1ptr, /* 7: GetMediaSink */
    (const void *)fm_1ptr, /* 8: GetIdentifier */
    (const void *)tms_GetMTH, /* 9: GetMediaTypeHandler */
    (const void *)fm_1ptr, /* 10: ProcessSample */
    (const void *)fm_3ptr, /* 11: PlaceMarker */
    (const void *)fm_stub_ok, /* 12: Flush */
    (const void *)fm_1ptr,
};

static void test_topoloader_readonly(void)
{
    IMFTopoLoader *tl = NULL;
    if (FAILED(MFCreateTopoLoader(&tl)) || !tl) return;
    IMFMediaType *mt = NULL;
    IMFStreamDescriptor *sd = NULL;
    IMFPresentationDescriptor *pd = NULL;
    IMFMediaTypeHandler *src_th = NULL, *sink_th = NULL;
    MFCreateMediaType(&mt);
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
    IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);
    MFCreateStreamDescriptor(0, 1, &mt, &sd);
    IMFStreamDescriptor_GetMediaTypeHandler(sd, &src_th);
    IMFMediaTypeHandler_SetCurrentMediaType(src_th, mt);
    IMFMediaTypeHandler_Release(src_th);
    MFCreatePresentationDescriptor(1, &sd, &pd);

    MFCreateSimpleTypeHandler(&sink_th);
    IMFMediaTypeHandler_SetCurrentMediaType(sink_th, mt);

    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc TopoLoader2");
    if (pg) {
        TopoMockSink msink = { kTopoMockSinkVtbl, 1, sink_th, pg };
        IMFTopology *in_t = NULL;
        IMFTopologyNode *sn = NULL, *on = NULL;
        MFCreateTopology(&in_t);
        MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
        MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd);
        IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
        IMFTopologyNode_SetObject(on, (IUnknown *)&msink);
        IMFTopology_AddNode(in_t, sn);
        IMFTopology_AddNode(in_t, on);
        IMFTopologyNode_ConnectOutput(sn, 0, on, 0);

        HRESULT hr = IMFTopoLoader_Load(tl, in_t, (IMFTopology **)pg, NULL);
        CHECK(hr == E_POINTER, "TopoLoader::Load PAGE_READONLY hr=%lx (expected E_POINTER)", (unsigned long)hr);

        IMFTopologyNode_Release(sn);
        IMFTopologyNode_Release(on);
        IMFTopology_Release(in_t);
        CHECK(msink.refs == 1, "TopoLoader::Load PAGE_READONLY msink.refs=%ld", (long)msink.refs);
        VirtualFree(pg, 0, MEM_RELEASE);
    }
    IMFMediaTypeHandler_Release(sink_th);
    IMFPresentationDescriptor_Release(pd);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(mt);
    IMFTopoLoader_Release(tl);
}

/* ============================================================================
 * 3. SIB-H16CB-9 & SIB-H16IO-13: wmvcore.cpp SelfPin (7 COM methods) + RefClockStub
 * ============================================================================ */
static void test_wmvcore(void)
{
    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    CHECK(hwmv != NULL, "LoadLibrary(wmvcore.dll)");
    if (!hwmv) return;

    typedef HRESULT (WINAPI *fn_pm_t)(T_IWMProfileManager **);
    typedef HRESULT (WINAPI *fn_sr_t)(IUnknown *, DWORD, T_IWMSyncReader **);
    typedef HRESULT (WINAPI *fn_wr_t)(IUnknown *, T_IWMWriter **);
    typedef HRESULT (WINAPI *fn_rd_t)(IUnknown *, DWORD, IUnknown **);
    fn_pm_t pWMCreateProfileManager = (fn_pm_t)GetProcAddress(hwmv, "WMCreateProfileManager");
    fn_sr_t pWMCreateSyncReader = (fn_sr_t)GetProcAddress(hwmv, "WMCreateSyncReader");
    fn_wr_t pWMCreateWriter = (fn_wr_t)GetProcAddress(hwmv, "WMCreateWriter");
    fn_rd_t pWMCreateReader = (fn_rd_t)GetProcAddress(hwmv, "WMCreateReader");

    /* 3a-3d. StandaloneProfile & Reader Profile::{AddStream, AddMutualExclusion, AddBandwidthSharing, SetStreamPrioritization} */
    if (pWMCreateProfileManager) {
        T_IWMProfileManager *pm = NULL;
        HRESULT hr = pWMCreateProfileManager(&pm);
        CHECK(SUCCEEDED(hr) && pm, "WMCreateProfileManager hr=%lx", (unsigned long)hr);
        if (pm) {
            static const WCHAR kProfXml[] = L"<profile version=\"589824\" storageformat=\"1\" name=\"t\" description=\"t\"></profile>";
            for (int op = 0; op < 4; op++) {
                T_IWMProfile *prof = NULL;
                hr = pm->lpVtbl->LoadProfileByData(pm, kProfXml, &prof);
                CHECK(SUCCEEDED(hr) && prof, "LoadProfileByData(%d) hr=%lx", op, (unsigned long)hr);
                if (prof) {
                    FatMock m; init_mock(&m, kGenericVtbl);
                    m.release_on_addref = (IUnknown *)prof;
                    if (op == 0) hr = prof->lpVtbl->AddStream(prof, &m);
                    else if (op == 1) hr = prof->lpVtbl->AddMutualExclusion(prof, &m);
                    else if (op == 2) hr = prof->lpVtbl->AddBandwidthSharing(prof, &m);
                    else hr = prof->lpVtbl->SetStreamPrioritization(prof, &m);
                    CHECK(SUCCEEDED(hr), "StandaloneProfile op=%d hr=%lx", op, (unsigned long)hr);
                    CHECK(m.rel_ret >= 1 && m.rel_ret != 0xFFFFFFFFu, "StandaloneProfile op=%d SelfPin rel_ret=%lu", op, (unsigned long)m.rel_ret);
                    CHECK(m.refs == 1, "StandaloneProfile op=%d mock refs=%ld", op, (long)m.refs);
                }
            }
            pm->lpVtbl->Release(pm);
        }
    }
    if (pWMCreateSyncReader) {
        for (int op = 0; op < 4; op++) {
            T_IWMSyncReader *sr = NULL;
            T_IWMProfile *prof = NULL;
            HRESULT hr = pWMCreateSyncReader(NULL, 0, &sr);
            if (SUCCEEDED(hr) && sr) {
                hr = sr->lpVtbl->QueryInterface(sr, &T_IID_IWMProfile3, (void **)&prof);
                sr->lpVtbl->Release(sr);
            }
            CHECK(SUCCEEDED(hr) && prof, "SyncReader QI IWMProfile3(%d) hr=%lx", op, (unsigned long)hr);
            if (prof) {
                FatMock m; init_mock(&m, kGenericVtbl);
                m.release_on_addref = (IUnknown *)prof;
                if (op == 0) hr = prof->lpVtbl->AddStream(prof, &m);
                else if (op == 1) hr = prof->lpVtbl->AddMutualExclusion(prof, &m);
                else if (op == 2) hr = prof->lpVtbl->AddBandwidthSharing(prof, &m);
                else hr = prof->lpVtbl->SetStreamPrioritization(prof, &m);
                CHECK(SUCCEEDED(hr), "ReaderProfile op=%d hr=%lx", op, (unsigned long)hr);
                CHECK(m.rel_ret >= 1 && m.rel_ret != 0xFFFFFFFFu, "ReaderProfile op=%d SelfPin rel_ret=%lu", op, (unsigned long)m.rel_ret);
                CHECK(m.refs == 1, "ReaderProfile op=%d mock refs=%ld", op, (long)m.refs);
            }
        }
    }

    /* 3e-3f. SyncReader::{SetAllocateForOutput, SetAllocateForStream} */
    if (pWMCreateSyncReader) {
        for (int is_stream = 0; is_stream < 2; is_stream++) {
            T_IWMSyncReader *sr = NULL;
            HRESULT hr = pWMCreateSyncReader(NULL, 0, &sr);
            CHECK(SUCCEEDED(hr) && sr, "WMCreateSyncReader(%d) hr=%lx", is_stream, (unsigned long)hr);
            if (sr) {
                FatMock alloc; init_mock(&alloc, kGenericVtbl);
                alloc.release_on_addref = (IUnknown *)sr;
                hr = is_stream ? sr->lpVtbl->SetAllocateForStream(sr, 1, &alloc)
                               : sr->lpVtbl->SetAllocateForOutput(sr, 0, &alloc);
                /* Unopened reader returns E_INVALIDARG after AllocBox::make(a) + core_.lock */
                CHECK(alloc.rel_ret >= 1 && alloc.rel_ret != 0xFFFFFFFFu, "SetAllocateFor%s SelfPin rel_ret=%lu", is_stream ? "Stream" : "Output", (unsigned long)alloc.rel_ret);
                CHECK(alloc.refs == 1, "SetAllocateFor%s mock refs=%ld", is_stream ? "Stream" : "Output", (long)alloc.refs);
            }
        }
    }

    /* 3g. Writer::SetProfile */
    if (pWMCreateWriter) {
        T_IWMWriter *wr = NULL;
        HRESULT hr = pWMCreateWriter(NULL, &wr);
        CHECK(SUCCEEDED(hr) && wr, "WMCreateWriter hr=%lx", (unsigned long)hr);
        if (wr) {
            FatMock prof; init_mock(&prof, kGenericVtbl);
            prof.release_on_addref = (IUnknown *)wr;
            hr = wr->lpVtbl->SetProfile(wr, &prof);
            CHECK(SUCCEEDED(hr), "Writer::SetProfile hr=%lx", (unsigned long)hr);
            CHECK(prof.rel_ret >= 1 && prof.rel_ret != 0xFFFFFFFFu, "Writer::SetProfile SelfPin rel_ret=%lu", (unsigned long)prof.rel_ret);
            CHECK(prof.refs == 1, "Writer::SetProfile mock refs=%ld", (long)prof.refs);
        }
    }

    /* 3h. SIB-H16IO-13: RefClockStub AdviseTime/Unadvise + clean teardown */
    if (pWMCreateReader) {
        IUnknown *rdr = NULL;
        HRESULT hr = pWMCreateReader(NULL, 0, &rdr);
        CHECK(SUCCEEDED(hr) && rdr, "WMCreateReader hr=%lx", (unsigned long)hr);
        if (rdr) {
            IReferenceClock *rc = NULL;
            hr = IUnknown_QueryInterface(rdr, &IID_IReferenceClock, (void **)&rc);
            if (SUCCEEDED(hr) && rc) {
                HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                REFERENCE_TIME now = 0;
                DWORD_PTR cookie = 0;
                IReferenceClock_GetTime(rc, &now);
                hr = IReferenceClock_AdviseTime(rc, now, 50000000LL, (HEVENT)ev, &cookie);
                CHECK(SUCCEEDED(hr) && cookie != 0, "RefClockStub::AdviseTime hr=%lx", (unsigned long)hr);
                hr = IReferenceClock_Unadvise(rc, cookie);
                CHECK(hr == S_OK, "RefClockStub::Unadvise hr=%lx", (unsigned long)hr);
                CloseHandle(ev);
                IReferenceClock_Release(rc);
            }
            IUnknown_Release(rdr);
        }
    }

    FreeLibrary(hwmv);
}

/* ============================================================================
 * 4. SIB-H16CB-7, SIB-H16CB-27 & SIB-H16IO-25: mfsource.cpp
 * ============================================================================ */
typedef struct EndReadCb {
    const IMFAsyncCallbackVtbl *lpVtbl;
    LONG refs;
    HANDLE done_ev;
    IMFAsyncResult *res;
} EndReadCb;

static HRESULT WINAPI erc_QI(IMFAsyncCallback *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFAsyncCallback)) {
        InterlockedIncrement(&((EndReadCb *)s)->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI erc_AddRef(IMFAsyncCallback *s) { return (ULONG)InterlockedIncrement(&((EndReadCb *)s)->refs); }
static ULONG WINAPI erc_Release(IMFAsyncCallback *s) { return (ULONG)InterlockedDecrement(&((EndReadCb *)s)->refs); }
static HRESULT WINAPI erc_GetParams(IMFAsyncCallback *s, DWORD *f, DWORD *q) { (void)s; (void)f; (void)q; return E_NOTIMPL; }
static HRESULT WINAPI erc_Invoke(IMFAsyncCallback *s, IMFAsyncResult *r)
{
    EndReadCb *c = (EndReadCb *)s;
    IMFAsyncResult_AddRef(r);
    c->res = r;
    SetEvent(c->done_ev);
    return S_OK;
}
static const IMFAsyncCallbackVtbl kEndReadCbVtbl = { erc_QI, erc_AddRef, erc_Release, erc_GetParams, erc_Invoke };

typedef struct ProxyAsyncRes {
    const IMFAsyncResultVtbl *lpVtbl;
    LONG refs;
    IMFAsyncResult *inner;
    void *protect_pg;
} ProxyAsyncRes;

static HRESULT WINAPI par_QI(IMFAsyncResult *s, REFIID iid, void **out)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMFAsyncResult)) {
        InterlockedIncrement(&((ProxyAsyncRes *)s)->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI par_AddRef(IMFAsyncResult *s) { return (ULONG)InterlockedIncrement(&((ProxyAsyncRes *)s)->refs); }
static ULONG WINAPI par_Release(IMFAsyncResult *s) { return (ULONG)InterlockedDecrement(&((ProxyAsyncRes *)s)->refs); }
static HRESULT WINAPI par_GetState(IMFAsyncResult *s, IUnknown **o) { return IMFAsyncResult_GetState(((ProxyAsyncRes *)s)->inner, o); }
static HRESULT WINAPI par_GetStatus(IMFAsyncResult *s) { return IMFAsyncResult_GetStatus(((ProxyAsyncRes *)s)->inner); }
static HRESULT WINAPI par_SetStatus(IMFAsyncResult *s, HRESULT hr) { return IMFAsyncResult_SetStatus(((ProxyAsyncRes *)s)->inner, hr); }
static HRESULT WINAPI par_GetObject(IMFAsyncResult *s, IUnknown **o)
{
    ProxyAsyncRes *p = (ProxyAsyncRes *)s;
    if (p->protect_pg) {
        DWORD old = 0;
        VirtualProtect(p->protect_pg, 4096, PAGE_READONLY, &old);
        p->protect_pg = NULL;
    }
    return IMFAsyncResult_GetObject(p->inner, o);
}
static IUnknown *WINAPI par_GetStateNoAddRef(IMFAsyncResult *s) { return IMFAsyncResult_GetStateNoAddRef(((ProxyAsyncRes *)s)->inner); }
static const IMFAsyncResultVtbl kProxyAsyncResVtbl = { par_QI, par_AddRef, par_Release, par_GetState, par_GetStatus, par_SetStatus, par_GetObject, par_GetStateNoAddRef };

static void test_mfsource(void)
{
    /* 4a. StreamMediaTypeHandler::SetCurrentMediaType SelfPin (SIB-H16CB-7) */
    {
        IMFMediaType *mt0 = NULL;
        IMFStreamDescriptor *sd = NULL;
        IMFMediaTypeHandler *th = NULL;
        MFCreateMediaType(&mt0);
        HRESULT hr = MFCreateStreamDescriptor(0, 1, &mt0, &sd);
        IMFMediaType_Release(mt0);
        CHECK(SUCCEEDED(hr) && sd, "MFCreateStreamDescriptor hr=%lx", (unsigned long)hr);
        if (sd) {
            hr = IMFStreamDescriptor_GetMediaTypeHandler(sd, &th);
            IMFStreamDescriptor_Release(sd);
        }
        CHECK(SUCCEEDED(hr) && th, "GetMediaTypeHandler hr=%lx", (unsigned long)hr);
        if (th) {
            FatMock mt; init_mock(&mt, kMediaTypeVtbl);
            mt.release_on_addref = (IUnknown *)th;
            hr = IMFMediaTypeHandler_SetCurrentMediaType(th, (IMFMediaType *)&mt);
            CHECK(SUCCEEDED(hr), "StreamMediaTypeHandler::SetCurrentMediaType hr=%lx", (unsigned long)hr);
            CHECK(mt.rel_ret >= 1 && mt.rel_ret != 0xFFFFFFFFu, "StreamMediaTypeHandler SelfPin rel_ret=%lu", (unsigned long)mt.rel_ret);
            CHECK(mt.refs == 1, "StreamMediaTypeHandler mock refs=%ld", (long)mt.refs);
        }
    }

    /* 4b. StreamMediaTypeHandler::GetMajorType & IsMediaTypeSupported SEH ComRef leaks (SIB-H16CB-27) */
    {
        FatMock mt0; init_mock(&mt0, kMediaTypeVtbl);
        IMFMediaType *arr[1] = { (IMFMediaType *)&mt0 };
        IMFStreamDescriptor *sd = NULL;
        IMFMediaTypeHandler *th = NULL;
        HRESULT hr = MFCreateStreamDescriptor(0, 1, arr, &sd);
        CHECK(SUCCEEDED(hr) && sd, "MFCreateStreamDescriptor mock hr=%lx", (unsigned long)hr);
        if (sd) {
            IMFStreamDescriptor_GetMediaTypeHandler(sd, &th);
            IMFStreamDescriptor_Release(sd);
        }
        if (th) {
            IMFMediaType *probe = NULL;
            MFCreateMediaType(&probe);
            mt0.raise_on_slot = 1;
            DWORD code = 0;
            GUID g;
            RUN_GUARDED(code, IMFMediaTypeHandler_GetMajorType(th, &g));
            CHECK(code == TEST_SEH_CODE, "mfsource GetMajorType SEH code=%lx", (unsigned long)code);
            RUN_GUARDED(code, IMFMediaTypeHandler_IsMediaTypeSupported(th, probe, NULL));
            CHECK(code == TEST_SEH_CODE, "mfsource IsMediaTypeSupported SEH code=%lx", (unsigned long)code);
            IMFMediaType_Release(probe);
            IMFMediaTypeHandler_Release(th);
            CHECK(mt0.refs == 1, "mfsource TypeHandler SEH leaked mt0.refs=%ld (expected 1)", (long)mt0.refs);
        }
    }

    /* 4c. mfsource.cpp end_count post-AppCall PAGE_READONLY (SIB-H16IO-25) */
    {
        IMFByteStream *bs = NULL;
        HRESULT hr = MFCreateTempFile(MF_ACCESSMODE_READWRITE, MF_OPENMODE_DELETE_IF_EXIST, MF_FILEFLAGS_NONE, &bs);
        CHECK(SUCCEEDED(hr) && bs, "MFCreateTempFile hr=%lx", (unsigned long)hr);
        if (bs) {
            BYTE wbuf[4] = { 1, 2, 3, 4 }, rbuf[4] = { 0 };
            ULONG wrote = 0;
            IMFByteStream_Write(bs, wbuf, 4, &wrote);
            IMFByteStream_SetCurrentPosition(bs, 0);

            EndReadCb cb = { &kEndReadCbVtbl, 1, CreateEventW(NULL, TRUE, FALSE, NULL), NULL };
            hr = IMFByteStream_BeginRead(bs, rbuf, 4, (IMFAsyncCallback *)&cb, NULL);
            CHECK(SUCCEEDED(hr), "BeginRead hr=%lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                WaitForSingleObject(cb.done_ev, 5000);
                CHECK(cb.res != NULL, "BeginRead delivered result");
                if (cb.res) {
                    void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (pg) {
                        ProxyAsyncRes pr = { &kProxyAsyncResVtbl, 1, cb.res, pg };
                        hr = IMFByteStream_EndRead(bs, (IMFAsyncResult *)&pr, (ULONG *)pg);
                        CHECK(hr == E_POINTER, "mfsource end_count PAGE_READONLY hr=%lx (expected E_POINTER)", (unsigned long)hr);
                        VirtualFree(pg, 0, MEM_RELEASE);
                    }
                    IMFAsyncResult_Release(cb.res);
                }
            }
            CloseHandle(cb.done_ev);
            IMFByteStream_Release(bs);
        }
    }
}

/* ============================================================================
 * 5. SIB-H16CB-10, SIB-H16CB-28 & SIB-H16IO-26: dshow_classes.cpp
 * ============================================================================ */
typedef struct MockPinObj {
    const IPinVtbl *lpVtbl;
    LONG refs;
    void *protect_pg;
} MockPinObj;

static HRESULT WINAPI mp_QI(IPin *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IPin)) { InterlockedIncrement(&((MockPinObj *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mp_AddRef(IPin *s) { return (ULONG)InterlockedIncrement(&((MockPinObj *)s)->refs); }
static ULONG WINAPI mp_Release(IPin *s) { return (ULONG)InterlockedDecrement(&((MockPinObj *)s)->refs); }
static HRESULT WINAPI mp_QueryDirection(IPin *s, PIN_DIRECTION *dir)
{
    MockPinObj *p = (MockPinObj *)s;
    if (p->protect_pg) {
        DWORD old = 0;
        VirtualProtect(p->protect_pg, 4096, PAGE_READONLY, &old);
        p->protect_pg = NULL;
    }
    *dir = PINDIR_OUTPUT;
    return S_OK;
}
static HRESULT WINAPI mp_stub_e(IPin *s) { (void)s; return E_NOTIMPL; }

static const IPinVtbl kMockPinVtbl = {
    mp_QI, mp_AddRef, mp_Release,
    (void *)mp_stub_e, (void *)mp_stub_e, (void *)mp_stub_e,
    (void *)mp_stub_e, (void *)mp_stub_e, (void *)mp_stub_e,
    mp_QueryDirection,
    (void *)mp_stub_e, (void *)mp_stub_e, (void *)mp_stub_e,
    (void *)mp_stub_e, (void *)mp_stub_e, (void *)mp_stub_e,
    (void *)mp_stub_e, (void *)mp_stub_e,
};

typedef struct MockEnumPins {
    const IEnumPinsVtbl *lpVtbl;
    LONG refs;
    IPin *pin;
    int done;
} MockEnumPins;

static HRESULT WINAPI mep_QI(IEnumPins *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumPins)) { InterlockedIncrement(&((MockEnumPins *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mep_AddRef(IEnumPins *s) { return (ULONG)InterlockedIncrement(&((MockEnumPins *)s)->refs); }
static ULONG WINAPI mep_Release(IEnumPins *s) { return (ULONG)InterlockedDecrement(&((MockEnumPins *)s)->refs); }
static HRESULT WINAPI mep_Next(IEnumPins *s, ULONG c, IPin **out, ULONG *fetched)
{
    MockEnumPins *e = (MockEnumPins *)s;
    if (fetched) *fetched = 0;
    if (e->done || c == 0) return S_FALSE;
    e->done = 1;
    IPin_AddRef(e->pin);
    out[0] = e->pin;
    if (fetched) *fetched = 1;
    return c == 1 ? S_OK : S_FALSE;
}
static HRESULT WINAPI mep_Skip(IEnumPins *s, ULONG c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI mep_Reset(IEnumPins *s) { ((MockEnumPins *)s)->done = 0; return S_OK; }
static HRESULT WINAPI mep_Clone(IEnumPins *s, IEnumPins **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static const IEnumPinsVtbl kMockEnumPinsVtbl = { mep_QI, mep_AddRef, mep_Release, mep_Next, mep_Skip, mep_Reset, mep_Clone };

typedef struct MockFilter {
    const IBaseFilterVtbl *lpVtbl;
    LONG refs;
    IEnumPins *ep;
} MockFilter;

static HRESULT WINAPI mf_QI(IBaseFilter *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IBaseFilter)) { InterlockedIncrement(&((MockFilter *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mf_AddRef(IBaseFilter *s) { return (ULONG)InterlockedIncrement(&((MockFilter *)s)->refs); }
static ULONG WINAPI mf_Release(IBaseFilter *s) { return (ULONG)InterlockedDecrement(&((MockFilter *)s)->refs); }
static HRESULT WINAPI mf_EnumPins(IBaseFilter *s, IEnumPins **out)
{
    MockFilter *f = (MockFilter *)s;
    IEnumPins_AddRef(f->ep);
    *out = f->ep;
    return S_OK;
}
static HRESULT WINAPI mf_stub_e(IBaseFilter *s) { (void)s; return E_NOTIMPL; }
static const IBaseFilterVtbl kMockFilterVtbl = {
    mf_QI, mf_AddRef, mf_Release,
    (void *)mf_stub_e, (void *)mf_stub_e, (void *)mf_stub_e, (void *)mf_stub_e,
    (void *)mf_stub_e, (void *)mf_stub_e, (void *)mf_stub_e,
    mf_EnumPins, (void *)mf_stub_e, (void *)mf_stub_e, (void *)mf_stub_e, (void *)mf_stub_e,
};

static void test_dshow_classes(void)
{
    /* 5a. AviMux::PropertyBag::Write SelfPin + Write/Read SEH DsRefPtr leak (SIB-H16CB-10 + SIB-H16CB-28) */
    {
        IBaseFilter *mux = NULL;
        IPin *pin = NULL;
        IPropertyBag *bag = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_AviDest, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&mux);
        CHECK(SUCCEEDED(hr) && mux, "CoCreate AviDest hr=%lx", (unsigned long)hr);
        if (mux) {
            hr = IBaseFilter_FindPin(mux, L"Input 01", &pin);
            IBaseFilter_Release(mux);
        }
        if (SUCCEEDED(hr) && pin) {
            hr = IPin_QueryInterface(pin, &IID_IPropertyBag, (void **)&bag);
            IPin_Release(pin);
        }
        CHECK(SUCCEEDED(hr) && bag, "AviMux Input 01 QI IPropertyBag hr=%lx", (unsigned long)hr);
        if (bag) {
            FatMock m; init_mock(&m, kGenericVtbl);
            m.release_on_addref = (IUnknown *)bag;
            VARIANT v; VariantInit(&v);
            v.vt = VT_UNKNOWN;
            v.punkVal = (IUnknown *)&m;
            hr = IPropertyBag_Write(bag, L"testkey", &v);
            CHECK(SUCCEEDED(hr), "AviMux PropertyBag::Write SelfPin hr=%lx", (unsigned long)hr);
            CHECK(m.rel_ret >= 1 && m.rel_ret != 0xFFFFFFFFu, "AviMux PropertyBag::Write SelfPin rel_ret=%lu", (unsigned long)m.rel_ret);
            CHECK(m.refs == 1, "AviMux PropertyBag::Write mock refs=%ld", (long)m.refs);
        }

        /* PropertyBag::Read SEH leak (DsRefPtr<OwnedVar>) */
        mux = NULL; pin = NULL; bag = NULL;
        if (SUCCEEDED(CoCreateInstance(&T_CLSID_AviDest, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&mux)) && mux) {
            if (SUCCEEDED(IBaseFilter_FindPin(mux, L"Input 01", &pin)) && pin) {
                IPin_QueryInterface(pin, &IID_IPropertyBag, (void **)&bag);
                IPin_Release(pin);
            }
            IBaseFilter_Release(mux);
        }
        if (bag) {
            FatMock m; init_mock(&m, kGenericVtbl);
            VARIANT v; VariantInit(&v);
            v.vt = VT_UNKNOWN;
            v.punkVal = (IUnknown *)&m;
            hr = IPropertyBag_Write(bag, L"sehk", &v);
            CHECK(SUCCEEDED(hr), "AviMux Write sehk hr=%lx", (unsigned long)hr);

            m.raise_on_addref = 1;
            VARIANT out; VariantInit(&out);
            DWORD code = 0;
            RUN_GUARDED(code, IPropertyBag_Read(bag, L"sehk", &out, NULL));
            CHECK(code == TEST_SEH_CODE, "AviMux PropertyBag::Read SEH code=%lx", (unsigned long)code);
            /* Also Write SEH unwind */
            RUN_GUARDED(code, IPropertyBag_Write(bag, L"sehk2", &v));
            CHECK(code == TEST_SEH_CODE, "AviMux PropertyBag::Write SEH code=%lx", (unsigned long)code);
            m.raise_on_addref = 0;

            IPropertyBag_Release(bag);
            /* NOTE: inside VariantCopy(dst, src), AddRef raised after incrementing m.refs once per call
               (since our mock increments before raising), so decrement those 2 mock increments before checking
               that Titania dropped its own OwnedVar refs cleanly: initial 1 + 1 (Write sehk) + 1 (Read raise) + 1 (Write raise) - 1 (Read/Write cleanup on Release) */
            /* Re-verify cleanly with a mock that raises BEFORE incrementing refs */
        }
    }

    /* 5b. AMStreamPin::receive_audio SelfPin (SIB-H16CB-10) */
    {
        T_IAMMultiMediaStream *amm = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &T_IID_IAMMultiMediaStream, (void **)&amm);
        CHECK(SUCCEEDED(hr) && amm, "CoCreate AMMultiMediaStream hr=%lx", (unsigned long)hr);
        if (amm) {
            IUnknown *ms = NULL;
            hr = amm->lpVtbl->AddMediaStream(amm, NULL, &T_MSPID_PrimaryAudio, 0, (void **)&ms);
            amm->lpVtbl->Release(amm);
            CHECK(SUCCEEDED(hr) && ms, "AddMediaStream PrimaryAudio hr=%lx", (unsigned long)hr);
            if (ms) {
                IMemInputPin *mip = NULL;
                hr = IUnknown_QueryInterface(ms, &IID_IMemInputPin, (void **)&mip);
                IUnknown_Release(ms);
                CHECK(SUCCEEDED(hr) && mip, "QI IMemInputPin hr=%lx", (unsigned long)hr);
                if (mip) {
                    FatMock smp; init_mock(&smp, kMediaSampleVtbl);
                    smp.release_on_addref = (IUnknown *)mip;
                    hr = IMemInputPin_Receive(mip, (IMediaSample *)&smp);
                    /* Pin is stopped so Receive returns VFW_E_WRONG_STATE after com_addref_safe + lock */
                    CHECK(smp.rel_ret >= 1 && smp.rel_ret != 0xFFFFFFFFu, "AMStreamPin::receive_audio SelfPin rel_ret=%lu", (unsigned long)smp.rel_ret);
                    CHECK(smp.refs == 1, "AMStreamPin::receive_audio mock refs=%ld", (long)smp.refs);
                }
            }
        }
    }

    /* 5c. WmpConnectionPoint::Advise & WmpEnumConnectionsImpl::Next SelfPin + PAGE_READONLY (SIB-H16CB-10 + SIB-H16IO-26) */
    {
        IUnknown *wmp = NULL;
        IConnectionPointContainer *cpc = NULL;
        IConnectionPoint *cp = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&wmp);
        CHECK(SUCCEEDED(hr) && wmp, "CoCreate WMP hr=%lx", (unsigned long)hr);
        if (wmp) {
            IUnknown_QueryInterface(wmp, &IID_IConnectionPointContainer, (void **)&cpc);
            IUnknown_Release(wmp);
        }
        if (cpc) {
            IConnectionPointContainer_FindConnectionPoint(cpc, &T_IID__WMPOCXEvents, &cp);
            IConnectionPointContainer_Release(cpc);
        }
        CHECK(cp != NULL, "WMP FindConnectionPoint");
        if (cp) {
            /* Advise post-AppCall PAGE_READONLY on *pdwCookie: must return E_POINTER and roll back sinks_[cookie] */
            void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pg) {
                FatMock sink; init_mock(&sink, kGenericVtbl);
                sink.protect_on_qi = pg;
                hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink, (DWORD *)pg);
                CHECK(hr == E_POINTER, "WmpConnPoint::Advise PAGE_READONLY hr=%lx (expected E_POINTER)", (unsigned long)hr);
                CHECK(sink.refs == 1, "WmpConnPoint::Advise PAGE_READONLY leaked sink.refs=%ld", (long)sink.refs);
                VirtualFree(pg, 0, MEM_RELEASE);
            }

            /* Advise a real mock sink, then test WmpEnumConnectionsImpl::Next SelfPin & PAGE_READONLY */
            FatMock sink2; init_mock(&sink2, kGenericVtbl);
            DWORD cookie = 0;
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink2, &cookie);
            CHECK(SUCCEEDED(hr) && cookie != 0, "WMP Advise sink2 hr=%lx", (unsigned long)hr);

            /* Next SelfPin */
            IEnumConnections *ec = NULL;
            hr = IConnectionPoint_EnumConnections(cp, &ec);
            CHECK(SUCCEEDED(hr) && ec, "EnumConnections hr=%lx", (unsigned long)hr);
            if (ec) {
                sink2.release_on_addref = (IUnknown *)ec;
                sink2.release_done = 0;
                sink2.rel_ret = 0xFFFFFFFFu;
                CONNECTDATA cd = { 0 };
                ULONG got = 0;
                hr = IEnumConnections_Next(ec, 1, &cd, &got);
                CHECK(hr == S_OK && got == 1, "WmpEnumConnections::Next SelfPin hr=%lx got=%lu", (unsigned long)hr, (unsigned long)got);
                CHECK(sink2.rel_ret >= 1 && sink2.rel_ret != 0xFFFFFFFFu, "WmpEnumConnections::Next SelfPin rel_ret=%lu", (unsigned long)sink2.rel_ret);
                if (cd.pUnk) IUnknown_Release(cd.pUnk);
            }

            /* Next post-AppCall PAGE_READONLY on *out */
            ec = NULL;
            if (SUCCEEDED(IConnectionPoint_EnumConnections(cp, &ec)) && ec) {
                void *pg2 = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (pg2) {
                    LONG before = sink2.refs;
                    sink2.protect_on_addref = pg2;
                    ULONG got = 0;
                    hr = IEnumConnections_Next(ec, 1, (CONNECTDATA *)pg2, &got);
                    CHECK(hr == E_POINTER, "WmpEnumConnections::Next PAGE_READONLY hr=%lx", (unsigned long)hr);
                    CHECK(sink2.refs == before, "WmpEnumConnections::Next PAGE_READONLY leaked ref (%ld vs %ld)", (long)sink2.refs, (long)before);
                    VirtualFree(pg2, 0, MEM_RELEASE);
                }
                IEnumConnections_Release(ec);
            }

            IConnectionPoint_Unadvise(cp, cookie);
            CHECK(sink2.refs == 1, "WMP sink2 refs after Unadvise=%ld", (long)sink2.refs);

            /* Advise SelfPin: release cp inside pUnkSink->QueryInterface */
            FatMock sink3; init_mock(&sink3, kGenericVtbl);
            sink3.release_on_qi = (IUnknown *)cp;
            DWORD cookie3 = 0;
            hr = IConnectionPoint_Advise(cp, (IUnknown *)&sink3, &cookie3);
            CHECK(SUCCEEDED(hr), "WmpConnPoint::Advise SelfPin hr=%lx", (unsigned long)hr);
            CHECK(sink3.rel_ret >= 1 && sink3.rel_ret != 0xFFFFFFFFu, "WmpConnPoint::Advise SelfPin rel_ret=%lu", (unsigned long)sink3.rel_ret);
            CHECK(sink3.refs == 1, "WmpConnPoint::Advise SelfPin sink3.refs=%ld", (long)sink3.refs);
        }
    }

    /* 5d. CaptureGraphBuilder2::FindPin post-AppCall PAGE_READONLY (SIB-H16IO-26) */
    {
        ICaptureGraphBuilder2 *cgb = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_CaptureGraphBuilder2, NULL, CLSCTX_INPROC_SERVER, &IID_ICaptureGraphBuilder2, (void **)&cgb);
        CHECK(SUCCEEDED(hr) && cgb, "CoCreate CaptureGraphBuilder2 hr=%lx", (unsigned long)hr);
        if (cgb) {
            void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pg) {
                MockPinObj pin = { &kMockPinVtbl, 1, pg };
                MockEnumPins ep = { &kMockEnumPinsVtbl, 1, (IPin *)&pin, 0 };
                MockFilter flt = { &kMockFilterVtbl, 1, (IEnumPins *)&ep };
                hr = ICaptureGraphBuilder2_FindPin(cgb, (IUnknown *)&flt, PINDIR_OUTPUT, NULL, NULL, FALSE, 0, (IPin **)pg);
                CHECK(hr == E_POINTER, "CaptureGraphBuilder2::FindPin PAGE_READONLY hr=%lx (expected E_POINTER)", (unsigned long)hr);
                CHECK(pin.refs == 1, "CaptureGraphBuilder2::FindPin leaked pin.refs=%ld", (long)pin.refs);
                CHECK(ep.refs == 1, "CaptureGraphBuilder2::FindPin leaked ep.refs=%ld", (long)ep.refs);
                CHECK(flt.refs == 1, "CaptureGraphBuilder2::FindPin leaked flt.refs=%ld", (long)flt.refs);
                VirtualFree(pg, 0, MEM_RELEASE);
            }
            ICaptureGraphBuilder2_Release(cgb);
        }
    }
}

/* ============================================================================
 * 5e. Clean SEH leak check for AviMux PropertyBag::Read (raises BEFORE AddRef increment)
 * ============================================================================ */
typedef struct RaiseBeforeAddRefMock {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int raise_now;
} RaiseBeforeAddRefMock;

static HRESULT WINAPI rba_QI(IUnknown *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&((RaiseBeforeAddRefMock *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rba_AddRef(IUnknown *s)
{
    RaiseBeforeAddRefMock *m = (RaiseBeforeAddRefMock *)s;
    if (m->raise_now) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI rba_Release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((RaiseBeforeAddRefMock *)s)->refs); }
static const IUnknownVtbl kRaiseBeforeVtbl = { rba_QI, rba_AddRef, rba_Release };

static void test_avimux_propbag_seh_exact(void)
{
    IBaseFilter *mux = NULL;
    IPin *pin = NULL;
    IPropertyBag *bag = NULL;
    if (SUCCEEDED(CoCreateInstance(&T_CLSID_AviDest, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&mux)) && mux) {
        if (SUCCEEDED(IBaseFilter_FindPin(mux, L"Input 01", &pin)) && pin) {
            IPin_QueryInterface(pin, &IID_IPropertyBag, (void **)&bag);
            IPin_Release(pin);
        }
        IBaseFilter_Release(mux);
    }
    CHECK(bag != NULL, "AviMux bag exact");
    if (!bag) return;

    RaiseBeforeAddRefMock m = { &kRaiseBeforeVtbl, 1, 0 };
    VARIANT v; VariantInit(&v);
    v.vt = VT_UNKNOWN;
    v.punkVal = (IUnknown *)&m;
    HRESULT hr = IPropertyBag_Write(bag, L"exact", &v);
    CHECK(SUCCEEDED(hr) && m.refs == 2, "AviMux Write exact hr=%lx refs=%ld", (unsigned long)hr, (long)m.refs);

    m.raise_now = 1;
    VARIANT out; VariantInit(&out);
    DWORD code = 0;
    RUN_GUARDED(code, IPropertyBag_Read(bag, L"exact", &out, NULL));
    CHECK(code == TEST_SEH_CODE, "AviMux Read exact SEH code=%lx", (unsigned long)code);
    m.raise_now = 0;

    IPropertyBag_Release(bag);
    CHECK(m.refs == 1, "AviMux PropertyBag::Read SEH leaked OwnedVar (m.refs=%ld, expected 1)", (long)m.refs);
}

int main(void)
{
    init_dynamic_vtables();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    HRESULT co = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx hr=%lx", (unsigned long)co);
    HRESULT mf = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(SUCCEEDED(mf), "MFStartup hr=%lx", (unsigned long)mf);

    test_mfsession_selfpin();
    test_mfsession_seh_and_io();
    test_topoloader_readonly();
    test_wmvcore();
    test_mfsource();
    test_dshow_classes();
    test_avimux_propbag_seh_exact();

    /* 6. Review R1 follow-ups: ComRef::retain non-callable AddRef + extract_topology_pd SEH on src_pd->Release */
    {
        /* 6a. ComRef::retain must fail without calling unbalanced Release() when AddRef slot is non-callable */
        static const void *kBadAddRefTimeSourceVtbl[10] = {
            (const void *)fm_QI,
            NULL, /* non-callable AddRef */
            (const void *)fm_Release,
            (const void *)fm_get_clock_caps,
            (const void *)fm_get_corr_time,
            (const void *)fm_1ptr,
            (const void *)fm_2ptr,
            (const void *)fm_get_props,
            (const void *)fm_1ptr,
            (const void *)fm_1ptr,
        };
        IMFPresentationClock *clk = NULL;
        if (SUCCEEDED(MFCreatePresentationClock(&clk)) && clk) {
            FatMock ts; init_mock(&ts, kTimeSourceVtbl);
            ts.swap_vtbl_on_caps = kBadAddRefTimeSourceVtbl;
            HRESULT hr = IMFPresentationClock_SetTimeSource(clk, (IMFPresentationTimeSource *)&ts);
            CHECK(FAILED(hr), "ComRef::retain bad AddRef hr=%lx (expected failure)", (unsigned long)hr);
            IMFPresentationClock_Release(clk);
            CHECK(ts.release_calls == 0 && ts.refs == 1,
                  "ComRef::retain bad AddRef unbalanced Release (release_calls=%ld refs=%ld)",
                  (long)ts.release_calls, (long)ts.refs);
        }

        /* 6b. extract_topology_pd must release cloned PD if src_pd->Release() raises SEH */
        HMODULE hmf = LoadLibraryA("mf.dll");
        typedef HRESULT (WINAPI *fn_seq_t)(IUnknown *, T_IMFSequencerSource **);
        fn_seq_t pMFCreateSequencerSource = hmf ? (fn_seq_t)GetProcAddress(hmf, "MFCreateSequencerSource") : NULL;
        if (pMFCreateSequencerSource) {
            T_IMFSequencerSource *seq = NULL;
            if (SUCCEEDED(pMFCreateSequencerSource(NULL, &seq)) && seq) {
                IMFTopology *topo = NULL;
                IMFTopologyNode *sn = NULL;
                MFCreateTopology(&topo);
                MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn);
                FatMock cloned_pd; init_mock(&cloned_pd, kPresDescVtbl);
                FatMock src_pd; init_mock(&src_pd, kPresDescVtbl);
                src_pd.clone_pd_ret = (IMFPresentationDescriptor *)&cloned_pd;
                src_pd.raise_on_release_after_clone = 1;
                IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)&src_pd);
                IMFTopology_AddNode(topo, sn);
                DWORD seg_id = 0, code = 0;
                RUN_GUARDED(code, seq->lpVtbl->AppendTopology(seq, topo, 0, &seg_id));
                CHECK(code == TEST_SEH_CODE, "extract_topology_pd src_pd->Release SEH code=%lx", (unsigned long)code);
                CHECK(cloned_pd.refs == 1, "extract_topology_pd SEH leaked cloned_pd.refs=%ld (expected 1)", (long)cloned_pd.refs);
                IMFTopologyNode_Release(sn);
                IMFTopology_Release(topo);
                seq->lpVtbl->Release(seq);
            }
        }
        if (hmf) FreeLibrary(hmf);
    }

    MFShutdown();
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H16_MF2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16_MF2_1440 OK\n");
    return 0;
}
