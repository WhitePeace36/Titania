/*
 * Bug Hunt 70 Follow-Up regression test (H70-DLK-10, 10th sibling):
 *   src/dsound_internal.h + src/dsound*.cpp:
 *   Retiring DirectSound's MTA usage cookie under TerminateThread (inside ~DSound())
 *   must NOT register a global TT_RETIRE_DRAIN_HOOK that invokes ole32!CoDecrementMTAUsage
 *   -> tt_com_revoke_apartment(0) (guest COM Release / FreeLibrary) from unrelated
 *   CloseHandle / ReadFile / WriteFile / thread-exit paths.
 *   Instead, retired DirectSound MTA cookies must drain strictly at unlocked DirectSound
 *   API entry points (GetDeviceID, DirectSoundCreate8, Release, etc.) with zero leak.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmreg.h>
#include <dsound.h>
#include <mediaobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

static const GUID MY_IID_IUnknown            = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IClassFactory       = { 0x00000001, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID MY_IID_IDirectSoundBuffer8 = { 0x6825a449, 0x7524, 0x4d82, { 0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e } };
static const GUID MY_IID_IMediaObject        = { 0xD8AD0F58, 0x5494, 0x4102, { 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4 } };
static const GUID MY_IID_IMediaObjectInPlace = { 0x651B9AD0, 0x0FC7, 0x4AA9, { 0x95, 0x38, 0xD8, 0x99, 0x31, 0x01, 0x07, 0x41 } };
static const GUID MY_DSDEVID_DefaultPlayback = { 0xdef00000, 0x9c6d, 0x47ed, { 0xaa, 0xf1, 0x4d, 0xda, 0x8f, 0x2b, 0x5c, 0x03 } };

static const GUID MY_CLSID_BLOCK_DMO  = { 0x77701440, 0x1010, 0x4a70, { 0x81, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x01 } };
static const GUID MY_CLSID_SENTINEL   = { 0x77701440, 0x1010, 0x4a70, { 0x81, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x02 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

typedef HRESULT (WINAPI *pfn_DirectSoundCreate8)(const GUID *, IDirectSound8 **, IUnknown *);
typedef HRESULT (WINAPI *pfn_GetDeviceID)(const GUID *, GUID *);
typedef HRESULT (WINAPI *pfn_CoRegisterClassObject)(const GUID *, IUnknown *, DWORD, DWORD, DWORD *);
typedef HRESULT (WINAPI *pfn_CoGetApartmentType)(int *, int *);

static pfn_DirectSoundCreate8    pDirectSoundCreate8;
static pfn_GetDeviceID           pGetDeviceID;
static pfn_CoRegisterClassObject pCoRegisterClassObject;
static pfn_CoGetApartmentType    pCoGetApartmentType;

enum {
    MY_APTTYPE_MTA = 1,
    MY_APTTYPEQUALIFIER_IMPLICIT_MTA = 1
};

/* ---- Unrelated I/O helper (triggers tt_retire_obj_drain via CloseHandle/ReadFile/WriteFile/exit) ---- */
static volatile LONG g_unrelated_tid = 0;

static DWORD WINAPI unrelated_io_thread(void *arg)
{
    (void)arg;
    InterlockedExchange(&g_unrelated_tid, (LONG)GetCurrentThreadId());
    for (int i = 0; i < 16; i++) {
        HANDLE r = NULL, w = NULL;
        if (CreatePipe(&r, &w, NULL, 0)) {
            char msg[4] = { 'p', 'i', 'n', 'g' };
            char buf[4] = { 0 };
            DWORD nw = 0, nr = 0;
            WriteFile(w, msg, sizeof msg, &nw, NULL);
            ReadFile(r, buf, sizeof buf, &nr, NULL);
            CloseHandle(w);
            CloseHandle(r);
        }
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev) CloseHandle(ev);
    }
    return 0;
}

static void run_unrelated_io(void)
{
    HANDLE th = CreateThread(NULL, 0, unrelated_io_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread(unrelated_io) failed");
    if (th) {
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "unrelated_io_thread timed out");
        CloseHandle(th);
    }
    HANDLE r = NULL, w = NULL;
    if (CreatePipe(&r, &w, NULL, 0)) {
        char b = 'x', o = 0;
        DWORD n = 0;
        WriteFile(w, &b, 1, &n, NULL);
        ReadFile(r, &o, 1, &n, NULL);
        CloseHandle(w);
        CloseHandle(r);
    }
}

/* ---- MTA revocation sentinel IClassFactory ---- */
static volatile LONG g_disallow_revoke = 0;
static volatile LONG g_sentinel_rel_calls = 0;
static volatile LONG g_sentinel_rel_tid = 0;
static volatile LONG g_sentinel_wrong_ctx = 0;
static volatile LONG g_sentinel_raise_seh = 0;

static jmp_buf g_veh_jb;
static volatile LONG g_veh_armed = 0;
static DWORD g_veh_tid = 0;
#define MY_TEST_SEH_CODE 0xE0701440u

static LONG CALLBACK test_seh_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != MY_TEST_SEH_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_veh_tid || !InterlockedCompareExchange(&g_veh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_veh_armed, 0);
    longjmp(g_veh_jb, 1);
}

typedef struct {
    const IClassFactoryVtbl *lpVtbl;
    volatile LONG refs;
} SentinelCF;

static HRESULT WINAPI sentinel_qi(IClassFactory *iface, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (guid_eq(iid, &MY_IID_IUnknown) || guid_eq(iid, &MY_IID_IClassFactory)) {
        InterlockedIncrement(&((SentinelCF *)iface)->refs);
        *out = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI sentinel_addref(IClassFactory *iface)
{
    return (ULONG)InterlockedIncrement(&((SentinelCF *)iface)->refs);
}
static ULONG WINAPI sentinel_release(IClassFactory *iface)
{
    DWORD tid = GetCurrentThreadId();
    InterlockedIncrement(&g_sentinel_rel_calls);
    InterlockedExchange(&g_sentinel_rel_tid, (LONG)tid);
    if (InterlockedCompareExchange(&g_disallow_revoke, 0, 0) != 0 ||
        (LONG)tid == InterlockedCompareExchange(&g_unrelated_tid, 0, 0)) {
        InterlockedIncrement(&g_sentinel_wrong_ctx);
    }
    ULONG r = (ULONG)InterlockedDecrement(&((SentinelCF *)iface)->refs);
    if (InterlockedCompareExchange(&g_sentinel_raise_seh, 0, 0) != 0) {
        InterlockedExchange(&g_sentinel_raise_seh, 0);
        RaiseException(MY_TEST_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI sentinel_create(IClassFactory *iface, IUnknown *outer, REFIID iid, void **out)
{
    (void)iface; (void)outer; (void)iid;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI sentinel_lock(IClassFactory *iface, BOOL f) { (void)iface; (void)f; return S_OK; }

static const IClassFactoryVtbl g_sentinel_vtbl = {
    sentinel_qi, sentinel_addref, sentinel_release, sentinel_create, sentinel_lock
};
static SentinelCF g_sentinel_cf = { &g_sentinel_vtbl, 1 };

/* ---- Blocking guest DMO to pause mixer thread during DSound::~DSound() -> dev->shutdown() ---- */
static HANDLE g_ev_in_mixer = NULL;
static HANDLE g_ev_release_mixer = NULL;
static volatile LONG g_dmo_blocked_once = 0;

typedef struct BlockDmo BlockDmo;
typedef struct {
    const IMediaObjectInPlaceVtbl *lpVtbl;
    BlockDmo *parent;
} BlockDmoIP;

struct BlockDmo {
    const IMediaObjectVtbl *lpVtbl;
    BlockDmoIP ip;
    volatile LONG refs;
};

static ULONG WINAPI bdmo_addref(IMediaObject *iface)
{
    return (ULONG)InterlockedIncrement(&((BlockDmo *)iface)->refs);
}
static ULONG WINAPI bdmo_release(IMediaObject *iface)
{
    BlockDmo *self = (BlockDmo *)iface;
    ULONG r = (ULONG)InterlockedDecrement(&self->refs);
    if (r == 0) free(self);
    return r;
}
static HRESULT WINAPI bdmo_qi(IMediaObject *iface, REFIID iid, void **out)
{
    BlockDmo *self = (BlockDmo *)iface;
    if (!out) return E_POINTER;
    *out = NULL;
    if (guid_eq(iid, &MY_IID_IUnknown) || guid_eq(iid, &MY_IID_IMediaObject)) {
        bdmo_addref(iface);
        *out = iface;
        return S_OK;
    }
    if (guid_eq(iid, &MY_IID_IMediaObjectInPlace)) {
        bdmo_addref(iface);
        *out = &self->ip;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI bdmo_set_in(IMediaObject *iface, DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags)
{
    (void)iface; (void)i; (void)mt; (void)flags;
    return S_OK;
}
static HRESULT WINAPI bdmo_set_out(IMediaObject *iface, DWORD i, const DMO_MEDIA_TYPE *mt, DWORD flags)
{
    (void)iface; (void)i; (void)mt; (void)flags;
    return S_OK;
}
static HRESULT WINAPI bdmo_disc(IMediaObject *iface, DWORD i) { (void)iface; (void)i; return S_OK; }
static HRESULT WINAPI bdmo_stub_hr(IMediaObject *iface) { (void)iface; return E_NOTIMPL; }

static HRESULT WINAPI bdmo_ip_qi(IMediaObjectInPlace *iface, REFIID iid, void **out)
{
    return bdmo_qi((IMediaObject *)((BlockDmoIP *)iface)->parent, iid, out);
}
static ULONG WINAPI bdmo_ip_addref(IMediaObjectInPlace *iface)
{
    return bdmo_addref((IMediaObject *)((BlockDmoIP *)iface)->parent);
}
static ULONG WINAPI bdmo_ip_release(IMediaObjectInPlace *iface)
{
    return bdmo_release((IMediaObject *)((BlockDmoIP *)iface)->parent);
}
static HRESULT WINAPI bdmo_ip_process(IMediaObjectInPlace *iface, ULONG size, BYTE *data, REFERENCE_TIME start, DWORD flags)
{
    (void)iface; (void)size; (void)data; (void)start; (void)flags;
    if (InterlockedCompareExchange(&g_dmo_blocked_once, 1, 0) == 0) {
        SetEvent(g_ev_in_mixer);
        WaitForSingleObject(g_ev_release_mixer, 10000);
    }
    return S_OK;
}
static HRESULT WINAPI bdmo_ip_clone(IMediaObjectInPlace *iface, IMediaObjectInPlace **out)
{
    (void)iface; (void)out;
    return E_NOTIMPL;
}
static HRESULT WINAPI bdmo_ip_latency(IMediaObjectInPlace *iface, REFERENCE_TIME *lat)
{
    (void)iface;
    if (lat) *lat = 0;
    return S_OK;
}

static const IMediaObjectInPlaceVtbl g_bdmo_ip_vtbl = {
    bdmo_ip_qi, bdmo_ip_addref, bdmo_ip_release,
    bdmo_ip_process, bdmo_ip_clone, bdmo_ip_latency
};
static const IMediaObjectVtbl g_bdmo_vtbl = {
    bdmo_qi, bdmo_addref, bdmo_release,
    (void *)bdmo_stub_hr, (void *)bdmo_stub_hr, (void *)bdmo_stub_hr,
    (void *)bdmo_stub_hr, (void *)bdmo_stub_hr,
    bdmo_set_in, bdmo_set_out,
    (void *)bdmo_stub_hr, (void *)bdmo_stub_hr, (void *)bdmo_stub_hr,
    (void *)bdmo_stub_hr, (void *)bdmo_stub_hr, (void *)bdmo_stub_hr,
    (void *)bdmo_stub_hr, bdmo_disc,
    (void *)bdmo_stub_hr, (void *)bdmo_stub_hr, (void *)bdmo_stub_hr,
    (void *)bdmo_stub_hr, (void *)bdmo_stub_hr, (void *)bdmo_stub_hr
};

typedef struct {
    const IClassFactoryVtbl *lpVtbl;
    volatile LONG refs;
} BlockDmoCF;

static HRESULT WINAPI dcf_qi(IClassFactory *iface, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (guid_eq(iid, &MY_IID_IUnknown) || guid_eq(iid, &MY_IID_IClassFactory)) {
        InterlockedIncrement(&((BlockDmoCF *)iface)->refs);
        *out = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dcf_addref(IClassFactory *iface) { return (ULONG)InterlockedIncrement(&((BlockDmoCF *)iface)->refs); }
static ULONG WINAPI dcf_release(IClassFactory *iface) { return (ULONG)InterlockedDecrement(&((BlockDmoCF *)iface)->refs); }
static HRESULT WINAPI dcf_create(IClassFactory *iface, IUnknown *outer, REFIID iid, void **out)
{
    (void)iface;
    if (outer) return CLASS_E_NOAGGREGATION;
    BlockDmo *d = (BlockDmo *)calloc(1, sizeof(*d));
    if (!d) return E_OUTOFMEMORY;
    d->lpVtbl = &g_bdmo_vtbl;
    d->ip.lpVtbl = &g_bdmo_ip_vtbl;
    d->ip.parent = d;
    d->refs = 1;
    HRESULT hr = bdmo_qi((IMediaObject *)d, iid, out);
    bdmo_release((IMediaObject *)d);
    return hr;
}
static HRESULT WINAPI dcf_lock(IClassFactory *iface, BOOL f) { (void)iface; (void)f; return S_OK; }

static const IClassFactoryVtbl g_dcf_vtbl = { dcf_qi, dcf_addref, dcf_release, dcf_create, dcf_lock };
static BlockDmoCF g_dmo_cf = { &g_dcf_vtbl, 1 };

typedef struct {
    IDirectSound8 *ds;
    HANDLE ev_start;
} RelCtx;

static DWORD WINAPI release_ds_thread(void *arg)
{
    RelCtx *ctx = (RelCtx *)arg;
    SetEvent(ctx->ev_start);
    IDirectSound8_Release(ctx->ds);
    return 0;
}

/* Creates a DirectSound8 object, registers sentinel in its implicit MTA, blocks its mixer thread
 * inside our DMO, starts Release() on a worker thread so it blocks in ~DSound()->dev->shutdown()
 * with undo_mta armed, terminates that thread so mta_cookie is retired onto g_ds_retired_mta_cookies,
 * then unblocks the mixer thread. Caller holds *out_sb8 until after checking isolation/drain. */
static int retire_ds_mta_via_terminate(IDirectSoundBuffer8 **out_sb8, const char *label)
{
    *out_sb8 = NULL;
    ResetEvent(g_ev_in_mixer);
    ResetEvent(g_ev_release_mixer);
    InterlockedExchange(&g_dmo_blocked_once, 0);
    InterlockedExchange(&g_sentinel_rel_calls, 0);
    InterlockedExchange(&g_sentinel_rel_tid, 0);
    InterlockedExchange(&g_sentinel_wrong_ctx, 0);
    InterlockedExchange(&g_disallow_revoke, 1);

    int apt = -1, qual = -1;
    HRESULT hr = pCoGetApartmentType(&apt, &qual);
    CHECK(hr == CO_E_NOTINITIALIZED, "%s: expected CO_E_NOTINITIALIZED before DS create, got hr=%#lx apt=%d", label, (unsigned long)hr, apt);

    IDirectSound8 *ds = NULL;
    hr = pDirectSoundCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK && ds != NULL, "%s: DirectSoundCreate8 hr=%#lx", label, (unsigned long)hr);
    if (hr != DS_OK || !ds) return 0;

    apt = -1; qual = -1;
    hr = pCoGetApartmentType(&apt, &qual);
    CHECK(hr == S_OK && apt == MY_APTTYPE_MTA && qual == MY_APTTYPEQUALIFIER_IMPLICIT_MTA,
          "%s: expected implicit MTA after DirectSoundCreate8, hr=%#lx apt=%d qual=%d",
          label, (unsigned long)hr, apt, qual);

    DWORD dmo_cookie = 0, sent_cookie = 0;
    hr = pCoRegisterClassObject(&MY_CLSID_BLOCK_DMO, (IUnknown *)&g_dmo_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &dmo_cookie);
    CHECK(hr == S_OK, "%s: CoRegisterClassObject(DMO) hr=%#lx", label, (unsigned long)hr);
    hr = pCoRegisterClassObject(&MY_CLSID_SENTINEL, (IUnknown *)&g_sentinel_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &sent_cookie);
    CHECK(hr == S_OK, "%s: CoRegisterClassObject(Sentinel) hr=%#lx", label, (unsigned long)hr);

    WAVEFORMATEX wf;
    memset(&wf, 0, sizeof(wf));
    wf.wFormatTag = WAVE_FORMAT_PCM;
    wf.nChannels = 2;
    wf.nSamplesPerSec = 48000;
    wf.wBitsPerSample = 16;
    wf.nBlockAlign = 4;
    wf.nAvgBytesPerSec = 48000 * 4;

    DSBUFFERDESC bd;
    memset(&bd, 0, sizeof(bd));
    bd.dwSize = sizeof(bd);
    bd.dwFlags = DSBCAPS_CTRLFX | DSBCAPS_GLOBALFOCUS;
    bd.dwBufferBytes = 48000 * 4;
    bd.lpwfxFormat = &wf;

    IDirectSoundBuffer *sb = NULL;
    IDirectSoundBuffer8 *sb8 = NULL;
    hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &sb, NULL);
    CHECK(hr == DS_OK && sb != NULL, "%s: CreateSoundBuffer hr=%#lx", label, (unsigned long)hr);
    if (sb) {
        hr = IDirectSoundBuffer_QueryInterface(sb, &MY_IID_IDirectSoundBuffer8, (void **)&sb8);
        IDirectSoundBuffer_Release(sb);
        CHECK(hr == S_OK && sb8 != NULL, "%s: QI IDirectSoundBuffer8 hr=%#lx", label, (unsigned long)hr);
    }
    if (!sb8) {
        IDirectSound8_Release(ds);
        return 0;
    }

    DSEFFECTDESC ed;
    memset(&ed, 0, sizeof(ed));
    ed.dwSize = sizeof(ed);
    ed.guidDSFXClass = MY_CLSID_BLOCK_DMO;
    DWORD fx_res = 0;
    hr = IDirectSoundBuffer8_SetFX(sb8, 1, &ed, &fx_res);
    CHECK(hr == DS_OK, "%s: SetFX hr=%#lx res=%lu", label, (unsigned long)hr, (unsigned long)fx_res);

    hr = IDirectSoundBuffer8_Play(sb8, 0, 0, DSBPLAY_LOOPING);
    CHECK(hr == DS_OK, "%s: Play hr=%#lx", label, (unsigned long)hr);

    DWORD w = WaitForSingleObject(g_ev_in_mixer, 5000);
    CHECK(w == WAIT_OBJECT_0, "%s: mixer did not enter DMO Process (w=%lu)", label, (unsigned long)w);
    if (w != WAIT_OBJECT_0) {
        SetEvent(g_ev_release_mixer);
        IDirectSoundBuffer8_Release(sb8);
        IDirectSound8_Release(ds);
        return 0;
    }

    HANDLE ev_start = CreateEventW(NULL, TRUE, FALSE, NULL);
    RelCtx rctx = { ds, ev_start };
    HANDLE hrel = CreateThread(NULL, 0, release_ds_thread, &rctx, 0, NULL);
    CHECK(hrel != NULL, "%s: CreateThread(release_ds_thread) failed", label);
    if (hrel) {
        CHECK(WaitForSingleObject(ev_start, 5000) == WAIT_OBJECT_0, "%s: release thread did not start", label);
        /* Release thread is now blocked inside ~DSound() -> dev->shutdown() -> WaitForSingleObject(mixer) */
        DWORD wr = WaitForSingleObject(hrel, 80);
        CHECK(wr == WAIT_TIMEOUT, "%s: release thread finished unexpectedly before TerminateThread (wr=%lu)", label, (unsigned long)wr);
        CHECK(TerminateThread(hrel, 0xDEADu) != 0, "%s: TerminateThread failed gle=%lu", label, (unsigned long)GetLastError());
        CHECK(WaitForSingleObject(hrel, 10000) == WAIT_OBJECT_0, "%s: terminated release thread did not exit", label);
        CloseHandle(hrel);
    }
    CloseHandle(ev_start);

    /* Unblock mixer thread so it sees quit and exits cleanly (triggers thread_let_go -> tt_retire_obj_drain). */
    SetEvent(g_ev_release_mixer);
    Sleep(40);

    *out_sb8 = sb8;
    return 1;
}

int main(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hds != NULL && hole != NULL, "LoadLibrary dsound/ole32 failed");
    if (!hds || !hole) return 1;

    pDirectSoundCreate8    = (pfn_DirectSoundCreate8)GetProcAddress(hds, "DirectSoundCreate8");
    pGetDeviceID           = (pfn_GetDeviceID)GetProcAddress(hds, "GetDeviceID");
    pCoRegisterClassObject = (pfn_CoRegisterClassObject)GetProcAddress(hole, "CoRegisterClassObject");
    pCoGetApartmentType    = (pfn_CoGetApartmentType)GetProcAddress(hole, "CoGetApartmentType");
    CHECK(pDirectSoundCreate8 && pGetDeviceID && pCoRegisterClassObject && pCoGetApartmentType,
          "GetProcAddress failed");
    if (g_fails) return 1;

    g_ev_in_mixer = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_ev_release_mixer = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_ev_in_mixer && g_ev_release_mixer, "CreateEventW failed");

    /* Case 1: Retired DS MTA cookie must NOT drain on CloseHandle/ReadFile/unrelated thread exit,
     * and MUST drain cleanly on unlocked GetDeviceID(). */
    {
        IDirectSoundBuffer8 *sb8 = NULL;
        if (retire_ds_mta_via_terminate(&sb8, "case1")) {
            run_unrelated_io();

            CHECK(InterlockedCompareExchange(&g_sentinel_rel_calls, 0, 0) == 0,
                  "case1: unrelated CloseHandle/ReadFile/exit drained retired DS MTA cookie! rel=%ld wrong_ctx=%ld",
                  (long)g_sentinel_rel_calls, (long)g_sentinel_wrong_ctx);
            CHECK(InterlockedCompareExchange(&g_sentinel_wrong_ctx, 0, 0) == 0,
                  "case1: sentinel revoked in disallowed context (%ld)", (long)g_sentinel_wrong_ctx);

            int apt = -1, qual = -1;
            HRESULT hr = pCoGetApartmentType(&apt, &qual);
            CHECK(hr == S_OK && apt == MY_APTTYPE_MTA && qual == MY_APTTYPEQUALIFIER_IMPLICIT_MTA,
                  "case1: implicit MTA unexpectedly gone before DirectSound API call (hr=%#lx apt=%d qual=%d)",
                  (unsigned long)hr, apt, qual);

            /* Now call an unlocked DirectSound API entry: must drain retired cookie cleanly on this thread. */
            InterlockedExchange(&g_disallow_revoke, 0);
            GUID gid;
            memset(&gid, 0, sizeof(gid));
            hr = pGetDeviceID(&MY_DSDEVID_DefaultPlayback, &gid);
            CHECK(hr == DS_OK, "case1: GetDeviceID hr=%#lx", (unsigned long)hr);

            CHECK(InterlockedCompareExchange(&g_sentinel_rel_calls, 0, 0) == 1,
                  "case1: GetDeviceID did not drain retired DS MTA cookie (rel=%ld)", (long)g_sentinel_rel_calls);
            CHECK((DWORD)InterlockedCompareExchange(&g_sentinel_rel_tid, 0, 0) == GetCurrentThreadId(),
                  "case1: sentinel revoked on wrong tid=%lu expected=%lu",
                  (unsigned long)g_sentinel_rel_tid, (unsigned long)GetCurrentThreadId());
            CHECK(InterlockedCompareExchange(&g_sentinel_wrong_ctx, 0, 0) == 0,
                  "case1: unexpected wrong_ctx=%ld", (long)g_sentinel_wrong_ctx);

            apt = -1; qual = -1;
            hr = pCoGetApartmentType(&apt, &qual);
            CHECK(hr == CO_E_NOTINITIALIZED,
                  "case1: MTA usage leaked after GetDeviceID drain (hr=%#lx apt=%d qual=%d)",
                  (unsigned long)hr, apt, qual);

            IDirectSoundBuffer8_Release(sb8);
        }
    }

    /* Case 2: Retired DS MTA cookie drains BEFORE DirectSoundCreate8 acquires its new MTA cookie,
     * and normal IDirectSound8::Release drains synchronously. */
    {
        IDirectSoundBuffer8 *sb8 = NULL;
        if (retire_ds_mta_via_terminate(&sb8, "case2")) {
            run_unrelated_io();

            CHECK(InterlockedCompareExchange(&g_sentinel_rel_calls, 0, 0) == 0,
                  "case2: unrelated I/O drained retired DS MTA cookie (rel=%ld)", (long)g_sentinel_rel_calls);

            InterlockedExchange(&g_disallow_revoke, 0);
            IDirectSound8 *ds2 = NULL;
            HRESULT hr = pDirectSoundCreate8(NULL, &ds2, NULL);
            CHECK(hr == DS_OK && ds2 != NULL, "case2: DirectSoundCreate8 hr=%#lx", (unsigned long)hr);
            CHECK(InterlockedCompareExchange(&g_sentinel_rel_calls, 0, 0) == 1,
                  "case2: DirectSoundCreate8 did not drain prior retired DS MTA cookie before re-acquiring MTA (rel=%ld)",
                  (long)g_sentinel_rel_calls);
            CHECK((DWORD)InterlockedCompareExchange(&g_sentinel_rel_tid, 0, 0) == GetCurrentThreadId(),
                  "case2: sentinel revoked on wrong tid=%lu expected=%lu",
                  (unsigned long)g_sentinel_rel_tid, (unsigned long)GetCurrentThreadId());

            int apt = -1, qual = -1;
            hr = pCoGetApartmentType(&apt, &qual);
            CHECK(hr == S_OK && apt == MY_APTTYPE_MTA && qual == MY_APTTYPEQUALIFIER_IMPLICIT_MTA,
                  "case2: new DirectSound8 did not hold implicit MTA (hr=%#lx apt=%d qual=%d)",
                  (unsigned long)hr, apt, qual);

            if (ds2) IDirectSound8_Release(ds2);
            IDirectSoundBuffer8_Release(sb8);

            apt = -1; qual = -1;
            hr = pCoGetApartmentType(&apt, &qual);
            CHECK(hr == CO_E_NOTINITIALIZED,
                  "case2: MTA usage leaked after normal DS release (hr=%#lx apt=%d qual=%d)",
                  (unsigned long)hr, apt, qual);
        }
    }

    /* Case 3: Guest SEH/longjmp inside CoDecrementMTAUsage -> tt_com_revoke_apartment(0)
     * during IDirectSound8::Release() (after ~DSound() and delete this have completed):
     * must not leak/corrupt DSound or double-decrement when the re-pushed already-taken
     * cookie node is drained on a subsequent DirectSound call; also verify IUnknown tear-off
     * Release() -> DSound::iface_down_slow() drains synchronously. */
    {
        PVOID veh = AddVectoredExceptionHandler(1, test_seh_veh);
        CHECK(veh != NULL, "case3: AddVectoredExceptionHandler failed");

        InterlockedExchange(&g_sentinel_rel_calls, 0);
        InterlockedExchange(&g_sentinel_rel_tid, 0);
        InterlockedExchange(&g_sentinel_wrong_ctx, 0);
        InterlockedExchange(&g_disallow_revoke, 0);

        IDirectSound8 *ds = NULL;
        HRESULT hr = pDirectSoundCreate8(NULL, &ds, NULL);
        CHECK(hr == DS_OK && ds != NULL, "case3: DirectSoundCreate8 hr=%#lx", (unsigned long)hr);
        if (hr == DS_OK && ds) {
            DWORD sent_cookie = 0;
            hr = pCoRegisterClassObject(&MY_CLSID_SENTINEL, (IUnknown *)&g_sentinel_cf,
                                        CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &sent_cookie);
            CHECK(hr == S_OK, "case3: CoRegisterClassObject(Sentinel) hr=%#lx", (unsigned long)hr);

            InterlockedExchange(&g_sentinel_raise_seh, 1);
            int caught = 0;
            g_veh_tid = GetCurrentThreadId();
            if (!setjmp(g_veh_jb)) {
                InterlockedExchange(&g_veh_armed, 1);
                IDirectSound8_Release(ds);
                InterlockedExchange(&g_veh_armed, 0);
            } else {
                caught = 1;
            }
            CHECK(caught == 1, "case3: expected SEH during Release drain");
            CHECK(InterlockedCompareExchange(&g_sentinel_rel_calls, 0, 0) == 1,
                  "case3: sentinel release count=%ld expected=1", (long)g_sentinel_rel_calls);

            int apt = -1, qual = -1;
            hr = pCoGetApartmentType(&apt, &qual);
            CHECK(hr == CO_E_NOTINITIALIZED,
                  "case3: expected CO_E_NOTINITIALIZED after SEH unwind (hr=%#lx apt=%d qual=%d)",
                  (unsigned long)hr, apt, qual);

            /* Re-drain re-pushed already-taken cookie node via GetDeviceID: idempotent no-op, no crash. */
            GUID gid;
            memset(&gid, 0, sizeof(gid));
            hr = pGetDeviceID(&MY_DSDEVID_DefaultPlayback, &gid);
            CHECK(hr == DS_OK, "case3: post-SEH GetDeviceID hr=%#lx", (unsigned long)hr);

            /* Verify TearOff<IUnknown, DSound>::Release() -> DSound::iface_down_slow() drains cleanly. */
            IDirectSound8 *ds_unk = NULL;
            hr = pDirectSoundCreate8(NULL, &ds_unk, NULL);
            CHECK(hr == DS_OK && ds_unk != NULL, "case3: second DirectSoundCreate8 hr=%#lx", (unsigned long)hr);
            if (hr == DS_OK && ds_unk) {
                IUnknown *unk = NULL;
                hr = IDirectSound8_QueryInterface(ds_unk, &MY_IID_IUnknown, (void **)&unk);
                CHECK(hr == S_OK && unk != NULL, "case3: QI IUnknown hr=%#lx", (unsigned long)hr);
                IDirectSound8_Release(ds_unk);
                apt = -1; qual = -1;
                hr = pCoGetApartmentType(&apt, &qual);
                CHECK(hr == S_OK && apt == MY_APTTYPE_MTA && qual == MY_APTTYPEQUALIFIER_IMPLICIT_MTA,
                      "case3: MTA should stay alive while IUnknown tear-off ref is held (hr=%#lx)", (unsigned long)hr);
                if (unk) IUnknown_Release(unk);
                apt = -1; qual = -1;
                hr = pCoGetApartmentType(&apt, &qual);
                CHECK(hr == CO_E_NOTINITIALIZED,
                      "case3: TearOff<IUnknown, DSound>::Release did not drain MTA (hr=%#lx apt=%d qual=%d)",
                      (unsigned long)hr, apt, qual);
            }
        }
        if (veh) RemoveVectoredExceptionHandler(veh);
    }

    CloseHandle(g_ev_in_mixer);
    CloseHandle(g_ev_release_mixer);

    if (g_fails) {
        fprintf(stderr, "TEST_H70_P1_DS_MTA_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H70_P1_DS_MTA_1440 OK\n");
    return 0;
}
