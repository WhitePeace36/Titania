/*
 * wave_1358_hunt1_media_audio_kmt.c — Wave 1358 Hunt-1 Media, Audio, MMIO, DPlay, DMusic & D3DKMT regressions:
 *   1. H1D-1:  winmm mmio* per-handle mutex (re-entrant MMIOPROC + multi-thread safety),
 *              FOURCC_MEM cchBuffer < 0 rejection, and guest buffer/struct probes across all mmio APIs.
 *   2. H1A-1:  VideoDeviceHandles::lock releases lock_ across guest QueryInterface (re-entrancy + rollback wake).
 *   3. H1A-2:  mfplay WaveMediaSource off-lock I/O and event dispatch (no deadlock / no host-fault).
 *   4. H1A-5 + H1D-9: dpvoice!DirectPlayVoiceCreate 3-arg @12 stdcall ABI + CLASS_E_NOAGGREGATION +
 *              dplayx async EnumSessions off-lock pthread_join teardown.
 *   5. H1A-6:  winmm_midi synth_acquire/synth_release serialized teardown off g.life.
 *   6. H1A-9:  dmusic DirectMusicObj off-lock guest IDirectSound AddRef/Release (re-entrancy safe).
 *   7. H1A-8:  ScopedLock guest-pointer AV parity (clean guest SEH AV, no tt_host_fault_fatal, mutex not stuck)
 *              across audio, dsound, dshow_base, mfplay, mfengine, mf_ext_asf, mfsinks, mfformat.
 *   8. H1B-11: D3DKMTWait/SignalSynchronizationObjectFromCpu stack-array small path, lock-free already-met
 *              fast path, per-object futex single-object wake (signal + destroy), and >8 multi-object path.
 *   9. H1D-13: xaudio2 WAVEFORMATEX/cbSize/chain/sends/voice-getter probes + msacm_choose probes.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <mmreg.h>
#include <msacm.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- VEH helper for H1A-8 guest SEH AV checks ---- */
static jmp_buf g_jb;
static volatile int g_veh_arm;
static volatile DWORD g_veh_code;
static BYTE *g_noaccess;
static BYTE *g_readonly;
static BYTE *g_guard_rw; /* 2 pages: [0..4095] RW, [4096..8191] NOACCESS */

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_arm || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    g_veh_arm = 0;
    longjmp(g_jb, 1);
}

#define EXPECT_AV(label, stmt) do { \
    volatile int _caught = 0; \
    g_veh_code = 0; \
    g_veh_arm = 1; \
    if (!setjmp(g_jb)) { stmt; } else { _caught = 1; } \
    g_veh_arm = 0; \
    CHECK(_caught && g_veh_code == EXCEPTION_ACCESS_VIOLATION, "%s: expected AV (caught=%d code=%#lx)", label, _caught, (unsigned long)g_veh_code); \
} while (0)

/* ================================================================ 1. H1D-1: MMIO */
static volatile int g_mmio_reentered;
static LRESULT CALLBACK reentrant_mmio_proc(LPSTR lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    MMIOINFO *mi = (MMIOINFO *)lpmmioinfo;
    static const char k_payload[32] = "0123456789ABCDEF0123456789ABCDEF";
    switch (uMsg) {
    case MMIOM_OPEN:
        mi->lDiskOffset = 0;
        return 0;
    case MMIOM_CLOSE:
        return 0;
    case MMIOM_SEEK:
        if (lParam2 == SEEK_SET) mi->lDiskOffset = (LONG)lParam1;
        else if (lParam2 == SEEK_CUR) mi->lDiskOffset += (LONG)lParam1;
        else if (lParam2 == SEEK_END) mi->lDiskOffset = (LONG)sizeof(k_payload) - (LONG)lParam1;
        return mi->lDiskOffset;
    case MMIOM_READ: {
        /* Re-entrantly call mmioGetInfo on the same HMMIO — deadlocks if per-mmio mu is held across proc! */
        MMIOINFO nested;
        memset(&nested, 0, sizeof(nested));
        if (mi->hmmio && mmioGetInfo(mi->hmmio, &nested, 0) == 0)
            g_mmio_reentered++;
        LONG n = (LONG)lParam2;
        if (mi->lDiskOffset < 0 || mi->lDiskOffset >= (LONG)sizeof(k_payload)) return 0;
        if (n > (LONG)sizeof(k_payload) - mi->lDiskOffset) n = (LONG)sizeof(k_payload) - mi->lDiskOffset;
        memcpy((void *)lParam1, k_payload + mi->lDiskOffset, (size_t)n);
        mi->lDiskOffset += n;
        return n;
    }
    case MMIOM_USER + 1: {
        MMIOINFO nested;
        memset(&nested, 0, sizeof(nested));
        if (mi->hmmio && mmioGetInfo(mi->hmmio, &nested, 0) == 0)
            g_mmio_reentered++;
        return 0x1358;
    }
    default:
        return MMSYSERR_NOTSUPPORTED;
    }
}

typedef struct { HMMIO h; int tid; } MmioRaceArg;
static DWORD WINAPI mmio_race_thread(void *p)
{
    MmioRaceArg *a = (MmioRaceArg *)p;
    char buf[16];
    MMIOINFO mi;
    for (int i = 0; i < 200; i++) {
        mmioSeek(a->h, (i % 4) * 8, SEEK_SET);
        mmioRead(a->h, buf, 8);
        mmioGetInfo(a->h, &mi, 0);
        mmioSetInfo(a->h, &mi, 0);
    }
    return 0;
}

static void test_h1d1_mmio(void)
{
    /* Reject negative cchBuffer for FOURCC_MEM */
    MMIOINFO mi;
    char mem[64];
    memset(mem, 'A', sizeof(mem));
    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = FOURCC_MEM;
    mi.pchBuffer = mem;
    mi.cchBuffer = -16;
    HMMIO h = mmioOpenA(NULL, &mi, MMIO_READ);
    CHECK(h == NULL && mi.wErrorRet != 0, "FOURCC_MEM cchBuffer < 0 rejected (h=%p err=%u)", h, mi.wErrorRet);

    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = FOURCC_MEM;
    mi.cchBuffer = -1;
    h = mmioOpenW(NULL, &mi, MMIO_READWRITE | MMIO_CREATE);
    CHECK(h == NULL && mi.wErrorRet != 0, "FOURCC_MEM alloc cchBuffer < 0 rejected (h=%p err=%u)", h, mi.wErrorRet);

    /* Probe bad pointers in mmioOpenA/W */
    CHECK(mmioOpenA((LPSTR)g_noaccess, NULL, MMIO_READ) == NULL, "mmioOpenA bad name");
    CHECK(mmioOpenW((LPWSTR)g_noaccess, NULL, MMIO_READ) == NULL, "mmioOpenW bad name");
    CHECK(mmioOpenA(NULL, (LPMMIOINFO)g_noaccess, MMIO_READ) == NULL, "mmioOpenA bad MMIOINFO");
    CHECK(mmioOpenA(NULL, (LPMMIOINFO)g_readonly, MMIO_READ) == NULL, "mmioOpenA RO MMIOINFO");

    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = FOURCC_MEM;
    mi.pchBuffer = (HPSTR)g_noaccess;
    mi.cchBuffer = 64;
    CHECK(mmioOpenA(NULL, &mi, MMIO_READ) == NULL && mi.wErrorRet != 0, "FOURCC_MEM bad pchBuffer");

    /* Valid memory handle + probes on all mmio* APIs */
    memset(&mi, 0, sizeof(mi));
    mi.fccIOProc = FOURCC_MEM;
    mi.pchBuffer = mem;
    mi.cchBuffer = sizeof(mem);
    h = mmioOpenA(NULL, &mi, MMIO_READWRITE);
    CHECK(h != NULL, "mmioOpenA FOURCC_MEM valid");
    if (h) {
        CHECK(mmioRead(h, (HPSTR)g_noaccess, 16) == -1, "mmioRead bad dst");
        CHECK(mmioRead(h, (HPSTR)g_readonly, 16) == -1, "mmioRead RO dst");
        CHECK(mmioRead(h, (HPSTR)(g_guard_rw + 4090), 16) == -1, "mmioRead guard-crossing dst");
        CHECK(mmioWrite(h, (const char *)g_noaccess, 16) == -1, "mmioWrite bad src");
        CHECK(mmioWrite(h, (const char *)(g_guard_rw + 4090), 16) == -1, "mmioWrite guard-crossing src");
        CHECK(mmioGetInfo(h, (LPMMIOINFO)g_noaccess, 0) != 0, "mmioGetInfo bad out");
        CHECK(mmioGetInfo(h, (LPMMIOINFO)g_readonly, 0) != 0, "mmioGetInfo RO out");
        CHECK(mmioSetInfo(h, (LPMMIOINFO)g_noaccess, 0) != 0, "mmioSetInfo bad in");
        CHECK(mmioAdvance(h, (LPMMIOINFO)g_noaccess, MMIO_READ) != 0, "mmioAdvance bad io");
        CHECK(mmioSetBuffer(h, (LPSTR)g_noaccess, 64, 0) != 0, "mmioSetBuffer bad buf");
        CHECK(mmioSetBuffer(h, NULL, -8, 0) != 0, "mmioSetBuffer size < 0");
        CHECK(mmioDescend(h, (LPMMCKINFO)g_noaccess, NULL, 0) != 0, "mmioDescend bad ck");
        MMCKINFO ck;
        memset(&ck, 0, sizeof(ck));
        CHECK(mmioDescend(h, &ck, (LPCMMCKINFO)g_noaccess, 0) != 0, "mmioDescend bad parent");
        CHECK(mmioAscend(h, (LPMMCKINFO)g_noaccess, 0) != 0, "mmioAscend bad ck");
        CHECK(mmioCreateChunk(h, (LPMMCKINFO)g_noaccess, 0) != 0, "mmioCreateChunk bad ck");
        CHECK(mmioStringToFOURCCA((LPCSTR)g_noaccess, 0) == 0, "mmioStringToFOURCCA bad");
        CHECK(mmioStringToFOURCCW((LPCWSTR)g_noaccess, 0) == 0, "mmioStringToFOURCCW bad");
        CHECK(mmioStringToFOURCCA("wave", MMIO_TOUPPER) == mmioFOURCC('W','A','V','E'), "mmioStringToFOURCCA 4-char");
        CHECK(mmioStringToFOURCCA("waveEXTRA", MMIO_TOUPPER) == mmioFOURCC('W','A','V','E'), "mmioStringToFOURCCA >4-char");
        CHECK(mmioStringToFOURCCA("ab", MMIO_TOUPPER) == mmioFOURCC('A','B',' ',' '), "mmioStringToFOURCCA short pad");
        CHECK(mmioStringToFOURCCW(L"wave", MMIO_TOUPPER) == mmioFOURCC('W','A','V','E'), "mmioStringToFOURCCW 4-char");
        CHECK(mmioRenameA((LPCSTR)g_noaccess, "b", NULL, 0) != 0, "mmioRenameA bad from");
        CHECK(mmioRenameW((LPCWSTR)g_noaccess, L"b", NULL, 0) != 0, "mmioRenameW bad from");

        /* Multi-thread concurrent ops on same HMMIO */
        MmioRaceArg a1 = { h, 1 }, a2 = { h, 2 };
        HANDLE t1 = CreateThread(NULL, 0, mmio_race_thread, &a1, 0, NULL);
        HANDLE t2 = CreateThread(NULL, 0, mmio_race_thread, &a2, 0, NULL);
        WaitForSingleObject(t1, 10000);
        WaitForSingleObject(t2, 10000);
        CloseHandle(t1); CloseHandle(t2);
        CHECK(mmioClose(h, 0) == 0, "mmioClose mem");
    }

    /* Re-entrant MMIOPROC callback test */
    g_mmio_reentered = 0;
    memset(&mi, 0, sizeof(mi));
    mi.pIOProc = (LPMMIOPROC)reentrant_mmio_proc;
    h = mmioOpenA(NULL, &mi, MMIO_READ | MMIO_ALLOCBUF);
    CHECK(h != NULL, "mmioOpenA custom proc");
    if (h) {
        char out[16] = {0};
        LONG got = mmioRead(h, out, 16);
        CHECK(got == 16 && memcmp(out, "0123456789ABCDEF", 16) == 0, "custom proc mmioRead got=%ld", (long)got);
        LRESULT sr = mmioSendMessage(h, MMIOM_USER + 1, 0, 0);
        CHECK(sr == 0x1358, "custom proc mmioSendMessage sr=%#lx", (unsigned long)sr);
        CHECK(g_mmio_reentered >= 2, "custom proc re-entered without deadlock (%d)", g_mmio_reentered);
        CHECK(mmioClose(h, 0) == 0, "mmioClose custom proc");
    }
}

/* ================================================================ 2. H1A-1: VideoDeviceHandles */
typedef struct IMFDXGIDeviceManager_t IMFDXGIDeviceManager_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFDXGIDeviceManager_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFDXGIDeviceManager_t *);
    ULONG   (WINAPI *Release)(IMFDXGIDeviceManager_t *);
    HRESULT (WINAPI *CloseDeviceHandle)(IMFDXGIDeviceManager_t *, HANDLE);
    HRESULT (WINAPI *GetVideoService)(IMFDXGIDeviceManager_t *, HANDLE, REFIID, void **);
    HRESULT (WINAPI *LockDevice)(IMFDXGIDeviceManager_t *, HANDLE, REFIID, void **, BOOL);
    HRESULT (WINAPI *OpenDeviceHandle)(IMFDXGIDeviceManager_t *, HANDLE *);
    HRESULT (WINAPI *ResetDevice)(IMFDXGIDeviceManager_t *, IUnknown *, UINT);
    HRESULT (WINAPI *TestDevice)(IMFDXGIDeviceManager_t *, HANDLE);
    HRESULT (WINAPI *UnlockDevice)(IMFDXGIDeviceManager_t *, HANDLE, BOOL);
} IMFDXGIDeviceManagerVtbl_t;
struct IMFDXGIDeviceManager_t { IMFDXGIDeviceManagerVtbl_t *lpVtbl; };

static const GUID IID_FakeDev = { 0x13580001, 0x1234, 0x5678, { 1,2,3,4,5,6,7,8 } };
static const GUID IID_FailDev = { 0x13580002, 0x1234, 0x5678, { 1,2,3,4,5,6,7,8 } };
static const GUID IID_ID3D11Device_t = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82,0x53,0x81,0x9d,0xf9,0xbb,0xf1,0x40 } };

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG ref;
    IMFDXGIDeviceManager_t *mgr;
    HANDLE dev_h;
    HANDLE waiter_ready;
    volatile int qi_reentered;
    volatile int fail_delay_ms;
    volatile int aba_reopen;
    HANDLE aba_new_h;
} FakeDxgiDev;

static HRESULT WINAPI fdev_QI(IUnknown *self, REFIID riid, void **out)
{
    FakeDxgiDev *d = (FakeDxgiDev *)self;
    *out = NULL;
    if (d->mgr && d->dev_h && !d->aba_reopen) {
        /* Re-enter manager while LockDevice is calling QueryInterface — deadlocks if lock_ is held! */
        HRESULT thr = d->mgr->lpVtbl->TestDevice(d->mgr, d->dev_h);
        if (thr == S_OK) d->qi_reentered++;
    }
    if (IsEqualGUID(riid, &IID_FailDev)) {
        if (d->aba_reopen && d->mgr && d->dev_h) {
            /* Close h1, reopen same slot index with new gen, and lock it -> failed QI rollback must NOT unlock it! */
            d->aba_reopen = 0;
            d->mgr->lpVtbl->CloseDeviceHandle(d->mgr, d->dev_h);
            d->mgr->lpVtbl->OpenDeviceHandle(d->mgr, &d->aba_new_h);
            void *tmp = NULL;
            if (d->aba_new_h && d->mgr->lpVtbl->LockDevice(d->mgr, d->aba_new_h, &IID_FakeDev, &tmp, FALSE) == S_OK && tmp)
                ((IUnknown *)tmp)->lpVtbl->Release((IUnknown *)tmp);
            return E_NOINTERFACE;
        }
        if (d->waiter_ready) SetEvent(d->waiter_ready);
        if (d->fail_delay_ms) Sleep((DWORD)d->fail_delay_ms);
        return E_NOINTERFACE;
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_FakeDev) || IsEqualGUID(riid, &IID_ID3D11Device_t)) {
        InterlockedIncrement(&d->ref);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fdev_AddRef(IUnknown *self) { return (ULONG)InterlockedIncrement(&((FakeDxgiDev *)self)->ref); }
static ULONG WINAPI fdev_Release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((FakeDxgiDev *)self)->ref); }
static IUnknownVtbl g_fdev_vtbl = { fdev_QI, fdev_AddRef, fdev_Release };

typedef struct {
    IMFDXGIDeviceManager_t *mgr;
    HANDLE h;
    HANDLE ready;
    HRESULT hr;
} VdhWaiterArg;

static DWORD WINAPI vdh_waiter_thread(void *p)
{
    VdhWaiterArg *a = (VdhWaiterArg *)p;
    WaitForSingleObject(a->ready, 5000);
    void *obj = NULL;
    /* Blocks on unlocked_ until main thread's failed QueryInterface rolls back & broadcasts! */
    a->hr = a->mgr->lpVtbl->LockDevice(a->mgr, a->h, &IID_FakeDev, &obj, TRUE);
    if (a->hr == S_OK && obj) {
        ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
        a->mgr->lpVtbl->UnlockDevice(a->mgr, a->h, FALSE);
    }
    return 0;
}

static void test_h1a1_video_device_handles(void)
{
    HMODULE h_mf = LoadLibraryA("mfplat.dll");
    CHECK(h_mf != NULL, "LoadLibrary(mfplat.dll)");
    if (!h_mf) return;
    typedef HRESULT (WINAPI *PFN_CreateMgr)(UINT *, IMFDXGIDeviceManager_t **);
    PFN_CreateMgr pCreate = (PFN_CreateMgr)GetProcAddress(h_mf, "MFCreateDXGIDeviceManager");
    CHECK(pCreate != NULL, "MFCreateDXGIDeviceManager");
    if (!pCreate) return;

    UINT tok = 0;
    IMFDXGIDeviceManager_t *mgr = NULL;
    HRESULT hr = pCreate(&tok, &mgr);
    CHECK(hr == S_OK && mgr != NULL, "MFCreateDXGIDeviceManager hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !mgr) return;

    FakeDxgiDev dev;
    memset(&dev, 0, sizeof(dev));
    dev.lpVtbl = &g_fdev_vtbl;
    dev.ref = 1;
    dev.mgr = mgr;

    hr = mgr->lpVtbl->ResetDevice(mgr, (IUnknown *)&dev, tok);
    CHECK(hr == S_OK, "ResetDevice hr=%#lx", (unsigned long)hr);
    HANDLE h1 = NULL, h2 = NULL;
    hr = mgr->lpVtbl->OpenDeviceHandle(mgr, &h1);
    CHECK(hr == S_OK && h1 != NULL, "OpenDeviceHandle h1");
    hr = mgr->lpVtbl->OpenDeviceHandle(mgr, &h2);
    CHECK(hr == S_OK && h2 != NULL, "OpenDeviceHandle h2");
    dev.dev_h = h1;

    /* Re-entrant QueryInterface success */
    void *obj = NULL;
    hr = mgr->lpVtbl->LockDevice(mgr, h1, &IID_FakeDev, &obj, FALSE);
    CHECK(hr == S_OK && obj == &dev && dev.qi_reentered >= 1, "LockDevice re-entrant QI hr=%#lx re=%d", (unsigned long)hr, dev.qi_reentered);
    if (obj) ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
    hr = mgr->lpVtbl->UnlockDevice(mgr, h1, FALSE);
    CHECK(hr == S_OK, "UnlockDevice h1 hr=%#lx", (unsigned long)hr);

    /* Failed QueryInterface rolls back lock state & wakes blocked waiter on another thread */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    dev.waiter_ready = ev;
    dev.fail_delay_ms = 60;
    VdhWaiterArg wa = { mgr, h2, ev, E_FAIL };
    HANDLE wt = CreateThread(NULL, 0, vdh_waiter_thread, &wa, 0, NULL);
    obj = NULL;
    hr = mgr->lpVtbl->LockDevice(mgr, h1, &IID_FailDev, &obj, FALSE);
    CHECK(hr == E_NOINTERFACE && obj == NULL, "LockDevice failed QI hr=%#lx", (unsigned long)hr);
    DWORD wr = WaitForSingleObject(wt, 5000);
    CHECK(wr == WAIT_OBJECT_0 && wa.hr == S_OK, "waiter woke after QI rollback wr=%lu hr=%#lx", (unsigned long)wr, (unsigned long)wa.hr);
    CloseHandle(wt);
    CloseHandle(ev);

    /* ABA protection: close & reopen slot 1 + lock it during failed QI -> rollback must NOT unlock reopened handle */
    dev.waiter_ready = NULL;
    dev.fail_delay_ms = 0;
    dev.aba_reopen = 1;
    dev.aba_new_h = NULL;
    obj = NULL;
    hr = mgr->lpVtbl->LockDevice(mgr, h1, &IID_FailDev, &obj, FALSE);
    CHECK(hr == E_NOINTERFACE && dev.aba_new_h == h1, "LockDevice ABA reopened same slot hr=%#lx", (unsigned long)hr);
    if (dev.aba_new_h) {
        hr = mgr->lpVtbl->UnlockDevice(mgr, dev.aba_new_h, FALSE);
        CHECK(hr == S_OK, "ABA reopened handle stayed locked across failed QI rollback (hr=%#lx)", (unsigned long)hr);
        mgr->lpVtbl->CloseDeviceHandle(mgr, dev.aba_new_h);
    } else {
        mgr->lpVtbl->CloseDeviceHandle(mgr, h1);
    }
    mgr->lpVtbl->CloseDeviceHandle(mgr, h2);
    mgr->lpVtbl->Release(mgr);
}

/* ================================================================ 3. H1A-2 + H1A-8: MFPlay */
static const GUID IID_IMFPMediaPlayer_t = { 0xa714590a, 0x58af, 0x430a, { 0x85, 0xbf, 0x44, 0xf5, 0xec, 0x83, 0x8d, 0x85 } };
typedef struct IMFPMediaPlayer_t IMFPMediaPlayer_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFPMediaPlayer_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFPMediaPlayer_t *);
    ULONG   (WINAPI *Release)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *Play)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *Pause)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *Stop)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *FrameStep)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *SetPosition)(IMFPMediaPlayer_t *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *GetPosition)(IMFPMediaPlayer_t *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *GetDuration)(IMFPMediaPlayer_t *, const GUID *, PROPVARIANT *);
    HRESULT (WINAPI *SetRate)(IMFPMediaPlayer_t *, float);
    HRESULT (WINAPI *GetRate)(IMFPMediaPlayer_t *, float *);
    HRESULT (WINAPI *GetSupportedRates)(IMFPMediaPlayer_t *, BOOL, float *, float *);
    HRESULT (WINAPI *GetState)(IMFPMediaPlayer_t *, DWORD *);
    HRESULT (WINAPI *CreateMediaItemFromURL)(IMFPMediaPlayer_t *, LPCWSTR, BOOL, DWORD_PTR, void **);
    HRESULT (WINAPI *CreateMediaItemFromObject)(IMFPMediaPlayer_t *, IUnknown *, BOOL, DWORD_PTR, void **);
    HRESULT (WINAPI *SetMediaItem)(IMFPMediaPlayer_t *, void *);
    HRESULT (WINAPI *ClearMediaItem)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *GetMediaItem)(IMFPMediaPlayer_t *, void **);
    HRESULT (WINAPI *GetVolume)(IMFPMediaPlayer_t *, float *);
    HRESULT (WINAPI *SetVolume)(IMFPMediaPlayer_t *, float);
    HRESULT (WINAPI *GetBalance)(IMFPMediaPlayer_t *, float *);
    HRESULT (WINAPI *SetBalance)(IMFPMediaPlayer_t *, float);
    HRESULT (WINAPI *GetMute)(IMFPMediaPlayer_t *, BOOL *);
    HRESULT (WINAPI *SetMute)(IMFPMediaPlayer_t *, BOOL);
    HRESULT (WINAPI *GetNativeVideoSize)(IMFPMediaPlayer_t *, SIZE *, SIZE *);
    HRESULT (WINAPI *GetIdealVideoSize)(IMFPMediaPlayer_t *, SIZE *, SIZE *);
    HRESULT (WINAPI *SetVideoSourceRect)(IMFPMediaPlayer_t *, const void *);
    HRESULT (WINAPI *GetVideoSourceRect)(IMFPMediaPlayer_t *, void *);
    HRESULT (WINAPI *SetAspectRatioMode)(IMFPMediaPlayer_t *, DWORD);
    HRESULT (WINAPI *GetAspectRatioMode)(IMFPMediaPlayer_t *, DWORD *);
    HRESULT (WINAPI *GetVideoWindow)(IMFPMediaPlayer_t *, HWND *);
    HRESULT (WINAPI *UpdateVideo)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *SetBorderColor)(IMFPMediaPlayer_t *, COLORREF);
    HRESULT (WINAPI *GetBorderColor)(IMFPMediaPlayer_t *, COLORREF *);
    HRESULT (WINAPI *InsertEffect)(IMFPMediaPlayer_t *, IUnknown *, BOOL);
    HRESULT (WINAPI *RemoveEffect)(IMFPMediaPlayer_t *, IUnknown *);
    HRESULT (WINAPI *RemoveAllEffects)(IMFPMediaPlayer_t *);
    HRESULT (WINAPI *Shutdown)(IMFPMediaPlayer_t *);
} IMFPMediaPlayerVtbl_t;
struct IMFPMediaPlayer_t { IMFPMediaPlayerVtbl_t *lpVtbl; };

/* Minimal custom IMFByteStream serving a tiny 44-byte + 8000-byte PCM WAV */
static const GUID IID_IMFByteStream_t = { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d } };
typedef struct MemWavStream_t MemWavStream_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MemWavStream_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MemWavStream_t *);
    ULONG   (WINAPI *Release)(MemWavStream_t *);
    HRESULT (WINAPI *GetCapabilities)(MemWavStream_t *, DWORD *);
    HRESULT (WINAPI *GetLength)(MemWavStream_t *, ULONGLONG *);
    HRESULT (WINAPI *SetLength)(MemWavStream_t *, ULONGLONG);
    HRESULT (WINAPI *GetCurrentPosition)(MemWavStream_t *, ULONGLONG *);
    HRESULT (WINAPI *SetCurrentPosition)(MemWavStream_t *, ULONGLONG);
    HRESULT (WINAPI *IsEndOfStream)(MemWavStream_t *, BOOL *);
    HRESULT (WINAPI *Read)(MemWavStream_t *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(MemWavStream_t *, BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndRead)(MemWavStream_t *, void *, ULONG *);
    HRESULT (WINAPI *Write)(MemWavStream_t *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(MemWavStream_t *, const BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndWrite)(MemWavStream_t *, void *, ULONG *);
    HRESULT (WINAPI *Seek)(MemWavStream_t *, int, LONGLONG, DWORD, ULONGLONG *);
    HRESULT (WINAPI *Flush)(MemWavStream_t *);
    HRESULT (WINAPI *Close)(MemWavStream_t *);
} IMFByteStreamVtbl_t;
struct MemWavStream_t {
    IMFByteStreamVtbl_t *lpVtbl;
    LONG ref;
    BYTE *data;
    ULONG size;
    ULONGLONG pos;
    volatile LONG reads;
};
static HRESULT WINAPI mws_QI(MemWavStream_t *s, REFIID r, void **o)
{
    *o = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IMFByteStream_t)) { InterlockedIncrement(&s->ref); *o = s; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI mws_AddRef(MemWavStream_t *s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI mws_Release(MemWavStream_t *s) { return (ULONG)InterlockedDecrement(&s->ref); }
static HRESULT WINAPI mws_GetCaps(MemWavStream_t *s, DWORD *c) { (void)s; *c = 3; return S_OK; }
static HRESULT WINAPI mws_GetLen(MemWavStream_t *s, ULONGLONG *l) { *l = s->size; return S_OK; }
static HRESULT WINAPI mws_SetLen(MemWavStream_t *s, ULONGLONG l) { (void)s; (void)l; return E_NOTIMPL; }
static HRESULT WINAPI mws_GetPos(MemWavStream_t *s, ULONGLONG *p) { *p = s->pos; return S_OK; }
static HRESULT WINAPI mws_SetPos(MemWavStream_t *s, ULONGLONG p) { s->pos = p; return S_OK; }
static HRESULT WINAPI mws_IsEos(MemWavStream_t *s, BOOL *e) { *e = (s->pos >= s->size); return S_OK; }
static HRESULT WINAPI mws_Read(MemWavStream_t *s, BYTE *b, ULONG cb, ULONG *got)
{
    InterlockedIncrement(&s->reads);
    if (s->pos >= s->size) { *got = 0; return S_OK; }
    ULONG rem = (ULONG)(s->size - s->pos);
    ULONG n = cb < rem ? cb : rem;
    memcpy(b, s->data + s->pos, n);
    s->pos += n;
    *got = n;
    return S_OK;
}
static HRESULT WINAPI mws_BeginRead(MemWavStream_t *s, BYTE *b, ULONG cb, void *c, IUnknown *st) { (void)s;(void)b;(void)cb;(void)c;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mws_EndRead(MemWavStream_t *s, void *r, ULONG *g) { (void)s;(void)r;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI mws_Write(MemWavStream_t *s, const BYTE *b, ULONG cb, ULONG *w) { (void)s;(void)b;(void)cb;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mws_BeginWrite(MemWavStream_t *s, const BYTE *b, ULONG cb, void *c, IUnknown *st) { (void)s;(void)b;(void)cb;(void)c;(void)st; return E_NOTIMPL; }
static HRESULT WINAPI mws_EndWrite(MemWavStream_t *s, void *r, ULONG *w) { (void)s;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI mws_Seek(MemWavStream_t *s, int o, LONGLONG off, DWORD fl, ULONGLONG *p)
{
    (void)fl;
    LONGLONG base = (o == 0) ? 0 : (LONGLONG)s->pos;
    LONGLONG np = base + off;
    if (np < 0) np = 0;
    s->pos = (ULONGLONG)np;
    if (p) *p = s->pos;
    return S_OK;
}
static HRESULT WINAPI mws_Flush(MemWavStream_t *s) { (void)s; return S_OK; }
static HRESULT WINAPI mws_Close(MemWavStream_t *s) { (void)s; return S_OK; }
static IMFByteStreamVtbl_t g_mws_vtbl = {
    mws_QI, mws_AddRef, mws_Release, mws_GetCaps, mws_GetLen, mws_SetLen,
    mws_GetPos, mws_SetPos, mws_IsEos, mws_Read, mws_BeginRead, mws_EndRead,
    mws_Write, mws_BeginWrite, mws_EndWrite, mws_Seek, mws_Flush, mws_Close
};

static void test_h1a2_mfplay(void)
{
    HMODULE h_mfp = LoadLibraryA("mfplay.dll");
    CHECK(h_mfp != NULL, "LoadLibrary(mfplay.dll)");
    if (!h_mfp) return;
    typedef HRESULT (WINAPI *PFN_MfpCreate)(LPCWSTR, BOOL, DWORD, void *, HWND, IMFPMediaPlayer_t **);
    PFN_MfpCreate pCreate = (PFN_MfpCreate)GetProcAddress(h_mfp, "MFPCreateMediaPlayer");
    CHECK(pCreate != NULL, "MFPCreateMediaPlayer");
    if (!pCreate) return;

    IMFPMediaPlayer_t *pl = NULL;
    HRESULT hr = pCreate(NULL, FALSE, 0, NULL, NULL, &pl);
    CHECK(hr == S_OK && pl != NULL, "MFPCreateMediaPlayer hr=%#lx", (unsigned long)hr);
    if (hr != S_OK || !pl) return;

    /* H1A-8: ScopedLock AV checks on MFPlay + lock remains usable afterward */
    EXPECT_AV("MFPlay GetVolume", pl->lpVtbl->GetVolume(pl, (float *)g_noaccess));
    EXPECT_AV("MFPlay GetState", pl->lpVtbl->GetState(pl, (DWORD *)g_noaccess));
    float vol = -1.0f;
    hr = pl->lpVtbl->GetVolume(pl, &vol);
    CHECK(hr == S_OK && vol >= 0.0f && vol <= 1.0f, "MFPlay GetVolume after AV hr=%#lx vol=%.2f", (unsigned long)hr, vol);

    /* H1A-2: Build valid 16-bit mono 8000 Hz PCM WAV in memory and open via CreateMediaItemFromObject */
    BYTE wav[44 + 1600];
    memset(wav, 0, sizeof(wav));
    memcpy(wav + 0, "RIFF", 4);
    *(DWORD *)(wav + 4) = sizeof(wav) - 8;
    memcpy(wav + 8, "WAVEfmt ", 8);
    *(DWORD *)(wav + 16) = 16;
    *(WORD  *)(wav + 20) = 1;     /* PCM */
    *(WORD  *)(wav + 22) = 1;     /* 1 ch */
    *(DWORD *)(wav + 24) = 8000;  /* 8 kHz */
    *(DWORD *)(wav + 28) = 16000; /* avg bps */
    *(WORD  *)(wav + 32) = 2;     /* block align */
    *(WORD  *)(wav + 34) = 16;    /* bits */
    memcpy(wav + 36, "data", 4);
    *(DWORD *)(wav + 40) = 1600;

    MemWavStream_t mws = { &g_mws_vtbl, 1, wav, sizeof(wav), 0, 0 };
    void *item = NULL;
    hr = pl->lpVtbl->CreateMediaItemFromObject(pl, (IUnknown *)&mws, TRUE, 0, &item);
    CHECK(hr == S_OK && item != NULL, "MFPlay CreateMediaItemFromObject WAV hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && item) {
        hr = pl->lpVtbl->SetMediaItem(pl, item);
        CHECK(hr == S_OK, "MFPlay SetMediaItem hr=%#lx", (unsigned long)hr);
        hr = pl->lpVtbl->Play(pl);
        CHECK(hr == S_OK, "MFPlay Play hr=%#lx", (unsigned long)hr);
        Sleep(100);
        pl->lpVtbl->Stop(pl);
        CHECK(mws.reads > 0, "MFPlay WaveMediaSource read from custom byte stream (%ld)", (long)mws.reads);
        ((IUnknown *)item)->lpVtbl->Release((IUnknown *)item);
    }
    pl->lpVtbl->Shutdown(pl);
    pl->lpVtbl->Release(pl);
}

/* ================================================================ 4. H1A-5 + H1D-9: DPlay / DPVoice */
static const GUID IID_IDPVoiceClient_t = { 0x1dfdc8ea, 0xbcf7, 0x41d6, { 0xb2, 0x95, 0xab, 0x64, 0xb3, 0xb2, 0x33, 0x06 } };
static const GUID IID_IDPVoiceServer_t = { 0xfaa1c173, 0x0468, 0x43b6, { 0x8a, 0x2a, 0xea, 0x8a, 0x4f, 0x20, 0x76, 0xc9 } };
static const GUID CLSID_DirectPlay_t   = { 0xd1eb6d20, 0x8923, 0x11d0, { 0x9d, 0x97, 0x00, 0xa0, 0xc9, 0x0a, 0x43, 0xcb } };
static const GUID IID_IDirectPlay4A_t  = { 0x0ab1c531, 0x4745, 0x11d1, { 0xa7, 0xa1, 0x00, 0x00, 0xf8, 0x03, 0xab, 0xfc } };

static BOOL WINAPI dummy_enum_cb(const void *sd, DWORD *timeout, DWORD flags, void *ctx)
{
    (void)sd; (void)timeout; (void)flags; (void)ctx;
    return FALSE;
}

static void test_h1a5_h1d9_dplay(void)
{
    /* H1D-9: dpvoice!DirectPlayVoiceCreate 3-arg @12 stdcall ABI */
    HMODULE h_dpv = LoadLibraryA("dpvoice.dll");
    CHECK(h_dpv != NULL, "LoadLibrary(dpvoice.dll)");
    if (h_dpv) {
        typedef HRESULT (WINAPI *PFN_DPVC)(const GUID *, void **, IUnknown *);
        PFN_DPVC pCreate = (PFN_DPVC)GetProcAddress(h_dpv, "DirectPlayVoiceCreate");
        CHECK(pCreate != NULL, "DirectPlayVoiceCreate");
        if (pCreate) {
            /* Call repeatedly in a loop: any @8 vs @12 mismatch corrupts ESP on i386! */
            for (int i = 0; i < 8; i++) {
                void *obj = (void *)0xdeadbeef;
                HRESULT hr = pCreate(&IID_IDPVoiceClient_t, &obj, (IUnknown *)0x1234);
                CHECK(hr == CLASS_E_NOAGGREGATION && obj == NULL, "DPVC pUnknown!=NULL hr=%#lx", (unsigned long)hr);

                hr = pCreate(&IID_IDPVoiceClient_t, &obj, NULL);
                CHECK(hr == S_OK && obj != NULL, "DPVC Client[%d] hr=%#lx", i, (unsigned long)hr);
                if (obj) ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);

                hr = pCreate(&IID_IDPVoiceServer_t, &obj, NULL);
                CHECK(hr == S_OK && obj != NULL, "DPVC Server[%d] hr=%#lx", i, (unsigned long)hr);
                if (obj) ((IUnknown *)obj)->lpVtbl->Release((IUnknown *)obj);
            }
            CHECK(pCreate(&IID_IDPVoiceClient_t, (void **)g_noaccess, NULL) == E_POINTER, "DPVC bad ppv");
            void *obj = NULL;
            CHECK(pCreate((const GUID *)g_noaccess, &obj, NULL) == E_INVALIDARG && obj == NULL, "DPVC bad pcIID");
        }
        FreeLibrary(h_dpv);
    }

    /* H1A-5: dplayx async EnumSessions + StopAsync / Release off-lock pthread_join */
    IUnknown *dp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DirectPlay_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectPlay4A_t, (void **)&dp);
    CHECK(hr == S_OK && dp != NULL, "CoCreateInstance(IDirectPlay4A) hr=%#lx", (unsigned long)hr);
    if (dp) {
        static const GUID DPSPGUID_TCPIP_t = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
        typedef struct {
            DWORD dwSize, dwFlags;
            GUID guidInstance, guidApplication;
            DWORD dwMaxPlayers, dwCurrentPlayers;
            char *lpszSessionNameA, *lpszPasswordA;
            DWORD dwReserved1, dwReserved2, dwUser1, dwUser2, dwUser3, dwUser4;
        } DPSESSIONDESC2_t;
        typedef HRESULT (WINAPI *PFN_Init)(void *, const GUID *);
        typedef HRESULT (WINAPI *PFN_EnumSessions)(void *, void *, DWORD, void *, void *, DWORD);
        void **vtbl = *(void ***)dp;
        /* IDirectPlay4A: [13]=EnumSessions, [23]=Initialize */
        hr = ((PFN_Init)vtbl[23])(dp, &DPSPGUID_TCPIP_t);
        CHECK(hr == S_OK, "IDirectPlay4A::Initialize hr=%#lx", (unsigned long)hr);
        PFN_EnumSessions pEnum = (PFN_EnumSessions)vtbl[13];
        DPSESSIONDESC2_t sd;
        memset(&sd, 0, sizeof(sd));
        sd.dwSize = sizeof(sd);
        hr = pEnum(dp, &sd, 60, (void *)dummy_enum_cb, NULL, 0x10u /* DPENUMSESSIONS_ASYNC */);
        CHECK(hr == S_OK, "IDirectPlay4A::EnumSessions(ASYNC) hr=%#lx", (unsigned long)hr);
        Sleep(20);
        hr = pEnum(dp, &sd, 0, (void *)dummy_enum_cb, NULL, 0x20u /* DPENUMSESSIONS_STOPASYNC */);
        CHECK(hr == S_OK, "IDirectPlay4A::EnumSessions(STOPASYNC) hr=%#lx", (unsigned long)hr);
        dp->lpVtbl->Release(dp);
    }
}

/* ================================================================ 5. H1A-6: WinMM MIDI */
static DWORD WINAPI midi_churn_thread(void *p)
{
    (void)p;
    for (int i = 0; i < 10; i++) {
        HMIDIOUT hm = NULL;
        MMRESULT r = midiOutOpen(&hm, MIDI_MAPPER, 0, 0, CALLBACK_NULL);
        if (r == MMSYSERR_NOERROR && hm) {
            midiOutShortMsg(hm, 0x00403C90);
            midiOutClose(hm);
        }
    }
    return 0;
}

static void test_h1a6_winmm_midi(void)
{
    HANDLE t1 = CreateThread(NULL, 0, midi_churn_thread, NULL, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, midi_churn_thread, NULL, 0, NULL);
    DWORD w1 = WaitForSingleObject(t1, 15000);
    DWORD w2 = WaitForSingleObject(t2, 15000);
    CHECK(w1 == WAIT_OBJECT_0 && w2 == WAIT_OBJECT_0, "midi concurrent open/close churn w1=%lu w2=%lu", (unsigned long)w1, (unsigned long)w2);
    CloseHandle(t1);
    CloseHandle(t2);
}

/* ================================================================ 6. H1A-9: DirectMusic */
static const GUID CLSID_DirectMusic_t      = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95, 0xb2, 0x00, 0x20, 0xaf, 0xdc, 0x74, 0x21 } };
static const GUID IID_IDirectMusic8_t      = { 0x2d3629f7, 0x813d, 0x4939, { 0x85, 0x08, 0xf0, 0x5c, 0x6b, 0x75, 0xfd, 0x97 } };
static const GUID CLSID_DirectMusicSynth_t = { 0x58c2b4d0, 0x46e7, 0x11d1, { 0x89, 0xac, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29 } };

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG ref;
    IUnknown *dm;
    volatile LONG reentered;
} ReentrantDSound;

static HRESULT WINAPI rds_QI(IUnknown *s, REFIID r, void **o)
{
    *o = NULL;
    if (IsEqualGUID(r, &IID_IUnknown)) { InterlockedIncrement(&((ReentrantDSound *)s)->ref); *o = s; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI rds_AddRef(IUnknown *s)
{
    ReentrantDSound *d = (ReentrantDSound *)s;
    if (d->dm) {
        /* Re-enter IDirectMusic::GetMasterClock (slot 7; takes DirectMusicObj::mtx_) inside guest AddRef! */
        void **vt = *(void ***)d->dm;
        typedef HRESULT (WINAPI *PFN_GetClock)(void *, GUID *, void **);
        GUID cg;
        if (((PFN_GetClock)vt[7])(d->dm, &cg, NULL) == S_OK)
            InterlockedIncrement(&d->reentered);
    }
    return (ULONG)InterlockedIncrement(&d->ref);
}
static ULONG WINAPI rds_Release(IUnknown *s)
{
    ReentrantDSound *d = (ReentrantDSound *)s;
    if (d->dm) {
        void **vt = *(void ***)d->dm;
        typedef HRESULT (WINAPI *PFN_GetClock)(void *, GUID *, void **);
        GUID cg;
        if (((PFN_GetClock)vt[7])(d->dm, &cg, NULL) == S_OK)
            InterlockedIncrement(&d->reentered);
    }
    return (ULONG)InterlockedDecrement(&d->ref);
}
static IUnknownVtbl g_rds_vtbl = { rds_QI, rds_AddRef, rds_Release };

static void test_h1a9_dmusic(void)
{
    IUnknown *dm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DirectMusic_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectMusic8_t, (void **)&dm);
    CHECK(hr == S_OK && dm != NULL, "CoCreateInstance(IDirectMusic8) hr=%#lx", (unsigned long)hr);
    if (!dm) return;

    ReentrantDSound rds = { &g_rds_vtbl, 1, dm, 0 };
    void **vt = *(void ***)dm;
    /* IDirectMusic8: [5]=CreatePort, [7]=GetMasterClock, [11]=SetDirectSound */
    typedef HRESULT (WINAPI *PFN_SetDS)(void *, void *, HWND);
    typedef HRESULT (WINAPI *PFN_CreatePort)(void *, const GUID *, void *, void **, IUnknown *);
    hr = ((PFN_SetDS)vt[11])(dm, &rds, NULL);
    CHECK(hr == S_OK, "IDirectMusic::SetDirectSound hr=%#lx", (unsigned long)hr);

    DWORD pp[9];
    memset(pp, 0, sizeof(pp));
    pp[0] = sizeof(pp); /* dwSize == 36 */
    void *port = NULL;
    hr = ((PFN_CreatePort)vt[5])(dm, &CLSID_DirectMusicSynth_t, pp, &port, NULL);
    CHECK(hr == S_OK && port != NULL, "IDirectMusic::CreatePort hr=%#lx", (unsigned long)hr);
    if (port) {
        void **pvt = *(void ***)port;
        /* IDirectMusicPort::Activate is slot 15 */
        typedef HRESULT (WINAPI *PFN_Act)(void *, BOOL);
        hr = ((PFN_Act)pvt[15])(port, TRUE);
        CHECK(hr == S_OK, "IDirectMusicPort::Activate(TRUE) hr=%#lx", (unsigned long)hr);
        hr = ((PFN_Act)pvt[15])(port, FALSE);
        CHECK(hr == S_OK, "IDirectMusicPort::Activate(FALSE) hr=%#lx", (unsigned long)hr);
        ((IUnknown *)port)->lpVtbl->Release((IUnknown *)port);
    }
    CHECK(rds.reentered >= 2, "DirectMusic guest IDirectSound AddRef/Release re-entered without deadlock (%ld)", (long)rds.reentered);
    rds.dm = NULL;
    dm->lpVtbl->Release(dm);
}

/* ================================================================ 7. H1A-8: ScopedLock AVs */
static const GUID CLSID_MMDeviceEnumerator_t = { 0xbcde0395, 0xe52f, 0x467c, { 0x8e, 0x3d, 0xc4, 0x57, 0x92, 0x91, 0x69, 0x2e } };
static const GUID IID_IMMDeviceEnumerator_t  = { 0xa95664d2, 0x9614, 0x4f35, { 0xa7, 0x46, 0xde, 0x8d, 0xb6, 0x36, 0x17, 0xe6 } };
static const GUID CLSID_SystemClock_t        = { 0xe436ebb1, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IReferenceClock_t      = { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID CLSID_MemoryAllocator_t    = { 0x1e651cc0, 0xb199, 0x11d0, { 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45 } };
static const GUID IID_IMemAllocator_t        = { 0x56a8689c, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID CLSID_MFMediaEngineCF_t    = { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
static const GUID IID_IMFMediaEngineCF_t     = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93 } };
static const GUID IID_IMFMediaEngineEx_t     = { 0x83015ead, 0xb1e6, 0x40d0, { 0xa9, 0x8a, 0x37, 0x14, 0x5f, 0xfe, 0x1a, 0xd1 } };
static const GUID CLSID_EVRMixer_t           = { 0xe474e05a, 0xab65, 0x4f6a, { 0x82, 0x7c, 0x21, 0x8b, 0x1b, 0xaa, 0xf3, 0x1f } };
static const GUID IID_IMFTransform_t         = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
static const GUID IID_IMFMediaEngineNotify_t = { 0xfee7c112, 0xe776, 0x42b5, { 0x9b, 0xbf, 0x00, 0x48, 0x52, 0x4e, 0x2b, 0xd5 } };
static const GUID MF_MEDIA_ENGINE_CALLBACK_t = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9 } };

typedef struct { IUnknownVtbl *lpVtbl; LONG ref; } DummyNotify;
static HRESULT WINAPI dn_QI(IUnknown *s, REFIID r, void **o)
{
    *o = NULL;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IMFMediaEngineNotify_t)) { InterlockedIncrement(&((DummyNotify *)s)->ref); *o = s; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI dn_AddRef(IUnknown *s) { return (ULONG)InterlockedIncrement(&((DummyNotify *)s)->ref); }
static ULONG WINAPI dn_Release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DummyNotify *)s)->ref); }
static HRESULT WINAPI dn_EventNotify(IUnknown *s, DWORD ev, DWORD_PTR p1, DWORD p2) { (void)s;(void)ev;(void)p1;(void)p2; return S_OK; }
static void *g_dn_vtbl[4] = { (void *)dn_QI, (void *)dn_AddRef, (void *)dn_Release, (void *)dn_EventNotify };

static void test_h1a8_scoped_lock_avs(void)
{
    /* 1. audio.cpp: IMMDevice::GetState */
    IUnknown *en = NULL;
    if (CoCreateInstance(&CLSID_MMDeviceEnumerator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMMDeviceEnumerator_t, (void **)&en) == S_OK && en) {
        void **vt = *(void ***)en;
        typedef HRESULT (WINAPI *PFN_GetDef)(void *, int, int, IUnknown **);
        IUnknown *dev = NULL;
        if (((PFN_GetDef)vt[4])(en, 0, 0, &dev) == S_OK && dev) {
            void **dvt = *(void ***)dev;
            typedef HRESULT (WINAPI *PFN_GetState)(void *, DWORD *);
            CHECK(((PFN_GetState)dvt[6])(dev, (DWORD *)g_noaccess) == E_POINTER, "audio IMMDevice::GetState(noaccess) -> E_POINTER");
            DWORD st = 0;
            CHECK(((PFN_GetState)dvt[6])(dev, &st) == S_OK && st != 0, "audio IMMDevice::GetState after E_POINTER");

            /* ChannelVolume::SetAllVolumes must reject wrong count BEFORE reading v[0..n-1] near guard page */
            static const GUID IID_IASM_t = { 0xBFA971F1, 0x4D5E, 0x40BB, { 0x93, 0x5E, 0x96, 0x70, 0x39, 0xBF, 0xBE, 0xE4 } };
            static const GUID IID_ICAV_t = { 0x1C158861, 0xB533, 0x4B30, { 0xB1, 0xCF, 0xE8, 0x53, 0xE5, 0x1C, 0x59, 0xB8 } };
            typedef HRESULT (WINAPI *PFN_Act)(void *, REFIID, DWORD, void *, void **);
            typedef HRESULT (WINAPI *PFN_GetCtrl)(void *, const GUID *, DWORD, IUnknown **);
            typedef HRESULT (WINAPI *PFN_SetAllVol)(void *, UINT32, const float *, const GUID *);
            IUnknown *sm = NULL;
            if (((PFN_Act)dvt[3])(dev, &IID_IASM_t, CLSCTX_ALL, NULL, (void **)&sm) == S_OK && sm) {
                void **smvt = *(void ***)sm;
                IUnknown *ctrl = NULL;
                if (((PFN_GetCtrl)smvt[3])(sm, NULL, 0, &ctrl) == S_OK && ctrl) {
                    IUnknown *cav = NULL;
                    if (ctrl->lpVtbl->QueryInterface(ctrl, &IID_ICAV_t, (void **)&cav) == S_OK && cav) {
                        void **cvt = *(void ***)cav;
                        /* IChannelAudioVolume: [3]=GetChannelCount, [4]=SetChannelVolume, [5]=GetChannelVolume, [6]=SetAllVolumes */
                        float *edge_f = (float *)(g_guard_rw + 4092); /* only 1 float before PAGE_NOACCESS */
                        *edge_f = 0.5f;
                        HRESULT hr_cav = ((PFN_SetAllVol)cvt[6])(cav, 32, edge_f, NULL);
                        CHECK(hr_cav == E_INVALIDARG, "ChannelVolume::SetAllVolumes wrong-count near guard page hr=%#lx", (unsigned long)hr_cav);
                        cav->lpVtbl->Release(cav);
                    }
                    ctrl->lpVtbl->Release(ctrl);
                }
                sm->lpVtbl->Release(sm);
            }
            dev->lpVtbl->Release(dev);
        }
        en->lpVtbl->Release(en);
    }

    /* 2. dsound.cpp: IDirectSoundBuffer::GetStatus & GetCurrentPosition */
    HMODULE h_ds = LoadLibraryA("dsound.dll");
    if (h_ds) {
        typedef HRESULT (WINAPI *PFN_DSCreate)(const GUID *, IUnknown **, IUnknown *);
        PFN_DSCreate pDS = (PFN_DSCreate)GetProcAddress(h_ds, "DirectSoundCreate8");
        IUnknown *ds = NULL;
        if (pDS && pDS(NULL, &ds, NULL) == S_OK && ds) {
            void **dvt = *(void ***)ds;
            typedef HRESULT (WINAPI *PFN_SetCoop)(void *, HWND, DWORD);
            typedef HRESULT (WINAPI *PFN_CreateBuf)(void *, const void *, IUnknown **, IUnknown *);
            ((PFN_SetCoop)dvt[6])(ds, GetDesktopWindow(), 2 /* DSSCL_PRIORITY */);
            WAVEFORMATEX wf = { 1, 2, 44100, 176400, 4, 16, 0 };
            struct { DWORD dwSize, dwFlags, dwBufferBytes, dwReserved; WAVEFORMATEX *lpwfxFormat; GUID guid3D; } bd;
            memset(&bd, 0, sizeof(bd));
            bd.dwSize = sizeof(bd);
            bd.dwFlags = 0x80 /* DSBCAPS_CTRLVOLUME */;
            bd.dwBufferBytes = 4096;
            bd.lpwfxFormat = &wf;
            IUnknown *buf = NULL;
            if (((PFN_CreateBuf)dvt[3])(ds, &bd, &buf, NULL) == S_OK && buf) {
                void **bvt = *(void ***)buf;
                typedef HRESULT (WINAPI *PFN_GetPos)(void *, DWORD *, DWORD *);
                typedef HRESULT (WINAPI *PFN_GetVol)(void *, LONG *);
                typedef HRESULT (WINAPI *PFN_GetSt)(void *, DWORD *);
                EXPECT_AV("dsound GetCurrentPosition", ((PFN_GetPos)bvt[4])(buf, (DWORD *)g_noaccess, NULL));
                EXPECT_AV("dsound GetVolume", ((PFN_GetVol)bvt[6])(buf, (LONG *)g_noaccess));
                EXPECT_AV("dsound GetStatus", ((PFN_GetSt)bvt[9])(buf, (DWORD *)g_noaccess));
                LONG vol = 1;
                CHECK(((PFN_GetVol)bvt[6])(buf, &vol) == S_OK && vol == 0, "dsound GetVolume after AV");
                buf->lpVtbl->Release(buf);
            }
            ds->lpVtbl->Release(ds);
        }
        FreeLibrary(h_ds);
    }

    /* 3. dshow_base.cpp: IReferenceClock::GetTime & IMemAllocator::GetProperties */
    IUnknown *clk = NULL;
    if (CoCreateInstance(&CLSID_SystemClock_t, NULL, CLSCTX_INPROC_SERVER, &IID_IReferenceClock_t, (void **)&clk) == S_OK && clk) {
        void **vt = *(void ***)clk;
        typedef HRESULT (WINAPI *PFN_GetTime)(void *, LONGLONG *);
        EXPECT_AV("dshow_base IReferenceClock::GetTime", ((PFN_GetTime)vt[3])(clk, (LONGLONG *)g_noaccess));
        LONGLONG t = 0;
        HRESULT hr_t = ((PFN_GetTime)vt[3])(clk, &t);
        CHECK((hr_t == S_OK || hr_t == S_FALSE) && t >= 0, "dshow_base GetTime after AV hr=%#lx", (unsigned long)hr_t);
        clk->lpVtbl->Release(clk);
    }
    IUnknown *alloc = NULL;
    if (CoCreateInstance(&CLSID_MemoryAllocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator_t, (void **)&alloc) == S_OK && alloc) {
        void **vt = *(void ***)alloc;
        typedef HRESULT (WINAPI *PFN_GetProps)(void *, void *);
        EXPECT_AV("dshow_base IMemAllocator::GetProperties", ((PFN_GetProps)vt[4])(alloc, g_noaccess));
        LONG props[4] = { -1, -1, -1, -1 };
        CHECK(((PFN_GetProps)vt[4])(alloc, props) == S_OK, "dshow_base GetProperties after AV");
        alloc->lpVtbl->Release(alloc);
    }

    /* 4. mf_ext_asf.cpp: IMFASFProfile::GetStreamCount */
    HMODULE h_mf = LoadLibraryA("mf.dll");
    if (h_mf) {
        typedef HRESULT (WINAPI *PFN_CreateProf)(IUnknown **);
        PFN_CreateProf pProf = (PFN_CreateProf)GetProcAddress(h_mf, "MFCreateASFProfile");
        IUnknown *prof = NULL;
        if (pProf && pProf(&prof) == S_OK && prof) {
            void **vt = *(void ***)prof;
            /* IMFASFProfile inherits IMFAttributes (33 methods: 0..32); GetStreamCount is slot 33 */
            typedef HRESULT (WINAPI *PFN_GetCnt)(void *, DWORD *);
            EXPECT_AV("mf_ext_asf IMFASFProfile::GetStreamCount", ((PFN_GetCnt)vt[33])(prof, (DWORD *)g_noaccess));
            DWORD cnt = 99;
            CHECK(((PFN_GetCnt)vt[33])(prof, &cnt) == S_OK && cnt == 0, "mf_ext_asf GetStreamCount after AV");
            prof->lpVtbl->Release(prof);
        }

        /* 5. mfsinks.cpp: AudioRenderer IMFMediaSink::GetCharacteristics */
        typedef HRESULT (WINAPI *PFN_CreateAR)(void *, IUnknown **);
        PFN_CreateAR pAR = (PFN_CreateAR)GetProcAddress(h_mf, "MFCreateAudioRenderer");
        IUnknown *sink = NULL;
        if (pAR && pAR(NULL, &sink) == S_OK && sink) {
            void **vt = *(void ***)sink;
            typedef HRESULT (WINAPI *PFN_GetChars)(void *, DWORD *);
            EXPECT_AV("mfsinks IMFMediaSink::GetCharacteristics", ((PFN_GetChars)vt[3])(sink, (DWORD *)g_noaccess));
            DWORD ch = 0;
            CHECK(((PFN_GetChars)vt[3])(sink, &ch) == S_OK, "mfsinks GetCharacteristics after AV");
            sink->lpVtbl->Release(sink);
        }
        FreeLibrary(h_mf);
    }

    /* 6. mfformat.cpp: EVR mixer IMFTransform::GetStreamCount */
    IUnknown *mixer = NULL;
    if (CoCreateInstance(&CLSID_EVRMixer_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform_t, (void **)&mixer) == S_OK && mixer) {
        void **vt = *(void ***)mixer;
        /* IMFTransform::GetStreamCount is slot 4 */
        typedef HRESULT (WINAPI *PFN_GetSC)(void *, DWORD *, DWORD *);
        DWORD out_n = 0;
        EXPECT_AV("mfformat IMFTransform::GetStreamCount", ((PFN_GetSC)vt[4])(mixer, (DWORD *)g_noaccess, &out_n));
        DWORD in_n = 0;
        CHECK(((PFN_GetSC)vt[4])(mixer, &in_n, &out_n) == S_OK && out_n == 1, "mfformat GetStreamCount after AV");
        mixer->lpVtbl->Release(mixer);
    }

    /* 7. mfengine.cpp: IMFMediaEngineEx::GetRealTimeMode */
    HMODULE h_mfp = LoadLibraryA("mfplat.dll");
    if (h_mfp) {
        typedef HRESULT (WINAPI *PFN_CreateAttrs)(IUnknown **, UINT32);
        PFN_CreateAttrs pAttr = (PFN_CreateAttrs)GetProcAddress(h_mfp, "MFCreateAttributes");
        IUnknown *cf = NULL, *attrs = NULL;
        if (pAttr && pAttr(&attrs, 2) == S_OK && attrs &&
            CoCreateInstance(&CLSID_MFMediaEngineCF_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineCF_t, (void **)&cf) == S_OK && cf) {
            DummyNotify dn = { (IUnknownVtbl *)g_dn_vtbl, 1 };
            void **avt = *(void ***)attrs;
            /* IMFAttributes::SetUnknown is slot 27 */
            typedef HRESULT (WINAPI *PFN_SetUnk)(void *, REFGUID, IUnknown *);
            ((PFN_SetUnk)avt[27])(attrs, &MF_MEDIA_ENGINE_CALLBACK_t, (IUnknown *)&dn);
            void **cvt = *(void ***)cf;
            /* IMFMediaEngineClassFactory::CreateInstance is slot 3 */
            typedef HRESULT (WINAPI *PFN_CreateEng)(void *, DWORD, IUnknown *, IUnknown **);
            IUnknown *eng = NULL;
            if (((PFN_CreateEng)cvt[3])(cf, 0, attrs, &eng) == S_OK && eng) {
                IUnknown *engx = NULL;
                if (eng->lpVtbl->QueryInterface(eng, &IID_IMFMediaEngineEx_t, (void **)&engx) == S_OK && engx) {
                    void **evt = *(void ***)engx;
                    /* IMFMediaEngine: [42]=Shutdown, [44]=OnVideoStreamTick */
                    typedef HRESULT (WINAPI *PFN_Tick)(void *, LONGLONG *);
                    EXPECT_AV("mfengine OnVideoStreamTick", ((PFN_Tick)evt[44])(engx, (LONGLONG *)g_noaccess));
                    LONGLONG pts = 0;
                    HRESULT hr = ((PFN_Tick)evt[44])(engx, &pts);
                    CHECK(hr == S_FALSE || hr == S_OK, "mfengine OnVideoStreamTick after AV hr=%#lx", (unsigned long)hr);
                    typedef HRESULT (WINAPI *PFN_Shut)(void *);
                    ((PFN_Shut)evt[42])(engx);
                    engx->lpVtbl->Release(engx);
                }
                eng->lpVtbl->Release(eng);
            }
            cf->lpVtbl->Release(cf);
            attrs->lpVtbl->Release(attrs);
        }
    }
}

/* ================================================================ 8. H1B-11: D3DKMT */
typedef UINT D3DKMT_HANDLE_t;
typedef struct { D3DKMT_HANDLE_t hAdapter; LUID AdapterLuid; UINT NumSources; UINT NumNodes; } KMT_ENUM_ADAPTER_t;
typedef struct { ULONG NumAdapters; KMT_ENUM_ADAPTER_t Adapters[16]; } KMT_ENUM_ADAPTERS_t;
typedef struct { union { D3DKMT_HANDLE_t hAdapter; void *pAdapter; }; UINT Flags; D3DKMT_HANDLE_t hDevice; void *pCommandBuffer; UINT CommandBufferSize; void *pAllocationList; UINT AllocationListSize; void *pPatchLocationList; UINT PatchLocationListSize; } KMT_CREATE_DEV_t;
typedef struct { D3DKMT_HANDLE_t hDevice; } KMT_DESTROY_DEV_t;
typedef struct { D3DKMT_HANDLE_t hAdapter; } KMT_CLOSE_ADAPTER_t;
typedef struct { D3DKMT_HANDLE_t hSyncObject; } KMT_DESTROY_SYNC_t;
typedef struct {
    UINT Type;
    UINT Flags;
    union {
        struct { UINT64 InitialFenceValue; void *FenceValueCPUVirtualAddress; UINT64 FenceValueGPUVirtualAddress; UINT EngineAffinity; } MonitoredFence;
        UINT64 Reserved[8];
    };
    UINT SharedHandle;
} KMT_SYNC_INFO2_t;
typedef struct {
    D3DKMT_HANDLE_t hDevice;
    KMT_SYNC_INFO2_t Info;
    D3DKMT_HANDLE_t hSyncObject;
} KMT_CREATE_SYNC2_t;
typedef struct {
    D3DKMT_HANDLE_t hDevice;
    UINT ObjectCount;
    const D3DKMT_HANDLE_t *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    UINT Flags;
} KMT_SIGNAL_CPU_t;
typedef struct {
    D3DKMT_HANDLE_t hDevice;
    UINT ObjectCount;
    const D3DKMT_HANDLE_t *ObjectHandleArray;
    const UINT64 *FenceValueArray;
    HANDLE hAsyncEvent;
    UINT Flags;
} KMT_WAIT_CPU_t;

typedef LONG (WINAPI *PFN_KmtOp)(void *);
static PFN_KmtOp p_kmt_signal, p_kmt_wait, p_kmt_destroy_sync;

typedef struct {
    D3DKMT_HANDLE_t hDevice;
    D3DKMT_HANDLE_t hSync;
    UINT64 target;
    LONG status;
    HANDLE started;
} KmtWaitThreadArg;

static DWORD WINAPI kmt_wait_single_thread(void *p)
{
    KmtWaitThreadArg *a = (KmtWaitThreadArg *)p;
    KMT_WAIT_CPU_t w = { a->hDevice, 1, &a->hSync, &a->target, NULL, 0 };
    SetEvent(a->started);
    a->status = p_kmt_wait(&w);
    return 0;
}

static void test_h1b11_d3dkmt(void)
{
    HMODULE h_gdi = LoadLibraryA("gdi32.dll");
    CHECK(h_gdi != NULL, "LoadLibrary(gdi32.dll)");
    if (!h_gdi) return;
    PFN_KmtOp pEnum   = (PFN_KmtOp)GetProcAddress(h_gdi, "D3DKMTEnumAdapters");
    PFN_KmtOp pCrDev  = (PFN_KmtOp)GetProcAddress(h_gdi, "D3DKMTCreateDevice");
    PFN_KmtOp pDsDev  = (PFN_KmtOp)GetProcAddress(h_gdi, "D3DKMTDestroyDevice");
    PFN_KmtOp pClAdp  = (PFN_KmtOp)GetProcAddress(h_gdi, "D3DKMTCloseAdapter");
    PFN_KmtOp pCrSync = (PFN_KmtOp)GetProcAddress(h_gdi, "D3DKMTCreateSynchronizationObject2");
    p_kmt_destroy_sync = (PFN_KmtOp)GetProcAddress(h_gdi, "D3DKMTDestroySynchronizationObject");
    p_kmt_signal       = (PFN_KmtOp)GetProcAddress(h_gdi, "D3DKMTSignalSynchronizationObjectFromCpu");
    p_kmt_wait         = (PFN_KmtOp)GetProcAddress(h_gdi, "D3DKMTWaitForSynchronizationObjectFromCpu");
    CHECK(pEnum && pCrDev && pDsDev && pClAdp && pCrSync && p_kmt_destroy_sync && p_kmt_signal && p_kmt_wait, "D3DKMT exports");
    if (!pEnum || !pCrDev || !pCrSync || !p_kmt_signal || !p_kmt_wait) return;

    KMT_ENUM_ADAPTERS_t ea;
    memset(&ea, 0, sizeof(ea));
    LONG st = pEnum(&ea);
    CHECK(st == 0 && ea.NumAdapters > 0, "D3DKMTEnumAdapters st=%#lx n=%lu", (unsigned long)st, (unsigned long)ea.NumAdapters);
    if (st != 0 || !ea.NumAdapters) return;

    KMT_CREATE_DEV_t cd;
    memset(&cd, 0, sizeof(cd));
    cd.hAdapter = ea.Adapters[0].hAdapter;
    st = pCrDev(&cd);
    CHECK(st == 0 && cd.hDevice != 0, "D3DKMTCreateDevice st=%#lx", (unsigned long)st);
    if (st != 0 || !cd.hDevice) return;

    /* Create 10 monitored fences (>8 exercises both stack [8] and heap fallback paths!) */
    D3DKMT_HANDLE_t syncs[10];
    memset(syncs, 0, sizeof(syncs));
    for (int i = 0; i < 10; i++) {
        KMT_CREATE_SYNC2_t cs;
        memset(&cs, 0, sizeof(cs));
        cs.hDevice = cd.hDevice;
        cs.Info.Type = 5 /* D3DDDI_MONITORED_FENCE */;
        cs.Info.MonitoredFence.InitialFenceValue = 1;
        st = pCrSync(&cs);
        CHECK(st == 0 && cs.hSyncObject != 0, "CreateSync[%d] st=%#lx", i, (unsigned long)st);
        syncs[i] = cs.hSyncObject;
    }

    /* 1. Already-satisfied single-object wait (lock-free fast path) */
    UINT64 v1 = 1;
    KMT_WAIT_CPU_t w1 = { cd.hDevice, 1, &syncs[0], &v1, NULL, 0 };
    CHECK(p_kmt_wait(&w1) == 0, "D3DKMT single already-met wait");

    /* 2. Single-object blocking wait woken by per-object futex Signal */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    KmtWaitThreadArg wa = { cd.hDevice, syncs[0], 5, -1, ev };
    HANDLE th = CreateThread(NULL, 0, kmt_wait_single_thread, &wa, 0, NULL);
    WaitForSingleObject(ev, 5000);
    Sleep(30);
    UINT64 v5 = 5;
    KMT_SIGNAL_CPU_t sig1 = { cd.hDevice, 1, &syncs[0], &v5, 0 };
    CHECK(p_kmt_signal(&sig1) == 0, "D3DKMT single signal");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && wa.status == 0, "D3DKMT single futex wake st=%#lx", (unsigned long)wa.status);
    CloseHandle(th);

    /* 3. Single-object blocking wait woken by DestroySynchronizationObject -> STATUS_INVALID_HANDLE */
    ResetEvent(ev);
    KmtWaitThreadArg wa2 = { cd.hDevice, syncs[9], 99, 0, ev };
    th = CreateThread(NULL, 0, kmt_wait_single_thread, &wa2, 0, NULL);
    WaitForSingleObject(ev, 5000);
    Sleep(30);
    KMT_DESTROY_SYNC_t ds9 = { syncs[9] };
    CHECK(p_kmt_destroy_sync(&ds9) == 0, "D3DKMT destroy sync[9]");
    syncs[9] = 0;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && (DWORD)wa2.status == 0xC0000008u,
          "D3DKMT single destroy wake st=%#lx", (unsigned long)wa2.status);
    CloseHandle(th);
    CloseHandle(ev);

    /* 4. Multi-object >8 heap path (9 objects) WAIT_ALL & Signal */
    UINT64 vals9[9] = { 10, 10, 10, 10, 10, 10, 10, 10, 10 };
    KMT_SIGNAL_CPU_t sig9 = { cd.hDevice, 9, syncs, vals9, 0 };
    CHECK(p_kmt_signal(&sig9) == 0, "D3DKMT 9-obj signal (>8 heap path)");
    KMT_WAIT_CPU_t w9 = { cd.hDevice, 9, syncs, vals9, NULL, 0 };
    CHECK(p_kmt_wait(&w9) == 0, "D3DKMT 9-obj wait (>8 heap path)");

    /* 5. Multi-object stack path (4 objects) WAIT_ANY */
    UINT64 vals4[4] = { 100, 100, 10, 100 };
    KMT_WAIT_CPU_t w4 = { cd.hDevice, 4, syncs, vals4, NULL, 1 /* WAIT_ANY */ };
    CHECK(p_kmt_wait(&w4) == 0, "D3DKMT 4-obj WAIT_ANY");

    for (int i = 0; i < 9; i++) if (syncs[i]) { KMT_DESTROY_SYNC_t d = { syncs[i] }; p_kmt_destroy_sync(&d); }
    KMT_DESTROY_DEV_t dd = { cd.hDevice };
    pDsDev(&dd);
    for (ULONG i = 0; i < ea.NumAdapters; i++) { KMT_CLOSE_ADAPTER_t ca = { ea.Adapters[i].hAdapter }; pClAdp(&ca); }
}

/* ================================================================ 9. H1D-13: XAudio2 + MSACM */
static void test_h1d13_xaudio2_msacm(void)
{
    /* XAudio2 2.9 probes */
    HMODULE h_xa = LoadLibraryA("xaudio2_9.dll");
    CHECK(h_xa != NULL, "LoadLibrary(xaudio2_9.dll)");
    if (h_xa) {
        typedef HRESULT (WINAPI *PFN_XA2Create)(IUnknown **, UINT32, UINT32);
        PFN_XA2Create pCreate = (PFN_XA2Create)GetProcAddress(h_xa, "XAudio2Create");
        IUnknown *xa = NULL;
        CHECK(pCreate && pCreate(&xa, 0, 1) == S_OK && xa != NULL, "XAudio2Create");
        if (xa) {
            void **xvt = *(void ***)xa;
            typedef HRESULT (WINAPI *PFN_CreateMaster)(void *, void **, UINT32, UINT32, UINT32, LPCWSTR, const void *, int);
            typedef HRESULT (WINAPI *PFN_CreateSrc)(void *, void **, const WAVEFORMATEX *, UINT32, float, void *, const void *, const void *);
            void *master = NULL;
            HRESULT hr = ((PFN_CreateMaster)xvt[7])(xa, &master, 2, 44100, 0, NULL, NULL, 6);
            CHECK(hr == S_OK && master != NULL, "CreateMasteringVoice hr=%#lx", (unsigned long)hr);
            if (master) {
                /* Bad WAVEFORMATEX pointer */
                void *sv = NULL;
                CHECK(((PFN_CreateSrc)xvt[5])(xa, &sv, (const WAVEFORMATEX *)g_noaccess, 0, 2.0f, NULL, NULL, NULL) == (HRESULT)0x88960001u,
                      "CreateSourceVoice bad wf");

                /* Truncated WAVEFORMATEXTENSIBLE right before PAGE_NOACCESS guard page (cbSize = 22 extends into guard!) */
                BYTE *edge = g_guard_rw + 4096 - 18;
                WAVEFORMATEX wext = { 0xFFFE, 2, 44100, 176400, 4, 16, 22 };
                memcpy(edge, &wext, 18);
                CHECK(((PFN_CreateSrc)xvt[5])(xa, &sv, (const WAVEFORMATEX *)edge, 0, 2.0f, NULL, NULL, NULL) == (HRESULT)0x88960001u,
                      "CreateSourceVoice truncated WAVEFORMATEXTENSIBLE tail");

                /* Truncated ADPCMWAVEFORMAT tail before guard page */
                WAVEFORMATEX wadpcm = { 2, 1, 22050, 11025, 256, 4, 32 };
                memcpy(edge, &wadpcm, 18);
                CHECK(((PFN_CreateSrc)xvt[5])(xa, &sv, (const WAVEFORMATEX *)edge, 0, 2.0f, NULL, NULL, NULL) == (HRESULT)0x88960001u,
                      "CreateSourceVoice truncated ADPCM tail");

                /* Bad chain / bad sends pointers */
                WAVEFORMATEX wpcm = { 1, 2, 44100, 176400, 4, 16, 0 };
                CHECK(((PFN_CreateSrc)xvt[5])(xa, &sv, &wpcm, 0, 2.0f, NULL, (const void *)g_noaccess, NULL) == (HRESULT)0x88960001u,
                      "CreateSourceVoice bad sends");
                CHECK(((PFN_CreateSrc)xvt[5])(xa, &sv, &wpcm, 0, 2.0f, NULL, NULL, (const void *)g_noaccess) == (HRESULT)0x88960001u,
                      "CreateSourceVoice bad chain");

                /* Valid source voice -> probe all voice getters + SetOutputVoices + SetEffectChain with bad pointers */
                hr = ((PFN_CreateSrc)xvt[5])(xa, &sv, &wpcm, 0, 2.0f, NULL, NULL, NULL);
                CHECK(hr == S_OK && sv != NULL, "CreateSourceVoice valid hr=%#lx", (unsigned long)hr);
                if (sv) {
                    void **svt = *(void ***)sv;
                    /* IXAudio2Voice: [0]=GetVoiceDetails, [1]=SetOutputVoices, [2]=SetEffectChain, [5]=GetEffectState,
                     * [9]=GetFilterParameters, [11]=GetOutputFilterParameters, [13]=GetVolume, [15]=GetChannelVolumes,
                     * [17]=GetOutputMatrix, [18]=DestroyVoice; IXAudio2SourceVoice: [25]=GetState, [27]=GetFrequencyRatio */
                    ((void (WINAPI *)(void *, void *))svt[0])(sv, g_noaccess);
                    CHECK(((HRESULT (WINAPI *)(void *, const void *))svt[1])(sv, g_noaccess) == (HRESULT)0x88960001u, "SetOutputVoices bad");
                    CHECK(((HRESULT (WINAPI *)(void *, const void *))svt[2])(sv, g_noaccess) == (HRESULT)0x88960001u, "SetEffectChain bad");
                    ((void (WINAPI *)(void *, UINT32, void *))svt[5])(sv, 0, g_noaccess);
                    ((void (WINAPI *)(void *, void *))svt[9])(sv, g_noaccess);
                    ((void (WINAPI *)(void *, void *, void *))svt[11])(sv, NULL, g_noaccess);
                    ((void (WINAPI *)(void *, void *))svt[13])(sv, g_noaccess);
                    ((void (WINAPI *)(void *, UINT32, void *))svt[15])(sv, 2, g_noaccess);
                    ((void (WINAPI *)(void *, void *, UINT32, UINT32, void *))svt[17])(sv, NULL, 2, 2, g_noaccess);
                    ((void (WINAPI *)(void *, void *, UINT32))svt[25])(sv, g_noaccess, 0);
                    ((void (WINAPI *)(void *, void *))svt[27])(sv, g_noaccess);
                    ((void (WINAPI *)(void *))svt[18])(sv);
                }
                void **mvt = *(void ***)master;
                /* MasteringVoice::GetChannelMask is slot 19 */
                CHECK(((HRESULT (WINAPI *)(void *, DWORD *))mvt[19])(master, (DWORD *)g_noaccess) == (HRESULT)0x88960001u, "GetChannelMask bad");
                ((void (WINAPI *)(void *))mvt[18])(master);
            }
            xa->lpVtbl->Release(xa);
        }
        FreeLibrary(h_xa);
    }

    /* msacm32 acmFormatChoose / acmFilterChoose probes */
    CHECK(acmFormatChooseW((LPACMFORMATCHOOSEW)g_noaccess) == MMSYSERR_INVALPARAM, "acmFormatChooseW bad struct");
    CHECK(acmFormatChooseA((LPACMFORMATCHOOSEA)g_noaccess) == MMSYSERR_INVALPARAM, "acmFormatChooseA bad struct");
    CHECK(acmFilterChooseW((LPACMFILTERCHOOSEW)g_noaccess) == MMSYSERR_INVALPARAM, "acmFilterChooseW bad struct");
    CHECK(acmFilterChooseA((LPACMFILTERCHOOSEA)g_noaccess) == MMSYSERR_INVALPARAM, "acmFilterChooseA bad struct");

    ACMFORMATCHOOSEW afc;
    memset(&afc, 0, sizeof(afc));
    afc.cbStruct = sizeof(afc);
    afc.pwfx = (LPWAVEFORMATEX)g_noaccess;
    afc.cbwfx = sizeof(WAVEFORMATEX);
    CHECK(acmFormatChooseW(&afc) == MMSYSERR_INVALPARAM, "acmFormatChooseW bad pwfx");

    /* pwfxEnum with ACM_FORMATENUMF_CONVERT whose cbSize tail crosses into guard page */
    WAVEFORMATEX wout = { 1, 2, 44100, 176400, 4, 16, 0 };
    BYTE *edge = g_guard_rw + 4096 - 18;
    WAVEFORMATEX wref = { 2 /* ADPCM */, 1, 22050, 11025, 256, 4, 32 };
    memcpy(edge, &wref, 18);
    memset(&afc, 0, sizeof(afc));
    afc.cbStruct = sizeof(afc);
    afc.pwfx = &wout;
    afc.cbwfx = sizeof(wout);
    afc.fdwEnum = ACM_FORMATENUMF_CONVERT;
    afc.pwfxEnum = (LPWAVEFORMATEX)edge;
    CHECK(acmFormatChooseW(&afc) == MMSYSERR_INVALPARAM, "acmFormatChooseW truncated pwfxEnum cbSize");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    g_noaccess = (BYTE *)VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_readonly = (BYTE *)VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    g_guard_rw = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(g_guard_rw + 0x1000, 0x1000, PAGE_NOACCESS, &oldp);
    CHECK(g_noaccess && g_readonly && g_guard_rw, "guard pages allocated");

    void *vh = AddVectoredExceptionHandler(1, av_veh);

    test_h1d1_mmio();
    test_h1a1_video_device_handles();
    test_h1a2_mfplay();
    test_h1a5_h1d9_dplay();
    test_h1a6_winmm_midi();
    test_h1a9_dmusic();
    test_h1a8_scoped_lock_avs();
    test_h1b11_d3dkmt();
    test_h1d13_xaudio2_msacm();

    RemoveVectoredExceptionHandler(vh);
    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "WAVE_1358_HUNT1_MEDIA_AUDIO_KMT FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1358_HUNT1_MEDIA_AUDIO_KMT OK\n");
    return 0;
}
