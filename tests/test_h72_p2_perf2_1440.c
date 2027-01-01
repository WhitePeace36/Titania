/*
 * Focused dual-arch regression test for Bug Hunt 72 Domain-3 Perf (Part B):
 *   - H72-PRF-03: 0-spill COM AddRef/Release/QI (PropSetStg, WinRT RestrictedError/TearOff,
 *                 DWrite FontSet/FontFaceReference)
 *   - H72-PRF-05: DSoundCapture / FullDuplex / TearOff<IDirectSoundNotify, CaptureBuffer> QI
 *                 and CaptureBuffer::GetFormat
 *   - H72-PRF-07: winrt_net HostNameFactory / HostNameObj / Part<IStringable> / NetworkInformation QI
 *   - H72-PRF-08: mfformat MFConvert{To,From}FP16Array, stride/framerate/DXVA colorinfo;
 *                 d3d10 D3D10StateBlockMask*; marshal StdMarshal & FTM GetMarshalSizeMax
 *   - H72-PRF-09: winmm_wave & CoreMessaging cached builtin lookup paths
 *   - P3 bonuses: webservices WsResetMessage inline atomic drain; fingerprint concurrent CAS caches
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <propidl.h>
#include <mmreg.h>
#include <mmsystem.h>
#include <dsound.h>
#include <d3d10effect.h>
#include <initguid.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", (label)); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { (void)(label); call_stmt; } while (0)
#endif

static void *g_ro_page = NULL;
static const GUID IID_Bogus_H72 = { 0x72727272, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x72 } };

/* =========================================================================
 * 1. H72-PRF-05: DSoundCapture / FullDuplex QI & CaptureBuffer/Buffer::GetFormat
 * ========================================================================= */
static const GUID MY_CLSID_DirectSoundCapture8 = { 0xe4bcac13, 0x7f99, 0x4908, { 0x9a, 0x8e, 0x74, 0xe3, 0xbf, 0x24, 0xb6, 0xe1 } };
static const GUID MY_CLSID_DirectSoundFullDuplex = { 0xfea4300c, 0x7959, 0x4147, { 0xb2, 0x6a, 0x23, 0x77, 0xb9, 0xe7, 0xa9, 0x1d } };

static void test_dsound_capture_duplex(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibraryA(dsound.dll)");
    if (!hds) return;

    typedef HRESULT (WINAPI *ds_create_t)(LPCGUID, LPDIRECTSOUND8 *, LPUNKNOWN);
    typedef HRESULT (WINAPI *dsc_create_t)(LPCGUID, LPDIRECTSOUNDCAPTURE8 *, LPUNKNOWN);
    typedef HRESULT (WINAPI *dsfd_create_t)(LPCGUID, LPCGUID, LPCDSCBUFFERDESC, LPCDSBUFFERDESC, HWND, DWORD,
                                            LPDIRECTSOUNDFULLDUPLEX *, LPDIRECTSOUNDCAPTUREBUFFER8 *,
                                            LPDIRECTSOUNDBUFFER8 *, LPUNKNOWN);
    ds_create_t pDSCreate8 = (ds_create_t)(void *)GetProcAddress(hds, "DirectSoundCreate8");
    dsc_create_t pDSCCreate8 = (dsc_create_t)(void *)GetProcAddress(hds, "DirectSoundCaptureCreate8");
    dsfd_create_t pDSFDCreate = (dsfd_create_t)(void *)GetProcAddress(hds, "DirectSoundFullDuplexCreate");
    CHECK(pDSCreate8 && pDSCCreate8 && pDSFDCreate, "dsound exports resolved");
    if (!pDSCreate8 || !pDSCCreate8 || !pDSFDCreate) { FreeLibrary(hds); return; }

    /* 1a. Always-available DSoundCapture via CoCreateInstance (works under TITANIA_AUDIO=null) */
    IDirectSoundCapture *dsc_co = NULL;
    HRESULT hr = CoCreateInstance(&MY_CLSID_DirectSoundCapture8, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IDirectSoundCapture, (void **)&dsc_co);
    CHECK(hr == S_OK && dsc_co != NULL, "CoCreateInstance(DSoundCapture8) hr=0x%08lx", (unsigned long)hr);
    if (dsc_co) {
        IUnknown *unk = NULL;
        IDirectSoundCapture *dsc2 = NULL;
        void *bad = (void *)0x1;
        XMM_CHECK("DSC QI NULL", hr = IDirectSoundCapture_QueryInterface(dsc_co, &IID_IUnknown, NULL));
        CHECK(hr == E_POINTER, "DSC QI NULL hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("DSC QI bogus", hr = IDirectSoundCapture_QueryInterface(dsc_co, &IID_Bogus_H72, &bad));
        CHECK(hr == E_NOINTERFACE && bad == NULL, "DSC QI bogus hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("DSC QI IUnknown", hr = IDirectSoundCapture_QueryInterface(dsc_co, &IID_IUnknown, (void **)&unk));
        CHECK(hr == S_OK && unk != NULL, "DSC QI IUnknown hr=0x%08lx", (unsigned long)hr);
        if (unk) {
            XMM_CHECK("DSC TearOff QI DSC", hr = IUnknown_QueryInterface(unk, &IID_IDirectSoundCapture, (void **)&dsc2));
            CHECK(hr == S_OK && dsc2 == dsc_co, "DSC TearOff QI DSC hr=0x%08lx", (unsigned long)hr);
            if (dsc2) IDirectSoundCapture_Release(dsc2);
            XMM_CHECK("DSC TearOff QI bogus", hr = IUnknown_QueryInterface(unk, &IID_Bogus_H72, &bad));
            CHECK(hr == E_NOINTERFACE && bad == NULL, "DSC TearOff QI bogus");
            IUnknown_Release(unk);
        }
        IDirectSoundCapture_Release(dsc_co);
    }

    /* 1b. Always-available FullDuplex via CoCreateInstance (works under TITANIA_AUDIO=null) */
    IDirectSoundFullDuplex *fd_co = NULL;
    hr = CoCreateInstance(&MY_CLSID_DirectSoundFullDuplex, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IDirectSoundFullDuplex, (void **)&fd_co);
    CHECK(hr == S_OK && fd_co != NULL, "CoCreateInstance(FullDuplex) hr=0x%08lx", (unsigned long)hr);
    if (fd_co) {
        IUnknown *fd_unk = NULL;
        IDirectSoundFullDuplex *fd2 = NULL;
        void *bad = (void *)0x1;
        XMM_CHECK("FD QI IUnknown", hr = IDirectSoundFullDuplex_QueryInterface(fd_co, &IID_IUnknown, (void **)&fd_unk));
        CHECK(hr == S_OK && fd_unk != NULL, "FD QI IUnknown hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("FD QI bogus", hr = IDirectSoundFullDuplex_QueryInterface(fd_co, &IID_Bogus_H72, &bad));
        CHECK(hr == E_NOINTERFACE && bad == NULL, "FD QI bogus");
        XMM_CHECK("FD QI NULL", hr = IDirectSoundFullDuplex_QueryInterface(fd_co, &IID_IUnknown, NULL));
        CHECK(hr == E_INVALIDARG, "FD QI NULL hr=0x%08lx", (unsigned long)hr);
        if (fd_unk) {
            XMM_CHECK("FD TearOff QI FD", hr = IUnknown_QueryInterface(fd_unk, &IID_IDirectSoundFullDuplex, (void **)&fd2));
            CHECK(hr == S_OK && fd2 == fd_co, "FD TearOff QI FD");
            if (fd2) IDirectSoundFullDuplex_Release(fd2);
            IUnknown_Release(fd_unk);
        }
        IDirectSoundFullDuplex_Release(fd_co);
    }

    /* 1c. DirectSound8 playback buffer TearOff<IDirectSoundNotify> QI & WINAPI tt_ds::get_format */
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 44100 * 4;

    IDirectSound8 *ds8 = NULL;
    hr = pDSCreate8(NULL, &ds8, NULL);
    CHECK(hr == DS_OK && ds8 != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (hr == DS_OK && ds8) {
        CHECK(IDirectSound8_SetCooperativeLevel(ds8, GetDesktopWindow(), DSSCL_PRIORITY) == DS_OK, "DS8 SetCooperativeLevel");
        DSBUFFERDESC rd;
        memset(&rd, 0, sizeof(rd));
        rd.dwSize = sizeof(rd);
        rd.dwFlags = DSBCAPS_CTRLPOSITIONNOTIFY | DSBCAPS_GLOBALFOCUS;
        rd.dwBufferBytes = 44100 * 4 / 10;
        rd.lpwfxFormat = &wfx;
        IDirectSoundBuffer *buf = NULL;
        hr = IDirectSound8_CreateSoundBuffer(ds8, &rd, &buf, NULL);
        CHECK(hr == DS_OK && buf != NULL, "CreateSoundBuffer hr=0x%08lx", (unsigned long)hr);
        if (buf) {
            IDirectSoundNotify *notify = NULL;
            XMM_CHECK("Buf QI Notify", hr = IDirectSoundBuffer_QueryInterface(buf, &IID_IDirectSoundNotify, (void **)&notify));
            CHECK(hr == S_OK && notify != NULL, "Buf QI Notify hr=0x%08lx", (unsigned long)hr);
            if (notify) {
                IDirectSoundBuffer *buf2 = NULL;
                void *bad = (void *)0x1;
                XMM_CHECK("Buf Notify TearOff QI Buf", hr = IDirectSoundNotify_QueryInterface(notify, &IID_IDirectSoundBuffer, (void **)&buf2));
                CHECK(hr == S_OK && buf2 == buf, "Buf Notify TearOff QI Buf");
                if (buf2) IDirectSoundBuffer_Release(buf2);
                XMM_CHECK("Buf Notify TearOff QI bogus", hr = IDirectSoundNotify_QueryInterface(notify, &IID_Bogus_H72, &bad));
                CHECK(hr == E_NOINTERFACE && bad == NULL, "Buf Notify TearOff QI bogus");
                IDirectSoundNotify_Release(notify);
            }
            DWORD need = 0, written = 0;
            WAVEFORMATEX got;
            memset(&got, 0, sizeof(got));
            XMM_CHECK("Buf GetFormat size", hr = IDirectSoundBuffer_GetFormat(buf, NULL, 0, &need));
            CHECK(hr == DS_OK && need >= sizeof(WAVEFORMATEX), "Buf GetFormat size");
            XMM_CHECK("Buf GetFormat fill", hr = IDirectSoundBuffer_GetFormat(buf, &got, sizeof(got), &written));
            CHECK(hr == DS_OK && written == sizeof(WAVEFORMATEX) && got.nSamplesPerSec == 44100, "Buf GetFormat fill");
            XMM_CHECK("Buf GetFormat small", hr = IDirectSoundBuffer_GetFormat(buf, &got, 4, &written));
            CHECK(hr == DSERR_INVALIDPARAM && written == 0, "Buf GetFormat small");
            IDirectSoundBuffer_Release(buf);
        }
        IDirectSound8_Release(ds8);
    }

    /* 1d. Live capture device + FullDuplex (runs when a capture source is present; DSERR_NODRIVER under TITANIA_AUDIO=null) */
    IDirectSoundCapture *dsc = NULL;
    hr = pDSCCreate8(NULL, &dsc, NULL);
    CHECK(hr == DS_OK || hr == DSERR_NODRIVER, "DirectSoundCaptureCreate8 hr=0x%08lx", (unsigned long)hr);
    if (hr == DS_OK && dsc) {
        DSCBUFFERDESC desc;
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        desc.dwBufferBytes = 44100 * 4 / 10;
        desc.lpwfxFormat = &wfx;

        IDirectSoundCaptureBuffer *cb = NULL;
        hr = IDirectSoundCapture_CreateCaptureBuffer(dsc, &desc, &cb, NULL);
        CHECK(hr == DS_OK && cb != NULL, "CreateCaptureBuffer hr=0x%08lx", (unsigned long)hr);
        if (hr == DS_OK && cb) {
            IDirectSoundNotify *notify = NULL;
            void *bad = (void *)0x1;
            XMM_CHECK("CB QI Notify", hr = IDirectSoundCaptureBuffer_QueryInterface(cb, &IID_IDirectSoundNotify, (void **)&notify));
            CHECK(hr == S_OK && notify != NULL, "CB QI Notify hr=0x%08lx", (unsigned long)hr);
            if (notify) {
                IDirectSoundCaptureBuffer *cb2 = NULL;
                XMM_CHECK("Notify TearOff QI CB", hr = IDirectSoundNotify_QueryInterface(notify, &IID_IDirectSoundCaptureBuffer, (void **)&cb2));
                CHECK(hr == S_OK && cb2 == cb, "Notify TearOff QI CB hr=0x%08lx", (unsigned long)hr);
                if (cb2) IDirectSoundCaptureBuffer_Release(cb2);
                XMM_CHECK("Notify TearOff QI bogus", hr = IDirectSoundNotify_QueryInterface(notify, &IID_Bogus_H72, &bad));
                CHECK(hr == E_NOINTERFACE && bad == NULL, "Notify TearOff QI bogus");
                IDirectSoundNotify_Release(notify);
            }

            DWORD need = 0;
            XMM_CHECK("CB GetFormat size", hr = IDirectSoundCaptureBuffer_GetFormat(cb, NULL, 0, &need));
            CHECK(hr == DS_OK && need >= sizeof(WAVEFORMATEX), "CB GetFormat size hr=0x%08lx need=%lu", (unsigned long)hr, (unsigned long)need);
            WAVEFORMATEX got;
            memset(&got, 0, sizeof(got));
            DWORD written = 0;
            XMM_CHECK("CB GetFormat fill", hr = IDirectSoundCaptureBuffer_GetFormat(cb, &got, sizeof(got), &written));
            CHECK(hr == DS_OK && written == sizeof(WAVEFORMATEX) && got.nSamplesPerSec == 44100 && got.nChannels == 2,
                  "CB GetFormat fill hr=0x%08lx written=%lu rate=%lu", (unsigned long)hr, (unsigned long)written, (unsigned long)got.nSamplesPerSec);
            XMM_CHECK("CB GetFormat small", hr = IDirectSoundCaptureBuffer_GetFormat(cb, &got, 4, &written));
            CHECK(hr == DSERR_INVALIDPARAM && written == 0, "CB GetFormat small hr=0x%08lx", (unsigned long)hr);
            IDirectSoundCaptureBuffer_Release(cb);
        }
        IDirectSoundCapture_Release(dsc);

        DSCBUFFERDESC cd;
        memset(&cd, 0, sizeof(cd));
        cd.dwSize = sizeof(cd);
        cd.dwBufferBytes = 44100 * 4 / 10;
        cd.lpwfxFormat = &wfx;

        DSBUFFERDESC rd;
        memset(&rd, 0, sizeof(rd));
        rd.dwSize = sizeof(rd);
        rd.dwFlags = DSBCAPS_GLOBALFOCUS;
        rd.dwBufferBytes = 44100 * 4 / 10;
        rd.lpwfxFormat = &wfx;

        IDirectSoundFullDuplex *fd = NULL;
        IDirectSoundCaptureBuffer8 *fcb = NULL;
        IDirectSoundBuffer8 *frb = NULL;
        hr = pDSFDCreate(NULL, NULL, &cd, &rd, GetDesktopWindow(), DSSCL_NORMAL, &fd, &fcb, &frb, NULL);
        CHECK(hr == DS_OK && fd != NULL && fcb != NULL && frb != NULL,
              "DirectSoundFullDuplexCreate hr=0x%08lx", (unsigned long)hr);
        if (hr == DS_OK && fd) {
            IUnknown *fd_unk = NULL;
            IDirectSound8 *fd_ds8 = NULL;
            IDirectSoundCapture *fd_dsc = NULL;
            XMM_CHECK("FD QI IUnknown", hr = IDirectSoundFullDuplex_QueryInterface(fd, &IID_IUnknown, (void **)&fd_unk));
            CHECK(hr == S_OK && fd_unk != NULL, "FD QI IUnknown");
            XMM_CHECK("FD QI DS8", hr = IDirectSoundFullDuplex_QueryInterface(fd, &IID_IDirectSound8, (void **)&fd_ds8));
            CHECK(hr == S_OK && fd_ds8 != NULL, "FD QI DS8");
            XMM_CHECK("FD QI DSC", hr = IDirectSoundFullDuplex_QueryInterface(fd, &IID_IDirectSoundCapture, (void **)&fd_dsc));
            CHECK(hr == S_OK && fd_dsc != NULL, "FD QI DSC");
            if (fd_dsc) {
                IUnknown *dsc_u = NULL;
                IDirectSound8 *dsc_ds8 = NULL;
                XMM_CHECK("Agg DSC QI IUnknown", hr = IDirectSoundCapture_QueryInterface(fd_dsc, &IID_IUnknown, (void **)&dsc_u));
                CHECK(hr == S_OK && dsc_u == fd_unk, "Agg DSC IUnknown == FD IUnknown");
                if (dsc_u) IUnknown_Release(dsc_u);
                XMM_CHECK("Agg DSC QI DS8 (duplex_qi)", hr = IDirectSoundCapture_QueryInterface(fd_dsc, &IID_IDirectSound8, (void **)&dsc_ds8));
                CHECK(hr == S_OK && dsc_ds8 == fd_ds8, "Agg DSC QI DS8 via duplex_qi");
                if (dsc_ds8) IDirectSound8_Release(dsc_ds8);
                IDirectSoundCapture_Release(fd_dsc);
            }
            if (fd_ds8) {
                IDirectSoundCapture *ds8_dsc = NULL;
                XMM_CHECK("Agg DS8 QI DSC (duplex_qi)", hr = IDirectSound8_QueryInterface(fd_ds8, &IID_IDirectSoundCapture, (void **)&ds8_dsc));
                CHECK(hr == S_OK && ds8_dsc != NULL, "Agg DS8 QI DSC via duplex_qi");
                if (ds8_dsc) IDirectSoundCapture_Release(ds8_dsc);
                IDirectSound8_Release(fd_ds8);
            }
            if (fd_unk) IUnknown_Release(fd_unk);
            if (fcb) IDirectSoundCaptureBuffer8_Release(fcb);
            if (frb) IDirectSoundBuffer8_Release(frb);
            IDirectSoundFullDuplex_Release(fd);
        }
    }
    FreeLibrary(hds);
}

/* =========================================================================
 * 2. H72-PRF-07: winrt_net QI (HostNameFactory / HostNameObj / Part<IStringable>)
 * ========================================================================= */
typedef void *HSTRING_;
static const GUID IID_IInspectable_   = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C, 0x5A, 0xD7, 0xAA, 0x65, 0x10, 0x1E, 0x90 } };
static const GUID IID_IHostNameFactory_ = { 0x458C23ED, 0x712F, 0x4576, { 0xAD, 0xF1, 0xC2, 0x0B, 0x2C, 0x64, 0x35, 0x58 } };
static const GUID IID_IHostName_      = { 0xBF8ECAAD, 0xED96, 0x49A7, { 0x90, 0x84, 0xD4, 0x16, 0xCA, 0xE8, 0x8D, 0xCB } };
static const GUID IID_IStringable_    = { 0x96369F54, 0x8EB6, 0x48F0, { 0xAB, 0xCE, 0xC1, 0xB2, 0x11, 0xE6, 0x27, 0xC3 } };
static const GUID IID_INetInfoStatics_ = { 0x5074F851, 0x950D, 0x4165, { 0x9C, 0x15, 0x36, 0x56, 0x19, 0x48, 0x1E, 0xEA } };

typedef struct IHostNameFactory_t IHostNameFactory_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IHostNameFactory_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IHostNameFactory_t *);
    ULONG   (WINAPI *Release)(IHostNameFactory_t *);
    HRESULT (WINAPI *GetIids)(IHostNameFactory_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IHostNameFactory_t *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IHostNameFactory_t *, int *);
    HRESULT (WINAPI *CreateHostName)(IHostNameFactory_t *, HSTRING_, IUnknown **);
} IHostNameFactoryVtbl_t;
struct IHostNameFactory_t { const IHostNameFactoryVtbl_t *lpVtbl; };

static void test_winrt_net_qi(void)
{
    HMODULE hc = LoadLibraryA("combase.dll");
    CHECK(hc != NULL, "LoadLibraryA(combase.dll)");
    if (!hc) return;

    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, HSTRING_ *);
    typedef HRESULT (WINAPI *wds_t)(HSTRING_);
    typedef HRESULT (WINAPI *ro_af_t)(HSTRING_, REFIID, void **);
    typedef BOOL    (WINAPI *ro_orig_t)(HRESULT, HSTRING_);
    wcs_t pWCS = (wcs_t)(void *)GetProcAddress(hc, "WindowsCreateString");
    wds_t pWDS = (wds_t)(void *)GetProcAddress(hc, "WindowsDeleteString");
    ro_af_t pRoAF = (ro_af_t)(void *)GetProcAddress(hc, "RoGetActivationFactory");
    ro_orig_t pRoOrig = (ro_orig_t)(void *)GetProcAddress(hc, "RoOriginateError");
    CHECK(pWCS && pWDS && pRoAF, "combase WinRT exports resolved");
    if (!pWCS || !pWDS || !pRoAF) { FreeLibrary(hc); return; }

    HSTRING_ cls = NULL, host = NULL;
    CHECK(pWCS(L"Windows.Networking.HostName", 27, &cls) == S_OK && cls != NULL, "HSTRING HostName class");
    CHECK(pWCS(L"localhost", 9, &host) == S_OK && host != NULL, "HSTRING localhost");

    IHostNameFactory_t *fac = NULL;
    HRESULT hr = pRoAF(cls, &IID_IHostNameFactory_, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "RoGetActivationFactory(HostName) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && fac) {
        IUnknown *u = NULL;
        void *bad = (void *)0x1;
        XMM_CHECK("HostNameFactory QI IInspectable", hr = fac->lpVtbl->QueryInterface(fac, &IID_IInspectable_, (void **)&u));
        CHECK(hr == S_OK && u != NULL, "HostNameFactory QI IInspectable");
        if (u) IUnknown_Release(u);
        XMM_CHECK("HostNameFactory QI bogus", hr = fac->lpVtbl->QueryInterface(fac, &IID_Bogus_H72, &bad));
        CHECK(hr == E_NOINTERFACE && bad == NULL, "HostNameFactory QI bogus");
        XMM_CHECK("HostNameFactory QI NULL", hr = fac->lpVtbl->QueryInterface(fac, &IID_IUnknown, NULL));
        CHECK(hr == E_POINTER, "HostNameFactory QI NULL");

        IUnknown *hn = NULL;
        hr = fac->lpVtbl->CreateHostName(fac, host, &hn);
        CHECK(hr == S_OK && hn != NULL, "CreateHostName(localhost) hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK && hn) {
            IUnknown *str_if = NULL;
            IUnknown *hn2 = NULL;
            XMM_CHECK("HostNameObj QI IStringable", hr = IUnknown_QueryInterface(hn, &IID_IStringable_, (void **)&str_if));
            CHECK(hr == S_OK && str_if != NULL, "HostNameObj QI IStringable hr=0x%08lx", (unsigned long)hr);
            if (str_if) {
                /* Exercises Part<IStringable, HostNameObj>::QueryInterface (TT_NOSP) */
                XMM_CHECK("Part<IStringable> QI IHostName", hr = IUnknown_QueryInterface(str_if, &IID_IHostName_, (void **)&hn2));
                CHECK(hr == S_OK && hn2 != NULL, "Part<IStringable> QI IHostName hr=0x%08lx", (unsigned long)hr);
                if (hn2) IUnknown_Release(hn2);
                XMM_CHECK("Part<IStringable> QI bogus", hr = IUnknown_QueryInterface(str_if, &IID_Bogus_H72, &bad));
                CHECK(hr == E_NOINTERFACE && bad == NULL, "Part<IStringable> QI bogus");
                XMM_CHECK("Part<IStringable> QI NULL", hr = IUnknown_QueryInterface(str_if, &IID_IUnknown, NULL));
                CHECK(hr == E_POINTER, "Part<IStringable> QI NULL");
                IUnknown_Release(str_if);
            }
            IUnknown_Release(hn);
        }
        fac->lpVtbl->Release(fac);
    }
    pWDS(host);
    pWDS(cls);

    /* NetworkInformation factory QI */
    HSTRING_ ncls = NULL;
    CHECK(pWCS(L"Windows.Networking.Connectivity.NetworkInformation", 50, &ncls) == S_OK && ncls != NULL, "HSTRING NetInfo");
    if (ncls) {
        IUnknown *nf = NULL;
        hr = pRoAF(ncls, &IID_INetInfoStatics_, (void **)&nf);
        CHECK(hr == S_OK && nf != NULL, "RoGetActivationFactory(NetworkInformation) hr=0x%08lx", (unsigned long)hr);
        if (nf) {
            IUnknown *insp = NULL;
            XMM_CHECK("NetInfoFactory QI IInspectable", hr = IUnknown_QueryInterface(nf, &IID_IInspectable_, (void **)&insp));
            CHECK(hr == S_OK && insp != NULL, "NetInfoFactory QI IInspectable");
            if (insp) IUnknown_Release(insp);
            IUnknown_Release(nf);
        }
        pWDS(ncls);
    }

    /* H72-PRF-03: winrt.cpp RestrictedError & RestrictedTearOff AddRef/Release */
    if (pRoOrig) {
        HSTRING_ emsg = NULL;
        pWCS(L"h72 test error", 14, &emsg);
        CHECK(pRoOrig(E_FAIL, emsg) != FALSE, "RoOriginateError");
        if (emsg) pWDS(emsg);
        IErrorInfo *ei = NULL;
        hr = GetErrorInfo(0, &ei);
        CHECK(hr == S_OK && ei != NULL, "GetErrorInfo hr=0x%08lx", (unsigned long)hr);
        if (ei) {
            static const GUID IID_IRestrictedErrorInfo_ = { 0x82BA7092, 0x4C88, 0x427D, { 0xA7, 0xBC, 0x16, 0xDD, 0x93, 0xFE, 0xB6, 0x7E } };
            IUnknown *rei = NULL;
            CHECK(IErrorInfo_QueryInterface(ei, &IID_IRestrictedErrorInfo_, (void **)&rei) == S_OK && rei != NULL,
                  "RestrictedError QI IRestrictedErrorInfo");
            ULONG r1 = 0, r2 = 0;
            XMM_CHECK("RestrictedError AddRef", r1 = IErrorInfo_AddRef(ei));
            XMM_CHECK("RestrictedError Release", r2 = IErrorInfo_Release(ei));
            CHECK(r1 >= 3 && r2 == r1 - 1, "RestrictedError refcount r1=%lu r2=%lu", (unsigned long)r1, (unsigned long)r2);
            if (rei) {
                XMM_CHECK("RestrictedTearOff AddRef", r1 = IUnknown_AddRef(rei));
                XMM_CHECK("RestrictedTearOff Release", r2 = IUnknown_Release(rei));
                CHECK(r1 >= 3 && r2 == r1 - 1, "RestrictedTearOff refcount r1=%lu r2=%lu", (unsigned long)r1, (unsigned long)r2);
                IUnknown_Release(rei);
            }
            IErrorInfo_Release(ei);
        }
    }
    FreeLibrary(hc);
}

/* =========================================================================
 * 3. H72-PRF-08: mfformat (FP16Array, stride, framerate, DXVA colorinfo)
 * ========================================================================= */
typedef struct {
    DWORD dwSize;
    struct {
        DWORD dwWidth, dwHeight;
        struct { DWORD Numerator, Denominator; } PixelAspectRatio;
        DWORD SourceChromaSubsampling;
        DWORD InterlaceMode;
        DWORD TransferFunction;
        DWORD ColorPrimaries;
        DWORD TransferMatrix;
        DWORD SourceLighting;
        struct { DWORD Numerator, Denominator; } FramesPerSecond;
        DWORD NominalRange;
        struct { LONG x, y, cx, cy; } GeometricAperture;
        struct { LONG x, y, cx, cy; } MinimumDisplayAperture;
        struct { LONG x, y, cx, cy; } PanScanAperture;
        UINT64 VideoFlags;
    } videoInfo;
    GUID guidFormat;
    BYTE rest[64];
} MFVIDEOFORMAT_MINI_;

static void test_mfformat(void)
{
    HMODULE hm = LoadLibraryA("mfplat.dll");
    CHECK(hm != NULL, "LoadLibraryA(mfplat.dll)");
    if (!hm) return;

    typedef HRESULT (WINAPI *to_fp16_t)(WORD *, const float *, DWORD);
    typedef HRESULT (WINAPI *from_fp16_t)(float *, const WORD *, DWORD);
    typedef HRESULT (WINAPI *stride_t)(DWORD, DWORD, LONG *);
    typedef HRESULT (WINAPI *fr2avg_t)(UINT, UINT, UINT64 *);
    typedef HRESULT (WINAPI *avg2fr_t)(UINT64, UINT *, UINT *);
    typedef HRESULT (WINAPI *c2dxva_t)(DWORD *, const MFVIDEOFORMAT_MINI_ *);
    typedef HRESULT (WINAPI *dxva2c_t)(MFVIDEOFORMAT_MINI_ *, DWORD);

    to_fp16_t pTo = (to_fp16_t)(void *)GetProcAddress(hm, "MFConvertToFP16Array");
    from_fp16_t pFrom = (from_fp16_t)(void *)GetProcAddress(hm, "MFConvertFromFP16Array");
    stride_t pStride = (stride_t)(void *)GetProcAddress(hm, "MFGetStrideForBitmapInfoHeader");
    fr2avg_t pFr2Avg = (fr2avg_t)(void *)GetProcAddress(hm, "MFFrameRateToAverageTimePerFrame");
    avg2fr_t pAvg2Fr = (avg2fr_t)(void *)GetProcAddress(hm, "MFAverageTimePerFrameToFrameRate");
    c2dxva_t pC2D = (c2dxva_t)(void *)GetProcAddress(hm, "MFConvertColorInfoToDXVA");
    dxva2c_t pD2C = (dxva2c_t)(void *)GetProcAddress(hm, "MFConvertColorInfoFromDXVA");
    CHECK(pTo && pFrom && pStride && pFr2Avg && pAvg2Fr && pC2D && pD2C, "mfformat exports resolved");
    if (!pTo || !pFrom || !pStride || !pFr2Avg || !pAvg2Fr || !pC2D || !pD2C) { FreeLibrary(hm); return; }

    /* FP16 round-trip across >256 elements (tests chunk loop) + special values + NULL/RO */
    enum { N = 300 };
    float src[N], back[N];
    WORD fp16[N];
    for (int i = 0; i < N; i++) src[i] = (float)(i - 150) * 0.25f;
    src[0] = 0.0f;
    src[1] = -0.0f;
    src[2] = 1.0f;
    src[3] = -2.5f;
    src[4] = 65504.0f;
    src[5] = 0.00006103515625f; /* 2^-14 smallest normal */

    HRESULT hr;
    XMM_CHECK("MFConvertToFP16Array", hr = pTo(fp16, src, N));
    CHECK(hr == S_OK, "MFConvertToFP16Array hr=0x%08lx", (unsigned long)hr);
    XMM_CHECK("MFConvertFromFP16Array", hr = pFrom(back, fp16, N));
    CHECK(hr == S_OK, "MFConvertFromFP16Array hr=0x%08lx", (unsigned long)hr);
    for (int i = 0; i < N; i++) {
        CHECK(back[i] == src[i], "FP16 round-trip mismatch at %d: got=%f exp=%f", i, back[i], src[i]);
    }
    CHECK(pTo(NULL, src, 4) == E_POINTER && pFrom(back, NULL, 4) == E_POINTER, "FP16 NULL -> E_POINTER");
    CHECK(pTo(fp16, src, 0) == S_OK && pFrom(back, fp16, 0) == S_OK, "FP16 count=0 -> S_OK");
    if (g_ro_page) {
        CHECK(pTo((WORD *)g_ro_page, src, 4) == E_POINTER, "MFConvertToFP16Array RO -> E_POINTER");
        CHECK(pFrom((float *)g_ro_page, fp16, 4) == E_POINTER, "MFConvertFromFP16Array RO -> E_POINTER");
    }

    /* Stride / FrameRate / DXVA ColorInfo */
    LONG st = 0;
    XMM_CHECK("MFGetStrideForBitmapInfoHeader", hr = pStride(0x3231564Eu /* NV12 */, 1920, &st));
    CHECK(hr == S_OK && st == 1920, "MFGetStrideForBitmapInfoHeader hr=0x%08lx st=%ld", (unsigned long)hr, (long)st);
    CHECK(pStride(0x3231564Eu, 1920, NULL) == E_POINTER, "MFGetStride NULL -> E_POINTER");

    UINT64 avg = 0;
    UINT num = 0, den = 0;
    XMM_CHECK("MFFrameRateToAverageTimePerFrame", hr = pFr2Avg(60, 1, &avg));
    CHECK(hr == S_OK && avg == 166667ULL, "MFFrameRateToAverageTimePerFrame avg=%llu", (unsigned long long)avg);
    XMM_CHECK("MFAverageTimePerFrameToFrameRate", hr = pAvg2Fr(avg, &num, &den));
    CHECK(hr == S_OK && num == 60 && den == 1, "MFAverageTimePerFrameToFrameRate %u/%u", num, den);

    MFVIDEOFORMAT_MINI_ vf;
    memset(&vf, 0, sizeof(vf));
    vf.videoInfo.InterlaceMode = 2;
    vf.videoInfo.SourceChromaSubsampling = 5;
    vf.videoInfo.NominalRange = 2;
    vf.videoInfo.TransferMatrix = 1;
    vf.videoInfo.SourceLighting = 3;
    vf.videoInfo.ColorPrimaries = 2;
    vf.videoInfo.TransferFunction = 5;
    DWORD dxva = 0;
    XMM_CHECK("MFConvertColorInfoToDXVA", hr = pC2D(&dxva, &vf));
    CHECK(hr == S_OK && dxva != 0, "MFConvertColorInfoToDXVA dxva=0x%08lx", (unsigned long)dxva);
    MFVIDEOFORMAT_MINI_ vf2;
    memset(&vf2, 0, sizeof(vf2));
    XMM_CHECK("MFConvertColorInfoFromDXVA", hr = pD2C(&vf2, dxva));
    CHECK(hr == S_OK &&
          vf2.videoInfo.SourceChromaSubsampling == 5 &&
          vf2.videoInfo.NominalRange == 2 &&
          vf2.videoInfo.TransferMatrix == 1 &&
          vf2.videoInfo.SourceLighting == 3 &&
          vf2.videoInfo.ColorPrimaries == 2 &&
          vf2.videoInfo.TransferFunction == 5,
          "MFConvertColorInfoFromDXVA round-trip");
    FreeLibrary(hm);
}

/* =========================================================================
 * 4. H72-PRF-08: d3d10 D3D10StateBlockMask*
 * ========================================================================= */
static void test_d3d10_state_block_mask(void)
{
    HMODULE hm = LoadLibraryA("d3d10.dll");
    CHECK(hm != NULL, "LoadLibraryA(d3d10.dll)");
    if (!hm) return;

    typedef HRESULT (WINAPI *combine_t)(D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *, D3D10_STATE_BLOCK_MASK *);
    typedef HRESULT (WINAPI *all_t)(D3D10_STATE_BLOCK_MASK *);
    typedef HRESULT (WINAPI *cap_t)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT, UINT);
    typedef BOOL    (WINAPI *get_t)(D3D10_STATE_BLOCK_MASK *, D3D10_DEVICE_STATE_TYPES, UINT);

    combine_t pDiff = (combine_t)(void *)GetProcAddress(hm, "D3D10StateBlockMaskDifference");
    combine_t pIsect = (combine_t)(void *)GetProcAddress(hm, "D3D10StateBlockMaskIntersect");
    combine_t pUnion = (combine_t)(void *)GetProcAddress(hm, "D3D10StateBlockMaskUnion");
    all_t pDisAll = (all_t)(void *)GetProcAddress(hm, "D3D10StateBlockMaskDisableAll");
    all_t pEnAll = (all_t)(void *)GetProcAddress(hm, "D3D10StateBlockMaskEnableAll");
    cap_t pDis = (cap_t)(void *)GetProcAddress(hm, "D3D10StateBlockMaskDisableCapture");
    cap_t pEn = (cap_t)(void *)GetProcAddress(hm, "D3D10StateBlockMaskEnableCapture");
    get_t pGet = (get_t)(void *)GetProcAddress(hm, "D3D10StateBlockMaskGetSetting");
    CHECK(pDiff && pIsect && pUnion && pDisAll && pEnAll && pDis && pEn && pGet, "d3d10 mask exports");
    if (!pDiff || !pIsect || !pUnion || !pDisAll || !pEnAll || !pDis || !pEn || !pGet) { FreeLibrary(hm); return; }

    D3D10_STATE_BLOCK_MASK a, b, r;
    HRESULT hr;
    XMM_CHECK("DisableAll a", hr = pDisAll(&a)); CHECK(hr == S_OK, "DisableAll a");
    XMM_CHECK("DisableAll b", hr = pDisAll(&b)); CHECK(hr == S_OK, "DisableAll b");
    XMM_CHECK("EnableCapture a", hr = pEn(&a, D3D10_DST_VS_SHADER_RESOURCES, 4, 8)); CHECK(hr == S_OK, "EnableCapture a");
    XMM_CHECK("EnableCapture b", hr = pEn(&b, D3D10_DST_VS_SHADER_RESOURCES, 8, 8)); CHECK(hr == S_OK, "EnableCapture b");

    XMM_CHECK("Union", hr = pUnion(&a, &b, &r)); CHECK(hr == S_OK, "Union");
    CHECK(pGet(&r, D3D10_DST_VS_SHADER_RESOURCES, 4) != 0 && pGet(&r, D3D10_DST_VS_SHADER_RESOURCES, 15) != 0 &&
          pGet(&r, D3D10_DST_VS_SHADER_RESOURCES, 3) == 0 && pGet(&r, D3D10_DST_VS_SHADER_RESOURCES, 16) == 0, "Union bits");

    XMM_CHECK("Intersect", hr = pIsect(&a, &b, &r)); CHECK(hr == S_OK, "Intersect");
    CHECK(pGet(&r, D3D10_DST_VS_SHADER_RESOURCES, 7) == 0 && pGet(&r, D3D10_DST_VS_SHADER_RESOURCES, 8) != 0 &&
          pGet(&r, D3D10_DST_VS_SHADER_RESOURCES, 11) != 0 && pGet(&r, D3D10_DST_VS_SHADER_RESOURCES, 12) == 0, "Intersect bits");

    XMM_CHECK("Difference", hr = pDiff(&a, &b, &r)); CHECK(hr == S_OK, "Difference");
    CHECK(pGet(&r, D3D10_DST_VS_SHADER_RESOURCES, 4) != 0 && pGet(&r, D3D10_DST_VS_SHADER_RESOURCES, 8) == 0 &&
          pGet(&r, D3D10_DST_VS_SHADER_RESOURCES, 12) != 0, "Difference bits");

    XMM_CHECK("DisableCapture a", hr = pDis(&a, D3D10_DST_VS_SHADER_RESOURCES, 6, 4)); CHECK(hr == S_OK, "DisableCapture a");
    CHECK(pGet(&a, D3D10_DST_VS_SHADER_RESOURCES, 5) != 0 && pGet(&a, D3D10_DST_VS_SHADER_RESOURCES, 6) == 0 &&
          pGet(&a, D3D10_DST_VS_SHADER_RESOURCES, 10) != 0, "DisableCapture bits");

    CHECK(pUnion(NULL, &b, &r) == E_INVALIDARG && pDiff(&a, NULL, &r) == E_INVALIDARG && pIsect(&a, &b, NULL) == E_INVALIDARG,
          "StateBlockMask NULL -> E_INVALIDARG");
    CHECK(pEn(&a, D3D10_DST_VS_SHADER_RESOURCES, 128, 1) == E_INVALIDARG, "EnableCapture out-of-range");
    FreeLibrary(hm);
}

/* =========================================================================
 * 5. H72-PRF-08: marshal GetMarshalSizeMax (StdMarshal + FTM)
 * ========================================================================= */
typedef struct DummyUnk {
    const IUnknownVtbl *lpVtbl;
    volatile LONG refs;
} DummyUnk;
static HRESULT WINAPI du_qi(IUnknown *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; s->lpVtbl->AddRef(s); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI du_addref(IUnknown *s) { return (ULONG)InterlockedIncrement(&((DummyUnk *)s)->refs); }
static ULONG WINAPI du_release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DummyUnk *)s)->refs); }
static const IUnknownVtbl g_du_vtbl = { du_qi, du_addref, du_release };

static void test_marshal_size_max(void)
{
    DummyUnk du = { &g_du_vtbl, 1 };
    IMarshal *sm = NULL;
    HRESULT hr = CoGetStandardMarshal(&IID_IUnknown, (IUnknown *)&du, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &sm);
    CHECK(hr == S_OK && sm != NULL, "CoGetStandardMarshal hr=0x%08lx", (unsigned long)hr);
    if (sm) {
        DWORD sz_in = 0, sz_loc = 0;
        XMM_CHECK("StdMarshal GetMarshalSizeMax INPROC",
                  hr = IMarshal_GetMarshalSizeMax(sm, &IID_IUnknown, &du, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &sz_in));
        CHECK(hr == S_OK && sz_in == 216u, "StdMarshal INPROC sz=%lu hr=0x%08lx", (unsigned long)sz_in, (unsigned long)hr);
        XMM_CHECK("StdMarshal GetMarshalSizeMax LOCAL",
                  hr = IMarshal_GetMarshalSizeMax(sm, &IID_IUnknown, &du, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL, &sz_loc));
        CHECK(hr == S_OK && sz_loc > 0, "StdMarshal LOCAL sz=%lu", (unsigned long)sz_loc);
        XMM_CHECK("StdMarshal GetMarshalSizeMax NULL",
                  hr = IMarshal_GetMarshalSizeMax(sm, &IID_IUnknown, &du, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, NULL));
        CHECK(hr == E_POINTER, "StdMarshal NULL -> E_POINTER");
        IMarshal_Release(sm);
    }

    IUnknown *ftm_u = NULL;
    hr = CoCreateFreeThreadedMarshaler(NULL, &ftm_u);
    CHECK(hr == S_OK && ftm_u != NULL, "CoCreateFreeThreadedMarshaler hr=0x%08lx", (unsigned long)hr);
    if (ftm_u) {
        IMarshal *fm = NULL;
        hr = IUnknown_QueryInterface(ftm_u, &IID_IMarshal, (void **)&fm);
        CHECK(hr == S_OK && fm != NULL, "FTM QI IMarshal hr=0x%08lx", (unsigned long)hr);
        if (fm) {
            DWORD sz_in = 0, sz_loc = 0;
            XMM_CHECK("FTM GetMarshalSizeMax INPROC",
                      hr = IMarshal_GetMarshalSizeMax(fm, &IID_IUnknown, &du, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &sz_in));
            CHECK(hr == S_OK && sz_in > 0 && sz_in <= 64, "FTM INPROC sz=%lu", (unsigned long)sz_in);
            XMM_CHECK("FTM GetMarshalSizeMax LOCAL",
                      hr = IMarshal_GetMarshalSizeMax(fm, &IID_IUnknown, &du, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL, &sz_loc));
            CHECK(hr == S_OK && sz_loc > 0, "FTM LOCAL sz=%lu", (unsigned long)sz_loc);
            XMM_CHECK("FTM GetMarshalSizeMax NULL",
                      hr = IMarshal_GetMarshalSizeMax(fm, &IID_IUnknown, &du, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, NULL));
            CHECK(hr == E_POINTER, "FTM NULL -> E_POINTER");
            IMarshal_Release(fm);
        }
        IUnknown_Release(ftm_u);
    }
}

/* =========================================================================
 * 6. H72-PRF-03: ole32_propset PropSetStg AddRef / Release / QueryInterface
 * ========================================================================= */
static void test_ole32_propset(void)
{
    ILockBytes *lb = NULL;
    HRESULT hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    CHECK(hr == S_OK && lb != NULL, "CreateILockBytesOnHGlobal hr=0x%08lx", (unsigned long)hr);
    if (!lb) return;

    IStorage *stg = NULL;
    hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfileOnILockBytes hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        IPropertySetStorage *pss = NULL;
        hr = IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss);
        CHECK(hr == S_OK && pss != NULL, "Storage QI IPropertySetStorage hr=0x%08lx", (unsigned long)hr);
        if (pss) {
            ULONG r1 = 0, r2 = 0;
            for (int i = 0; i < 32; i++) {
                XMM_CHECK("PropSetStg AddRef", r1 = IPropertySetStorage_AddRef(pss));
                XMM_CHECK("PropSetStg Release", r2 = IPropertySetStorage_Release(pss));
                CHECK(r1 >= 3 && r2 == r1 - 1, "PropSetStg refcount r1=%lu r2=%lu", (unsigned long)r1, (unsigned long)r2);
            }
            IPropertySetStorage *pss2 = NULL;
            IStorage *stg2 = NULL;
            void *bad = (void *)0x1;
            XMM_CHECK("PropSetStg QI IPropertySetStorage",
                      hr = IPropertySetStorage_QueryInterface(pss, &IID_IPropertySetStorage, (void **)&pss2));
            CHECK(hr == S_OK && pss2 == pss, "PropSetStg QI self");
            if (pss2) IPropertySetStorage_Release(pss2);
            XMM_CHECK("PropSetStg QI IStorage",
                      hr = IPropertySetStorage_QueryInterface(pss, &IID_IStorage, (void **)&stg2));
            CHECK(hr == S_OK && stg2 == stg, "PropSetStg QI IStorage");
            if (stg2) IStorage_Release(stg2);
            XMM_CHECK("PropSetStg QI bogus",
                      hr = IPropertySetStorage_QueryInterface(pss, &IID_Bogus_H72, &bad));
            CHECK(hr == E_NOINTERFACE && bad == NULL, "PropSetStg QI bogus");
            XMM_CHECK("PropSetStg QI NULL",
                      hr = IPropertySetStorage_QueryInterface(pss, &IID_IPropertySetStorage, NULL));
            CHECK(hr == E_POINTER, "PropSetStg QI NULL");
            IPropertySetStorage_Release(pss);
        }
        IStorage_Release(stg);
    }
    ILockBytes_Release(lb);
}

/* =========================================================================
 * 7. P3 bonus: webservices WsResetMessage inline atomic drain fast path
 * ========================================================================= */
static void test_webservices_reset_msg(void)
{
    HMODULE hws = LoadLibraryA("webservices.dll");
    CHECK(hws != NULL, "LoadLibraryA(webservices.dll)");
    if (!hws) return;

    typedef HRESULT (WINAPI *ws_create_t)(ULONG, ULONG, const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *ws_reset_t)(void *, void *);
    typedef void    (WINAPI *ws_free_t)(void *);

    ws_create_t pCreate = (ws_create_t)(void *)GetProcAddress(hws, "WsCreateMessage");
    ws_reset_t pReset = (ws_reset_t)(void *)GetProcAddress(hws, "WsResetMessage");
    ws_free_t pFree = (ws_free_t)(void *)GetProcAddress(hws, "WsFreeMessage");
    CHECK(pCreate && pReset && pFree, "webservices exports resolved");
    if (!pCreate || !pReset || !pFree) { FreeLibrary(hws); return; }

    void *msg = NULL;
    HRESULT hr = pCreate(1 /* SOAP_1_2 */, 2 /* ADDR_1_0 */, NULL, 0, &msg, NULL);
    CHECK(hr == S_OK && msg != NULL, "WsCreateMessage hr=0x%08lx", (unsigned long)hr);
    if (msg) {
        for (int i = 0; i < 32; i++) {
            XMM_CHECK("WsResetMessage", hr = pReset(msg, NULL));
            CHECK(hr == S_OK, "WsResetMessage iter %d hr=0x%08lx", i, (unsigned long)hr);
        }
        CHECK(pReset(NULL, NULL) != S_OK, "WsResetMessage(NULL) fails");
        pFree(msg);
    }
    FreeLibrary(hws);
}

/* =========================================================================
 * 8. H72-PRF-09: winmm_wave & CoreMessaging cached builtin lookup paths
 * ========================================================================= */
typedef struct { DWORD dwSize, threadType, apartmentType; } DQ_OPTIONS_;
typedef struct IDqCtrl_t IDqCtrl_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDqCtrl_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDqCtrl_t *);
    ULONG   (WINAPI *Release)(IDqCtrl_t *);
    HRESULT (WINAPI *GetIids)(IDqCtrl_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDqCtrl_t *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IDqCtrl_t *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(IDqCtrl_t *, IUnknown **);
    HRESULT (WINAPI *ShutdownQueueAsync)(IDqCtrl_t *, IUnknown **);
} IDqCtrlVtbl_t;
struct IDqCtrl_t { const IDqCtrlVtbl_t *lpVtbl; };

static void test_winmm_and_coremessaging(void)
{
    /* winmm_wave: PlaySoundW(NULL) + waveOutOpen(invalid CALLBACK_WINDOW) + waveOutOpen/Close */
    HMODULE hwm = LoadLibraryA("winmm.dll");
    CHECK(hwm != NULL, "LoadLibraryA(winmm.dll)");
    if (hwm) {
        typedef BOOL (WINAPI *ps_t)(LPCWSTR, HMODULE, DWORD);
        typedef MMRESULT (WINAPI *wo_open_t)(LPHWAVEOUT, UINT, LPCWAVEFORMATEX, DWORD_PTR, DWORD_PTR, DWORD);
        typedef MMRESULT (WINAPI *wo_close_t)(HWAVEOUT);
        ps_t pPlaySoundW = (ps_t)(void *)GetProcAddress(hwm, "PlaySoundW");
        wo_open_t pWOOpen = (wo_open_t)(void *)GetProcAddress(hwm, "waveOutOpen");
        wo_close_t pWOClose = (wo_close_t)(void *)GetProcAddress(hwm, "waveOutClose");
        CHECK(pPlaySoundW && pWOOpen && pWOClose, "winmm exports resolved");
        if (pPlaySoundW && pWOOpen && pWOClose) {
            CHECK(pPlaySoundW(NULL, NULL, 0) != FALSE, "PlaySoundW(NULL)");
            WAVEFORMATEX wfx;
            memset(&wfx, 0, sizeof(wfx));
            wfx.wFormatTag = WAVE_FORMAT_PCM;
            wfx.nChannels = 2;
            wfx.nSamplesPerSec = 44100;
            wfx.wBitsPerSample = 16;
            wfx.nBlockAlign = 4;
            wfx.nAvgBytesPerSec = 44100 * 4;
            HWAVEOUT hwo = NULL;
            /* Exercises cached IsWindow lookup */
            MMRESULT mr = pWOOpen(&hwo, WAVE_MAPPER, &wfx, (DWORD_PTR)0x123456, 0, CALLBACK_WINDOW);
            CHECK(mr == MMSYSERR_INVALPARAM, "waveOutOpen invalid HWND mr=%u", (unsigned)mr);
            /* Exercises cached CreateEventW, CoInitializeEx, CoUninitialize, CloseHandle */
            mr = pWOOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
            CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen CALLBACK_NULL mr=%u", (unsigned)mr);
            if (mr == MMSYSERR_NOERROR && hwo) {
                CHECK(pWOClose(hwo) == MMSYSERR_NOERROR, "waveOutClose");
            }
        }
        FreeLibrary(hwm);
    }

    /* CoreMessaging: CreateDispatcherQueueController + get_DispatcherQueue + ShutdownQueueAsync */
    HMODULE hcm = LoadLibraryA("CoreMessaging.dll");
    CHECK(hcm != NULL, "LoadLibraryA(CoreMessaging.dll)");
    if (hcm) {
        typedef HRESULT (WINAPI *cdqc_t)(DQ_OPTIONS_, IDqCtrl_t **);
        cdqc_t pCreateDQ = (cdqc_t)(void *)GetProcAddress(hcm, "CreateDispatcherQueueController");
        CHECK(pCreateDQ != NULL, "GetProcAddress(CreateDispatcherQueueController)");
        if (pCreateDQ) {
            DQ_OPTIONS_ opts = { sizeof(opts), 1 /* DEDICATED */, 2 /* COM_STA */ };
            IDqCtrl_t *ctrl = NULL;
            HRESULT hr = pCreateDQ(opts, &ctrl);
            CHECK(SUCCEEDED(hr) && ctrl != NULL, "CreateDispatcherQueueController hr=0x%08lx", (unsigned long)hr);
            if (ctrl) {
                IUnknown *dq = NULL;
                hr = ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq);
                CHECK(SUCCEEDED(hr) && dq != NULL, "get_DispatcherQueue hr=0x%08lx", (unsigned long)hr);
                if (dq) IUnknown_Release(dq);
                IUnknown *op = NULL;
                hr = ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &op);
                CHECK(SUCCEEDED(hr), "ShutdownQueueAsync hr=0x%08lx", (unsigned long)hr);
                if (op) IUnknown_Release(op);
                ctrl->lpVtbl->Release(ctrl);
            }
        }
        FreeLibrary(hcm);
    }
}

/* =========================================================================
 * 9. P3 bonus: fingerprint.cpp concurrent CAS caches (zero __cxa_guard_acquire)
 * ========================================================================= */
static DWORD WINAPI fp_worker(void *arg)
{
    HANDLE start = (HANDLE)arg;
    WaitForSingleObject(start, 5000);
    for (int i = 0; i < 8; i++) {
        WCHAR comp[64];
        DWORD n = 64;
        CHECK(GetComputerNameW(comp, &n) && n > 0, "GetComputerNameW");
        DWORD dns_n = 64;
        CHECK(GetComputerNameExW(ComputerNameDnsHostname, comp, &dns_n) && dns_n > 0, "GetComputerNameExW(DnsHostname)");
        DWORD serial = 0;
        CHECK(GetVolumeInformationW(L"C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0), "GetVolumeInformationW(C:\\)");
    }
    return 0;
}

static void test_fingerprint_cas_concurrent(void)
{
    HANDLE start = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th[4] = { 0 };
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, fp_worker, start, 0, NULL);
    SetEvent(start);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);
    CloseHandle(start);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);

    test_dsound_capture_duplex();
    test_winrt_net_qi();
    test_mfformat();
    test_d3d10_state_block_mask();
    test_marshal_size_max();
    test_ole32_propset();
    test_webservices_reset_msg();
    test_winmm_and_coremessaging();
    test_fingerprint_cas_concurrent();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H72_P2_PERF2_1440 FAILED (%ld fails / %ld checks)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H72_P2_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
