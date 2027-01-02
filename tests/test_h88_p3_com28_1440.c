/* Regression test for Bug Hunt 88 P3 COM28 (H84-AV-12 Part 28 + H87-PRF-06):
 * Fault-safe COM/export out-parameter clears & publishes, multi-out non-clobber,
 * zero COM/BSTR/SAFEARRAY/WinBio allocation leaks, guest input reads,
 * happy-path round-trips, and x64 XMM6-15 preservation across:
 *   1. src/dsound.cpp
 *   2. src/directml.cpp
 *   3. src/msxml_http.cpp
 *   4. src/winbio.cpp
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <initguid.h>
#include <mmreg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
    } \
} while (0)

#ifdef __x86_64__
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
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
static __thread xmm128_t g_xs[10];
#define XMM_BEGIN() load_xmm_canary(g_xs)
#define XMM_CHECK(tag) CHECK(check_xmm_canary(g_xs), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_BEGIN() ((void)0)
#define XMM_CHECK(tag) ((void)(tag))
#endif

static uint8_t *g_ro_page;
static uint8_t *g_na_page;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro_page, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

/* =========================================================================
 * 1. DirectSound (src/dsound.cpp)
 * ========================================================================= */

#define DS_OK_                  ((HRESULT)0)
#define DSERR_INVALIDPARAM_     ((HRESULT)0x80070057)
#define DSERR_OBJECTNOTFOUND_   ((HRESULT)0x88781161)

#define DSBCAPS_CTRLFX_         0x00000200u
#define DSBCAPS_CTRLFREQUENCY_  0x00000020u
#define DSBCAPS_CTRLPAN_        0x00000040u
#define DSBCAPS_CTRLVOLUME_     0x00000080u
#define DSBCAPS_GLOBALFOCUS_    0x00008000u

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwBufferBytes;
    DWORD dwUnlockTransferRate;
    DWORD dwPlayCpuOverhead;
} DSBCAPS_t;

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwBufferBytes;
    DWORD dwReserved;
    WAVEFORMATEX *lpwfxFormat;
    GUID guid3DAlgorithm;
} DSBUFFERDESC_t;

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    GUID guidDSFXClass;
    DWORD_PTR dwReserved1;
    DWORD_PTR dwReserved2;
} DSEFFECTDESC_t;

typedef struct IDs8 IDs8;
typedef struct IDs8Vtbl {
    HRESULT (WINAPI *QueryInterface)(IDs8 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDs8 *);
    ULONG   (WINAPI *Release)(IDs8 *);
    HRESULT (WINAPI *CreateSoundBuffer)(IDs8 *, const DSBUFFERDESC_t *, void **, IUnknown *);
    HRESULT (WINAPI *GetCaps)(IDs8 *, void *);
    HRESULT (WINAPI *DuplicateSoundBuffer)(IDs8 *, void *, void **);
    HRESULT (WINAPI *SetCooperativeLevel)(IDs8 *, HWND, DWORD);
} IDs8Vtbl;
struct IDs8 { IDs8Vtbl *lpVtbl; };

typedef struct IDsb8 IDsb8;
typedef struct IDsb8Vtbl {
    HRESULT (WINAPI *QueryInterface)(IDsb8 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDsb8 *);
    ULONG   (WINAPI *Release)(IDsb8 *);
    HRESULT (WINAPI *GetCaps)(IDsb8 *, DSBCAPS_t *);
    HRESULT (WINAPI *GetCurrentPosition)(IDsb8 *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetFormat)(IDsb8 *, WAVEFORMATEX *, DWORD, DWORD *);
    HRESULT (WINAPI *GetVolume)(IDsb8 *, LONG *);
    HRESULT (WINAPI *GetPan)(IDsb8 *, LONG *);
    HRESULT (WINAPI *GetFrequency)(IDsb8 *, DWORD *);
    HRESULT (WINAPI *GetStatus)(IDsb8 *, DWORD *);
    HRESULT (WINAPI *Initialize)(IDsb8 *, void *, const DSBUFFERDESC_t *);
    HRESULT (WINAPI *Lock)(IDsb8 *, DWORD, DWORD, void **, DWORD *, void **, DWORD *, DWORD);
    HRESULT (WINAPI *Play)(IDsb8 *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *SetCurrentPosition)(IDsb8 *, DWORD);
    HRESULT (WINAPI *SetFormat)(IDsb8 *, const WAVEFORMATEX *);
    HRESULT (WINAPI *SetVolume)(IDsb8 *, LONG);
    HRESULT (WINAPI *SetPan)(IDsb8 *, LONG);
    HRESULT (WINAPI *SetFrequency)(IDsb8 *, DWORD);
    HRESULT (WINAPI *Stop)(IDsb8 *);
    HRESULT (WINAPI *Unlock)(IDsb8 *, void *, DWORD, void *, DWORD);
    HRESULT (WINAPI *Restore)(IDsb8 *);
    HRESULT (WINAPI *SetFX)(IDsb8 *, DWORD, DSEFFECTDESC_t *, DWORD *);
    HRESULT (WINAPI *AcquireResources)(IDsb8 *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *GetObjectInPath)(IDsb8 *, REFGUID, DWORD, REFIID, void **);
} IDsb8Vtbl;
struct IDsb8 { IDsb8Vtbl *lpVtbl; };

DEFINE_GUID(T_IID_IDirectSoundBuffer8, 0x6825a449, 0x7524, 0x4d82, 0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e);
DEFINE_GUID(T_GUID_All_Objects,        0xaa114de5, 0xc262, 0x4169, 0xa1, 0xc8, 0x23, 0xd6, 0x98, 0xcc, 0x73, 0xb5);
DEFINE_GUID(T_GUID_DSFX_ECHO,          0xef3e932c, 0xd40b, 0x4f51, 0x8c, 0xcf, 0x3f, 0x98, 0xf1, 0xb2, 0x9d, 0x5d);
DEFINE_GUID(T_CLSID_DSBufCfg,          0xb2f586d4, 0x5558, 0x49d1, 0xa0, 0x7b, 0x32, 0x49, 0xdb, 0xbb, 0x33, 0xc2);
DEFINE_GUID(T_IID_IPersistStream,      0x00000109, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(T_IID_FakeUnknown,         0xdeadbeef, 0x1234, 0x5678, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44);

static void test_dsound(void)
{
    HMODULE mod = LoadLibraryA("dsound.dll");
    CHECK(mod != NULL, "LoadLibraryA(dsound.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_DirectSoundCreate8)(const GUID *, IDs8 **, IUnknown *);
    pfn_DirectSoundCreate8 fnCreate8 = (pfn_DirectSoundCreate8)(void *)GetProcAddress(mod, "DirectSoundCreate8");
    CHECK(fnCreate8 != NULL, "GetProcAddress(DirectSoundCreate8)");
    if (!fnCreate8) return;

    IDs8 *ds = NULL;
    HRESULT hr = fnCreate8(NULL, &ds, NULL);
    CHECK(hr == DS_OK_ && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (hr != DS_OK_ || !ds) return;

    hr = ds->lpVtbl->SetCooperativeLevel(ds, GetDesktopWindow(), 2 /* DSSCL_PRIORITY */);
    CHECK(hr == DS_OK_, "SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);

    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 48000;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 48000 * 4;

    DSBUFFERDESC_t bd;
    memset(&bd, 0, sizeof(bd));
    bd.dwSize = sizeof(bd);
    bd.dwFlags = DSBCAPS_CTRLVOLUME_ | DSBCAPS_CTRLPAN_ | DSBCAPS_CTRLFREQUENCY_ | DSBCAPS_CTRLFX_ | DSBCAPS_GLOBALFOCUS_;
    bd.dwBufferBytes = 32768;
    bd.lpwfxFormat = &wfx;

    IUnknown *buf_unk = NULL;
    hr = ds->lpVtbl->CreateSoundBuffer(ds, &bd, (void **)&buf_unk, NULL);
    CHECK(hr == DS_OK_ && buf_unk != NULL, "CreateSoundBuffer hr=0x%08lx", (unsigned long)hr);
    if (hr == DS_OK_ && buf_unk) {
        IDsb8 *b = NULL;
        hr = IUnknown_QueryInterface(buf_unk, &T_IID_IDirectSoundBuffer8, (void **)&b);
        CHECK(hr == S_OK && b != NULL, "QI IDirectSoundBuffer8 hr=0x%08lx", (unsigned long)hr);
        IUnknown_Release(buf_unk);

        if (b) {
            ULONG r0 = com_refcount((IUnknown *)b);

            /* GetCaps bad ptrs + happy path */
            XMM_BEGIN();
            CHECK(b->lpVtbl->GetCaps(b, NULL) == DSERR_INVALIDPARAM_, "GetCaps NULL");
            CHECK(b->lpVtbl->GetCaps(b, (DSBCAPS_t *)g_na_page) == DSERR_INVALIDPARAM_, "GetCaps NA");
            /* g_ro_page filled with 0xAA -> dwSize=0xAAAAAAAA >= sizeof(DSBCAPS), write must fail */
            CHECK(b->lpVtbl->GetCaps(b, (DSBCAPS_t *)g_ro_page) == DSERR_INVALIDPARAM_, "GetCaps RO");
            DSBCAPS_t caps;
            memset(&caps, 0, sizeof(caps));
            caps.dwSize = sizeof(caps);
            CHECK(b->lpVtbl->GetCaps(b, &caps) == DS_OK_, "GetCaps valid");
            CHECK(caps.dwBufferBytes == 32768, "GetCaps dwBufferBytes=%lu", (unsigned long)caps.dwBufferBytes);
            XMM_CHECK("dsound GetCaps");

            /* GetCurrentPosition bad ptrs + multi-out non-clobber + happy path */
            XMM_BEGIN();
            CHECK(b->lpVtbl->GetCurrentPosition(b, (DWORD *)g_ro_page, NULL) == DSERR_INVALIDPARAM_, "GetCurPos play=RO");
            CHECK(b->lpVtbl->GetCurrentPosition(b, NULL, (DWORD *)g_na_page) == DSERR_INVALIDPARAM_, "GetCurPos write=NA");
            DWORD play = 0x13572468u, write = 0x24681357u;
            CHECK(b->lpVtbl->GetCurrentPosition(b, &play, (DWORD *)g_ro_page) == DSERR_INVALIDPARAM_, "GetCurPos partial RO");
            CHECK(play == 0x13572468u, "GetCurPos clobbered play on bad write: 0x%08lx", (unsigned long)play);
            CHECK(b->lpVtbl->GetCurrentPosition(b, (DWORD *)g_na_page, &write) == DSERR_INVALIDPARAM_, "GetCurPos partial NA");
            CHECK(write == 0x24681357u, "GetCurPos clobbered write on bad play: 0x%08lx", (unsigned long)write);
            CHECK(b->lpVtbl->GetCurrentPosition(b, &play, &write) == DS_OK_, "GetCurPos valid");
            CHECK(play == 0 && write == 0, "GetCurPos stopped should be 0/0");
            XMM_CHECK("dsound GetCurrentPosition");

            /* GetVolume / GetPan / GetFrequency / GetStatus bad ptrs + happy path */
            XMM_BEGIN();
            CHECK(b->lpVtbl->GetVolume(b, NULL) == DSERR_INVALIDPARAM_, "GetVolume NULL");
            CHECK(b->lpVtbl->GetVolume(b, (LONG *)g_ro_page) == DSERR_INVALIDPARAM_, "GetVolume RO");
            CHECK(b->lpVtbl->GetVolume(b, (LONG *)g_na_page) == DSERR_INVALIDPARAM_, "GetVolume NA");
            CHECK(b->lpVtbl->SetVolume(b, -500) == DS_OK_, "SetVolume");
            LONG vol = 0;
            CHECK(b->lpVtbl->GetVolume(b, &vol) == DS_OK_ && vol == -500, "GetVolume valid=%ld", (long)vol);

            CHECK(b->lpVtbl->GetPan(b, NULL) == DSERR_INVALIDPARAM_, "GetPan NULL");
            CHECK(b->lpVtbl->GetPan(b, (LONG *)g_ro_page) == DSERR_INVALIDPARAM_, "GetPan RO");
            CHECK(b->lpVtbl->GetPan(b, (LONG *)g_na_page) == DSERR_INVALIDPARAM_, "GetPan NA");
            CHECK(b->lpVtbl->SetPan(b, 250) == DS_OK_, "SetPan");
            LONG pan = 0;
            CHECK(b->lpVtbl->GetPan(b, &pan) == DS_OK_ && pan == 250, "GetPan valid=%ld", (long)pan);

            CHECK(b->lpVtbl->GetFrequency(b, NULL) == DSERR_INVALIDPARAM_, "GetFreq NULL");
            CHECK(b->lpVtbl->GetFrequency(b, (DWORD *)g_ro_page) == DSERR_INVALIDPARAM_, "GetFreq RO");
            CHECK(b->lpVtbl->GetFrequency(b, (DWORD *)g_na_page) == DSERR_INVALIDPARAM_, "GetFreq NA");
            DWORD freq = 0;
            CHECK(b->lpVtbl->GetFrequency(b, &freq) == DS_OK_ && freq == 48000, "GetFreq valid=%lu", (unsigned long)freq);

            CHECK(b->lpVtbl->GetStatus(b, NULL) == DSERR_INVALIDPARAM_, "GetStatus NULL");
            CHECK(b->lpVtbl->GetStatus(b, (DWORD *)g_ro_page) == DSERR_INVALIDPARAM_, "GetStatus RO");
            CHECK(b->lpVtbl->GetStatus(b, (DWORD *)g_na_page) == DSERR_INVALIDPARAM_, "GetStatus NA");
            DWORD st = 0xDEADBEEFu;
            CHECK(b->lpVtbl->GetStatus(b, &st) == DS_OK_ && st == 0, "GetStatus valid=0x%lx", (unsigned long)st);
            XMM_CHECK("dsound GetVolume/Pan/Freq/Status");

            /* Lock bad ptrs, partial non-clobber, zero stuck-lock leak, happy path */
            XMM_BEGIN();
            void *p1 = (void *)(uintptr_t)0xCAFEBABEu, *p2 = (void *)(uintptr_t)0xFEEDFACEu;
            DWORD n1 = 0x11111111u, n2 = 0x22222222u;
            CHECK(b->lpVtbl->Lock(b, 0, 1024, (void **)g_ro_page, NULL, NULL, NULL, 0) == DSERR_INVALIDPARAM_, "Lock p1=RO n1=NULL");
            CHECK(b->lpVtbl->Lock(b, 0, 1024, &p1, (DWORD *)g_ro_page, NULL, NULL, 0) == DSERR_INVALIDPARAM_, "Lock n1=RO");
            CHECK(p1 == (void *)(uintptr_t)0xCAFEBABEu, "Lock clobbered p1 on bad n1");
            CHECK(b->lpVtbl->Lock(b, 0, 1024, &p1, &n1, (void **)g_na_page, &n2, 0) == DSERR_INVALIDPARAM_, "Lock p2=NA");
            CHECK(p1 == (void *)(uintptr_t)0xCAFEBABEu && n1 == 0x11111111u && n2 == 0x22222222u, "Lock clobbered outs on bad p2");
            CHECK(b->lpVtbl->Lock(b, 0, 1024, &p1, &n1, &p2, (DWORD *)g_ro_page, 0) == DSERR_INVALIDPARAM_, "Lock n2=RO");
            CHECK(p1 == (void *)(uintptr_t)0xCAFEBABEu && n1 == 0x11111111u && p2 == (void *)(uintptr_t)0xFEEDFACEu, "Lock clobbered outs on bad n2");
            /* Now verify buffer is NOT stuck locked by succeeding on full-buffer lock + unlock */
            CHECK(b->lpVtbl->Lock(b, 0, 32768, &p1, &n1, &p2, &n2, 0) == DS_OK_, "Lock valid after bad calls");
            CHECK(p1 != NULL && n1 == 32768 && p2 == NULL && n2 == 0, "Lock valid outputs");
            CHECK(b->lpVtbl->Unlock(b, p1, n1, p2, n2) == DS_OK_, "Unlock valid");
            XMM_CHECK("dsound Lock/Unlock");

            /* GetObjectInPath bad ptrs + FX round-trip */
            XMM_BEGIN();
            void *obj = (void *)(uintptr_t)0x12345678u;
            CHECK(b->lpVtbl->GetObjectInPath(b, &T_GUID_All_Objects, 0, &IID_IUnknown, NULL) == DSERR_INVALIDPARAM_, "GetObjInPath NULL");
            CHECK(b->lpVtbl->GetObjectInPath(b, &T_GUID_All_Objects, 0, &IID_IUnknown, (void **)g_ro_page) == DSERR_INVALIDPARAM_, "GetObjInPath RO");
            CHECK(b->lpVtbl->GetObjectInPath(b, (const GUID *)g_na_page, 0, &IID_IUnknown, &obj) == DSERR_INVALIDPARAM_, "GetObjInPath bad obj guid");
            CHECK(obj == NULL, "GetObjInPath cleared out on bad guid");
            obj = (void *)(uintptr_t)0x12345678u;
            CHECK(b->lpVtbl->GetObjectInPath(b, &T_GUID_All_Objects, 0, &IID_IUnknown, &obj) == DSERR_OBJECTNOTFOUND_, "GetObjInPath empty");
            CHECK(obj == NULL, "GetObjInPath cleared out on OBJECTNOTFOUND");

            DSEFFECTDESC_t fxd;
            memset(&fxd, 0, sizeof(fxd));
            fxd.dwSize = sizeof(fxd);
            fxd.guidDSFXClass = T_GUID_DSFX_ECHO;
            DWORD fxres = 0;
            hr = b->lpVtbl->SetFX(b, 1, &fxd, &fxres);
            CHECK(hr == DS_OK_, "SetFX echo hr=0x%08lx", (unsigned long)hr);
            if (hr == DS_OK_) {
                CHECK(b->lpVtbl->GetObjectInPath(b, &T_GUID_DSFX_ECHO, 0, &IID_IUnknown, (void **)g_ro_page) == DSERR_INVALIDPARAM_, "GetObjInPath echo RO");
                IUnknown *fxu = NULL;
                CHECK(b->lpVtbl->GetObjectInPath(b, &T_GUID_DSFX_ECHO, 0, &IID_IUnknown, (void **)&fxu) == DS_OK_ && fxu != NULL, "GetObjInPath echo valid");
                if (fxu) IUnknown_Release(fxu);
                CHECK(b->lpVtbl->SetFX(b, 0, NULL, NULL) == DS_OK_, "SetFX clear");
            }
            XMM_CHECK("dsound GetObjectInPath");

            CHECK(com_refcount((IUnknown *)b) == r0, "dsound Buffer refcount leak: got=%lu exp=%lu", (unsigned long)com_refcount((IUnknown *)b), (unsigned long)r0);
            b->lpVtbl->Release(b);
        }
    }

    /* DirectSoundBufferConfig factory bad-ptr + round-trip */
    {
        void *out = (void *)(uintptr_t)0xABCDEF01u;
        IClassFactory *cf = NULL;
        hr = CoGetClassObject(&T_CLSID_DSBufCfg, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
        CHECK(hr == S_OK && cf != NULL, "BufCfg CoGetClassObject hr=0x%08lx", (unsigned long)hr);
        if (cf) {
            CHECK(IClassFactory_CreateInstance(cf, NULL, &T_IID_IPersistStream, (void **)g_ro_page) == E_POINTER, "BufCfg RO ppv");
            CHECK(IClassFactory_CreateInstance(cf, NULL, (const IID *)g_na_page, &out) == E_POINTER, "BufCfg NA iid");
            CHECK(out == NULL, "BufCfg cleared out on NA iid");
            IClassFactory_Release(cf);
        }
        IUnknown *cfg = NULL;
        hr = CoCreateInstance(&T_CLSID_DSBufCfg, NULL, CLSCTX_INPROC_SERVER, &T_IID_IPersistStream, (void **)&cfg);
        CHECK(hr == S_OK && cfg != NULL, "BufCfg valid hr=0x%08lx", (unsigned long)hr);
        if (cfg) {
            CHECK(IUnknown_QueryInterface(cfg, &T_IID_FakeUnknown, &out) == E_NOINTERFACE && out == NULL, "BufCfg QI unknown");
            IUnknown_Release(cfg);
        }
    }

    ds->lpVtbl->Release(ds);
    check_ro_untouched("dsound");
}

/* =========================================================================
 * 2. DirectML (src/directml.cpp)
 * ========================================================================= */

DEFINE_GUID(T_IID_ID3D12Device,    0x189819f1, 0x1db6, 0x4b57, 0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7);
DEFINE_GUID(T_IID_IDMLObject,      0xc8263aac, 0x9e0c, 0x4a2d, 0x9b, 0x8e, 0x00, 0x75, 0x21, 0xa3, 0x31, 0x7c);
DEFINE_GUID(T_IID_IDMLDevice,      0x6dbd6437, 0x96fd, 0x423f, 0xa9, 0x8c, 0xae, 0x5e, 0x7c, 0x2a, 0x57, 0x3f);
DEFINE_GUID(T_IID_IDMLDevice1,     0xa0884f9a, 0xd2be, 0x4355, 0xaa, 0x5d, 0x59, 0x01, 0x28, 0x1a, 0xd1, 0xd2);
DEFINE_GUID(T_IID_IDMLDebugDevice, 0x7d6f3ac9, 0x394a, 0x4ac3, 0x92, 0xa7, 0x39, 0x0c, 0xc5, 0x7a, 0x82, 0x17);
DEFINE_GUID(T_IID_IDMLBindingTable,0x29c687dc, 0xde74, 0x4e3b, 0xab, 0x00, 0x11, 0x68, 0xf2, 0xfc, 0x3c, 0xfc);
DEFINE_GUID(T_IID_IDMLCmdRecorder, 0xe6857a76, 0x2e3e, 0x4fdd, 0xbf, 0xf4, 0x5d, 0x2b, 0xa1, 0x0f, 0xb4, 0x53);
DEFINE_GUID(T_IID_IDMLOpInit,      0x427c1113, 0x435c, 0x469c, 0x86, 0x76, 0x4d, 0x5d, 0xd0, 0x72, 0xf8, 0x13);

typedef struct MockUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int accept_d3d12;
} MockUnk;

static HRESULT WINAPI mock_qi(IUnknown *self, REFIID riid, void **ppv)
{
    MockUnk *m = (MockUnk *)self;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown) || (m->accept_d3d12 && IsEqualGUID(riid, &T_IID_ID3D12Device))) {
        InterlockedIncrement(&m->refs);
        *ppv = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((MockUnk *)self)->refs); }
static ULONG WINAPI mock_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((MockUnk *)self)->refs); }
static const IUnknownVtbl g_mock_vtbl = { mock_qi, mock_addref, mock_release };

typedef struct IDmlDev1 IDmlDev1;
typedef struct IDmlDev1Vtbl {
    HRESULT (WINAPI *QueryInterface)(IDmlDev1 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDmlDev1 *);
    ULONG   (WINAPI *Release)(IDmlDev1 *);
    HRESULT (WINAPI *GetPrivateData)(IDmlDev1 *, REFGUID, UINT *, void *);
    HRESULT (WINAPI *SetPrivateData)(IDmlDev1 *, REFGUID, UINT, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(IDmlDev1 *, REFGUID, const IUnknown *);
    HRESULT (WINAPI *SetName)(IDmlDev1 *, const WCHAR *);
    HRESULT (WINAPI *CheckFeatureSupport)(IDmlDev1 *, UINT, UINT, const void *, UINT, void *);
    HRESULT (WINAPI *CreateOperator)(IDmlDev1 *, const void *, REFIID, void **);
    HRESULT (WINAPI *CompileOperator)(IDmlDev1 *, void *, UINT, REFIID, void **);
    HRESULT (WINAPI *CreateOperatorInitializer)(IDmlDev1 *, UINT, void *const *, REFIID, void **);
    HRESULT (WINAPI *CreateCommandRecorder)(IDmlDev1 *, REFIID, void **);
    HRESULT (WINAPI *CreateBindingTable)(IDmlDev1 *, const void *, REFIID, void **);
    HRESULT (WINAPI *Evict)(IDmlDev1 *, UINT, void *const *);
    HRESULT (WINAPI *MakeResident)(IDmlDev1 *, UINT, void *const *);
    HRESULT (WINAPI *GetDeviceRemovedReason)(IDmlDev1 *);
    HRESULT (WINAPI *GetParentDevice)(IDmlDev1 *, REFIID, void **);
    HRESULT (WINAPI *CompileGraph)(IDmlDev1 *, const void *, UINT, REFIID, void **);
} IDmlDev1Vtbl;
struct IDmlDev1 { IDmlDev1Vtbl *lpVtbl; };

typedef struct IDmlOpInit IDmlOpInit;
typedef struct { UINT RequiredDescriptorCount; UINT64 TempSize; UINT64 PersSize; } DML_BINDING_PROPERTIES_t;
typedef struct IDmlOpInitVtbl {
    HRESULT (WINAPI *QueryInterface)(IDmlOpInit *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDmlOpInit *);
    ULONG   (WINAPI *Release)(IDmlOpInit *);
    HRESULT (WINAPI *GetPrivateData)(IDmlOpInit *, REFGUID, UINT *, void *);
    HRESULT (WINAPI *SetPrivateData)(IDmlOpInit *, REFGUID, UINT, const void *);
    HRESULT (WINAPI *SetPrivateDataInterface)(IDmlOpInit *, REFGUID, const IUnknown *);
    HRESULT (WINAPI *SetName)(IDmlOpInit *, const WCHAR *);
    HRESULT (WINAPI *GetDevice)(IDmlOpInit *, REFIID, void **);
    DML_BINDING_PROPERTIES_t *(WINAPI *GetBindingProperties)(IDmlOpInit *, DML_BINDING_PROPERTIES_t *);
    HRESULT (WINAPI *Reset)(IDmlOpInit *, UINT, void *const *);
} IDmlOpInitVtbl;
struct IDmlOpInit { IDmlOpInitVtbl *lpVtbl; };

static void test_directml(void)
{
    HMODULE mod = LoadLibraryA("DirectML.dll");
    CHECK(mod != NULL, "LoadLibraryA(DirectML.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_DMLCreateDevice1)(IUnknown *, UINT, UINT, REFIID, void **);
    typedef HRESULT (WINAPI *pfn_DMLCreateDeviceFromQueue)(IUnknown *, UINT, REFIID, void **);
    pfn_DMLCreateDevice1 fnCreate1 = (pfn_DMLCreateDevice1)(void *)GetProcAddress(mod, "DMLCreateDevice1");
    pfn_DMLCreateDeviceFromQueue fnCreateQ = (pfn_DMLCreateDeviceFromQueue)(void *)GetProcAddress(mod, "DMLCreateDeviceFromD3D12CommandQueue");
    CHECK(fnCreate1 != NULL && fnCreateQ != NULL, "DirectML GetProcAddress");
    if (!fnCreate1 || !fnCreateQ) return;

    MockUnk d3d = { &g_mock_vtbl, 1, 1 };
    MockUnk pdata_obj = { &g_mock_vtbl, 1, 0 };

    XMM_BEGIN();
    CHECK(fnCreate1((IUnknown *)&d3d, 0, 0x1000, &T_IID_IDMLDevice1, NULL) == E_POINTER, "DMLCreateDevice1 NULL ppv");
    CHECK(fnCreate1((IUnknown *)&d3d, 0, 0x1000, &T_IID_IDMLDevice1, (void **)g_ro_page) == E_POINTER, "DMLCreateDevice1 RO ppv");
    CHECK(fnCreate1((IUnknown *)&d3d, 0, 0x1000, (const IID *)g_na_page, (void **)g_na_page) == E_POINTER, "DMLCreateDevice1 NA");
    void *dummy = (void *)(uintptr_t)0x55555555u;
    CHECK(fnCreate1((IUnknown *)&d3d, 0, 0x1000, (const IID *)g_na_page, &dummy) == E_POINTER && dummy == NULL, "DMLCreateDevice1 NA iid");
    CHECK(fnCreateQ((IUnknown *)g_na_page, 0, &T_IID_IDMLDevice1, &dummy) == E_INVALIDARG && dummy == NULL, "DMLCreateFromQueue NA queue");
    CHECK(d3d.refs == 1, "Mock D3D12 refs leaked after bad DMLCreateDevice1: %ld", (long)d3d.refs);

    IDmlDev1 *dev = NULL;
    HRESULT hr = fnCreate1((IUnknown *)&d3d, 1 /* DEBUG */, 0x1000, &T_IID_IDMLDevice1, (void **)&dev);
    CHECK(hr == S_OK && dev != NULL, "DMLCreateDevice1 valid hr=0x%08lx", (unsigned long)hr);
    XMM_CHECK("directml create");
    if (hr != S_OK || !dev) return;

    ULONG dev_r0 = com_refcount((IUnknown *)dev);
    LONG d3d_r0 = d3d.refs;

    /* QI + debug tearoff bad ptrs + zero leak */
    XMM_BEGIN();
    CHECK(dev->lpVtbl->QueryInterface(dev, &T_IID_IDMLDevice, NULL) == E_POINTER, "DmlDev QI NULL");
    CHECK(dev->lpVtbl->QueryInterface(dev, &T_IID_IDMLDevice, (void **)g_ro_page) == E_POINTER, "DmlDev QI RO");
    CHECK(dev->lpVtbl->QueryInterface(dev, &T_IID_IDMLDebugDevice, (void **)g_ro_page) == E_POINTER, "DmlDev QI Debug RO");
    dummy = (void *)(uintptr_t)0x55555555u;
    CHECK(dev->lpVtbl->QueryInterface(dev, &T_IID_FakeUnknown, &dummy) == E_NOINTERFACE && dummy == NULL, "DmlDev QI unknown");
    CHECK(com_refcount((IUnknown *)dev) == dev_r0, "DmlDev refcount after bad QI");

    /* GetParentDevice bad ptrs + happy path + zero mock leak */
    CHECK(dev->lpVtbl->GetParentDevice(dev, &T_IID_ID3D12Device, NULL) == E_POINTER, "GetParentDevice NULL");
    CHECK(dev->lpVtbl->GetParentDevice(dev, &T_IID_ID3D12Device, (void **)g_ro_page) == E_POINTER, "GetParentDevice RO");
    CHECK(dev->lpVtbl->GetParentDevice(dev, (const IID *)g_na_page, &dummy) == E_POINTER && dummy == NULL, "GetParentDevice NA iid");
    CHECK(d3d.refs == d3d_r0, "D3D12 refs after bad GetParentDevice: %ld vs %ld", (long)d3d.refs, (long)d3d_r0);
    IUnknown *par = NULL;
    CHECK(dev->lpVtbl->GetParentDevice(dev, &T_IID_ID3D12Device, (void **)&par) == S_OK && par == (IUnknown *)&d3d, "GetParentDevice valid");
    if (par) IUnknown_Release(par);
    CHECK(d3d.refs == d3d_r0, "D3D12 refs after valid GetParentDevice: %ld vs %ld", (long)d3d.refs, (long)d3d_r0);

    /* PrivateData interface bad ptrs + zero leak + happy path */
    CHECK(dev->lpVtbl->SetPrivateDataInterface(dev, &T_IID_FakeUnknown, (IUnknown *)&pdata_obj) == S_OK, "SetPrivateDataInterface");
    CHECK(pdata_obj.refs == 2, "pdata_obj refs=%ld", (long)pdata_obj.refs);
    UINT sz = sizeof(void *);
    CHECK(dev->lpVtbl->GetPrivateData(dev, &T_IID_FakeUnknown, &sz, g_ro_page) == E_POINTER, "GetPrivateData RO data");
    CHECK(dev->lpVtbl->GetPrivateData(dev, &T_IID_FakeUnknown, (UINT *)g_ro_page, &dummy) == E_POINTER, "GetPrivateData RO sz");
    CHECK(pdata_obj.refs == 2, "pdata_obj ref leaked on bad GetPrivateData: %ld", (long)pdata_obj.refs);
    IUnknown *got_if = NULL;
    sz = sizeof(void *);
    CHECK(dev->lpVtbl->GetPrivateData(dev, &T_IID_FakeUnknown, &sz, &got_if) == S_OK && got_if == (IUnknown *)&pdata_obj, "GetPrivateData valid");
    if (got_if) IUnknown_Release(got_if);
    CHECK(dev->lpVtbl->SetPrivateDataInterface(dev, &T_IID_FakeUnknown, NULL) == S_OK, "Clear PrivateDataInterface");
    CHECK(pdata_obj.refs == 1, "pdata_obj refs after clear: %ld", (long)pdata_obj.refs);

    /* CheckFeatureSupport bad ptrs + happy path */
    UINT q_dt = 1 /* FLOAT32 */;
    BOOL sup = FALSE;
    CHECK(dev->lpVtbl->CheckFeatureSupport(dev, 0, sizeof(q_dt), &q_dt, sizeof(sup), g_ro_page) == E_INVALIDARG, "CheckFeatureSupport RO out");
    CHECK(dev->lpVtbl->CheckFeatureSupport(dev, 0, sizeof(q_dt), g_na_page, sizeof(sup), &sup) == E_INVALIDARG, "CheckFeatureSupport NA query");
    CHECK(dev->lpVtbl->CheckFeatureSupport(dev, 0, sizeof(q_dt), &q_dt, sizeof(sup), &sup) == S_OK && sup == TRUE, "CheckFeatureSupport valid");

    /* CreateOperatorInitializer + GetBindingProperties bad ptrs + happy path */
    CHECK(dev->lpVtbl->CreateOperatorInitializer(dev, 0, NULL, &T_IID_IDMLOpInit, (void **)g_ro_page) == E_POINTER, "CreateOpInit RO ppv");
    IDmlOpInit *init = NULL;
    CHECK(dev->lpVtbl->CreateOperatorInitializer(dev, 0, NULL, &T_IID_IDMLOpInit, (void **)&init) == S_OK && init != NULL, "CreateOpInit valid");
    if (init) {
        CHECK(init->lpVtbl->GetBindingProperties(init, NULL) == NULL, "GetBindingProps NULL");
        CHECK(init->lpVtbl->GetBindingProperties(init, (DML_BINDING_PROPERTIES_t *)g_ro_page) == (DML_BINDING_PROPERTIES_t *)g_ro_page, "GetBindingProps RO");
        DML_BINDING_PROPERTIES_t bp;
        memset(&bp, 0xCC, sizeof(bp));
        CHECK(init->lpVtbl->GetBindingProperties(init, &bp) == &bp && bp.RequiredDescriptorCount == 1, "GetBindingProps valid");
        init->lpVtbl->Release(init);
    }

    /* CreateBindingTable & CreateCommandRecorder bad ptrs + happy path */
    CHECK(dev->lpVtbl->CreateBindingTable(dev, NULL, &T_IID_IDMLBindingTable, (void **)g_ro_page) == E_POINTER, "CreateBT RO ppv");
    CHECK(dev->lpVtbl->CreateCommandRecorder(dev, &T_IID_IDMLCmdRecorder, (void **)g_ro_page) == E_POINTER, "CreateCR RO ppv");
    IUnknown *bt = NULL, *cr = NULL;
    CHECK(dev->lpVtbl->CreateBindingTable(dev, NULL, &T_IID_IDMLBindingTable, (void **)&bt) == S_OK && bt != NULL, "CreateBT valid");
    CHECK(dev->lpVtbl->CreateCommandRecorder(dev, &T_IID_IDMLCmdRecorder, (void **)&cr) == S_OK && cr != NULL, "CreateCR valid");
    if (bt) IUnknown_Release(bt);
    if (cr) IUnknown_Release(cr);
    XMM_CHECK("directml methods");

    CHECK(com_refcount((IUnknown *)dev) == dev_r0, "DmlDev refcount leak: got=%lu exp=%lu", (unsigned long)com_refcount((IUnknown *)dev), (unsigned long)dev_r0);
    dev->lpVtbl->Release(dev);
    CHECK(d3d.refs == 1, "Mock D3D12 refs after DmlDev release: %ld", (long)d3d.refs);
    check_ro_untouched("directml");
}

/* =========================================================================
 * 3. MSXML HTTP (src/msxml_http.cpp)
 * ========================================================================= */

DEFINE_GUID(T_CLSID_XMLHTTP60,       0x88d96a0a, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DEFINE_GUID(T_CLSID_ServerXMLHTTP60, 0x88d96a0b, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DEFINE_GUID(T_IID_IXMLHTTPRequest,   0xed8c108d, 0x4349, 0x11d2, 0x91, 0xa4, 0x00, 0xc0, 0x4f, 0x79, 0x69, 0xe8);
DEFINE_GUID(T_IID_IServerXMLHTTP2,   0x2e01311b, 0xc322, 0x4b0a, 0xbd, 0x77, 0xb9, 0x0c, 0xfd, 0xc8, 0xdc, 0xe7);
DEFINE_GUID(T_IID_IObjectSafety,     0xcb5bdc81, 0x93c1, 0x11cf, 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64);
DEFINE_GUID(T_IID_IObjectWithSite,   0xfc4801a3, 0x2ba9, 0x11cf, 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52);
DEFINE_GUID(T_IID_ISupportErrorInfo, 0xdf0b3d60, 0x548f, 0x101b, 0x8e, 0x65, 0x08, 0x00, 0x2b, 0x2b, 0xd1, 0x19);
DEFINE_GUID(T_IID_IDispatchEx,       0xa6ef9860, 0xc720, 0x11d0, 0x93, 0x37, 0x00, 0xa0, 0xc9, 0x0d, 0xca, 0xa9);

typedef struct ISafety ISafety;
typedef struct ISafetyVtbl {
    HRESULT (WINAPI *QueryInterface)(ISafety *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISafety *);
    ULONG   (WINAPI *Release)(ISafety *);
    HRESULT (WINAPI *GetInterfaceSafetyOptions)(ISafety *, REFIID, DWORD *, DWORD *);
    HRESULT (WINAPI *SetInterfaceSafetyOptions)(ISafety *, REFIID, DWORD, DWORD);
} ISafetyVtbl;
struct ISafety { ISafetyVtbl *lpVtbl; };

typedef struct ISite ISite;
typedef struct ISiteVtbl {
    HRESULT (WINAPI *QueryInterface)(ISite *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISite *);
    ULONG   (WINAPI *Release)(ISite *);
    HRESULT (WINAPI *SetSite)(ISite *, IUnknown *);
    HRESULT (WINAPI *GetSite)(ISite *, REFIID, void **);
} ISiteVtbl;
struct ISite { ISiteVtbl *lpVtbl; };

typedef struct IErrInfo IErrInfo;
typedef struct IErrInfoVtbl {
    HRESULT (WINAPI *QueryInterface)(IErrInfo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IErrInfo *);
    ULONG   (WINAPI *Release)(IErrInfo *);
    HRESULT (WINAPI *InterfaceSupportsErrorInfo)(IErrInfo *, REFIID);
} IErrInfoVtbl;
struct IErrInfo { IErrInfoVtbl *lpVtbl; };

typedef struct IDispEx IDispEx;
typedef struct IDispExVtbl {
    HRESULT (WINAPI *QueryInterface)(IDispEx *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispEx *);
    ULONG   (WINAPI *Release)(IDispEx *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDispEx *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDispEx *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IDispEx *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDispEx *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDispID)(IDispEx *, BSTR, DWORD, DISPID *);
} IDispExVtbl;
struct IDispEx { IDispExVtbl *lpVtbl; };

typedef struct IXhr2 IXhr2;
typedef struct IXhr2Vtbl {
    HRESULT (WINAPI *QueryInterface)(IXhr2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IXhr2 *);
    ULONG   (WINAPI *Release)(IXhr2 *);
    HRESULT (WINAPI *GetTypeInfoCount)(IXhr2 *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IXhr2 *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IXhr2 *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IXhr2 *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *open)(IXhr2 *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
    HRESULT (WINAPI *setRequestHeader)(IXhr2 *, BSTR, BSTR);
    HRESULT (WINAPI *getResponseHeader)(IXhr2 *, BSTR, BSTR *);
    HRESULT (WINAPI *getAllResponseHeaders)(IXhr2 *, BSTR *);
    HRESULT (WINAPI *send)(IXhr2 *, VARIANT);
    HRESULT (WINAPI *abort)(IXhr2 *);
    HRESULT (WINAPI *get_status)(IXhr2 *, LONG *);
    HRESULT (WINAPI *get_statusText)(IXhr2 *, BSTR *);
    HRESULT (WINAPI *get_responseXML)(IXhr2 *, IDispatch **);
    HRESULT (WINAPI *get_responseText)(IXhr2 *, BSTR *);
    HRESULT (WINAPI *get_responseBody)(IXhr2 *, VARIANT *);
    HRESULT (WINAPI *get_responseStream)(IXhr2 *, VARIANT *);
    HRESULT (WINAPI *get_readyState)(IXhr2 *, LONG *);
    HRESULT (WINAPI *put_onreadystatechange)(IXhr2 *, IDispatch *);
    HRESULT (WINAPI *setTimeouts)(IXhr2 *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *waitForResponse)(IXhr2 *, VARIANT, VARIANT_BOOL *);
    HRESULT (WINAPI *getOption)(IXhr2 *, int, VARIANT *);
    HRESULT (WINAPI *setOption)(IXhr2 *, int, VARIANT);
    HRESULT (WINAPI *setProxy)(IXhr2 *, int, VARIANT, VARIANT);
    HRESULT (WINAPI *setProxyCredentials)(IXhr2 *, BSTR, BSTR);
} IXhr2Vtbl;
struct IXhr2 { IXhr2Vtbl *lpVtbl; };

static void test_msxml_http(void)
{
    void *dummy = (void *)(uintptr_t)0x33333333u;
    {
        IClassFactory *cf = NULL;
        HRESULT cfhr = CoGetClassObject(&T_CLSID_XMLHTTP60, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
        CHECK(cfhr == S_OK && cf != NULL, "XMLHTTP60 CoGetClassObject hr=0x%08lx", (unsigned long)cfhr);
        if (cf) {
            CHECK(IClassFactory_CreateInstance(cf, NULL, &T_IID_IXMLHTTPRequest, (void **)g_ro_page) == E_POINTER, "XMLHTTP60 RO ppv");
            CHECK(IClassFactory_CreateInstance(cf, NULL, (const IID *)g_na_page, &dummy) == E_POINTER && dummy == NULL, "XMLHTTP60 NA iid");
            IClassFactory_Release(cf);
        }
    }

    IXhr2 *xhr = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &T_IID_IXMLHTTPRequest, (void **)&xhr);
    CHECK(hr == S_OK && xhr != NULL, "CoCreateInstance XMLHTTP60 hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && xhr) {
        ULONG r0 = com_refcount((IUnknown *)xhr);
        XMM_BEGIN();
        CHECK(xhr->lpVtbl->QueryInterface(xhr, &T_IID_IXMLHTTPRequest, NULL) == E_POINTER, "XHR QI NULL");
        CHECK(xhr->lpVtbl->QueryInterface(xhr, &T_IID_IXMLHTTPRequest, (void **)g_ro_page) == E_POINTER, "XHR QI RO");
        dummy = (void *)(uintptr_t)0x33333333u;
        CHECK(xhr->lpVtbl->QueryInterface(xhr, (const IID *)g_na_page, &dummy) == E_INVALIDARG && dummy == NULL, "XHR QI NA iid");
        dummy = (void *)(uintptr_t)0x33333333u;
        CHECK(xhr->lpVtbl->QueryInterface(xhr, &T_IID_FakeUnknown, &dummy) == E_NOINTERFACE && dummy == NULL, "XHR QI unknown");
        CHECK(com_refcount((IUnknown *)xhr) == r0, "XHR refcount leak after bad QI");

        /* IObjectSafety */
        ISafety *saf = NULL;
        CHECK(xhr->lpVtbl->QueryInterface(xhr, &T_IID_IObjectSafety, (void **)&saf) == S_OK && saf != NULL, "QI IObjectSafety");
        if (saf) {
            DWORD sup = 0x11111111u, en = 0x22222222u;
            CHECK(saf->lpVtbl->GetInterfaceSafetyOptions(saf, &T_IID_IXMLHTTPRequest, NULL, &en) == E_POINTER, "Safety NULL sup");
            CHECK(saf->lpVtbl->GetInterfaceSafetyOptions(saf, &T_IID_IXMLHTTPRequest, &sup, (DWORD *)g_ro_page) == E_POINTER, "Safety RO en");
            CHECK(sup == 0x11111111u, "Safety clobbered sup on bad en");
            CHECK(saf->lpVtbl->GetInterfaceSafetyOptions(saf, (const IID *)g_na_page, &sup, &en) == E_POINTER, "Safety NA riid");
            CHECK(saf->lpVtbl->SetInterfaceSafetyOptions(saf, (const IID *)g_na_page, 1, 1) == E_POINTER, "SetSafety NA riid");
            CHECK(saf->lpVtbl->SetInterfaceSafetyOptions(saf, &T_IID_IXMLHTTPRequest, 1, 1) == S_OK, "SetSafety valid");
            CHECK(saf->lpVtbl->GetInterfaceSafetyOptions(saf, &T_IID_IXMLHTTPRequest, &sup, &en) == S_OK && (en & 1u) == 1u, "GetSafety valid");
            saf->lpVtbl->Release(saf);
        }

        /* IObjectWithSite */
        ISite *site_if = NULL;
        CHECK(xhr->lpVtbl->QueryInterface(xhr, &T_IID_IObjectWithSite, (void **)&site_if) == S_OK && site_if != NULL, "QI IObjectWithSite");
        if (site_if) {
            MockUnk site_obj = { &g_mock_vtbl, 1, 0 };
            CHECK(site_if->lpVtbl->SetSite(site_if, (IUnknown *)&site_obj) == S_OK, "SetSite valid");
            CHECK(site_obj.refs == 2, "SetSite refs=%ld", (long)site_obj.refs);
            CHECK(site_if->lpVtbl->GetSite(site_if, &IID_IUnknown, NULL) == E_POINTER, "GetSite NULL");
            CHECK(site_if->lpVtbl->GetSite(site_if, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "GetSite RO");
            dummy = (void *)(uintptr_t)0x33333333u;
            CHECK(site_if->lpVtbl->GetSite(site_if, (const IID *)g_na_page, &dummy) == E_INVALIDARG && dummy == NULL, "GetSite NA iid");
            CHECK(site_obj.refs == 2, "GetSite bad calls leaked refs: %ld", (long)site_obj.refs);
            IUnknown *gs = NULL;
            CHECK(site_if->lpVtbl->GetSite(site_if, &IID_IUnknown, (void **)&gs) == S_OK && gs == (IUnknown *)&site_obj, "GetSite valid");
            if (gs) IUnknown_Release(gs);
            CHECK(site_if->lpVtbl->SetSite(site_if, NULL) == S_OK, "SetSite NULL");
            CHECK(site_obj.refs == 1, "SetSite NULL refs=%ld", (long)site_obj.refs);
            site_if->lpVtbl->Release(site_if);
        }

        /* ISupportErrorInfo */
        IErrInfo *ei = NULL;
        CHECK(xhr->lpVtbl->QueryInterface(xhr, &T_IID_ISupportErrorInfo, (void **)&ei) == S_OK && ei != NULL, "QI ISupportErrorInfo");
        if (ei) {
            CHECK(ei->lpVtbl->InterfaceSupportsErrorInfo(ei, (const IID *)g_na_page) == S_FALSE, "ErrInfo NA riid");
            CHECK(ei->lpVtbl->InterfaceSupportsErrorInfo(ei, &T_IID_IXMLHTTPRequest) == S_OK, "ErrInfo valid");
            ei->lpVtbl->Release(ei);
        }

        /* IDispatch + getters bad ptrs */
        CHECK(xhr->lpVtbl->GetTypeInfoCount(xhr, (UINT *)g_ro_page) == E_POINTER, "XHR GetTypeInfoCount RO");
        CHECK(xhr->lpVtbl->GetTypeInfo(xhr, 0, 0, (void **)g_ro_page) == E_POINTER, "XHR GetTypeInfo RO");
        CHECK(xhr->lpVtbl->get_status(xhr, NULL) == E_POINTER, "get_status NULL");
        CHECK(xhr->lpVtbl->get_status(xhr, (LONG *)g_ro_page) == E_POINTER, "get_status RO");
        CHECK(xhr->lpVtbl->get_statusText(xhr, (BSTR *)g_ro_page) == E_POINTER, "get_statusText RO");
        CHECK(xhr->lpVtbl->get_readyState(xhr, (LONG *)g_ro_page) == E_POINTER, "get_readyState RO");
        CHECK(xhr->lpVtbl->get_responseXML(xhr, (IDispatch **)g_ro_page) == E_INVALIDARG, "get_responseXML RO");
        CHECK(xhr->lpVtbl->get_responseText(xhr, (BSTR *)g_ro_page) == E_POINTER, "get_responseText RO");
        CHECK(xhr->lpVtbl->get_responseBody(xhr, (VARIANT *)g_ro_page) == E_INVALIDARG, "get_responseBody RO");
        CHECK(xhr->lpVtbl->get_responseStream(xhr, (VARIANT *)g_ro_page) == E_INVALIDARG, "get_responseStream RO");
        LONG rs = -1;
        CHECK(xhr->lpVtbl->get_readyState(xhr, &rs) == S_OK && rs == 0, "get_readyState valid=%ld", (long)rs);
        XMM_CHECK("msxml XMLHTTP60");

        CHECK(com_refcount((IUnknown *)xhr) == r0, "XMLHTTP60 refcount leak");
        xhr->lpVtbl->Release(xhr);
    }

    /* ServerXMLHTTP60: IDispatchEx, getOption, waitForResponse, bad send body */
    IXhr2 *sxhr = NULL;
    hr = CoCreateInstance(&T_CLSID_ServerXMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &T_IID_IServerXMLHTTP2, (void **)&sxhr);
    CHECK(hr == S_OK && sxhr != NULL, "CoCreateInstance ServerXMLHTTP60 hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && sxhr) {
        XMM_BEGIN();
        IDispEx *dex = NULL;
        CHECK(sxhr->lpVtbl->QueryInterface(sxhr, &T_IID_IDispatchEx, (void **)&dex) == S_OK && dex != NULL, "QI IDispatchEx");
        if (dex) {
            CHECK(dex->lpVtbl->GetTypeInfoCount(dex, (UINT *)g_ro_page) == E_POINTER, "DispEx GetTypeInfoCount RO");
            UINT tic = 0;
            CHECK(dex->lpVtbl->GetTypeInfoCount(dex, &tic) == S_OK && tic == 1, "DispEx GetTypeInfoCount valid");
            BSTR b_open = SysAllocString(L"open");
            CHECK(dex->lpVtbl->GetDispID(dex, b_open, 0, (DISPID *)g_ro_page) == E_POINTER, "DispEx GetDispID RO");
            DISPID did = -1;
            CHECK(dex->lpVtbl->GetDispID(dex, b_open, 0, &did) == S_OK && did == 1, "DispEx GetDispID valid=%ld", (long)did);
            SysFreeString(b_open);
            dex->lpVtbl->Release(dex);
        }

        VARIANT vmiss, vfalse;
        VariantInit(&vmiss); vmiss.vt = VT_ERROR; vmiss.scode = DISP_E_PARAMNOTFOUND;
        VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
        BSTR bm = SysAllocString(L"POST"), bu = SysAllocString(L"http://127.0.0.1:1/test");
        CHECK(sxhr->lpVtbl->open(sxhr, bm, bu, vfalse, vmiss, vmiss) == S_OK, "ServerXMLHTTP open");
        SysFreeString(bm); SysFreeString(bu);

        /* Bad send body (unreadable BSTR / unreadable SAFEARRAY) */
        VARIANT vbad;
        VariantInit(&vbad); vbad.vt = VT_BSTR; vbad.bstrVal = (BSTR)g_na_page;
        CHECK(sxhr->lpVtbl->send(sxhr, vbad) == E_INVALIDARG, "send bad BSTR");
        VariantInit(&vbad); vbad.vt = VT_ARRAY | VT_UI1; vbad.parray = (SAFEARRAY *)g_na_page;
        CHECK(sxhr->lpVtbl->send(sxhr, vbad) == E_INVALIDARG, "send bad SAFEARRAY");

        /* getOption bad ptrs + happy path */
        CHECK(sxhr->lpVtbl->getOption(sxhr, -1, NULL) == E_INVALIDARG, "getOption NULL");
        CHECK(sxhr->lpVtbl->getOption(sxhr, -1, (VARIANT *)g_ro_page) == E_INVALIDARG, "getOption RO");
        VARIANT vopt;
        VariantInit(&vopt);
        CHECK(sxhr->lpVtbl->getOption(sxhr, -1, &vopt) == S_OK && vopt.vt == VT_BSTR && vopt.bstrVal != NULL, "getOption URL valid");
        VariantClear(&vopt);
        CHECK(sxhr->lpVtbl->getOption(sxhr, 0, &vopt) == S_OK && vopt.vt == VT_I4 && vopt.lVal == 65001, "getOption CP valid");

        /* waitForResponse bad ptr + happy path */
        CHECK(sxhr->lpVtbl->waitForResponse(sxhr, vmiss, (VARIANT_BOOL *)g_ro_page) == E_POINTER, "waitForResponse RO");
        VARIANT_BOOL ok = VARIANT_TRUE;
        CHECK(sxhr->lpVtbl->waitForResponse(sxhr, vmiss, &ok) == S_OK && ok == VARIANT_FALSE, "waitForResponse not sent");

        CHECK(sxhr->lpVtbl->setTimeouts(sxhr, 1000, 2000, 3000, 4000) == S_OK, "setTimeouts valid");
        XMM_CHECK("msxml ServerXMLHTTP60");
        sxhr->lpVtbl->Release(sxhr);
    }
    check_ro_untouched("msxml_http");
}

/* =========================================================================
 * 4. WinBio (src/winbio.cpp)
 * ========================================================================= */

#define WB_E_HANDLE_            ((HRESULT)0x80070006)
#define WB_E_SENSOR_UNAVAIL_    ((HRESULT)0x80098034)
#define WB_TYPE_FINGERPRINT_    0x00000008u
#define WB_POOL_SYSTEM_         1u
#define WB_PROP_TYPE_SESSION_   1u
#define WB_PROP_ANTI_SPOOF_     6u

typedef struct {
    ULONG Type;
    union {
        ULONG Null;
        ULONG Wildcard;
        GUID  TemplateGuid;
        struct { ULONG Size; BYTE Data[68]; } AccountSid;
    } Value;
} WB_ID_t;

typedef struct { ULONG Action; ULONG Source; } WB_ANTISPOOF_t;

static void test_winbio(void)
{
    HMODULE mod = LoadLibraryA("winbio.dll");
    CHECK(mod != NULL, "LoadLibraryA(winbio.dll)");
    if (!mod) return;

#define WB_LOAD(name, ret, args) typedef ret (WINAPI *pfn_##name) args; pfn_##name fn_##name = (pfn_##name)(void *)GetProcAddress(mod, #name); CHECK(fn_##name != NULL, "GetProcAddress(" #name ")")
    WB_LOAD(WinBioFree, HRESULT, (void *));
    WB_LOAD(WinBioGetEnabledSetting, HRESULT, (BOOLEAN *, ULONG *));
    WB_LOAD(WinBioGetLogonSetting, HRESULT, (BOOLEAN *, ULONG *));
    WB_LOAD(WinBioGetDomainLogonSetting, HRESULT, (BOOLEAN *, ULONG *));
    WB_LOAD(WinBioEnumServiceProviders, HRESULT, (ULONG, void **, SIZE_T *));
    WB_LOAD(WinBioEnumBiometricUnits, HRESULT, (ULONG, void **, SIZE_T *));
    WB_LOAD(WinBioEnumDatabases, HRESULT, (ULONG, void **, SIZE_T *));
    WB_LOAD(WinBioOpenSession, HRESULT, (ULONG, ULONG, ULONG, ULONG *, SIZE_T, GUID *, ULONG *));
    WB_LOAD(WinBioCloseSession, HRESULT, (ULONG));
    WB_LOAD(WinBioGetProperty, HRESULT, (ULONG, ULONG, ULONG, ULONG, WB_ID_t *, BYTE, void **, SIZE_T *));
    WB_LOAD(WinBioSetProperty, HRESULT, (ULONG, ULONG, ULONG, ULONG, WB_ID_t *, BYTE, void *, SIZE_T));
    WB_LOAD(WinBioIdentify, HRESULT, (ULONG, ULONG *, WB_ID_t *, BYTE *, ULONG *));
    WB_LOAD(WinBioIdentifyAndReleaseTicket, HRESULT, (ULONG, ULONG *, WB_ID_t *, BYTE *, ULONG *, uint64_t *));
    WB_LOAD(WinBioVerifyAndReleaseTicket, HRESULT, (ULONG, WB_ID_t *, BYTE, ULONG *, BOOLEAN *, ULONG *, uint64_t *));
    WB_LOAD(WinBioCaptureSample, HRESULT, (ULONG, BYTE, BYTE, ULONG *, void **, SIZE_T *, ULONG *));
    WB_LOAD(WinBioLocateSensor, HRESULT, (ULONG, ULONG *));
    WB_LOAD(WinBioGetCredentialState, HRESULT, (WB_ID_t, ULONG, ULONG *));
    WB_LOAD(WinBioSetCredential, HRESULT, (ULONG, BYTE *, SIZE_T, ULONG));
    WB_LOAD(WinBioRemoveCredential, HRESULT, (WB_ID_t, ULONG));
    WB_LOAD(WinBioNgcOpenAuthorizationSession, HRESULT, (HANDLE *));
    WB_LOAD(WinBioNgcCloseAuthorizationSession, HRESULT, (HANDLE));
    WB_LOAD(WinBioGetLastBioUseTime, HRESULT, (WB_ID_t *, FILETIME *));
    WB_LOAD(WinBioGetPolicyProtectionSupport, HRESULT, (ULONG, BOOLEAN *));
    WB_LOAD(WinBioProtectData, HRESULT, (WB_ID_t *, BYTE *, SIZE_T, BYTE **, SIZE_T *));
    WB_LOAD(WinBioUnprotectData, HRESULT, (BYTE *, SIZE_T, BYTE **, SIZE_T *));
#undef WB_LOAD
    if (!fn_WinBioFree || !fn_WinBioOpenSession || !fn_WinBioGetEnabledSetting) return;

    XMM_BEGIN();
    /* Settings: bad ptrs + multi-out non-clobber + happy path */
    BOOLEAN bv = 0x5Au;
    ULONG src = 0x12345678u;
    CHECK(fn_WinBioGetEnabledSetting(NULL, &src) == E_POINTER && src == 0x12345678u, "GetEnabled NULL val");
    CHECK(fn_WinBioGetEnabledSetting(&bv, (ULONG *)g_ro_page) == E_POINTER && bv == 0x5Au, "GetEnabled RO src non-clobber");
    CHECK(fn_WinBioGetEnabledSetting((BOOLEAN *)g_na_page, &src) == E_POINTER && src == 0x12345678u, "GetEnabled NA val");
    CHECK(fn_WinBioGetEnabledSetting(&bv, &src) == S_OK && bv == TRUE && src == 1u, "GetEnabled valid");
    bv = 0x5Au;
    CHECK(fn_WinBioGetLogonSetting(&bv, (ULONG *)g_ro_page) == E_POINTER && bv == 0x5Au, "GetLogon RO src non-clobber");
    CHECK(fn_WinBioGetLogonSetting(&bv, &src) == S_OK && bv == FALSE, "GetLogon valid");
    bv = 0x5Au;
    CHECK(fn_WinBioGetDomainLogonSetting(&bv, (ULONG *)g_ro_page) == E_POINTER && bv == 0x5Au, "GetDomainLogon RO src");
    CHECK(fn_WinBioGetDomainLogonSetting(&bv, &src) == S_OK && bv == FALSE, "GetDomainLogon valid");

    /* EnumServiceProviders / Units / Databases: multi-out non-clobber + happy path + WinBioFree */
    void *arr = (void *)(uintptr_t)0xCAFEBABEu;
    SIZE_T cnt = 0x7777u;
    CHECK(fn_WinBioEnumServiceProviders(WB_TYPE_FINGERPRINT_, &arr, (SIZE_T *)g_ro_page) == E_POINTER, "EnumBSP RO cnt");
    CHECK(arr == (void *)(uintptr_t)0xCAFEBABEu, "EnumBSP clobbered arr on RO cnt");
    CHECK(fn_WinBioEnumServiceProviders(WB_TYPE_FINGERPRINT_, (void **)g_na_page, &cnt) == E_POINTER && cnt == 0x7777u, "EnumBSP NA arr");
    CHECK(fn_WinBioEnumServiceProviders(WB_TYPE_FINGERPRINT_, &arr, &cnt) == S_OK && arr != NULL && cnt == 1, "EnumBSP valid");
    CHECK(fn_WinBioFree(arr) == S_OK, "WinBioFree BSP");
    arr = (void *)(uintptr_t)0xCAFEBABEu;
    CHECK(fn_WinBioEnumBiometricUnits(WB_TYPE_FINGERPRINT_, &arr, (SIZE_T *)g_ro_page) == E_POINTER && arr == (void *)(uintptr_t)0xCAFEBABEu, "EnumUnits RO cnt");
    CHECK(fn_WinBioEnumDatabases(WB_TYPE_FINGERPRINT_, &arr, (SIZE_T *)g_ro_page) == E_POINTER && arr == (void *)(uintptr_t)0xCAFEBABEu, "EnumDB RO cnt");

    /* OpenSession + GetProperty / SetProperty */
    CHECK(fn_WinBioOpenSession(WB_TYPE_FINGERPRINT_, WB_POOL_SYSTEM_, 0, NULL, 0, NULL, NULL) == E_POINTER, "OpenSession NULL");
    CHECK(fn_WinBioOpenSession(WB_TYPE_FINGERPRINT_, WB_POOL_SYSTEM_, 0, NULL, 0, NULL, (ULONG *)g_ro_page) == E_POINTER, "OpenSession RO");
    ULONG sh = 0;
    CHECK(fn_WinBioOpenSession(WB_TYPE_FINGERPRINT_, WB_POOL_SYSTEM_, 0, NULL, 0, NULL, &sh) == S_OK && sh != 0, "OpenSession valid");

    void *pbuf = (void *)(uintptr_t)0x11223344u;
    SIZE_T psz = 0x5566u;
    CHECK(fn_WinBioGetProperty(sh, WB_PROP_TYPE_SESSION_, WB_PROP_ANTI_SPOOF_, 0, NULL, 0, &pbuf, (SIZE_T *)g_ro_page) == E_POINTER, "GetProp RO sz");
    CHECK(pbuf == (void *)(uintptr_t)0x11223344u, "GetProp clobbered pbuf on RO sz");
    CHECK(fn_WinBioSetProperty(sh, WB_PROP_TYPE_SESSION_, WB_PROP_ANTI_SPOOF_, 0, NULL, 0, g_na_page, sizeof(WB_ANTISPOOF_t)) == E_INVALIDARG, "SetProp NA buf");
    WB_ANTISPOOF_t pol = { 2, 1 };
    CHECK(fn_WinBioSetProperty(sh, WB_PROP_TYPE_SESSION_, WB_PROP_ANTI_SPOOF_, 0, NULL, 0, &pol, sizeof(pol)) == S_OK, "SetProp valid");
    CHECK(fn_WinBioGetProperty(sh, WB_PROP_TYPE_SESSION_, WB_PROP_ANTI_SPOOF_, 0, NULL, 0, &pbuf, &psz) == S_OK && pbuf != NULL && psz == sizeof(WB_ANTISPOOF_t), "GetProp valid");
    if (pbuf) {
        CHECK(((WB_ANTISPOOF_t *)pbuf)->Action == 2, "GetProp round-trip Action=%lu", (unsigned long)((WB_ANTISPOOF_t *)pbuf)->Action);
        CHECK(fn_WinBioFree(pbuf) == S_OK, "WinBioFree prop");
    }

    /* Multi-out non-clobber on IdentifyAndReleaseTicket / VerifyAndReleaseTicket / CaptureSample */
    uint64_t ticket = 0x0123456789ABCDEFULL;
    CHECK(fn_WinBioIdentifyAndReleaseTicket(sh, (ULONG *)g_ro_page, NULL, NULL, NULL, &ticket) == E_POINTER, "IdentifyTicket RO unit");
    CHECK(ticket == 0x0123456789ABCDEFULL, "IdentifyTicket clobbered ticket on RO unit");
    WB_ID_t id;
    memset(&id, 0, sizeof(id));
    id.Type = 1 /* WILDCARD */;
    CHECK(fn_WinBioVerifyAndReleaseTicket(sh, &id, 0, NULL, (BOOLEAN *)g_ro_page, NULL, &ticket) == E_POINTER, "VerifyTicket RO match");
    CHECK(ticket == 0x0123456789ABCDEFULL, "VerifyTicket clobbered ticket on RO match");
    ULONG uid = 0x9999u;
    CHECK(fn_WinBioCaptureSample(sh, 0, 0, &uid, (void **)g_ro_page, NULL, NULL) == E_POINTER && uid == 0x9999u, "CaptureSample RO sample");
    CHECK(fn_WinBioLocateSensor(sh, (ULONG *)g_ro_page) == E_POINTER, "LocateSensor RO");
    CHECK(fn_WinBioLocateSensor(sh, &uid) == WB_E_SENSOR_UNAVAIL_ && uid == 0, "LocateSensor valid");

    /* Credentials + NGC + Misc */
    ULONG cstate = 0x8888u;
    CHECK(fn_WinBioGetCredentialState(id, 1, (ULONG *)g_ro_page) == E_POINTER, "GetCredState RO");
    BYTE cred_bytes[4] = { 1, 2, 3, 4 };
    CHECK(fn_WinBioSetCredential(1, cred_bytes, sizeof(cred_bytes), 1) == S_OK, "SetCredential valid");
    CHECK(fn_WinBioGetCredentialState(id, 1, &cstate) == S_OK && cstate == 1u, "GetCredState SET");
    CHECK(fn_WinBioRemoveCredential(id, 1) == S_OK, "RemoveCredential valid");
    CHECK(fn_WinBioGetCredentialState(id, 1, &cstate) == S_OK && cstate == 2u, "GetCredState NOT_SET");

    CHECK(fn_WinBioNgcOpenAuthorizationSession((HANDLE *)g_ro_page) == E_POINTER, "NgcOpen RO");
    HANDLE ngc = NULL;
    CHECK(fn_WinBioNgcOpenAuthorizationSession(&ngc) == S_OK && ngc != NULL, "NgcOpen valid");
    if (ngc) CHECK(fn_WinBioNgcCloseAuthorizationSession(ngc) == S_OK, "NgcClose valid");

    CHECK(fn_WinBioGetLastBioUseTime(NULL, (FILETIME *)g_ro_page) == E_POINTER, "GetLastBioUseTime RO");
    CHECK(fn_WinBioGetPolicyProtectionSupport(WB_TYPE_FINGERPRINT_, (BOOLEAN *)g_ro_page) == E_POINTER, "GetPolicyProt RO");
    BYTE *pout = (BYTE *)(uintptr_t)0xABCDu;
    CHECK(fn_WinBioProtectData(NULL, cred_bytes, sizeof(cred_bytes), &pout, (SIZE_T *)g_ro_page) == E_POINTER && pout == (BYTE *)(uintptr_t)0xABCDu, "ProtectData RO sz");
    CHECK(fn_WinBioUnprotectData(cred_bytes, sizeof(cred_bytes), &pout, (SIZE_T *)g_ro_page) == E_POINTER && pout == (BYTE *)(uintptr_t)0xABCDu, "UnprotectData RO sz");

    CHECK(fn_WinBioCloseSession(sh) == S_OK, "CloseSession valid");
    CHECK(fn_WinBioCloseSession(sh) == WB_E_HANDLE_, "CloseSession double-close");
    XMM_CHECK("winbio");
    check_ro_untouched("winbio");
}

int main(void)
{
    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0xAA, 4096);
    memcpy(g_ro_ref, g_ro_page, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    test_dsound();
    test_directml();
    test_msxml_http();
    test_winbio();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H88_P3_COM28_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H88_P3_COM28_1440 OK\n");
    return 0;
}
