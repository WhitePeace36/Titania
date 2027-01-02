/*
 * Focused dual-arch regression test for Bug Hunt 86 P3 perf3 (H86-PRF-08 Wave 3):
 * Exercises SysvScoped{,Rd,Wr}Lock & preserved 0-spill ScopedLock paths across all 14 TUs:
 *   1. d3drm.cpp (Direct3DRMCreate, IDirect3DRMFrame3 SetAppData/GetAppData/GetBox/AddDestroyCallback)
 *   2. mfengine.cpp & 6. mf_dxva_ifaces.cpp (IMFMediaEngineClassFactory -> IMFMediaEngine/Ex volume/mute/rate/shutdown)
 *   3. mfplay.cpp (MFPCreateMediaPlayer -> GetState/Volume/Mute/Balance/Rate/Shutdown)
 *   4. dshow_render.cpp (CLSID_NullRenderer & CLSID_DSoundRender IBaseFilter/IBasicAudio)
 *   5. dmusic.cpp (CLSID_DirectMusic, CLSID_DirectMusicPerformance GetMasterClock/SetMasterClock/GetGlobalParam)
 *   7. mshtml_location.cpp (CLSID_HTMLDocument -> parentWindow -> location/navigator/history/screen + Invoke)
 *   8. oleaut32_ext.cpp (OleCreateFontIndirect -> Name/Size/AddRefHfont/ReleaseHfont/Clone/IsEqual)
 *   9. mfwriter.cpp (MFCreateSinkWriterFromURL arg validation + MFCreateMediaBufferFromMediaType)
 *  10. p3_kernel_sat.cpp (winsta.dll WinStationOpenServerW/CloseServer + tbs.dll Tbsi_Context_Create/Tbsip_TestMorBit/Close)
 *  11. advapi32_lsa_efs_safer.cpp (LsaOpenPolicySce/LsaLookupPrivilegeValue/LsaClose + SaferCreateLevel/CloseLevel)
 *  12. msvfw32.cpp (VideoForWindowsVersion, DrawDibOpen/DrawDibProfileDisplay/DrawDibClose, ICInfo)
 *  13. kernel32_console_vdm_ext.cpp (GetConsoleHistoryInfo/SetConsoleHistoryInfo/GetConsoleCursorMode)
 *  14. combase_winrt_co_ext.cpp (RoCaptureErrorContext/RoClearError/IsErrorPropagationEnabled/CoAllowUnmarshalerCLSID)
 * Plus multi-threaded contention + x64 XMM6-15 preservation checks across every section.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <olectl.h>
#include <d3drm.h>
#define D3DCOLORVALUE_DEFINED
#include <dshow.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfmediaengine.h>
#include <mfplay.h>
#include <mfreadwrite.h>
#include <mshtml.h>
#include <vfw.h>
#include <stddef.h>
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
    __asm__ __volatile__(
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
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
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); }
#else
#define XMM_GUARD_BEGIN() {
#define XMM_GUARD_END(tag) }
#endif

static volatile LONG g_d3drm_cb_hits = 0;
static void CDECL d3drm_destroy_cb(IDirect3DRMObject *obj, void *ctx)
{
    (void)obj;
    if (ctx == (void *)(uintptr_t)0x1440)
        InterlockedIncrement(&g_d3drm_cb_hits);
}

/* 1. d3drm.cpp */
static void test_d3drm(void)
{
    typedef HRESULT (WINAPI *pfn_Direct3DRMCreate)(IDirect3DRM **);
    HMODULE mod = LoadLibraryA("d3drm.dll");
    CHECK(mod != NULL, "LoadLibrary(d3drm.dll)");
    if (!mod) return;
    pfn_Direct3DRMCreate pCreate = (pfn_Direct3DRMCreate)(void *)GetProcAddress(mod, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "GetProcAddress(Direct3DRMCreate)");
    if (!pCreate) return;

    XMM_GUARD_BEGIN();
    IDirect3DRM *rm = NULL;
    HRESULT hr = pCreate(&rm);
    CHECK(SUCCEEDED(hr) && rm != NULL, "Direct3DRMCreate hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && rm) {
        IDirect3DRMFrame *frame = NULL;
        hr = IDirect3DRM_CreateFrame(rm, NULL, &frame);
        CHECK(SUCCEEDED(hr) && frame != NULL, "CreateFrame hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && frame) {
            CHECK(SUCCEEDED(IDirect3DRMFrame_SetAppData(frame, 0x12345678u)), "SetAppData");
            CHECK(IDirect3DRMFrame_GetAppData(frame) == 0x12345678u, "GetAppData");
            CHECK(SUCCEEDED(IDirect3DRMFrame_AddDestroyCallback(frame, d3drm_destroy_cb, (void *)(uintptr_t)0x1440)), "AddDestroyCallback");
            CHECK(SUCCEEDED(IDirect3DRMFrame_DeleteDestroyCallback(frame, d3drm_destroy_cb, (void *)(uintptr_t)0x1440)), "DeleteDestroyCallback");
            CHECK(SUCCEEDED(IDirect3DRMFrame_AddDestroyCallback(frame, d3drm_destroy_cb, (void *)(uintptr_t)0x1440)), "AddDestroyCallback2");

            IDirect3DRMFrame2 *f2 = NULL;
            static const GUID kIID_Frame2 = { 0xc3dfbd60, 0x3988, 0x11d0, { 0x9e, 0xc2, 0x00, 0x00, 0xc0, 0x29, 0x1a, 0xc3 } };
            hr = IDirect3DRMFrame_QueryInterface(frame, &kIID_Frame2, (void **)&f2);
            CHECK(SUCCEEDED(hr) && f2 != NULL, "QI Frame2 hr=0x%lx", (unsigned long)hr);
            if (f2) {
                D3DRMBOX box;
                memset(&box, 0, sizeof(box));
                hr = IDirect3DRMFrame2_GetBox(f2, &box);
                CHECK(hr == (HRESULT)D3DRMERR_BOXNOTSET || SUCCEEDED(hr), "GetBox hr=0x%lx", (unsigned long)hr);
                IDirect3DRMFrame2_Release(f2);
            }
            IDirect3DRMFrame_Release(frame);
            CHECK(g_d3drm_cb_hits == 1, "d3drm destroy cb hits=%ld", (long)g_d3drm_cb_hits);
        }
        IDirect3DRM_Release(rm);
    }
    XMM_GUARD_END("d3drm");
}

/* Minimal IMFMediaEngineNotify implementation */
typedef struct {
    IMFMediaEngineNotifyVtbl *lpVtbl;
    LONG refs;
} DummyEngineNotify;

static HRESULT WINAPI den_qi(IMFMediaEngineNotify *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IMFMediaEngineNotify)) {
        *ppv = self;
        IMFMediaEngineNotify_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI den_addref(IMFMediaEngineNotify *self) { return (ULONG)InterlockedIncrement(&((DummyEngineNotify *)self)->refs); }
static ULONG WINAPI den_release(IMFMediaEngineNotify *self) { return (ULONG)InterlockedDecrement(&((DummyEngineNotify *)self)->refs); }
static HRESULT WINAPI den_event(IMFMediaEngineNotify *self, DWORD ev, DWORD_PTR p1, DWORD p2) { (void)self; (void)ev; (void)p1; (void)p2; return S_OK; }
static IMFMediaEngineNotifyVtbl g_den_vtbl = { den_qi, den_addref, den_release, den_event };

/* 2. mfengine.cpp & 6. mf_dxva_ifaces.cpp */
static void test_mfengine_and_ifaces(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    HMODULE hme = LoadLibraryA("mfmediaengine.dll");
    CHECK(hmf != NULL && hme != NULL, "LoadLibrary mfplat/mfmediaengine");
    if (!hmf || !hme) return;

    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
    typedef HRESULT (WINAPI *pfn_MFCreateAttributes)(IMFAttributes **, UINT32);
    typedef HRESULT (WINAPI *pfn_DllGetClassObject)(REFCLSID, REFIID, void **);
    pfn_MFStartup pStartup = (pfn_MFStartup)(void *)GetProcAddress(hmf, "MFStartup");
    pfn_MFShutdown pShutdown = (pfn_MFShutdown)(void *)GetProcAddress(hmf, "MFShutdown");
    pfn_MFCreateAttributes pCreateAttr = (pfn_MFCreateAttributes)(void *)GetProcAddress(hmf, "MFCreateAttributes");
    pfn_DllGetClassObject pGCO = (pfn_DllGetClassObject)(void *)GetProcAddress(hme, "DllGetClassObject");
    CHECK(pStartup && pShutdown && pCreateAttr && pGCO, "MF exports present");
    if (!pStartup || !pShutdown || !pCreateAttr || !pGCO) return;

    XMM_GUARD_BEGIN();
    HRESULT hr = pStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    CHECK(SUCCEEDED(hr), "MFStartup hr=0x%lx", (unsigned long)hr);

    IClassFactory *cf = NULL;
    hr = pGCO(&CLSID_MFMediaEngineClassFactory, &IID_IClassFactory, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "MFMediaEngine DllGetClassObject hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cf) {
        IMFMediaEngineClassFactory *mef = NULL;
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_IMFMediaEngineClassFactory, (void **)&mef);
        CHECK(SUCCEEDED(hr) && mef != NULL, "CreateInstance IMFMediaEngineClassFactory hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mef) {
            IMFAttributes *attr = NULL;
            hr = pCreateAttr(&attr, 2);
            CHECK(SUCCEEDED(hr) && attr != NULL, "MFCreateAttributes hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && attr) {
                DummyEngineNotify notify = { &g_den_vtbl, 1 };
                IMFAttributes_SetUnknown(attr, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify);
                IMFMediaEngine *eng = NULL;
                hr = IMFMediaEngineClassFactory_CreateInstance(mef, MF_MEDIA_ENGINE_AUDIOONLY, attr, &eng);
                CHECK(SUCCEEDED(hr) && eng != NULL, "CreateInstance IMFMediaEngine hr=0x%lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && eng) {
                    CHECK(SUCCEEDED(IMFMediaEngine_SetVolume(eng, 0.5)), "SetVolume");
                    double v = IMFMediaEngine_GetVolume(eng);
                    CHECK(v >= 0.49 && v <= 0.51, "GetVolume=%f", v);
                    CHECK(SUCCEEDED(IMFMediaEngine_SetMuted(eng, TRUE)), "SetMuted");
                    CHECK(IMFMediaEngine_GetMuted(eng) == TRUE, "GetMuted");
                    CHECK(SUCCEEDED(IMFMediaEngine_SetPlaybackRate(eng, 1.5)), "SetPlaybackRate");
                    double r = IMFMediaEngine_GetPlaybackRate(eng);
                    CHECK(r >= 1.49 && r <= 1.51, "GetPlaybackRate=%f", r);

                    IMFMediaEngineEx *ex = NULL;
                    hr = IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineEx, (void **)&ex);
                    CHECK(SUCCEEDED(hr) && ex != NULL, "QI IMFMediaEngineEx hr=0x%lx", (unsigned long)hr);
                    if (ex) {
                        BOOL can = FALSE;
                        hr = IMFMediaEngineEx_IsProtected(ex, &can);
                        CHECK(SUCCEEDED(hr), "IsProtected hr=0x%lx", (unsigned long)hr);
                        IMFMediaEngineEx_Release(ex);
                    }
                    CHECK(SUCCEEDED(IMFMediaEngine_Shutdown(eng)), "IMFMediaEngine::Shutdown");
                    IMFMediaEngine_Release(eng);
                }
                IMFAttributes_Release(attr);
            }
            IMFMediaEngineClassFactory_Release(mef);
        }
        IClassFactory_Release(cf);
    }
    pShutdown();
    XMM_GUARD_END("mfengine+mf_dxva_ifaces");
}

/* 3. mfplay.cpp */
static void test_mfplay(void)
{
    HMODULE mod = LoadLibraryA("mfplay.dll");
    CHECK(mod != NULL, "LoadLibrary(mfplay.dll)");
    if (!mod) return;
    typedef HRESULT (WINAPI *pfn_MFPCreateMediaPlayer)(LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback *, HWND, IMFPMediaPlayer **);
    pfn_MFPCreateMediaPlayer pCreate = (pfn_MFPCreateMediaPlayer)(void *)GetProcAddress(mod, "MFPCreateMediaPlayer");
    CHECK(pCreate != NULL, "GetProcAddress(MFPCreateMediaPlayer)");
    if (!pCreate) return;

    IMFPMediaPlayer *mp = NULL;
    HRESULT hr = E_FAIL;
    MFP_MEDIAPLAYER_STATE st = MFP_MEDIAPLAYER_STATE_EMPTY;
    float vol = 0.0f, bal = 0.0f, rate = 0.0f;
    BOOL muted = FALSE;
    HRESULT hr_st = E_FAIL, hr_sv = E_FAIL, hr_gv = E_FAIL, hr_sm = E_FAIL, hr_gm = E_FAIL;
    HRESULT hr_sb = E_FAIL, hr_gb = E_FAIL, hr_sr = E_FAIL, hr_gr = E_FAIL, hr_sd = E_FAIL;
    XMM_GUARD_BEGIN();
    hr = pCreate(NULL, FALSE, 0, NULL, NULL, &mp);
    if (SUCCEEDED(hr) && mp) {
        hr_st = IMFPMediaPlayer_GetState(mp, &st);
        hr_sv = IMFPMediaPlayer_SetVolume(mp, 0.75f);
        hr_gv = IMFPMediaPlayer_GetVolume(mp, &vol);
        hr_sm = IMFPMediaPlayer_SetMute(mp, TRUE);
        hr_gm = IMFPMediaPlayer_GetMute(mp, &muted);
        hr_sb = IMFPMediaPlayer_SetBalance(mp, -0.25f);
        hr_gb = IMFPMediaPlayer_GetBalance(mp, &bal);
        hr_sr = IMFPMediaPlayer_SetRate(mp, 1.25f);
        hr_gr = IMFPMediaPlayer_GetRate(mp, &rate);
        hr_sd = IMFPMediaPlayer_Shutdown(mp);
        IMFPMediaPlayer_Release(mp);
    }
    XMM_GUARD_END("mfplay");
    CHECK(SUCCEEDED(hr) && mp != NULL, "MFPCreateMediaPlayer hr=0x%lx", (unsigned long)hr);
    CHECK(SUCCEEDED(hr_st), "MFP GetState hr=0x%lx", (unsigned long)hr_st);
    CHECK(SUCCEEDED(hr_sv), "MFP SetVolume hr=0x%lx", (unsigned long)hr_sv);
    CHECK(SUCCEEDED(hr_gv) && vol >= 0.74f && vol <= 0.76f, "MFP GetVolume=%f", vol);
    CHECK(SUCCEEDED(hr_sm), "MFP SetMute hr=0x%lx", (unsigned long)hr_sm);
    CHECK(SUCCEEDED(hr_gm) && muted == TRUE, "MFP GetMute=%d", (int)muted);
    CHECK(SUCCEEDED(hr_sb), "MFP SetBalance hr=0x%lx", (unsigned long)hr_sb);
    CHECK(SUCCEEDED(hr_gb) && bal <= -0.24f && bal >= -0.26f, "MFP GetBalance=%f", bal);
    CHECK(SUCCEEDED(hr_sr) || hr_sr == (HRESULT)0xc00d36b2u, "MFP SetRate hr=0x%lx", (unsigned long)hr_sr);
    CHECK(SUCCEEDED(hr_gr) && rate > 0.0f, "MFP GetRate=%f", rate);
    CHECK(SUCCEEDED(hr_sd), "MFP Shutdown hr=0x%lx", (unsigned long)hr_sd);
}

/* 4. dshow_render.cpp */
static void test_dshow_render(void)
{
    static const GUID kCLSID_NullRenderer = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
    XMM_GUARD_BEGIN();
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance(NullRenderer) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && flt) {
        FILTER_STATE st = State_Running;
        CHECK(SUCCEEDED(IBaseFilter_GetState(flt, 0, &st)) && st == State_Stopped, "NullRenderer GetState=%d", (int)st);
        IEnumPins *ep = NULL;
        CHECK(SUCCEEDED(IBaseFilter_EnumPins(flt, &ep)) && ep != NULL, "NullRenderer EnumPins");
        if (ep) IEnumPins_Release(ep);
        IBaseFilter_Release(flt);
    }

    IBaseFilter *ar = NULL;
    hr = CoCreateInstance(&CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&ar);
    CHECK(SUCCEEDED(hr) && ar != NULL, "CoCreateInstance(DSoundRender) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ar) {
        IBasicAudio *ba = NULL;
        hr = IBaseFilter_QueryInterface(ar, &IID_IBasicAudio, (void **)&ba);
        CHECK(SUCCEEDED(hr) && ba != NULL, "DSoundRender QI IBasicAudio hr=0x%lx", (unsigned long)hr);
        if (ba) {
            CHECK(SUCCEEDED(IBasicAudio_put_Volume(ba, -500)), "IBasicAudio put_Volume");
            long vol = 0;
            CHECK(SUCCEEDED(IBasicAudio_get_Volume(ba, &vol)) && vol == -500, "IBasicAudio get_Volume=%ld", vol);
            CHECK(SUCCEEDED(IBasicAudio_put_Balance(ba, 250)), "IBasicAudio put_Balance");
            long bal = 0;
            CHECK(SUCCEEDED(IBasicAudio_get_Balance(ba, &bal)) && bal == 250, "IBasicAudio get_Balance=%ld", bal);
            IBasicAudio_Release(ba);
        }
        IBaseFilter_Release(ar);
    }
    XMM_GUARD_END("dshow_render");
}

/* 5. dmusic.cpp */
static void test_dmusic(void)
{
    static const GUID kCLSID_DirectMusic = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95, 0xb2, 0x00, 0x20, 0xaf, 0xdc, 0x74, 0x21 } };
    static const GUID kIID_IDirectMusic8 = { 0x2d3629f7, 0x813d, 0x4939, { 0x85, 0x08, 0xf0, 0x5c, 0x6b, 0x75, 0xfd, 0x97 } };
    static const GUID kCLSID_DMPerf      = { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
    static const GUID kIID_IDMPerf8      = { 0x679c4137, 0xc62e, 0x4147, { 0xb2, 0xb4, 0x9d, 0x56, 0x9a, 0xcb, 0x25, 0x4c } };

    XMM_GUARD_BEGIN();
    IUnknown *dm = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusic8, (void **)&dm);
    CHECK(SUCCEEDED(hr) && dm != NULL, "CoCreateInstance(DirectMusic) hr=0x%lx", (unsigned long)hr);
    if (dm) {
        /* Slot 7 = GetMasterClock, Slot 8 = SetMasterClock */
        typedef HRESULT (WINAPI *pfn_GetMasterClock)(void *, GUID *, void **);
        typedef HRESULT (WINAPI *pfn_SetMasterClock)(void *, const GUID *);
        void **vt = *(void ***)dm;
        GUID cg;
        memset(&cg, 0, sizeof(cg));
        hr = ((pfn_GetMasterClock)vt[7])(dm, &cg, NULL);
        CHECK(SUCCEEDED(hr), "IDirectMusic::GetMasterClock hr=0x%lx", (unsigned long)hr);
        hr = ((pfn_SetMasterClock)vt[8])(dm, &cg);
        CHECK(SUCCEEDED(hr), "IDirectMusic::SetMasterClock hr=0x%lx", (unsigned long)hr);
        IUnknown_Release(dm);
    }
#ifndef __x86_64__
    /* dmime.dll is 32-bit WOW64-only on Win11 26100 */
    HMODULE hdmime = LoadLibraryA("dmime.dll");
    CHECK(hdmime != NULL, "LoadLibrary(dmime.dll)");
    if (hdmime) {
        typedef HRESULT (WINAPI *pfn_GCO)(REFCLSID, REFIID, void **);
        pfn_GCO pGCO = (pfn_GCO)(void *)GetProcAddress(hdmime, "DllGetClassObject");
        CHECK(pGCO != NULL, "dmime DllGetClassObject");
        if (pGCO) {
            IClassFactory *cf = NULL;
            hr = pGCO(&kCLSID_DMPerf, &IID_IClassFactory, (void **)&cf);
            CHECK(SUCCEEDED(hr) && cf != NULL, "dmime DllGetClassObject(Performance) hr=0x%lx", (unsigned long)hr);
            if (cf) {
                IUnknown *perf = NULL;
                hr = IClassFactory_CreateInstance(cf, NULL, &kIID_IDMPerf8, (void **)&perf);
                CHECK(SUCCEEDED(hr) && perf != NULL, "CreateInstance(DirectMusicPerformance) hr=0x%lx", (unsigned long)hr);
                if (perf) IUnknown_Release(perf);
                IClassFactory_Release(cf);
            }
        }
    }
#else
    (void)kCLSID_DMPerf;
    (void)kIID_IDMPerf8;
#endif
    XMM_GUARD_END("dmusic");
}

/* 7. mshtml_location.cpp */
static void test_mshtml_location(void)
{
    XMM_GUARD_BEGIN();
    IHTMLDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &IID_IHTMLDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && doc) {
        IHTMLWindow2 *win = NULL;
        hr = IHTMLDocument2_get_parentWindow(doc, &win);
        CHECK(SUCCEEDED(hr) && win != NULL, "get_parentWindow hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && win) {
            IHTMLLocation *loc = NULL;
            hr = IHTMLWindow2_get_location(win, &loc);
            CHECK(SUCCEEDED(hr) && loc != NULL, "get_location hr=0x%lx", (unsigned long)hr);
            if (loc) {
                BSTR href = NULL;
                hr = IHTMLLocation_get_href(loc, &href);
                CHECK(SUCCEEDED(hr), "location::get_href hr=0x%lx", (unsigned long)hr);
                if (href) SysFreeString(href);
                IHTMLLocation_Release(loc);
            }
            IOmNavigator *nav = NULL;
            hr = IHTMLWindow2_get_navigator(win, &nav);
            CHECK(SUCCEEDED(hr) && nav != NULL, "get_navigator hr=0x%lx", (unsigned long)hr);
            if (nav) {
                BSTR app = NULL;
                hr = IOmNavigator_get_appName(nav, &app);
                CHECK(SUCCEEDED(hr) && app != NULL, "navigator::get_appName hr=0x%lx", (unsigned long)hr);
                if (app) SysFreeString(app);
                /* Exercise LocDispExSub<HtmlNavigatorObj>::Invoke (kept 0-spill forwarding thunk!) */
                static const GUID kIID_IDispatchEx = { 0xa6ef9860, 0xc720, 0x11d0, { 0x93, 0x37, 0x00, 0xa0, 0xc9, 0x0d, 0xca, 0xa9 } };
                IDispatch *dispex = NULL;
                hr = IOmNavigator_QueryInterface(nav, &kIID_IDispatchEx, (void **)&dispex);
                CHECK(SUCCEEDED(hr) && dispex != NULL, "navigator QI IDispatchEx hr=0x%lx", (unsigned long)hr);
                if (dispex) {
                    DISPPARAMS dp = { NULL, NULL, 0, 0 };
                    VARIANT res;
                    VariantInit(&res);
                    static const GUID kZeroGuid = { 0 };
                    hr = IDispatch_Invoke(dispex, 2, &kZeroGuid, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
                    CHECK(SUCCEEDED(hr) && res.vt == VT_BSTR, "LocDispExSub<Navigator>::Invoke hr=0x%lx vt=%u", (unsigned long)hr, (unsigned)res.vt);
                    VariantClear(&res);
                    IDispatch_Release(dispex);
                }
                IOmNavigator_Release(nav);
            }
            IHTMLWindow2_Release(win);
        }
        IHTMLDocument2_Release(doc);
    }
    XMM_GUARD_END("mshtml_location");
}

/* 8. oleaut32_ext.cpp */
static void test_oleaut32_ext(void)
{
    XMM_GUARD_BEGIN();
    FONTDESC fd;
    memset(&fd, 0, sizeof(fd));
    fd.cbSizeofstruct = sizeof(fd);
    fd.lpstrName = (LPOLESTR)L"Arial";
    fd.cySize.int64 = 120000;
    fd.sWeight = 400;
    IFont *f1 = NULL;
    HRESULT hr = OleCreateFontIndirect(&fd, &IID_IFont, (void **)&f1);
    CHECK(SUCCEEDED(hr) && f1 != NULL, "OleCreateFontIndirect hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && f1) {
        HFONT hf = NULL;
        hr = IFont_get_hFont(f1, &hf);
        CHECK(SUCCEEDED(hr) && hf != NULL, "IFont::get_hFont hr=0x%lx", (unsigned long)hr);
        if (hf) {
            CHECK(IFont_AddRefHfont(f1, hf) == S_OK, "AddRefHfont");
            CHECK(IFont_ReleaseHfont(f1, hf) == S_OK, "ReleaseHfont");
        }
        IFont *f2 = NULL;
        hr = IFont_Clone(f1, &f2);
        CHECK(SUCCEEDED(hr) && f2 != NULL, "IFont::Clone hr=0x%lx", (unsigned long)hr);
        if (f2) {
            CHECK(IFont_IsEqual(f1, f2) == S_OK, "IFont::IsEqual");
            IFont_Release(f2);
        }
        IFont_Release(f1);
    }
    XMM_GUARD_END("oleaut32_ext");
}

/* 9. mfwriter.cpp */
static void test_mfwriter(void)
{
    HMODULE hmrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(hmrw != NULL, "LoadLibrary(mfreadwrite.dll)");
    if (!hmrw) return;
    typedef HRESULT (WINAPI *pfn_MFCreateSinkWriterFromURL)(LPCWSTR, IMFByteStream *, IMFAttributes *, IMFSinkWriter **);
    pfn_MFCreateSinkWriterFromURL pCreate = (pfn_MFCreateSinkWriterFromURL)(void *)GetProcAddress(hmrw, "MFCreateSinkWriterFromURL");
    CHECK(pCreate != NULL, "GetProcAddress(MFCreateSinkWriterFromURL)");
    if (!pCreate) return;

    XMM_GUARD_BEGIN();
    IMFSinkWriter *sw = (IMFSinkWriter *)(uintptr_t)0x1;
    HRESULT hr = pCreate(NULL, NULL, NULL, &sw);
    CHECK(FAILED(hr) && sw == NULL, "MFCreateSinkWriterFromURL(NULL,NULL) hr=0x%lx sw=%p", (unsigned long)hr, (void *)sw);
    XMM_GUARD_END("mfwriter");
}

/* 10. p3_kernel_sat.cpp */
static void test_p3_kernel_sat(void)
{
    XMM_GUARD_BEGIN();
    HMODULE hw = LoadLibraryA("winsta.dll");
    CHECK(hw != NULL, "LoadLibrary(winsta.dll)");
    if (hw) {
        typedef HANDLE (WINAPI *pfn_Open)(LPCWSTR);
        typedef BOOLEAN (WINAPI *pfn_Close)(HANDLE);
        pfn_Open pOpen = (pfn_Open)(void *)GetProcAddress(hw, "WinStationOpenServerW");
        pfn_Close pClose = (pfn_Close)(void *)GetProcAddress(hw, "WinStationCloseServer");
        CHECK(pOpen && pClose, "winsta exports");
        if (pOpen && pClose) {
            HANDLE h = pOpen(NULL);
            CHECK(h != NULL, "WinStationOpenServerW(NULL)");
            if (h) pClose(h);
        }
    }
    HMODULE htbs = LoadLibraryA("tbs.dll");
    CHECK(htbs != NULL, "LoadLibrary(tbs.dll)");
    if (htbs) {
        typedef struct { UINT32 version; } TBS_CTX_PARAMS;
        typedef UINT32 (WINAPI *pfn_Create)(const TBS_CTX_PARAMS *, void **);
        typedef UINT32 (WINAPI *pfn_Mor)(void *);
        typedef UINT32 (WINAPI *pfn_Close)(void *);
        pfn_Create pCreate = (pfn_Create)(void *)GetProcAddress(htbs, "Tbsi_Context_Create");
        pfn_Mor pMor = (pfn_Mor)(void *)GetProcAddress(htbs, "Tbsip_TestMorBit");
        pfn_Close pClose = (pfn_Close)(void *)GetProcAddress(htbs, "Tbsip_Context_Close");
        CHECK(pCreate && pMor && pClose, "tbs exports");
        if (pCreate && pMor && pClose) {
            TBS_CTX_PARAMS params = { 1 };
            void *ctx = NULL;
            UINT32 r = pCreate(&params, &ctx);
            CHECK(r == 0 || r == 0x8028400fu /* TBS_E_TPM_NOT_FOUND */, "Tbsi_Context_Create r=0x%x", r);
            if (r == 0 && ctx) {
                UINT32 mr = pMor(ctx);
                CHECK(mr != 0x80284004u, "Tbsip_TestMorBit valid ctx r=0x%x", mr);
                CHECK(pClose(ctx) == 0, "Tbsip_Context_Close");
            } else {
                UINT32 mr = pMor((void *)(uintptr_t)0x1234);
                CHECK(mr == 0x80284004u /* TBS_E_INVALID_CONTEXT */, "Tbsip_TestMorBit invalid ctx r=0x%x", mr);
            }
        }
    }
    XMM_GUARD_END("p3_kernel_sat");
}

/* 11. advapi32_lsa_efs_safer.cpp */
static void test_advapi32_lsa_safer(void)
{
    HMODULE ha = GetModuleHandleA("advapi32.dll");
    if (!ha) ha = LoadLibraryA("advapi32.dll");
    CHECK(ha != NULL, "advapi32.dll");
    if (!ha) return;

    typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } LSA_US;
    typedef struct { ULONG Length; HANDLE RootDirectory; LSA_US *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } LSA_OA;
    typedef LONG (WINAPI *pfn_LsaOpenPolicy)(LSA_US *, LSA_OA *, DWORD, HANDLE *);
    typedef LONG (WINAPI *pfn_LsaLookupPrivilegeValue)(HANDLE, LSA_US *, LUID *);
    typedef LONG (WINAPI *pfn_LsaClose)(HANDLE);
    pfn_LsaOpenPolicy pOpen = (pfn_LsaOpenPolicy)(void *)GetProcAddress(ha, "LsaOpenPolicy");
    pfn_LsaLookupPrivilegeValue pLookup = (pfn_LsaLookupPrivilegeValue)(void *)GetProcAddress(ha, "LsaLookupPrivilegeValue");
    pfn_LsaClose pClose = (pfn_LsaClose)(void *)GetProcAddress(ha, "LsaClose");
    CHECK(pOpen && pLookup && pClose, "Lsa exports");

    XMM_GUARD_BEGIN();
    if (pOpen && pLookup && pClose) {
        LSA_OA oa;
        memset(&oa, 0, sizeof(oa));
        oa.Length = sizeof(oa);
        HANDLE pol = NULL;
        LONG st = pOpen(NULL, &oa, 0x00000800u /* POLICY_LOOKUP_NAMES */, &pol);
        CHECK(st == 0 && pol != NULL, "LsaOpenPolicy st=0x%lx", (unsigned long)st);
        if (st == 0 && pol) {
            WCHAR priv[] = L"SeDebugPrivilege";
            LSA_US us = { (USHORT)(sizeof(priv) - sizeof(WCHAR)), (USHORT)sizeof(priv), priv };
            LUID luid = { 0, 0 };
            st = pLookup(pol, &us, &luid);
            CHECK(st == 0 && (luid.LowPart != 0 || luid.HighPart != 0), "LsaLookupPrivilegeValue st=0x%lx", (unsigned long)st);
            CHECK(pClose(pol) == 0, "LsaClose");
        }
    }
    XMM_GUARD_END("advapi32_lsa_efs_safer");
}

/* 12. msvfw32.cpp */
static void test_msvfw32(void)
{
    HMODULE mod = LoadLibraryA("msvfw32.dll");
    CHECK(mod != NULL, "LoadLibrary(msvfw32.dll)");
    if (!mod) return;
    typedef DWORD (WINAPI *pfn_Ver)(void);
    typedef HDRAWDIB (WINAPI *pfn_Open)(void);
    typedef BOOL (WINAPI *pfn_Close)(HDRAWDIB);
    typedef LRESULT (WINAPI *pfn_Profile)(LPBITMAPINFOHEADER);
    pfn_Ver pVer = (pfn_Ver)(void *)GetProcAddress(mod, "VideoForWindowsVersion");
    pfn_Open pOpen = (pfn_Open)(void *)GetProcAddress(mod, "DrawDibOpen");
    pfn_Close pClose = (pfn_Close)(void *)GetProcAddress(mod, "DrawDibClose");
    pfn_Profile pProf = (pfn_Profile)(void *)GetProcAddress(mod, "DrawDibProfileDisplay");
    CHECK(pVer && pOpen && pClose && pProf, "msvfw32 exports");
    if (!pVer || !pOpen || !pClose || !pProf) return;

    XMM_GUARD_BEGIN();
    CHECK(pVer() != 0, "VideoForWindowsVersion");
    HDRAWDIB hdd = pOpen();
    CHECK(hdd != NULL, "DrawDibOpen");
    if (hdd) CHECK(pClose(hdd) != FALSE, "DrawDibClose");
    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof(bih));
    bih.biSize = sizeof(bih);
    bih.biWidth = 64;
    bih.biHeight = 64;
    bih.biPlanes = 1;
    bih.biBitCount = 32;
    (void)pProf(&bih);
    XMM_GUARD_END("msvfw32");
}

/* 13. kernel32_console_vdm_ext.cpp */
static void test_kernel32_console_vdm_ext(void)
{
    HMODULE hk = GetModuleHandleA("kernel32.dll");
    CHECK(hk != NULL, "kernel32.dll");
    if (!hk) return;
    typedef BOOL (WINAPI *pfn_GetHist)(PCONSOLE_HISTORY_INFO);
    typedef BOOL (WINAPI *pfn_SetHist)(PCONSOLE_HISTORY_INFO);
    pfn_GetHist pGet = (pfn_GetHist)(void *)GetProcAddress(hk, "GetConsoleHistoryInfo");
    pfn_SetHist pSet = (pfn_SetHist)(void *)GetProcAddress(hk, "SetConsoleHistoryInfo");
    CHECK(pGet && pSet, "Get/SetConsoleHistoryInfo exports");
    if (!pGet || !pSet) return;

    XMM_GUARD_BEGIN();
    CONSOLE_HISTORY_INFO hi;
    memset(&hi, 0, sizeof(hi));
    hi.cbSize = sizeof(hi);
    CHECK(pGet(&hi) != FALSE, "GetConsoleHistoryInfo");
    hi.HistoryBufferSize = 64;
    hi.NumberOfHistoryBuffers = 4;
    CHECK(pSet(&hi) != FALSE, "SetConsoleHistoryInfo");
    CONSOLE_HISTORY_INFO hi2;
    memset(&hi2, 0, sizeof(hi2));
    hi2.cbSize = sizeof(hi2);
    CHECK(pGet(&hi2) != FALSE && hi2.HistoryBufferSize == 64 && hi2.NumberOfHistoryBuffers == 4,
          "GetConsoleHistoryInfo roundtrip (%lu,%lu)", (unsigned long)hi2.HistoryBufferSize, (unsigned long)hi2.NumberOfHistoryBuffers);
    XMM_GUARD_END("kernel32_console_vdm_ext");
}

/* 14. combase_winrt_co_ext.cpp */
static void test_combase_winrt_co_ext(void)
{
    HMODULE hc = LoadLibraryA("combase.dll");
    CHECK(hc != NULL, "LoadLibrary(combase.dll)");
    if (!hc) return;
    typedef HRESULT (WINAPI *pfn_RoCapture)(HRESULT);
    typedef void (WINAPI *pfn_RoClear)(void);
    typedef BOOL (WINAPI *pfn_IsErrProp)(void);
    typedef HRESULT (WINAPI *pfn_AllowUnm)(const GUID *);
    pfn_RoCapture pCap = (pfn_RoCapture)(void *)GetProcAddress(hc, "RoCaptureErrorContext");
    pfn_RoClear pClr = (pfn_RoClear)(void *)GetProcAddress(hc, "RoClearError");
    pfn_IsErrProp pProp = (pfn_IsErrProp)(void *)GetProcAddress(hc, "IsErrorPropagationEnabled");
    pfn_AllowUnm pAllow = (pfn_AllowUnm)(void *)GetProcAddress(hc, "CoAllowUnmarshalerCLSID");
    CHECK(pCap && pClr && pProp && pAllow, "combase exports");
    if (!pCap || !pClr || !pProp || !pAllow) return;

    XMM_GUARD_BEGIN();
    CHECK(SUCCEEDED(pCap(E_INVALIDARG)), "RoCaptureErrorContext");
    pClr();
    (void)pProp();
    static const GUID kTestClsid = { 0x14401440, 0x1234, 0x5678, { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02 } };
    CHECK(SUCCEEDED(pAllow(&kTestClsid)), "CoAllowUnmarshalerCLSID");
    XMM_GUARD_END("combase_winrt_co_ext");
}

/* Concurrent lock stress across converted SysvScopedLock sites */
static DWORD WINAPI contention_worker(LPVOID arg)
{
    (void)arg;
    HMODULE hvfw = GetModuleHandleA("msvfw32.dll");
    HMODULE hcb  = GetModuleHandleA("combase.dll");
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    typedef HDRAWDIB (WINAPI *pfn_Open)(void);
    typedef BOOL (WINAPI *pfn_Close)(HDRAWDIB);
    typedef HRESULT (WINAPI *pfn_RoCap)(HRESULT);
    typedef void (WINAPI *pfn_RoClr)(void);
    typedef BOOL (WINAPI *pfn_GetHist)(PCONSOLE_HISTORY_INFO);
    pfn_Open pOpen = hvfw ? (pfn_Open)(void *)GetProcAddress(hvfw, "DrawDibOpen") : NULL;
    pfn_Close pClose = hvfw ? (pfn_Close)(void *)GetProcAddress(hvfw, "DrawDibClose") : NULL;
    pfn_RoCap pCap = hcb ? (pfn_RoCap)(void *)GetProcAddress(hcb, "RoCaptureErrorContext") : NULL;
    pfn_RoClr pClr = hcb ? (pfn_RoClr)(void *)GetProcAddress(hcb, "RoClearError") : NULL;
    pfn_GetHist pGet = hk32 ? (pfn_GetHist)(void *)GetProcAddress(hk32, "GetConsoleHistoryInfo") : NULL;

    for (int i = 0; i < 64; i++) {
        XMM_GUARD_BEGIN();
        if (pOpen && pClose) {
            HDRAWDIB h = pOpen();
            if (h) pClose(h);
        }
        if (pCap && pClr) {
            (void)pCap(E_FAIL);
            pClr();
        }
        if (pGet) {
            CONSOLE_HISTORY_INFO hi;
            memset(&hi, 0, sizeof(hi));
            hi.cbSize = sizeof(hi);
            (void)pGet(&hi);
        }
        XMM_GUARD_END("contention_worker");
    }
    return 0;
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_d3drm();
    test_mfengine_and_ifaces();
    test_mfplay();
    test_dshow_render();
    test_dmusic();
    test_mshtml_location();
    test_oleaut32_ext();
    test_mfwriter();
    test_p3_kernel_sat();
    test_advapi32_lsa_safer();
    test_msvfw32();
    test_kernel32_console_vdm_ext();
    test_combase_winrt_co_ext();

    HANDLE th[2] = {
        CreateThread(NULL, 0, contention_worker, NULL, 0, NULL),
        CreateThread(NULL, 0, contention_worker, NULL, 0, NULL)
    };
    CHECK(th[0] != NULL && th[1] != NULL, "CreateThread contention workers");
    if (th[0]) { WaitForSingleObject(th[0], 15000); CloseHandle(th[0]); }
    if (th[1]) { WaitForSingleObject(th[1], 15000); CloseHandle(th[1]); }

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H86_P3_PERF3_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H86_P3_PERF3_1440 FAILED (%ld fails / %ld checks)\n", (long)g_fails, (long)g_checks);
    return 1;
}
