/*
 * Focused dual-arch regression tests for Hunt 65 P0/P1/P2 findings (av2 slice):
 *   1. src/audio.cpp        (Clock2/Clock/SessionControl QueryInterface & getters)
 *   2. src/d2d1_svg.cpp     (Doc::QueryInterface, GetFactory, GetViewportSize, GetAttributeObj/Pod)
 *   3. src/dsound_ds.cpp    (DSound::GetCaps, CreateSoundBuffer, DuplicateSoundBuffer + rollback)
 *   4. src/ntdll_proc_rtl.cpp (RtlMultipleAllocateHeap / RtlMultipleFreeHeap + rollback)
 *   5. src/oleaut32_var.cpp (VarDecNeg/Abs/Fix/Int/Round, VarCyRound, VarR8Pow/Round, VectorFromBstr)
 *   6. src/oleaut32.cpp     (SafeArrayAccessData poke rollback without wedging cLocks)
 *   7. src/kernel32_ext.cpp (SearchPathA, GetBinaryTypeW/A)
 *   8. src/shlwapi_url.cpp  (UrlFixupW)
 *   9. src/shlwapi_com.cpp  (SHPropertyBag_ReadBOOL post-callback unwritable out)
 *  10. src/msctf.cpp        (ITfCategoryMgr::GetGUIDDescription + BSTR rollback)
 *  11. src/shell32_pidl.cpp (SHELL32_Printjob_GetPidl poke rollback + >256 WCHAR printer name)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <shlwapi.h>
#include <wincodec.h>
#include <msctf.h>
#include <mmreg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static void init_bad_pages(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc bad pages");
}

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG pause;
    volatile LONG paused;
} FlipArg;

static DWORD WINAPI flip_prot_thread(void *arg)
{
    FlipArg *fa = (FlipArg *)arg;
    DWORD oldp = 0;
    int iter = 0;
    while (!InterlockedCompareExchange(&fa->stop, 0, 0)) {
        if (InterlockedCompareExchange(&fa->pause, 0, 0)) {
            VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
            InterlockedExchange(&fa->paused, 1);
            while (InterlockedCompareExchange(&fa->pause, 0, 0) && !InterlockedCompareExchange(&fa->stop, 0, 0))
                SwitchToThread();
            InterlockedExchange(&fa->paused, 0);
            continue;
        }
        DWORD prot = (iter++ & 1) ? PAGE_READWRITE : PAGE_NOACCESS;
        VirtualProtect(fa->page, 4096, prot, &oldp);
    }
    VirtualProtect(fa->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void flip_pause(FlipArg *fa)
{
    InterlockedExchange(&fa->pause, 1);
    while (!InterlockedCompareExchange(&fa->paused, 0, 0))
        SwitchToThread();
}

static void flip_resume(FlipArg *fa)
{
    InterlockedExchange(&fa->pause, 0);
    while (InterlockedCompareExchange(&fa->paused, 0, 0))
        SwitchToThread();
}

/* ---- 1. WASAPI audio.cpp: Clock2 / Clock / SessionControl QI & getters ---- */

static void test_audio_clock_session(void)
{
    static const GUID kCLSID_MMDeviceEnumerator = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
    static const GUID kIID_IMMDeviceEnumerator  = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
    static const GUID kIID_IAudioClient         = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 } };
    static const GUID kIID_IAudioClock          = { 0xCD63314F, 0x3FBA, 0x4A1B, { 0x81, 0x2C, 0xEF, 0x96, 0x35, 0x87, 0x28, 0xE7 } };
    static const GUID kIID_IAudioClock2         = { 0x6F49FF73, 0x6727, 0x49AC, { 0xA0, 0x08, 0xD9, 0x8C, 0xF5, 0xE7, 0x00, 0x48 } };
    static const GUID kIID_IAudioSessionControl = { 0xF4B1A599, 0x7266, 0x4319, { 0xA8, 0xCA, 0xE7, 0x0A, 0xCB, 0x11, 0xE8, 0xCD } };
    static const GUID kIID_IAudioMeterInfo      = { 0xC02216F6, 0x8C67, 0x4B5B, { 0x9D, 0x00, 0xD0, 0x08, 0xE7, 0x3E, 0x00, 0x64 } };
    static const GUID kIID_ISimpleAudioVolume   = { 0x87CE5498, 0x68D6, 0x44E5, { 0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8 } };
    static const GUID kIID_IChannelAudioVolume  = { 0x1C158861, 0xB533, 0x4B30, { 0xB1, 0xCF, 0xE8, 0x53, 0xE5, 0x1C, 0x59, 0xB8 } };

    IUnknown *en = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &kIID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance MMDeviceEnumerator hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !en) return;

    /* IMMDeviceEnumerator::GetDefaultAudioEndpoint = slot 4 */
    typedef HRESULT (WINAPI *pGetDefEp)(void *, int, int, IUnknown **);
    IUnknown *dev = NULL;
    hr = ((pGetDefEp)(*(void ***)en)[4])(en, 0 /* eRender */, 0 /* eConsole */, &dev);
    CHECK(hr == S_OK && dev != NULL, "GetDefaultAudioEndpoint hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dev) {
        /* IMMDevice::Activate = slot 3 */
        typedef HRESULT (WINAPI *pActivate)(void *, REFIID, DWORD, void *, void **);
        IUnknown *ac = NULL;
        hr = ((pActivate)(*(void ***)dev)[3])(dev, &kIID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
        CHECK(hr == S_OK && ac != NULL, "IMMDevice::Activate(IAudioClient) hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && ac) {
            /* IAudioClient::GetMixFormat = slot 8, Initialize = slot 3, GetService = slot 14 */
            typedef HRESULT (WINAPI *pGetMixFmt)(void *, WAVEFORMATEX **);
            typedef HRESULT (WINAPI *pInit)(void *, int, DWORD, LONGLONG, LONGLONG, const WAVEFORMATEX *, const GUID *);
            typedef HRESULT (WINAPI *pGetSvc)(void *, REFIID, void **);
            WAVEFORMATEX *wf = NULL;
            hr = ((pGetMixFmt)(*(void ***)ac)[8])(ac, &wf);
            CHECK(hr == S_OK && wf != NULL, "GetMixFormat hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && wf) {
                hr = ((pInit)(*(void ***)ac)[3])(ac, 0 /* SHARED */, 0, 200000, 0, wf, NULL);
                CoTaskMemFree(wf);
                CHECK(hr == S_OK, "IAudioClient::Initialize hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    IUnknown *clk = NULL;
                    hr = ((pGetSvc)(*(void ***)ac)[14])(ac, &kIID_IAudioClock, (void **)&clk);
                    CHECK(hr == S_OK && clk != NULL, "GetService(IAudioClock) hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr) && clk) {
                        void *p = NULL;
                        /* Clock::QueryInterface bad out / bad iid */
                        CHECK(IUnknown_QueryInterface(clk, &kIID_IAudioClock2, (void **)g_ro_page) == E_POINTER,
                              "Clock::QI(Clock2, ro out)");
                        CHECK(IUnknown_QueryInterface(clk, &kIID_IAudioClock2, (void **)g_na_page) == E_POINTER,
                              "Clock::QI(Clock2, na out)");
                        CHECK(IUnknown_QueryInterface(clk, (const GUID *)g_na_page, &p) == E_POINTER,
                              "Clock::QI(na iid)");

                        /* Clock::GetFrequency (slot 3) & GetCharacteristics (slot 5) */
                        typedef HRESULT (WINAPI *pGetFreq)(void *, UINT64 *);
                        typedef HRESULT (WINAPI *pGetChars)(void *, DWORD *);
                        UINT64 freq = 0;
                        DWORD ch = 0;
                        CHECK(((pGetFreq)(*(void ***)clk)[3])(clk, NULL) == E_POINTER, "Clock::GetFrequency(NULL)");
                        CHECK(((pGetFreq)(*(void ***)clk)[3])(clk, (UINT64 *)g_ro_page) == E_POINTER, "Clock::GetFrequency(ro)");
                        CHECK(((pGetFreq)(*(void ***)clk)[3])(clk, &freq) == S_OK && freq > 0, "Clock::GetFrequency(ok)");
                        CHECK(((pGetChars)(*(void ***)clk)[5])(clk, NULL) == E_POINTER, "Clock::GetCharacteristics(NULL)");
                        CHECK(((pGetChars)(*(void ***)clk)[5])(clk, (DWORD *)g_ro_page) == E_POINTER, "Clock::GetCharacteristics(ro)");
                        CHECK(((pGetChars)(*(void ***)clk)[5])(clk, &ch) == S_OK && ch == 1, "Clock::GetCharacteristics(ok)");

                        /* Valid QI to IAudioClock2 + Clock2::QueryInterface bad out/iid */
                        IUnknown *clk2 = NULL;
                        hr = IUnknown_QueryInterface(clk, &kIID_IAudioClock2, (void **)&clk2);
                        CHECK(hr == S_OK && clk2 != NULL, "Clock::QI(Clock2) hr=0x%08lx", (unsigned long)hr);
                        if (SUCCEEDED(hr) && clk2) {
                            CHECK(IUnknown_QueryInterface(clk2, &kIID_IAudioClock2, (void **)g_ro_page) == E_POINTER,
                                  "Clock2::QI(ro out)");
                            CHECK(IUnknown_QueryInterface(clk2, (const GUID *)g_na_page, &p) == E_POINTER,
                                  "Clock2::QI(na iid)");
                            IUnknown *clk_back = NULL;
                            CHECK(IUnknown_QueryInterface(clk2, &kIID_IAudioClock, (void **)&clk_back) == S_OK && clk_back != NULL,
                                  "Clock2::QI(Clock)");
                            if (clk_back) IUnknown_Release(clk_back);
                            IUnknown_Release(clk2);
                        }
                        IUnknown_Release(clk);
                    }

                    IUnknown *sc = NULL;
                    hr = ((pGetSvc)(*(void ***)ac)[14])(ac, &kIID_IAudioSessionControl, (void **)&sc);
                    CHECK(hr == S_OK && sc != NULL, "GetService(IAudioSessionControl) hr=0x%08lx", (unsigned long)hr);
                    if (SUCCEEDED(hr) && sc) {
                        void *p = NULL;
                        /* SessionControl::QueryInterface bad out / bad iid (rollback Meter/SimpleVolume/ChannelVolume) */
                        CHECK(IUnknown_QueryInterface(sc, &kIID_IAudioMeterInfo, (void **)g_ro_page) == E_POINTER,
                              "SessionControl::QI(Meter, ro)");
                        CHECK(IUnknown_QueryInterface(sc, &kIID_ISimpleAudioVolume, (void **)g_ro_page) == E_POINTER,
                              "SessionControl::QI(SimpleVol, ro)");
                        CHECK(IUnknown_QueryInterface(sc, &kIID_IChannelAudioVolume, (void **)g_na_page) == E_POINTER,
                              "SessionControl::QI(ChanVol, na)");
                        CHECK(IUnknown_QueryInterface(sc, (const GUID *)g_na_page, &p) == E_POINTER,
                              "SessionControl::QI(na iid)");

                        IUnknown *sv = NULL;
                        CHECK(IUnknown_QueryInterface(sc, &kIID_ISimpleAudioVolume, (void **)&sv) == S_OK && sv != NULL,
                              "SessionControl::QI(SimpleVol, ok)");
                        if (sv) IUnknown_Release(sv);

                        /* SessionControl::GetState = slot 3 */
                        typedef HRESULT (WINAPI *pGetState)(void *, int *);
                        int st = -1;
                        CHECK(((pGetState)(*(void ***)sc)[3])(sc, NULL) == (HRESULT)0x800706F4,
                              "SessionControl::GetState(NULL) == RPC_X_NULL_REF_POINTER");
                        CHECK(((pGetState)(*(void ***)sc)[3])(sc, (int *)g_ro_page) == E_POINTER,
                              "SessionControl::GetState(ro)");
                        CHECK(((pGetState)(*(void ***)sc)[3])(sc, &st) == S_OK && st >= 0,
                              "SessionControl::GetState(ok)");
                        IUnknown_Release(sc);
                    }
                }
            }
            IUnknown_Release(ac);
        }
        IUnknown_Release(dev);
    }
    IUnknown_Release(en);
}

/* ---- 2. D2D1 SVG d2d1_svg.cpp ---- */

static void test_d2d1_svg(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary(d2d1.dll)");
    if (!hd2d) return;

    static const GUID kIID_Factory = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
    static const GUID kIID_DC5     = { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };
    static const GUID kIID_SvgDoc  = { 0x86b88e4d, 0xafa4, 0x4d7b, { 0x88, 0xe4, 0x68, 0xa5, 0x1c, 0x4a, 0x0a, 0xec } };
    static const GUID kIID_SvgPaint = { 0xd59bab0a, 0x68a2, 0x455b, { 0xa5, 0xdc, 0x9e, 0xb2, 0x85, 0x4e, 0x24, 0x90 } };

    typedef HRESULT (WINAPI *pD2DCreateFactory)(int, REFIID, const void *, void **);
    pD2DCreateFactory fnFac = (pD2DCreateFactory)GetProcAddress(hd2d, "D2D1CreateFactory");
    IUnknown *fac = NULL;
    IWICImagingFactory *wic = NULL;
    if (!fnFac || fnFac(0, &kIID_Factory, NULL, (void **)&fac) != S_OK || !fac) {
        CHECK(0, "D2D1CreateFactory failed");
        return;
    }
    if (CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic) == S_OK && wic) {
        IWICBitmap *wb = NULL;
        if (IWICImagingFactory_CreateBitmap(wic, 32, 32, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb) == S_OK && wb) {
            typedef HRESULT (WINAPI *pCreateWicRT)(void *, IWICBitmap *, const void *, void **);
            struct { UINT32 type; UINT32 fmt; UINT32 alpha; float dx, dy; UINT32 usage; UINT32 minlvl; } props = { 0, 87, 1, 96.f, 96.f, 0, 0 };
            IUnknown *rt = NULL;
            HRESULT rt_hr = ((pCreateWicRT)(*(void ***)fac)[13])(fac, wb, &props, (void **)&rt);
            if (rt_hr == (HRESULT)0x8899000b) {
                /* No DXVK d3d11.dll in headless/nogpu run: skip GPU-backed SVG section cleanly */
            } else {
                CHECK(rt_hr == S_OK && rt != NULL, "CreateWicBitmapRenderTarget hr=0x%08lx", (unsigned long)rt_hr);
            }
            if (rt_hr == S_OK && rt) {
                IUnknown *dc5 = NULL;
                HRESULT dc_hr = IUnknown_QueryInterface(rt, &kIID_DC5, (void **)&dc5);
                CHECK(dc_hr == S_OK && dc5 != NULL, "QI(ID2D1DeviceContext5) hr=0x%08lx", (unsigned long)dc_hr);
                if (dc_hr == S_OK && dc5) {
                    const char *xml = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"64\" height=\"32\" fill=\"red\" opacity=\"0.5\"/>";
                    IStream *stm = NULL;
                    if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
                        ULONG wr = 0;
                        IStream_Write(stm, xml, (ULONG)strlen(xml), &wr);
                        LARGE_INTEGER z = { { 0, 0 } };
                        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

                        typedef struct { float w, h; } D2DSizeF_;
                        typedef HRESULT (WINAPI *pCreateSvg)(void *, IStream *, D2DSizeF_, IUnknown **);
                        D2DSizeF_ vp = { 64.f, 32.f };
                        IUnknown *doc = NULL;
                        HRESULT hr = ((pCreateSvg)(*(void ***)dc5)[115])(dc5, stm, vp, &doc);
                        CHECK(hr == S_OK && doc != NULL, "CreateSvgDocument hr=0x%08lx", (unsigned long)hr);
                        if (SUCCEEDED(hr) && doc) {
                            void *p = NULL;
                            /* Doc::QueryInterface */
                            CHECK(IUnknown_QueryInterface(doc, &kIID_SvgDoc, (void **)g_ro_page) == E_POINTER, "SvgDoc::QI(ro out)");
                            CHECK(IUnknown_QueryInterface(doc, &kIID_SvgDoc, (void **)g_na_page) == E_POINTER, "SvgDoc::QI(na out)");
                            CHECK(IUnknown_QueryInterface(doc, (const GUID *)g_na_page, &p) == E_POINTER, "SvgDoc::QI(na iid)");
                            IUnknown *doc2 = NULL;
                            CHECK(IUnknown_QueryInterface(doc, &kIID_SvgDoc, (void **)&doc2) == S_OK && doc2 == doc, "SvgDoc::QI(ok)");
                            if (doc2) IUnknown_Release(doc2);

                            /* Doc::GetFactory (slot 3) */
                            typedef void (WINAPI *pGetFactory)(void *, IUnknown **);
                            ((pGetFactory)(*(void ***)doc)[3])(doc, (IUnknown **)g_ro_page);
                            ((pGetFactory)(*(void ***)doc)[3])(doc, (IUnknown **)g_na_page);
                            IUnknown *got_fac = NULL;
                            ((pGetFactory)(*(void ***)doc)[3])(doc, &got_fac);
                            CHECK(got_fac != NULL, "SvgDoc::GetFactory(ok)");
                            if (got_fac) IUnknown_Release(got_fac);

                            /* Doc::GetViewportSize (slot 5, sret) */
                            typedef D2DSizeF_ *(WINAPI *pGetVp)(void *, D2DSizeF_ *);
                            ((pGetVp)(*(void ***)doc)[5])(doc, (D2DSizeF_ *)g_ro_page);
                            D2DSizeF_ got_vp = { 0.f, 0.f };
                            ((pGetVp)(*(void ***)doc)[5])(doc, &got_vp);
                            CHECK(got_vp.w == 64.f && got_vp.h == 32.f, "SvgDoc::GetViewportSize(ok) got=%g,%g", got_vp.w, got_vp.h);

                            /* Doc::GetRoot (slot 7) -> Elem::GetAttributeObj (slot 30) & GetAttributePod (slot 31) */
                            typedef void (WINAPI *pGetRoot)(void *, IUnknown **);
                            IUnknown *root = NULL;
                            ((pGetRoot)(*(void ***)doc)[7])(doc, &root);
                            CHECK(root != NULL, "SvgDoc::GetRoot");
                            if (root) {
                                typedef HRESULT (WINAPI *pGetAttrObj)(void *, const WCHAR *, const GUID *, void **);
                                typedef HRESULT (WINAPI *pGetAttrPod)(void *, const WCHAR *, UINT32, void *, UINT32);
                                CHECK(((pGetAttrObj)(*(void ***)root)[30])(root, L"fill", &kIID_SvgPaint, (void **)g_ro_page) == E_POINTER,
                                      "Elem::GetAttributeObj(ro out)");
                                CHECK(((pGetAttrObj)(*(void ***)root)[30])(root, L"fill", (const GUID *)g_na_page, &p) == E_INVALIDARG,
                                      "Elem::GetAttributeObj(na iid)");
                                IUnknown *paint = NULL;
                                CHECK(((pGetAttrObj)(*(void ***)root)[30])(root, L"fill", &kIID_SvgPaint, (void **)&paint) == S_OK && paint != NULL,
                                      "Elem::GetAttributeObj(ok)");
                                if (paint) IUnknown_Release(paint);

                                float op = 0.f;
                                CHECK(((pGetAttrPod)(*(void ***)root)[31])(root, L"opacity", 0 /* POD_FLOAT */, g_ro_page, sizeof(float)) == E_INVALIDARG,
                                      "Elem::GetAttributePod(ro out)");
                                CHECK(((pGetAttrPod)(*(void ***)root)[31])(root, L"opacity", 0 /* POD_FLOAT */, &op, sizeof(float)) == S_OK && op == 0.5f,
                                      "Elem::GetAttributePod(ok) op=%g", op);
                                IUnknown_Release(root);
                            }
                            IUnknown_Release(doc);
                        }
                        IStream_Release(stm);
                    }
                    IUnknown_Release(dc5);
                }
                IUnknown_Release(rt);
            }
            IWICBitmap_Release(wb);
        }
        IWICImagingFactory_Release(wic);
    }
    IUnknown_Release(fac);
}

/* ---- 3. DirectSound dsound_ds.cpp ---- */

typedef struct {
    DWORD dwSize, dwFlags, dwMinSecondarySampleRate, dwMaxSecondarySampleRate;
    DWORD dwPrimaryBuffers, dwMaxHwMixingAllBuffers, dwMaxHwMixingStaticBuffers, dwMaxHwMixingStreamingBuffers;
    DWORD dwFreeHwMixingAllBuffers, dwFreeHwMixingStaticBuffers, dwFreeHwMixingStreamingBuffers;
    DWORD dwMaxHw3DAllBuffers, dwMaxHw3DStaticBuffers, dwMaxHw3DStreamingBuffers;
    DWORD dwFreeHw3DAllBuffers, dwFreeHw3DStaticBuffers, dwFreeHw3DStreamingBuffers;
    DWORD dwTotalHwMemBytes, dwFreeHwMemBytes, dwMaxContigFreeHwMemBytes;
    DWORD dwUnlockTransferRateHwBuffers, dwPlayCpuOverheadSwBuffers;
    DWORD dwReserved1, dwReserved2;
} DSCAPS_;

typedef struct {
    DWORD dwSize, dwFlags, dwBufferBytes, dwReserved;
    WAVEFORMATEX *lpwfxFormat;
    GUID guid3DAlgorithm;
} DSBUFFERDESC_;

static void test_dsound(void)
{
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "LoadLibrary(dsound.dll)");
    if (!hds) return;
    typedef HRESULT (WINAPI *pDSCreate8)(const GUID *, IUnknown **, IUnknown *);
    pDSCreate8 fnCreate = (pDSCreate8)GetProcAddress(hds, "DirectSoundCreate8");
    CHECK(fnCreate != NULL, "GetProcAddress(DirectSoundCreate8)");
    if (!fnCreate) return;

    IUnknown *ds = NULL;
    HRESULT hr = fnCreate(NULL, &ds, NULL);
    CHECK(hr == S_OK && ds != NULL, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !ds) return;

    /* IDirectSound8 slots: 3=CreateSoundBuffer, 4=GetCaps, 5=DuplicateSoundBuffer, 6=SetCooperativeLevel */
    typedef HRESULT (WINAPI *pCreateBuf)(void *, const DSBUFFERDESC_ *, IUnknown **, IUnknown *);
    typedef HRESULT (WINAPI *pGetCaps)(void *, DSCAPS_ *);
    typedef HRESULT (WINAPI *pDupBuf)(void *, IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *pSetCoop)(void *, HWND, DWORD);

    CHECK(((pSetCoop)(*(void ***)ds)[6])(ds, GetDesktopWindow(), 1 /* DSSCL_NORMAL */) == S_OK, "DS::SetCooperativeLevel");

    /* GetCaps */
    CHECK(((pGetCaps)(*(void ***)ds)[4])(ds, NULL) == E_INVALIDARG, "DS::GetCaps(NULL)");
    CHECK(((pGetCaps)(*(void ***)ds)[4])(ds, (DSCAPS_ *)g_na_page) == E_INVALIDARG, "DS::GetCaps(na)");
    CHECK(((pGetCaps)(*(void ***)ds)[4])(ds, (DSCAPS_ *)g_ro_page) == E_INVALIDARG, "DS::GetCaps(ro)");
    DSCAPS_ caps;
    memset(&caps, 0, sizeof(caps));
    caps.dwSize = sizeof(caps);
    CHECK(((pGetCaps)(*(void ***)ds)[4])(ds, &caps) == S_OK && caps.dwPrimaryBuffers == 1, "DS::GetCaps(ok)");

    /* CreateSoundBuffer primary + bad out */
    DSBUFFERDESC_ pdesc;
    memset(&pdesc, 0, sizeof(pdesc));
    pdesc.dwSize = sizeof(pdesc);
    pdesc.dwFlags = 1 /* DSBCAPS_PRIMARYBUFFER */;
    CHECK(((pCreateBuf)(*(void ***)ds)[3])(ds, &pdesc, (IUnknown **)g_ro_page, NULL) == E_INVALIDARG,
          "DS::CreateSoundBuffer(primary, ro out)");
    CHECK(((pCreateBuf)(*(void ***)ds)[3])(ds, &pdesc, (IUnknown **)g_na_page, NULL) == E_INVALIDARG,
          "DS::CreateSoundBuffer(primary, na out)");
    IUnknown *prim = NULL;
    CHECK(((pCreateBuf)(*(void ***)ds)[3])(ds, &pdesc, &prim, NULL) == S_OK && prim != NULL,
          "DS::CreateSoundBuffer(primary, ok)");
    if (prim) IUnknown_Release(prim);

    /* CreateSoundBuffer secondary + bad desc/out */
    WAVEFORMATEX wfx;
    memset(&wfx, 0, sizeof(wfx));
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = 2;
    wfx.nSamplesPerSec = 44100;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = 4;
    wfx.nAvgBytesPerSec = 44100 * 4;

    DSBUFFERDESC_ sdesc;
    memset(&sdesc, 0, sizeof(sdesc));
    sdesc.dwSize = sizeof(sdesc);
    sdesc.dwFlags = 0x8 /* DSBCAPS_LOCSOFTWARE */;
    sdesc.dwBufferBytes = 4096;
    sdesc.lpwfxFormat = &wfx;

    CHECK(((pCreateBuf)(*(void ***)ds)[3])(ds, (const DSBUFFERDESC_ *)g_na_page, (IUnknown **)g_ro_page, NULL) == E_INVALIDARG,
          "DS::CreateSoundBuffer(na desc)");
    CHECK(((pCreateBuf)(*(void ***)ds)[3])(ds, &sdesc, (IUnknown **)g_ro_page, NULL) == E_INVALIDARG,
          "DS::CreateSoundBuffer(sec, ro out)");

    IUnknown *sec = NULL;
    CHECK(((pCreateBuf)(*(void ***)ds)[3])(ds, &sdesc, &sec, NULL) == S_OK && sec != NULL,
          "DS::CreateSoundBuffer(sec, ok)");
    if (sec) {
        CHECK(((pDupBuf)(*(void ***)ds)[5])(ds, sec, (IUnknown **)g_ro_page) == E_INVALIDARG,
              "DS::DuplicateSoundBuffer(ro out)");
        CHECK(((pDupBuf)(*(void ***)ds)[5])(ds, sec, (IUnknown **)g_na_page) == E_INVALIDARG,
              "DS::DuplicateSoundBuffer(na out)");
        IUnknown *dup = NULL;
        CHECK(((pDupBuf)(*(void ***)ds)[5])(ds, sec, &dup) == S_OK && dup != NULL,
              "DS::DuplicateSoundBuffer(ok)");
        if (dup) IUnknown_Release(dup);

        /* Concurrent VirtualProtect flip race on *out for CreateSoundBuffer & DuplicateSoundBuffer */
        void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(race_page != NULL, "DS race_page");
        if (race_page) {
            FlipArg fa = { race_page, 0, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
            for (int i = 0; i < 60; i++) {
                IUnknown **slot = (IUnknown **)race_page;
                HRESULT r = ((pCreateBuf)(*(void ***)ds)[3])(ds, &sdesc, slot, NULL);
                if (r == S_OK) {
                    flip_pause(&fa);
                    if (*slot) { IUnknown_Release(*slot); *slot = NULL; }
                    flip_resume(&fa);
                } else {
                    CHECK(r == E_INVALIDARG, "DS::CreateSoundBuffer race hr=0x%08lx", (unsigned long)r);
                }
                r = ((pDupBuf)(*(void ***)ds)[5])(ds, sec, slot);
                if (r == S_OK) {
                    flip_pause(&fa);
                    if (*slot) { IUnknown_Release(*slot); *slot = NULL; }
                    flip_resume(&fa);
                } else {
                    CHECK(r == E_INVALIDARG, "DS::DuplicateSoundBuffer race hr=0x%08lx", (unsigned long)r);
                }
            }
            InterlockedExchange(&fa.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            VirtualFree(race_page, 0, MEM_RELEASE);
        }
        IUnknown_Release(sec);
    }
    IUnknown_Release(ds);
}

/* ---- 4. NTDLL ntdll_proc_rtl.cpp: RtlMultipleAllocateHeap / FreeHeap ---- */

static void test_rtl_multiple_heap(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll)");
    if (!nt) return;

    typedef ULONG (WINAPI *pMultiAlloc)(HANDLE, ULONG, SIZE_T, ULONG, void **);
    typedef ULONG (WINAPI *pMultiFree)(HANDLE, ULONG, ULONG, void **);
    pMultiAlloc fnAlloc = (pMultiAlloc)GetProcAddress(nt, "RtlMultipleAllocateHeap");
    pMultiFree  fnFree  = (pMultiFree)GetProcAddress(nt, "RtlMultipleFreeHeap");
    CHECK(fnAlloc != NULL && fnFree != NULL, "GetProcAddress RtlMultipleAllocate/FreeHeap");
    if (!fnAlloc || !fnFree) return;

    HANDLE heap = GetProcessHeap();
    CHECK(fnAlloc(heap, 0, 64, 4, (void **)g_ro_page) == 0, "RtlMultipleAllocateHeap(ro)");
    CHECK(fnAlloc(heap, 0, 64, 4, (void **)g_na_page) == 0, "RtlMultipleAllocateHeap(na)");
    CHECK(fnFree(heap, 0, 4, (void **)g_na_page) == 0, "RtlMultipleFreeHeap(na)");

    /* Half-mapped array spanning RW -> NA page boundary: must return 0 without allocating/leaking */
    uint8_t *two = (uint8_t *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two != NULL, "VirtualAlloc 2 pages");
    if (two) {
        DWORD oldp = 0;
        VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
        void **edge = (void **)(two + 4096 - 2 * sizeof(void *));
        CHECK(fnAlloc(heap, 0, 64, 4, edge) == 0, "RtlMultipleAllocateHeap(boundary)");
        VirtualFree(two, 0, MEM_RELEASE);
    }

    void *ptrs[4] = { NULL, NULL, NULL, NULL };
    ULONG got = fnAlloc(heap, HEAP_ZERO_MEMORY, 64, 4, ptrs);
    CHECK(got == 4 && ptrs[0] && ptrs[3], "RtlMultipleAllocateHeap(ok) got=%lu", (unsigned long)got);
    ULONG freed = fnFree(heap, 0, got, ptrs);
    CHECK(freed == 4, "RtlMultipleFreeHeap(ok) freed=%lu", (unsigned long)freed);
}

/* ---- 5 & 6. OleAut32 oleaut32_var.cpp & oleaut32.cpp ---- */

static void test_oleaut32(void)
{
    DECIMAL d_in;
    memset(&d_in, 0, sizeof(d_in));
    d_in.scale = 2;
    d_in.sign = 0x80; /* -12.35 */
    d_in.Lo64 = 1235;
    DECIMAL d_out;

    /* Bad input / bad output probes */
    CHECK(VarDecNeg((DECIMAL *)g_na_page, &d_out) == E_INVALIDARG, "VarDecNeg(na in)");
    CHECK(VarDecNeg(&d_in, (DECIMAL *)g_ro_page) == E_INVALIDARG, "VarDecNeg(ro out)");
    CHECK(VarDecNeg(&d_in, &d_out) == S_OK && d_out.sign == 0 && d_out.Lo64 == 1235, "VarDecNeg(ok)");

    CHECK(VarDecAbs((DECIMAL *)g_na_page, &d_out) == E_INVALIDARG, "VarDecAbs(na in)");
    CHECK(VarDecAbs(&d_in, (DECIMAL *)g_ro_page) == E_INVALIDARG, "VarDecAbs(ro out)");
    CHECK(VarDecAbs(&d_in, &d_out) == S_OK && d_out.sign == 0 && d_out.Lo64 == 1235, "VarDecAbs(ok)");

    CHECK(VarDecFix((DECIMAL *)g_na_page, &d_out) == E_INVALIDARG, "VarDecFix(na in)");
    CHECK(VarDecFix(&d_in, (DECIMAL *)g_ro_page) == E_INVALIDARG, "VarDecFix(ro out)");
    CHECK(VarDecFix(&d_in, &d_out) == S_OK && d_out.sign == 0x80 && d_out.scale == 0 && d_out.Lo64 == 12, "VarDecFix(ok)");

    CHECK(VarDecInt((DECIMAL *)g_na_page, &d_out) == E_INVALIDARG, "VarDecInt(na in)");
    CHECK(VarDecInt(&d_in, (DECIMAL *)g_ro_page) == E_INVALIDARG, "VarDecInt(ro out)");
    CHECK(VarDecInt(&d_in, &d_out) == S_OK && d_out.sign == 0x80 && d_out.scale == 0 && d_out.Lo64 == 13, "VarDecInt(ok)");

    CHECK(VarDecRound((DECIMAL *)g_na_page, 1, &d_out) == E_INVALIDARG, "VarDecRound(na in)");
    CHECK(VarDecRound(&d_in, 1, (DECIMAL *)g_ro_page) == E_INVALIDARG, "VarDecRound(ro out)");
    CHECK(VarDecRound(&d_in, 5, (DECIMAL *)g_ro_page) == E_INVALIDARG, "VarDecRound(ro out, cDec>=scale)");
    CHECK(VarDecRound(&d_in, 1, &d_out) == S_OK && d_out.sign == 0x80 && d_out.scale == 1 && d_out.Lo64 == 124, "VarDecRound(ok)");

    CY cy_in, cy_out;
    cy_in.int64 = 123456; /* 12.3456 */
    CHECK(VarCyRound(cy_in, 2, (CY *)g_ro_page) == E_INVALIDARG, "VarCyRound(ro out)");
    CHECK(VarCyRound(cy_in, 5, (CY *)g_ro_page) == E_INVALIDARG, "VarCyRound(ro out, cDec>=4)");
    CHECK(VarCyRound(cy_in, 2, &cy_out) == S_OK && cy_out.int64 == 123500, "VarCyRound(ok)");

    double r8 = 0.0;
    CHECK(VarR8Pow(2.0, 3.0, (double *)g_ro_page) == E_INVALIDARG, "VarR8Pow(ro out)");
    CHECK(VarR8Pow(2.0, 3.0, &r8) == S_OK && r8 == 8.0, "VarR8Pow(ok)");

    CHECK(VarR8Round(1.25, 1, (double *)g_ro_page) == E_INVALIDARG, "VarR8Round(ro out)");
    CHECK(VarR8Round(1.25, 400, (double *)g_ro_page) == E_INVALIDARG, "VarR8Round(ro out, >308)");
    CHECK(VarR8Round(1.25, 1, &r8) == S_OK && r8 == 1.2, "VarR8Round(ok)");

    /* VectorFromBstr */
    BSTR b = SysAllocStringByteLen("ABCD", 4);
    CHECK(b != NULL, "SysAllocStringByteLen");
    if (b) {
        SAFEARRAY *psa = NULL;
        CHECK(VectorFromBstr(b, (SAFEARRAY **)g_ro_page) == E_INVALIDARG, "VectorFromBstr(ro ppsa)");
        CHECK(VectorFromBstr(b, (SAFEARRAY **)g_na_page) == E_INVALIDARG, "VectorFromBstr(na ppsa)");
        CHECK(VectorFromBstr((BSTR)((uint8_t *)g_na_page + 16), &psa) == E_INVALIDARG && psa == NULL, "VectorFromBstr(na bstr)");
        CHECK(VectorFromBstr(b, &psa) == S_OK && psa != NULL, "VectorFromBstr(ok)");
        if (psa) {
            void *data = NULL;
            CHECK(SafeArrayAccessData(psa, (void **)g_ro_page) == E_INVALIDARG, "SafeArrayAccessData(ro)");
            CHECK(SafeArrayAccessData(psa, (void **)g_na_page) == E_INVALIDARG, "SafeArrayAccessData(na)");
            CHECK(SafeArrayAccessData(psa, &data) == S_OK && data != NULL && memcmp(data, "ABCD", 4) == 0,
                  "SafeArrayAccessData(ok)");
            CHECK(SafeArrayUnaccessData(psa) == S_OK, "SafeArrayUnaccessData(ok)");

            /* Concurrent flip on SafeArrayAccessData out pointer: must NOT wedge cLocks */
            void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (race_page) {
                FlipArg fa = { race_page, 0, 0, 0 };
                HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
                for (int i = 0; i < 200; i++) {
                    HRESULT r = SafeArrayAccessData(psa, (void **)race_page);
                    if (r == S_OK) {
                        CHECK(SafeArrayUnaccessData(psa) == S_OK, "SafeArrayUnaccessData(race)");
                    } else {
                        CHECK(r == E_INVALIDARG, "SafeArrayAccessData race hr=0x%08lx", (unsigned long)r);
                    }
                }
                InterlockedExchange(&fa.stop, 1);
                WaitForSingleObject(th, INFINITE);
                CloseHandle(th);
                VirtualFree(race_page, 0, MEM_RELEASE);
            }
            /* If cLocks had wedged, SafeArrayDestroy would return DISP_E_ARRAYISLOCKED */
            CHECK(SafeArrayDestroy(psa) == S_OK, "SafeArrayDestroy after race (cLocks == 0)");
        }
        SysFreeString(b);
    }
}

/* ---- 7. Kernel32 kernel32_ext.cpp: SearchPathA & GetBinaryTypeW/A ---- */

static void test_kernel32_ext(void)
{
    char tmpdir[MAX_PATH] = { 0 };
    DWORD td = GetTempPathA(sizeof(tmpdir), tmpdir);
    CHECK(td > 0 && td < sizeof(tmpdir), "GetTempPathA");
    char fpath[MAX_PATH] = { 0 };
    snprintf(fpath, sizeof(fpath), "%sh65_av2_test_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA temp");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "hi", 2, &wr, NULL);
        CloseHandle(hf);
    }
    const char *fname = strrchr(fpath, '\\');
    fname = fname ? fname + 1 : fpath;

    /* SearchPathA bad inputs/outputs */
    char out[MAX_PATH] = { 0 };
    char *part = NULL;
    SetLastError(0);
    CHECK(SearchPathA(tmpdir, (const char *)g_na_page, NULL, sizeof(out), out, &part) == 0 &&
          GetLastError() == ERROR_NOACCESS, "SearchPathA(na file)");
    SetLastError(0);
    CHECK(SearchPathA((const char *)g_na_page, fname, NULL, sizeof(out), out, &part) == 0 &&
          GetLastError() == ERROR_NOACCESS, "SearchPathA(na path)");
    SetLastError(0);
    CHECK(SearchPathA(tmpdir, fname, (const char *)g_na_page, sizeof(out), out, &part) == 0 &&
          GetLastError() == ERROR_NOACCESS, "SearchPathA(na ext)");
    SetLastError(0);
    CHECK(SearchPathA(tmpdir, fname, NULL, sizeof(out), (char *)g_ro_page, &part) == 0 &&
          GetLastError() == ERROR_NOACCESS, "SearchPathA(ro buf)");
    SetLastError(0);
    CHECK(SearchPathA(tmpdir, fname, NULL, sizeof(out), out, (char **)g_ro_page) == 0 &&
          GetLastError() == ERROR_NOACCESS, "SearchPathA(ro part)");
    DWORD n = SearchPathA(tmpdir, fname, NULL, sizeof(out), out, &part);
    CHECK(n > 0 && part != NULL && _stricmp(part, fname) == 0, "SearchPathA(ok) n=%lu", (unsigned long)n);
    DeleteFileA(fpath);

    /* GetBinaryTypeW / GetBinaryTypeA */
    WCHAR exe_w[MAX_PATH] = { 0 };
    char  exe_a[MAX_PATH] = { 0 };
    CHECK(GetModuleFileNameW(NULL, exe_w, MAX_PATH) > 0, "GetModuleFileNameW");
    CHECK(GetModuleFileNameA(NULL, exe_a, MAX_PATH) > 0, "GetModuleFileNameA");

    DWORD btype = 999;
    SetLastError(0);
    CHECK(!GetBinaryTypeW((const WCHAR *)g_na_page, &btype) && GetLastError() == ERROR_NOACCESS,
          "GetBinaryTypeW(na name)");
    SetLastError(0);
    CHECK(!GetBinaryTypeW(exe_w, (DWORD *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "GetBinaryTypeW(ro type)");
    SetLastError(0);
    CHECK(!GetBinaryTypeA((const char *)g_na_page, &btype) && GetLastError() == ERROR_NOACCESS,
          "GetBinaryTypeA(na name)");
    SetLastError(0);
    CHECK(!GetBinaryTypeA(exe_a, (DWORD *)g_ro_page) && GetLastError() == ERROR_NOACCESS,
          "GetBinaryTypeA(ro type)");
    CHECK(GetBinaryTypeW(exe_w, &btype) &&
          btype == (sizeof(void *) == 8 ? SCS_64BIT_BINARY : SCS_32BIT_BINARY),
          "GetBinaryTypeW(ok) btype=%lu", (unsigned long)btype);
}

/* ---- 8. Shlwapi shlwapi_url.cpp: UrlFixupW ---- */

static void test_shlwapi_url(void)
{
    HMODULE hshl = LoadLibraryA("shlwapi.dll");
    CHECK(hshl != NULL, "LoadLibrary(shlwapi.dll)");
    if (!hshl) return;
    typedef HRESULT (WINAPI *pUrlFixupW)(const WCHAR *, WCHAR *, DWORD);
    pUrlFixupW fnFix = (pUrlFixupW)GetProcAddress(hshl, "UrlFixupW");
    CHECK(fnFix != NULL, "GetProcAddress(UrlFixupW)");
    if (!fnFix) return;

    WCHAR out[128] = { 0 };
    CHECK(fnFix((const WCHAR *)g_na_page, out, 128) == E_INVALIDARG, "UrlFixupW(na url)");
    CHECK(fnFix(L"htp://example.com", (WCHAR *)g_ro_page, 128) == E_POINTER, "UrlFixupW(ro out)");
    CHECK(fnFix(L"htp://example.com", (WCHAR *)g_na_page, 128) == E_POINTER, "UrlFixupW(na out)");
    CHECK(fnFix(L"htp://example.com", out, 128) == S_OK && wcscmp(out, L"http://example.com") == 0,
          "UrlFixupW(ok)");
}

/* ---- 9. Shlwapi shlwapi_com.cpp: SHPropertyBag_ReadBOOL post-callback fault ---- */

typedef struct {
    void **lpVtbl;
    LONG refs;
    void *target_page;
    VARIANT_BOOL val;
} EvilPropBag;

static HRESULT WINAPI evil_bag_qi(void *self, REFIID iid, void **out)
{
    static const GUID kIID_IPropertyBag = { 0x55272A00, 0x42CB, 0x11CE, { 0x81, 0x35, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51 } };
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IPropertyBag)) {
        *out = self;
        InterlockedIncrement(&((EvilPropBag *)self)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI evil_bag_addref(void *self) { return (ULONG)InterlockedIncrement(&((EvilPropBag *)self)->refs); }
static ULONG WINAPI evil_bag_release(void *self) { return (ULONG)InterlockedDecrement(&((EvilPropBag *)self)->refs); }
static HRESULT WINAPI evil_bag_read(void *self, LPCOLESTR name, VARIANT *v, void *errlog)
{
    (void)name; (void)errlog;
    EvilPropBag *b = (EvilPropBag *)self;
    if (b->target_page) {
        DWORD oldp = 0;
        VirtualProtect(b->target_page, 4096, PAGE_READONLY, &oldp);
    }
    v->vt = VT_BOOL;
    v->boolVal = b->val;
    return S_OK;
}
static HRESULT WINAPI evil_bag_write(void *self, LPCOLESTR name, VARIANT *v)
{
    (void)self; (void)name; (void)v;
    return E_NOTIMPL;
}

static void test_shlwapi_propbag_bool(void)
{
    HMODULE hshl = LoadLibraryA("shlwapi.dll");
    if (!hshl) return;
    typedef HRESULT (WINAPI *pReadBool)(IUnknown *, const WCHAR *, BOOL *);
    pReadBool fnReadBool = (pReadBool)GetProcAddress(hshl, (LPCSTR)(uintptr_t)534);
    CHECK(fnReadBool != NULL, "GetProcAddress(SHPropertyBag_ReadBOOL #534)");
    if (!fnReadBool) return;

    void *vtbl[5] = {
        (void *)evil_bag_qi,
        (void *)evil_bag_addref,
        (void *)evil_bag_release,
        (void *)evil_bag_read,
        (void *)evil_bag_write
    };
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "PropBag page");
    if (!page) return;

    EvilPropBag bag = { vtbl, 1, page, VARIANT_TRUE };
    HRESULT hr = fnReadBool((IUnknown *)&bag, L"flag", (BOOL *)page);
    CHECK(hr == E_INVALIDARG, "SHPropertyBag_ReadBOOL(post-callback RO) hr=0x%08lx", (unsigned long)hr);

    DWORD oldp = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &oldp);
    bag.target_page = NULL;
    BOOL val = FALSE;
    hr = fnReadBool((IUnknown *)&bag, L"flag", &val);
    CHECK(hr == S_OK && val == TRUE, "SHPropertyBag_ReadBOOL(TRUE) hr=0x%08lx val=%d", (unsigned long)hr, val);
    bag.val = VARIANT_FALSE;
    hr = fnReadBool((IUnknown *)&bag, L"flag", &val);
    CHECK(hr == S_OK && val == FALSE, "SHPropertyBag_ReadBOOL(FALSE) hr=0x%08lx val=%d", (unsigned long)hr, val);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ---- 10. MSCTF msctf.cpp: GetGUIDDescription + BSTR rollback ---- */

static void test_msctf_guid_desc(void)
{
    HMODULE hCtf = LoadLibraryA("msctf.dll");
    CHECK(hCtf != NULL, "LoadLibrary(msctf.dll)");
    if (!hCtf) return;
    typedef HRESULT (WINAPI *pCreateCat)(ITfCategoryMgr **);
    pCreateCat fnCreate = (pCreateCat)GetProcAddress(hCtf, "TF_CreateCategoryMgr");
    CHECK(fnCreate != NULL, "GetProcAddress(TF_CreateCategoryMgr)");
    if (!fnCreate) return;

    ITfCategoryMgr *cat = NULL;
    HRESULT hr = fnCreate(&cat);
    CHECK(hr == S_OK && cat != NULL, "TF_CreateCategoryMgr hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !cat) return;

    static const GUID kClsid = { 0xA1B2C3D4, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x65 } };
    static const GUID kGuid  = { 0xA1B2C3D4, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x66 } };
    CHECK(ITfCategoryMgr_RegisterGUIDDescription(cat, &kClsid, &kGuid, L"H65-Desc", 8) == S_OK, "RegisterGUIDDescription");
    CHECK(ITfCategoryMgr_GetGUIDDescription(cat, &kGuid, (BSTR *)g_ro_page) == E_INVALIDARG, "GetGUIDDescription(ro)");
    CHECK(ITfCategoryMgr_GetGUIDDescription(cat, &kGuid, (BSTR *)g_na_page) == E_INVALIDARG, "GetGUIDDescription(na)");
    BSTR desc = NULL;
    CHECK(ITfCategoryMgr_GetGUIDDescription(cat, &kGuid, &desc) == S_OK && desc != NULL && wcscmp(desc, L"H65-Desc") == 0,
          "GetGUIDDescription(ok)");
    if (desc) SysFreeString(desc);

    /* Concurrent flip race on pbstrDesc */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (race_page) {
        FlipArg fa = { race_page, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 100; i++) {
            BSTR *slot = (BSTR *)race_page;
            HRESULT r = ITfCategoryMgr_GetGUIDDescription(cat, &kGuid, slot);
            if (r == S_OK) {
                flip_pause(&fa);
                if (*slot) { SysFreeString(*slot); *slot = NULL; }
                flip_resume(&fa);
            } else {
                CHECK(r == E_INVALIDARG, "GetGUIDDescription race hr=0x%08lx", (unsigned long)r);
            }
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    ITfCategoryMgr_UnregisterGUIDDescription(cat, &kClsid, &kGuid);
    ITfCategoryMgr_Release(cat);
}

/* ---- 11. Shell32 shell32_pidl.cpp: SHELL32_Printjob_GetPidl + >256 WCHAR cap removal ---- */

static void test_shell32_printjob_pidl(void)
{
    HMODULE hsh = LoadLibraryA("shell32.dll");
    CHECK(hsh != NULL, "LoadLibrary(shell32.dll)");
    if (!hsh) return;
    typedef HRESULT (WINAPI *pPrintjobGetPidl)(const WCHAR *, DWORD, void **);
    pPrintjobGetPidl fnPidl = (pPrintjobGetPidl)GetProcAddress(hsh, "SHELL32_Printjob_GetPidl");
    CHECK(fnPidl != NULL, "GetProcAddress(SHELL32_Printjob_GetPidl)");
    if (!fnPidl) return;

    void *pidl = NULL;
    CHECK(fnPidl(L"PrinterA", 42, (void **)g_ro_page) == E_POINTER, "Printjob_GetPidl(ro ppidl)");
    CHECK(fnPidl(L"PrinterA", 42, (void **)g_na_page) == E_POINTER, "Printjob_GetPidl(na ppidl)");
    CHECK(fnPidl((const WCHAR *)g_na_page, 42, &pidl) == E_INVALIDARG && pidl == NULL, "Printjob_GetPidl(na printer)");

    /* H65-LIM-01: printer name > 256 WCHARs must NOT be truncated! */
    enum { LONG_LEN = 400 };
    WCHAR long_prn[LONG_LEN + 1];
    for (int i = 0; i < LONG_LEN; i++) long_prn[i] = (WCHAR)(L'A' + (i % 26));
    long_prn[LONG_LEN] = 0;

    HRESULT hr = fnPidl(long_prn, 777, &pidl);
    CHECK(hr == S_OK && pidl != NULL, "Printjob_GetPidl(400 WCHARs) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && pidl) {
        const uint8_t *b = (const uint8_t *)pidl;
        uint16_t cb = 0;
        DWORD jid = 0;
        memcpy(&cb, b, 2);
        memcpy(&jid, b + 2, 4);
        const WCHAR *name = (const WCHAR *)(b + 6);
        size_t expected_len = LONG_LEN + 4; /* "\777" */
        uint16_t expected_cb = (uint16_t)(6 + (expected_len + 1) * sizeof(WCHAR));
        CHECK(cb == expected_cb && jid == 777 && wcslen(name) == expected_len &&
              wcsncmp(name, long_prn, LONG_LEN) == 0 && wcscmp(name + LONG_LEN, L"\\777") == 0,
              "Printjob_GetPidl(400 WCHARs) parity cb=%u/%u len=%lu",
              (unsigned)cb, (unsigned)expected_cb, (unsigned long)wcslen(name));
        CoTaskMemFree(pidl);
    }

    /* Wire-format 16-bit SHITEMID::cb limit (> 0xFFFF bytes) must still reject with E_INVALIDARG */
    WCHAR huge_prn[33000];
    for (int i = 0; i < 32999; i++) huge_prn[i] = L'X';
    huge_prn[32999] = 0;
    pidl = (void *)(uintptr_t)0x1234;
    CHECK(fnPidl(huge_prn, 1, &pidl) == E_INVALIDARG && pidl == NULL, "Printjob_GetPidl(>64KiB wire limit)");

    /* Concurrent flip race on ppidl */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (race_page) {
        FlipArg fa = { race_page, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_prot_thread, &fa, 0, NULL);
        for (int i = 0; i < 100; i++) {
            void **slot = (void **)race_page;
            HRESULT r = fnPidl(long_prn, (DWORD)i, slot);
            if (r == S_OK) {
                flip_pause(&fa);
                if (*slot) { CoTaskMemFree(*slot); *slot = NULL; }
                flip_resume(&fa);
            } else {
                CHECK(r == E_POINTER, "Printjob_GetPidl race hr=0x%08lx", (unsigned long)r);
            }
        }
        InterlockedExchange(&fa.stop, 1);
        WaitForSingleObject(th, INFINITE);
        CloseHandle(th);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }
}

int main(void)
{
    init_bad_pages();
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_audio_clock_session();
    test_d2d1_svg();
    test_dsound();
    test_rtl_multiple_heap();
    test_oleaut32();
    test_kernel32_ext();
    test_shlwapi_url();
    test_shlwapi_propbag_bool();
    test_msctf_guid_desc();
    test_shell32_printjob_pidl();

    CoUninitialize();
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H65_P0_AV2_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H65_P0_AV2_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
