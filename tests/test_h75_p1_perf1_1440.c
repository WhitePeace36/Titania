/*
 * Focused dual-arch regression test for Bug Hunt 75 Domain-3 Perf Part A:
 *   - H75-PRF-02: IDWriteTextAnalyzer2::GetScriptProperties lock-free init + 0 BB0 XMM6-15 spills
 *   - H75-PRF-03: Hot COM QueryInterface (IMFMediaType, IAudioSessionControl, IMFPresentationClock,
 *                 IMFMediaSession, WIC Decoder/Frame/Encoder, DirectInput Device/DInput)
 *   - H75-PRF-04: WASAPI audio clock total_frames/read_time + WinRT exports
 *   - H75-PRF-05: DWrite FindLocaleName & FindFamilyName/GetMatchingFonts SBO + >64 heap fallback
 *   - H75-PRF-07: Security/SD/ACL/SID & ntdll Rtl* pure-canary TT_NOSP exports
 *   - H75-PRF-08/12: DXCore, DWM, Shlwapi, OLE PointerMoniker, CoQueryAuthenticationServices,
 *                    RPC/NDR warm exports & COM QIs
 *   - H75-PRF-11: Named pipe overlapped xpw reactor coalesced wakeup stress (zero lost wakeups)
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <aclapi.h>
#include <dwrite_3.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <audiopolicy.h>
#include <endpointvolume.h>
#include <wincodec.h>
#include <rpc.h>
#include <rpcasync.h>
#include <shlwapi.h>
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

static const GUID IID_Bogus_H75 = { 0x75757575, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x75 } };
static const GUID IID_IDirectInput8W_H75 = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID IID_IDirectInput8A_H75 = { 0xBF798030, 0x483A, 0x4DA2, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID IID_IDirectInputJoyConfig8_H75 = { 0xEB0D7DFA, 0x1990, 0x4F27, { 0xB4, 0xD6, 0xED, 0xF2, 0xEE, 0xC4, 0xA4, 0x4C } };
static const GUID IID_IDirectInputDevice8W_H75 = { 0x54D41081, 0xDC15, 0x4833, { 0xA4, 0x1B, 0x74, 0x8F, 0x73, 0xA3, 0x81, 0x79 } };
static const GUID IID_IDirectInputDevice8A_H75 = { 0x54D41080, 0xDC15, 0x4833, { 0xA4, 0x1B, 0x74, 0x8F, 0x73, 0xA3, 0x81, 0x79 } };
static const GUID GUID_SysKeyboard_H75 = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID IID_IDXCoreAdapterFactory_H75 = { 0x78ee5945, 0xc36e, 0x4b13, { 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06 } };
static const GUID IID_IDXCoreAdapterList_H75 = { 0x526c7776, 0x40e9, 0x459b, { 0xb7, 0x11, 0xf3, 0x2a, 0xd7, 0x6d, 0xfc, 0x28 } };
static const GUID IID_IDXCoreAdapter_H75 = { 0xf0db4c7f, 0xfe5a, 0x42a2, { 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e } };
static const GUID DXCORE_ADAPTER_ATTRIBUTE_D3D12_GRAPHICS_H75 = { 0x0c9ece4d, 0x2f6e, 0x4f01, { 0x8c, 0x96, 0xe8, 0x9e, 0x33, 0x1b, 0x47, 0xb1 } };
static const GUID IID_IMFTimer_H75 = { 0xe56e4cbd, 0x8f70, 0x49d8, { 0xa0, 0xf8, 0xed, 0xb3, 0xd6, 0xab, 0x9b, 0xf2 } };
static const GUID IID_IAudioMeterInformation_H75 = { 0xC02216F6, 0x8C67, 0x4B5B, { 0x9D, 0x00, 0xD0, 0x08, 0xE7, 0x3E, 0x00, 0x64 } };

/* =========================================================================
 * 1. H75-PRF-02 & H75-PRF-05: DirectWrite GetScriptProperties & Font Lookup
 * ========================================================================= */
typedef HRESULT (WINAPI *dwrite_create_factory_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

static DWORD WINAPI script_props_worker(LPVOID arg)
{
    IDWriteTextAnalyzer2 *ta2 = (IDWriteTextAnalyzer2 *)arg;
    for (int i = 0; i < 64; i++) {
        DWRITE_SCRIPT_ANALYSIS sa = { (UINT16)(i % 3), DWRITE_SCRIPT_SHAPES_DEFAULT };
        DWRITE_SCRIPT_PROPERTIES sp;
        memset(&sp, 0, sizeof(sp));
        HRESULT hr = E_FAIL;
        XMM_CHECK("DWriteTextAnalyzer2::GetScriptProperties(mt)",
                  hr = IDWriteTextAnalyzer2_GetScriptProperties(ta2, sa, &sp));
        CHECK(hr == S_OK, "GetScriptProperties(script=%u) hr=0x%08lx", (unsigned)sa.script, (unsigned long)hr);
    }
    return 0;
}

static void test_dwrite_prf02_prf05(void)
{
    HMODULE hdw = LoadLibraryA("dwrite.dll");
    CHECK(hdw != NULL, "LoadLibrary(dwrite.dll)");
    if (!hdw) return;
    dwrite_create_factory_t pCreate = (dwrite_create_factory_t)GetProcAddress(hdw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress(DWriteCreateFactory)");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(hr == S_OK && fac, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* H75-PRF-02: GetScriptProperties (lock-free atomic table + 0 BB0 XMM spills) */
    IDWriteTextAnalyzer *ta = NULL;
    hr = IDWriteFactory_CreateTextAnalyzer(fac, &ta);
    CHECK(hr == S_OK && ta, "CreateTextAnalyzer hr=0x%08lx", (unsigned long)hr);
    if (ta) {
        IDWriteTextAnalyzer2 *ta2 = NULL;
        hr = IDWriteTextAnalyzer_QueryInterface(ta, &IID_IDWriteTextAnalyzer2, (void **)&ta2);
        CHECK(hr == S_OK && ta2, "QI IDWriteTextAnalyzer2 hr=0x%08lx", (unsigned long)hr);
        if (ta2) {
            HANDLE th[2];
            th[0] = CreateThread(NULL, 0, script_props_worker, ta2, 0, NULL);
            th[1] = CreateThread(NULL, 0, script_props_worker, ta2, 0, NULL);
            if (th[0]) { WaitForSingleObject(th[0], 5000); CloseHandle(th[0]); }
            if (th[1]) { WaitForSingleObject(th[1], 5000); CloseHandle(th[1]); }

            DWRITE_SCRIPT_ANALYSIS sa_null = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT };
            XMM_CHECK("GetScriptProperties(NULL)",
                      hr = IDWriteTextAnalyzer2_GetScriptProperties(ta2, sa_null, NULL));
            CHECK(hr == E_INVALIDARG, "GetScriptProperties(NULL) hr=0x%08lx", (unsigned long)hr);

            DWRITE_SCRIPT_ANALYSIS sa_bad = { 0xFFFE, DWRITE_SCRIPT_SHAPES_DEFAULT };
            DWRITE_SCRIPT_PROPERTIES sp;
            XMM_CHECK("GetScriptProperties(invalid)",
                      hr = IDWriteTextAnalyzer2_GetScriptProperties(ta2, sa_bad, &sp));
            CHECK(hr == E_INVALIDARG, "GetScriptProperties(0xFFFE) hr=0x%08lx", (unsigned long)hr);
            IDWriteTextAnalyzer2_Release(ta2);
        }
        IDWriteTextAnalyzer_Release(ta);
    }

    /* H75-PRF-05: FindLocaleName + FindFamilyName + GetMatchingFonts (SBO + >64 heap fallback) */
    IDWriteFontCollection *coll = NULL;
    hr = IDWriteFactory_GetSystemFontCollection(fac, &coll, FALSE);
    CHECK(hr == S_OK && coll, "GetSystemFontCollection hr=0x%08lx", (unsigned long)hr);
    if (coll) {
        UINT32 fam_cnt = IDWriteFontCollection_GetFontFamilyCount(coll);
        CHECK(fam_cnt > 0, "GetFontFamilyCount=%u", (unsigned)fam_cnt);
        if (fam_cnt > 0) {
            IDWriteFontFamily *fam = NULL;
            hr = IDWriteFontCollection_GetFontFamily(coll, 0, &fam);
            CHECK(hr == S_OK && fam, "GetFontFamily(0) hr=0x%08lx", (unsigned long)hr);
            if (fam) {
                IDWriteLocalizedStrings *names = NULL;
                hr = IDWriteFontFamily_GetFamilyNames(fam, &names);
                CHECK(hr == S_OK && names, "GetFamilyNames hr=0x%08lx", (unsigned long)hr);
                if (names) {
                    UINT32 idx = 0; BOOL exists = FALSE;
                    XMM_CHECK("FindLocaleName(EN-US)",
                              hr = IDWriteLocalizedStrings_FindLocaleName(names, L"EN-US", &idx, &exists));
                    CHECK(hr == S_OK && exists == TRUE, "FindLocaleName(EN-US) hr=0x%08lx ex=%d", (unsigned long)hr, exists);

                    XMM_CHECK("FindLocaleName(long-missing)",
                              hr = IDWriteLocalizedStrings_FindLocaleName(names, L"zz-nonexistent-very-long-locale-name-test", &idx, &exists));
                    CHECK(hr == S_OK && exists == FALSE && idx == 0xFFFFFFFFu,
                          "FindLocaleName(missing) hr=0x%08lx ex=%d idx=0x%x", (unsigned long)hr, exists, (unsigned)idx);

                    WCHAR fname[128] = {0};
                    hr = IDWriteLocalizedStrings_GetString(names, 0, fname, 128);
                    CHECK(hr == S_OK && fname[0] != 0, "GetString(0) hr=0x%08lx", (unsigned long)hr);
                    if (hr == S_OK && fname[0]) {
                        /* Mixed-case lookup on SBO fast path */
                        WCHAR mixed[128];
                        for (size_t i = 0; i < 127 && fname[i]; i++) {
                            WCHAR c = fname[i];
                            if (i & 1) { if (c >= L'a' && c <= L'z') c -= 32; }
                            else       { if (c >= L'A' && c <= L'Z') c += 32; }
                            mixed[i] = c;
                            mixed[i + 1] = 0;
                        }
                        UINT32 fi = 0xDEAD; BOOL fex = FALSE;
                        XMM_CHECK("FindFamilyName(mixed)",
                                  hr = IDWriteFontCollection_FindFamilyName(coll, mixed, &fi, &fex));
                        CHECK(hr == S_OK && fex == TRUE && fi < fam_cnt,
                              "FindFamilyName(mixed) hr=0x%08lx ex=%d fi=%u", (unsigned long)hr, fex, (unsigned)fi);
                    }

                    /* >64 char family name exercises heap fallback */
                    WCHAR long_fam[104];
                    for (int i = 0; i < 100; i++) long_fam[i] = (i & 1) ? L'A' : L'z';
                    long_fam[100] = 0;
                    UINT32 lfi = 0; BOOL lex = TRUE;
                    XMM_CHECK("FindFamilyName(>64)",
                              hr = IDWriteFontCollection_FindFamilyName(coll, long_fam, &lfi, &lex));
                    CHECK(hr == S_OK && lex == FALSE && lfi == 0xFFFFFFFFu,
                          "FindFamilyName(>64) hr=0x%08lx ex=%d fi=0x%x", (unsigned long)hr, lex, (unsigned)lfi);

                    IDWriteLocalizedStrings_Release(names);
                }
                IDWriteFontFamily_Release(fam);
            }
        }
        IDWriteFontCollection_Release(coll);
    }
    IDWriteFactory_Release(fac);
}

/* =========================================================================
 * 2. H75-PRF-03: Hot COM QueryInterface (MFPlat, MFSession, WASAPI, WIC, DI)
 * ========================================================================= */
typedef HRESULT (WINAPI *mf_startup_t)(ULONG, DWORD);
typedef HRESULT (WINAPI *mf_shutdown_t)(void);
typedef HRESULT (WINAPI *mf_create_mt_t)(IMFMediaType **);
typedef HRESULT (WINAPI *mf_create_pclock_t)(IMFPresentationClock **);
typedef HRESULT (WINAPI *mf_create_session_t)(IMFAttributes *, IMFMediaSession **);
typedef HRESULT (WINAPI *di8_create_t)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);

static void test_mf_qi_prf03(void)
{
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmfplat != NULL && hmf != NULL, "LoadLibrary(mfplat/mf)");
    if (!hmfplat || !hmf) return;
    mf_startup_t pStart = (mf_startup_t)GetProcAddress(hmfplat, "MFStartup");
    mf_shutdown_t pShut = (mf_shutdown_t)GetProcAddress(hmfplat, "MFShutdown");
    mf_create_mt_t pMt = (mf_create_mt_t)GetProcAddress(hmfplat, "MFCreateMediaType");
    mf_create_pclock_t pClk = (mf_create_pclock_t)GetProcAddress(hmf, "MFCreatePresentationClock");
    mf_create_session_t pSess = (mf_create_session_t)GetProcAddress(hmf, "MFCreateMediaSession");
    if (!pStart || !pShut || !pMt || !pClk || !pSess) return;

    HRESULT hr = pStart(MF_VERSION, MFSTARTUP_NOSOCKET);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    /* MediaType::QueryInterface fast + video/audio cold + error */
    IMFMediaType *mt = NULL;
    hr = pMt(&mt);
    CHECK(hr == S_OK && mt, "MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
    if (mt) {
        void *p = NULL;
        XMM_CHECK("MediaType::QI(IMFMediaType)", hr = IMFMediaType_QueryInterface(mt, &IID_IMFMediaType, &p));
        CHECK(hr == S_OK && p, "MediaType QI self");
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("MediaType::QI(NULL)", hr = IMFMediaType_QueryInterface(mt, &IID_IUnknown, NULL));
        CHECK(hr == E_POINTER, "MediaType QI NULL hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("MediaType::QI(Video-unset)", hr = IMFMediaType_QueryInterface(mt, &IID_IMFVideoMediaType, &p));
        CHECK(hr == E_NOINTERFACE, "MediaType QI Video unset hr=0x%08lx", (unsigned long)hr);
        IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
        XMM_CHECK("MediaType::QI(Video-set)", hr = IMFMediaType_QueryInterface(mt, &IID_IMFVideoMediaType, &p));
        CHECK(hr == S_OK && p, "MediaType QI Video set hr=0x%08lx", (unsigned long)hr);
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("MediaType::QI(bogus)", hr = IMFMediaType_QueryInterface(mt, &IID_Bogus_H75, &p));
        CHECK(hr == E_NOINTERFACE, "MediaType QI bogus");
        IMFMediaType_Release(mt);
    }

    /* PresentationClock::QueryInterface fast + tear-offs */
    IMFPresentationClock *clk = NULL;
    hr = pClk(&clk);
    CHECK(hr == S_OK && clk, "MFCreatePresentationClock hr=0x%08lx", (unsigned long)hr);
    if (clk) {
        void *p = NULL;
        XMM_CHECK("PresentationClock::QI(self)", hr = IMFPresentationClock_QueryInterface(clk, &IID_IMFPresentationClock, &p));
        CHECK(hr == S_OK && p, "PClock QI self");
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("PresentationClock::QI(RateControl)", hr = IMFPresentationClock_QueryInterface(clk, &IID_IMFRateControl, &p));
        CHECK(hr == S_OK && p, "PClock QI RateControl");
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("PresentationClock::QI(Timer)", hr = IMFPresentationClock_QueryInterface(clk, &IID_IMFTimer_H75, &p));
        CHECK(hr == S_OK && p, "PClock QI Timer");
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("PresentationClock::QI(Shutdown)", hr = IMFPresentationClock_QueryInterface(clk, &IID_IMFShutdown, &p));
        CHECK(hr == S_OK && p, "PClock QI Shutdown");
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("PresentationClock::QI(bogus)", hr = IMFPresentationClock_QueryInterface(clk, &IID_Bogus_H75, &p));
        CHECK(hr == E_NOINTERFACE, "PClock QI bogus");
        IMFPresentationClock_Release(clk);
    }

    /* Session::QueryInterface fast + tear-offs */
    IMFMediaSession *sess = NULL;
    hr = pSess(NULL, &sess);
    CHECK(hr == S_OK && sess, "MFCreateMediaSession hr=0x%08lx", (unsigned long)hr);
    if (sess) {
        void *p = NULL;
        XMM_CHECK("Session::QI(self)", hr = IMFMediaSession_QueryInterface(sess, &IID_IMFMediaSession, &p));
        CHECK(hr == S_OK && p, "Session QI self");
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("Session::QI(GetService)", hr = IMFMediaSession_QueryInterface(sess, &IID_IMFGetService, &p));
        CHECK(hr == S_OK && p, "Session QI GetService");
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("Session::QI(RateControl)", hr = IMFMediaSession_QueryInterface(sess, &IID_IMFRateControl, &p));
        CHECK(hr == S_OK && p, "Session QI RateControl");
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("Session::QI(RateSupport)", hr = IMFMediaSession_QueryInterface(sess, &IID_IMFRateSupport, &p));
        CHECK(hr == S_OK && p, "Session QI RateSupport");
        if (p) IUnknown_Release((IUnknown *)p);
        XMM_CHECK("Session::QI(bogus)", hr = IMFMediaSession_QueryInterface(sess, &IID_Bogus_H75, &p));
        CHECK(hr == E_NOINTERFACE, "Session QI bogus");
        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
    }
    pShut();
}

static void test_audio_wic_dinput_prf03_04(void)
{
    /* WASAPI SessionControl::QI + AudioClock::GetPosition */
    IMMDeviceEnumerator *en = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    if (SUCCEEDED(hr) && en) {
        IMMDevice *dev = NULL;
        hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(en, eRender, eConsole, &dev);
        if (SUCCEEDED(hr) && dev) {
            IAudioClient *ac = NULL;
            hr = IMMDevice_Activate(dev, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&ac);
            if (SUCCEEDED(hr) && ac) {
                WAVEFORMATEX *wfx = NULL;
                if (SUCCEEDED(IAudioClient_GetMixFormat(ac, &wfx)) && wfx) {
                    hr = IAudioClient_Initialize(ac, AUDCLNT_SHAREMODE_SHARED, 0, 1000000, 0, wfx, NULL);
                    CoTaskMemFree(wfx);
                    if (SUCCEEDED(hr)) {
                        IAudioSessionControl *sc = NULL;
                        hr = IAudioClient_GetService(ac, &IID_IAudioSessionControl, (void **)&sc);
                        CHECK(hr == S_OK && sc, "GetService(IAudioSessionControl) hr=0x%08lx", (unsigned long)hr);
                        if (sc) {
                            void *p = NULL;
                            XMM_CHECK("SessionControl::QI(self)", hr = IAudioSessionControl_QueryInterface(sc, &IID_IAudioSessionControl, &p));
                            CHECK(hr == S_OK && p, "SC QI self");
                            if (p) IUnknown_Release((IUnknown *)p);
                            XMM_CHECK("SessionControl::QI(SimpleVol)", hr = IAudioSessionControl_QueryInterface(sc, &IID_ISimpleAudioVolume, &p));
                            CHECK(hr == S_OK && p, "SC QI SimpleVol");
                            if (p) IUnknown_Release((IUnknown *)p);
                            XMM_CHECK("SessionControl::QI(ChanVol)", hr = IAudioSessionControl_QueryInterface(sc, &IID_IChannelAudioVolume, &p));
                            CHECK(hr == S_OK && p, "SC QI ChanVol");
                            if (p) IUnknown_Release((IUnknown *)p);
                            XMM_CHECK("SessionControl::QI(Meter)", hr = IAudioSessionControl_QueryInterface(sc, &IID_IAudioMeterInformation_H75, &p));
                            CHECK(hr == S_OK && p, "SC QI Meter");
                            if (p) IUnknown_Release((IUnknown *)p);
                            XMM_CHECK("SessionControl::QI(bogus)", hr = IAudioSessionControl_QueryInterface(sc, &IID_Bogus_H75, &p));
                            CHECK(hr == E_NOINTERFACE, "SC QI bogus");
                            IAudioSessionControl_Release(sc);
                        }
                        IAudioClock *aclk = NULL;
                        if (SUCCEEDED(IAudioClient_GetService(ac, &IID_IAudioClock, (void **)&aclk)) && aclk) {
                            UINT64 pos = 0, qpc = 0;
                            XMM_CHECK("IAudioClock::GetPosition", hr = IAudioClock_GetPosition(aclk, &pos, &qpc));
                            CHECK(hr == S_OK, "IAudioClock::GetPosition hr=0x%08lx", (unsigned long)hr);
                            IAudioClock_Release(aclk);
                        }
                    }
                }
                IAudioClient_Release(ac);
            }
            IMMDevice_Release(dev);
        }
        IMMDeviceEnumerator_Release(en);
    }

    /* WIC Encoder/Decoder/Frame::QueryInterface */
    IWICImagingFactory *wic = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wic);
    CHECK(hr == S_OK && wic, "CoCreateInstance(WIC) hr=0x%08lx", (unsigned long)hr);
    if (wic) {
        IWICBitmapEncoder *enc = NULL;
        hr = IWICImagingFactory_CreateEncoder(wic, &GUID_ContainerFormatPng, NULL, &enc);
        CHECK(hr == S_OK && enc, "WIC CreateEncoder(PNG) hr=0x%08lx", (unsigned long)hr);
        if (enc) {
            void *p = NULL;
            XMM_CHECK("WIC Encoder::QI(self)", hr = IWICBitmapEncoder_QueryInterface(enc, &IID_IWICBitmapEncoder, &p));
            CHECK(hr == S_OK && p, "WIC Encoder QI self");
            if (p) IUnknown_Release((IUnknown *)p);
            XMM_CHECK("WIC Encoder::QI(bogus)", hr = IWICBitmapEncoder_QueryInterface(enc, &IID_Bogus_H75, &p));
            CHECK(hr == E_NOINTERFACE, "WIC Encoder QI bogus");

            IStream *stm = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
                if (SUCCEEDED(IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache))) {
                    IWICBitmapFrameEncode *fe = NULL;
                    if (SUCCEEDED(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL)) && fe) {
                        IWICBitmapFrameEncode_Initialize(fe, NULL);
                        IWICBitmapFrameEncode_SetSize(fe, 2, 2);
                        WICPixelFormatGUID pf = GUID_WICPixelFormat32bppBGRA;
                        IWICBitmapFrameEncode_SetPixelFormat(fe, &pf);
                        BYTE px[16] = { 0x11, 0x22, 0x33, 0xFF, 0x44, 0x55, 0x66, 0xFF, 0x77, 0x88, 0x99, 0xFF, 0xAA, 0xBB, 0xCC, 0xFF };
                        IWICBitmapFrameEncode_WritePixels(fe, 2, 8, sizeof(px), px);
                        IWICBitmapFrameEncode_Commit(fe);
                        IWICBitmapFrameEncode_Release(fe);
                    }
                    IWICBitmapEncoder_Commit(enc);
                }
                LARGE_INTEGER z = {{0}};
                IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
                IWICBitmapDecoder *dec = NULL;
                hr = IWICImagingFactory_CreateDecoderFromStream(wic, stm, NULL, WICDecodeMetadataCacheOnDemand, &dec);
                CHECK(hr == S_OK && dec, "WIC CreateDecoderFromStream hr=0x%08lx", (unsigned long)hr);
                if (dec) {
                    XMM_CHECK("WIC Decoder::QI(self)", hr = IWICBitmapDecoder_QueryInterface(dec, &IID_IWICBitmapDecoder, &p));
                    CHECK(hr == S_OK && p, "WIC Decoder QI self");
                    if (p) IUnknown_Release((IUnknown *)p);
                    XMM_CHECK("WIC Decoder::QI(bogus)", hr = IWICBitmapDecoder_QueryInterface(dec, &IID_Bogus_H75, &p));
                    CHECK(hr == E_NOINTERFACE, "WIC Decoder QI bogus");

                    IWICBitmapFrameDecode *fr = NULL;
                    hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
                    CHECK(hr == S_OK && fr, "WIC GetFrame(0) hr=0x%08lx", (unsigned long)hr);
                    if (fr) {
                        XMM_CHECK("WIC Frame::QI(self)", hr = IWICBitmapFrameDecode_QueryInterface(fr, &IID_IWICBitmapFrameDecode, &p));
                        CHECK(hr == S_OK && p, "WIC Frame QI self");
                        if (p) IUnknown_Release((IUnknown *)p);
                        XMM_CHECK("WIC Frame::QI(bogus)", hr = IWICBitmapFrameDecode_QueryInterface(fr, &IID_Bogus_H75, &p));
                        CHECK(hr == E_NOINTERFACE, "WIC Frame QI bogus");
                        IWICBitmapFrameDecode_Release(fr);
                    }
                    IWICBitmapDecoder_Release(dec);
                }
                IStream_Release(stm);
            }
            IWICBitmapEncoder_Release(enc);
        }
        IWICImagingFactory_Release(wic);
    }

    /* DirectInput8 DInput::InnerUnk::QI + DeviceT::QI */
    HMODULE hdi = LoadLibraryA("dinput8.dll");
    if (hdi) {
        di8_create_t pDi8 = (di8_create_t)GetProcAddress(hdi, "DirectInput8Create");
        if (pDi8) {
            IUnknown *diw = NULL;
            hr = pDi8(GetModuleHandleA(NULL), 0x0800, &IID_IDirectInput8W_H75, (void **)&diw, NULL);
            CHECK(hr == S_OK && diw, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
            if (diw) {
                void *p = NULL;
                XMM_CHECK("DInput::QI(8W)", hr = IUnknown_QueryInterface(diw, &IID_IDirectInput8W_H75, &p));
                CHECK(hr == S_OK && p, "DInput QI 8W");
                if (p) IUnknown_Release((IUnknown *)p);
                XMM_CHECK("DInput::QI(8A)", hr = IUnknown_QueryInterface(diw, &IID_IDirectInput8A_H75, &p));
                CHECK(hr == S_OK && p, "DInput QI 8A");
                if (p) IUnknown_Release((IUnknown *)p);
                XMM_CHECK("DInput::QI(JoyConfig8)", hr = IUnknown_QueryInterface(diw, &IID_IDirectInputJoyConfig8_H75, &p));
                CHECK(hr == S_OK && p, "DInput QI JoyConfig8");
                if (p) IUnknown_Release((IUnknown *)p);
                XMM_CHECK("DInput::QI(bogus)", hr = IUnknown_QueryInterface(diw, &IID_Bogus_H75, &p));
                CHECK(hr == E_NOINTERFACE, "DInput QI bogus");

                /* Call vtable slot 3 (CreateDevice) on IDirectInput8W */
                typedef HRESULT (WINAPI *create_dev_t)(void *, REFGUID, void **, IUnknown *);
                create_dev_t fn_cd = ((create_dev_t *)(*(void ***)diw))[3];
                IUnknown *dev = NULL;
                hr = fn_cd(diw, &GUID_SysKeyboard_H75, (void **)&dev, NULL);
                CHECK(hr == S_OK && dev, "IDirectInput8W::CreateDevice(SysKeyboard) hr=0x%08lx", (unsigned long)hr);
                if (dev) {
                    XMM_CHECK("DeviceT::QI(8W)", hr = IUnknown_QueryInterface(dev, &IID_IDirectInputDevice8W_H75, &p));
                    CHECK(hr == S_OK && p, "DeviceT QI 8W");
                    if (p) IUnknown_Release((IUnknown *)p);
                    XMM_CHECK("DeviceT::QI(8A)", hr = IUnknown_QueryInterface(dev, &IID_IDirectInputDevice8A_H75, &p));
                    CHECK(hr == S_OK && p, "DeviceT QI 8A");
                    if (p) IUnknown_Release((IUnknown *)p);
                    XMM_CHECK("DeviceT::QI(IUnknown)", hr = IUnknown_QueryInterface(dev, &IID_IUnknown, &p));
                    CHECK(hr == S_OK && p, "DeviceT QI IUnknown");
                    if (p) IUnknown_Release((IUnknown *)p);
                    XMM_CHECK("DeviceT::QI(bogus)", hr = IUnknown_QueryInterface(dev, &IID_Bogus_H75, &p));
                    CHECK(hr == E_NOINTERFACE, "DeviceT QI bogus");
                    IUnknown_Release(dev);
                }
                IUnknown_Release(diw);
            }
        }
    }
}

/* =========================================================================
 * 3. H75-PRF-07: Security / SD / ACL / SID / ntdll Rtl* Exports
 * ========================================================================= */
typedef LONG (WINAPI *rtl_init_sid_t)(void *, const SID_IDENTIFIER_AUTHORITY *, BYTE);
typedef LONG (__cdecl *rtl_init_sid_ex_t)(void *, const SID_IDENTIFIER_AUTHORITY *, BYTE, ...);
typedef void (WINAPI *rtl_copy_la_t)(ULONG, const LUID_AND_ATTRIBUTES *, LUID_AND_ATTRIBUTES *);
typedef LONG (WINAPI *rtl_query_acl_t)(PACL, void *, DWORD, DWORD);
typedef LONG (WINAPI *rtl_set_acl_t)(PACL, const void *, ULONG, ULONG);
typedef LONG (WINAPI *rtl_get_ctrl_t)(PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR_CONTROL, LPDWORD);
typedef LONG (WINAPI *rtl_get_owner_t)(PSECURITY_DESCRIPTOR, PSID *, PBOOLEAN);
typedef LONG (WINAPI *rtl_appx_ti_t)(HANDLE, BOOLEAN *);
typedef LONG (WINAPI *rtl_qpp_t)(const GUID *, ULONG_PTR *);
typedef void *(WINAPI *rtl_find_ace_t)(const ACL *, BYTE, ULONG *);

static void test_security_prf07(void)
{
    SECURITY_DESCRIPTOR sd;
    BOOL ok = FALSE;
    XMM_CHECK("InitializeSecurityDescriptor", ok = InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION));
    CHECK(ok, "InitializeSecurityDescriptor");

    BYTE acl_buf[128];
    PACL acl = (PACL)acl_buf;
    XMM_CHECK("InitializeAcl", ok = InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION));
    CHECK(ok, "InitializeAcl");

    BYTE sid_buf[68];
    SID_IDENTIFIER_AUTHORITY auth = SECURITY_WORLD_SID_AUTHORITY;
    XMM_CHECK("InitializeSid", ok = InitializeSid(sid_buf, &auth, 1));
    CHECK(ok, "InitializeSid");
    *GetSidSubAuthority(sid_buf, 0) = 0;

    CHECK(AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_READ, sid_buf), "AddAccessAllowedAce");
    void *ace = NULL;
    XMM_CHECK("GetAce", ok = GetAce(acl, 0, &ace));
    CHECK(ok && ace != NULL, "GetAce");

    XMM_CHECK("SetSecurityDescriptorDacl", ok = SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE));
    CHECK(ok, "SetSecurityDescriptorDacl");
    XMM_CHECK("SetSecurityDescriptorOwner", ok = SetSecurityDescriptorOwner(&sd, sid_buf, FALSE));
    CHECK(ok, "SetSecurityDescriptorOwner");
    XMM_CHECK("SetSecurityDescriptorGroup", ok = SetSecurityDescriptorGroup(&sd, sid_buf, FALSE));
    CHECK(ok, "SetSecurityDescriptorGroup");
    XMM_CHECK("SetSecurityDescriptorSacl", ok = SetSecurityDescriptorSacl(&sd, FALSE, NULL, FALSE));
    CHECK(ok, "SetSecurityDescriptorSacl");

    PSID out_sid = NULL; BOOL def = TRUE;
    XMM_CHECK("GetSecurityDescriptorOwner", ok = GetSecurityDescriptorOwner(&sd, &out_sid, &def));
    CHECK(ok && out_sid == sid_buf && !def, "GetSecurityDescriptorOwner");
    XMM_CHECK("GetSecurityDescriptorGroup", ok = GetSecurityDescriptorGroup(&sd, &out_sid, &def));
    CHECK(ok && out_sid == sid_buf && !def, "GetSecurityDescriptorGroup");
    SECURITY_DESCRIPTOR_CONTROL ctrl = 0; DWORD rev = 0;
    XMM_CHECK("GetSecurityDescriptorControl", ok = GetSecurityDescriptorControl(&sd, &ctrl, &rev));
    CHECK(ok && rev == 1 && (ctrl & SE_DACL_PRESENT), "GetSecurityDescriptorControl");
    XMM_CHECK("SetSecurityDescriptorControl", ok = SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED));
    CHECK(ok, "SetSecurityDescriptorControl");

    TRUSTEE_W tw;
    WCHAR tname[] = L"TestUser";
    XMM_CHECK("BuildTrusteeWithNameW", BuildTrusteeWithNameW(&tw, tname));
    int tf = 0; LPWSTR tn = NULL; int tt = 0;
    XMM_CHECK("GetTrusteeFormW", tf = (int)GetTrusteeFormW(&tw));
    XMM_CHECK("GetTrusteeNameW", tn = GetTrusteeNameW(&tw));
    XMM_CHECK("GetTrusteeTypeW", tt = (int)GetTrusteeTypeW(&tw));
    CHECK(tf == TRUSTEE_IS_NAME && tn == tname && tt == TRUSTEE_IS_UNKNOWN, "TrusteeW checks");

    EXPLICIT_ACCESS_W eaw;
    XMM_CHECK("BuildExplicitAccessWithNameW", BuildExplicitAccessWithNameW(&eaw, tname, GENERIC_READ, GRANT_ACCESS, NO_INHERITANCE));
    CHECK(eaw.grfAccessPermissions == GENERIC_READ, "BuildExplicitAccessWithNameW");

    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    if (hnt) {
        rtl_init_sid_t pInitSid = (rtl_init_sid_t)GetProcAddress(hnt, "RtlInitializeSid");
        rtl_init_sid_ex_t pInitSidEx = (rtl_init_sid_ex_t)GetProcAddress(hnt, "RtlInitializeSidEx");
        rtl_copy_la_t pCopyLa = (rtl_copy_la_t)GetProcAddress(hnt, "RtlCopyLuidAndAttributesArray");
        rtl_query_acl_t pQAcl = (rtl_query_acl_t)GetProcAddress(hnt, "RtlQueryInformationAcl");
        rtl_set_acl_t pSAcl = (rtl_set_acl_t)GetProcAddress(hnt, "RtlSetInformationAcl");
        rtl_get_ctrl_t pGCtrl = (rtl_get_ctrl_t)GetProcAddress(hnt, "RtlGetControlSecurityDescriptor");
        rtl_get_owner_t pGOwn = (rtl_get_owner_t)GetProcAddress(hnt, "RtlGetOwnerSecurityDescriptor");
        rtl_appx_ti_t pAppx = (rtl_appx_ti_t)GetProcAddress(hnt, "RtlAppxIsFileOwnedByTrustedInstaller");
        rtl_qpp_t pQpp = (rtl_qpp_t)GetProcAddress(hnt, "RtlQueryProtectedPolicy");
        rtl_find_ace_t pFindAce = (rtl_find_ace_t)GetProcAddress(hnt, "RtlFindAceByType");

        LONG st = -1;
        BYTE rsid[68] = {0};
        if (pInitSid) {
            XMM_CHECK("RtlInitializeSid", st = pInitSid(rsid, &auth, 1));
            CHECK(st == 0, "RtlInitializeSid st=0x%08lx", (unsigned long)st);
        }
        if (pInitSidEx) {
            XMM_CHECK("RtlInitializeSidEx", st = pInitSidEx(rsid, &auth, 2, (DWORD)18, (DWORD)42));
            CHECK(st == 0, "RtlInitializeSidEx st=0x%08lx", (unsigned long)st);
        }
        if (pCopyLa) {
            LUID_AND_ATTRIBUTES src[2] = { {{1, 2}, 3}, {{4, 5}, 6} }, dst[2] = {0};
            XMM_CHECK("RtlCopyLuidAndAttributesArray", pCopyLa(2, src, dst));
            CHECK(dst[1].Luid.LowPart == 4 && dst[1].Attributes == 6, "RtlCopyLuidAndAttributesArray");
        }
        if (pQAcl && pSAcl) {
            DWORD info[3] = {0};
            XMM_CHECK("RtlQueryInformationAcl", st = pQAcl(acl, info, sizeof(info), 2));
            CHECK(st == 0 && info[0] == 1, "RtlQueryInformationAcl st=0x%08lx cnt=%lu", (unsigned long)st, (unsigned long)info[0]);
            DWORD nrev = ACL_REVISION;
            XMM_CHECK("RtlSetInformationAcl", st = pSAcl(acl, &nrev, sizeof(nrev), 1));
            CHECK(st == 0, "RtlSetInformationAcl st=0x%08lx", (unsigned long)st);
        }
        if (pGCtrl) {
            SECURITY_DESCRIPTOR_CONTROL rc = 0; DWORD rrev = 0;
            XMM_CHECK("RtlGetControlSecurityDescriptor", st = pGCtrl(&sd, &rc, &rrev));
            CHECK(st == 0 && rrev == 1, "RtlGetControlSecurityDescriptor");
        }
        if (pGOwn) {
            PSID o = NULL; BOOLEAN bd = TRUE;
            XMM_CHECK("RtlGetOwnerSecurityDescriptor", st = pGOwn(&sd, &o, &bd));
            CHECK(st == 0 && o == sid_buf && !bd, "RtlGetOwnerSecurityDescriptor");
        }
        if (pAppx) {
            BOOLEAN owned = TRUE;
            XMM_CHECK("RtlAppxIsFileOwnedByTrustedInstaller", st = pAppx(NULL, &owned));
            CHECK(st == 0 && owned == FALSE, "RtlAppxIsFileOwnedByTrustedInstaller");
        }
        if (pQpp) {
            ULONG_PTR val = 99;
            XMM_CHECK("RtlQueryProtectedPolicy", st = pQpp(&IID_Bogus_H75, &val));
            CHECK(st != 0 && val == 0, "RtlQueryProtectedPolicy st=0x%08lx val=%lu", (unsigned long)st, (unsigned long)val);
        }
        if (pFindAce) {
            ULONG idx = 0; void *fa = NULL;
            XMM_CHECK("RtlFindAceByType", fa = pFindAce(acl, ACCESS_ALLOWED_ACE_TYPE, &idx));
            CHECK(fa != NULL && idx == 0, "RtlFindAceByType");
        }
    }
}

/* =========================================================================
 * 4. H75-PRF-08 & H75-PRF-12: DXCore, DWM, Shlwapi, OLE, RPC/NDR
 * ========================================================================= */
typedef HRESULT (WINAPI *dxcore_create_t)(REFIID, void **);
typedef HRESULT (WINAPI *dwm_transport_t)(BOOL *, BOOL *, DWORD *);

static void test_warm_exports_prf08(void)
{
    /* DXCore */
    HMODULE hdxc = LoadLibraryA("dxcore.dll");
    if (hdxc) {
        dxcore_create_t pFac = (dxcore_create_t)GetProcAddress(hdxc, "DXCoreCreateAdapterFactory");
        if (pFac) {
            IUnknown *fac = NULL;
            HRESULT hr = E_FAIL;
            XMM_CHECK("DXCoreCreateAdapterFactory", hr = pFac(&IID_IDXCoreAdapterFactory_H75, (void **)&fac));
            CHECK(hr == S_OK && fac, "DXCoreCreateAdapterFactory hr=0x%08lx", (unsigned long)hr);
            if (fac) {
                void *p = NULL;
                XMM_CHECK("DXCoreFactory::QI", hr = IUnknown_QueryInterface(fac, &IID_IDXCoreAdapterFactory_H75, &p));
                CHECK(hr == S_OK && p, "DXCoreFactory QI");
                if (p) IUnknown_Release((IUnknown *)p);
                /* CreateAdapterList (vtable slot 3) */
                typedef HRESULT (WINAPI *create_list_t)(void *, uint32_t, const GUID *, REFIID, void **);
                create_list_t fn_list = ((create_list_t *)(*(void ***)fac))[3];
                IUnknown *list = NULL;
                hr = fn_list(fac, 1, &DXCORE_ADAPTER_ATTRIBUTE_D3D12_GRAPHICS_H75, &IID_IDXCoreAdapterList_H75, (void **)&list);
                if (SUCCEEDED(hr) && list) {
                    XMM_CHECK("DXCoreList::QI", hr = IUnknown_QueryInterface(list, &IID_IDXCoreAdapterList_H75, &p));
                    CHECK(hr == S_OK && p, "DXCoreList QI");
                    if (p) IUnknown_Release((IUnknown *)p);
                    /* GetAdapterCount (slot 4) & GetAdapter (slot 3) */
                    typedef uint32_t (WINAPI *get_cnt_t)(void *);
                    typedef HRESULT (WINAPI *get_ad_t)(void *, uint32_t, REFIID, void **);
                    uint32_t cnt = ((get_cnt_t *)(*(void ***)list))[4](list);
                    if (cnt > 0) {
                        IUnknown *ad = NULL;
                        get_ad_t fn_ad = ((get_ad_t *)(*(void ***)list))[3];
                        XMM_CHECK("DXCoreList::GetAdapter", hr = fn_ad(list, 0, &IID_IDXCoreAdapter_H75, (void **)&ad));
                        if (SUCCEEDED(hr) && ad) {
                            XMM_CHECK("DXCoreAdapter::QI", hr = IUnknown_QueryInterface(ad, &IID_IDXCoreAdapter_H75, &p));
                            CHECK(hr == S_OK && p, "DXCoreAdapter QI");
                            if (p) IUnknown_Release((IUnknown *)p);
                            typedef BOOL (WINAPI *is_attr_t)(void *, const GUID *);
                            BOOL sup = FALSE;
                            XMM_CHECK("DXCoreAdapter::IsAttributeSupported",
                                      sup = ((is_attr_t *)(*(void ***)ad))[4](ad, &DXCORE_ADAPTER_ATTRIBUTE_D3D12_GRAPHICS_H75));
                            CHECK(sup == TRUE || sup == FALSE, "IsAttributeSupported");
                            IUnknown_Release(ad);
                        }
                    }
                    IUnknown_Release(list);
                }
                IUnknown_Release(fac);
            }
        }
    }

    /* DWM */
    HMODULE hdwm = LoadLibraryA("dwmapi.dll");
    if (hdwm) {
        dwm_transport_t pTr = (dwm_transport_t)GetProcAddress(hdwm, "DwmGetTransportAttributes");
        if (pTr) {
            BOOL rem = TRUE, conn = FALSE; DWORD gen = 0;
            HRESULT hr = E_FAIL;
            XMM_CHECK("DwmGetTransportAttributes", hr = pTr(&rem, &conn, &gen));
            CHECK(hr == S_OK && conn == TRUE && gen >= 1, "DwmGetTransportAttributes hr=0x%08lx", (unsigned long)hr);
        }
    }

    /* Shlwapi SHGetThreadRef */
    IUnknown *tref = (IUnknown *)(uintptr_t)0x1234;
    HRESULT hr = S_OK;
    XMM_CHECK("SHGetThreadRef", hr = SHGetThreadRef(&tref));
    CHECK(hr == E_NOINTERFACE && tref == NULL, "SHGetThreadRef hr=0x%08lx", (unsigned long)hr);

    /* OLE CoQueryAuthenticationServices + PointerMoniker */
    DWORD nauth = 0;
    SOLE_AUTHENTICATION_SERVICE *auths = NULL;
    XMM_CHECK("CoQueryAuthenticationServices", hr = CoQueryAuthenticationServices(&nauth, &auths));
    CHECK(hr == S_OK && nauth >= 1 && auths != NULL, "CoQueryAuthenticationServices hr=0x%08lx n=%lu", (unsigned long)hr, (unsigned long)nauth);
    if (auths) CoTaskMemFree(auths);

    IMoniker *pm = NULL;
    hr = CreatePointerMoniker(NULL, &pm);
    CHECK(hr == S_OK && pm, "CreatePointerMoniker hr=0x%08lx", (unsigned long)hr);
    if (pm) {
        IMoniker *cp = NULL;
        XMM_CHECK("PointerMoniker::CommonPrefixWith", hr = IMoniker_CommonPrefixWith(pm, pm, &cp));
        CHECK(hr == MK_S_US && cp == pm, "PointerMoniker CommonPrefixWith hr=0x%08lx", (unsigned long)hr);
        if (cp) IMoniker_Release(cp);
        IMoniker *comp = NULL;
        XMM_CHECK("PointerMoniker::ComposeWith(only_not_generic)", hr = IMoniker_ComposeWith(pm, pm, TRUE, &comp));
        CHECK(hr == MK_E_NEEDGENERIC && comp == NULL, "PointerMoniker ComposeWith hr=0x%08lx", (unsigned long)hr);
        IMoniker_Release(pm);
    }

    /* RPC / NDR */
    RPC_ASYNC_STATE as;
    memset(&as, 0, sizeof(as));
    RPC_STATUS rst = -1;
    XMM_CHECK("RpcAsyncInitializeHandle", rst = RpcAsyncInitializeHandle(&as, sizeof(as)));
    CHECK(rst == RPC_S_OK, "RpcAsyncInitializeHandle rst=%ld", (long)rst);

    GUID obj_g = IID_Bogus_H75, type_g = { 1, 2, 3, {4} };
    XMM_CHECK("RpcObjectInqType", rst = RpcObjectInqType(&obj_g, &type_g));
    CHECK(rst == RPC_S_OK && type_g.Data1 == 0, "RpcObjectInqType rst=%ld", (long)rst);
}

/* =========================================================================
 * 5. H75-PRF-11: Named Pipe Overlapped Reactor Coalesced Wakeup Stress
 * ========================================================================= */
static void test_pipe_reactor_coalesce_prf11(void)
{
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_h75_prf11_%lu", (unsigned long)GetCurrentProcessId());
    for (int iter = 0; iter < 16; iter++) {
        HANDLE srv = CreateNamedPipeA(
            pname,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe iter=%d", iter);
        if (srv == INVALID_HANDLE_VALUE) break;

        HANDLE ev_c = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev_r = CreateEventA(NULL, TRUE, FALSE, NULL);
        OVERLAPPED ov_c = {0}, ov_r = {0};
        ov_c.hEvent = ev_c;
        ov_r.hEvent = ev_r;

        BOOL c_ok = ConnectNamedPipe(srv, &ov_c);
        DWORD c_err = c_ok ? 0 : GetLastError();
        CHECK(c_ok || c_err == ERROR_IO_PENDING || c_err == ERROR_PIPE_CONNECTED,
              "ConnectNamedPipe err=%lu", (unsigned long)c_err);

        HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFile(pipe) iter=%d", iter);
        if (cli != INVALID_HANDLE_VALUE) {
            if (!c_ok && c_err == ERROR_IO_PENDING) {
                DWORD wr = WaitForSingleObject(ev_c, 3000);
                CHECK(wr == WAIT_OBJECT_0, "ConnectNamedPipe wait=%lu iter=%d", (unsigned long)wr, iter);
            }
            char rbuf[32] = {0};
            DWORD got = 0;
            BOOL r_ok = ReadFile(srv, rbuf, sizeof(rbuf), &got, &ov_r);
            DWORD r_err = r_ok ? 0 : GetLastError();
            if (!r_ok && r_err == ERROR_IO_PENDING) {
                if (iter & 1) {
                    /* Exercise cancel wakeup path */
                    CHECK(CancelIoEx(srv, &ov_r), "CancelIoEx iter=%d", iter);
                    DWORD wr = WaitForSingleObject(ev_r, 3000);
                    CHECK(wr == WAIT_OBJECT_0, "ReadFile cancel wait=%lu iter=%d", (unsigned long)wr, iter);
                } else {
                    const char msg[] = "h75-prf11-ok";
                    DWORD sent = 0;
                    OVERLAPPED ov_w = {0};
                    ov_w.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                    BOOL w_ok = WriteFile(cli, msg, sizeof(msg), &sent, &ov_w);
                    if (!w_ok && GetLastError() == ERROR_IO_PENDING)
                        GetOverlappedResult(cli, &ov_w, &sent, TRUE);
                    CloseHandle(ov_w.hEvent);
                    DWORD wr = WaitForSingleObject(ev_r, 3000);
                    CHECK(wr == WAIT_OBJECT_0, "ReadFile data wait=%lu iter=%d", (unsigned long)wr, iter);
                    BOOL gor = GetOverlappedResult(srv, &ov_r, &got, FALSE);
                    CHECK(gor && got == sizeof(msg) && memcmp(rbuf, msg, sizeof(msg)) == 0,
                          "ReadFile data mismatch iter=%d got=%lu", iter, (unsigned long)got);
                }
            }
            CloseHandle(cli);
        }
        CloseHandle(ev_r);
        CloseHandle(ev_c);
        CloseHandle(srv);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_dwrite_prf02_prf05();
    test_mf_qi_prf03();
    test_audio_wic_dinput_prf03_04();
    test_security_prf07();
    test_warm_exports_prf08();
    test_pipe_reactor_coalesce_prf11();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H75_P1_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "TEST_H75_P1_PERF1_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
