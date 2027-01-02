/*
 * Focused dual-arch regression test for Bug Hunt 87 P3 COM19 (H84-AV-12 Part 19):
 * Fault-safe COM/pointer/scalar/struct out-parameter clears & publishes + safe
 * SysvScopedLock sweep across src/mfsinks.cpp, src/dshow_render.cpp, and src/com_runtime.cpp.
 *
 * Verifies:
 *   1. mfsinks.cpp: MFCreateWAVEMediaSink / MFCreateMPEG4MediaSink (ArchiveMediaSink incl.
 *      GetStreamSinkCount:4983, GetStreamSinkByIndex/ById, GetPresentationClock,
 *      ArchiveTypeHandler, ArchiveSinkGetService), MFCreateVideoRenderer /
 *      MFCreateVideoRendererActivate (DisplayControl multi-out non-clobber),
 *      MFCreateAudioRenderer / MFCreateAudioRendererActivate (AudioVolume, StreamVolume,
 *      SarAudioPolicy, SinkTimeSource multi-out, SinkRateSupport, StreamSink, TypeHandler),
 *      MFCreateSampleGrabberSinkActivate.
 *   2. dshow_render.cpp: CLSID_VideoRenderer (IVideoWindow, IBasicVideo, IDirectDrawVideo,
 *      IQualProp, IOverlay), CLSID_VideoMixingRenderer9 (IVMRFilterConfig9,
 *      IVMRWindowlessControl9, IAMCertifiedOutputProtection::KeyExchange multi-out,
 *      IVMRDeinterlaceControl9, IVMRMonitorConfig9, IVMRMixerControl9),
 *      CLSID_EnhancedVideoRenderer (IEVRFilterConfig, IMFGetService, IMFVideoDisplayControl),
 *      CLSID_DSoundRender (IBasicAudio, IAMDirectSound, IDirectSound3DBuffer),
 *      CLSID_NullRenderer.
 *   3. com_runtime.cpp: CoGetClassObject, CoCreateInstance, CoCreateInstanceEx,
 *      CoRegisterClassObject, CLSID_GlobalOptions (IGlobalOptions::Query),
 *      GetRunningObjectTable + IRunningObjectTable + IEnumMoniker,
 *      CreateBindCtx + IBindCtx + IEnumString, RegisterActiveObject / GetActiveObject,
 *      twinui / firewallapi / clbcatq DllGetClassObject & GetCatalogObject.
 *   4. NULL, PAGE_READONLY, PAGE_NOACCESS out-params, multi-out non-clobber, zero COM
 *      refcount leaks, RO page untouched, and x64 XMM6-15 preservation.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <setjmp.h>

static int g_checks = 0;
static int g_fails = 0;
static jmp_buf g_av_jmp;
static volatile LONG g_av_armed = 0;
static volatile DWORD g_av_code = 0;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (g_av_armed && ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_armed = 0;
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define CHECK_RAISES_AV(expr, fmt, ...) do { \
    g_av_code = 0; \
    if (setjmp(g_av_jmp) == 0) { \
        g_av_armed = 1; \
        (void)(expr); \
        g_av_armed = 0; \
    } \
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, fmt, ##__VA_ARGS__); \
} while (0)

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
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
#define XMM_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_BEGIN() do {
#define XMM_END(tag) } while (0)
#endif

static uint8_t *g_ro_page = NULL;
static uint8_t *g_na_page = NULL;

static ULONG peek_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void check_qi(const char *tag, IUnknown *u, const IID *iid)
{
    ULONG base = peek_refcount(u);
    void *rw = (void *)(uintptr_t)0xDEADBEEFu;
    HRESULT hr;

    XMM_BEGIN();
    hr = IUnknown_QueryInterface(u, iid, NULL);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NULL) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = IUnknown_QueryInterface(u, iid, (void **)g_ro_page);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(RO) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = IUnknown_QueryInterface(u, iid, (void **)g_na_page);
    XMM_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NA) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NA) ref leak %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);

    XMM_BEGIN();
    hr = IUnknown_QueryInterface(u, iid, &rw);
    XMM_END(tag);
    CHECK(hr == S_OK && rw != NULL, "%s QI(RW) hr=0x%08lx ptr=%p", tag, (unsigned long)hr, rw);
    if (SUCCEEDED(hr) && rw) IUnknown_Release((IUnknown *)rw);
    CHECK(peek_refcount(u) == base, "%s QI(RW)+Rel ref %lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);
}

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

/* ---- MF GUIDs ---- */
DEF_GUID(T_IID_IMFMediaSink,            0x6ef2a660, 0x47c0, 0x4666, 0xb1, 0x3d, 0xcb, 0xb7, 0x17, 0xf2, 0xfa, 0x2c);
DEF_GUID(T_IID_IMFStreamSink,           0x0a97b3cf, 0x8e7c, 0x4a3d, 0x8f, 0x8c, 0x0c, 0x84, 0x3d, 0xc2, 0x47, 0xfb);
DEF_GUID(T_IID_IMFMediaTypeHandler,     0xe93dcf6c, 0x4b07, 0x4e1e, 0x81, 0x23, 0xaa, 0x16, 0xed, 0x6e, 0xad, 0xf5);
DEF_GUID(T_IID_IMFGetService,           0xfa993888, 0x4383, 0x415a, 0xa9, 0x30, 0xdd, 0x47, 0x2a, 0x8c, 0xf6, 0xf7);
DEF_GUID(T_IID_IMFSimpleAudioVolume,    0x089edf13, 0xcf71, 0x4338, 0x8d, 0x13, 0x9e, 0x56, 0x9d, 0xbd, 0xc3, 0x19);
DEF_GUID(T_IID_IMFAudioStreamVolume,    0x76b1bbdb, 0x4ec8, 0x4f36, 0xb1, 0x06, 0x70, 0xa9, 0x31, 0x6d, 0xf5, 0x93);
DEF_GUID(T_IID_IMFAudioPolicy,          0xa0638c2b, 0x6465, 0x4395, 0x9a, 0xe7, 0xa3, 0x21, 0xa9, 0xfd, 0x28, 0x56);
DEF_GUID(T_IID_IMFPresentationTimeSrc,  0x7ff12cce, 0xf76f, 0x41c2, 0x86, 0x3b, 0x16, 0x66, 0xc8, 0xe5, 0xe1, 0x39);
DEF_GUID(T_IID_IMFRateSupport,          0x0a9ccdbc, 0xd797, 0x4563, 0x96, 0x67, 0x94, 0xec, 0x5d, 0x79, 0x29, 0x2d);
DEF_GUID(T_IID_IMFVideoDisplayControl,  0xa490b1e4, 0xab84, 0x4d31, 0xa1, 0xb2, 0x18, 0x1e, 0x03, 0xb1, 0x07, 0x7a);
DEF_GUID(T_MR_POLICY_VOLUME_SERVICE,    0x1abaa2ac, 0x9d3b, 0x47c6, 0xab, 0x48, 0xc5, 0x95, 0x06, 0xde, 0x78, 0x4d);
DEF_GUID(T_MR_VIDEO_RENDER_SERVICE,     0x1092a86c, 0xab1a, 0x459a, 0xa3, 0x36, 0x83, 0x1f, 0xbc, 0x4d, 0x11, 0xff);
DEF_GUID(T_MR_STREAM_VOLUME_SERVICE,    0xf8b5fa2f, 0x32ef, 0x46f5, 0xb1, 0x72, 0x13, 0x21, 0x21, 0x2f, 0xb2, 0xc4);
DEF_GUID(T_MR_AUDIO_POLICY_SERVICE,     0x911fd737, 0x6775, 0x4ab0, 0xa6, 0x14, 0x29, 0x78, 0x62, 0xfd, 0xac, 0x88);
DEF_GUID(T_MF_MT_MAJOR_TYPE,            0x48eba18e, 0xf8c9, 0x4687, 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f);
DEF_GUID(T_MF_MT_SUBTYPE,               0xf7e34c9a, 0x42e8, 0x4714, 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5);
DEF_GUID(T_MFMediaType_Audio,           0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEF_GUID(T_MFAudioFormat_PCM,           0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEF_GUID(T_MFAudioFormat_AAC,           0x00001610, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEF_GUID(T_MF_MT_AUDIO_NUM_CHANNELS,    0x37e48bf5, 0x645e, 0x4c5b, 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a);
DEF_GUID(T_MF_MT_AUDIO_SAMPLES_PER_SEC, 0x5faeeae7, 0x0290, 0x4c31, 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba);
DEF_GUID(T_MF_MT_AUDIO_BITS_PER_SAMPLE, 0xf2deb57f, 0x40fa, 0x4764, 0xaa, 0x33, 0xed, 0x4f, 0x2d, 0x1f, 0xf6, 0x69);

/* ---- DirectShow GUIDs ---- */
DEF_GUID(T_CLSID_VideoRenderer,         0x70e102b0, 0x5556, 0x11ce, 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEF_GUID(T_CLSID_VideoMixingRenderer9,  0x51b4abf3, 0x748f, 0x4e3b, 0xa2, 0x76, 0xc8, 0x28, 0x33, 0x0e, 0x92, 0x6a);
DEF_GUID(T_CLSID_EnhancedVideoRenderer, 0xfa10746c, 0x9b63, 0x4b6c, 0xbc, 0x49, 0xfc, 0x30, 0x0e, 0xa5, 0xf2, 0x56);
DEF_GUID(T_CLSID_DSoundRender,          0x79376820, 0x07d0, 0x11cf, 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67);
DEF_GUID(T_CLSID_NullRenderer,          0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEF_GUID(T_IID_IBasicAudio,             0x56a868b3, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEF_GUID(T_IID_IVideoWindow,            0x56a868b4, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEF_GUID(T_IID_IBasicVideo,             0x56a868b5, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEF_GUID(T_IID_IOverlay,                0x56a868a1, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEF_GUID(T_IID_IVMRFilterConfig9,       0x5a804648, 0x4f66, 0x4867, 0x9c, 0x43, 0x4f, 0x5c, 0x82, 0x2c, 0xf1, 0xb8);
DEF_GUID(T_IID_IVMRWindowlessControl9,  0x8f537d09, 0xf85e, 0x4414, 0xb2, 0x3b, 0x50, 0x2e, 0x54, 0xc7, 0x99, 0x27);
DEF_GUID(T_IID_IVMRMixerControl9,       0x1a777eaa, 0x47c8, 0x4930, 0xb2, 0xc9, 0x8f, 0xee, 0x1c, 0x1b, 0x0f, 0x3b);
DEF_GUID(T_IID_IEVRFilterConfig,        0x83e91e85, 0x82c1, 0x4ea7, 0x80, 0x1d, 0x85, 0xdc, 0x50, 0xb7, 0x50, 0x86);
DEF_GUID(T_IID_IDirectDrawVideo,        0x36d39eb0, 0xdd75, 0x11ce, 0xbf, 0x0e, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEF_GUID(T_IID_IQualProp,               0x1bd0ecb0, 0xf8e2, 0x11ce, 0xaa, 0xc6, 0x00, 0x20, 0xaf, 0x0b, 0x99, 0xa3);
DEF_GUID(T_IID_IAMCertifiedOutputProt,  0x6feded3e, 0x0ff1, 0x4901, 0xa2, 0xf1, 0x43, 0xf7, 0x01, 0x2c, 0x85, 0x15);
DEF_GUID(T_IID_IVMRDeinterlaceControl9, 0xa215fb8d, 0x13c2, 0x4f7f, 0x99, 0x3c, 0x00, 0x3d, 0x62, 0x71, 0xa4, 0x59);
DEF_GUID(T_IID_IVMRMonitorConfig9,      0x46c2e457, 0x8ba0, 0x4eef, 0xb8, 0x0b, 0x06, 0x80, 0xf0, 0x97, 0x87, 0x49);
DEF_GUID(T_IID_IAMDirectSound,          0x546f4260, 0xd53e, 0x11cf, 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
DEF_GUID(T_IID_IDirectSound3DBuffer,    0x279afa86, 0x4981, 0x11ce, 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60);

/* ---- COM runtime GUIDs ---- */
DEF_GUID(T_CLSID_GlobalOptions,         0x0000034b, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(T_IID_IGlobalOptions,          0x0000015b, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEF_GUID(T_CLSID_NetFwMgr,              0x304ce942, 0x6e39, 0x40d8, 0x94, 0x3a, 0xb9, 0x13, 0xc4, 0x0c, 0x9c, 0xd4);
DEF_GUID(T_CLSID_TwinUI_Aam,            0x45ba127d, 0x10a8, 0x46ea, 0x8a, 0xb7, 0x56, 0xea, 0x90, 0x78, 0x94, 0x3c);
DEF_GUID(T_CLSID_DummyReg,              0x99887766, 0x5544, 0x3322, 0x11, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x19);

/* ---- Minimal C vtables ---- */
typedef struct { float left, top, right, bottom; } T_MFNormRect;

typedef struct T_IMFAttributes { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad1[18]; /* 3..20: GetItem..DeleteAllItems */
    HRESULT (WINAPI *SetUINT32)(void *, REFGUID, UINT32);
    void   *pad2[2];  /* 22..23: SetUINT64, SetDouble */
    HRESULT (WINAPI *SetGUID)(void *, REFGUID, REFGUID);
} *v; } T_IMFAttributes;

typedef struct T_IMFActivate { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad[30]; /* IMFAttributes has 30 methods after IUnknown (3..32) */
    HRESULT (WINAPI *ActivateObject)(void *, REFIID, void **);
    HRESULT (WINAPI *ShutdownObject)(void *);
    HRESULT (WINAPI *DetachObject)(void *);
} *v; } T_IMFActivate;

typedef struct T_IMFMediaSink { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCharacteristics)(void *, DWORD *);
    HRESULT (WINAPI *AddStreamSink)(void *, DWORD, void *, void **);
    HRESULT (WINAPI *RemoveStreamSink)(void *, DWORD);
    HRESULT (WINAPI *GetStreamSinkCount)(void *, DWORD *);
    HRESULT (WINAPI *GetStreamSinkByIndex)(void *, DWORD, void **);
    HRESULT (WINAPI *GetStreamSinkById)(void *, DWORD, void **);
    HRESULT (WINAPI *SetPresentationClock)(void *, void *);
    HRESULT (WINAPI *GetPresentationClock)(void *, void **);
    HRESULT (WINAPI *Shutdown)(void *);
} *v; } T_IMFMediaSink;

typedef struct T_IMFStreamSink { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *ev[4]; /* IMFMediaEventGenerator: GetEvent, BeginGetEvent, EndGetEvent, QueueEvent */
    HRESULT (WINAPI *GetMediaSink)(void *, void **);
    HRESULT (WINAPI *GetIdentifier)(void *, DWORD *);
    HRESULT (WINAPI *GetMediaTypeHandler)(void *, void **);
} *v; } T_IMFStreamSink;

typedef struct T_IMFMediaTypeHandler { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *IsMediaTypeSupported)(void *, void *, void **);
    HRESULT (WINAPI *GetMediaTypeCount)(void *, DWORD *);
    HRESULT (WINAPI *GetMediaTypeByIndex)(void *, DWORD, void **);
    HRESULT (WINAPI *SetCurrentMediaType)(void *, void *);
    HRESULT (WINAPI *GetCurrentMediaType)(void *, void **);
    HRESULT (WINAPI *GetMajorType)(void *, GUID *);
} *v; } T_IMFMediaTypeHandler;

typedef struct T_IMFGetService { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetService)(void *, REFGUID, REFIID, void **);
} *v; } T_IMFGetService;

typedef struct T_IMFVideoDisplayControl { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetNativeVideoSize)(void *, SIZE *, SIZE *);
    HRESULT (WINAPI *GetIdealVideoSize)(void *, SIZE *, SIZE *);
    HRESULT (WINAPI *SetVideoPosition)(void *, const T_MFNormRect *, const RECT *);
    HRESULT (WINAPI *GetVideoPosition)(void *, T_MFNormRect *, RECT *);
    HRESULT (WINAPI *SetAspectRatioMode)(void *, DWORD);
    HRESULT (WINAPI *GetAspectRatioMode)(void *, DWORD *);
    HRESULT (WINAPI *SetVideoWindow)(void *, HWND);
    HRESULT (WINAPI *GetVideoWindow)(void *, HWND *);
    HRESULT (WINAPI *RepaintVideo)(void *);
    HRESULT (WINAPI *GetCurrentImage)(void *, BITMAPINFOHEADER *, BYTE **, DWORD *, LONGLONG *);
    HRESULT (WINAPI *SetBorderColor)(void *, DWORD);
    HRESULT (WINAPI *GetBorderColor)(void *, DWORD *);
    HRESULT (WINAPI *SetRenderingPrefs)(void *, DWORD);
    HRESULT (WINAPI *GetRenderingPrefs)(void *, DWORD *);
    HRESULT (WINAPI *SetFullscreen)(void *, BOOL);
    HRESULT (WINAPI *GetFullscreen)(void *, BOOL *);
} *v; } T_IMFVideoDisplayControl;

typedef struct T_IMFSimpleAudioVolume { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetMasterVolume)(void *, float);
    HRESULT (WINAPI *GetMasterVolume)(void *, float *);
    HRESULT (WINAPI *SetMute)(void *, BOOL);
    HRESULT (WINAPI *GetMute)(void *, BOOL *);
} *v; } T_IMFSimpleAudioVolume;

typedef struct T_IMFAudioStreamVolume { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetChannelCount)(void *, UINT32 *);
    HRESULT (WINAPI *SetChannelVolume)(void *, UINT32, float);
    HRESULT (WINAPI *GetChannelVolume)(void *, UINT32, float *);
} *v; } T_IMFAudioStreamVolume;

typedef struct T_IMFAudioPolicy { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetGroupingParam)(void *, REFGUID);
    HRESULT (WINAPI *GetGroupingParam)(void *, GUID *);
    HRESULT (WINAPI *SetDisplayName)(void *, const WCHAR *);
    HRESULT (WINAPI *GetDisplayName)(void *, WCHAR **);
    HRESULT (WINAPI *SetIconPath)(void *, const WCHAR *);
    HRESULT (WINAPI *GetIconPath)(void *, WCHAR **);
} *v; } T_IMFAudioPolicy;

typedef struct T_IMFPresentationTimeSrc { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClockCharacteristics)(void *, DWORD *);
    HRESULT (WINAPI *GetCorrelatedTime)(void *, DWORD, LONGLONG *, LONGLONG *);
    HRESULT (WINAPI *GetContinuityKey)(void *, DWORD *);
    HRESULT (WINAPI *GetState)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetProperties)(void *, void *);
    HRESULT (WINAPI *GetUnderlyingClock)(void *, void **);
} *v; } T_IMFPresentationTimeSrc;

typedef struct T_IMFRateSupport { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSlowestRate)(void *, DWORD, BOOL, float *);
    HRESULT (WINAPI *GetFastestRate)(void *, DWORD, BOOL, float *);
    HRESULT (WINAPI *IsRateSupported)(void *, BOOL, float, float *);
} *v; } T_IMFRateSupport;

typedef struct T_IVideoWindow { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *put_Caption)(void *, BSTR);
    HRESULT (WINAPI *get_Caption)(void *, BSTR *);
    void   *pad1[10]; /* WindowStyle..BackgroundPalette */
    HRESULT (WINAPI *put_Visible)(void *, LONG);
    HRESULT (WINAPI *get_Visible)(void *, LONG *);
    void   *pad2[8]; /* Left, Width, Top, Height */
    HRESULT (WINAPI *put_Owner)(void *, LONG_PTR);
    HRESULT (WINAPI *get_Owner)(void *, LONG_PTR *);
    void   *pad3[8]; /* MessageDrain, BorderColor, FullScreenMode, SetWindowForeground, NotifyOwnerMessage */
    HRESULT (WINAPI *SetWindowPosition)(void *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *GetWindowPosition)(void *, LONG *, LONG *, LONG *, LONG *);
    HRESULT (WINAPI *GetMinIdealImageSize)(void *, LONG *, LONG *);
    HRESULT (WINAPI *GetMaxIdealImageSize)(void *, LONG *, LONG *);
} *v; } T_IVideoWindow;

typedef struct T_IBasicVideo { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    void   *pad1[7]; /* GetIDsOfNames..get_VideoHeight */
    void   *pad2[8]; /* SourceLeft..SourceHeight */
    void   *pad3[8]; /* DestinationLeft..DestinationHeight */
    HRESULT (WINAPI *SetSourcePosition)(void *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *GetSourcePosition)(void *, LONG *, LONG *, LONG *, LONG *);
    HRESULT (WINAPI *SetDefaultSourcePosition)(void *);
    HRESULT (WINAPI *SetDestinationPosition)(void *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *GetDestinationPosition)(void *, LONG *, LONG *, LONG *, LONG *);
    HRESULT (WINAPI *SetDefaultDestinationPosition)(void *);
    HRESULT (WINAPI *GetVideoSize)(void *, LONG *, LONG *);
    HRESULT (WINAPI *GetVideoPaletteEntries)(void *, LONG, LONG, LONG *, LONG *);
} *v; } T_IBasicVideo;

typedef struct T_IBasicAudio { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    void   *pad1[2];
    HRESULT (WINAPI *put_Volume)(void *, LONG);
    HRESULT (WINAPI *get_Volume)(void *, LONG *);
    HRESULT (WINAPI *put_Balance)(void *, LONG);
    HRESULT (WINAPI *get_Balance)(void *, LONG *);
} *v; } T_IBasicAudio;

typedef struct T_IVMRFilterConfig9 { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetImageCompositor)(void *, IUnknown *);
    HRESULT (WINAPI *SetNumberOfStreams)(void *, DWORD);
    HRESULT (WINAPI *GetNumberOfStreams)(void *, DWORD *);
    HRESULT (WINAPI *SetRenderingPrefs)(void *, DWORD);
    HRESULT (WINAPI *GetRenderingPrefs)(void *, DWORD *);
    HRESULT (WINAPI *SetRenderingMode)(void *, DWORD);
    HRESULT (WINAPI *GetRenderingMode)(void *, DWORD *);
} *v; } T_IVMRFilterConfig9;

typedef struct T_IVMRWindowlessControl9 { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetNativeVideoSize)(void *, LONG *, LONG *, LONG *, LONG *);
    HRESULT (WINAPI *GetMinIdealVideoSize)(void *, LONG *, LONG *);
    HRESULT (WINAPI *GetMaxIdealVideoSize)(void *, LONG *, LONG *);
    HRESULT (WINAPI *SetVideoPosition)(void *, const RECT *, const RECT *);
    HRESULT (WINAPI *GetVideoPosition)(void *, RECT *, RECT *);
    HRESULT (WINAPI *GetAspectRatioMode)(void *, DWORD *);
    HRESULT (WINAPI *SetAspectRatioMode)(void *, DWORD);
    HRESULT (WINAPI *SetVideoClippingWindow)(void *, HWND);
    HRESULT (WINAPI *RepaintVideo)(void *, HWND, HDC);
    HRESULT (WINAPI *DisplayModeChanged)(void *);
    HRESULT (WINAPI *GetCurrentImage)(void *, BYTE **);
} *v; } T_IVMRWindowlessControl9;

typedef struct T_IVMRMixerControl9 { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetAlpha)(void *, DWORD, float);
    HRESULT (WINAPI *GetAlpha)(void *, DWORD, float *);
    HRESULT (WINAPI *SetZOrder)(void *, DWORD, DWORD);
    HRESULT (WINAPI *GetZOrder)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetOutputRect)(void *, DWORD, const T_MFNormRect *);
    HRESULT (WINAPI *GetOutputRect)(void *, DWORD, T_MFNormRect *);
    HRESULT (WINAPI *SetBackgroundClr)(void *, DWORD);
    HRESULT (WINAPI *GetBackgroundClr)(void *, DWORD *);
    HRESULT (WINAPI *SetMixingPrefs)(void *, DWORD);
    HRESULT (WINAPI *GetMixingPrefs)(void *, DWORD *);
} *v; } T_IVMRMixerControl9;

typedef struct T_IEVRFilterConfig { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetNumberOfStreams)(void *, DWORD);
    HRESULT (WINAPI *GetNumberOfStreams)(void *, DWORD *);
} *v; } T_IEVRFilterConfig;

typedef struct T_IDirectDrawVideo { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSwitches)(void *, DWORD *);
    HRESULT (WINAPI *SetSwitches)(void *, DWORD);
    HRESULT (WINAPI *GetCaps)(void *, void *);
    HRESULT (WINAPI *GetEmulatedCaps)(void *, void *);
    HRESULT (WINAPI *GetSurfaceDesc)(void *, void *);
    HRESULT (WINAPI *GetFourCCCodes)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *SetDirectDraw)(void *, void *);
    HRESULT (WINAPI *GetDirectDraw)(void *, void **);
    HRESULT (WINAPI *GetSurfaceType)(void *, DWORD *);
    HRESULT (WINAPI *SetDefault)(void *);
    HRESULT (WINAPI *UseScanLine)(void *, LONG);
    HRESULT (WINAPI *CanUseScanLine)(void *, LONG *);
    HRESULT (WINAPI *UseOverlayStretch)(void *, LONG);
    HRESULT (WINAPI *CanUseOverlayStretch)(void *, LONG *);
    HRESULT (WINAPI *UseWhenFullScreen)(void *, LONG);
    HRESULT (WINAPI *WillUseFullScreen)(void *, LONG *);
} *v; } T_IDirectDrawVideo;

typedef struct T_IQualProp { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *get_FramesDroppedInRenderer)(void *, int *);
    HRESULT (WINAPI *get_FramesDrawn)(void *, int *);
    HRESULT (WINAPI *get_AvgFrameRate)(void *, int *);
    HRESULT (WINAPI *get_Jitter)(void *, int *);
    HRESULT (WINAPI *get_AvgSyncOffset)(void *, int *);
    HRESULT (WINAPI *get_DevSyncOffset)(void *, int *);
} *v; } T_IQualProp;

typedef struct T_IOverlay { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPalette)(void *, DWORD *, void **);
    HRESULT (WINAPI *SetPalette)(void *, DWORD, void *);
    HRESULT (WINAPI *GetDefaultColorKey)(void *, void *);
    HRESULT (WINAPI *GetColorKey)(void *, void *);
    HRESULT (WINAPI *SetColorKey)(void *, void *);
    HRESULT (WINAPI *GetWindowHandle)(void *, HWND *);
    HRESULT (WINAPI *GetClipList)(void *, RECT *, RECT *, void **);
    HRESULT (WINAPI *GetVideoPosition)(void *, RECT *, RECT *);
} *v; } T_IOverlay;

typedef struct T_ICopp { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *KeyExchange)(void *, GUID *, BYTE **, DWORD *);
} *v; } T_ICopp;

typedef struct T_IVMRDeint9 { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetNumberOfDeinterlaceModes)(void *, void *, DWORD *, GUID *);
    HRESULT (WINAPI *GetDeinterlaceModeCaps)(void *, GUID *, void *, void *);
    HRESULT (WINAPI *GetDeinterlaceMode)(void *, DWORD, GUID *);
    HRESULT (WINAPI *SetDeinterlaceMode)(void *, DWORD, GUID *);
    HRESULT (WINAPI *GetDeinterlacePrefs)(void *, DWORD *);
} *v; } T_IVMRDeint9;

typedef struct T_IVMRMon9 { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetMonitor)(void *, UINT);
    HRESULT (WINAPI *GetMonitor)(void *, UINT *);
    HRESULT (WINAPI *SetDefaultMonitor)(void *, UINT);
    HRESULT (WINAPI *GetDefaultMonitor)(void *, UINT *);
    HRESULT (WINAPI *GetAvailableMonitors)(void *, void *, DWORD, DWORD *);
} *v; } T_IVMRMon9;

typedef struct T_IAMDirectSound { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetDirectSoundInterface)(void *, void **);
    HRESULT (WINAPI *GetPrimaryBufferInterface)(void *, void **);
    HRESULT (WINAPI *GetSecondaryBufferInterface)(void *, void **);
    HRESULT (WINAPI *ReleaseDirectSoundInterface)(void *, void *);
    HRESULT (WINAPI *ReleasePrimaryBufferInterface)(void *, void *);
    HRESULT (WINAPI *ReleaseSecondaryBufferInterface)(void *, void *);
    HRESULT (WINAPI *SetFocusWindow)(void *, HWND, BOOL);
    HRESULT (WINAPI *GetFocusWindow)(void *, HWND *, BOOL *);
} *v; } T_IAMDirectSound;

typedef struct T_IDS3DBuf { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAllParameters)(void *, void *);
    HRESULT (WINAPI *GetConeAngles)(void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetConeOrientation)(void *, void *);
    HRESULT (WINAPI *GetConeOutsideVolume)(void *, LONG *);
    HRESULT (WINAPI *GetMaxDistance)(void *, float *);
    HRESULT (WINAPI *GetMinDistance)(void *, float *);
    HRESULT (WINAPI *GetMode)(void *, DWORD *);
} *v; } T_IDS3DBuf;

typedef struct T_IGlobalOptions { struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Set)(void *, DWORD, ULONG_PTR);
    HRESULT (WINAPI *Query)(void *, DWORD, ULONG_PTR *);
} *v; } T_IGlobalOptions;

/* Minimal dummy IUnknown for CoRegisterClassObject / ROT / BindCtx */
typedef struct DummyUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyUnk;
static HRESULT WINAPI dummy_qi(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        IUnknown_AddRef(s);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *s)
{
    return (ULONG)InterlockedIncrement(&((DummyUnk *)s)->refs);
}
static ULONG WINAPI dummy_release(IUnknown *s)
{
    return (ULONG)InterlockedDecrement(&((DummyUnk *)s)->refs);
}
static const IUnknownVtbl k_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

/* ================================================================ 1. mfsinks.cpp */
static void test_mfsinks(void)
{
    HMODULE h_mfplat = LoadLibraryA("mfplat.dll");
    HMODULE h_mf = LoadLibraryA("mf.dll");
    HMODULE h_mfsrcsnk = LoadLibraryA("mfsrcsnk.dll");
    CHECK(h_mfplat && h_mf && h_mfsrcsnk, "LoadLibrary mfplat/mf/mfsrcsnk failed");
    if (!h_mfplat || !h_mf || !h_mfsrcsnk) return;

    typedef HRESULT (WINAPI *pfn_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown)(void);
    typedef HRESULT (WINAPI *pfn_MFCreateMediaType)(void **);
    typedef HRESULT (WINAPI *pfn_MFCreateMFByteStreamOnStream)(IStream *, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateWAVEMediaSink)(void *, void *, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateMPEG4MediaSink)(void *, void *, void *, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateVideoRenderer)(REFIID, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateVideoRendererActivate)(HWND, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateAudioRenderer)(void *, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateAudioRendererActivate)(void **);
    typedef HRESULT (WINAPI *pfn_MFCreateSampleGrabberSinkActivate)(void *, void *, void **);

    pfn_MFStartup fn_startup = (pfn_MFStartup)(void *)GetProcAddress(h_mfplat, "MFStartup");
    pfn_MFShutdown fn_shutdown = (pfn_MFShutdown)(void *)GetProcAddress(h_mfplat, "MFShutdown");
    pfn_MFCreateMediaType fn_mkmt = (pfn_MFCreateMediaType)(void *)GetProcAddress(h_mfplat, "MFCreateMediaType");
    pfn_MFCreateMFByteStreamOnStream fn_mkbs = (pfn_MFCreateMFByteStreamOnStream)(void *)GetProcAddress(h_mfplat, "MFCreateMFByteStreamOnStream");
    pfn_MFCreateWAVEMediaSink fn_wav = (pfn_MFCreateWAVEMediaSink)(void *)GetProcAddress(h_mfsrcsnk, "MFCreateWAVEMediaSink");
    pfn_MFCreateMPEG4MediaSink fn_mp4 = (pfn_MFCreateMPEG4MediaSink)(void *)GetProcAddress(h_mf, "MFCreateMPEG4MediaSink");
    pfn_MFCreateVideoRenderer fn_vr = (pfn_MFCreateVideoRenderer)(void *)GetProcAddress(h_mf, "MFCreateVideoRenderer");
    pfn_MFCreateVideoRendererActivate fn_vra = (pfn_MFCreateVideoRendererActivate)(void *)GetProcAddress(h_mf, "MFCreateVideoRendererActivate");
    pfn_MFCreateAudioRenderer fn_ar = (pfn_MFCreateAudioRenderer)(void *)GetProcAddress(h_mf, "MFCreateAudioRenderer");
    pfn_MFCreateAudioRendererActivate fn_ara = (pfn_MFCreateAudioRendererActivate)(void *)GetProcAddress(h_mf, "MFCreateAudioRendererActivate");
    pfn_MFCreateSampleGrabberSinkActivate fn_sg = (pfn_MFCreateSampleGrabberSinkActivate)(void *)GetProcAddress(h_mf, "MFCreateSampleGrabberSinkActivate");

    CHECK(fn_startup && fn_shutdown && fn_mkmt && fn_mkbs && fn_wav && fn_mp4 && fn_vr && fn_vra && fn_ar && fn_ara && fn_sg, "missing MF exports");
    if (!fn_startup || !fn_mkmt || !fn_mkbs || !fn_wav || !fn_mp4 || !fn_vr || !fn_vra || !fn_ar || !fn_ara || !fn_sg) return;

    CHECK(SUCCEEDED(fn_startup(0x00020070u, 0)), "MFStartup failed");

    /* 1a. ArchiveMediaSink (MFCreateWAVEMediaSink + MFCreateMPEG4MediaSink) */
    IStream *mem_stm = SHCreateMemStream(NULL, 0);
    void *bs = NULL;
    T_IMFAttributes *aud_mt = NULL;
    CHECK(mem_stm != NULL && SUCCEEDED(fn_mkbs(mem_stm, &bs)) && bs != NULL, "MFCreateMFByteStreamOnStream failed");
    CHECK(SUCCEEDED(fn_mkmt((void **)&aud_mt)) && aud_mt != NULL, "MFCreateMediaType failed");
    if (aud_mt) {
        aud_mt->v->SetGUID(aud_mt, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Audio);
        aud_mt->v->SetGUID(aud_mt, &T_MF_MT_SUBTYPE, &T_MFAudioFormat_PCM);
        aud_mt->v->SetUINT32(aud_mt, &T_MF_MT_AUDIO_NUM_CHANNELS, 2);
        aud_mt->v->SetUINT32(aud_mt, &T_MF_MT_AUDIO_SAMPLES_PER_SEC, 48000);
        aud_mt->v->SetUINT32(aud_mt, &T_MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
    }

    HRESULT hr;
    if (bs && aud_mt) {
        XMM_BEGIN(); hr = fn_wav(bs, aud_mt, NULL); XMM_END("MFCreateWAVEMediaSink(NULL)");
        CHECK(hr == E_POINTER, "MFCreateWAVEMediaSink(NULL) hr=0x%08lx", (unsigned long)hr);
        XMM_BEGIN(); hr = fn_wav(bs, aud_mt, (void **)g_ro_page); XMM_END("MFCreateWAVEMediaSink(RO)");
        CHECK(hr == E_POINTER, "MFCreateWAVEMediaSink(RO) hr=0x%08lx", (unsigned long)hr);
        XMM_BEGIN(); hr = fn_wav(bs, aud_mt, (void **)g_na_page); XMM_END("MFCreateWAVEMediaSink(NA)");
        CHECK(hr == E_POINTER, "MFCreateWAVEMediaSink(NA) hr=0x%08lx", (unsigned long)hr);

        T_IMFMediaSink *wav_sink = NULL;
        hr = fn_wav(bs, aud_mt, (void **)&wav_sink);
        CHECK(SUCCEEDED(hr) && wav_sink != NULL, "MFCreateWAVEMediaSink(RW) hr=0x%08lx", (unsigned long)hr);
        if (wav_sink) {
            check_qi("ArchiveMediaSink(WAV)", (IUnknown *)wav_sink, &T_IID_IMFMediaSink);

            /* Explicit check for src/mfsinks.cpp:4983 ArchiveMediaSink::GetStreamSinkCount! */
            DWORD cnt = 0x55555555u;
            XMM_BEGIN(); hr = wav_sink->v->GetStreamSinkCount(wav_sink, NULL); XMM_END("Archive::GetStreamSinkCount(NULL)");
            CHECK(hr == E_POINTER, "Archive::GetStreamSinkCount(NULL) hr=0x%08lx", (unsigned long)hr);
            XMM_BEGIN(); hr = wav_sink->v->GetStreamSinkCount(wav_sink, (DWORD *)g_ro_page); XMM_END("Archive::GetStreamSinkCount(RO)");
            CHECK(hr == E_POINTER, "Archive::GetStreamSinkCount(RO) hr=0x%08lx", (unsigned long)hr);
            XMM_BEGIN(); hr = wav_sink->v->GetStreamSinkCount(wav_sink, (DWORD *)g_na_page); XMM_END("Archive::GetStreamSinkCount(NA)");
            CHECK(hr == E_POINTER, "Archive::GetStreamSinkCount(NA) hr=0x%08lx", (unsigned long)hr);
            XMM_BEGIN(); hr = wav_sink->v->GetStreamSinkCount(wav_sink, &cnt); XMM_END("Archive::GetStreamSinkCount(RW)");
            CHECK(hr == S_OK && cnt == 1, "Archive::GetStreamSinkCount(RW) hr=0x%08lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);

            CHECK(wav_sink->v->GetCharacteristics(wav_sink, (DWORD *)g_ro_page) == E_POINTER, "Archive::GetCharacteristics(RO)");
            CHECK(wav_sink->v->GetCharacteristics(wav_sink, (DWORD *)g_na_page) == E_POINTER, "Archive::GetCharacteristics(NA)");
            CHECK(wav_sink->v->GetStreamSinkByIndex(wav_sink, 0, (void **)g_ro_page) == E_POINTER, "Archive::GetStreamSinkByIndex(RO)");
            CHECK(wav_sink->v->GetStreamSinkByIndex(wav_sink, 0, (void **)g_na_page) == E_POINTER, "Archive::GetStreamSinkByIndex(NA)");
            CHECK(wav_sink->v->GetStreamSinkById(wav_sink, 0, (void **)g_ro_page) == E_POINTER, "Archive::GetStreamSinkById(RO)");
            CHECK(wav_sink->v->GetPresentationClock(wav_sink, (void **)g_ro_page) == E_POINTER, "Archive::GetPresentationClock(RO)");

            T_IMFStreamSink *ss = NULL;
            hr = wav_sink->v->GetStreamSinkByIndex(wav_sink, 0, (void **)&ss);
            CHECK(SUCCEEDED(hr) && ss != NULL, "Archive::GetStreamSinkByIndex(0) hr=0x%08lx", (unsigned long)hr);
            if (ss) {
                CHECK(ss->v->GetMediaTypeHandler(ss, (void **)g_ro_page) == E_POINTER, "ArchiveStream::GetMediaTypeHandler(RO)");
                T_IMFMediaTypeHandler *th = NULL;
                hr = ss->v->GetMediaTypeHandler(ss, (void **)&th);
                CHECK(SUCCEEDED(hr) && th != NULL, "ArchiveStream::GetMediaTypeHandler(RW) hr=0x%08lx", (unsigned long)hr);
                if (th) {
                    GUID maj;
                    CHECK(th->v->GetMajorType(th, NULL) == E_POINTER, "ArchiveTH::GetMajorType(NULL)");
                    CHECK(th->v->GetMajorType(th, (GUID *)g_ro_page) == E_POINTER, "ArchiveTH::GetMajorType(RO)");
                    CHECK(th->v->GetMajorType(th, (GUID *)g_na_page) == E_POINTER, "ArchiveTH::GetMajorType(NA)");
                    CHECK(th->v->GetMajorType(th, &maj) == S_OK, "ArchiveTH::GetMajorType(RW)");
                    CHECK(th->v->GetMediaTypeCount(th, (DWORD *)g_ro_page) == E_POINTER, "ArchiveTH::GetMediaTypeCount(RO)");
                    CHECK(th->v->GetMediaTypeByIndex(th, 0, NULL) == E_POINTER, "ArchiveTH::GetMediaTypeByIndex(NULL)");
                    CHECK(th->v->GetMediaTypeByIndex(th, 0, (void **)g_ro_page) == E_POINTER, "ArchiveTH::GetMediaTypeByIndex(RO)");
                    CHECK(th->v->GetMediaTypeByIndex(th, 0, (void **)g_na_page) == E_POINTER, "ArchiveTH::GetMediaTypeByIndex(NA)");
                    void *mt0 = NULL;
                    CHECK(th->v->GetMediaTypeByIndex(th, 0, &mt0) == S_OK && mt0 != NULL, "ArchiveTH::GetMediaTypeByIndex(RW)");
                    if (mt0) IUnknown_Release((IUnknown *)mt0);
                    CHECK(th->v->GetCurrentMediaType(th, (void **)g_ro_page) == E_POINTER, "ArchiveTH::GetCurrentMediaType(RO)");
                    CHECK(th->v->IsMediaTypeSupported(th, aud_mt, (void **)g_ro_page) == E_POINTER, "ArchiveTH::IsMediaTypeSupported(RO)");
                    IUnknown_Release((IUnknown *)th);
                }
                IUnknown_Release((IUnknown *)ss);
            }

            /* ArchiveSinkGetService */
            T_IMFGetService *gs = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)wav_sink, &T_IID_IMFGetService, (void **)&gs)) && gs) {
                CHECK(gs->v->GetService(gs, &T_MR_AUDIO_POLICY_SERVICE, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "ArchiveGS::GetService(RO)");
                IUnknown_Release((IUnknown *)gs);
            }
            wav_sink->v->Shutdown(wav_sink);
            IUnknown_Release((IUnknown *)wav_sink);
        }

        /* MP4 ArchiveMediaSink: non-clear parity on bad index + fault-safe on RO */
        T_IMFAttributes *aac_mt = NULL;
        if (SUCCEEDED(fn_mkmt((void **)&aac_mt)) && aac_mt) {
            aac_mt->v->SetGUID(aac_mt, &T_MF_MT_MAJOR_TYPE, &T_MFMediaType_Audio);
            aac_mt->v->SetGUID(aac_mt, &T_MF_MT_SUBTYPE, &T_MFAudioFormat_AAC);
            T_IMFMediaSink *mp4_sink = NULL;
            hr = fn_mp4(bs, NULL, aac_mt, (void **)&mp4_sink);
            CHECK(SUCCEEDED(hr) && mp4_sink != NULL, "MFCreateMPEG4MediaSink(RW) hr=0x%08lx", (unsigned long)hr);
            if (mp4_sink) {
                void *sentinel = (void *)(uintptr_t)0xCAFEBABEu;
                hr = mp4_sink->v->GetStreamSinkByIndex(mp4_sink, 99, &sentinel);
                CHECK(FAILED(hr) && sentinel == (void *)(uintptr_t)0xCAFEBABEu, "MP4 GetStreamSinkByIndex(99) clobbered sentinel=%p", sentinel);
                CHECK(mp4_sink->v->GetStreamSinkCount(mp4_sink, (DWORD *)g_ro_page) == E_POINTER, "MP4 GetStreamSinkCount(RO)");
                mp4_sink->v->Shutdown(mp4_sink);
                IUnknown_Release((IUnknown *)mp4_sink);
            }
            IUnknown_Release((IUnknown *)aac_mt);
        }
    }
    if (aud_mt) IUnknown_Release((IUnknown *)aud_mt);
    if (bs) IUnknown_Release((IUnknown *)bs);
    if (mem_stm) IUnknown_Release((IUnknown *)mem_stm);

    /* 1b. SampleGrabberSinkActivate fault-safe out-param */
    CHECK(fn_sg(NULL, NULL, NULL) == E_POINTER, "MFCreateSampleGrabberSinkActivate(NULL)");
    CHECK(fn_sg(NULL, NULL, (void **)g_ro_page) == E_POINTER, "MFCreateSampleGrabberSinkActivate(RO)");
    CHECK(fn_sg(NULL, NULL, (void **)g_na_page) == E_POINTER, "MFCreateSampleGrabberSinkActivate(NA)");

    /* 1c. VideoRenderer + DisplayControl multi-out non-clobber */
    CHECK(fn_vra(NULL, NULL) == E_POINTER, "MFCreateVideoRendererActivate(NULL)");
    CHECK(fn_vra(NULL, (void **)g_ro_page) == E_POINTER, "MFCreateVideoRendererActivate(RO)");
    CHECK(fn_vr(&T_IID_IMFMediaSink, NULL) == E_POINTER, "MFCreateVideoRenderer(NULL)");
    CHECK(fn_vr(&T_IID_IMFMediaSink, (void **)g_ro_page) == E_POINTER, "MFCreateVideoRenderer(RO)");
    CHECK(fn_vr(&T_IID_IMFMediaSink, (void **)g_na_page) == E_POINTER, "MFCreateVideoRenderer(NA)");

    T_IMFMediaSink *vr_sink = NULL;
    hr = fn_vr(&T_IID_IMFMediaSink, (void **)&vr_sink);
    CHECK(SUCCEEDED(hr) && vr_sink != NULL, "MFCreateVideoRenderer(RW) hr=0x%08lx", (unsigned long)hr);
    if (vr_sink) {
        check_qi("VideoRenderer Sink", (IUnknown *)vr_sink, &T_IID_IMFMediaSink);
        CHECK(vr_sink->v->GetStreamSinkCount(vr_sink, (DWORD *)g_ro_page) == E_POINTER, "VR::GetStreamSinkCount(RO)");
        CHECK(vr_sink->v->GetPresentationClock(vr_sink, (void **)g_ro_page) == E_POINTER, "VR::GetPresentationClock(RO)");

        T_IMFGetService *gs = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)vr_sink, &T_IID_IMFGetService, (void **)&gs);
        CHECK(SUCCEEDED(hr) && gs != NULL, "VR QI(IMFGetService) hr=0x%08lx", (unsigned long)hr);
        if (gs) {
            ULONG gs_base = peek_refcount((IUnknown *)gs);
            CHECK(gs->v->GetService(gs, &T_MR_VIDEO_RENDER_SERVICE, &T_IID_IMFVideoDisplayControl, (void **)g_ro_page) == E_POINTER, "VR GetService(RO)");
            CHECK(peek_refcount((IUnknown *)gs) == gs_base, "VR GetService(RO) ref leak");

            T_IMFVideoDisplayControl *dc = NULL;
            hr = gs->v->GetService(gs, &T_MR_VIDEO_RENDER_SERVICE, &T_IID_IMFVideoDisplayControl, (void **)&dc);
            CHECK(SUCCEEDED(hr) && dc != NULL, "VR GetService(DisplayControl) hr=0x%08lx", (unsigned long)hr);
            if (dc) {
                /* Multi-out non-clobber on GetNativeVideoSize, GetIdealVideoSize, GetVideoPosition */
                SIZE s_ok = { 1234, 5678 };
                XMM_BEGIN();
                hr = dc->v->GetNativeVideoSize(dc, &s_ok, (SIZE *)g_ro_page);
                XMM_END("MF DisplayControl::GetNativeVideoSize(RW,RO)");
                CHECK(hr == E_POINTER && s_ok.cx == 1234 && s_ok.cy == 5678,
                      "MF GetNativeVideoSize(RW,RO) clobbered: hr=0x%08lx (%ld,%ld)", (unsigned long)hr, (long)s_ok.cx, (long)s_ok.cy);

                hr = dc->v->GetNativeVideoSize(dc, (SIZE *)g_na_page, &s_ok);
                CHECK(hr == E_POINTER && s_ok.cx == 1234 && s_ok.cy == 5678, "MF GetNativeVideoSize(NA,RW) clobbered");

                hr = dc->v->GetIdealVideoSize(dc, &s_ok, (SIZE *)g_ro_page);
                CHECK(hr == E_POINTER && s_ok.cx == 1234 && s_ok.cy == 5678, "MF GetIdealVideoSize(RW,RO) clobbered");

                T_MFNormRect nr = { 0.125f, 0.25f, 0.5f, 0.75f };
                RECT rc = { 11, 22, 33, 44 };
                hr = dc->v->GetVideoPosition(dc, &nr, (RECT *)g_ro_page);
                CHECK(hr == E_POINTER && nr.left == 0.125f && nr.right == 0.5f, "MF GetVideoPosition(RW,RO) clobbered");
                hr = dc->v->GetVideoPosition(dc, (T_MFNormRect *)g_ro_page, &rc);
                CHECK(hr == E_POINTER && rc.left == 11 && rc.bottom == 44, "MF GetVideoPosition(RO,RW) clobbered");

                CHECK(dc->v->GetAspectRatioMode(dc, (DWORD *)g_ro_page) == E_POINTER, "MF GetAspectRatioMode(RO)");
                CHECK(dc->v->GetVideoWindow(dc, (HWND *)g_ro_page) == E_POINTER, "MF GetVideoWindow(RO)");
                CHECK(dc->v->GetBorderColor(dc, (DWORD *)g_ro_page) == E_POINTER, "MF GetBorderColor(RO)");
                CHECK(dc->v->GetRenderingPrefs(dc, (DWORD *)g_ro_page) == E_POINTER, "MF GetRenderingPrefs(RO)");
                CHECK(dc->v->GetFullscreen(dc, (BOOL *)g_ro_page) == E_POINTER, "MF GetFullscreen(RO)");
                BITMAPINFOHEADER bih = {0};
                bih.biSize = sizeof(bih);
                CHECK(dc->v->GetCurrentImage(dc, &bih, (BYTE **)g_ro_page, (DWORD *)g_ro_page, NULL) == E_POINTER, "MF GetCurrentImage(RO)");
                IUnknown_Release((IUnknown *)dc);
            }
            IUnknown_Release((IUnknown *)gs);
        }
        vr_sink->v->Shutdown(vr_sink);
        IUnknown_Release((IUnknown *)vr_sink);
    }

    /* 1d. AudioRenderer + Activate + Volume/Policy/TimeSource/RateSupport */
    CHECK(fn_ara(NULL) == E_POINTER, "MFCreateAudioRendererActivate(NULL)");
    CHECK(fn_ara((void **)g_ro_page) == E_POINTER, "MFCreateAudioRendererActivate(RO)");
    CHECK(fn_ar(NULL, NULL) == E_POINTER, "MFCreateAudioRenderer(NULL)");
    CHECK(fn_ar(NULL, (void **)g_ro_page) == E_POINTER, "MFCreateAudioRenderer(RO)");

    T_IMFActivate *act = NULL;
    hr = fn_ara((void **)&act);
    CHECK(SUCCEEDED(hr) && act != NULL, "MFCreateAudioRendererActivate(RW) hr=0x%08lx", (unsigned long)hr);
    if (act) {
        CHECK(act->v->ActivateObject(act, &T_IID_IMFMediaSink, NULL) == E_POINTER, "SinkActivate::ActivateObject(NULL)");
        CHECK(act->v->ActivateObject(act, &T_IID_IMFMediaSink, (void **)g_ro_page) == E_POINTER, "SinkActivate::ActivateObject(RO)");
        CHECK(act->v->ActivateObject(act, &T_IID_IMFMediaSink, (void **)g_na_page) == E_POINTER, "SinkActivate::ActivateObject(NA)");

        T_IMFMediaSink *ar_sink = NULL;
        hr = act->v->ActivateObject(act, &T_IID_IMFMediaSink, (void **)&ar_sink);
        CHECK(SUCCEEDED(hr) && ar_sink != NULL, "SinkActivate::ActivateObject(RW) hr=0x%08lx", (unsigned long)hr);
        if (ar_sink) {
            check_qi("AudioRenderer Sink", (IUnknown *)ar_sink, &T_IID_IMFMediaSink);

            /* TimeSource multi-out non-clobber */
            T_IMFPresentationTimeSrc *ts = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ar_sink, &T_IID_IMFPresentationTimeSrc, (void **)&ts)) && ts) {
                LONGLONG ct = 0x1122334455667788LL;
                CHECK(ts->v->GetClockCharacteristics(ts, (DWORD *)g_ro_page) == E_POINTER, "TimeSrc::GetClockCharacteristics(RO)");
                hr = ts->v->GetCorrelatedTime(ts, 0, &ct, (LONGLONG *)g_ro_page);
                CHECK(hr == E_POINTER && ct == 0x1122334455667788LL, "TimeSrc::GetCorrelatedTime(RW,RO) clobbered");
                hr = ts->v->GetCorrelatedTime(ts, 0, (LONGLONG *)g_na_page, &ct);
                CHECK(hr == E_POINTER && ct == 0x1122334455667788LL, "TimeSrc::GetCorrelatedTime(NA,RW) clobbered");
                CHECK(ts->v->GetContinuityKey(ts, (DWORD *)g_ro_page) == E_POINTER, "TimeSrc::GetContinuityKey(RO)");
                CHECK(ts->v->GetState(ts, 0, (DWORD *)g_ro_page) == E_POINTER, "TimeSrc::GetState(RO)");
                CHECK(ts->v->GetUnderlyingClock(ts, (void **)g_ro_page) == E_POINTER, "TimeSrc::GetUnderlyingClock(RO)");
                IUnknown_Release((IUnknown *)ts);
            }

            /* RateSupport */
            T_IMFRateSupport *rs = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ar_sink, &T_IID_IMFRateSupport, (void **)&rs)) && rs) {
                CHECK(rs->v->GetSlowestRate(rs, 0, FALSE, (float *)g_ro_page) == E_POINTER, "RateSupport::GetSlowestRate(RO)");
                CHECK(rs->v->GetFastestRate(rs, 0, FALSE, (float *)g_ro_page) == E_POINTER, "RateSupport::GetFastestRate(RO)");
                CHECK(rs->v->IsRateSupported(rs, FALSE, 1.0f, (float *)g_ro_page) == E_POINTER, "RateSupport::IsRateSupported(RO)");
                IUnknown_Release((IUnknown *)rs);
            }

            /* AudioVolume, StreamVolume, AudioPolicy */
            T_IMFGetService *gs = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ar_sink, &T_IID_IMFGetService, (void **)&gs)) && gs) {
                T_IMFSimpleAudioVolume *sav = NULL;
                if (SUCCEEDED(gs->v->GetService(gs, &T_MR_POLICY_VOLUME_SERVICE, &T_IID_IMFSimpleAudioVolume, (void **)&sav)) && sav) {
                    CHECK(sav->v->GetMasterVolume(sav, (float *)g_ro_page) == E_POINTER, "AudioVol::GetMasterVolume(RO)");
                    CHECK(sav->v->GetMute(sav, (BOOL *)g_ro_page) == E_POINTER, "AudioVol::GetMute(RO)");
                    IUnknown_Release((IUnknown *)sav);
                }
                T_IMFAudioStreamVolume *asv = NULL;
                if (SUCCEEDED(gs->v->GetService(gs, &T_MR_STREAM_VOLUME_SERVICE, &T_IID_IMFAudioStreamVolume, (void **)&asv)) && asv) {
                    CHECK(asv->v->GetChannelCount(asv, (UINT32 *)g_ro_page) == E_POINTER, "StreamVol::GetChannelCount(RO)");
                    CHECK(asv->v->GetChannelVolume(asv, 0, (float *)g_ro_page) == E_POINTER, "StreamVol::GetChannelVolume(RO)");
                    IUnknown_Release((IUnknown *)asv);
                }
                T_IMFAudioPolicy *pol = NULL;
                if (SUCCEEDED(gs->v->GetService(gs, &T_MR_AUDIO_POLICY_SERVICE, &T_IID_IMFAudioPolicy, (void **)&pol)) && pol) {
                    pol->v->SetDisplayName(pol, L"H87Com19");
                    CHECK(pol->v->GetDisplayName(pol, (WCHAR **)g_ro_page) == E_POINTER, "AudioPolicy::GetDisplayName(RO)");
                    CHECK(pol->v->GetIconPath(pol, (WCHAR **)g_ro_page) == E_POINTER, "AudioPolicy::GetIconPath(RO)");
                    WCHAR *name = NULL;
                    CHECK(pol->v->GetDisplayName(pol, &name) == S_OK && name != NULL && wcscmp(name, L"H87Com19") == 0, "AudioPolicy::GetDisplayName(RW)");
                    if (name) CoTaskMemFree(name);
                    IUnknown_Release((IUnknown *)pol);
                }
                IUnknown_Release((IUnknown *)gs);
            }

            ar_sink->v->Shutdown(ar_sink);
            IUnknown_Release((IUnknown *)ar_sink);
        }
        IUnknown_Release((IUnknown *)act);
    }

    fn_shutdown();
}

/* ================================================================ 2. dshow_render.cpp */
static void test_dshow_render(void)
{
    HRESULT hr;

    /* 2a. CLSID_VideoRenderer: IVideoWindow, IBasicVideo, IDirectDrawVideo, IQualProp, IOverlay */
    IUnknown *vr = NULL;
    hr = CoCreateInstance(&T_CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&vr);
    CHECK(SUCCEEDED(hr) && vr != NULL, "CoCreateInstance(VideoRenderer) hr=0x%08lx", (unsigned long)hr);
    if (vr) {
        check_qi("VideoRenderer", vr, &T_IID_IVideoWindow);
        check_qi("VideoRenderer(IBasicVideo)", vr, &T_IID_IBasicVideo);

        T_IVideoWindow *vw = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vr, &T_IID_IVideoWindow, (void **)&vw)) && vw) {
            CHECK(vw->v->GetTypeInfoCount(vw, (UINT *)g_ro_page) == E_POINTER, "IVideoWindow::GetTypeInfoCount(RO)");
            CHECK(vw->v->GetTypeInfo(vw, 0, 0, NULL) == E_POINTER, "IVideoWindow::GetTypeInfo(NULL)");
            CHECK(vw->v->GetTypeInfo(vw, 0, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "IVideoWindow::GetTypeInfo(RO)");
            CHECK(vw->v->get_Caption(vw, (BSTR *)g_ro_page) == E_POINTER, "IVideoWindow::get_Caption(RO)");
            CHECK(vw->v->get_Owner(vw, (LONG_PTR *)g_ro_page) == E_POINTER, "IVideoWindow::get_Owner(RO)");
            CHECK(vw->v->get_Visible(vw, (LONG *)g_ro_page) == E_POINTER, "IVideoWindow::get_Visible(RO)");

            LONG l = 101, t = 202, w = 303, h = 404;
            XMM_BEGIN();
            hr = vw->v->GetWindowPosition(vw, &l, &t, &w, (LONG *)g_ro_page);
            XMM_END("IVideoWindow::GetWindowPosition(RO)");
            CHECK(hr == E_POINTER && l == 101 && t == 202 && w == 303, "GetWindowPosition clobbered");
            hr = vw->v->GetMinIdealImageSize(vw, &w, (LONG *)g_ro_page);
            CHECK(hr == E_POINTER && w == 303, "GetMinIdealImageSize clobbered");
            hr = vw->v->GetMaxIdealImageSize(vw, &w, (LONG *)g_na_page);
            CHECK(hr == E_POINTER && w == 303, "GetMaxIdealImageSize clobbered");
            IUnknown_Release((IUnknown *)vw);
        }

        T_IBasicVideo *bv = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vr, &T_IID_IBasicVideo, (void **)&bv)) && bv) {
            CHECK(bv->v->GetTypeInfoCount(bv, (UINT *)g_ro_page) == E_POINTER, "IBasicVideo::GetTypeInfoCount(RO)");
            CHECK(bv->v->GetTypeInfo(bv, 0, 0, NULL) == E_POINTER, "IBasicVideo::GetTypeInfo(NULL)");
            CHECK(bv->v->GetTypeInfo(bv, 0, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "IBasicVideo::GetTypeInfo(RO)");
            LONG a = 11, b = 22, c = 33;
            CHECK(bv->v->GetSourcePosition(bv, &a, &b, &c, NULL) == E_POINTER && a == 11, "GetSourcePosition(NULL)");
            CHECK(bv->v->GetDestinationPosition(bv, &a, &b, &c, NULL) == E_POINTER && a == 11, "GetDestinationPosition(NULL)");
            CHECK(bv->v->GetVideoSize(bv, &a, (LONG *)g_ro_page) == E_POINTER && a == 11, "GetVideoSize clobbered");
            CHECK(bv->v->GetVideoPaletteEntries(bv, 0, 0, (LONG *)g_ro_page, NULL) == E_POINTER, "GetVideoPaletteEntries(RO)");
            IUnknown_Release((IUnknown *)bv);
        }

        T_IDirectDrawVideo *ddv = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vr, &T_IID_IDirectDrawVideo, (void **)&ddv)) && ddv) {
            CHECK(ddv->v->GetSwitches(ddv, (DWORD *)g_ro_page) == E_POINTER, "DDV::GetSwitches(RO)");
            CHECK(ddv->v->GetFourCCCodes(ddv, (DWORD *)g_ro_page, NULL) == E_POINTER, "DDV::GetFourCCCodes(RO)");
            CHECK(ddv->v->GetDirectDraw(ddv, (void **)g_ro_page) == E_POINTER, "DDV::GetDirectDraw(RO)");
            CHECK(ddv->v->GetSurfaceType(ddv, (DWORD *)g_ro_page) == E_POINTER, "DDV::GetSurfaceType(RO)");
            CHECK(ddv->v->CanUseScanLine(ddv, (LONG *)g_ro_page) == E_POINTER, "DDV::CanUseScanLine(RO)");
            CHECK(ddv->v->CanUseOverlayStretch(ddv, (LONG *)g_ro_page) == E_POINTER, "DDV::CanUseOverlayStretch(RO)");
            CHECK(ddv->v->WillUseFullScreen(ddv, (LONG *)g_ro_page) == E_POINTER, "DDV::WillUseFullScreen(RO)");
            IUnknown_Release((IUnknown *)ddv);
        }

        T_IQualProp *qp = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vr, &T_IID_IQualProp, (void **)&qp)) && qp) {
            CHECK(qp->v->get_FramesDroppedInRenderer(qp, (int *)g_ro_page) == E_POINTER, "QP::FramesDropped(RO)");
            CHECK(qp->v->get_FramesDrawn(qp, (int *)g_ro_page) == E_POINTER, "QP::FramesDrawn(RO)");
            CHECK(qp->v->get_AvgFrameRate(qp, (int *)g_ro_page) == E_POINTER, "QP::AvgFrameRate(RO)");
            CHECK(qp->v->get_Jitter(qp, (int *)g_ro_page) == E_POINTER, "QP::Jitter(RO)");
            CHECK(qp->v->get_AvgSyncOffset(qp, (int *)g_ro_page) == E_POINTER, "QP::AvgSyncOffset(RO)");
            CHECK(qp->v->get_DevSyncOffset(qp, (int *)g_ro_page) == E_POINTER, "QP::DevSyncOffset(RO)");
            IUnknown_Release((IUnknown *)qp);
        }

        T_IOverlay *ov = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vr, &T_IID_IOverlay, (void **)&ov)) && ov) {
            CHECK(ov->v->GetWindowHandle(ov, (HWND *)g_ro_page) == E_POINTER, "IOverlay::GetWindowHandle(RO)");
            DWORD nc = 777;
            CHECK(ov->v->GetPalette(ov, &nc, (void **)g_ro_page) == E_POINTER && nc == 777, "IOverlay::GetPalette clobbered");
            RECT r1 = { 1, 2, 3, 4 };
            CHECK(ov->v->GetVideoPosition(ov, &r1, (RECT *)g_ro_page) == E_POINTER && r1.left == 1 && r1.bottom == 4, "IOverlay::GetVideoPosition clobbered");
            CHECK(ov->v->GetClipList(ov, &r1, (RECT *)g_ro_page, (void **)g_ro_page) == E_POINTER && r1.left == 1, "IOverlay::GetClipList clobbered");
            IUnknown_Release((IUnknown *)ov);
        }
        IUnknown_Release(vr);
    }

    /* 2b. CLSID_VideoMixingRenderer9: FilterConfig9, WindowlessControl9, COPP, Deint9, Mon9, Mixer9 */
    IUnknown *vmr9 = NULL;
    hr = CoCreateInstance(&T_CLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&vmr9);
    CHECK(SUCCEEDED(hr) && vmr9 != NULL, "CoCreateInstance(VMR9) hr=0x%08lx", (unsigned long)hr);
    if (vmr9) {
        T_IVMRFilterConfig9 *cfg = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vmr9, &T_IID_IVMRFilterConfig9, (void **)&cfg)) && cfg) {
            /* Win11 26100 parity: GetNumberOfStreams returns VFW_E_VMR_NOT_IN_MIXER_MODE before writable check;
             * GetRenderingPrefs/GetRenderingMode return E_POINTER for NULL and raise AV off-lock for unwritable ptr */
            CHECK(cfg->v->GetNumberOfStreams(cfg, (DWORD *)g_ro_page) == (HRESULT)0x80040296L, "VMR9::GetNumberOfStreams(not-mixer, RO)");
            CHECK(cfg->v->GetRenderingPrefs(cfg, NULL) == E_POINTER, "VMR9::GetRenderingPrefs(NULL)");
            CHECK_RAISES_AV(cfg->v->GetRenderingPrefs(cfg, (DWORD *)g_ro_page), "VMR9::GetRenderingPrefs(RO) AV");
            CHECK(cfg->v->GetRenderingMode(cfg, NULL) == E_POINTER, "VMR9::GetRenderingMode(NULL)");
            CHECK_RAISES_AV(cfg->v->GetRenderingMode(cfg, (DWORD *)g_ro_page), "VMR9::GetRenderingMode(RO) AV");
            CHECK(SUCCEEDED(cfg->v->SetRenderingMode(cfg, 2 /* VMRMode_Windowless */)), "VMR9::SetRenderingMode(Windowless)");
            CHECK(SUCCEEDED(cfg->v->SetNumberOfStreams(cfg, 1)), "VMR9::SetNumberOfStreams(1)");
            CHECK(cfg->v->GetNumberOfStreams(cfg, (DWORD *)g_ro_page) == E_POINTER, "VMR9::GetNumberOfStreams(mixer, RO)");
            IUnknown_Release((IUnknown *)cfg);
        }

        T_IVMRWindowlessControl9 *wc = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vmr9, &T_IID_IVMRWindowlessControl9, (void **)&wc)) && wc) {
            LONG w = 91, h = 92;
            CHECK(wc->v->GetNativeVideoSize(wc, NULL, &h, NULL, NULL) == E_POINTER, "VMR9 WC GetNativeVideoSize(NULL)");
            CHECK_RAISES_AV(wc->v->GetNativeVideoSize(wc, &w, &h, (LONG *)g_ro_page, NULL), "VMR9 WC GetNativeVideoSize(RO) AV");
            CHECK(w == 91 && h == 92, "VMR9 WC GetNativeVideoSize clobbered");
            CHECK(wc->v->GetMinIdealVideoSize(wc, NULL, &h) == E_POINTER, "VMR9 WC GetMinIdealVideoSize(NULL)");
            CHECK_RAISES_AV(wc->v->GetMinIdealVideoSize(wc, &w, (LONG *)g_ro_page), "VMR9 WC GetMinIdealVideoSize(RO) AV");
            CHECK(w == 91, "VMR9 WC GetMinIdealVideoSize clobbered");
            CHECK(wc->v->GetMaxIdealVideoSize(wc, &w, (LONG *)g_na_page) == E_POINTER && w == 91, "VMR9 WC GetMaxIdealVideoSize clobbered");
            RECT r1 = { 5, 6, 7, 8 };
            CHECK(wc->v->GetVideoPosition(wc, NULL, NULL) == E_POINTER, "VMR9 WC GetVideoPosition(NULL)");
            CHECK_RAISES_AV(wc->v->GetVideoPosition(wc, &r1, (RECT *)g_ro_page), "VMR9 WC GetVideoPosition(RO) AV");
            CHECK(r1.left == 5, "VMR9 WC GetVideoPosition clobbered");
            CHECK(wc->v->GetAspectRatioMode(wc, NULL) == E_POINTER, "VMR9 WC GetAspectRatioMode(NULL)");
            CHECK_RAISES_AV(wc->v->GetAspectRatioMode(wc, (DWORD *)g_ro_page), "VMR9 WC GetAspectRatioMode(RO) AV");
            CHECK(wc->v->GetCurrentImage(wc, (BYTE **)g_ro_page) == E_POINTER, "VMR9 WC GetCurrentImage(RO)");
            IUnknown_Release((IUnknown *)wc);
        }

        T_ICopp *copp = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vmr9, &T_IID_IAMCertifiedOutputProt, (void **)&copp)) && copp) {
            GUID g_sent = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
            BYTE *cert = (BYTE *)(uintptr_t)0xBEEFCAFEu;
            hr = copp->v->KeyExchange(copp, &g_sent, &cert, (DWORD *)g_ro_page);
            CHECK(hr == E_POINTER && g_sent.Data1 == 0x11223344 && cert == (BYTE *)(uintptr_t)0xBEEFCAFEu,
                  "COPP::KeyExchange(RW,RW,RO) clobbered: hr=0x%08lx Data1=0x%lx cert=%p", (unsigned long)hr, (unsigned long)g_sent.Data1, cert);
            IUnknown_Release((IUnknown *)copp);
        }

        T_IVMRDeint9 *deint = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vmr9, &T_IID_IVMRDeinterlaceControl9, (void **)&deint)) && deint) {
            CHECK(deint->v->GetNumberOfDeinterlaceModes(deint, NULL, (DWORD *)g_ro_page, NULL) == E_POINTER, "Deint9::GetNumModes(RO)");
            CHECK(deint->v->GetDeinterlaceMode(deint, 0, (GUID *)g_ro_page) == E_POINTER, "Deint9::GetMode(RO)");
            CHECK(deint->v->GetDeinterlacePrefs(deint, (DWORD *)g_ro_page) == E_POINTER, "Deint9::GetPrefs(RO)");
            IUnknown_Release((IUnknown *)deint);
        }

        T_IVMRMon9 *mon = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vmr9, &T_IID_IVMRMonitorConfig9, (void **)&mon)) && mon) {
            CHECK(mon->v->GetMonitor(mon, (UINT *)g_ro_page) == E_POINTER, "Mon9::GetMonitor(RO)");
            CHECK(mon->v->GetDefaultMonitor(mon, (UINT *)g_ro_page) == E_POINTER, "Mon9::GetDefaultMonitor(RO)");
            CHECK(mon->v->GetAvailableMonitors(mon, NULL, 0, (DWORD *)g_ro_page) == E_POINTER, "Mon9::GetAvailableMonitors(RO)");
            IUnknown_Release((IUnknown *)mon);
        }

        T_IVMRMixerControl9 *mix = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(vmr9, &T_IID_IVMRMixerControl9, (void **)&mix)) && mix) {
            CHECK(mix->v->GetAlpha(mix, 0, (float *)g_ro_page) == E_POINTER, "Mixer9::GetAlpha(RO)");
            CHECK(mix->v->GetZOrder(mix, 0, (DWORD *)g_ro_page) == E_POINTER, "Mixer9::GetZOrder(RO)");
            CHECK(mix->v->GetBackgroundClr(mix, (DWORD *)g_ro_page) == E_POINTER, "Mixer9::GetBackgroundClr(RO)");
            CHECK(mix->v->GetMixingPrefs(mix, (DWORD *)g_ro_page) == E_POINTER, "Mixer9::GetMixingPrefs(RO)");
            IUnknown_Release((IUnknown *)mix);
        }
        IUnknown_Release(vmr9);
    }

    /* 2c. CLSID_EnhancedVideoRenderer */
    IUnknown *evr = NULL;
    hr = CoCreateInstance(&T_CLSID_EnhancedVideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&evr);
    CHECK(SUCCEEDED(hr) && evr != NULL, "CoCreateInstance(EVR) hr=0x%08lx", (unsigned long)hr);
    if (evr) {
        T_IEVRFilterConfig *ec = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(evr, &T_IID_IEVRFilterConfig, (void **)&ec)) && ec) {
            CHECK(ec->v->GetNumberOfStreams(ec, (DWORD *)g_ro_page) == E_POINTER, "EVR::GetNumberOfStreams(RO)");
            IUnknown_Release((IUnknown *)ec);
        }
        T_IMFGetService *gs = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(evr, &T_IID_IMFGetService, (void **)&gs)) && gs) {
            CHECK(gs->v->GetService(gs, &T_MR_VIDEO_RENDER_SERVICE, &T_IID_IMFVideoDisplayControl, (void **)g_ro_page) == E_POINTER, "EVR GetService(RO)");
            T_IMFVideoDisplayControl *dc = NULL;
            if (SUCCEEDED(gs->v->GetService(gs, &T_MR_VIDEO_RENDER_SERVICE, &T_IID_IMFVideoDisplayControl, (void **)&dc)) && dc) {
                SIZE s = { 77, 88 };
                CHECK(dc->v->GetNativeVideoSize(dc, NULL, NULL) == E_POINTER, "EVR Display::GetNativeVideoSize(NULL)");
                CHECK_RAISES_AV(dc->v->GetNativeVideoSize(dc, &s, (SIZE *)g_ro_page), "EVR Display::GetNativeVideoSize(RO) AV");
                CHECK(s.cx == 77 && s.cy == 88, "EVR Display::GetNativeVideoSize clobbered");
                T_MFNormRect nr = { 0.25f, 0.25f, 0.75f, 0.75f };
                CHECK(dc->v->GetVideoPosition(dc, NULL, NULL) == E_POINTER, "EVR Display::GetVideoPosition(NULL)");
                CHECK_RAISES_AV(dc->v->GetVideoPosition(dc, &nr, (RECT *)g_ro_page), "EVR Display::GetVideoPosition(RO) AV");
                CHECK(nr.left == 0.25f, "EVR Display::GetVideoPosition clobbered");
                CHECK(dc->v->GetAspectRatioMode(dc, (DWORD *)g_ro_page) == E_POINTER, "EVR Display::GetAspectRatioMode(RO)");
                CHECK(dc->v->GetVideoWindow(dc, (HWND *)g_ro_page) == E_POINTER, "EVR Display::GetVideoWindow(RO)");
                CHECK(dc->v->GetBorderColor(dc, (DWORD *)g_ro_page) == E_POINTER, "EVR Display::GetBorderColor(RO)");
                CHECK(dc->v->GetRenderingPrefs(dc, (DWORD *)g_ro_page) == E_POINTER, "EVR Display::GetRenderingPrefs(RO)");
                CHECK(dc->v->GetFullscreen(dc, (BOOL *)g_ro_page) == E_POINTER, "EVR Display::GetFullscreen(RO)");
                IUnknown_Release((IUnknown *)dc);
            }
            IUnknown_Release((IUnknown *)gs);
        }
        IUnknown_Release(evr);
    }

    /* 2d. CLSID_DSoundRender: IBasicAudio, IAMDirectSound, IDirectSound3DBuffer */
    IUnknown *dsr = NULL;
    hr = CoCreateInstance(&T_CLSID_DSoundRender, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&dsr);
    CHECK(SUCCEEDED(hr) && dsr != NULL, "CoCreateInstance(DSoundRender) hr=0x%08lx", (unsigned long)hr);
    if (dsr) {
        check_qi("DSoundRender", dsr, &T_IID_IBasicAudio);
        T_IBasicAudio *ba = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(dsr, &T_IID_IBasicAudio, (void **)&ba)) && ba) {
            CHECK(ba->v->GetTypeInfoCount(ba, (UINT *)g_ro_page) == E_POINTER, "IBasicAudio::GetTypeInfoCount(RO)");
            CHECK(ba->v->GetTypeInfo(ba, 0, 0, NULL) == E_POINTER, "IBasicAudio::GetTypeInfo(NULL)");
            CHECK(ba->v->GetTypeInfo(ba, 0, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "IBasicAudio::GetTypeInfo(RO)");
            CHECK(ba->v->get_Volume(ba, (LONG *)g_ro_page) == E_POINTER, "IBasicAudio::get_Volume(RO)");
            CHECK(ba->v->get_Balance(ba, (LONG *)g_ro_page) == E_POINTER, "IBasicAudio::get_Balance(RO)");
            IUnknown_Release((IUnknown *)ba);
        }
        T_IAMDirectSound *amds = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(dsr, &T_IID_IAMDirectSound, (void **)&amds)) && amds) {
            CHECK(amds->v->GetDirectSoundInterface(amds, (void **)g_ro_page) == E_POINTER, "AMDS::GetDirectSoundInterface(RO)");
            CHECK(amds->v->GetPrimaryBufferInterface(amds, (void **)g_ro_page) == E_POINTER, "AMDS::GetPrimaryBufferInterface(RO)");
            CHECK(amds->v->GetSecondaryBufferInterface(amds, (void **)g_ro_page) == E_POINTER, "AMDS::GetSecondaryBufferInterface(RO)");
            HWND hw = (HWND)(uintptr_t)0x1234u;
            CHECK(amds->v->GetFocusWindow(amds, &hw, (BOOL *)g_ro_page) == E_POINTER && hw == (HWND)(uintptr_t)0x1234u, "AMDS::GetFocusWindow clobbered");
            IUnknown_Release((IUnknown *)amds);
        }
        T_IDS3DBuf *ds3d = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(dsr, &T_IID_IDirectSound3DBuffer, (void **)&ds3d)) && ds3d) {
            DWORD in_a = 42;
            CHECK(ds3d->v->GetConeAngles(ds3d, &in_a, (DWORD *)g_ro_page) == E_POINTER && in_a == 42, "DS3D::GetConeAngles clobbered");
            CHECK(ds3d->v->GetConeOutsideVolume(ds3d, (LONG *)g_ro_page) == E_POINTER, "DS3D::GetConeOutsideVolume(RO)");
            CHECK(ds3d->v->GetMaxDistance(ds3d, (float *)g_ro_page) == E_POINTER, "DS3D::GetMaxDistance(RO)");
            CHECK(ds3d->v->GetMinDistance(ds3d, (float *)g_ro_page) == E_POINTER, "DS3D::GetMinDistance(RO)");
            CHECK(ds3d->v->GetMode(ds3d, (DWORD *)g_ro_page) == E_POINTER, "DS3D::GetMode(RO)");
            IUnknown_Release((IUnknown *)ds3d);
        }
        IUnknown_Release(dsr);
    }

    /* 2e. CLSID_NullRenderer */
    IUnknown *nr = NULL;
    hr = CoCreateInstance(&T_CLSID_NullRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&nr);
    CHECK(SUCCEEDED(hr) && nr != NULL, "CoCreateInstance(NullRenderer) hr=0x%08lx", (unsigned long)hr);
    if (nr) {
        check_qi("NullRenderer", nr, &IID_IUnknown);
        IUnknown_Release(nr);
    }
}

/* ================================================================ 3. com_runtime.cpp */
static void test_com_runtime(void)
{
    HRESULT hr;

    /* 3a. CoGetClassObject / CoCreateInstance / CoCreateInstanceEx / CoRegisterClassObject */
    XMM_BEGIN();
    hr = CoGetClassObject(&T_CLSID_GlobalOptions, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, NULL);
    XMM_END("CoGetClassObject(NULL)");
    CHECK(hr == E_INVALIDARG, "CoGetClassObject(NULL) hr=0x%08lx", (unsigned long)hr);
    CHECK(CoGetClassObject(&T_CLSID_GlobalOptions, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)g_ro_page) == E_INVALIDARG, "CoGetClassObject(RO)");
    CHECK(CoGetClassObject(&T_CLSID_GlobalOptions, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)g_na_page) == E_INVALIDARG, "CoGetClassObject(NA)");

    XMM_BEGIN();
    hr = CoCreateInstance(&T_CLSID_GlobalOptions, NULL, CLSCTX_INPROC_SERVER, &T_IID_IGlobalOptions, NULL);
    XMM_END("CoCreateInstance(NULL)");
    CHECK(hr == E_INVALIDARG, "CoCreateInstance(NULL) hr=0x%08lx", (unsigned long)hr);
    CHECK(CoCreateInstance(&T_CLSID_GlobalOptions, NULL, CLSCTX_INPROC_SERVER, &T_IID_IGlobalOptions, (void **)g_ro_page) == E_INVALIDARG, "CoCreateInstance(RO)");
    CHECK(CoCreateInstance(&T_CLSID_GlobalOptions, NULL, CLSCTX_INPROC_SERVER, &T_IID_IGlobalOptions, (void **)g_na_page) == E_INVALIDARG, "CoCreateInstance(NA)");

    CHECK(CoCreateInstanceEx(&T_CLSID_GlobalOptions, NULL, CLSCTX_INPROC_SERVER, NULL, 1, (MULTI_QI *)g_ro_page) == E_INVALIDARG, "CoCreateInstanceEx(RO)");
    CHECK(CoCreateInstanceEx(&T_CLSID_GlobalOptions, NULL, CLSCTX_INPROC_SERVER, NULL, 1, (MULTI_QI *)g_na_page) == E_INVALIDARG, "CoCreateInstanceEx(NA)");

    DummyUnk dum = { &k_dummy_vtbl, 1 };
    CHECK(CoRegisterClassObject(&T_CLSID_DummyReg, (IUnknown *)&dum, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, NULL) == E_INVALIDARG, "CoRegisterClassObject(NULL)");
    CHECK(CoRegisterClassObject(&T_CLSID_DummyReg, (IUnknown *)&dum, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, (DWORD *)g_ro_page) == E_INVALIDARG, "CoRegisterClassObject(RO)");
    CHECK(dum.refs == 1, "CoRegisterClassObject(RO) ref leak refs=%ld", (long)dum.refs);

    /* 3b. GlobalOptions::Query */
    T_IGlobalOptions *go = NULL;
    hr = CoCreateInstance(&T_CLSID_GlobalOptions, NULL, CLSCTX_INPROC_SERVER, &T_IID_IGlobalOptions, (void **)&go);
    CHECK(SUCCEEDED(hr) && go != NULL, "CoCreateInstance(GlobalOptions) hr=0x%08lx", (unsigned long)hr);
    if (go) {
        check_qi("GlobalOptions", (IUnknown *)go, &T_IID_IGlobalOptions);
        CHECK(go->v->Query(go, 1, NULL) == E_INVALIDARG, "GlobalOptions::Query(NULL)");
        CHECK(go->v->Query(go, 1, (ULONG_PTR *)g_ro_page) == E_INVALIDARG, "GlobalOptions::Query(RO)");
        CHECK(go->v->Query(go, 1, (ULONG_PTR *)g_na_page) == E_INVALIDARG, "GlobalOptions::Query(NA)");
        ULONG_PTR v = 0xdeadbeefu;
        CHECK(go->v->Query(go, 1, &v) == S_OK, "GlobalOptions::Query(RW)");
        IUnknown_Release((IUnknown *)go);
    }

    /* 3c. RunningObjectTable + EnumMoniker */
    CHECK(GetRunningObjectTable(0, NULL) == E_INVALIDARG, "GetRunningObjectTable(NULL)");
    CHECK(GetRunningObjectTable(0, (IRunningObjectTable **)g_ro_page) == E_INVALIDARG, "GetRunningObjectTable(RO)");
    CHECK(GetRunningObjectTable(0, (IRunningObjectTable **)g_na_page) == E_INVALIDARG, "GetRunningObjectTable(NA)");

    IRunningObjectTable *rot = NULL;
    hr = GetRunningObjectTable(0, &rot);
    CHECK(SUCCEEDED(hr) && rot != NULL, "GetRunningObjectTable(RW) hr=0x%08lx", (unsigned long)hr);
    if (rot) {
        check_qi("ROT", (IUnknown *)rot, &IID_IRunningObjectTable);
        CHECK(IRunningObjectTable_EnumRunning(rot, NULL) == E_INVALIDARG, "ROT::EnumRunning(NULL)");
        CHECK(IRunningObjectTable_EnumRunning(rot, (IEnumMoniker **)g_ro_page) == E_POINTER, "ROT::EnumRunning(RO)");
        CHECK(IRunningObjectTable_EnumRunning(rot, (IEnumMoniker **)g_na_page) == E_POINTER, "ROT::EnumRunning(NA)");

        IMoniker *mk = NULL;
        hr = CreateItemMoniker(L"!", L"H87Com19RotItem", &mk);
        CHECK(SUCCEEDED(hr) && mk != NULL, "CreateItemMoniker hr=0x%08lx", (unsigned long)hr);
        if (mk) {
            CHECK(IRunningObjectTable_Register(rot, 0, (IUnknown *)&dum, mk, NULL) == E_INVALIDARG, "ROT::Register(NULL)");
            CHECK(IRunningObjectTable_Register(rot, 0, (IUnknown *)&dum, mk, (DWORD *)g_ro_page) == E_POINTER, "ROT::Register(RO)");
            CHECK(dum.refs == 1, "ROT::Register(RO) ref leak refs=%ld", (long)dum.refs);

            DWORD cookie = 0;
            hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)&dum, mk, &cookie);
            CHECK(SUCCEEDED(hr) && cookie != 0, "ROT::Register(RW) hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                LONG before = dum.refs;
                CHECK(IRunningObjectTable_GetObject(rot, mk, NULL) == E_POINTER, "ROT::GetObject(NULL)");
                CHECK(IRunningObjectTable_GetObject(rot, mk, (IUnknown **)g_ro_page) == E_POINTER, "ROT::GetObject(RO)");
                CHECK(IRunningObjectTable_GetObject(rot, mk, (IUnknown **)g_na_page) == E_POINTER, "ROT::GetObject(NA)");
                CHECK(dum.refs == before, "ROT::GetObject(RO/NA) ref leak %ld != %ld", (long)dum.refs, (long)before);

                IEnumMoniker *em = NULL;
                hr = IRunningObjectTable_EnumRunning(rot, &em);
                CHECK(SUCCEEDED(hr) && em != NULL, "ROT::EnumRunning(RW) hr=0x%08lx", (unsigned long)hr);
                if (em) {
                    CHECK(IEnumMoniker_Clone(em, NULL) == E_INVALIDARG, "EnumMoniker::Clone(NULL)");
                    CHECK(IEnumMoniker_Clone(em, (IEnumMoniker **)g_ro_page) == E_POINTER, "EnumMoniker::Clone(RO)");
                    CHECK(IEnumMoniker_Next(em, 1, (IMoniker **)g_ro_page, NULL) == E_POINTER, "EnumMoniker::Next(RO,NULL)");
                    IMoniker *out_mk = (IMoniker *)(uintptr_t)0xCAFEBABEu;
                    CHECK(IEnumMoniker_Next(em, 1, &out_mk, (ULONG *)g_ro_page) == E_POINTER && out_mk == (IMoniker *)(uintptr_t)0xCAFEBABEu,
                          "EnumMoniker::Next(RW,RO) clobbered out_mk=%p", out_mk);
                    IUnknown_Release((IUnknown *)em);
                }
                IRunningObjectTable_Revoke(rot, cookie);
            }
            IUnknown_Release((IUnknown *)mk);
        }
        IUnknown_Release((IUnknown *)rot);
    }

    /* 3d. CreateBindCtx + IBindCtx + IEnumString */
    CHECK(CreateBindCtx(0, NULL) == E_INVALIDARG, "CreateBindCtx(NULL)");
    CHECK(CreateBindCtx(0, (IBindCtx **)g_ro_page) == E_INVALIDARG, "CreateBindCtx(RO)");
    CHECK(CreateBindCtx(0, (IBindCtx **)g_na_page) == E_INVALIDARG, "CreateBindCtx(NA)");

    IBindCtx *bc = NULL;
    hr = CreateBindCtx(0, &bc);
    CHECK(SUCCEEDED(hr) && bc != NULL, "CreateBindCtx(RW) hr=0x%08lx", (unsigned long)hr);
    if (bc) {
        check_qi("BindCtx", (IUnknown *)bc, &IID_IBindCtx);
        CHECK(IBindCtx_SetBindOptions(bc, (BIND_OPTS *)g_na_page) == E_POINTER, "BindCtx::SetBindOptions(NA)");
        CHECK(IBindCtx_GetBindOptions(bc, (BIND_OPTS *)g_ro_page) == E_POINTER, "BindCtx::GetBindOptions(RO)");
        CHECK(IBindCtx_GetBindOptions(bc, (BIND_OPTS *)g_na_page) == E_POINTER, "BindCtx::GetBindOptions(NA)");
        CHECK(IBindCtx_EnumObjectParam(bc, NULL) == E_POINTER, "BindCtx::EnumObjectParam(NULL)");
        CHECK(IBindCtx_EnumObjectParam(bc, (IEnumString **)g_ro_page) == E_POINTER, "BindCtx::EnumObjectParam(RO)");
        CHECK(IBindCtx_EnumObjectParam(bc, (IEnumString **)g_na_page) == E_POINTER, "BindCtx::EnumObjectParam(NA)");

        CHECK(SUCCEEDED(IBindCtx_RegisterObjectParam(bc, (LPOLESTR)L"Key1", (IUnknown *)&dum)), "BindCtx::RegisterObjectParam");
        LONG before = dum.refs;
        CHECK(IBindCtx_GetObjectParam(bc, (LPOLESTR)L"Key1", NULL) == E_POINTER, "BindCtx::GetObjectParam(NULL)");
        CHECK(IBindCtx_GetObjectParam(bc, (LPOLESTR)L"Key1", (IUnknown **)g_ro_page) == E_POINTER, "BindCtx::GetObjectParam(RO)");
        CHECK(dum.refs == before, "BindCtx::GetObjectParam(RO) ref leak");

        IEnumString *es = (IEnumString *)(uintptr_t)0xCAFEBABEu;
        hr = IBindCtx_EnumObjectParam(bc, &es);
        CHECK(hr == E_NOTIMPL && es == NULL, "BindCtx::EnumObjectParam(RW) hr=0x%08lx es=%p", (unsigned long)hr, es);
        IBindCtx_RevokeObjectParam(bc, (LPOLESTR)L"Key1");
        IUnknown_Release((IUnknown *)bc);
    }

    /* 3e. RegisterActiveObject / GetActiveObject */
    CHECK(RegisterActiveObject((IUnknown *)&dum, &T_CLSID_DummyReg, ACTIVEOBJECT_WEAK, (DWORD *)g_ro_page) == E_INVALIDARG, "RegisterActiveObject(RO)");
    CHECK(GetActiveObject(&T_CLSID_DummyReg, NULL, NULL) == E_INVALIDARG, "GetActiveObject(NULL)");
    CHECK(GetActiveObject(&T_CLSID_DummyReg, NULL, (IUnknown **)g_ro_page) == E_INVALIDARG, "GetActiveObject(RO)");

    /* 3f. twinui / firewallapi / clbcatq DllGetClassObject & GetCatalogObject */
    typedef HRESULT (WINAPI *pfn_DGCO)(REFCLSID, REFIID, void **);
    typedef HRESULT (WINAPI *pfn_GCO)(REFIID, void **);
    HMODULE h_tw = LoadLibraryA("twinui.dll");
    if (h_tw) {
        pfn_DGCO fn = (pfn_DGCO)(void *)GetProcAddress(h_tw, "DllGetClassObject");
        CHECK(fn != NULL, "twinui!DllGetClassObject");
        if (fn) {
            CHECK(fn(&T_CLSID_TwinUI_Aam, &IID_IClassFactory, NULL) == E_POINTER, "twinui DGCO(NULL)");
            CHECK(fn(&T_CLSID_TwinUI_Aam, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "twinui DGCO(RO)");
            CHECK(fn((REFCLSID)g_na_page, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "twinui DGCO(NA,RO)");
        }
    }
    HMODULE h_fw = LoadLibraryA("firewallapi.dll");
    if (h_fw) {
        pfn_DGCO fn = (pfn_DGCO)(void *)GetProcAddress(h_fw, "DllGetClassObject");
        CHECK(fn != NULL, "firewallapi!DllGetClassObject");
        if (fn) {
            CHECK(fn(&T_CLSID_NetFwMgr, &IID_IClassFactory, NULL) == E_POINTER, "firewallapi DGCO(NULL)");
            CHECK(fn(&T_CLSID_NetFwMgr, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "firewallapi DGCO(RO)");
            void *cf = NULL;
            CHECK(fn(&T_CLSID_NetFwMgr, &IID_IClassFactory, &cf) == S_OK && cf != NULL, "firewallapi DGCO(RW)");
            if (cf) IUnknown_Release((IUnknown *)cf);
        }
    }
    HMODULE h_clb = LoadLibraryA("clbcatq.dll");
    if (h_clb) {
        pfn_DGCO fn = (pfn_DGCO)(void *)GetProcAddress(h_clb, "DllGetClassObject");
        pfn_GCO fn2 = (pfn_GCO)(void *)GetProcAddress(h_clb, "GetCatalogObject");
        CHECK(fn != NULL && fn2 != NULL, "clbcatq exports");
        if (fn) {
            CHECK(fn(&T_CLSID_DummyReg, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "clbcatq DGCO(RO)");
            void *cf = (void *)(uintptr_t)0xCAFEBABEu;
            CHECK(fn(&T_CLSID_DummyReg, &IID_IClassFactory, &cf) == CLASS_E_CLASSNOTAVAILABLE && cf == NULL, "clbcatq DGCO(RW)");
        }
        if (fn2) {
            CHECK(fn2(&IID_IUnknown, (void **)g_ro_page) == E_POINTER, "clbcatq GCO(RO)");
            void *cat = (void *)(uintptr_t)0xCAFEBABEu;
            CHECK(fn2(&IID_IUnknown, &cat) == E_NOINTERFACE && cat == NULL, "clbcatq GCO(RW)");
        }
    }
}

int main(void)
{
    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc RO/NA pages failed");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0xA5, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO failed");

    PVOID veh = AddVectoredExceptionHandler(1, av_veh);
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx failed");

    test_mfsinks();
    test_dshow_render();
    test_com_runtime();

    if (veh) RemoveVectoredExceptionHandler(veh);

    /* Verify RO page was never modified */
    int ro_clean = 1;
    for (int i = 0; i < 4096; i++) {
        if (g_ro_page[i] != 0xA5) { ro_clean = 0; break; }
    }
    CHECK(ro_clean, "RO page was modified!");

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H87_P3_COM19_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H87_P3_COM19_1440 OK (%d checks)\n", g_checks);
    return 0;
}
