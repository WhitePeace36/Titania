/* Regression test for Bug Hunt 87 P3 COM16 (H84-AV-12 Part 16):
 * Fault-safe COM/pointer/scalar/struct out-parameter clears & publishes +
 * multi-out-param non-clobber + zero refcount leaks + x64 XMM6-15 preservation
 * across src/ddraw.cpp, src/mfwriter.cpp, and src/mf_dxva_ifaces.cpp.
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <ddraw.h>
#include <d3d.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mfreadwrite.h>
#include <mfmediaengine.h>
#include <mferror.h>
#include <evr.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>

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

static ULONG com_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static uint8_t *g_ro_page;
static uint8_t *g_na_page;
static uint8_t g_ro_ref[4096];

static void check_ro_untouched(const char *tag)
{
    CHECK(memcmp(g_ro_page, g_ro_ref, 4096) == 0, "PAGE_READONLY mutated in %s", tag);
}

/* ---- Local GUIDs ---- */
DEFINE_GUID(T_GUID_NULL,                        0x00000000, 0x0000, 0x0000, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);
DEFINE_GUID(T_IID_IMFSinkWriterEx,              0x588d72ab, 0x5bc1, 0x496a, 0x87, 0x14, 0xb7, 0x06, 0x17, 0x14, 0x1b, 0x25);
DEFINE_GUID(T_IID_IMFSinkWriterEncoderConfig,   0x17c3779e, 0x3cde, 0x4ede, 0x8c, 0x60, 0x38, 0x99, 0xf5, 0xf5, 0x3a, 0xd6);
DEFINE_GUID(T_CLSID_MFMediaEngineClassFactory,  0xb44392da, 0x499b, 0x446b, 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5);
DEFINE_GUID(T_MF_WORKQUEUE_SERVICES,            0x8e37d489, 0x41e0, 0x413a, 0x90, 0x68, 0x28, 0x7c, 0x88, 0x6d, 0x8d, 0xda);
DEFINE_GUID(T_MF_METADATA_PROVIDER_SVC,         0xdb214084, 0x58a4, 0x4d2e, 0xb8, 0x4f, 0x6f, 0x75, 0x5b, 0x2f, 0x7a, 0x0d);
DEFINE_GUID(T_MR_AUDIO_POLICY_SVC,              0x911fd737, 0x6775, 0x4ab0, 0xa6, 0x14, 0x29, 0x78, 0x62, 0xfd, 0xac, 0x88);
DEFINE_GUID(T_MF_SESSION_QUALITY_MANAGER,       0x1e83d482, 0x1f1c, 0x4571, 0x84, 0x05, 0x88, 0xf4, 0xb2, 0x18, 0x1f, 0x73);
DEFINE_GUID(T_MR_VIDEO_RENDER_SVC,              0x1092a86c, 0xab1a, 0x459a, 0xa3, 0x36, 0x83, 0x1f, 0xbc, 0x4d, 0x11, 0xff);
DEFINE_GUID(T_MR_VIDEO_MIXER_SVC,               0x073cd2fc, 0x6cf4, 0x40b7, 0x88, 0x59, 0xe8, 0x95, 0x52, 0xc8, 0x41, 0xf8);

DEFINE_GUID(T_IID_IMFWorkQueueServicesEx,       0x96bf961b, 0x40fe, 0x42f1, 0xba, 0x9d, 0x32, 0x02, 0x38, 0xb4, 0x97, 0x00);
DEFINE_GUID(T_IID_IMFRealTimeClient,            0x2347d60b, 0x3fb5, 0x480c, 0x88, 0x03, 0x8d, 0xf3, 0xad, 0xcd, 0x3e, 0xf0);
DEFINE_GUID(T_IID_IMFRealTimeClientEx,          0x03910848, 0xab16, 0x4611, 0xb1, 0x00, 0x17, 0xb8, 0x8a, 0xe2, 0xf2, 0x48);
DEFINE_GUID(T_IID_IMFTimedText,                 0x1f2a94c9, 0xa3df, 0x430d, 0x9d, 0x0f, 0xac, 0xd8, 0x5d, 0xdc, 0x29, 0xaf);
DEFINE_GUID(T_IID_IMFTimedTextStyle,            0x09b2455d, 0xb834, 0x4f01, 0xa3, 0x47, 0x90, 0x52, 0xe2, 0x1c, 0x45, 0x0e);
DEFINE_GUID(T_IID_IMFTimedTextTrack,            0x8822c32d, 0x654e, 0x4233, 0xbf, 0x21, 0xd7, 0xf2, 0xe6, 0x7d, 0x30, 0xd4);
DEFINE_GUID(T_IID_IMFTimedTextTrackList,        0x23ff334c, 0x442c, 0x445f, 0xbc, 0xcc, 0xed, 0xc4, 0x38, 0xaa, 0x11, 0xe2);
DEFINE_GUID(T_IID_IMFTimedTextRegion,           0xc8d22afc, 0xbc47, 0x4bdf, 0x9b, 0x04, 0x78, 0x7e, 0x49, 0xce, 0x3f, 0x58);
DEFINE_GUID(T_IID_IMFTimedTextCue,              0x1e560447, 0x9a2b, 0x43e1, 0xa9, 0x4c, 0xb0, 0xaa, 0xab, 0xfb, 0xfb, 0xc9);
DEFINE_GUID(T_IID_IMFTimedTextCueList,          0xad128745, 0x211b, 0x40a0, 0x99, 0x81, 0xfe, 0x65, 0xf1, 0x66, 0xd0, 0xfd);
DEFINE_GUID(T_IID_IMFTimedTextFormattedText,    0xe13af3c1, 0x4d47, 0x4354, 0xb1, 0xf5, 0xe8, 0x3a, 0xe0, 0xec, 0xae, 0x60);
DEFINE_GUID(T_IID_IMFTimedTextBinary,           0x4ae3a412, 0x0545, 0x43c4, 0xbf, 0x6f, 0x6b, 0x97, 0xa5, 0xc6, 0xc4, 0x32);
DEFINE_GUID(T_IID_IMFAudioPolicy,               0xa0638c2b, 0x6465, 0x4395, 0x9a, 0xe7, 0xa3, 0x21, 0xa9, 0xfd, 0x28, 0x56);
DEFINE_GUID(T_IID_IMFQualityAdvise,             0xec15e2e9, 0xe36b, 0x4f7c, 0x87, 0x58, 0x77, 0xd4, 0x52, 0xef, 0x4c, 0xe7);
DEFINE_GUID(T_IID_IMFQualityAdvise2,            0xf3706f0d, 0x8ea2, 0x4886, 0x80, 0x00, 0x71, 0x55, 0xe9, 0xec, 0x2e, 0xae);
DEFINE_GUID(T_IID_IMFQualityAdviseLimits,       0xdfcd8e4d, 0x30b5, 0x4567, 0xac, 0xaa, 0x8e, 0xb5, 0xb7, 0x85, 0x3d, 0xc9);
DEFINE_GUID(T_IID_IMFClockConsumer,             0x6ef2a662, 0x47c0, 0x4666, 0xb1, 0x3d, 0xcb, 0xb7, 0x17, 0xf2, 0xfa, 0x2c);
DEFINE_GUID(T_IID_IMFByteStreamTimeSeek,        0x64976bfa, 0xfb61, 0x4041, 0x90, 0x69, 0x8c, 0x9a, 0x5f, 0x65, 0x9b, 0xeb);
DEFINE_GUID(T_CLSID_DirectDraw7,                0x3c305196, 0x50db, 0x11d3, 0x9c, 0xfe, 0x00, 0xc0, 0x4f, 0xd9, 0x30, 0xc5);
DEFINE_GUID(T_CLSID_DirectDrawClipper,          0x593817a0, 0x7db3, 0x11cf, 0xa2, 0xde, 0x00, 0xaa, 0x00, 0xb9, 0x33, 0x56);
DEFINE_GUID(T_PRIV_GUID,                        0x12345678, 0x9abc, 0x4def, 0x81, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef);

/* ---- Minimal C vtables for interfaces absent from MinGW headers ---- */
typedef struct T_WorkQueueServicesEx T_WorkQueueServicesEx;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_WorkQueueServicesEx *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_WorkQueueServicesEx *);
    ULONG (STDMETHODCALLTYPE *Release)(T_WorkQueueServicesEx *);
    HRESULT (STDMETHODCALLTYPE *BeginRegisterTopologyWorkQueuesWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncCallback *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *EndRegisterTopologyWorkQueuesWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncResult *);
    HRESULT (STDMETHODCALLTYPE *BeginUnregisterTopologyWorkQueuesWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncCallback *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *EndUnregisterTopologyWorkQueuesWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncResult *);
    HRESULT (STDMETHODCALLTYPE *GetTopologyWorkQueueMMCSSClass)(T_WorkQueueServicesEx *, DWORD, LPWSTR, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetTopologyWorkQueueMMCSSTaskId)(T_WorkQueueServicesEx *, DWORD, DWORD *);
    HRESULT (STDMETHODCALLTYPE *BeginRegisterPlatformWorkQueueWithMMCSS)(T_WorkQueueServicesEx *, DWORD, LPCWSTR, DWORD, IMFAsyncCallback *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *EndRegisterPlatformWorkQueueWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncResult *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *BeginUnregisterPlatformWorkQueueWithMMCSS)(T_WorkQueueServicesEx *, DWORD, IMFAsyncCallback *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *EndUnregisterPlatformWorkQueueWithMMCSS)(T_WorkQueueServicesEx *, IMFAsyncResult *);
    HRESULT (STDMETHODCALLTYPE *GetPlaftormWorkQueueMMCSSClass)(T_WorkQueueServicesEx *, DWORD, LPWSTR, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetPlatformWorkQueueMMCSSTaskId)(T_WorkQueueServicesEx *, DWORD, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetTopologyWorkQueueMMCSSPriority)(T_WorkQueueServicesEx *, DWORD, LONG *);
    HRESULT (STDMETHODCALLTYPE *BeginRegisterPlatformWorkQueueWithMMCSSEx)(T_WorkQueueServicesEx *, DWORD, LPCWSTR, DWORD, LONG, IMFAsyncCallback *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetPlatformWorkQueueMMCSSPriority)(T_WorkQueueServicesEx *, DWORD, LONG *);
} T_WorkQueueServicesExVtbl;
struct T_WorkQueueServicesEx { T_WorkQueueServicesExVtbl *lpVtbl; };

typedef struct T_RealTimeClientEx T_RealTimeClientEx;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_RealTimeClientEx *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_RealTimeClientEx *);
    ULONG (STDMETHODCALLTYPE *Release)(T_RealTimeClientEx *);
    HRESULT (STDMETHODCALLTYPE *RegisterThreadsEx)(T_RealTimeClientEx *, DWORD *, LPCWSTR, LONG);
    HRESULT (STDMETHODCALLTYPE *UnregisterThreads)(T_RealTimeClientEx *);
    HRESULT (STDMETHODCALLTYPE *SetWorkQueueEx)(T_RealTimeClientEx *, DWORD, LONG);
} T_RealTimeClientExVtbl;
struct T_RealTimeClientEx { T_RealTimeClientExVtbl *lpVtbl; };

typedef struct T_TTBinary T_TTBinary;
typedef struct T_TTStyle T_TTStyle;
typedef struct T_TTRegion T_TTRegion;
typedef struct T_TTFmtText T_TTFmtText;
typedef struct T_TTCue T_TTCue;
typedef struct T_TTCueList T_TTCueList;
typedef struct T_TTTrack T_TTTrack;
typedef struct T_TTTrackList T_TTTrackList;
typedef struct T_TimedText T_TimedText;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTBinary *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTBinary *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTBinary *);
    HRESULT (STDMETHODCALLTYPE *GetData)(T_TTBinary *, const BYTE **, DWORD *);
} T_TTBinaryVtbl;
struct T_TTBinary { T_TTBinaryVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTStyle *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTStyle *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTStyle *);
    HRESULT (STDMETHODCALLTYPE *GetName)(T_TTStyle *, LPWSTR *);
    BOOL (STDMETHODCALLTYPE *IsExternal)(T_TTStyle *);
    HRESULT (STDMETHODCALLTYPE *GetFontFamily)(T_TTStyle *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetFontSize)(T_TTStyle *, double *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetColor)(T_TTStyle *, MFARGB *);
    HRESULT (STDMETHODCALLTYPE *GetBackgroundColor)(T_TTStyle *, MFARGB *);
    HRESULT (STDMETHODCALLTYPE *GetShowBackgroundAlways)(T_TTStyle *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetFontStyle)(T_TTStyle *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetBold)(T_TTStyle *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetRightToLeft)(T_TTStyle *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetTextAlignment)(T_TTStyle *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetTextDecoration)(T_TTStyle *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetTextOutline)(T_TTStyle *, MFARGB *, double *, double *, DWORD *);
} T_TTStyleVtbl;
struct T_TTStyle { T_TTStyleVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTRegion *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTRegion *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTRegion *);
    HRESULT (STDMETHODCALLTYPE *GetName)(T_TTRegion *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetPosition)(T_TTRegion *, double *, double *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetExtent)(T_TTRegion *, double *, double *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetBackgroundColor)(T_TTRegion *, MFARGB *);
    HRESULT (STDMETHODCALLTYPE *GetWritingMode)(T_TTRegion *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetDisplayAlignment)(T_TTRegion *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetLineHeight)(T_TTRegion *, double *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetClipOverflow)(T_TTRegion *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetPadding)(T_TTRegion *, double *, double *, double *, double *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetWrap)(T_TTRegion *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *GetZIndex)(T_TTRegion *, INT32 *);
    HRESULT (STDMETHODCALLTYPE *GetScrollMode)(T_TTRegion *, DWORD *);
} T_TTRegionVtbl;
struct T_TTRegion { T_TTRegionVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTFmtText *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTFmtText *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTFmtText *);
    HRESULT (STDMETHODCALLTYPE *GetText)(T_TTFmtText *, LPWSTR *);
    DWORD (STDMETHODCALLTYPE *GetSubformattingCount)(T_TTFmtText *);
    HRESULT (STDMETHODCALLTYPE *GetSubformatting)(T_TTFmtText *, DWORD, DWORD *, DWORD *, T_TTStyle **);
} T_TTFmtTextVtbl;
struct T_TTFmtText { T_TTFmtTextVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTCue *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTCue *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTCue *);
    DWORD (STDMETHODCALLTYPE *GetId)(T_TTCue *);
    HRESULT (STDMETHODCALLTYPE *GetOriginalId)(T_TTCue *, LPWSTR *);
    DWORD (STDMETHODCALLTYPE *GetCueKind)(T_TTCue *);
    double (STDMETHODCALLTYPE *GetStartTime)(T_TTCue *);
    double (STDMETHODCALLTYPE *GetDuration)(T_TTCue *);
    DWORD (STDMETHODCALLTYPE *GetTrackId)(T_TTCue *);
    HRESULT (STDMETHODCALLTYPE *GetData)(T_TTCue *, T_TTBinary **);
    HRESULT (STDMETHODCALLTYPE *GetRegion)(T_TTCue *, T_TTRegion **);
    HRESULT (STDMETHODCALLTYPE *GetStyle)(T_TTCue *, T_TTStyle **);
    DWORD (STDMETHODCALLTYPE *GetLineCount)(T_TTCue *);
    HRESULT (STDMETHODCALLTYPE *GetLine)(T_TTCue *, DWORD, T_TTFmtText **);
} T_TTCueVtbl;
struct T_TTCue { T_TTCueVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTCueList *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTCueList *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTCueList *);
    DWORD (STDMETHODCALLTYPE *GetLength)(T_TTCueList *);
    HRESULT (STDMETHODCALLTYPE *GetCueByIndex)(T_TTCueList *, DWORD, T_TTCue **);
    HRESULT (STDMETHODCALLTYPE *GetCueById)(T_TTCueList *, DWORD, T_TTCue **);
    HRESULT (STDMETHODCALLTYPE *GetCueByOriginalId)(T_TTCueList *, LPCWSTR, T_TTCue **);
    HRESULT (STDMETHODCALLTYPE *AddTextCue)(T_TTCueList *, double, double, LPCWSTR, T_TTCue **);
    HRESULT (STDMETHODCALLTYPE *AddDataCue)(T_TTCueList *, double, double, const BYTE *, DWORD, T_TTCue **);
    HRESULT (STDMETHODCALLTYPE *RemoveCue)(T_TTCueList *, T_TTCue *);
} T_TTCueListVtbl;
struct T_TTCueList { T_TTCueListVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTTrack *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTTrack *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTTrack *);
    DWORD (STDMETHODCALLTYPE *GetId)(T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetLabel)(T_TTTrack *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetLabel)(T_TTTrack *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetLanguage)(T_TTTrack *, LPWSTR *);
    DWORD (STDMETHODCALLTYPE *GetTrackKind)(T_TTTrack *);
    BOOL (STDMETHODCALLTYPE *IsInBand)(T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetInBandMetadataTrackDispatchType)(T_TTTrack *, LPWSTR *);
    BOOL (STDMETHODCALLTYPE *IsActive)(T_TTTrack *);
    DWORD (STDMETHODCALLTYPE *GetErrorCode)(T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetExtendedErrorCode)(T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetDataFormat)(T_TTTrack *, GUID *);
    DWORD (STDMETHODCALLTYPE *GetReadyState)(T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetCueList)(T_TTTrack *, T_TTCueList **);
} T_TTTrackVtbl;
struct T_TTTrack { T_TTTrackVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TTTrackList *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TTTrackList *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TTTrackList *);
    DWORD (STDMETHODCALLTYPE *GetLength)(T_TTTrackList *);
    HRESULT (STDMETHODCALLTYPE *GetTrack)(T_TTTrackList *, DWORD, T_TTTrack **);
    HRESULT (STDMETHODCALLTYPE *GetTrackById)(T_TTTrackList *, DWORD, T_TTTrack **);
} T_TTTrackListVtbl;
struct T_TTTrackList { T_TTTrackListVtbl *lpVtbl; };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_TimedText *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_TimedText *);
    ULONG (STDMETHODCALLTYPE *Release)(T_TimedText *);
    HRESULT (STDMETHODCALLTYPE *RegisterNotifications)(T_TimedText *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *SelectTrack)(T_TimedText *, DWORD, BOOL);
    HRESULT (STDMETHODCALLTYPE *AddDataSource)(T_TimedText *, IMFByteStream *, LPCWSTR, LPCWSTR, DWORD, BOOL, DWORD *);
    HRESULT (STDMETHODCALLTYPE *AddDataSourceFromUrl)(T_TimedText *, LPCWSTR, LPCWSTR, LPCWSTR, DWORD, BOOL, DWORD *);
    HRESULT (STDMETHODCALLTYPE *AddTrack)(T_TimedText *, LPCWSTR, LPCWSTR, DWORD, T_TTTrack **);
    HRESULT (STDMETHODCALLTYPE *RemoveTrack)(T_TimedText *, T_TTTrack *);
    HRESULT (STDMETHODCALLTYPE *GetCueTimeOffset)(T_TimedText *, double *);
    HRESULT (STDMETHODCALLTYPE *SetCueTimeOffset)(T_TimedText *, double);
    HRESULT (STDMETHODCALLTYPE *GetTracks)(T_TimedText *, T_TTTrackList **);
    HRESULT (STDMETHODCALLTYPE *GetActiveTracks)(T_TimedText *, T_TTTrackList **);
    HRESULT (STDMETHODCALLTYPE *GetTextTracks)(T_TimedText *, T_TTTrackList **);
    HRESULT (STDMETHODCALLTYPE *GetMetadataTracks)(T_TimedText *, T_TTTrackList **);
    HRESULT (STDMETHODCALLTYPE *SetInBandEnabled)(T_TimedText *, BOOL);
    BOOL (STDMETHODCALLTYPE *IsInBandEnabled)(T_TimedText *);
} T_TimedTextVtbl;
struct T_TimedText { T_TimedTextVtbl *lpVtbl; };

typedef struct T_QualityAdvise2 T_QualityAdvise2;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_QualityAdvise2 *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_QualityAdvise2 *);
    ULONG (STDMETHODCALLTYPE *Release)(T_QualityAdvise2 *);
    HRESULT (STDMETHODCALLTYPE *SetDropMode)(T_QualityAdvise2 *, DWORD);
    HRESULT (STDMETHODCALLTYPE *SetQualityLevel)(T_QualityAdvise2 *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetDropMode)(T_QualityAdvise2 *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetQualityLevel)(T_QualityAdvise2 *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *DropTime)(T_QualityAdvise2 *, LONGLONG);
    HRESULT (STDMETHODCALLTYPE *NotifyQualityEvent)(T_QualityAdvise2 *, IMFMediaEvent *, DWORD *);
} T_QualityAdvise2Vtbl;
struct T_QualityAdvise2 { T_QualityAdvise2Vtbl *lpVtbl; };

typedef struct T_QualityAdviseLimits T_QualityAdviseLimits;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_QualityAdviseLimits *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_QualityAdviseLimits *);
    ULONG (STDMETHODCALLTYPE *Release)(T_QualityAdviseLimits *);
    HRESULT (STDMETHODCALLTYPE *GetMaximumDropMode)(T_QualityAdviseLimits *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *GetMinimumQualityLevel)(T_QualityAdviseLimits *, DWORD *);
} T_QualityAdviseLimitsVtbl;
struct T_QualityAdviseLimits { T_QualityAdviseLimitsVtbl *lpVtbl; };

typedef struct T_ClockConsumer T_ClockConsumer;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_ClockConsumer *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_ClockConsumer *);
    ULONG (STDMETHODCALLTYPE *Release)(T_ClockConsumer *);
    HRESULT (STDMETHODCALLTYPE *SetPresentationClock)(T_ClockConsumer *, IMFPresentationClock *);
    HRESULT (STDMETHODCALLTYPE *GetPresentationClock)(T_ClockConsumer *, IMFPresentationClock **);
} T_ClockConsumerVtbl;
struct T_ClockConsumer { T_ClockConsumerVtbl *lpVtbl; };

typedef struct T_ByteStreamTimeSeek T_ByteStreamTimeSeek;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_ByteStreamTimeSeek *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_ByteStreamTimeSeek *);
    ULONG (STDMETHODCALLTYPE *Release)(T_ByteStreamTimeSeek *);
    HRESULT (STDMETHODCALLTYPE *IsTimeSeekSupported)(T_ByteStreamTimeSeek *, BOOL *);
    HRESULT (STDMETHODCALLTYPE *TimeSeek)(T_ByteStreamTimeSeek *, QWORD);
    HRESULT (STDMETHODCALLTYPE *GetTimeSeekResult)(T_ByteStreamTimeSeek *, QWORD *, QWORD *, QWORD *);
} T_ByteStreamTimeSeekVtbl;
struct T_ByteStreamTimeSeek { T_ByteStreamTimeSeekVtbl *lpVtbl; };

typedef struct T_SinkWriterEx T_SinkWriterEx;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(T_SinkWriterEx *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(T_SinkWriterEx *);
    ULONG (STDMETHODCALLTYPE *Release)(T_SinkWriterEx *);
    HRESULT (STDMETHODCALLTYPE *AddStream)(T_SinkWriterEx *, IMFMediaType *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *SetInputMediaType)(T_SinkWriterEx *, DWORD, IMFMediaType *, IMFAttributes *);
    HRESULT (STDMETHODCALLTYPE *BeginWriting)(T_SinkWriterEx *);
    HRESULT (STDMETHODCALLTYPE *WriteSample)(T_SinkWriterEx *, DWORD, IMFSample *);
    HRESULT (STDMETHODCALLTYPE *SendStreamTick)(T_SinkWriterEx *, DWORD, LONGLONG);
    HRESULT (STDMETHODCALLTYPE *PlaceMarker)(T_SinkWriterEx *, DWORD, LPVOID);
    HRESULT (STDMETHODCALLTYPE *NotifyEndOfSegment)(T_SinkWriterEx *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Flush)(T_SinkWriterEx *, DWORD);
    HRESULT (STDMETHODCALLTYPE *Finalize)(T_SinkWriterEx *);
    HRESULT (STDMETHODCALLTYPE *GetServiceForStream)(T_SinkWriterEx *, DWORD, REFGUID, REFIID, LPVOID *);
    HRESULT (STDMETHODCALLTYPE *GetStatistics)(T_SinkWriterEx *, DWORD, MF_SINK_WRITER_STATISTICS *);
    HRESULT (STDMETHODCALLTYPE *GetTransformForStream)(T_SinkWriterEx *, DWORD, DWORD, GUID *, IMFTransform **);
} T_SinkWriterExVtbl;
struct T_SinkWriterEx { T_SinkWriterExVtbl *lpVtbl; };

/* Minimal callbacks */
typedef struct { IMFMediaEngineNotify iface; LONG refs; } MeNotify;
static HRESULT WINAPI men_qi(IMFMediaEngineNotify *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaEngineNotify)) {
        InterlockedIncrement(&((MeNotify *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI men_ar(IMFMediaEngineNotify *i) { return InterlockedIncrement(&((MeNotify *)i)->refs); }
static ULONG WINAPI men_rl(IMFMediaEngineNotify *i) { return InterlockedDecrement(&((MeNotify *)i)->refs); }
static HRESULT WINAPI men_ev(IMFMediaEngineNotify *i, DWORD e, DWORD_PTR p1, DWORD p2) { (void)i; (void)e; (void)p1; (void)p2; return S_OK; }
static IMFMediaEngineNotifyVtbl g_men_vtbl = { men_qi, men_ar, men_rl, men_ev };

typedef struct { IMFAsyncCallback iface; LONG refs; HANDLE ev; IMFAsyncResult *res; } SyncCb;
static HRESULT WINAPI scb_qi(IMFAsyncCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFAsyncCallback)) {
        InterlockedIncrement(&((SyncCb *)i)->refs); *out = i; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI scb_ar(IMFAsyncCallback *i) { return InterlockedIncrement(&((SyncCb *)i)->refs); }
static ULONG WINAPI scb_rl(IMFAsyncCallback *i) { return InterlockedDecrement(&((SyncCb *)i)->refs); }
static HRESULT WINAPI scb_params(IMFAsyncCallback *i, DWORD *f, DWORD *q) { (void)i; *f = 0; *q = MFASYNC_CALLBACK_QUEUE_MULTITHREADED; return S_OK; }
static HRESULT WINAPI scb_invoke(IMFAsyncCallback *i, IMFAsyncResult *r)
{
    SyncCb *c = (SyncCb *)i;
    if (c->res) IMFAsyncResult_Release(c->res);
    c->res = r;
    if (r) IMFAsyncResult_AddRef(r);
    SetEvent(c->ev);
    return S_OK;
}
static IMFAsyncCallbackVtbl g_scb_vtbl = { scb_qi, scb_ar, scb_rl, scb_params, scb_invoke };

typedef struct { IMFSourceBufferNotify iface; LONG refs; } DummySbNotify;
static HRESULT WINAPI sbn_qi(IMFSourceBufferNotify *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFSourceBufferNotify)) {
        InterlockedIncrement(&((DummySbNotify *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sbn_ar(IMFSourceBufferNotify *i) { return InterlockedIncrement(&((DummySbNotify *)i)->refs); }
static ULONG WINAPI sbn_rl(IMFSourceBufferNotify *i) { return InterlockedDecrement(&((DummySbNotify *)i)->refs); }
static void WINAPI sbn_v0(IMFSourceBufferNotify *i) { (void)i; }
static void WINAPI sbn_err(IMFSourceBufferNotify *i, HRESULT hr) { (void)i; (void)hr; }
static IMFSourceBufferNotifyVtbl g_sbn_vtbl = { sbn_qi, sbn_ar, sbn_rl, sbn_v0, sbn_v0, sbn_err, sbn_v0, sbn_v0 };

typedef struct { IMFMediaKeySessionNotify iface; LONG refs; } DummyMksNotify;
static HRESULT WINAPI mksn_qi(IMFMediaKeySessionNotify *i, REFIID iid, void **o)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IMFMediaKeySessionNotify)) {
        InterlockedIncrement(&((DummyMksNotify *)i)->refs); *o = i; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mksn_ar(IMFMediaKeySessionNotify *i) { return InterlockedIncrement(&((DummyMksNotify *)i)->refs); }
static ULONG WINAPI mksn_rl(IMFMediaKeySessionNotify *i) { return InterlockedDecrement(&((DummyMksNotify *)i)->refs); }
static void WINAPI mksn_msg(IMFMediaKeySessionNotify *i, BSTR u, const BYTE *m, DWORD n) { (void)i; (void)u; (void)m; (void)n; }
static void WINAPI mksn_add(IMFMediaKeySessionNotify *i) { (void)i; }
static void WINAPI mksn_err(IMFMediaKeySessionNotify *i, USHORT c, DWORD s) { (void)i; (void)c; (void)s; }
static IMFMediaKeySessionNotifyVtbl g_mksn_vtbl = { mksn_qi, mksn_ar, mksn_rl, mksn_msg, mksn_add, mksn_err };

static void wait_refs1(LONG *refs) { for (int i = 0; i < 10000 && InterlockedCompareExchange(refs, 0, 0) > 1; i++) Sleep(1); }

/* ================================================================== 1. ddraw.cpp */

static void test_ddraw(void)
{
    HMODULE hdd = LoadLibraryA("ddraw.dll");
    CHECK(hdd != NULL, "LoadLibrary(ddraw.dll)");
    if (!hdd) return;

    typedef HRESULT (WINAPI *pDirectDrawCreate)(GUID *, LPDIRECTDRAW *, IUnknown *);
    typedef HRESULT (WINAPI *pDirectDrawCreateEx)(GUID *, LPVOID *, REFIID, IUnknown *);
    typedef HRESULT (WINAPI *pDirectDrawCreateClipper)(DWORD, LPDIRECTDRAWCLIPPER *, IUnknown *);
    typedef HRESULT (WINAPI *pDllGetClassObject)(REFCLSID, REFIID, LPVOID *);
    typedef HRESULT (WINAPI *pGetSurfaceFromDC)(HDC, LPDIRECTDRAWSURFACE *, HDC *);
    typedef HRESULT (WINAPI *pDDInternalLock)(void *, void **);
    typedef HRESULT (WINAPI *pDDInternalUnlock)(void *);

    pDirectDrawCreate fnCreate = (pDirectDrawCreate)(void *)GetProcAddress(hdd, "DirectDrawCreate");
    pDirectDrawCreateEx fnCreateEx = (pDirectDrawCreateEx)(void *)GetProcAddress(hdd, "DirectDrawCreateEx");
    pDirectDrawCreateClipper fnCreateClipper = (pDirectDrawCreateClipper)(void *)GetProcAddress(hdd, "DirectDrawCreateClipper");
    pDllGetClassObject fnGetCO = (pDllGetClassObject)(void *)GetProcAddress(hdd, "DllGetClassObject");
    pGetSurfaceFromDC fnGetSurfFromDC = (pGetSurfaceFromDC)(void *)GetProcAddress(hdd, "GetSurfaceFromDC");
    pDDInternalLock fnIntLock = (pDDInternalLock)(void *)GetProcAddress(hdd, "DDInternalLock");
    pDDInternalUnlock fnIntUnlock = (pDDInternalUnlock)(void *)GetProcAddress(hdd, "DDInternalUnlock");
    CHECK(fnCreate && fnCreateEx && fnCreateClipper && fnGetCO && fnGetSurfFromDC && fnIntLock && fnIntUnlock, "ddraw exports");

    /* Exports on NULL, RO, NOACCESS */
    XMM_BEGIN();
    CHECK(fnCreate(NULL, NULL, NULL) == DDERR_INVALIDPARAMS, "DirectDrawCreate(NULL)");
    CHECK(fnCreate(NULL, (LPDIRECTDRAW *)g_ro_page, NULL) == DDERR_INVALIDPARAMS, "DirectDrawCreate(RO)");
    CHECK(fnCreate(NULL, (LPDIRECTDRAW *)g_na_page, NULL) == DDERR_INVALIDPARAMS, "DirectDrawCreate(NA)");
    CHECK(fnCreateEx(NULL, NULL, &IID_IDirectDraw7, NULL) == DDERR_INVALIDPARAMS, "DirectDrawCreateEx(NULL)");
    CHECK(fnCreateEx(NULL, (LPVOID *)g_ro_page, &IID_IDirectDraw7, NULL) == DDERR_INVALIDPARAMS, "DirectDrawCreateEx(RO)");
    CHECK(fnCreateEx(NULL, (LPVOID *)g_na_page, &IID_IDirectDraw7, NULL) == DDERR_INVALIDPARAMS, "DirectDrawCreateEx(NA)");
    CHECK(fnCreateClipper(0, NULL, NULL) == DDERR_INVALIDPARAMS, "DirectDrawCreateClipper(NULL)");
    CHECK(fnCreateClipper(0, (LPDIRECTDRAWCLIPPER *)g_ro_page, NULL) == DDERR_INVALIDPARAMS, "DirectDrawCreateClipper(RO)");
    CHECK(fnCreateClipper(0, (LPDIRECTDRAWCLIPPER *)g_na_page, NULL) == DDERR_INVALIDPARAMS, "DirectDrawCreateClipper(NA)");
    CHECK(fnGetCO(&T_CLSID_DirectDraw7, &IID_IClassFactory, NULL) == E_POINTER, "DllGetClassObject(NULL)");
    CHECK(fnGetCO(&T_CLSID_DirectDraw7, &IID_IClassFactory, (LPVOID *)g_ro_page) == E_POINTER, "DllGetClassObject(RO)");
    CHECK(fnGetCO(&T_CLSID_DirectDraw7, &IID_IClassFactory, (LPVOID *)g_na_page) == E_POINTER, "DllGetClassObject(NA)");
    XMM_CHECK("ddraw exports");

    /* DDFactory QI + CreateInstance */
    IClassFactory *cf = NULL;
    CHECK(fnGetCO(&T_CLSID_DirectDraw7, &IID_IClassFactory, (LPVOID *)&cf) == S_OK && cf, "DllGetClassObject ok");
    if (cf) {
        ULONG r0 = com_refcount((IUnknown *)cf);
        CHECK(IClassFactory_QueryInterface(cf, &IID_IClassFactory, NULL) == E_POINTER, "DDFactory QI NULL");
        CHECK(IClassFactory_QueryInterface(cf, &IID_IClassFactory, (void **)g_ro_page) == E_POINTER, "DDFactory QI RO");
        CHECK(IClassFactory_QueryInterface(cf, &IID_IClassFactory, (void **)g_na_page) == E_POINTER, "DDFactory QI NA");
        CHECK(com_refcount((IUnknown *)cf) == r0, "DDFactory QI refcount leak");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IDirectDraw7, NULL) == E_POINTER, "DDFactory CI NULL");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IDirectDraw7, (void **)g_ro_page) == E_POINTER, "DDFactory CI RO");
        CHECK(IClassFactory_CreateInstance(cf, NULL, &IID_IDirectDraw7, (void **)g_na_page) == E_POINTER, "DDFactory CI NA");
        IClassFactory_Release(cf);
    }

    /* IDirectDraw7 */
    IDirectDraw7 *dd7 = NULL;
    CHECK(fnCreateEx(NULL, (LPVOID *)&dd7, &IID_IDirectDraw7, NULL) == DD_OK && dd7, "CreateEx DD7");
    if (dd7) {
        CHECK(IDirectDraw7_SetCooperativeLevel(dd7, NULL, DDSCL_NORMAL) == DD_OK, "DD7 SetCooperativeLevel");
        ULONG r0 = com_refcount((IUnknown *)dd7);
        XMM_BEGIN();
        CHECK(IDirectDraw7_QueryInterface(dd7, &IID_IDirectDraw7, NULL) == E_POINTER, "DD7 QI NULL");
        CHECK(IDirectDraw7_QueryInterface(dd7, &IID_IDirectDraw7, (void **)g_ro_page) == E_POINTER, "DD7 QI RO");
        CHECK(IDirectDraw7_QueryInterface(dd7, &IID_IDirectDraw7, (void **)g_na_page) == E_POINTER, "DD7 QI NA");
        CHECK(com_refcount((IUnknown *)dd7) == r0, "DD7 QI refcount zero-leak");

        /* Multi-out non-clobber: GetAvailableVidMem */
        DDSCAPS2 caps2;
        memset(&caps2, 0, sizeof(caps2));
        caps2.dwCaps = DDSCAPS_VIDEOMEMORY;
        DWORD tot = 0x11223344u, fre = 0x55667788u;
        CHECK(IDirectDraw7_GetAvailableVidMem(dd7, &caps2, &tot, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "GetAvailableVidMem RO free");
        CHECK(tot == 0x11223344u, "GetAvailableVidMem clobbered total when free RO");
        CHECK(IDirectDraw7_GetAvailableVidMem(dd7, &caps2, (DWORD *)g_ro_page, &fre) == DDERR_INVALIDPARAMS, "GetAvailableVidMem RO total");
        CHECK(fre == 0x55667788u, "GetAvailableVidMem clobbered free when total RO");
        CHECK(IDirectDraw7_GetAvailableVidMem(dd7, &caps2, &tot, &fre) == DD_OK && tot > 0, "GetAvailableVidMem valid");

        CHECK(IDirectDraw7_GetMonitorFrequency(dd7, NULL) == DDERR_INVALIDPARAMS, "GetMonitorFrequency NULL");
        CHECK(IDirectDraw7_GetMonitorFrequency(dd7, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "GetMonitorFrequency RO");
        CHECK(IDirectDraw7_GetMonitorFrequency(dd7, (DWORD *)g_na_page) == DDERR_INVALIDPARAMS, "GetMonitorFrequency NA");
        CHECK(IDirectDraw7_GetScanLine(dd7, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "GetScanLine RO");
        CHECK(IDirectDraw7_GetVerticalBlankStatus(dd7, (BOOL *)g_ro_page) == DDERR_INVALIDPARAMS, "GetVBlank RO");
        CHECK(IDirectDraw7_GetFourCCCodes(dd7, (DWORD *)g_ro_page, NULL) == DDERR_INVALIDPARAMS, "GetFourCCCodes RO");
        CHECK(IDirectDraw7_GetGDISurface(dd7, (LPDIRECTDRAWSURFACE7 *)g_ro_page) == DDERR_INVALIDPARAMS, "GetGDISurface RO");
        CHECK(IDirectDraw7_CreateClipper(dd7, 0, (LPDIRECTDRAWCLIPPER *)g_ro_page, NULL) == DDERR_INVALIDPARAMS, "DD7 CreateClipper RO");
        CHECK(IDirectDraw7_CreateSurface(dd7, NULL, (LPDIRECTDRAWSURFACE7 *)g_ro_page, NULL) == DDERR_INVALIDPARAMS, "DD7 CreateSurface RO");
        XMM_CHECK("DD7 methods");

        /* Palette */
        PALETTEENTRY pe[256];
        memset(pe, 0, sizeof(pe));
        IDirectDrawPalette *pal = NULL;
        CHECK(IDirectDraw7_CreatePalette(dd7, DDPCAPS_8BIT, pe, (LPDIRECTDRAWPALETTE *)g_ro_page, NULL) == DDERR_INVALIDPARAMS, "CreatePalette RO");
        CHECK(IDirectDraw7_CreatePalette(dd7, DDPCAPS_8BIT, pe, &pal, NULL) == DD_OK && pal, "CreatePalette valid");
        if (pal) {
            ULONG pr0 = com_refcount((IUnknown *)pal);
            CHECK(IDirectDrawPalette_QueryInterface(pal, &IID_IDirectDrawPalette, (void **)g_ro_page) == E_POINTER, "Pal QI RO");
            CHECK(IDirectDrawPalette_QueryInterface(pal, &IID_IDirectDrawPalette, (void **)g_na_page) == E_POINTER, "Pal QI NA");
            CHECK(com_refcount((IUnknown *)pal) == pr0, "Pal QI refcount zero-leak");
            CHECK(IDirectDrawPalette_GetCaps(pal, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "Pal GetCaps RO");
            CHECK(IDirectDrawPalette_GetCaps(pal, (DWORD *)g_na_page) == DDERR_INVALIDPARAMS, "Pal GetCaps NA");
            IDirectDrawPalette_Release(pal);
        }

        /* Clipper */
        IDirectDrawClipper *clip = NULL;
        CHECK(IDirectDraw7_CreateClipper(dd7, 0, &clip, NULL) == DD_OK && clip, "CreateClipper valid");
        if (clip) {
            ULONG cr0 = com_refcount((IUnknown *)clip);
            CHECK(IDirectDrawClipper_QueryInterface(clip, &IID_IDirectDrawClipper, (void **)g_ro_page) == E_POINTER, "Clip QI RO");
            CHECK(com_refcount((IUnknown *)clip) == cr0, "Clip QI refcount zero-leak");
            CHECK(IDirectDrawClipper_GetHWnd(clip, (HWND *)g_ro_page) == DDERR_INVALIDPARAMS, "Clip GetHWnd RO");
            CHECK(IDirectDrawClipper_IsClipListChanged(clip, (BOOL *)g_ro_page) == DDERR_INVALIDPARAMS, "Clip IsChanged RO");
            CHECK(IDirectDrawClipper_GetClipList(clip, NULL, NULL, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "Clip GetClipList RO");
            IDirectDrawClipper_Release(clip);
        }

        /* Surface + GetSurfaceFromDC multi-out non-clobber + DDInternalLock */
        DDSURFACEDESC2 sd;
        memset(&sd, 0, sizeof(sd));
        sd.dwSize = sizeof(sd);
        sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
        sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
        sd.dwWidth = 32;
        sd.dwHeight = 32;
        IDirectDrawSurface7 *surf = NULL;
        CHECK(IDirectDraw7_CreateSurface(dd7, &sd, &surf, NULL) == DD_OK && surf, "CreateSurface valid");
        if (surf) {
            ULONG sr0 = com_refcount((IUnknown *)surf);
            XMM_BEGIN();
            CHECK(IDirectDrawSurface7_QueryInterface(surf, &IID_IDirectDrawSurface7, (void **)g_ro_page) == E_POINTER, "Surf QI RO");
            CHECK(IDirectDrawSurface7_QueryInterface(surf, &IID_IDirectDrawSurface7, (void **)g_na_page) == E_POINTER, "Surf QI NA");
            CHECK(com_refcount((IUnknown *)surf) == sr0, "Surf QI refcount zero-leak");
            CHECK(IDirectDrawSurface7_GetDDInterface(surf, (void **)g_ro_page) == DDERR_INVALIDPARAMS, "Surf GetDDInterface RO");
            CHECK(IDirectDrawSurface7_GetClipper(surf, (LPDIRECTDRAWCLIPPER *)g_ro_page) == DDERR_INVALIDPARAMS, "Surf GetClipper RO");
            CHECK(IDirectDrawSurface7_GetPalette(surf, (LPDIRECTDRAWPALETTE *)g_ro_page) == DDERR_INVALIDPARAMS, "Surf GetPalette RO");
            CHECK(IDirectDrawSurface7_GetUniquenessValue(surf, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "Surf GetUniq RO");
            CHECK(IDirectDrawSurface7_GetPriority(surf, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "Surf GetPriority RO");
            CHECK(IDirectDrawSurface7_GetLOD(surf, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "Surf GetLOD RO");
            CHECK(IDirectDrawSurface7_GetDC(surf, (HDC *)g_ro_page) == DDERR_INVALIDPARAMS, "Surf GetDC RO");

            /* GetPrivateData */
            DWORD pdata = 0xCAFEBABEu, pbuf = 0x99887766u, psz = sizeof(pbuf);
            CHECK(IDirectDrawSurface7_SetPrivateData(surf, &T_PRIV_GUID, &pdata, sizeof(pdata), 0) == DD_OK, "SetPrivateData");
            CHECK(IDirectDrawSurface7_GetPrivateData(surf, &T_PRIV_GUID, &pbuf, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "GetPrivateData RO sz");
            CHECK(pbuf == 0x99887766u, "GetPrivateData clobbered buf on RO sz");
            CHECK(IDirectDrawSurface7_GetPrivateData(surf, &T_PRIV_GUID, (void *)g_ro_page, &psz) == DDERR_INVALIDPARAMS, "GetPrivateData RO buf");
            CHECK(IDirectDrawSurface7_GetPrivateData(surf, &T_PRIV_GUID, &pbuf, &psz) == DD_OK && pbuf == pdata, "GetPrivateData valid");

            /* DuplicateSurface on RO */
            CHECK(IDirectDraw7_DuplicateSurface(dd7, surf, (LPDIRECTDRAWSURFACE7 *)g_ro_page) == DDERR_INVALIDPARAMS, "DuplicateSurface RO");
            CHECK(com_refcount((IUnknown *)surf) == sr0, "Surf refcount zero-leak after RO failures");

            /* GetDC -> ddraw!GetSurfaceFromDC multi-out non-clobber & DD7::GetSurfaceFromDC */
            HDC hdc = NULL;
            CHECK(IDirectDrawSurface7_GetDC(surf, &hdc) == DD_OK && hdc != NULL, "Surf GetDC valid");
            if (hdc) {
                ULONG sr1 = com_refcount((IUnknown *)surf);
                CHECK(IDirectDraw7_GetSurfaceFromDC(dd7, hdc, (LPDIRECTDRAWSURFACE7 *)g_ro_page) == DDERR_INVALIDPARAMS, "DD7 GetSurfaceFromDC RO");
                CHECK(com_refcount((IUnknown *)surf) == sr1, "DD7 GetSurfaceFromDC RO refcount zero-leak");

                LPDIRECTDRAWSURFACE sent_s = (LPDIRECTDRAWSURFACE)(uintptr_t)0xdeadbeefu;
                HDC sent_dc = (HDC)(uintptr_t)0xcafebabeu;
                CHECK(fnGetSurfFromDC(hdc, &sent_s, (HDC *)g_ro_page) == DDERR_INVALIDPARAMS, "export GetSurfaceFromDC RO hdc");
                CHECK(sent_s == (LPDIRECTDRAWSURFACE)(uintptr_t)0xdeadbeefu, "export GetSurfaceFromDC clobbered *out when hdc RO");
                CHECK(fnGetSurfFromDC(hdc, (LPDIRECTDRAWSURFACE *)g_ro_page, &sent_dc) == DDERR_INVALIDPARAMS, "export GetSurfaceFromDC RO out");
                CHECK(sent_dc == (HDC)(uintptr_t)0xcafebabeu, "export GetSurfaceFromDC clobbered *hdc when out RO");
                CHECK(com_refcount((IUnknown *)surf) == sr1, "export GetSurfaceFromDC RO refcount zero-leak");

                LPDIRECTDRAWSURFACE got_s = NULL;
                HDC got_dc = NULL;
                CHECK(fnGetSurfFromDC(hdc, &got_s, &got_dc) == DD_OK && got_s != NULL && got_dc != NULL, "export GetSurfaceFromDC valid");
                if (got_s) IDirectDrawSurface_Release(got_s);
                CHECK(IDirectDrawSurface7_ReleaseDC(surf, hdc) == DD_OK, "Surf ReleaseDC");
            }

            /* DDInternalLock RO rollback (must NOT leave surface locked!) */
            CHECK(fnIntLock(surf, (void **)g_ro_page) == DDERR_INVALIDPARAMS, "DDInternalLock RO");
            void *bits = NULL;
            CHECK(fnIntLock(surf, &bits) == DD_OK && bits != NULL, "DDInternalLock valid after RO rollback");
            CHECK(fnIntUnlock(surf) == DD_OK, "DDInternalUnlock");
            XMM_CHECK("DD7 surface methods");

            /* IDirect3D7 + IDirect3DDevice7 + d3dim/d3dim700 exports */
            IDirect3D7 *d3d7 = NULL;
            if (IDirectDraw7_QueryInterface(dd7, &IID_IDirect3D7, (void **)&d3d7) == S_OK && d3d7) {
                CHECK(IDirect3D7_QueryInterface(d3d7, &IID_IDirect3D7, (void **)g_ro_page) == E_POINTER, "D3D7 QI RO");
                CHECK(IDirect3D7_CreateDevice(d3d7, &IID_IDirect3DRGBDevice, surf, (LPDIRECT3DDEVICE7 *)g_ro_page) == DDERR_INVALIDPARAMS, "D3D7 CreateDevice RO");
                IDirect3D7_Release(d3d7);
            }
            HMODULE hd3d = LoadLibraryA("d3dim.dll");
            if (hd3d) {
                typedef HRESULT (WINAPI *pD3DMalloc)(void **, size_t);
                typedef void (WINAPI *pD3DFree)(void *);
                typedef HRESULT (WINAPI *pD3DRealloc)(void **, size_t);
                typedef HRESULT (WINAPI *pD3DCreate)(void *, void **, void *);
                pD3DMalloc fnM = (pD3DMalloc)(void *)GetProcAddress(hd3d, "D3DMalloc");
                pD3DFree fnF = (pD3DFree)(void *)GetProcAddress(hd3d, "D3DFree");
                pD3DRealloc fnR = (pD3DRealloc)(void *)GetProcAddress(hd3d, "D3DRealloc");
                pD3DCreate fnC = (pD3DCreate)(void *)GetProcAddress(hd3d, "Direct3DCreate");
                if (fnM && fnF && fnR) {
                    CHECK(fnM((void **)g_ro_page, 64) == DDERR_OUTOFMEMORY, "D3DMalloc RO");
                    void *p = NULL;
                    CHECK(fnM(&p, 64) == DD_OK && p != NULL, "D3DMalloc valid");
                    CHECK(fnR((void **)g_ro_page, 128) == DDERR_INVALIDPARAMS, "D3DRealloc RO");
                    CHECK(fnR(&p, 128) == DD_OK && p != NULL, "D3DRealloc valid");
                    fnF(p);
                }
                if (fnC) CHECK(fnC(dd7, (void **)g_ro_page, NULL) == DDERR_INVALIDPARAMS, "d3dim Direct3DCreate RO");
            }
            HMODULE hd3d7 = LoadLibraryA("d3dim700.dll");
            if (hd3d7) {
                typedef HRESULT (WINAPI *pGetU32)(void *, DWORD *);
                pGetU32 fnLod = (pGetU32)(void *)GetProcAddress(hd3d7, "GetLOD");
                pGetU32 fnPri = (pGetU32)(void *)GetProcAddress(hd3d7, "GetPriority");
                if (fnLod) CHECK(fnLod(surf, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "d3dim700 GetLOD RO");
                if (fnPri) CHECK(fnPri(surf, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "d3dim700 GetPriority RO");
            }
            IDirectDrawSurface7_Release(surf);
        }

        /* IDirect3DDevice7 on a 3DDEVICE surface */
        DDSURFACEDESC2 sd3;
        memset(&sd3, 0, sizeof(sd3));
        sd3.dwSize = sizeof(sd3);
        sd3.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT;
        sd3.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE | DDSCAPS_SYSTEMMEMORY;
        sd3.dwWidth = 32;
        sd3.dwHeight = 32;
        IDirectDrawSurface7 *rt = NULL;
        IDirect3D7 *d3d7 = NULL;
        if (IDirectDraw7_CreateSurface(dd7, &sd3, &rt, NULL) == DD_OK && rt &&
            IDirectDraw7_QueryInterface(dd7, &IID_IDirect3D7, (void **)&d3d7) == S_OK && d3d7) {
            IDirect3DDevice7 *dev = NULL;
            if (IDirect3D7_CreateDevice(d3d7, &IID_IDirect3DRGBDevice, rt, &dev) == DD_OK && dev) {
                ULONG dr0 = com_refcount((IUnknown *)dev);
                XMM_BEGIN();
                CHECK(IDirect3DDevice7_QueryInterface(dev, &IID_IDirect3DDevice7, (void **)g_ro_page) == E_POINTER, "Dev7 QI RO");
                CHECK(com_refcount((IUnknown *)dev) == dr0, "Dev7 QI refcount zero-leak");
                CHECK(IDirect3DDevice7_GetDirect3D(dev, (LPDIRECT3D7 *)g_ro_page) == DDERR_INVALIDPARAMS, "Dev7 GetDirect3D RO");
                CHECK(IDirect3DDevice7_GetRenderTarget(dev, (LPDIRECTDRAWSURFACE7 *)g_ro_page) == DDERR_INVALIDPARAMS, "Dev7 GetRT RO");
                CHECK(IDirect3DDevice7_GetTexture(dev, 0, NULL) == DDERR_INVALIDPARAMS, "Dev7 GetTexture NULL");
                CHECK(IDirect3DDevice7_GetTexture(dev, 0, (LPDIRECTDRAWSURFACE7 *)g_ro_page) == DDERR_INVALIDPARAMS, "Dev7 GetTexture RO");
                CHECK(IDirect3DDevice7_GetTexture(dev, 0, (LPDIRECTDRAWSURFACE7 *)g_na_page) == DDERR_INVALIDPARAMS, "Dev7 GetTexture NA");
                CHECK(IDirect3DDevice7_GetLightEnable(dev, 0, (BOOL *)g_ro_page) == DDERR_INVALIDPARAMS, "Dev7 GetLightEnable RO");
                CHECK(IDirect3DDevice7_GetRenderState(dev, D3DRENDERSTATE_ZENABLE, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "Dev7 GetRS RO");
                CHECK(IDirect3DDevice7_GetTextureStageState(dev, 0, D3DTSS_COLOROP, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "Dev7 GetTSS RO");
                CHECK(IDirect3DDevice7_ValidateDevice(dev, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "Dev7 ValidateDevice RO");
                CHECK(IDirect3DDevice7_CreateStateBlock(dev, D3DSBT_ALL, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "Dev7 CreateSB RO");
                D3DVECTOR c = { 0.0f, 0.0f, 0.0f };
                D3DVALUE r = 1.0f;
                CHECK(IDirect3DDevice7_ComputeSphereVisibility(dev, &c, &r, 1, 0, (DWORD *)g_ro_page) == DDERR_INVALIDPARAMS, "Dev7 ComputeSphereVis RO");
                XMM_CHECK("Device7 methods");
                IDirect3DDevice7_Release(dev);
            }
            IDirect3D7_Release(d3d7);
            IDirectDrawSurface7_Release(rt);
        }
        IDirectDraw7_Release(dd7);
    }
    check_ro_untouched("ddraw");
}

/* ================================================================== 2. mfwriter.cpp */

static IMFByteStream *make_mem_bytestream(void)
{
    IStream *stm = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &stm) != S_OK) return NULL;
    typedef HRESULT (WINAPI *pBsOnStm)(IStream *, IMFByteStream **);
    HMODULE hmf = GetModuleHandleA("mfplat.dll");
    pBsOnStm fn = hmf ? (pBsOnStm)(void *)GetProcAddress(hmf, "MFCreateMFByteStreamOnStream") : NULL;
    IMFByteStream *bs = NULL;
    if (fn) fn(stm, &bs);
    IStream_Release(stm);
    return bs;
}

static void test_mfwriter(void)
{
    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    HMODULE hmfrw = LoadLibraryA("mfreadwrite.dll");
    CHECK(hmfp && hmfrw, "LoadLibrary mfplat/mfreadwrite");
    if (!hmfp || !hmfrw) return;

    typedef HRESULT (WINAPI *pMFCreateSinkWriterFromURL)(LPCWSTR, IMFByteStream *, IMFAttributes *, IMFSinkWriter **);
    typedef HRESULT (WINAPI *pMFCreateSinkWriterFromMediaSink)(IMFMediaSink *, IMFAttributes *, IMFSinkWriter **);
    typedef HRESULT (WINAPI *pMFCreateMediaType)(IMFMediaType **);

    pMFCreateSinkWriterFromURL fnFromUrl = (pMFCreateSinkWriterFromURL)(void *)GetProcAddress(hmfrw, "MFCreateSinkWriterFromURL");
    pMFCreateSinkWriterFromMediaSink fnFromSink = (pMFCreateSinkWriterFromMediaSink)(void *)GetProcAddress(hmfrw, "MFCreateSinkWriterFromMediaSink");
    pMFCreateMediaType fnCreateMT = (pMFCreateMediaType)(void *)GetProcAddress(hmfp, "MFCreateMediaType");
    CHECK(fnFromUrl && fnFromSink && fnCreateMT, "mfwriter exports");
    if (!fnFromUrl || !fnFromSink || !fnCreateMT) return;

    /* Exports on NULL, RO, NOACCESS */
    XMM_BEGIN();
    CHECK(fnFromUrl(L"out.wav", NULL, NULL, NULL) == E_INVALIDARG, "FromURL NULL");
    CHECK(fnFromUrl(L"out.wav", NULL, NULL, (IMFSinkWriter **)g_ro_page) == E_POINTER, "FromURL RO");
    CHECK(fnFromUrl(L"out.wav", NULL, NULL, (IMFSinkWriter **)g_na_page) == E_POINTER, "FromURL NA");
    CHECK(fnFromSink(NULL, NULL, NULL) == E_INVALIDARG, "FromMediaSink NULL");
    CHECK(fnFromSink(NULL, NULL, (IMFSinkWriter **)g_ro_page) == E_POINTER, "FromMediaSink RO");
    CHECK(fnFromSink(NULL, NULL, (IMFSinkWriter **)g_na_page) == E_POINTER, "FromMediaSink NA");
    XMM_CHECK("mfwriter exports");

    /* WAV sink writer works on BOTH x64 and i386 (even without lib32-ffmpeg) */
    IMFByteStream *bs = make_mem_bytestream();
    CHECK(bs != NULL, "make_mem_bytestream");
    IMFSinkWriter *sw = NULL;
    if (bs) {
        CHECK(fnFromUrl(L"test.wav", bs, NULL, &sw) == S_OK && sw, "FromURL test.wav");
        IMFByteStream_Release(bs);
    }
    if (sw) {
        ULONG r0 = com_refcount((IUnknown *)sw);
        XMM_BEGIN();
        CHECK(IMFSinkWriter_QueryInterface(sw, &IID_IMFSinkWriter, NULL) == E_POINTER, "Writer QI NULL");
        CHECK(IMFSinkWriter_QueryInterface(sw, &IID_IMFSinkWriter, (void **)g_ro_page) == E_POINTER, "Writer QI RO");
        CHECK(IMFSinkWriter_QueryInterface(sw, &IID_IMFSinkWriter, (void **)g_na_page) == E_POINTER, "Writer QI NA");
        CHECK(IMFSinkWriter_QueryInterface(sw, &T_IID_IMFSinkWriterEncoderConfig, (void **)g_ro_page) == E_POINTER, "Writer QI EncCfg RO");
        CHECK(com_refcount((IUnknown *)sw) == r0, "Writer QI refcount zero-leak");

        /* AddStream on RO/NA */
        IMFMediaType *mt = NULL;
        CHECK(fnCreateMT(&mt) == S_OK && mt, "MFCreateMediaType");
        if (mt) {
            IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
            IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, 1);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 2);
            IMFMediaType_SetUINT32(mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 88200);
            CHECK(IMFSinkWriter_AddStream(sw, mt, NULL) == E_POINTER, "AddStream NULL");
            CHECK(IMFSinkWriter_AddStream(sw, mt, (DWORD *)g_ro_page) == E_POINTER, "AddStream RO");
            CHECK(IMFSinkWriter_AddStream(sw, mt, (DWORD *)g_na_page) == E_POINTER, "AddStream NA");
            DWORD idx = 99;
            CHECK(IMFSinkWriter_AddStream(sw, mt, &idx) == S_OK && idx == 0, "AddStream valid");
            IMFMediaType_Release(mt);
        }

        /* GetStatistics: NULL, RO, NA, bad cb, valid */
        CHECK(IMFSinkWriter_GetStatistics(sw, MF_SINK_WRITER_ALL_STREAMS, NULL) == E_POINTER, "GetStatistics NULL");
        CHECK(IMFSinkWriter_GetStatistics(sw, MF_SINK_WRITER_ALL_STREAMS, (MF_SINK_WRITER_STATISTICS *)g_ro_page) == E_POINTER, "GetStatistics RO");
        CHECK(IMFSinkWriter_GetStatistics(sw, MF_SINK_WRITER_ALL_STREAMS, (MF_SINK_WRITER_STATISTICS *)g_na_page) == E_POINTER, "GetStatistics NA");
        MF_SINK_WRITER_STATISTICS st;
        memset(&st, 0, sizeof(st));
        st.cb = 12;
        CHECK(IMFSinkWriter_GetStatistics(sw, MF_SINK_WRITER_ALL_STREAMS, &st) == E_INVALIDARG, "GetStatistics bad cb");
        st.cb = sizeof(st);
        CHECK(IMFSinkWriter_GetStatistics(sw, MF_SINK_WRITER_ALL_STREAMS, &st) == S_OK && st.cb == sizeof(st), "GetStatistics valid");

        /* GetTransformForStream multi-out-param non-clobber */
        T_SinkWriterEx *swx = NULL;
        CHECK(IMFSinkWriter_QueryInterface(sw, &T_IID_IMFSinkWriterEx, (void **)&swx) == S_OK && swx, "QI IMFSinkWriterEx");
        if (swx) {
            IMFTransform *sent_mft = (IMFTransform *)(uintptr_t)0xdeadbeefu;
            GUID sent_cat = T_PRIV_GUID;
            CHECK(swx->lpVtbl->GetTransformForStream(swx, 0, 0, (GUID *)g_ro_page, &sent_mft) == E_POINTER, "GetTransformForStream RO cat");
            CHECK(sent_mft == (IMFTransform *)(uintptr_t)0xdeadbeefu, "GetTransformForStream clobbered *out when category RO");
            CHECK(swx->lpVtbl->GetTransformForStream(swx, 0, 0, &sent_cat, (IMFTransform **)g_ro_page) == E_POINTER, "GetTransformForStream RO out");
            CHECK(IsEqualGUID(&sent_cat, &T_PRIV_GUID), "GetTransformForStream clobbered *category when out RO");
            CHECK(swx->lpVtbl->GetTransformForStream(swx, 0, 0, &sent_cat, &sent_mft) == MF_E_INVALIDINDEX && sent_mft == NULL, "GetTransformForStream invalid idx clears out");
            swx->lpVtbl->Release(swx);
        }

        CHECK(IMFSinkWriter_GetServiceForStream(sw, MF_SINK_WRITER_MEDIASINK, &T_GUID_NULL, &IID_IMFMediaSink, (void **)g_ro_page) == E_POINTER, "GetServiceForStream RO");
        XMM_CHECK("mfwriter WAV methods");
        IMFSinkWriter_Release(sw);
    }

    /* Optional FFmpeg MP4 writer -> SinkEncoderMft + FileMediaSink/FileStreamSink/TypeHandler checks
     * (always runs on x64, skipped cleanly on i386 if no lib32-ffmpeg) */
    IMFByteStream *bs2 = make_mem_bytestream();
    IMFSinkWriter *sw2 = NULL;
    if (bs2) {
        if (fnFromUrl(L"test.mp4", bs2, NULL, &sw2) == S_OK && sw2) {
            IMFMediaType *out_mt = NULL, *in_mt = NULL;
            if (fnCreateMT(&out_mt) == S_OK && fnCreateMT(&in_mt) == S_OK) {
                IMFMediaType_SetGUID(out_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
                IMFMediaType_SetGUID(out_mt, &MF_MT_SUBTYPE, &MFAudioFormat_AAC);
                IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
                IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
                IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
                IMFMediaType_SetUINT32(out_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16000);

                IMFMediaType_SetGUID(in_mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
                IMFMediaType_SetGUID(in_mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);
                IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_NUM_CHANNELS, 2);
                IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND, 44100);
                IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BITS_PER_SAMPLE, 16);
                IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_BLOCK_ALIGNMENT, 4);
                IMFMediaType_SetUINT32(in_mt, &MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 176400);

                DWORD idx = 0;
                if (IMFSinkWriter_AddStream(sw2, out_mt, &idx) == S_OK &&
                    IMFSinkWriter_SetInputMediaType(sw2, idx, in_mt, NULL) == S_OK) {
                    T_SinkWriterEx *swx2 = NULL;
                    if (IMFSinkWriter_QueryInterface(sw2, &T_IID_IMFSinkWriterEx, (void **)&swx2) == S_OK && swx2) {
                        GUID cat = { 0 };
                        IMFTransform *mft = NULL;
                        if (swx2->lpVtbl->GetTransformForStream(swx2, idx, 0, &cat, &mft) == S_OK && mft) {
                            DWORD a = 7, b = 8, c = 9;
                            CHECK(IMFTransform_GetStreamLimits(mft, &a, &b, &c, (DWORD *)g_ro_page) == E_POINTER, "SinkEncMft GetStreamLimits RO");
                            CHECK(a == 7 && b == 8 && c == 9, "SinkEncMft GetStreamLimits clobbered on RO");
                            CHECK(IMFTransform_GetStreamCount(mft, &a, (DWORD *)g_ro_page) == E_POINTER, "SinkEncMft GetStreamCount RO");
                            CHECK(a == 7, "SinkEncMft GetStreamCount clobbered on RO");
                            CHECK(IMFTransform_GetAttributes(mft, (IMFAttributes **)g_ro_page) == E_POINTER, "SinkEncMft GetAttrs RO");
                            CHECK(IMFTransform_GetInputCurrentType(mft, 0, (IMFMediaType **)g_ro_page) == E_POINTER, "SinkEncMft GetInCur RO");
                            CHECK(IMFTransform_GetOutputCurrentType(mft, 0, (IMFMediaType **)g_ro_page) == E_POINTER, "SinkEncMft GetOutCur RO");
                            CHECK(IMFTransform_GetInputStatus(mft, 0, (DWORD *)g_ro_page) == E_POINTER, "SinkEncMft GetInStatus RO");
                            CHECK(IMFTransform_GetOutputStatus(mft, (DWORD *)g_ro_page) == E_POINTER, "SinkEncMft GetOutStatus RO");
                            DWORD st = 0x55555555u;
                            CHECK(IMFTransform_ProcessOutput(mft, 0, 1, (MFT_OUTPUT_DATA_BUFFER *)g_ro_page, &st) == E_POINTER, "SinkEncMft ProcessOutput RO bufs");
                            CHECK(st == 0x55555555u, "SinkEncMft ProcessOutput clobbered status when bufs RO");
                            IMFTransform_Release(mft);
                        }
                        swx2->lpVtbl->Release(swx2);
                    }
                    if (IMFSinkWriter_BeginWriting(sw2) == S_OK) {
                        IMFMediaSink *fms = NULL;
                        CHECK(IMFSinkWriter_GetServiceForStream(sw2, MF_SINK_WRITER_MEDIASINK, &T_GUID_NULL, &IID_IMFMediaSink, (void **)&fms) == S_OK && fms, "FileMediaSink GetService");
                        if (fms) {
                            ULONG fr0 = com_refcount((IUnknown *)fms);
                            CHECK(IMFMediaSink_QueryInterface(fms, &IID_IMFMediaSink, (void **)g_ro_page) == E_POINTER, "FileMediaSink QI RO");
                            CHECK(com_refcount((IUnknown *)fms) == fr0, "FileMediaSink QI refcount zero-leak");
                            CHECK(IMFMediaSink_GetCharacteristics(fms, (DWORD *)g_ro_page) == E_POINTER, "FileMediaSink GetChar RO");
                            CHECK(IMFMediaSink_GetStreamSinkCount(fms, (DWORD *)g_ro_page) == E_POINTER, "FileMediaSink GetCount RO");
                            CHECK(IMFMediaSink_GetStreamSinkByIndex(fms, 0, (IMFStreamSink **)g_ro_page) == E_POINTER, "FileMediaSink GetByIdx RO");
                            CHECK(IMFMediaSink_GetStreamSinkById(fms, 0, (IMFStreamSink **)g_ro_page) == E_POINTER, "FileMediaSink GetById RO");
                            CHECK(IMFMediaSink_GetPresentationClock(fms, (IMFPresentationClock **)g_ro_page) == E_POINTER, "FileMediaSink GetClock RO");
                            CHECK(IMFMediaSink_AddStreamSink(fms, 1, NULL, (IMFStreamSink **)g_ro_page) == E_POINTER, "FileMediaSink AddStream RO");

                            IMFStreamSink *fss = NULL;
                            CHECK(IMFMediaSink_GetStreamSinkByIndex(fms, 0, &fss) == S_OK && fss, "FileStreamSink GetByIdx");
                            if (fss) {
                                ULONG ssr0 = com_refcount((IUnknown *)fss);
                                CHECK(IMFStreamSink_QueryInterface(fss, &IID_IMFStreamSink, (void **)g_ro_page) == E_POINTER, "FileStreamSink QI RO");
                                CHECK(IMFStreamSink_GetMediaSink(fss, (IMFMediaSink **)g_ro_page) == E_POINTER, "FileStreamSink GetMediaSink RO");
                                CHECK(IMFStreamSink_GetIdentifier(fss, (DWORD *)g_ro_page) == E_POINTER, "FileStreamSink GetId RO");
                                CHECK(IMFStreamSink_GetMediaTypeHandler(fss, (IMFMediaTypeHandler **)g_ro_page) == E_POINTER, "FileStreamSink GetMTH RO");
                                CHECK(com_refcount((IUnknown *)fss) == ssr0, "FileStreamSink RO refcount zero-leak");

                                IMFMediaTypeHandler *mth = NULL;
                                CHECK(IMFStreamSink_GetMediaTypeHandler(fss, &mth) == S_OK && mth, "FileStreamSink GetMTH");
                                if (mth) {
                                    CHECK(IMFMediaTypeHandler_GetMediaTypeCount(mth, (DWORD *)g_ro_page) == E_POINTER, "MTH GetCount RO");
                                    CHECK(IMFMediaTypeHandler_GetMediaTypeByIndex(mth, 0, (IMFMediaType **)g_ro_page) == E_POINTER, "MTH GetByIdx RO");
                                    CHECK(IMFMediaTypeHandler_GetCurrentMediaType(mth, (IMFMediaType **)g_ro_page) == E_POINTER, "MTH GetCur RO");
                                    CHECK(IMFMediaTypeHandler_GetMajorType(mth, (GUID *)g_ro_page) == E_POINTER, "MTH GetMajor RO");
                                    IMFMediaTypeHandler_Release(mth);
                                }
                                IMFStreamSink_Release(fss);
                            }
                            IMFMediaSink_Release(fms);
                        }
                    }
                }
            }
            if (out_mt) IMFMediaType_Release(out_mt);
            if (in_mt) IMFMediaType_Release(in_mt);
            IMFSinkWriter_Release(sw2);
        }
        IMFByteStream_Release(bs2);
    }
    check_ro_untouched("mfwriter");
}

/* ================================================================== 3. mf_dxva_ifaces.cpp */

static void test_mf_dxva_ifaces(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    CHECK(hmf && hmfp, "LoadLibrary mf/mfplat");
    if (!hmf || !hmfp) return;

    typedef HRESULT (WINAPI *pMFCreateMediaSession)(IMFAttributes *, IMFMediaSession **);
    typedef HRESULT (WINAPI *pMFGetService)(IUnknown *, REFGUID, REFIID, LPVOID *);
    typedef HRESULT (WINAPI *pMFCreatePresentationClock)(IMFPresentationClock **);
    typedef HRESULT (WINAPI *pMFCreateAudioRenderer)(IMFAttributes *, IMFMediaSink **);
    typedef HRESULT (WINAPI *pMFCreateAttributes)(IMFAttributes **, UINT32);

    pMFCreateMediaSession fnCreateSess = (pMFCreateMediaSession)(void *)GetProcAddress(hmf, "MFCreateMediaSession");
    pMFGetService fnGetSvc = (pMFGetService)(void *)GetProcAddress(hmf, "MFGetService");
    pMFCreatePresentationClock fnCreateClk = (pMFCreatePresentationClock)(void *)GetProcAddress(hmf, "MFCreatePresentationClock");
    pMFCreateAudioRenderer fnCreateAR = (pMFCreateAudioRenderer)(void *)GetProcAddress(hmf, "MFCreateAudioRenderer");
    pMFCreateAttributes fnCreateAttrs = (pMFCreateAttributes)(void *)GetProcAddress(hmfp, "MFCreateAttributes");
    CHECK(fnCreateSess && fnGetSvc && fnCreateClk && fnCreateAR && fnCreateAttrs, "mf exports");
    if (!fnCreateSess || !fnGetSvc || !fnCreateClk || !fnCreateAR || !fnCreateAttrs) return;

    IMFMediaSession *sess = NULL;
    CHECK(fnCreateSess(NULL, &sess) == S_OK && sess, "MFCreateMediaSession");
    if (sess) {
        /* WorkQueueServicesEx: multi-out non-clobber in GetTopologyWorkQueueMMCSSClass */
        T_WorkQueueServicesEx *wqs = NULL;
        CHECK(fnGetSvc((IUnknown *)sess, &T_MF_WORKQUEUE_SERVICES, &T_IID_IMFWorkQueueServicesEx, (void **)&wqs) == S_OK && wqs, "GetService WQS");
        if (wqs) {
            ULONG wr0 = com_refcount((IUnknown *)wqs);
            XMM_BEGIN();
            CHECK(wqs->lpVtbl->QueryInterface(wqs, &T_IID_IMFWorkQueueServicesEx, (void **)g_ro_page) == E_POINTER, "WQS QI RO");
            CHECK(com_refcount((IUnknown *)wqs) == wr0, "WQS QI refcount zero-leak");
            DWORD len = 16;
            CHECK(wqs->lpVtbl->GetTopologyWorkQueueMMCSSClass(wqs, 0, (LPWSTR)g_ro_page, &len) == E_POINTER, "WQS GetClass RO buf");
            CHECK(len == 16, "WQS GetClass clobbered *len when buf RO");
            CHECK(wqs->lpVtbl->GetTopologyWorkQueueMMCSSClass(wqs, 0, NULL, (DWORD *)g_ro_page) == E_POINTER, "WQS GetClass RO len");
            CHECK(wqs->lpVtbl->GetTopologyWorkQueueMMCSSTaskId(wqs, 0, (DWORD *)g_ro_page) == E_POINTER, "WQS GetTaskId RO");
            CHECK(wqs->lpVtbl->GetTopologyWorkQueueMMCSSPriority(wqs, 0, (LONG *)g_ro_page) == E_POINTER, "WQS GetPrio RO");
            CHECK(wqs->lpVtbl->GetPlatformWorkQueueMMCSSTaskId(wqs, 0, (DWORD *)g_ro_page) == E_POINTER, "WQS GetPlatTaskId RO");
            CHECK(wqs->lpVtbl->GetPlatformWorkQueueMMCSSPriority(wqs, 0, (LONG *)g_ro_page) == E_POINTER, "WQS GetPlatPrio RO");
            XMM_CHECK("WorkQueueServicesEx");
            wqs->lpVtbl->Release(wqs);
        }

        /* TopologyServiceLookup: NULL/RO/NA + non-clobber */
        IMFTopologyServiceLookup *tsl = NULL;
        CHECK(fnGetSvc((IUnknown *)sess, &T_MR_VIDEO_RENDER_SVC, &IID_IMFTopologyServiceLookup, (void **)&tsl) == S_OK && tsl, "GetService TSL");
        if (tsl) {
            DWORD n = 1;
            void *sent = (void *)(uintptr_t)0xdeadbeefu;
            CHECK(IMFTopologyServiceLookup_LookupService(tsl, MF_SERVICE_LOOKUP_ALL, 0, &T_MR_AUDIO_POLICY_SVC, &T_IID_IMFAudioPolicy, (void **)g_ro_page, &n) == E_POINTER, "TSL RO objects");
            CHECK(n == 1, "TSL clobbered *num_objects when objects RO");
            CHECK(IMFTopologyServiceLookup_LookupService(tsl, MF_SERVICE_LOOKUP_ALL, 0, &T_MR_AUDIO_POLICY_SVC, &T_IID_IMFAudioPolicy, &sent, (DWORD *)g_ro_page) == E_POINTER, "TSL RO num");
            CHECK(sent == (void *)(uintptr_t)0xdeadbeefu, "TSL clobbered *objects when num RO");
            CHECK(IMFTopologyServiceLookup_LookupService(tsl, MF_SERVICE_LOOKUP_ALL, 0, &T_MR_AUDIO_POLICY_SVC, &T_IID_IMFAudioPolicy, &sent, (DWORD *)g_na_page) == E_POINTER, "TSL NA num");
            IMFTopologyServiceLookup_Release(tsl);
        }

        /* MetadataProvider & Metadata */
        IMFMetadataProvider *mp = NULL;
        CHECK(fnGetSvc((IUnknown *)sess, &T_MF_METADATA_PROVIDER_SVC, &IID_IMFMetadataProvider, (void **)&mp) == S_OK && mp, "GetService MetadataProvider");
        if (mp) {
            CHECK(IMFMetadataProvider_GetMFMetadata(mp, NULL, 0, 0, (IMFMetadata **)g_ro_page) == E_POINTER, "GetMFMetadata RO");
            IMFMetadata *md = NULL;
            CHECK(IMFMetadataProvider_GetMFMetadata(mp, NULL, 0, 0, &md) == S_OK && md, "GetMFMetadata valid");
            if (md) {
                PROPVARIANT pv;
                PropVariantInit(&pv);
                pv.vt = VT_UI4; pv.ulVal = 42;
                CHECK(IMFMetadata_SetProperty(md, L"K", &pv) == S_OK, "Metadata SetProperty");
                CHECK(IMFMetadata_GetProperty(md, L"K", (PROPVARIANT *)g_ro_page) == E_POINTER, "Metadata GetProperty RO");
                CHECK(IMFMetadata_GetProperty(md, L"K", (PROPVARIANT *)g_na_page) == E_POINTER, "Metadata GetProperty NA");
                CHECK(IMFMetadata_GetAllPropertyNames(md, (PROPVARIANT *)g_ro_page) == E_POINTER, "Metadata GetAllNames RO");
                IMFMetadata_Release(md);
            }
            IMFMetadataProvider_Release(mp);
        }

        /* QualityAdvise2 & QualityAdviseLimits */
        T_QualityAdvise2 *qa = NULL;
        CHECK(fnGetSvc((IUnknown *)sess, &T_MF_SESSION_QUALITY_MANAGER, &T_IID_IMFQualityAdvise2, (void **)&qa) == S_OK && qa, "GetService QA2");
        if (qa) {
            ULONG qr0 = com_refcount((IUnknown *)qa);
            CHECK(qa->lpVtbl->QueryInterface(qa, &T_IID_IMFQualityAdviseLimits, (void **)g_ro_page) == E_POINTER, "QA2 QI Limits RO");
            CHECK(com_refcount((IUnknown *)qa) == qr0, "QA2 QI refcount zero-leak");
            CHECK(qa->lpVtbl->GetDropMode(qa, (DWORD *)g_ro_page) == E_POINTER, "QA2 GetDropMode RO");
            CHECK(qa->lpVtbl->GetQualityLevel(qa, (DWORD *)g_ro_page) == E_POINTER, "QA2 GetQualityLevel RO");
            T_QualityAdviseLimits *lim = NULL;
            if (qa->lpVtbl->QueryInterface(qa, &T_IID_IMFQualityAdviseLimits, (void **)&lim) == S_OK && lim) {
                CHECK(lim->lpVtbl->GetMaximumDropMode(lim, (DWORD *)g_ro_page) == E_POINTER, "QALim GetMaxDrop RO");
                CHECK(lim->lpVtbl->GetMinimumQualityLevel(lim, (DWORD *)g_ro_page) == E_POINTER, "QALim GetMinQual RO");
                lim->lpVtbl->Release(lim);
            }
            qa->lpVtbl->Release(qa);
        }

        /* ClockConsumer */
        T_ClockConsumer *cc = NULL;
        CHECK(fnGetSvc((IUnknown *)sess, &T_MR_VIDEO_RENDER_SVC, &T_IID_IMFClockConsumer, (void **)&cc) == S_OK && cc, "GetService ClockConsumer");
        if (cc) {
            IMFPresentationClock *clk = NULL;
            if (fnCreateClk(&clk) == S_OK && clk) {
                ULONG cr0 = com_refcount((IUnknown *)clk);
                CHECK(cc->lpVtbl->SetPresentationClock(cc, clk) == S_OK, "SetPresentationClock");
                ULONG cr1 = com_refcount((IUnknown *)clk);
                CHECK(cr1 == cr0 + 1, "ClockConsumer retained clock");
                CHECK(cc->lpVtbl->GetPresentationClock(cc, (IMFPresentationClock **)g_ro_page) == E_POINTER, "GetPresentationClock RO");
                CHECK(com_refcount((IUnknown *)clk) == cr1, "GetPresentationClock RO refcount zero-leak");
                cc->lpVtbl->SetPresentationClock(cc, NULL);
                IMFPresentationClock_Release(clk);
            }
            cc->lpVtbl->Release(cc);
        }

        /* VideoProcessorControl3 */
        IMFVideoProcessorControl3 *vpc3 = NULL;
        if (fnGetSvc((IUnknown *)sess, &T_MR_VIDEO_MIXER_SVC, &IID_IMFVideoProcessorControl3, (void **)&vpc3) == S_OK && vpc3) {
            CHECK(IMFVideoProcessorControl3_GetSupportedHardwareEffects(vpc3, (UINT *)g_ro_page) == E_POINTER, "VPC3 GetSupHwFx RO");
            CHECK(IMFVideoProcessorControl3_GetNaturalOutputType(vpc3, (IMFMediaType **)g_ro_page) == E_POINTER, "VPC3 GetNatOut RO");
            IMFVideoProcessorControl3_Release(vpc3);
        }

        IMFMediaSession_Shutdown(sess);
        IMFMediaSession_Release(sess);
    }

    /* RealTimeClientEx on AudioRenderer */
    IMFMediaSink *asink = NULL;
    if (fnCreateAR(NULL, &asink) == S_OK && asink) {
        T_RealTimeClientEx *rtcx = NULL;
        if (IMFMediaSink_QueryInterface(asink, &T_IID_IMFRealTimeClientEx, (void **)&rtcx) == S_OK && rtcx) {
            ULONG rr0 = com_refcount((IUnknown *)rtcx);
            CHECK(rtcx->lpVtbl->QueryInterface(rtcx, &T_IID_IMFRealTimeClient, (void **)g_ro_page) == E_POINTER, "RTC QI RO");
            CHECK(com_refcount((IUnknown *)rtcx) == rr0, "RTC QI refcount zero-leak");
            CHECK(rtcx->lpVtbl->RegisterThreadsEx(rtcx, (DWORD *)g_ro_page, L"Audio", 0) == E_POINTER, "RTC RegisterThreadsEx RO");
            CHECK(rtcx->lpVtbl->RegisterThreadsEx(rtcx, (DWORD *)g_na_page, L"Audio", 0) == E_POINTER, "RTC RegisterThreadsEx NA");
            rtcx->lpVtbl->Release(rtcx);
        }
        IMFMediaSink_Shutdown(asink);
        IMFMediaSink_Release(asink);
    }

    /* MediaEngineClassFactory: MSE, EME, MediaEngineExtension, SrcElements, TimedText */
    IMFMediaEngineClassFactoryEx *cfx = NULL;
    IMFMediaEngineClassFactory2 *cf2 = NULL;
    CHECK(CoCreateInstance(&T_CLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IMFMediaEngineClassFactoryEx, (void **)&cfx) == S_OK && cfx, "CoCreate MEClassFactory");
    if (cfx) {
        /* MSE + SourceBuffer */
        IMFMediaSourceExtension *mse = NULL;
        if (IMFMediaEngineClassFactoryEx_CreateMediaSourceExtension(cfx, 0, NULL, &mse) == S_OK && mse) {
            BSTR mime = SysAllocString(L"video/mp4");
            DummySbNotify sbn = { { &g_sbn_vtbl }, 1 };
            CHECK(IMFMediaSourceExtension_AddSourceBuffer(mse, mime, &sbn.iface, (IMFSourceBuffer **)g_ro_page) == E_POINTER, "MSE AddSB RO");
            IMFSourceBuffer *sb = NULL;
            if (IMFMediaSourceExtension_AddSourceBuffer(mse, mime, &sbn.iface, &sb) == S_OK && sb) {
                CHECK(IMFSourceBuffer_GetBuffered(sb, (IMFMediaTimeRange **)g_ro_page) == E_POINTER, "SB GetBuffered RO");
                IMFSourceBuffer_Release(sb);
            }
            SysFreeString(mime);
            IMFMediaSourceExtension_Release(mse);
        }

        /* EME: MediaKeys + MediaKeySession multi-out non-clobber */
        if (IMFMediaEngineClassFactoryEx_QueryInterface(cfx, &IID_IMFMediaEngineClassFactory2, (void **)&cf2) == S_OK && cf2) {
            BSTR ks = SysAllocString(L"org.w3.clearkey");
            IMFMediaKeys *mk = NULL;
            if (IMFMediaEngineClassFactory2_CreateMediaKeys2(cf2, ks, NULL, NULL, &mk) == S_OK && mk) {
                CHECK(IMFMediaKeys_get_KeySystem(mk, (BSTR *)g_ro_page) == E_POINTER, "MK get_KeySystem RO");
                CHECK(IMFMediaKeys_GetSuspendNotify(mk, (IMFCdmSuspendNotify **)g_ro_page) == E_POINTER, "MK GetSuspendNotify RO");
                DummyMksNotify mksn = { { &g_mksn_vtbl }, 1 };
                BSTR mt = SysAllocString(L"video/mp4");
                BYTE initd[4] = { 1, 2, 3, 4 };
                CHECK(IMFMediaKeys_CreateSession(mk, mt, initd, 4, NULL, 0, &mksn.iface, (IMFMediaKeySession **)g_ro_page) == E_POINTER, "MK CreateSession RO");
                IMFMediaKeySession *mks = NULL;
                if (IMFMediaKeys_CreateSession(mk, mt, initd, 4, NULL, 0, &mksn.iface, &mks) == S_OK && mks) {
                    USHORT ec = 0x1234u;
                    DWORD sc = 0x56789abcu;
                    CHECK(IMFMediaKeySession_GetError(mks, &ec, (DWORD *)g_ro_page) == E_POINTER, "MKS GetError RO sc");
                    CHECK(ec == 0x1234u, "MKS GetError clobbered code when sys_code RO");
                    CHECK(IMFMediaKeySession_GetError(mks, (USHORT *)g_ro_page, &sc) == E_POINTER, "MKS GetError RO ec");
                    CHECK(sc == 0x56789abcu, "MKS GetError clobbered sys_code when code RO");
                    IMFMediaKeySession_Close(mks);
                    IMFMediaKeySession_Release(mks);
                }
                SysFreeString(mt);
                IMFMediaKeys_Shutdown(mk);
                IMFMediaKeys_Release(mk);
            }
            SysFreeString(ks);
            IMFMediaEngineClassFactory2_Release(cf2);
        }

        /* MediaEngine -> Extension, SrcElements, TimedText (all multi-out non-clobber + refcount checks) */
        MeNotify men = { { &g_men_vtbl }, 1 };
        IMFAttributes *me_attr = NULL;
        IMFMediaEngine *eng = NULL;
        if (fnCreateAttrs(&me_attr, 1) == S_OK && me_attr) {
            IMFAttributes_SetUnknown(me_attr, &MF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&men.iface);
            IMFMediaEngineClassFactoryEx_CreateInstance(cfx, MF_MEDIA_ENGINE_AUDIOONLY, me_attr, &eng);
            IMFAttributes_Release(me_attr);
        }
        if (eng) {
            /* MediaEngineExtension::CanPlayType + EndCreateObject RO refcount zero-leak + XMM6-15 */
            IMFMediaEngineExtension *ext = NULL;
            if (IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineExtension, (void **)&ext) == S_OK && ext) {
                BSTR m = SysAllocString(L"video/mp4");
                XMM_BEGIN();
                CHECK(IMFMediaEngineExtension_CanPlayType(ext, FALSE, m, (MF_MEDIA_ENGINE_CANPLAY *)g_ro_page) == E_POINTER, "MEExt CanPlayType RO");
                IMFByteStream *bs = make_mem_bytestream();
                if (bs) {
                    SyncCb cb = { { &g_scb_vtbl }, 1, CreateEventA(NULL, FALSE, FALSE, NULL), NULL };
                    CHECK(IMFMediaEngineExtension_BeginCreateObject(ext, m, bs, MF_OBJECT_BYTESTREAM, (IUnknown **)g_ro_page, &cb.iface, NULL) == E_POINTER, "MEExt Begin RO cookie");
                    IUnknown *cookie = NULL;
                    if (IMFMediaEngineExtension_BeginCreateObject(ext, m, bs, MF_OBJECT_BYTESTREAM, &cookie, &cb.iface, NULL) == S_OK) {
                        WaitForSingleObject(cb.ev, 3000);
                        if (cb.res) {
                            ULONG br0 = com_refcount((IUnknown *)bs);
                            CHECK(IMFMediaEngineExtension_EndCreateObject(ext, cb.res, (IUnknown **)g_ro_page) == E_POINTER, "MEExt EndCreateObject RO");
                            CHECK(IMFMediaEngineExtension_EndCreateObject(ext, cb.res, (IUnknown **)g_na_page) == E_POINTER, "MEExt EndCreateObject NA");
                            CHECK(com_refcount((IUnknown *)bs) == br0, "MEExt EndCreateObject RO refcount zero-leak");
                            IMFAsyncResult_Release(cb.res);
                        }
                    }
                    wait_refs1(&cb.refs);
                    CloseHandle(cb.ev);
                    IMFByteStream_Release(bs);
                }
                XMM_CHECK("MediaEngineExtension");
                SysFreeString(m);
                IMFMediaEngineExtension_Release(ext);
            }

            /* MediaEngineSrcElements */
            IMFMediaEngineSrcElements *se = NULL;
            if (IMFMediaEngine_QueryInterface(eng, &IID_IMFMediaEngineSrcElements, (void **)&se) == S_OK && se) {
                BSTR u = SysAllocString(L"https://example.com/v.mp4"), t = SysAllocString(L"video/mp4"), md = SysAllocString(L"screen");
                IMFMediaEngineSrcElements_AddElement(se, u, t, md);
                CHECK(IMFMediaEngineSrcElements_GetURL(se, 0, (BSTR *)g_ro_page) == E_POINTER, "SrcElem GetURL RO");
                CHECK(IMFMediaEngineSrcElements_GetType(se, 0, (BSTR *)g_ro_page) == E_POINTER, "SrcElem GetType RO");
                CHECK(IMFMediaEngineSrcElements_GetMedia(se, 0, (BSTR *)g_ro_page) == E_POINTER, "SrcElem GetMedia RO");
                SysFreeString(u); SysFreeString(t); SysFreeString(md);
                IMFMediaEngineSrcElements_Release(se);
            }

            /* TimedText + multi-out non-clobber on FormattedText, Style, Region, Binary */
            T_TimedText *tt = NULL;
            if (IMFMediaEngine_QueryInterface(eng, &T_IID_IMFTimedText, (void **)&tt) == S_OK && tt) {
                CHECK(tt->lpVtbl->AddTrack(tt, L"EN", L"en", 1, (T_TTTrack **)g_ro_page) == E_POINTER, "TT AddTrack RO");
                T_TTTrack *trk = NULL;
                CHECK(tt->lpVtbl->AddTrack(tt, L"EN", L"en", 1, &trk) == S_OK && trk, "TT AddTrack valid");
                if (trk) {
                    CHECK(trk->lpVtbl->GetDataFormat(trk, (GUID *)g_ro_page) == E_POINTER, "TTTrack GetDataFormat RO");
                    CHECK(trk->lpVtbl->GetCueList(trk, (T_TTCueList **)g_ro_page) == E_POINTER, "TTTrack GetCueList RO");
                    T_TTCueList *cl = NULL;
                    if (trk->lpVtbl->GetCueList(trk, &cl) == S_OK && cl) {
                        T_TTCue *tcue = NULL, *dcue = NULL;
                        CHECK(cl->lpVtbl->AddTextCue(cl, 1.0, 2.0, L"Hello", (T_TTCue **)g_ro_page) == E_POINTER, "TTCL AddTextCue RO");
                        CHECK(cl->lpVtbl->AddTextCue(cl, 1.0, 2.0, L"Hello", &tcue) == S_OK && tcue, "TTCL AddTextCue valid");
                        BYTE bin[4] = { 1, 2, 3, 4 };
                        CHECK(cl->lpVtbl->AddDataCue(cl, 3.0, 1.0, bin, 4, &dcue) == S_OK && dcue, "TTCL AddDataCue valid");
                        CHECK(cl->lpVtbl->GetCueByIndex(cl, 0, (T_TTCue **)g_ro_page) == E_POINTER, "TTCL GetCueByIndex RO");

                        if (tcue) {
                            CHECK(tcue->lpVtbl->GetRegion(tcue, (T_TTRegion **)g_ro_page) == E_POINTER, "TTCue GetRegion RO");
                            CHECK(tcue->lpVtbl->GetStyle(tcue, (T_TTStyle **)g_ro_page) == E_POINTER, "TTCue GetStyle RO");
                            CHECK(tcue->lpVtbl->GetLine(tcue, 0, (T_TTFmtText **)g_ro_page) == E_POINTER, "TTCue GetLine RO");

                            /* TimedTextFormattedText::GetSubformatting multi-out non-clobber */
                            T_TTFmtText *ft = NULL;
                            if (tcue->lpVtbl->GetLine(tcue, 0, &ft) == S_OK && ft) {
                                T_TTStyle *sent_st = (T_TTStyle *)(uintptr_t)0xdeadbeefu;
                                DWORD fc = 0x1111u, ln = 0x2222u;
                                CHECK(ft->lpVtbl->GetSubformatting(ft, 0, (DWORD *)g_ro_page, &ln, &sent_st) == E_POINTER, "TTFmt GetSubfmt RO fc");
                                CHECK(sent_st == (T_TTStyle *)(uintptr_t)0xdeadbeefu && ln == 0x2222u, "TTFmt GetSubfmt clobbered style/len when fc RO");
                                CHECK(ft->lpVtbl->GetSubformatting(ft, 0, &fc, (DWORD *)g_ro_page, &sent_st) == E_POINTER, "TTFmt GetSubfmt RO len");
                                CHECK(sent_st == (T_TTStyle *)(uintptr_t)0xdeadbeefu && fc == 0x1111u, "TTFmt GetSubfmt clobbered style/fc when len RO");
                                CHECK(ft->lpVtbl->GetSubformatting(ft, 0, &fc, &ln, (T_TTStyle **)g_ro_page) == E_POINTER, "TTFmt GetSubfmt RO style");
                                CHECK(fc == 0x1111u && ln == 0x2222u, "TTFmt GetSubfmt clobbered fc/len when style RO");
                                ft->lpVtbl->Release(ft);
                            }

                            /* TimedTextStyle multi-out non-clobber */
                            T_TTStyle *sty = NULL;
                            if (tcue->lpVtbl->GetStyle(tcue, &sty) == S_OK && sty) {
                                double fsz = 123.5;
                                DWORD u = 0x7777u;
                                CHECK(sty->lpVtbl->GetFontSize(sty, &fsz, (DWORD *)g_ro_page) == E_POINTER, "TTStyle GetFontSize RO unit");
                                CHECK(fsz == 123.5, "TTStyle GetFontSize clobbered size when unit RO");
                                CHECK(sty->lpVtbl->GetColor(sty, (MFARGB *)g_ro_page) == E_POINTER, "TTStyle GetColor RO");
                                MFARGB col = { 1, 2, 3, 4 };
                                double th = 9.5, bl = 8.5;
                                CHECK(sty->lpVtbl->GetTextOutline(sty, &col, &th, &bl, (DWORD *)g_ro_page) == E_POINTER, "TTStyle GetTextOutline RO unit");
                                CHECK(col.rgbBlue == 1 && th == 9.5 && bl == 8.5, "TTStyle GetTextOutline clobbered when unit RO");
                                (void)u;
                                sty->lpVtbl->Release(sty);
                            }

                            /* TimedTextRegion multi-out non-clobber */
                            T_TTRegion *reg = NULL;
                            if (tcue->lpVtbl->GetRegion(tcue, &reg) == S_OK && reg) {
                                double x = 1.5, y = 2.5, a = 3.5, b = 4.5;
                                CHECK(reg->lpVtbl->GetPosition(reg, &x, &y, (DWORD *)g_ro_page) == E_POINTER, "TTReg GetPosition RO unit");
                                CHECK(x == 1.5 && y == 2.5, "TTReg GetPosition clobbered x/y when unit RO");
                                CHECK(reg->lpVtbl->GetExtent(reg, &x, &y, (DWORD *)g_ro_page) == E_POINTER, "TTReg GetExtent RO unit");
                                CHECK(x == 1.5 && y == 2.5, "TTReg GetExtent clobbered w/h when unit RO");
                                CHECK(reg->lpVtbl->GetPadding(reg, &x, &y, &a, &b, (DWORD *)g_ro_page) == E_POINTER, "TTReg GetPadding RO unit");
                                CHECK(x == 1.5 && y == 2.5 && a == 3.5 && b == 4.5, "TTReg GetPadding clobbered when unit RO");
                                reg->lpVtbl->Release(reg);
                            }
                            tcue->lpVtbl->Release(tcue);
                        }

                        if (dcue) {
                            /* TimedTextBinary::GetData multi-out non-clobber */
                            T_TTBinary *tb = NULL;
                            if (dcue->lpVtbl->GetData(dcue, &tb) == S_OK && tb) {
                                const BYTE *sent_p = (const BYTE *)(uintptr_t)0xdeadbeefu;
                                DWORD sent_n = 0x33445566u;
                                CHECK(tb->lpVtbl->GetData(tb, &sent_p, (DWORD *)g_ro_page) == E_POINTER, "TTBin GetData RO len");
                                CHECK(sent_p == (const BYTE *)(uintptr_t)0xdeadbeefu, "TTBin GetData clobbered *data when len RO");
                                CHECK(tb->lpVtbl->GetData(tb, (const BYTE **)g_ro_page, &sent_n) == E_POINTER, "TTBin GetData RO data");
                                CHECK(sent_n == 0x33445566u, "TTBin GetData clobbered *len when data RO");
                                tb->lpVtbl->Release(tb);
                            }
                            dcue->lpVtbl->Release(dcue);
                        }
                        cl->lpVtbl->Release(cl);
                    }
                    trk->lpVtbl->Release(trk);
                }

                /* TimedTextTrackList */
                T_TTTrackList *tl = NULL;
                if (tt->lpVtbl->GetTracks(tt, &tl) == S_OK && tl) {
                    CHECK(tl->lpVtbl->GetTrack(tl, 0, (T_TTTrack **)g_ro_page) == E_POINTER, "TTTL GetTrack RO");
                    CHECK(tl->lpVtbl->GetTrack(tl, 0, (T_TTTrack **)g_na_page) == E_POINTER, "TTTL GetTrack NA");
                    tl->lpVtbl->Release(tl);
                }
                tt->lpVtbl->Release(tt);
            }
            IMFMediaEngine_Release(eng);
        }
        IMFMediaEngineClassFactoryEx_Release(cfx);
    }

    /* ByteStreamTimeSeek */
    IMFByteStream *bs = make_mem_bytestream();
    if (bs) {
        T_ByteStreamTimeSeek *ts = NULL;
        if (IMFByteStream_QueryInterface(bs, &T_IID_IMFByteStreamTimeSeek, (void **)&ts) == S_OK && ts) {
            CHECK(ts->lpVtbl->IsTimeSeekSupported(ts, (BOOL *)g_ro_page) == E_POINTER, "BSTimeSeek IsSupported RO");
            CHECK(ts->lpVtbl->IsTimeSeekSupported(ts, (BOOL *)g_na_page) == E_POINTER, "BSTimeSeek IsSupported NA");
            ts->lpVtbl->Release(ts);
        }
        IMFByteStream_Release(bs);
    }
    check_ro_untouched("mf_dxva_ifaces");
}

int main(void)
{
    g_ro_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc RO/NA pages");
    if (!g_ro_page || !g_na_page) return 1;
    memset(g_ro_page, 0xA5, 4096);
    memcpy(g_ro_ref, g_ro_page, 4096);
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect PAGE_READONLY");

    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");
    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    typedef HRESULT (WINAPI *pMFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pMFShutdown)(void);
    pMFStartup fnStartup = hmfp ? (pMFStartup)(void *)GetProcAddress(hmfp, "MFStartup") : NULL;
    pMFShutdown fnShutdown = hmfp ? (pMFShutdown)(void *)GetProcAddress(hmfp, "MFShutdown") : NULL;
    CHECK(fnStartup && fnStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");

    test_ddraw();
    test_mfwriter();
    test_mf_dxva_ifaces();

    if (fnShutdown) fnShutdown();
    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H87_P3_COM16_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H87_P3_COM16_1440 OK\n");
    return 0;
}
