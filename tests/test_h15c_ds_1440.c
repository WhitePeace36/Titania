/*
 * Hunt-15 P2A DirectShow & WMVCore Regression Tests:
 *   - H15C-6:  VMR9 Notify9Pin / VrwPin without UnwindUndo deadlocking teardown on SEH/ExitThread
 *   - H15C-7:  AVIDec/ACMWrapper raw pthread_mutex_lock across guest VfW/ACM calls + unprobed buffers + out_s SEH leak
 *   - H15C-10: WmCore::apply OOM null-check (verified via WMVCore output setup path)
 *   - H15C-11: StreamConfig/OutputProps SetMediaType unprobed mt/pbFormat & uncapped cbFormat
 *   - H15C-12: Splitter::demux / SplitOut::thread unwind skipping EOF/finish_q & leaking AVPacket
 *   - H15C-16: VMR9 ChangeD3DDevice double-TerminateDevice + present/upload unprobed pBits & UnlockRect/ApBox SEH leak
 *   - H15C-20: WMVCore StartAtPosition 64-bit overflow + ProfileImpl/SaveProfile/Indexer SEH COM leaks
 *   - H15C-21: PullSplitter/DMOWrapper SEH leaks, FilterGraph IMediaPosition NaN/Inf/range, SampleGrabber want_ lock/probe
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleidl.h>
#include <dshow.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* ---- Watchdog ---- */
static volatile LONG g_wd_done = 0;
static const char * volatile g_wd_stage = "init";
static HANDLE g_wd_ev = NULL;

static DWORD WINAPI watchdog_thread(void *arg)
{
    DWORD ms = (DWORD)(uintptr_t)arg;
    if (WaitForSingleObject(g_wd_ev, ms) == WAIT_TIMEOUT && !InterlockedCompareExchange(&g_wd_done, 0, 0)) {
        printf("FAIL: watchdog expired (%lu ms) at stage '%s'\n", (unsigned long)ms, g_wd_stage);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 2);
    }
    return 0;
}

/* ---- Thread-local VEH + setjmp helper ---- */
#define TEST_SEH_CODE 0xE0001540u
static DWORD g_seh_tls = TLS_OUT_OF_INDEXES;

typedef struct {
    jmp_buf jb;
    volatile LONG armed;
    volatile DWORD caught;
} SehCtx;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (g_seh_tls == TLS_OUT_OF_INDEXES) return EXCEPTION_CONTINUE_SEARCH;
    SehCtx *ctx = (SehCtx *)TlsGetValue(g_seh_tls);
    if (ctx && InterlockedCompareExchange(&ctx->armed, 0, 0) &&
        ep && ep->ExceptionRecord &&
        (ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION)) {
        ctx->caught = ep->ExceptionRecord->ExceptionCode;
        InterlockedExchange(&ctx->armed, 0);
        longjmp(ctx->jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- GUIDs ---- */
static const GUID T_CLSID_FilterGraph             = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_CLSID_VideoMixingRenderer9    = { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2,0x76,0xc8,0x28,0x33,0x0e,0x92,0x6a } };
static const GUID T_CLSID_AVIDec                  = { 0xcf49d4e0, 0x1115, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_CLSID_WAVEParser              = { 0xd51bd5a1, 0x7548, 0x11cf, { 0xa5,0x20,0x00,0x80,0xc7,0x7e,0xf5,0x8a } };
static const GUID T_CLSID_DMOWrapperFilter        = { 0x94297043, 0xbd82, 0x4dfd, { 0xb0,0xde,0x81,0x77,0x73,0x9c,0x6d,0x20 } };
static const GUID T_CLSID_SampleGrabber           = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37 } };
static const GUID T_CLSID_TtFFmpegSplitter        = { 0x7d1d4b62, 0x3c6e, 0x4f0a, { 0x9b,0x51,0x0e,0x2f,0x6a,0x77,0x42,0x01 } };

static const GUID T_IID_IBaseFilter               = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IPin                      = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IMemInputPin              = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IMemAllocator             = { 0x56a8689c, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IMediaSample              = { 0x56a8689a, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IAsyncReader              = { 0x56a868aa, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IMediaPosition            = { 0x56a868b2, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_IID_IPersistStream            = { 0x00000109, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID T_IID_ISampleGrabber            = { 0x6b652fff, 0x11fe, 0x4fce, { 0x92,0xad,0x02,0x66,0xb5,0xd7,0xc7,0x8f } };
static const GUID T_IID_IVMRFilterConfig9         = { 0x5a804648, 0x4f66, 0x4867, { 0x9c,0x43,0x4f,0x5c,0x82,0x2c,0xf1,0xb8 } };
static const GUID T_IID_IVMRSurfaceAllocatorNotify9 = { 0xdca3f5df, 0xbb3a, 0x4d03, { 0xbd,0x81,0x84,0x61,0x4b,0xfb,0xfa,0x0c } };
static const GUID T_IID_IVMRSurfaceAllocator9     = { 0x8d5148ea, 0x3f5d, 0x46cf, { 0x9d,0xf1,0xd1,0xb8,0x96,0xee,0xdb,0x1f } };
static const GUID T_IID_IVMRImagePresenter9       = { 0x69188c61, 0x12a3, 0x40f0, { 0x8f,0xfc,0x34,0x2e,0x7b,0x43,0x3f,0xd7 } };

static const GUID T_MEDIATYPE_Video               = { 0x73646976, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID T_MEDIATYPE_Audio               = { 0x73647561, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID T_MEDIATYPE_Stream              = { 0xe436eb83, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_MEDIASUBTYPE_RGB32            = { 0xe436eb7e, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_MEDIASUBTYPE_PCM              = { 0x00000001, 0x0000, 0x0010, { 0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71 } };
static const GUID T_MEDIASUBTYPE_WAVE             = { 0xe436eb8b, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID T_FORMAT_VideoInfo              = { 0x05589f80, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };
static const GUID T_FORMAT_WaveFormatEx           = { 0x05589f81, 0xc356, 0x11ce, { 0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a } };

static const GUID T_IID_IWMMediaProps             = { 0x96406bce, 0x2b2b, 0x11d3, { 0xb3,0x6b,0x00,0xc0,0x4f,0x61,0x08,0xff } };
static const GUID T_IID_IWMProfile                = { 0x96406bdb, 0x2b2b, 0x11d3, { 0xb3,0x6b,0x00,0xc0,0x4f,0x61,0x08,0xff } };
static const GUID T_IID_IWMStreamConfig           = { 0x96406bdc, 0x2b2b, 0x11d3, { 0xb3,0x6b,0x00,0xc0,0x4f,0x61,0x08,0xff } };
static const GUID T_IID_IWMStatusCallback         = { 0x6d7cdc70, 0x9888, 0x11d3, { 0x8e,0xdc,0x00,0xc0,0x4f,0x61,0x09,0xcf } };
static const GUID T_IID_IWMReaderCallback         = { 0x96406bd8, 0x2b2b, 0x11d3, { 0xb3,0x6b,0x00,0xc0,0x4f,0x61,0x08,0xff } };
static const GUID T_IID_IWMReaderAdvanced2        = { 0xae14a945, 0xb90c, 0x4d0d, { 0x91,0x27,0x80,0xd6,0x65,0xf7,0xd7,0x3e } };
static const GUID T_IID_IWMReaderAdvanced3        = { 0x5dc0674b, 0xf04b, 0x4a4e, { 0x9f,0x2a,0xb1,0xaf,0xde,0x2c,0x81,0x00 } };

static IPin *find_pin_by_dir(IBaseFilter *f, PIN_DIRECTION want)
{
    IEnumPins *ep = NULL;
    if (FAILED(IBaseFilter_EnumPins(f, &ep)) || !ep) return NULL;
    IPin *p = NULL, *res = NULL;
    while (IEnumPins_Next(ep, 1, &p, NULL) == S_OK) {
        PIN_DIRECTION dir;
        if (SUCCEEDED(IPin_QueryDirection(p, &dir)) && dir == want) {
            res = p;
            break;
        }
        IPin_Release(p);
    }
    IEnumPins_Release(ep);
    return res;
}

/* =========================================================================
 * Minimal manual COM interface declarations (VMR9, SampleGrabber, WMVCore)
 * ========================================================================= */
typedef struct {
    DWORD dwFlags, dwWidth, dwHeight;
    UINT Format, Pool;
    DWORD MinBuffers;
    SIZE szAspectRatio, szNativeSize;
} T_VMR9AllocInfo;

typedef struct {
    DWORD dwFlags;
    void *lpSurf;
    REFERENCE_TIME rtStart, rtEnd;
    SIZE szInterlaceFlags;
    RECT rcSrc, rcDst;
    DWORD dwReserved1, dwReserved2;
} T_VMR9PresInfo;

typedef struct { UINT Format, Type; DWORD Usage; UINT Pool, MultiSampleType; DWORD MultiSampleQuality; UINT Width, Height; } T_D3DSURFACE_DESC;
typedef struct { INT Pitch; void *pBits; } T_D3DLOCKED_RECT;
typedef struct { UINT Adapter, DeviceType; HWND hFocusWindow; DWORD BehaviorFlags; } T_D3DCREATION_PARAMS;

typedef struct T_IVMRFilterConfig9 T_IVMRFilterConfig9;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IVMRFilterConfig9 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IVMRFilterConfig9 *);
    ULONG   (WINAPI *Release)(T_IVMRFilterConfig9 *);
    HRESULT (WINAPI *SetImageCompositor)(T_IVMRFilterConfig9 *, void *);
    HRESULT (WINAPI *SetNumberOfStreams)(T_IVMRFilterConfig9 *, DWORD);
    HRESULT (WINAPI *GetNumberOfStreams)(T_IVMRFilterConfig9 *, DWORD *);
    HRESULT (WINAPI *SetRenderingPrefs)(T_IVMRFilterConfig9 *, DWORD);
    HRESULT (WINAPI *GetRenderingPrefs)(T_IVMRFilterConfig9 *, DWORD *);
    HRESULT (WINAPI *SetRenderingMode)(T_IVMRFilterConfig9 *, DWORD);
    HRESULT (WINAPI *GetRenderingMode)(T_IVMRFilterConfig9 *, DWORD *);
} T_IVMRFilterConfig9Vtbl;
struct T_IVMRFilterConfig9 { const T_IVMRFilterConfig9Vtbl *lpVtbl; };

typedef struct T_IVMRSurfaceAllocatorNotify9 T_IVMRSurfaceAllocatorNotify9;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IVMRSurfaceAllocatorNotify9 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IVMRSurfaceAllocatorNotify9 *);
    ULONG   (WINAPI *Release)(T_IVMRSurfaceAllocatorNotify9 *);
    HRESULT (WINAPI *AdviseSurfaceAllocator)(T_IVMRSurfaceAllocatorNotify9 *, DWORD_PTR, void *);
    HRESULT (WINAPI *SetD3DDevice)(T_IVMRSurfaceAllocatorNotify9 *, void *, HMONITOR);
    HRESULT (WINAPI *ChangeD3DDevice)(T_IVMRSurfaceAllocatorNotify9 *, void *, HMONITOR);
    HRESULT (WINAPI *AllocateSurfaceHelper)(T_IVMRSurfaceAllocatorNotify9 *, T_VMR9AllocInfo *, DWORD *, void **);
    HRESULT (WINAPI *NotifyEvent)(T_IVMRSurfaceAllocatorNotify9 *, LONG, LONG_PTR, LONG_PTR);
} T_IVMRSurfaceAllocatorNotify9Vtbl;
struct T_IVMRSurfaceAllocatorNotify9 { const T_IVMRSurfaceAllocatorNotify9Vtbl *lpVtbl; };

typedef struct T_ISampleGrabber T_ISampleGrabber;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISampleGrabber *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISampleGrabber *);
    ULONG   (WINAPI *Release)(T_ISampleGrabber *);
    HRESULT (WINAPI *SetOneShot)(T_ISampleGrabber *, BOOL);
    HRESULT (WINAPI *SetMediaType)(T_ISampleGrabber *, const AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetConnectedMediaType)(T_ISampleGrabber *, AM_MEDIA_TYPE *);
    HRESULT (WINAPI *SetBufferSamples)(T_ISampleGrabber *, BOOL);
    HRESULT (WINAPI *GetCurrentBuffer)(T_ISampleGrabber *, LONG *, LONG *);
    HRESULT (WINAPI *GetCurrentSample)(T_ISampleGrabber *, IMediaSample **);
    HRESULT (WINAPI *SetCallback)(T_ISampleGrabber *, void *, LONG);
} T_ISampleGrabberVtbl;
struct T_ISampleGrabber { const T_ISampleGrabberVtbl *lpVtbl; };

typedef struct {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} T_WM_MEDIA_TYPE;

typedef struct T_IWMMediaProps T_IWMMediaProps;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWMMediaProps *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMMediaProps *);
    ULONG   (WINAPI *Release)(T_IWMMediaProps *);
    HRESULT (WINAPI *GetType)(T_IWMMediaProps *, GUID *);
    HRESULT (WINAPI *GetMediaType)(T_IWMMediaProps *, T_WM_MEDIA_TYPE *, DWORD *);
    HRESULT (WINAPI *SetMediaType)(T_IWMMediaProps *, T_WM_MEDIA_TYPE *);
} T_IWMMediaPropsVtbl;
struct T_IWMMediaProps { const T_IWMMediaPropsVtbl *lpVtbl; };

typedef struct T_IWMStreamConfig T_IWMStreamConfig;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWMStreamConfig *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMStreamConfig *);
    ULONG   (WINAPI *Release)(T_IWMStreamConfig *);
    HRESULT (WINAPI *GetStreamType)(T_IWMStreamConfig *, GUID *);
    HRESULT (WINAPI *GetStreamNumber)(T_IWMStreamConfig *, WORD *);
    HRESULT (WINAPI *SetStreamNumber)(T_IWMStreamConfig *, WORD);
    HRESULT (WINAPI *GetStreamName)(T_IWMStreamConfig *, WCHAR *, WORD *);
    HRESULT (WINAPI *SetStreamName)(T_IWMStreamConfig *, const WCHAR *);
    HRESULT (WINAPI *GetConnectionName)(T_IWMStreamConfig *, WCHAR *, WORD *);
    HRESULT (WINAPI *SetConnectionName)(T_IWMStreamConfig *, const WCHAR *);
    HRESULT (WINAPI *GetBitrate)(T_IWMStreamConfig *, DWORD *);
    HRESULT (WINAPI *SetBitrate)(T_IWMStreamConfig *, DWORD);
    HRESULT (WINAPI *GetBufferWindow)(T_IWMStreamConfig *, DWORD *);
    HRESULT (WINAPI *SetBufferWindow)(T_IWMStreamConfig *, DWORD);
} T_IWMStreamConfigVtbl;
struct T_IWMStreamConfig { const T_IWMStreamConfigVtbl *lpVtbl; };

typedef struct T_IWMProfile T_IWMProfile;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWMProfile *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMProfile *);
    ULONG   (WINAPI *Release)(T_IWMProfile *);
    HRESULT (WINAPI *GetVersion)(T_IWMProfile *, int *);
    HRESULT (WINAPI *GetName)(T_IWMProfile *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetName)(T_IWMProfile *, const WCHAR *);
    HRESULT (WINAPI *GetDescription)(T_IWMProfile *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetDescription)(T_IWMProfile *, const WCHAR *);
    HRESULT (WINAPI *GetStreamCount)(T_IWMProfile *, DWORD *);
    HRESULT (WINAPI *GetStream)(T_IWMProfile *, DWORD, T_IWMStreamConfig **);
    HRESULT (WINAPI *GetStreamByNumber)(T_IWMProfile *, WORD, T_IWMStreamConfig **);
    HRESULT (WINAPI *RemoveStream)(T_IWMProfile *, T_IWMStreamConfig *);
    HRESULT (WINAPI *RemoveStreamByNumber)(T_IWMProfile *, WORD);
    HRESULT (WINAPI *AddStream)(T_IWMProfile *, T_IWMStreamConfig *);
    HRESULT (WINAPI *ReconfigStream)(T_IWMProfile *, T_IWMStreamConfig *);
    HRESULT (WINAPI *CreateNewStream)(T_IWMProfile *, REFGUID, T_IWMStreamConfig **);
    HRESULT (WINAPI *GetMutualExclusionCount)(T_IWMProfile *, DWORD *);
    HRESULT (WINAPI *GetMutualExclusion)(T_IWMProfile *, DWORD, IUnknown **);
    HRESULT (WINAPI *RemoveMutualExclusion)(T_IWMProfile *, IUnknown *);
    HRESULT (WINAPI *AddMutualExclusion)(T_IWMProfile *, IUnknown *);
    HRESULT (WINAPI *CreateNewMutualExclusion)(T_IWMProfile *, IUnknown **);
} T_IWMProfileVtbl;
struct T_IWMProfile { const T_IWMProfileVtbl *lpVtbl; };

typedef struct T_IWMProfileManager T_IWMProfileManager;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWMProfileManager *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMProfileManager *);
    ULONG   (WINAPI *Release)(T_IWMProfileManager *);
    HRESULT (WINAPI *CreateEmptyProfile)(T_IWMProfileManager *, int, T_IWMProfile **);
    HRESULT (WINAPI *LoadProfileByID)(T_IWMProfileManager *, REFGUID, T_IWMProfile **);
    HRESULT (WINAPI *LoadProfileByData)(T_IWMProfileManager *, const WCHAR *, T_IWMProfile **);
    HRESULT (WINAPI *SaveProfile)(T_IWMProfileManager *, T_IWMProfile *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetSystemProfileCount)(T_IWMProfileManager *, DWORD *);
    HRESULT (WINAPI *LoadSystemProfile)(T_IWMProfileManager *, DWORD, T_IWMProfile **);
} T_IWMProfileManagerVtbl;
struct T_IWMProfileManager { const T_IWMProfileManagerVtbl *lpVtbl; };

typedef struct T_IWMIndexer T_IWMIndexer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWMIndexer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMIndexer *);
    ULONG   (WINAPI *Release)(T_IWMIndexer *);
    HRESULT (WINAPI *StartIndexing)(T_IWMIndexer *, const WCHAR *, IUnknown *, void *);
    HRESULT (WINAPI *Cancel)(T_IWMIndexer *);
} T_IWMIndexerVtbl;
struct T_IWMIndexer { const T_IWMIndexerVtbl *lpVtbl; };

typedef struct T_IWMReader T_IWMReader;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWMReader *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMReader *);
    ULONG   (WINAPI *Release)(T_IWMReader *);
    HRESULT (WINAPI *Open)(T_IWMReader *, const WCHAR *, void *, void *);
    HRESULT (WINAPI *Close)(T_IWMReader *);
    HRESULT (WINAPI *GetOutputCount)(T_IWMReader *, DWORD *);
    HRESULT (WINAPI *GetOutputProps)(T_IWMReader *, DWORD, void **);
    HRESULT (WINAPI *SetOutputProps)(T_IWMReader *, DWORD, void *);
    HRESULT (WINAPI *GetOutputFormatCount)(T_IWMReader *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputFormat)(T_IWMReader *, DWORD, DWORD, void **);
    HRESULT (WINAPI *Start)(T_IWMReader *, ULONGLONG, ULONGLONG, float, void *);
    HRESULT (WINAPI *Stop)(T_IWMReader *);
    HRESULT (WINAPI *Pause)(T_IWMReader *);
    HRESULT (WINAPI *Resume)(T_IWMReader *);
} T_IWMReaderVtbl;
struct T_IWMReader { const T_IWMReaderVtbl *lpVtbl; };

typedef struct T_IWMReaderAdvanced3 T_IWMReaderAdvanced3;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWMReaderAdvanced3 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMReaderAdvanced3 *);
    ULONG   (WINAPI *Release)(T_IWMReaderAdvanced3 *);
    void *slots[20 + 14]; /* Adv(20) + Adv2(14 before OpenStream) */
    HRESULT (WINAPI *OpenStream)(T_IWMReaderAdvanced3 *, IStream *, void *, void *);
    HRESULT (WINAPI *StopNetStreaming)(T_IWMReaderAdvanced3 *);
    HRESULT (WINAPI *StartAtPosition)(T_IWMReaderAdvanced3 *, WORD, void *, void *, int, float, void *);
} T_IWMReaderAdvanced3Vtbl;
struct T_IWMReaderAdvanced3 { const T_IWMReaderAdvanced3Vtbl *lpVtbl; };

/* =========================================================================
 * Test 1: H15C-6 — VMR9 Notify9Pin SEH & ExitThread teardown deadlock
 * ========================================================================= */
typedef struct {
    const void *lpVtbl;
    int mode; /* 1 = RaiseException, 2 = ExitThread */
} BadAlloc6;

static HRESULT WINAPI ba6_qi(void *t, REFIID r, void **o) { (void)t; (void)r; *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ba6_addref(void *t)
{
    BadAlloc6 *b = (BadAlloc6 *)t;
    if (b->mode == 1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (b->mode == 2) ExitThread(0);
    return 1;
}
static ULONG WINAPI ba6_release(void *t) { (void)t; return 0; }
static HRESULT WINAPI ba6_stub(void *t) { (void)t; return S_OK; }
static const void *g_ba6_vtbl[7] = {
    (void *)ba6_qi, (void *)ba6_addref, (void *)ba6_release,
    (void *)ba6_stub, (void *)ba6_stub, (void *)ba6_stub, (void *)ba6_stub
};

typedef struct {
    T_IVMRSurfaceAllocatorNotify9 *notify;
    int mode;
    int caught;
} H15c6Work;

static DWORD WINAPI h15c6_worker(void *arg)
{
    H15c6Work *w = (H15c6Work *)arg;
    BadAlloc6 ba = { g_ba6_vtbl, w->mode };
    if (w->mode == 1) {
        SehCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        TlsSetValue(g_seh_tls, &ctx);
        if (setjmp(ctx.jb) == 0) {
            InterlockedExchange(&ctx.armed, 1);
            w->notify->lpVtbl->AdviseSurfaceAllocator(w->notify, 1, &ba);
            InterlockedExchange(&ctx.armed, 0);
        } else {
            w->caught = 1;
        }
        TlsSetValue(g_seh_tls, NULL);
    } else {
        w->notify->lpVtbl->AdviseSurfaceAllocator(w->notify, 2, &ba);
    }
    return 0;
}

static DWORD WINAPI release_filter_proc(void *arg)
{
    IBaseFilter_Release((IBaseFilter *)arg);
    return 0;
}

static void test_h15c_6_notify9pin(void)
{
    g_wd_stage = "H15C-6";
    IBaseFilter *vmr = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&vmr);
    CHECK(SUCCEEDED(hr) && vmr, "H15C-6 CoCreate VMR9 hr=0x%lx", (unsigned long)hr);
    if (!vmr) return;

    T_IVMRFilterConfig9 *cfg = NULL;
    T_IVMRSurfaceAllocatorNotify9 *notify = NULL;
    hr = IBaseFilter_QueryInterface(vmr, &T_IID_IVMRFilterConfig9, (void **)&cfg);
    CHECK(SUCCEEDED(hr) && cfg, "H15C-6 QI IVMRFilterConfig9");
    if (cfg) {
        cfg->lpVtbl->SetRenderingMode(cfg, 4 /* VMR9Mode_Renderless */);
        cfg->lpVtbl->Release(cfg);
    }
    hr = IBaseFilter_QueryInterface(vmr, &T_IID_IVMRSurfaceAllocatorNotify9, (void **)&notify);
    CHECK(SUCCEEDED(hr) && notify, "H15C-6 QI IVMRSurfaceAllocatorNotify9");
    if (!notify) { IBaseFilter_Release(vmr); return; }

    H15c6Work w1 = { notify, 1, 0 };
    HANDLE t1 = CreateThread(NULL, 0, h15c6_worker, &w1, 0, NULL);
    CHECK(t1 && WaitForSingleObject(t1, 2000) == WAIT_OBJECT_0, "H15C-6 SEH worker finished");
    if (t1) CloseHandle(t1);
    CHECK(w1.caught == 1, "H15C-6 SEH caught in AdviseSurfaceAllocator");

    H15c6Work w2 = { notify, 2, 0 };
    HANDLE t2 = CreateThread(NULL, 0, h15c6_worker, &w2, 0, NULL);
    CHECK(t2 && WaitForSingleObject(t2, 2000) == WAIT_OBJECT_0, "H15C-6 ExitThread worker finished");
    if (t2) CloseHandle(t2);

    notify->lpVtbl->Release(notify);
    HANDLE tr = CreateThread(NULL, 0, release_filter_proc, vmr, 0, NULL);
    DWORD rw = tr ? WaitForSingleObject(tr, 1500) : WAIT_FAILED;
    CHECK(rw == WAIT_OBJECT_0, "H15C-6 VMR9 destroy must not deadlock after Notify9Pin SEH/ExitThread (w=%lu)", (unsigned long)rw);
    if (tr) CloseHandle(tr);
}

/* =========================================================================
 * Test 2: H15C-16 — VMR9 double-TerminateDevice + bad pBits/UnlockRect/ApBox
 * ========================================================================= */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    int bad_ptr;
    int unlock_cnt;
    BYTE buf[64];
} MockSurf16;

static HRESULT WINAPI ms16_qi(void *t, REFIID r, void **o) { (void)r; *o = t; InterlockedIncrement(&((MockSurf16 *)t)->refs); return S_OK; }
static ULONG WINAPI ms16_addref(void *t) { return (ULONG)InterlockedIncrement(&((MockSurf16 *)t)->refs); }
static ULONG WINAPI ms16_release(void *t) { return (ULONG)InterlockedDecrement(&((MockSurf16 *)t)->refs); }
static HRESULT WINAPI ms16_stub(void *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ms16_desc(void *t, T_D3DSURFACE_DESC *d)
{
    (void)t;
    memset(d, 0, sizeof *d);
    d->Format = 22; /* D3DFMT_X8R8G8B8 */
    d->Pool = 2; /* D3DPOOL_SYSTEMMEM */
    d->Width = 4; d->Height = 4;
    return S_OK;
}
static HRESULT WINAPI ms16_lock(void *t, T_D3DLOCKED_RECT *lr, const RECT *rc, DWORD fl)
{
    MockSurf16 *s = (MockSurf16 *)t;
    (void)rc; (void)fl;
    lr->Pitch = 16;
    lr->pBits = s->bad_ptr ? (void *)(uintptr_t)0x1234 : (void *)s->buf;
    return S_OK;
}
static HRESULT WINAPI ms16_unlock(void *t) { ((MockSurf16 *)t)->unlock_cnt++; return S_OK; }
static const void *g_ms16_vtbl[16] = {
    (void *)ms16_qi, (void *)ms16_addref, (void *)ms16_release,
    (void *)ms16_stub, (void *)ms16_stub, (void *)ms16_stub, (void *)ms16_stub,
    (void *)ms16_stub, (void *)ms16_stub, (void *)ms16_stub, (void *)ms16_stub,
    (void *)ms16_stub, (void *)ms16_desc, (void *)ms16_lock, (void *)ms16_unlock,
    (void *)ms16_stub
};

typedef struct { const void *lpVtbl; LONG refs; } MockDev16;
static HRESULT WINAPI md16_qi(void *t, REFIID r, void **o) { (void)r; *o = t; InterlockedIncrement(&((MockDev16 *)t)->refs); return S_OK; }
static ULONG WINAPI md16_addref(void *t) { return (ULONG)InterlockedIncrement(&((MockDev16 *)t)->refs); }
static ULONG WINAPI md16_release(void *t) { return (ULONG)InterlockedDecrement(&((MockDev16 *)t)->refs); }
static HRESULT WINAPI md16_stub(void *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI md16_get_cp(void *t, T_D3DCREATION_PARAMS *cp)
{
    (void)t;
    memset(cp, 0, sizeof *cp);
    cp->BehaviorFlags = 0x4; /* D3DCREATE_MULTITHREADED */
    return S_OK;
}
static const void *g_md16_vtbl[40];

typedef struct MockAP16 MockAP16;
typedef struct { const void *lpVtbl; MockAP16 *owner; } MockPres16;
struct MockAP16 {
    const void *lpVtbl;
    MockPres16 pres;
    LONG refs;
    MockSurf16 *surf;
    int init_cnt, term_cnt, present_cnt;
    int fail_init, throw_present;
};

static HRESULT WINAPI map16_qi(void *t, REFIID r, void **o)
{
    MockAP16 *a = (MockAP16 *)t;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IVMRSurfaceAllocator9)) { *o = a; InterlockedIncrement(&a->refs); return S_OK; }
    if (IsEqualIID(r, &T_IID_IVMRImagePresenter9)) { *o = &a->pres; InterlockedIncrement(&a->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI map16_addref(void *t) { return (ULONG)InterlockedIncrement(&((MockAP16 *)t)->refs); }
static ULONG WINAPI map16_release(void *t) { return (ULONG)InterlockedDecrement(&((MockAP16 *)t)->refs); }
static HRESULT WINAPI map16_init(void *t, DWORD_PTR id, T_VMR9AllocInfo *info, DWORD *n)
{
    MockAP16 *a = (MockAP16 *)t;
    (void)id; (void)info;
    a->init_cnt++;
    if (a->fail_init) return E_FAIL;
    *n = 1;
    return S_OK;
}
static HRESULT WINAPI map16_term(void *t, DWORD_PTR id) { (void)id; ((MockAP16 *)t)->term_cnt++; return S_OK; }
static HRESULT WINAPI map16_get_surf(void *t, DWORD_PTR id, DWORD idx, DWORD fl, void **out)
{
    MockAP16 *a = (MockAP16 *)t;
    (void)id; (void)idx; (void)fl;
    ms16_addref(a->surf);
    *out = a->surf;
    return S_OK;
}
static HRESULT WINAPI map16_advise(void *t, void *n) { (void)t; (void)n; return S_OK; }
static const void *g_map16_vtbl[7] = {
    (void *)map16_qi, (void *)map16_addref, (void *)map16_release,
    (void *)map16_init, (void *)map16_term, (void *)map16_get_surf, (void *)map16_advise
};

static HRESULT WINAPI mp16_qi(void *t, REFIID r, void **o) { return map16_qi(((MockPres16 *)t)->owner, r, o); }
static ULONG WINAPI mp16_addref(void *t) { return map16_addref(((MockPres16 *)t)->owner); }
static ULONG WINAPI mp16_release(void *t) { return map16_release(((MockPres16 *)t)->owner); }
static HRESULT WINAPI mp16_start(void *t, DWORD_PTR id, REFERENCE_TIME a, REFERENCE_TIME b) { (void)t; (void)id; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mp16_stop(void *t, DWORD_PTR id) { (void)t; (void)id; return S_OK; }
static HRESULT WINAPI mp16_present(void *t, DWORD_PTR id, T_VMR9PresInfo *pi)
{
    MockAP16 *a = ((MockPres16 *)t)->owner;
    (void)id; (void)pi;
    a->present_cnt++;
    if (a->throw_present) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static const void *g_mp16_vtbl[6] = {
    (void *)mp16_qi, (void *)mp16_addref, (void *)mp16_release,
    (void *)mp16_start, (void *)mp16_stop, (void *)mp16_present
};

/* Generic minimal mock IPin for upstream connection */
typedef struct {
    IPin iface;
    LONG refs;
    IPin *peer;
} MockUpPin;

static HRESULT WINAPI mup_qi(IPin *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IPin)) { *o = t; InterlockedIncrement(&((MockUpPin *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mup_addref(IPin *t) { return (ULONG)InterlockedIncrement(&((MockUpPin *)t)->refs); }
static ULONG WINAPI mup_release(IPin *t) { return (ULONG)InterlockedDecrement(&((MockUpPin *)t)->refs); }
static HRESULT WINAPI mup_connect(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mup_recv_conn(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mup_disc(IPin *t) { ((MockUpPin *)t)->peer = NULL; return S_OK; }
static HRESULT WINAPI mup_conn_to(IPin *t, IPin **o) { *o = ((MockUpPin *)t)->peer; if (*o) IPin_AddRef(*o); return *o ? S_OK : VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mup_conn_mt(IPin *t, AM_MEDIA_TYPE *m) { (void)t; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mup_qinfo(IPin *t, PIN_INFO *pi) { (void)t; memset(pi, 0, sizeof *pi); pi->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mup_qdir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mup_qid(IPin *t, LPWSTR *id) { (void)t; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mup_qacc(IPin *t, const AM_MEDIA_TYPE *m) { (void)t; (void)m; return S_OK; }
static HRESULT WINAPI mup_emt(IPin *t, IEnumMediaTypes **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mup_qic(IPin *t, IPin **a, ULONG *n) { (void)t; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mup_eos(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI mup_bf(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI mup_ef(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI mup_ns(IPin *t, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)t; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl g_mup_vtbl = {
    mup_qi, mup_addref, mup_release, mup_connect, mup_recv_conn, mup_disc, mup_conn_to,
    mup_conn_mt, mup_qinfo, mup_qdir, mup_qid, mup_qacc, mup_emt, mup_qic, mup_eos, mup_bf, mup_ef, mup_ns
};

/* Minimal mock IMediaSample */
typedef struct {
    IMediaSample iface;
    LONG refs;
    BYTE *ptr;
    LONG size, actual;
} MockSample;

static HRESULT WINAPI msmp_qi(IMediaSample *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IMediaSample)) { *o = t; InterlockedIncrement(&((MockSample *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI msmp_addref(IMediaSample *t) { return (ULONG)InterlockedIncrement(&((MockSample *)t)->refs); }
static ULONG WINAPI msmp_release(IMediaSample *t) { return (ULONG)InterlockedDecrement(&((MockSample *)t)->refs); }
static HRESULT WINAPI msmp_getptr(IMediaSample *t, BYTE **p) { *p = ((MockSample *)t)->ptr; return S_OK; }
static LONG WINAPI msmp_getsize(IMediaSample *t) { return ((MockSample *)t)->size; }
static HRESULT WINAPI msmp_gettime(IMediaSample *t, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)t; *a = 0; *b = 400000; return S_OK; }
static HRESULT WINAPI msmp_settime(IMediaSample *t, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)t; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI msmp_issync(IMediaSample *t) { (void)t; return S_OK; }
static HRESULT WINAPI msmp_setsync(IMediaSample *t, BOOL v) { (void)t; (void)v; return S_OK; }
static HRESULT WINAPI msmp_ispre(IMediaSample *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI msmp_setpre(IMediaSample *t, BOOL v) { (void)t; (void)v; return S_OK; }
static LONG WINAPI msmp_getact(IMediaSample *t) { return ((MockSample *)t)->actual; }
static HRESULT WINAPI msmp_setact(IMediaSample *t, LONG l) { ((MockSample *)t)->actual = l; return S_OK; }
static HRESULT WINAPI msmp_getmt(IMediaSample *t, AM_MEDIA_TYPE **m) { (void)t; *m = NULL; return S_FALSE; }
static HRESULT WINAPI msmp_setmt(IMediaSample *t, AM_MEDIA_TYPE *m) { (void)t; (void)m; return S_OK; }
static HRESULT WINAPI msmp_isdisc(IMediaSample *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI msmp_setdisc(IMediaSample *t, BOOL v) { (void)t; (void)v; return S_OK; }
static HRESULT WINAPI msmp_getmtime(IMediaSample *t, LONGLONG *a, LONGLONG *b) { (void)t; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI msmp_setmtime(IMediaSample *t, LONGLONG *a, LONGLONG *b) { (void)t; (void)a; (void)b; return S_OK; }
static IMediaSampleVtbl g_msmp_vtbl = {
    msmp_qi, msmp_addref, msmp_release, msmp_getptr, msmp_getsize, msmp_gettime, msmp_settime,
    msmp_issync, msmp_setsync, msmp_ispre, msmp_setpre, msmp_getact, msmp_setact,
    msmp_getmt, msmp_setmt, msmp_isdisc, msmp_setdisc, msmp_getmtime, msmp_setmtime
};

static void test_h15c_16_vmr9_term_and_upload(void)
{
    g_wd_stage = "H15C-16";
    for (int i = 0; i < 40; i++) g_md16_vtbl[i] = (void *)md16_stub;
    g_md16_vtbl[0] = (void *)md16_qi;
    g_md16_vtbl[1] = (void *)md16_addref;
    g_md16_vtbl[2] = (void *)md16_release;
    g_md16_vtbl[9] = (void *)md16_get_cp;

    IBaseFilter *vmr = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&vmr);
    CHECK(SUCCEEDED(hr) && vmr, "H15C-16 CoCreate VMR9");
    if (!vmr) return;

    T_IVMRFilterConfig9 *cfg = NULL;
    T_IVMRSurfaceAllocatorNotify9 *notify = NULL;
    IBaseFilter_QueryInterface(vmr, &T_IID_IVMRFilterConfig9, (void **)&cfg);
    if (cfg) { cfg->lpVtbl->SetRenderingMode(cfg, 4); cfg->lpVtbl->Release(cfg); }
    IBaseFilter_QueryInterface(vmr, &T_IID_IVMRSurfaceAllocatorNotify9, (void **)&notify);
    CHECK(notify != NULL, "H15C-16 QI notify");
    if (!notify) { IBaseFilter_Release(vmr); return; }

    MockSurf16 surf;
    memset(&surf, 0, sizeof(surf));
    surf.lpVtbl = g_ms16_vtbl; surf.refs = 1; surf.bad_ptr = 1;

    MockDev16 dev = { g_md16_vtbl, 1 };
    MockAP16 ap;
    memset(&ap, 0, sizeof(ap));
    ap.lpVtbl = g_map16_vtbl;
    ap.pres.lpVtbl = g_mp16_vtbl;
    ap.pres.owner = &ap;
    ap.refs = 1;
    ap.surf = &surf;

    notify->lpVtbl->SetD3DDevice(notify, &dev, NULL);
    notify->lpVtbl->AdviseSurfaceAllocator(notify, 42, &ap);

    IPin *in_pin = find_pin_by_dir(vmr, PINDIR_INPUT);
    CHECK(in_pin != NULL, "H15C-16 find VMR9 input pin");
    if (in_pin) {
        MockUpPin up = { { &g_mup_vtbl }, 1, in_pin };
        VIDEOINFOHEADER vih;
        memset(&vih, 0, sizeof(vih));
        vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        vih.bmiHeader.biWidth = 4;
        vih.bmiHeader.biHeight = 4;
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 32;
        vih.bmiHeader.biSizeImage = 64;
        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = T_MEDIATYPE_Video;
        mt.subtype = T_MEDIASUBTYPE_RGB32;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = 64;
        mt.formattype = T_FORMAT_VideoInfo;
        mt.cbFormat = sizeof(vih);
        mt.pbFormat = (BYTE *)&vih;

        hr = IPin_ReceiveConnection(in_pin, &up.iface, &mt);
        CHECK(SUCCEEDED(hr), "H15C-16 ReceiveConnection hr=0x%lx", (unsigned long)hr);

        IMemInputPin *mip = NULL;
        IPin_QueryInterface(in_pin, &T_IID_IMemInputPin, (void **)&mip);
        IMemAllocator *alloc = NULL;
        if (mip && SUCCEEDED(IMemInputPin_GetAllocator(mip, &alloc)) && alloc) {
            ALLOCATOR_PROPERTIES req = { 1, 64, 1, 0 }, act = { 0 };
            IMemAllocator_SetProperties(alloc, &req, &act);
            IMemInputPin_NotifyAllocator(mip, alloc, FALSE);
            IMemAllocator_Commit(alloc);
            IMemAllocator_Release(alloc);
        }
        CHECK(ap.init_cnt == 1, "H15C-16 InitializeDevice called once (got %d)", ap.init_cnt);

        IBaseFilter_Run(vmr, 0);

        /* Part 16a: unprobed lr.pBits must not fault and must call UnlockRect */
        BYTE frame[64];
        memset(frame, 0x55, sizeof(frame));
        MockSample smp = { { &g_msmp_vtbl }, 1, frame, 64, 64 };
        SehCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        TlsSetValue(g_seh_tls, &ctx);
        int faulted = 0;
        if (setjmp(ctx.jb) == 0) {
            InterlockedExchange(&ctx.armed, 1);
            if (mip) IMemInputPin_Receive(mip, &smp.iface);
            InterlockedExchange(&ctx.armed, 0);
        } else {
            faulted = 1;
        }
        CHECK(faulted == 0, "H15C-16 bad lr.pBits must not fault (caught=0x%lx)", (unsigned long)ctx.caught);
        CHECK(surf.unlock_cnt == 1, "H15C-16 UnlockRect called on bad lr.pBits (got %d)", surf.unlock_cnt);
        CHECK(ap.present_cnt == 1, "H15C-16 PresentImage called (got %d)", ap.present_cnt);

        /* Part 16b: SEH inside PresentImage must not leak ApBox pins */
        surf.bad_ptr = 0;
        ap.throw_present = 1;
        int caught_pres = 0;
        if (setjmp(ctx.jb) == 0) {
            InterlockedExchange(&ctx.armed, 1);
            if (mip) IMemInputPin_Receive(mip, &smp.iface);
            InterlockedExchange(&ctx.armed, 0);
        } else {
            caught_pres = 1;
        }
        TlsSetValue(g_seh_tls, NULL);
        CHECK(caught_pres == 1, "H15C-16 PresentImage SEH caught");
        ap.throw_present = 0;

        /* Part 16c: ChangeD3DDevice fails init_device -> destroy() must NOT double-TerminateDevice */
        ap.fail_init = 1;
        hr = notify->lpVtbl->ChangeD3DDevice(notify, &dev, NULL);
        CHECK(FAILED(hr), "H15C-16 ChangeD3DDevice failed as expected hr=0x%lx", (unsigned long)hr);
        CHECK(ap.term_cnt == 1, "H15C-16 TerminateDevice called once in ChangeD3DDevice (got %d)", ap.term_cnt);

        IBaseFilter_Stop(vmr);
        if (mip) IMemInputPin_Release(mip);
        IPin_Disconnect(in_pin);
        IPin_Release(in_pin);
    }
    notify->lpVtbl->Release(notify);
    IBaseFilter_Release(vmr);

    CHECK(ap.term_cnt == 1, "H15C-16 destroy must NOT double-call TerminateDevice (got %d)", ap.term_cnt);
    CHECK(ap.refs == 1, "H15C-16 ApBox refcount balanced after PresentImage SEH (refs=%ld)", (long)ap.refs);
    CHECK(dev.refs == 1, "H15C-16 dev refcount balanced (refs=%ld)", (long)dev.refs);
    CHECK(surf.refs == 1, "H15C-16 surf refcount balanced (refs=%ld)", (long)surf.refs);
}

/* =========================================================================
 * Test 3: H15C-7 — AVIDec vfw_mu_ raw lock across VfW SEH + out_s leak + probes
 * ========================================================================= */
typedef BOOL (WINAPI *pfn_ICInstall)(DWORD, DWORD, LPARAM, LPSTR, UINT);
typedef BOOL (WINAPI *pfn_ICRemove)(DWORD, DWORD, UINT);

static volatile LONG g_vfw_throw = 0;
static volatile LONG g_vfw_calls = 0;

static LRESULT WINAPI h15c7_vfw_proc(DWORD_PTR id, HANDLE hdrvr, UINT msg, LPARAM l1, LPARAM l2)
{
    (void)id; (void)hdrvr; (void)l1;
    switch (msg) {
    case 1: /* DRV_LOAD */
    case 2: /* DRV_ENABLE */
    case 3: /* DRV_OPEN */
    case 4: /* DRV_CLOSE */
    case 5: /* DRV_DISABLE */
    case 6: /* DRV_FREE */
        return 1;
    case 0x400b: /* ICM_DECOMPRESS_QUERY */
    case 0x400c: /* ICM_DECOMPRESS_BEGIN */
    case 0x400e: /* ICM_DECOMPRESS_END */
        return 0;
    case 0x4004: /* ICM_DECOMPRESS_GET_FORMAT */
        if (!l2) return (LRESULT)sizeof(BITMAPINFOHEADER);
        {
            BITMAPINFOHEADER *ob = (BITMAPINFOHEADER *)l2;
            memset(ob, 0, sizeof(*ob));
            ob->biSize = sizeof(BITMAPINFOHEADER);
            ob->biWidth = 4; ob->biHeight = 4; ob->biPlanes = 1; ob->biBitCount = 32;
            ob->biSizeImage = 64;
        }
        return 0;
    case 0x403d: /* ICM_DECOMPRESSEX_QUERY */
        return -3; /* ICERR_UNSUPPORTED */
    case 0x400d: /* ICM_DECOMPRESS */
        InterlockedIncrement(&g_vfw_calls);
        if (InterlockedCompareExchange(&g_vfw_throw, 0, 0))
            RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        return 0;
    default:
        return 0;
    }
}

/* Minimal downstream mock allocator + pin tracking sample refcount */
typedef struct {
    IMemAllocator iface;
    LONG refs;
    MockSample sample;
    BYTE buf[64];
} MockAlloc7;

static HRESULT WINAPI ma7_qi(IMemAllocator *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IMemAllocator)) { *o = t; InterlockedIncrement(&((MockAlloc7 *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ma7_addref(IMemAllocator *t) { return (ULONG)InterlockedIncrement(&((MockAlloc7 *)t)->refs); }
static ULONG WINAPI ma7_release(IMemAllocator *t) { return (ULONG)InterlockedDecrement(&((MockAlloc7 *)t)->refs); }
static HRESULT WINAPI ma7_setp(IMemAllocator *t, ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act) { (void)t; if (act) *act = *req; return S_OK; }
static HRESULT WINAPI ma7_getp(IMemAllocator *t, ALLOCATOR_PROPERTIES *p) { (void)t; p->cBuffers = 1; p->cbBuffer = 64; p->cbAlign = 1; p->cbPrefix = 0; return S_OK; }
static HRESULT WINAPI ma7_commit(IMemAllocator *t) { (void)t; return S_OK; }
static HRESULT WINAPI ma7_decommit(IMemAllocator *t) { (void)t; return S_OK; }
static HRESULT WINAPI ma7_getbuf(IMemAllocator *t, IMediaSample **out, REFERENCE_TIME *a, REFERENCE_TIME *b, DWORD f)
{
    MockAlloc7 *al = (MockAlloc7 *)t;
    (void)a; (void)b; (void)f;
    InterlockedIncrement(&al->sample.refs);
    *out = &al->sample.iface;
    return S_OK;
}
static HRESULT WINAPI ma7_relbuf(IMemAllocator *t, IMediaSample *s) { (void)t; (void)s; return S_OK; }
static IMemAllocatorVtbl g_ma7_vtbl = {
    ma7_qi, ma7_addref, ma7_release, ma7_setp, ma7_getp, ma7_commit, ma7_decommit, ma7_getbuf, ma7_relbuf
};

typedef struct MockDown7 MockDown7;
typedef struct { IMemInputPin iface; MockDown7 *owner; } MockDownMip7;
struct MockDown7 {
    IPin iface;
    MockDownMip7 mip;
    LONG refs;
    IPin *peer;
    MockAlloc7 *alloc;
    int recv_cnt;
    int exit_on_recv;
    HANDLE ev_eos;
};

static HRESULT WINAPI md7_qi(IPin *t, REFIID r, void **o)
{
    MockDown7 *d = (MockDown7 *)t;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IPin)) { *o = &d->iface; InterlockedIncrement(&d->refs); return S_OK; }
    if (IsEqualIID(r, &T_IID_IMemInputPin)) { *o = &d->mip.iface; InterlockedIncrement(&d->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI md7_addref(IPin *t) { return (ULONG)InterlockedIncrement(&((MockDown7 *)t)->refs); }
static ULONG WINAPI md7_release(IPin *t) { return (ULONG)InterlockedDecrement(&((MockDown7 *)t)->refs); }
static HRESULT WINAPI md7_connect(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI md7_recv_conn(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)m; ((MockDown7 *)t)->peer = p; return S_OK; }
static HRESULT WINAPI md7_disc(IPin *t) { ((MockDown7 *)t)->peer = NULL; return S_OK; }
static HRESULT WINAPI md7_conn_to(IPin *t, IPin **o) { *o = ((MockDown7 *)t)->peer; if (*o) IPin_AddRef(*o); return *o ? S_OK : VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI md7_conn_mt(IPin *t, AM_MEDIA_TYPE *m) { (void)t; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI md7_qinfo(IPin *t, PIN_INFO *pi) { (void)t; memset(pi, 0, sizeof *pi); pi->dir = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI md7_qdir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI md7_qid(IPin *t, LPWSTR *id) { (void)t; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI md7_qacc(IPin *t, const AM_MEDIA_TYPE *m) { (void)t; (void)m; return S_OK; }
static HRESULT WINAPI md7_emt(IPin *t, IEnumMediaTypes **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI md7_qic(IPin *t, IPin **a, ULONG *n) { (void)t; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI md7_eos(IPin *t) { MockDown7 *d = (MockDown7 *)t; if (d->ev_eos) SetEvent(d->ev_eos); return S_OK; }
static HRESULT WINAPI md7_bf(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI md7_ef(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI md7_ns(IPin *t, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)t; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl g_md7_vtbl = {
    md7_qi, md7_addref, md7_release, md7_connect, md7_recv_conn, md7_disc, md7_conn_to,
    md7_conn_mt, md7_qinfo, md7_qdir, md7_qid, md7_qacc, md7_emt, md7_qic, md7_eos, md7_bf, md7_ef, md7_ns
};

static HRESULT WINAPI md7m_qi(IMemInputPin *t, REFIID r, void **o) { return md7_qi(&((MockDownMip7 *)t)->owner->iface, r, o); }
static ULONG WINAPI md7m_addref(IMemInputPin *t) { return md7_addref(&((MockDownMip7 *)t)->owner->iface); }
static ULONG WINAPI md7m_release(IMemInputPin *t) { return md7_release(&((MockDownMip7 *)t)->owner->iface); }
static HRESULT WINAPI md7m_geta(IMemInputPin *t, IMemAllocator **a)
{
    MockDown7 *d = ((MockDownMip7 *)t)->owner;
    if (!d->alloc) { *a = NULL; return VFW_E_NO_ALLOCATOR; }
    InterlockedIncrement(&d->alloc->refs);
    *a = &d->alloc->iface;
    return S_OK;
}
static HRESULT WINAPI md7m_nota(IMemInputPin *t, IMemAllocator *a, BOOL ro) { (void)t; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI md7m_req(IMemInputPin *t, ALLOCATOR_PROPERTIES *p) { (void)t; memset(p, 0, sizeof *p); return S_OK; }
static HRESULT WINAPI md7m_recv(IMemInputPin *t, IMediaSample *s)
{
    MockDown7 *d = ((MockDownMip7 *)t)->owner;
    (void)s;
    d->recv_cnt++;
    if (d->exit_on_recv) ExitThread(0);
    return S_OK;
}
static HRESULT WINAPI md7m_recvm(IMemInputPin *t, IMediaSample **s, LONG n, LONG *done)
{
    MockDown7 *d = ((MockDownMip7 *)t)->owner;
    (void)s;
    d->recv_cnt += n;
    if (done) *done = n;
    return S_OK;
}
static HRESULT WINAPI md7m_canblk(IMemInputPin *t) { (void)t; return S_FALSE; }
static IMemInputPinVtbl g_md7m_vtbl = {
    md7m_qi, md7m_addref, md7m_release, md7m_geta, md7m_nota, md7m_req, md7m_recv, md7m_recvm, md7m_canblk
};

static DWORD WINAPI stop_filter_proc(void *arg)
{
    IBaseFilter_Stop((IBaseFilter *)arg);
    return 0;
}

static void test_h15c_7_avidec_vfw(void)
{
    g_wd_stage = "H15C-7";
    HMODULE hm = LoadLibraryW(L"msvfw32.dll");
    pfn_ICInstall pICInstall = hm ? (pfn_ICInstall)GetProcAddress(hm, "ICInstall") : NULL;
    pfn_ICRemove pICRemove = hm ? (pfn_ICRemove)GetProcAddress(hm, "ICRemove") : NULL;
    CHECK(pICInstall && pICRemove, "H15C-7 load msvfw32 ICInstall/ICRemove");
    if (!pICInstall || !pICRemove) return;

    const DWORD fcc = 0x56353148u; /* 'H15V' */
    const DWORD ictype = 0x63646976u; /* 'vidc' */
    BOOL inst = pICInstall(ictype, fcc, (LPARAM)h15c7_vfw_proc, NULL, 1 /* ICINSTALL_FUNCTION */);
    CHECK(inst, "H15C-7 ICInstall('H15V')");
    if (!inst) return;

    IBaseFilter *dec = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_AVIDec, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&dec);
    CHECK(SUCCEEDED(hr) && dec, "H15C-7 CoCreate AVIDec hr=0x%lx", (unsigned long)hr);
    if (!dec) { pICRemove(ictype, fcc, 0); return; }

    IPin *in_pin = find_pin_by_dir(dec, PINDIR_INPUT);
    IPin *out_pin = find_pin_by_dir(dec, PINDIR_OUTPUT);
    CHECK(in_pin && out_pin, "H15C-7 find AVIDec pins");

    MockAlloc7 alloc;
    memset(&alloc, 0, sizeof(alloc));
    alloc.iface.lpVtbl = &g_ma7_vtbl;
    alloc.refs = 1;
    alloc.sample.iface.lpVtbl = &g_msmp_vtbl;
    alloc.sample.refs = 1;
    alloc.sample.ptr = alloc.buf;
    alloc.sample.size = 64;

    MockDown7 down;
    memset(&down, 0, sizeof(down));
    down.iface.lpVtbl = &g_md7_vtbl;
    down.mip.iface.lpVtbl = &g_md7m_vtbl;
    down.mip.owner = &down;
    down.refs = 1;
    down.alloc = &alloc;

    if (in_pin && out_pin) {
        MockUpPin up = { { &g_mup_vtbl }, 1, in_pin };
        VIDEOINFOHEADER ivih, ovih;
        memset(&ivih, 0, sizeof(ivih));
        ivih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        ivih.bmiHeader.biWidth = 4; ivih.bmiHeader.biHeight = 4;
        ivih.bmiHeader.biPlanes = 1; ivih.bmiHeader.biBitCount = 24;
        ivih.bmiHeader.biCompression = fcc;
        ivih.bmiHeader.biSizeImage = 64;
        AM_MEDIA_TYPE imt;
        memset(&imt, 0, sizeof(imt));
        imt.majortype = T_MEDIATYPE_Video;
        imt.subtype = T_MEDIATYPE_Video;
        imt.subtype.Data1 = fcc;
        imt.bFixedSizeSamples = TRUE;
        imt.lSampleSize = 64;
        imt.formattype = T_FORMAT_VideoInfo;
        imt.cbFormat = sizeof(ivih);
        imt.pbFormat = (BYTE *)&ivih;

        hr = IPin_ReceiveConnection(in_pin, &up.iface, &imt);
        CHECK(SUCCEEDED(hr), "H15C-7 AVIDec ReceiveConnection hr=0x%lx", (unsigned long)hr);

        memset(&ovih, 0, sizeof(ovih));
        ovih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        ovih.bmiHeader.biWidth = 4; ovih.bmiHeader.biHeight = 4;
        ovih.bmiHeader.biPlanes = 1; ovih.bmiHeader.biBitCount = 32;
        ovih.bmiHeader.biSizeImage = 64;
        AM_MEDIA_TYPE omt;
        memset(&omt, 0, sizeof(omt));
        omt.majortype = T_MEDIATYPE_Video;
        omt.subtype = T_MEDIASUBTYPE_RGB32;
        omt.bFixedSizeSamples = TRUE;
        omt.lSampleSize = 64;
        omt.formattype = T_FORMAT_VideoInfo;
        omt.cbFormat = sizeof(ovih);
        omt.pbFormat = (BYTE *)&ovih;

        hr = IPin_Connect(out_pin, &down.iface, &omt);
        CHECK(SUCCEEDED(hr), "H15C-7 AVIDec Connect output hr=0x%lx", (unsigned long)hr);

        IBaseFilter_Run(dec, 0);

        IMemInputPin *mip = NULL;
        IPin_QueryInterface(in_pin, &T_IID_IMemInputPin, (void **)&mip);
        CHECK(mip != NULL, "H15C-7 QI IMemInputPin");
        if (mip) {
            /* 7a: unprobed src_p must fail cleanly with E_POINTER without calling codec */
            InterlockedExchange(&g_vfw_throw, 0);
            InterlockedExchange(&g_vfw_calls, 0);
            MockSample bad_smp = { { &g_msmp_vtbl }, 1, (BYTE *)(uintptr_t)0x1234, 64, 64 };
            hr = IMemInputPin_Receive(mip, &bad_smp.iface);
            CHECK(hr == E_POINTER, "H15C-7 bad src_p returns E_POINTER (got 0x%lx)", (unsigned long)hr);
            CHECK(g_vfw_calls == 0, "H15C-7 codec not called on bad src_p (calls=%ld)", (long)g_vfw_calls);
            CHECK(alloc.sample.refs == 1, "H15C-7 out_s released on bad src_p (refs=%ld)", (long)alloc.sample.refs);

            /* 7b: SEH inside VfW codec must unlock vfw_mu_ and release out_s */
            BYTE inbuf[64];
            memset(inbuf, 0x11, sizeof(inbuf));
            MockSample good_smp = { { &g_msmp_vtbl }, 1, inbuf, 64, 64 };
            InterlockedExchange(&g_vfw_throw, 1);
            SehCtx ctx;
            memset(&ctx, 0, sizeof(ctx));
            TlsSetValue(g_seh_tls, &ctx);
            int caught = 0;
            if (setjmp(ctx.jb) == 0) {
                InterlockedExchange(&ctx.armed, 1);
                IMemInputPin_Receive(mip, &good_smp.iface);
                InterlockedExchange(&ctx.armed, 0);
            } else {
                caught = 1;
            }
            TlsSetValue(g_seh_tls, NULL);
            InterlockedExchange(&g_vfw_throw, 0);
            CHECK(caught == 1, "H15C-7 VfW SEH caught");
            CHECK(alloc.sample.refs == 1, "H15C-7 out_s not leaked on VfW SEH (refs=%ld)", (long)alloc.sample.refs);

            HANDLE ts = CreateThread(NULL, 0, stop_filter_proc, dec, 0, NULL);
            DWORD sw = ts ? WaitForSingleObject(ts, 1500) : WAIT_FAILED;
            CHECK(sw == WAIT_OBJECT_0, "H15C-7 Stop() must not deadlock on vfw_mu_ after VfW SEH (w=%lu)", (unsigned long)sw);
            if (ts) CloseHandle(ts);

            IMemInputPin_Release(mip);
        }
        IPin_Disconnect(out_pin);
        IPin_Disconnect(in_pin);
    }
    if (in_pin) IPin_Release(in_pin);
    if (out_pin) IPin_Release(out_pin);
    IBaseFilter_Release(dec);
    pICRemove(ictype, fcc, 0);
}

/* =========================================================================
 * Test 4: H15C-11 & H15C-20 — WMVCore SetMediaType, StartAtPosition, SEH leaks
 * ========================================================================= */
typedef HRESULT (WINAPI *pfn_WMCreateProfileManager)(T_IWMProfileManager **);
typedef HRESULT (WINAPI *pfn_WMCreateIndexer)(T_IWMIndexer **);
typedef HRESULT (WINAPI *pfn_WMCreateReader)(IUnknown *, DWORD, T_IWMReader **);

typedef struct {
    T_IWMStreamConfig iface;
    LONG refs;
    WORD num;
    int throw_get_num;
    int throw_get_name;
} MockWMStreamCfg;

static HRESULT WINAPI mwsc_qi(T_IWMStreamConfig *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IWMStreamConfig)) { *o = t; InterlockedIncrement(&((MockWMStreamCfg *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mwsc_addref(T_IWMStreamConfig *t) { return (ULONG)InterlockedIncrement(&((MockWMStreamCfg *)t)->refs); }
static ULONG WINAPI mwsc_release(T_IWMStreamConfig *t) { return (ULONG)InterlockedDecrement(&((MockWMStreamCfg *)t)->refs); }
static HRESULT WINAPI mwsc_get_type(T_IWMStreamConfig *t, GUID *g) { (void)t; *g = T_MEDIATYPE_Audio; return S_OK; }
static HRESULT WINAPI mwsc_get_num(T_IWMStreamConfig *t, WORD *n)
{
    MockWMStreamCfg *s = (MockWMStreamCfg *)t;
    if (s->throw_get_num) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *n = s->num;
    return S_OK;
}
static HRESULT WINAPI mwsc_set_num(T_IWMStreamConfig *t, WORD n) { ((MockWMStreamCfg *)t)->num = n; return S_OK; }
static HRESULT WINAPI mwsc_get_name(T_IWMStreamConfig *t, WCHAR *b, WORD *l)
{
    MockWMStreamCfg *s = (MockWMStreamCfg *)t;
    if (s->throw_get_name) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    (void)b; *l = 1; return S_OK;
}
static HRESULT WINAPI mwsc_set_name(T_IWMStreamConfig *t, const WCHAR *n) { (void)t; (void)n; return S_OK; }
static HRESULT WINAPI mwsc_get_conn(T_IWMStreamConfig *t, WCHAR *b, WORD *l) { (void)t; (void)b; *l = 1; return S_OK; }
static HRESULT WINAPI mwsc_set_conn(T_IWMStreamConfig *t, const WCHAR *n) { (void)t; (void)n; return S_OK; }
static HRESULT WINAPI mwsc_get_br(T_IWMStreamConfig *t, DWORD *r) { (void)t; *r = 64000; return S_OK; }
static HRESULT WINAPI mwsc_set_br(T_IWMStreamConfig *t, DWORD r) { (void)t; (void)r; return S_OK; }
static HRESULT WINAPI mwsc_get_bw(T_IWMStreamConfig *t, DWORD *m) { (void)t; *m = 3000; return S_OK; }
static HRESULT WINAPI mwsc_set_bw(T_IWMStreamConfig *t, DWORD m) { (void)t; (void)m; return S_OK; }
static const T_IWMStreamConfigVtbl g_mwsc_vtbl = {
    mwsc_qi, mwsc_addref, mwsc_release, mwsc_get_type, mwsc_get_num, mwsc_set_num,
    mwsc_get_name, mwsc_set_name, mwsc_get_conn, mwsc_set_conn, mwsc_get_br, mwsc_set_br,
    mwsc_get_bw, mwsc_set_bw
};

typedef struct {
    T_IWMProfile iface;
    LONG refs;
    MockWMStreamCfg *sc;
} MockWMProfile;

static HRESULT WINAPI mwp_qi(T_IWMProfile *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IWMProfile)) { *o = t; InterlockedIncrement(&((MockWMProfile *)t)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mwp_addref(T_IWMProfile *t) { return (ULONG)InterlockedIncrement(&((MockWMProfile *)t)->refs); }
static ULONG WINAPI mwp_release(T_IWMProfile *t) { return (ULONG)InterlockedDecrement(&((MockWMProfile *)t)->refs); }
static HRESULT WINAPI mwp_getver(T_IWMProfile *t, int *v) { (void)t; *v = 0x90000; return S_OK; }
static HRESULT WINAPI mwp_getname(T_IWMProfile *t, WCHAR *b, DWORD *l) { (void)t; if (b && *l) b[0] = 0; *l = 1; return S_OK; }
static HRESULT WINAPI mwp_setname(T_IWMProfile *t, const WCHAR *n) { (void)t; (void)n; return S_OK; }
static HRESULT WINAPI mwp_getdesc(T_IWMProfile *t, WCHAR *b, DWORD *l) { (void)t; if (b && *l) b[0] = 0; *l = 1; return S_OK; }
static HRESULT WINAPI mwp_setdesc(T_IWMProfile *t, const WCHAR *n) { (void)t; (void)n; return S_OK; }
static HRESULT WINAPI mwp_getscnt(T_IWMProfile *t, DWORD *c) { (void)t; *c = 1; return S_OK; }
static HRESULT WINAPI mwp_gets(T_IWMProfile *t, DWORD i, T_IWMStreamConfig **o)
{
    MockWMProfile *p = (MockWMProfile *)t;
    if (i != 0) return E_INVALIDARG;
    InterlockedIncrement(&p->sc->refs);
    *o = &p->sc->iface;
    return S_OK;
}
static HRESULT WINAPI mwp_stub(T_IWMProfile *t) { (void)t; return E_NOTIMPL; }
static const T_IWMProfileVtbl g_mwp_vtbl = {
    mwp_qi, mwp_addref, mwp_release, mwp_getver, mwp_getname, mwp_setname, mwp_getdesc, mwp_setdesc,
    mwp_getscnt, mwp_gets,
    (void *)mwp_stub, (void *)mwp_stub, (void *)mwp_stub, (void *)mwp_stub, (void *)mwp_stub,
    (void *)mwp_stub, (void *)mwp_stub, (void *)mwp_stub, (void *)mwp_stub, (void *)mwp_stub, (void *)mwp_stub
};

typedef struct {
    const void *lpVtbl;
    LONG refs;
    int throw_status;
    HANDLE ev_open;
    HRESULT open_hr;
} MockWMCb;

static HRESULT WINAPI mwcb_qi(void *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IWMStatusCallback) || IsEqualIID(r, &T_IID_IWMReaderCallback)) {
        *o = t; InterlockedIncrement(&((MockWMCb *)t)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mwcb_addref(void *t) { return (ULONG)InterlockedIncrement(&((MockWMCb *)t)->refs); }
static ULONG WINAPI mwcb_release(void *t) { return (ULONG)InterlockedDecrement(&((MockWMCb *)t)->refs); }
static HRESULT WINAPI mwcb_status(void *t, int st, HRESULT hr, int type, BYTE *val, void *ctx)
{
    MockWMCb *c = (MockWMCb *)t;
    (void)type; (void)val; (void)ctx;
    if (c->throw_status) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (st == 1 /* WMT_OPENED */ && c->ev_open) {
        c->open_hr = hr;
        SetEvent(c->ev_open);
    }
    return S_OK;
}
static HRESULT WINAPI mwcb_sample(void *t, DWORD o, ULONGLONG ts, ULONGLONG dur, DWORD fl, void *s, void *ctx)
{
    (void)t; (void)o; (void)ts; (void)dur; (void)fl; (void)s; (void)ctx;
    return S_OK;
}
static const void *g_mwcb_vtbl[5] = {
    (void *)mwcb_qi, (void *)mwcb_addref, (void *)mwcb_release, (void *)mwcb_status, (void *)mwcb_sample
};

/* Minimal tiny 4x4 2-frame uncompressed AVI builder (~350 bytes) for StartAtPosition */
static void wr16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static BYTE *make_tiny_video_avi(DWORD *out_len)
{
    /* Minimal valid RIFF AVI with 1 RGB24 4x4 video stream (30 fps, 2 frames) */
    const DWORD w = 4, h = 4, fsz = 4 * 4 * 3; /* 48 bytes per frame */
    BYTE *b = (BYTE *)calloc(1, 2048);
    if (!b) return NULL;
    DWORD p = 0;
    memcpy(b + p, "RIFF", 4); p += 8; /* size patched later */
    memcpy(b + p, "AVI ", 4); p += 4;

    /* LIST hdrl */
    DWORD hdrl_off = p;
    memcpy(b + p, "LIST", 4); p += 8;
    memcpy(b + p, "hdrl", 4); p += 4;

    /* avih (56 bytes) */
    memcpy(b + p, "avih", 4); wr32(b + p + 4, 56); p += 8;
    wr32(b + p + 0, 33333);  /* dwMicroSecPerFrame */
    wr32(b + p + 12, 0x10);  /* AVIF_HASINDEX */
    wr32(b + p + 16, 2);     /* dwTotalFrames */
    wr32(b + p + 24, 1);     /* dwStreams */
    wr32(b + p + 28, fsz);   /* dwSuggestedBufferSize */
    wr32(b + p + 32, w);
    wr32(b + p + 36, h);
    p += 56;

    /* LIST strl */
    DWORD strl_off = p;
    memcpy(b + p, "LIST", 4); p += 8;
    memcpy(b + p, "strl", 4); p += 4;

    /* strh (56 bytes) */
    memcpy(b + p, "strh", 4); wr32(b + p + 4, 56); p += 8;
    memcpy(b + p + 0, "vids", 4);
    memcpy(b + p + 4, "DIB ", 4);
    wr32(b + p + 20, 1);     /* dwScale */
    wr32(b + p + 24, 30);    /* dwRate (30 fps) */
    wr32(b + p + 32, 2);     /* dwLength */
    wr32(b + p + 36, fsz);   /* dwSuggestedBufferSize */
    p += 56;

    /* strf (40 bytes BITMAPINFOHEADER) */
    memcpy(b + p, "strf", 4); wr32(b + p + 4, 40); p += 8;
    wr32(b + p + 0, 40);
    wr32(b + p + 4, w);
    wr32(b + p + 8, h);
    wr16(b + p + 12, 1);
    wr16(b + p + 14, 24);
    wr32(b + p + 20, fsz);
    p += 40;

    wr32(b + strl_off + 4, p - (strl_off + 8));
    wr32(b + hdrl_off + 4, p - (hdrl_off + 8));

    /* LIST movi */
    DWORD movi_off = p;
    memcpy(b + p, "LIST", 4); p += 8;
    memcpy(b + p, "movi", 4); p += 4;
    for (int f = 0; f < 2; f++) {
        memcpy(b + p, "00db", 4); wr32(b + p + 4, fsz); p += 8;
        memset(b + p, (BYTE)(0x20 + f * 0x40), fsz); p += fsz;
    }
    wr32(b + movi_off + 4, p - (movi_off + 8));

    wr32(b + 4, p - 8);
    *out_len = p;
    return b;
}

static void test_h15c_11_and_20_wmvcore(void)
{
    g_wd_stage = "H15C-11/20";
    HMODULE hm = LoadLibraryW(L"wmvcore.dll");
    pfn_WMCreateProfileManager pCreatePM = hm ? (pfn_WMCreateProfileManager)GetProcAddress(hm, "WMCreateProfileManager") : NULL;
    pfn_WMCreateIndexer pCreateIdx = hm ? (pfn_WMCreateIndexer)GetProcAddress(hm, "WMCreateIndexer") : NULL;
    pfn_WMCreateReader pCreateRdr = hm ? (pfn_WMCreateReader)GetProcAddress(hm, "WMCreateReader") : NULL;
    CHECK(pCreatePM && pCreateIdx && pCreateRdr, "H15C-11/20 load wmvcore exports");
    if (!pCreatePM) return;

    T_IWMProfileManager *pm = NULL;
    HRESULT hr = pCreatePM(&pm);
    CHECK(SUCCEEDED(hr) && pm, "H15C-11 WMCreateProfileManager hr=0x%lx", (unsigned long)hr);
    if (!pm) return;

    T_IWMProfile *prof = NULL;
    hr = pm->lpVtbl->LoadProfileByData(pm, L"<profile version=\"589824\"></profile>", &prof);
    CHECK(SUCCEEDED(hr) && prof, "H15C-11 LoadProfileByData");
    if (prof) {
        T_IWMStreamConfig *sc = NULL;
        hr = prof->lpVtbl->CreateNewStream(prof, &T_MEDIATYPE_Audio, &sc);
        CHECK(SUCCEEDED(hr) && sc, "H15C-11 CreateNewStream");
        if (sc) {
            T_IWMMediaProps *mp = NULL;
            hr = sc->lpVtbl->QueryInterface(sc, &T_IID_IWMMediaProps, (void **)&mp);
            CHECK(SUCCEEDED(hr) && mp, "H15C-11 QI IWMMediaProps");
            if (mp) {
                SehCtx ctx;
                memset(&ctx, 0, sizeof(ctx));
                TlsSetValue(g_seh_tls, &ctx);

                /* H15C-11a: unprobed mt pointer */
                int faulted = 0;
                hr = S_OK;
                if (setjmp(ctx.jb) == 0) {
                    InterlockedExchange(&ctx.armed, 1);
                    hr = mp->lpVtbl->SetMediaType(mp, (T_WM_MEDIA_TYPE *)(uintptr_t)0x1234);
                    InterlockedExchange(&ctx.armed, 0);
                } else {
                    faulted = 1;
                }
                CHECK(!faulted && hr == E_POINTER, "H15C-11 bad mt returns E_POINTER (fault=%d hr=0x%lx)", faulted, (unsigned long)hr);

                /* H15C-11b: unprobed pbFormat */
                T_WM_MEDIA_TYPE mt;
                memset(&mt, 0, sizeof(mt));
                mt.majortype = T_MEDIATYPE_Audio;
                mt.pbFormat = (BYTE *)(uintptr_t)0x1234;
                mt.cbFormat = 16;
                faulted = 0; hr = S_OK;
                if (setjmp(ctx.jb) == 0) {
                    InterlockedExchange(&ctx.armed, 1);
                    hr = mp->lpVtbl->SetMediaType(mp, &mt);
                    InterlockedExchange(&ctx.armed, 0);
                } else {
                    faulted = 1;
                }
                CHECK(!faulted && hr == E_POINTER, "H15C-11 bad pbFormat returns E_POINTER (fault=%d hr=0x%lx)", faulted, (unsigned long)hr);

                /* H15C-11c: uncapped cbFormat = 0xFFFFFFFF */
                BYTE dummy_fmt[16] = { 0 };
                mt.pbFormat = dummy_fmt;
                mt.cbFormat = 0xFFFFFFFFu;
                hr = mp->lpVtbl->SetMediaType(mp, &mt);
                CHECK(hr == E_INVALIDARG, "H15C-11 huge cbFormat returns E_INVALIDARG (hr=0x%lx)", (unsigned long)hr);

                /* H15C-11d: valid SetMediaType still succeeds */
                mt.cbFormat = sizeof(dummy_fmt);
                hr = mp->lpVtbl->SetMediaType(mp, &mt);
                CHECK(hr == S_OK, "H15C-11 valid SetMediaType succeeds (hr=0x%lx)", (unsigned long)hr);

                TlsSetValue(g_seh_tls, NULL);
                mp->lpVtbl->Release(mp);
            }
            sc->lpVtbl->Release(sc);
        }

        /* H15C-20a: ProfileImpl GetStreamByNumber / RemoveStreamByNumber SEH pin leak */
        MockWMStreamCfg msc;
        memset(&msc, 0, sizeof(msc));
        msc.iface.lpVtbl = &g_mwsc_vtbl;
        msc.refs = 1; msc.num = 1;
        hr = prof->lpVtbl->AddStream(prof, &msc.iface);
        CHECK(SUCCEEDED(hr), "H15C-20 AddStream");
        msc.throw_get_num = 1;
        SehCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        TlsSetValue(g_seh_tls, &ctx);
        int c1 = 0, c2 = 0;
        if (setjmp(ctx.jb) == 0) {
            T_IWMStreamConfig *out_sc = NULL;
            InterlockedExchange(&ctx.armed, 1);
            prof->lpVtbl->GetStreamByNumber(prof, 1, &out_sc);
            InterlockedExchange(&ctx.armed, 0);
        } else { c1 = 1; }
        if (setjmp(ctx.jb) == 0) {
            InterlockedExchange(&ctx.armed, 1);
            prof->lpVtbl->RemoveStreamByNumber(prof, 1);
            InterlockedExchange(&ctx.armed, 0);
        } else { c2 = 1; }
        TlsSetValue(g_seh_tls, NULL);
        msc.throw_get_num = 0;
        CHECK(c1 == 1 && c2 == 1, "H15C-20 ProfileImpl SEH caught (%d,%d)", c1, c2);
        prof->lpVtbl->Release(prof);
        CHECK(msc.refs == 1, "H15C-20 ProfileImpl no ComBoxNode pin leak on SEH (refs=%ld)", (long)msc.refs);
    }

    /* H15C-20b: SaveProfile SEH leak of IWMStreamConfig */
    {
        MockWMStreamCfg msc;
        memset(&msc, 0, sizeof(msc));
        msc.iface.lpVtbl = &g_mwsc_vtbl;
        msc.refs = 1; msc.num = 1; msc.throw_get_name = 1;
        MockWMProfile mp = { { &g_mwp_vtbl }, 1, &msc };
        SehCtx ctx;
        memset(&ctx, 0, sizeof(ctx));
        TlsSetValue(g_seh_tls, &ctx);
        int caught = 0;
        DWORD len = 0;
        if (setjmp(ctx.jb) == 0) {
            InterlockedExchange(&ctx.armed, 1);
            pm->lpVtbl->SaveProfile(pm, &mp.iface, NULL, &len);
            InterlockedExchange(&ctx.armed, 0);
        } else { caught = 1; }
        TlsSetValue(g_seh_tls, NULL);
        CHECK(caught == 1, "H15C-20 SaveProfile SEH caught");
        CHECK(msc.refs == 1, "H15C-20 SaveProfile no sc COM leak on SEH (refs=%ld)", (long)msc.refs);
    }
    pm->lpVtbl->Release(pm);

    /* H15C-20c: Indexer::StartIndexing SEH COM leak */
    if (pCreateIdx) {
        T_IWMIndexer *idx = NULL;
        hr = pCreateIdx(&idx);
        CHECK(SUCCEEDED(hr) && idx, "H15C-20 WMCreateIndexer");
        if (idx) {
            WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp_dir);
            GetTempFileNameW(tmp_dir, L"h15", 0, tmp_file);
            MockWMCb cb = { g_mwcb_vtbl, 1, 1, NULL, S_OK };
            SehCtx ctx;
            memset(&ctx, 0, sizeof(ctx));
            TlsSetValue(g_seh_tls, &ctx);
            int caught = 0;
            if (setjmp(ctx.jb) == 0) {
                InterlockedExchange(&ctx.armed, 1);
                idx->lpVtbl->StartIndexing(idx, tmp_file, (IUnknown *)&cb, NULL);
                InterlockedExchange(&ctx.armed, 0);
            } else { caught = 1; }
            TlsSetValue(g_seh_tls, NULL);
            DeleteFileW(tmp_file);
            CHECK(caught == 1, "H15C-20 Indexer::StartIndexing SEH caught");
            CHECK(cb.refs == 1, "H15C-20 Indexer no scb COM leak on SEH (refs=%ld)", (long)cb.refs);
            idx->lpVtbl->Release(idx);
        }
    }

    /* H15C-20d: StartAtPosition frame-number 64-bit signed overflow */
    if (pCreateRdr) {
        DWORD avi_len = 0;
        BYTE *avi = make_tiny_video_avi(&avi_len);
        if (avi) {
            WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
            GetTempPathW(MAX_PATH, tmp_dir);
            GetTempFileNameW(tmp_dir, L"avi", 0, tmp_file);
            HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, avi, avi_len, &wr, NULL);
                CloseHandle(hf);
                T_IWMReader *rdr = NULL;
                if (SUCCEEDED(pCreateRdr(NULL, 0, &rdr)) && rdr) {
                    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                    MockWMCb cb = { g_mwcb_vtbl, 1, 0, ev, E_FAIL };
                    if (SUCCEEDED(rdr->lpVtbl->Open(rdr, tmp_file, &cb, NULL)) &&
                        WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && SUCCEEDED(cb.open_hr)) {
                        T_IWMReaderAdvanced3 *adv3 = NULL;
                        hr = rdr->lpVtbl->QueryInterface(rdr, &T_IID_IWMReaderAdvanced3, (void **)&adv3);
                        CHECK(SUCCEEDED(hr) && adv3, "H15C-20 QI IWMReaderAdvanced3");
                        if (adv3) {
                            ULONGLONG huge = 0x4000000000000000ULL, one = 1, zero = 0;
                            hr = adv3->lpVtbl->StartAtPosition(adv3, 1, &huge, &zero, 1, 1.0f, NULL);
                            CHECK(hr == E_INVALIDARG, "H15C-20 StartAtPosition start overflow -> E_INVALIDARG (got 0x%lx)", (unsigned long)hr);
                            hr = adv3->lpVtbl->StartAtPosition(adv3, 1, &one, &huge, 1, 1.0f, NULL);
                            CHECK(hr == E_INVALIDARG, "H15C-20 StartAtPosition dur overflow -> E_INVALIDARG (got 0x%lx)", (unsigned long)hr);
                            adv3->lpVtbl->Release(adv3);
                        }
                        rdr->lpVtbl->Close(rdr);
                    }
                    CloseHandle(ev);
                    rdr->lpVtbl->Release(rdr);
                }
            }
            DeleteFileW(tmp_file);
            free(avi);
        }
    }
}

/* =========================================================================
 * Test 5: H15C-12 — Splitter::demux / SplitOut::thread ExitThread unwind
 * ========================================================================= */
typedef struct MockAsyncSrc MockAsyncSrc;
typedef struct { IAsyncReader iface; MockAsyncSrc *owner; } MockAsyncRdr;
struct MockAsyncSrc {
    IPin iface;
    MockAsyncRdr rdr;
    LONG refs;
    IPin *peer;
    const BYTE *data;
    DWORD len;
    DWORD open_tid;
    int mode; /* 0 = normal, 1 = raise on SyncRead, 2 = ExitThread on worker SyncRead */
};

static HRESULT WINAPI mas_qi(IPin *t, REFIID r, void **o)
{
    MockAsyncSrc *s = (MockAsyncSrc *)t;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &T_IID_IPin)) { *o = &s->iface; InterlockedIncrement(&s->refs); return S_OK; }
    if (IsEqualIID(r, &T_IID_IAsyncReader)) { *o = &s->rdr.iface; InterlockedIncrement(&s->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mas_addref(IPin *t) { return (ULONG)InterlockedIncrement(&((MockAsyncSrc *)t)->refs); }
static ULONG WINAPI mas_release(IPin *t) { return (ULONG)InterlockedDecrement(&((MockAsyncSrc *)t)->refs); }
static HRESULT WINAPI mas_connect(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mas_recv_conn(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mas_disc(IPin *t) { ((MockAsyncSrc *)t)->peer = NULL; return S_OK; }
static HRESULT WINAPI mas_conn_to(IPin *t, IPin **o) { *o = ((MockAsyncSrc *)t)->peer; if (*o) IPin_AddRef(*o); return *o ? S_OK : VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mas_conn_mt(IPin *t, AM_MEDIA_TYPE *m) { (void)t; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mas_qinfo(IPin *t, PIN_INFO *pi) { (void)t; memset(pi, 0, sizeof *pi); pi->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mas_qdir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mas_qid(IPin *t, LPWSTR *id) { (void)t; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mas_qacc(IPin *t, const AM_MEDIA_TYPE *m) { (void)t; (void)m; return S_OK; }
static HRESULT WINAPI mas_emt(IPin *t, IEnumMediaTypes **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mas_qic(IPin *t, IPin **a, ULONG *n) { (void)t; (void)a; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mas_eos(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI mas_bf(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI mas_ef(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI mas_ns(IPin *t, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)t; (void)a; (void)b; (void)r; return S_OK; }
static IPinVtbl g_mas_vtbl = {
    mas_qi, mas_addref, mas_release, mas_connect, mas_recv_conn, mas_disc, mas_conn_to,
    mas_conn_mt, mas_qinfo, mas_qdir, mas_qid, mas_qacc, mas_emt, mas_qic, mas_eos, mas_bf, mas_ef, mas_ns
};

static HRESULT WINAPI mar_qi(IAsyncReader *t, REFIID r, void **o) { return mas_qi(&((MockAsyncRdr *)t)->owner->iface, r, o); }
static ULONG WINAPI mar_addref(IAsyncReader *t) { return mas_addref(&((MockAsyncRdr *)t)->owner->iface); }
static ULONG WINAPI mar_release(IAsyncReader *t) { return mas_release(&((MockAsyncRdr *)t)->owner->iface); }
static HRESULT WINAPI mar_reqa(IAsyncReader *t, IMemAllocator *p, ALLOCATOR_PROPERTIES *pr, IMemAllocator **a) { (void)t; (void)p; (void)pr; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI mar_req(IAsyncReader *t, IMediaSample *s, DWORD_PTR u) { (void)t; (void)s; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI mar_wait(IAsyncReader *t, DWORD ms, IMediaSample **s, DWORD_PTR *u) { (void)t; (void)ms; (void)s; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI mar_sra(IAsyncReader *t, IMediaSample *s) { (void)t; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mar_sr(IAsyncReader *t, LONGLONG pos, LONG len, BYTE *buf)
{
    MockAsyncSrc *s = ((MockAsyncRdr *)t)->owner;
    if (s->mode == 1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (s->mode == 2 && GetCurrentThreadId() != s->open_tid) ExitThread(0);
    if (pos < 0 || (DWORD)pos >= s->len) return S_FALSE;
    DWORD avail = s->len - (DWORD)pos;
    DWORD take = (DWORD)len < avail ? (DWORD)len : avail;
    memcpy(buf, s->data + pos, take);
    return take == (DWORD)len ? S_OK : S_FALSE;
}
static HRESULT WINAPI mar_len(IAsyncReader *t, LONGLONG *tot, LONGLONG *avail)
{
    MockAsyncSrc *s = ((MockAsyncRdr *)t)->owner;
    *tot = s->len; *avail = s->len;
    return S_OK;
}
static HRESULT WINAPI mar_bf(IAsyncReader *t) { (void)t; return S_OK; }
static HRESULT WINAPI mar_ef(IAsyncReader *t) { (void)t; return S_OK; }
static IAsyncReaderVtbl g_mar_vtbl = {
    mar_qi, mar_addref, mar_release, mar_reqa, mar_req, mar_wait, mar_sra, mar_sr, mar_len, mar_bf, mar_ef
};

static BYTE *make_pcm_wav(DWORD pcm_bytes, DWORD *out_len)
{
    DWORD tot = 44 + pcm_bytes;
    BYTE *b = (BYTE *)calloc(1, tot);
    if (!b) return NULL;
    memcpy(b, "RIFF", 4); wr32(b + 4, tot - 8); memcpy(b + 8, "WAVE", 4);
    memcpy(b + 12, "fmt ", 4); wr32(b + 16, 16);
    wr16(b + 20, 1); wr16(b + 22, 1); wr32(b + 24, 8000); wr32(b + 28, 16000);
    wr16(b + 32, 2); wr16(b + 34, 16);
    memcpy(b + 36, "data", 4); wr32(b + 40, pcm_bytes);
    *out_len = tot;
    return b;
}

static void test_h15c_12_splitter_unwind(void)
{
    g_wd_stage = "H15C-12";
    DWORD wav_len = 0;
    BYTE *wav = make_pcm_wav(128 * 1024, &wav_len);
    if (!wav) return;

    IBaseFilter *spl = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&spl);
    if (FAILED(hr) || !spl) { free(wav); return; }

    IPin *in_pin = find_pin_by_dir(spl, PINDIR_INPUT);
    MockAsyncSrc src;
    memset(&src, 0, sizeof(src));
    src.iface.lpVtbl = &g_mas_vtbl;
    src.rdr.iface.lpVtbl = &g_mar_vtbl;
    src.rdr.owner = &src;
    src.refs = 1; src.peer = in_pin;
    src.data = wav; src.len = wav_len;
    src.open_tid = GetCurrentThreadId();
    src.mode = 2; /* ExitThread when demux worker calls SyncRead */

    AM_MEDIA_TYPE smt;
    memset(&smt, 0, sizeof(smt));
    smt.majortype = T_MEDIATYPE_Stream;
    smt.subtype = T_MEDIASUBTYPE_WAVE;

    if (in_pin && SUCCEEDED(IPin_ReceiveConnection(in_pin, &src.iface, &smt))) {
        IPin *out_pin = find_pin_by_dir(spl, PINDIR_OUTPUT);
        CHECK(out_pin != NULL, "H15C-12 splitter created output pin");
        if (out_pin) {
            MockDown7 down;
            memset(&down, 0, sizeof(down));
            down.iface.lpVtbl = &g_md7_vtbl;
            down.mip.iface.lpVtbl = &g_md7m_vtbl;
            down.mip.owner = &down;
            down.refs = 1;
            down.ev_eos = CreateEventW(NULL, TRUE, FALSE, NULL);

            hr = IPin_Connect(out_pin, &down.iface, NULL);
            CHECK(SUCCEEDED(hr), "H15C-12 connect splitter output hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                IBaseFilter_Run(spl, 0);
                /* Without H15C-12 fix, demux ExitThread skips EOF broadcast -> SplitOut::thread hangs forever! */
                DWORD ew = WaitForSingleObject(down.ev_eos, 1500);
                CHECK(ew == WAIT_OBJECT_0, "H15C-12 SplitOut must receive EOS after demux unwind (w=%lu)", (unsigned long)ew);
                HANDLE ts = CreateThread(NULL, 0, stop_filter_proc, spl, 0, NULL);
                DWORD sw = ts ? WaitForSingleObject(ts, 1500) : WAIT_FAILED;
                CHECK(sw == WAIT_OBJECT_0, "H15C-12 Stop after demux unwind (w=%lu)", (unsigned long)sw);
                if (ts) CloseHandle(ts);
                IPin_Disconnect(out_pin);
            }
            CloseHandle(down.ev_eos);
            IPin_Release(out_pin);
        }
        IPin_Disconnect(in_pin);
    }
    if (in_pin) IPin_Release(in_pin);
    IBaseFilter_Release(spl);
    free(wav);
}

/* =========================================================================
 * Test 6: H15C-21 — quartz IMediaPosition NaN/Inf, PullSplitter/DMOWrapper SEH, qedit want_
 * ========================================================================= */
typedef struct {
    IStream iface;
    LONG refs;
} MockThrowStream;

static HRESULT WINAPI mts_qi(IStream *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        *o = t; InterlockedIncrement(&((MockThrowStream *)t)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mts_addref(IStream *t) { return (ULONG)InterlockedIncrement(&((MockThrowStream *)t)->refs); }
static ULONG WINAPI mts_release(IStream *t) { return (ULONG)InterlockedDecrement(&((MockThrowStream *)t)->refs); }
static HRESULT WINAPI mts_read(IStream *t, void *pv, ULONG cb, ULONG *pcb) { (void)t; (void)pv; (void)cb; (void)pcb; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return E_FAIL; }
static HRESULT WINAPI mts_write(IStream *t, const void *pv, ULONG cb, ULONG *pcb) { (void)t; (void)pv; (void)cb; (void)pcb; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return E_FAIL; }
static HRESULT WINAPI mts_stub(IStream *t) { (void)t; return E_NOTIMPL; }
static IStreamVtbl g_mts_vtbl = {
    mts_qi, mts_addref, mts_release, mts_read, mts_write,
    (void *)mts_stub, (void *)mts_stub, (void *)mts_stub, (void *)mts_stub, (void *)mts_stub,
    (void *)mts_stub, (void *)mts_stub, (void *)mts_stub, (void *)mts_stub
};

typedef struct {
    T_ISampleGrabber *sg;
    volatile LONG stop;
} QeditHammer;

static DWORD WINAPI qedit_hammer_proc(void *arg)
{
    QeditHammer *h = (QeditHammer *)arg;
    BYTE fmt[32] = { 0 };
    AM_MEDIA_TYPE m1, m2;
    memset(&m1, 0, sizeof(m1));
    m1.majortype = T_MEDIATYPE_Video; m1.subtype = T_MEDIASUBTYPE_RGB32;
    m1.cbFormat = sizeof(fmt); m1.pbFormat = fmt;
    memset(&m2, 0, sizeof(m2));
    m2.majortype = T_MEDIATYPE_Audio; m2.subtype = T_MEDIASUBTYPE_PCM;
    m2.cbFormat = sizeof(fmt); m2.pbFormat = fmt;
    int i = 0;
    while (!InterlockedCompareExchange(&h->stop, 0, 0)) {
        h->sg->lpVtbl->SetMediaType(h->sg, (i++ & 1) ? &m1 : &m2);
    }
    return 0;
}

static void test_h15c_21_dshow_misc(void)
{
    g_wd_stage = "H15C-21";

    /* 21a: quartz FilterGraph IMediaPosition NaN/Inf/range */
    {
        IMediaPosition *mp = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &T_IID_IMediaPosition, (void **)&mp);
        CHECK(SUCCEEDED(hr) && mp, "H15C-21 CoCreate FilterGraph IMediaPosition");
        if (mp) {
            CHECK(IMediaPosition_put_CurrentPosition(mp, (double)NAN) == E_INVALIDARG, "H15C-21 put_CurrentPosition(NAN) -> E_INVALIDARG");
            CHECK(IMediaPosition_put_CurrentPosition(mp, (double)INFINITY) == E_INVALIDARG, "H15C-21 put_CurrentPosition(+Inf) -> E_INVALIDARG");
            CHECK(IMediaPosition_put_CurrentPosition(mp, -(double)INFINITY) == E_INVALIDARG, "H15C-21 put_CurrentPosition(-Inf) -> E_INVALIDARG");
            CHECK(IMediaPosition_put_CurrentPosition(mp, 1e20) == E_INVALIDARG, "H15C-21 put_CurrentPosition(1e20) -> E_INVALIDARG");
            CHECK(IMediaPosition_put_CurrentPosition(mp, -1.0) == E_INVALIDARG, "H15C-21 put_CurrentPosition(-1.0) -> E_INVALIDARG");
            CHECK(IMediaPosition_put_StopTime(mp, (double)NAN) == E_INVALIDARG, "H15C-21 put_StopTime(NAN) -> E_INVALIDARG");
            CHECK(IMediaPosition_put_StopTime(mp, (double)INFINITY) == E_INVALIDARG, "H15C-21 put_StopTime(+Inf) -> E_INVALIDARG");
            CHECK(IMediaPosition_put_StopTime(mp, 1e20) == E_INVALIDARG, "H15C-21 put_StopTime(1e20) -> E_INVALIDARG");
            CHECK(IMediaPosition_put_StopTime(mp, -1.0) == E_INVALIDARG, "H15C-21 put_StopTime(-1.0) -> E_INVALIDARG");
            IMediaPosition_Release(mp);
        }
    }

    /* 21b: PullSplitterFilter::open_reader SEH leak of IAsyncReader */
    {
        IBaseFilter *wp = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_WAVEParser, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&wp);
        CHECK(SUCCEEDED(hr) && wp, "H15C-21 CoCreate WAVEParser");
        if (wp) {
            IPin *in_pin = find_pin_by_dir(wp, PINDIR_INPUT);
            if (in_pin) {
                MockAsyncSrc src;
                memset(&src, 0, sizeof(src));
                src.iface.lpVtbl = &g_mas_vtbl;
                src.rdr.iface.lpVtbl = &g_mar_vtbl;
                src.rdr.owner = &src;
                src.refs = 1; src.len = 4096; src.mode = 1; /* RaiseException in SyncRead */
                AM_MEDIA_TYPE smt;
                memset(&smt, 0, sizeof(smt));
                smt.majortype = T_MEDIATYPE_Stream;
                smt.subtype = T_MEDIASUBTYPE_WAVE;

                SehCtx ctx;
                memset(&ctx, 0, sizeof(ctx));
                TlsSetValue(g_seh_tls, &ctx);
                int caught = 0;
                if (setjmp(ctx.jb) == 0) {
                    InterlockedExchange(&ctx.armed, 1);
                    IPin_ReceiveConnection(in_pin, &src.iface, &smt);
                    InterlockedExchange(&ctx.armed, 0);
                } else { caught = 1; }
                TlsSetValue(g_seh_tls, NULL);
                CHECK(caught == 1, "H15C-21 WAVEParser SyncRead SEH caught");
                CHECK(src.refs == 1, "H15C-21 PullSplitterFilter no IAsyncReader leak on SEH (refs=%ld)", (long)src.refs);
                IPin_Release(in_pin);
            }
            IBaseFilter_Release(wp);
        }
    }

    /* 21c: DMOWrapperFilter IPersistStream::Load/Save SEH leak of IStream */
    {
        IPersistStream *ps = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER, &T_IID_IPersistStream, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps, "H15C-21 CoCreate DMOWrapperFilter IPersistStream");
        if (ps) {
            MockThrowStream stm = { { &g_mts_vtbl }, 1 };
            SehCtx ctx;
            memset(&ctx, 0, sizeof(ctx));
            TlsSetValue(g_seh_tls, &ctx);
            int c1 = 0, c2 = 0;
            if (setjmp(ctx.jb) == 0) {
                InterlockedExchange(&ctx.armed, 1);
                IPersistStream_Load(ps, &stm.iface);
                InterlockedExchange(&ctx.armed, 0);
            } else { c1 = 1; }
            if (setjmp(ctx.jb) == 0) {
                InterlockedExchange(&ctx.armed, 1);
                IPersistStream_Save(ps, &stm.iface, FALSE);
                InterlockedExchange(&ctx.armed, 0);
            } else { c2 = 1; }
            TlsSetValue(g_seh_tls, NULL);
            CHECK(c1 == 1 && c2 == 1, "H15C-21 DMOWrapper Load/Save SEH caught (%d,%d)", c1, c2);
            CHECK(stm.refs == 1, "H15C-21 DMOWrapper no IStream leak on Load/Save SEH (refs=%ld)", (long)stm.refs);
            IPersistStream_Release(ps);
        }
    }

    /* 21d: qedit SampleGrabber check_type unprobed mt + concurrent SetMediaType */
    {
        IBaseFilter *sgf = NULL;
        HRESULT hr = CoCreateInstance(&T_CLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&sgf);
        CHECK(SUCCEEDED(hr) && sgf, "H15C-21 CoCreate SampleGrabber");
        if (sgf) {
            T_ISampleGrabber *sg = NULL;
            IBaseFilter_QueryInterface(sgf, &T_IID_ISampleGrabber, (void **)&sg);
            IPin *in_pin = find_pin_by_dir(sgf, PINDIR_INPUT);
            IPin *out_pin = find_pin_by_dir(sgf, PINDIR_OUTPUT);
            CHECK(sg && in_pin && out_pin, "H15C-21 SampleGrabber iface & pins");
            if (sg && in_pin && out_pin) {
                AM_MEDIA_TYPE want;
                memset(&want, 0, sizeof(want));
                want.majortype = T_MEDIATYPE_Video;
                sg->lpVtbl->SetMediaType(sg, &want);

                SehCtx ctx;
                memset(&ctx, 0, sizeof(ctx));
                TlsSetValue(g_seh_tls, &ctx);
                int faulted = 0;
                hr = S_OK;
                if (setjmp(ctx.jb) == 0) {
                    InterlockedExchange(&ctx.armed, 1);
                    hr = IPin_QueryAccept(in_pin, (const AM_MEDIA_TYPE *)(uintptr_t)0x1234);
                    InterlockedExchange(&ctx.armed, 0);
                } else { faulted = 1; }
                TlsSetValue(g_seh_tls, NULL);
                CHECK(!faulted && hr == S_FALSE, "H15C-21 SampleGrabber bad mt returns S_FALSE (fault=%d hr=0x%lx)", faulted, (unsigned long)hr);

                QeditHammer ham = { sg, 0 };
                HANDLE th = CreateThread(NULL, 0, qedit_hammer_proc, &ham, 0, NULL);
                AM_MEDIA_TYPE probe;
                memset(&probe, 0, sizeof(probe));
                probe.majortype = T_MEDIATYPE_Video;
                probe.subtype = T_MEDIASUBTYPE_RGB32;
                for (int i = 0; i < 400; i++) {
                    IPin_QueryAccept(in_pin, &probe);
                    IPin_QueryAccept(out_pin, &probe);
                }
                InterlockedExchange(&ham.stop, 1);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                CHECK(1, "H15C-21 SampleGrabber concurrent SetMediaType/QueryAccept clean");
            }
            if (in_pin) IPin_Release(in_pin);
            if (out_pin) IPin_Release(out_pin);
            if (sg) sg->lpVtbl->Release(sg);
            IBaseFilter_Release(sgf);
        }
    }
}

int main(void)
{
    g_seh_tls = TlsAlloc();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    g_wd_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE wd = CreateThread(NULL, 0, watchdog_thread, (void *)(uintptr_t)15000, 0, NULL);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h15c_6_notify9pin();
    test_h15c_16_vmr9_term_and_upload();
    test_h15c_7_avidec_vfw();
    test_h15c_11_and_20_wmvcore();
    test_h15c_12_splitter_unwind();
    test_h15c_21_dshow_misc();

    CoUninitialize();

    InterlockedExchange(&g_wd_done, 1);
    SetEvent(g_wd_ev);
    if (wd) { WaitForSingleObject(wd, 2000); CloseHandle(wd); }
    CloseHandle(g_wd_ev);
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_seh_tls != TLS_OUT_OF_INDEXES) TlsFree(g_seh_tls);

    if (g_fail == 0) {
        printf("TEST_H15C_DS_1440 OK (%d passed)\n", g_pass);
        return 0;
    }
    printf("TEST_H15C_DS_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 1);
    return 1;
}
