/*
 * Hunt-14 Priority #4A DirectShow Regression Tests (h14g-dshow-rest):
 *   - H14G-18: Dirty-*out COM pointers after FAILED(hr) (Reconnect, PushThroughData,
 *              disconnect_all, SeekingPassThru, Grabber::receive)
 *   - H14G-19: Graph filters_ iterator invalidation on re-entrant SetSyncSource
 *   - H14G-21: OutputPin missing ~OutputPin() leaking input_/alloc_ on destroy
 *   - H14G-24: GenericOutPin::check_type unprobed memcmp(mt->pbFormat) & REGFILTER2
 *   - H14G-25: VideoRenderer::copy_rows src_w stride & dst_pitch OOB write
 *   - H14G-26: VMR9 AllocateSurfaceHelper uncapped *n, unprobed s[], SEH leak
 *   - H14G-28: AMStreamPin::ReceiveConnection half-connected state leak on QueryAccept fail
 *   - H14G-40: BasicVideoImpl::SetSourcePosition signed 32-bit l+w overflow
 *   - H14G-41: EvrDisplay::GetCurrentImage unprobed output pointers
 *   - H14G-43: MediaStreamFilterImpl::GetCurrentStreamTime ignoring GetTime failure
 *   - H14G-45: SEH unwind leaks (CopyCaptureFile handles, AudioRenderer Save slot 4,
 *              DeviceMonikerImpl::IsEqual refcount)
 *   - H14G-51: AMStreamEnumPins::Skip off-by-one (< vs <=)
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

/* Process-wide deadlock watchdog */
static volatile LONG g_wd_done = 0;
static const char * volatile g_wd_stage = "init";
static HANDLE g_wd_ev = NULL;

static DWORD WINAPI watchdog_thread(void *arg)
{
    DWORD ms = (DWORD)(uintptr_t)arg;
    if (WaitForSingleObject(g_wd_ev, ms) == WAIT_TIMEOUT && !InterlockedCompareExchange(&g_wd_done, 0, 0)) {
        printf("FAIL: deadlock watchdog expired (%lu ms) at stage '%s'\n", (unsigned long)ms, g_wd_stage);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 2);
    }
    return 0;
}

static HANDLE start_watchdog(DWORD ms)
{
    g_wd_done = 0;
    g_wd_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    return CreateThread(NULL, 0, watchdog_thread, (void *)(uintptr_t)ms, 0, NULL);
}

static void stop_watchdog(HANDLE th)
{
    InterlockedExchange(&g_wd_done, 1);
    if (g_wd_ev) SetEvent(g_wd_ev);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    if (g_wd_ev) { CloseHandle(g_wd_ev); g_wd_ev = NULL; }
}

/* VEH + setjmp helper for intentional SEH unwind tests */
#define TEST_SEH_CODE 0xE0001440u
static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static volatile DWORD g_seh_caught = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_seh_armed, 0, 0) &&
        ep && ep->ExceptionRecord &&
        (ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE ||
         ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION)) {
        g_seh_caught = ep->ExceptionRecord->ExceptionCode;
        InterlockedExchange(&g_seh_armed, 0);
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- GUIDs ---- */
static const GUID CLSID_AMMultiMediaStream_t   = { 0x49c47ce5, 0x9ba4, 0x11d0, { 0x82,0x12,0x00,0xc0,0x4f,0xc3,0x2c,0x45 } };
static const GUID IID_IAMMultiMediaStream_t    = { 0xbebe595c, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID IID_IMediaStreamFilter_t     = { 0xbebe595e, 0x9a6f, 0x11d0, { 0x8f,0xde,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID MSPID_PrimaryVideo_t         = { 0xa35ff56a, 0x9fda, 0x11d0, { 0x8f,0xdf,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID IID_IGraphConfig_t           = { 0x03a1eb8e, 0x32bf, 0x4245, { 0x85,0x02,0x11,0x4d,0x08,0xa9,0xcb,0x88 } };
static const GUID CLSID_SampleGrabber_t        = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f,0x0b,0x00,0x60,0x08,0x03,0x9e,0x37 } };
static const GUID IID_ISampleGrabber_t         = { 0x6b652fff, 0x11fe, 0x4fce, { 0x92,0xad,0x02,0x66,0xb5,0xd7,0xc7,0x8f } };
static const GUID CLSID_SeekingPassThru_t      = { 0x060af76c, 0x68dd, 0x11d0, { 0x8f,0xc1,0x00,0xc0,0x4f,0xd9,0x18,0x9d } };
static const GUID IID_ISeekingPassThru_t       = { 0x36b73883, 0xc2c8, 0x11cf, { 0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60 } };
static const GUID CLSID_SmartTee_t             = { 0xcc58e280, 0x8aa1, 0x11d1, { 0xb3,0xf1,0x00,0xaa,0x00,0x37,0x61,0xc5 } };
static const GUID CLSID_VideoMixingRenderer9_t = { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2,0x76,0xc8,0x28,0x33,0x0e,0x92,0x6a } };
static const GUID IID_IVMRFilterConfig9_t      = { 0x5a804648, 0x4f66, 0x4867, { 0x9c,0x43,0x4f,0x5c,0x82,0x2c,0xf1,0xb8 } };
static const GUID IID_IVMRSurfaceAllocatorNotify9_t = { 0xdca3f5df, 0xbb3a, 0x4d03, { 0xbd,0x81,0x84,0x61,0x4b,0xfb,0xfa,0x0c } };
static const GUID IID_IVMRSurfaceAllocator9_t  = { 0x8d5148ea, 0x3f5d, 0x46cf, { 0x9d,0xf1,0xd1,0xb8,0x96,0xee,0xdb,0x1f } };
static const GUID IID_IVMRImagePresenter9_t    = { 0x69188c61, 0x12a3, 0x40f0, { 0x8f,0xfc,0x34,0x2e,0x7b,0x43,0x3f,0xd7 } };
static const GUID CLSID_EnhancedVideoRenderer_t = { 0xfa10746c, 0x9b63, 0x4b6c, { 0xbc,0x49,0xfc,0x30,0x0e,0xa5,0xf2,0x56 } };
static const GUID IID_IMFGetService_t          = { 0xfa993888, 0x4383, 0x415a, { 0xa9,0x30,0xdd,0x47,0x2a,0x8c,0xf6,0xf7 } };
static const GUID MR_VIDEO_RENDER_SERVICE_t    = { 0x1092a86c, 0xab1a, 0x459a, { 0xa3,0x36,0x83,0x1f,0xbc,0x4d,0x11,0xff } };
static const GUID IID_IMFVideoDisplayControl_t = { 0xa490b1e4, 0xab84, 0x4d31, { 0xa1,0xb2,0x18,0x1e,0x03,0xb1,0x07,0x7a } };
static const GUID CLSID_CaptureGraphBuilder2_t = { 0xbf87b6e1, 0x8c27, 0x11d0, { 0xb3,0xf0,0x00,0xaa,0x00,0x37,0x61,0xc5 } };
static const GUID IID_ICaptureGraphBuilder2_t  = { 0x93e5a4e0, 0x2d50, 0x11d2, { 0xab,0xfa,0x00,0xa0,0xc9,0xc6,0xe3,0x8d } };
static const GUID CLSID_DSoundRender_t         = { 0x79376820, 0x07d0, 0x11cf, { 0xa2,0x4d,0x00,0x20,0xaf,0xd7,0x97,0x67 } };
static const GUID CLSID_VideoRenderer_t        = { 0x70e102b0, 0x5556, 0x11ce, { 0x97,0xc0,0x00,0xaa,0x00,0x55,0x59,0x5a } };
static const GUID CLSID_SystemDeviceEnum_t     = { 0x62be5d10, 0x60eb, 0x11d0, { 0xbd,0x3b,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID CLSID_AudioRendererCategory_t = { 0xe0f158e1, 0xcb04, 0x11d0, { 0xbd,0x4e,0x00,0xa0,0xc9,0x11,0xce,0x86 } };
static const GUID IID_IPersistPropertyBag_t    = { 0x37d84f60, 0x42cb, 0x11ce, { 0x81,0x35,0x00,0xaa,0x00,0x4b,0xb8,0x51 } };
static const GUID CLSID_WindowsMediaPlayer_t   = { 0x6bf52a52, 0x394a, 0x11d3, { 0xb1,0x53,0x00,0xc0,0x4f,0x79,0xfa,0xa6 } };

/* Minimal manual interface definitions for interfaces not in mingw dshow.h */
typedef struct T_IAMMultiMediaStream T_IAMMultiMediaStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IAMMultiMediaStream *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IAMMultiMediaStream *);
    ULONG (WINAPI *Release)(T_IAMMultiMediaStream *);
    HRESULT (WINAPI *GetInformation)(T_IAMMultiMediaStream *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetMediaStream)(T_IAMMultiMediaStream *, REFCLSID, void **);
    HRESULT (WINAPI *EnumMediaStreams)(T_IAMMultiMediaStream *, LONG, void **);
    HRESULT (WINAPI *GetState)(T_IAMMultiMediaStream *, DWORD *);
    HRESULT (WINAPI *SetState)(T_IAMMultiMediaStream *, DWORD);
    HRESULT (WINAPI *GetTime)(T_IAMMultiMediaStream *, LONGLONG *);
    HRESULT (WINAPI *GetDuration)(T_IAMMultiMediaStream *, LONGLONG *);
    HRESULT (WINAPI *Seek)(T_IAMMultiMediaStream *, LONGLONG);
    HRESULT (WINAPI *GetEndOfStreamEventHandle)(T_IAMMultiMediaStream *, HANDLE *);
    HRESULT (WINAPI *Initialize)(T_IAMMultiMediaStream *, DWORD, DWORD, IGraphBuilder *);
    HRESULT (WINAPI *GetFilterGraph)(T_IAMMultiMediaStream *, IGraphBuilder **);
    HRESULT (WINAPI *GetFilter)(T_IAMMultiMediaStream *, void **);
    HRESULT (WINAPI *AddMediaStream)(T_IAMMultiMediaStream *, IUnknown *, const GUID *, DWORD, void **);
} T_IAMMultiMediaStreamVtbl;
struct T_IAMMultiMediaStream { const T_IAMMultiMediaStreamVtbl *lpVtbl; };

typedef struct T_IMediaStreamFilter T_IMediaStreamFilter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMediaStreamFilter *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMediaStreamFilter *);
    ULONG (WINAPI *Release)(T_IMediaStreamFilter *);
    HRESULT (WINAPI *GetClassID)(T_IMediaStreamFilter *, CLSID *);
    HRESULT (WINAPI *Stop)(T_IMediaStreamFilter *);
    HRESULT (WINAPI *Pause)(T_IMediaStreamFilter *);
    HRESULT (WINAPI *Run)(T_IMediaStreamFilter *, REFERENCE_TIME);
    HRESULT (WINAPI *GetState)(T_IMediaStreamFilter *, DWORD, FILTER_STATE *);
    HRESULT (WINAPI *SetSyncSource)(T_IMediaStreamFilter *, IReferenceClock *);
    HRESULT (WINAPI *GetSyncSource)(T_IMediaStreamFilter *, IReferenceClock **);
    HRESULT (WINAPI *EnumPins)(T_IMediaStreamFilter *, IEnumPins **);
    HRESULT (WINAPI *FindPin)(T_IMediaStreamFilter *, LPCWSTR, IPin **);
    HRESULT (WINAPI *QueryFilterInfo)(T_IMediaStreamFilter *, FILTER_INFO *);
    HRESULT (WINAPI *JoinFilterGraph)(T_IMediaStreamFilter *, IFilterGraph *, LPCWSTR);
    HRESULT (WINAPI *QueryVendorInfo)(T_IMediaStreamFilter *, LPWSTR *);
    HRESULT (WINAPI *AddMediaStream)(T_IMediaStreamFilter *, void *);
    HRESULT (WINAPI *GetMediaStream)(T_IMediaStreamFilter *, REFCLSID, void **);
    HRESULT (WINAPI *EnumMediaStreams)(T_IMediaStreamFilter *, LONG, void **);
    HRESULT (WINAPI *SupportSeeking)(T_IMediaStreamFilter *, BOOL);
    HRESULT (WINAPI *ReferenceTimeToStreamTime)(T_IMediaStreamFilter *, REFERENCE_TIME *);
    HRESULT (WINAPI *GetCurrentStreamTime)(T_IMediaStreamFilter *, REFERENCE_TIME *);
    HRESULT (WINAPI *WaitUntil)(T_IMediaStreamFilter *, REFERENCE_TIME);
} T_IMediaStreamFilterVtbl;
struct T_IMediaStreamFilter { const T_IMediaStreamFilterVtbl *lpVtbl; };

typedef struct T_IGraphConfig T_IGraphConfig;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IGraphConfig *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IGraphConfig *);
    ULONG (WINAPI *Release)(T_IGraphConfig *);
    HRESULT (WINAPI *Reconnect)(T_IGraphConfig *, IPin *, IPin *, const AM_MEDIA_TYPE *, IBaseFilter *, HANDLE, DWORD);
    HRESULT (WINAPI *Reconfigure)(T_IGraphConfig *, void *, void *, DWORD, HANDLE);
    HRESULT (WINAPI *AddFilterToCache)(T_IGraphConfig *, IBaseFilter *);
    HRESULT (WINAPI *EnumCacheFilter)(T_IGraphConfig *, void **);
    HRESULT (WINAPI *RemoveFilterFromCache)(T_IGraphConfig *, IBaseFilter *);
    HRESULT (WINAPI *GetStartTime)(T_IGraphConfig *, REFERENCE_TIME *);
    HRESULT (WINAPI *PushThroughData)(T_IGraphConfig *, IPin *, void *, HANDLE);
    HRESULT (WINAPI *SetFilterFlags)(T_IGraphConfig *, IBaseFilter *, DWORD);
    HRESULT (WINAPI *GetFilterFlags)(T_IGraphConfig *, IBaseFilter *, DWORD *);
    HRESULT (WINAPI *RemoveFilterEx)(T_IGraphConfig *, IBaseFilter *, DWORD);
} T_IGraphConfigVtbl;
struct T_IGraphConfig { const T_IGraphConfigVtbl *lpVtbl; };

typedef struct T_ISampleGrabber T_ISampleGrabber;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISampleGrabber *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_ISampleGrabber *);
    ULONG (WINAPI *Release)(T_ISampleGrabber *);
    HRESULT (WINAPI *SetOneShot)(T_ISampleGrabber *, BOOL);
    HRESULT (WINAPI *SetMediaType)(T_ISampleGrabber *, const AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetConnectedMediaType)(T_ISampleGrabber *, AM_MEDIA_TYPE *);
    HRESULT (WINAPI *SetBufferSamples)(T_ISampleGrabber *, BOOL);
    HRESULT (WINAPI *GetCurrentBuffer)(T_ISampleGrabber *, LONG *, LONG *);
    HRESULT (WINAPI *GetCurrentSample)(T_ISampleGrabber *, IMediaSample **);
    HRESULT (WINAPI *SetCallback)(T_ISampleGrabber *, void *, LONG);
} T_ISampleGrabberVtbl;
struct T_ISampleGrabber { const T_ISampleGrabberVtbl *lpVtbl; };

typedef struct T_ISeekingPassThru T_ISeekingPassThru;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISeekingPassThru *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_ISeekingPassThru *);
    ULONG (WINAPI *Release)(T_ISeekingPassThru *);
    HRESULT (WINAPI *Init)(T_ISeekingPassThru *, BOOL, IPin *);
} T_ISeekingPassThruVtbl;
struct T_ISeekingPassThru { const T_ISeekingPassThruVtbl *lpVtbl; };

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
    SIZE szAspectRatio;
    RECT rcSrc, rcDst;
    DWORD dwInterlaceFlags;
    SIZE szNativeSize;
} T_VMR9PresInfo;

typedef struct T_IVMRFilterConfig9 T_IVMRFilterConfig9;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IVMRFilterConfig9 *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IVMRFilterConfig9 *);
    ULONG (WINAPI *Release)(T_IVMRFilterConfig9 *);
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
    ULONG (WINAPI *AddRef)(T_IVMRSurfaceAllocatorNotify9 *);
    ULONG (WINAPI *Release)(T_IVMRSurfaceAllocatorNotify9 *);
    HRESULT (WINAPI *AdviseSurfaceAllocator)(T_IVMRSurfaceAllocatorNotify9 *, DWORD_PTR, void *);
    HRESULT (WINAPI *SetD3DDevice)(T_IVMRSurfaceAllocatorNotify9 *, void *, HMONITOR);
    HRESULT (WINAPI *ChangeD3DDevice)(T_IVMRSurfaceAllocatorNotify9 *, void *, HMONITOR);
    HRESULT (WINAPI *AllocateSurfaceHelper)(T_IVMRSurfaceAllocatorNotify9 *, T_VMR9AllocInfo *, DWORD *, void **);
    HRESULT (WINAPI *NotifyEvent)(T_IVMRSurfaceAllocatorNotify9 *, LONG, LONG_PTR, LONG_PTR);
} T_IVMRSurfaceAllocatorNotify9Vtbl;
struct T_IVMRSurfaceAllocatorNotify9 { const T_IVMRSurfaceAllocatorNotify9Vtbl *lpVtbl; };

typedef struct T_IMFGetService T_IMFGetService;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFGetService *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFGetService *);
    ULONG (WINAPI *Release)(T_IMFGetService *);
    HRESULT (WINAPI *GetService)(T_IMFGetService *, REFGUID, REFIID, void **);
} T_IMFGetServiceVtbl;
struct T_IMFGetService { const T_IMFGetServiceVtbl *lpVtbl; };

typedef struct T_IMFVideoDisplayControl T_IMFVideoDisplayControl;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMFVideoDisplayControl *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IMFVideoDisplayControl *);
    ULONG (WINAPI *Release)(T_IMFVideoDisplayControl *);
    HRESULT (WINAPI *GetNativeVideoSize)(T_IMFVideoDisplayControl *, SIZE *, SIZE *);
    HRESULT (WINAPI *GetIdealVideoSize)(T_IMFVideoDisplayControl *, SIZE *, SIZE *);
    HRESULT (WINAPI *SetVideoPosition)(T_IMFVideoDisplayControl *, const void *, const RECT *);
    HRESULT (WINAPI *GetVideoPosition)(T_IMFVideoDisplayControl *, void *, RECT *);
    HRESULT (WINAPI *SetAspectRatioMode)(T_IMFVideoDisplayControl *, DWORD);
    HRESULT (WINAPI *GetAspectRatioMode)(T_IMFVideoDisplayControl *, DWORD *);
    HRESULT (WINAPI *SetVideoWindow)(T_IMFVideoDisplayControl *, HWND);
    HRESULT (WINAPI *GetVideoWindow)(T_IMFVideoDisplayControl *, HWND *);
    HRESULT (WINAPI *RepaintVideo)(T_IMFVideoDisplayControl *);
    HRESULT (WINAPI *GetCurrentImage)(T_IMFVideoDisplayControl *, BITMAPINFOHEADER *, BYTE **, DWORD *, LONGLONG *);
} T_IMFVideoDisplayControlVtbl;
struct T_IMFVideoDisplayControl { const T_IMFVideoDisplayControlVtbl *lpVtbl; };

typedef struct T_IPersistPropertyBag T_IPersistPropertyBag;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IPersistPropertyBag *, REFIID, void **);
    ULONG (WINAPI *AddRef)(T_IPersistPropertyBag *);
    ULONG (WINAPI *Release)(T_IPersistPropertyBag *);
    HRESULT (WINAPI *GetClassID)(T_IPersistPropertyBag *, CLSID *);
    HRESULT (WINAPI *InitNew)(T_IPersistPropertyBag *);
    HRESULT (WINAPI *Load)(T_IPersistPropertyBag *, void *, void *);
    HRESULT (WINAPI *Save)(T_IPersistPropertyBag *, void *, BOOL, BOOL);
} T_IPersistPropertyBagVtbl;
struct T_IPersistPropertyBag { const T_IPersistPropertyBagVtbl *lpVtbl; };

/* =========================================================================
 * Helper: Dirty-out canary COM object
 * ========================================================================= */
static volatile LONG g_dirty_releases = 0;

static HRESULT WINAPI canary_qi(IUnknown *t, REFIID r, void **o) { (void)t; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI canary_addref(IUnknown *t) { (void)t; return 2; }
static ULONG WINAPI canary_release(IUnknown *t) { (void)t; InterlockedIncrement(&g_dirty_releases); return 1; }
static const IUnknownVtbl g_canary_vtbl = { canary_qi, canary_addref, canary_release };
static IUnknown g_canary_obj = { (IUnknownVtbl *)&g_canary_vtbl };

/* =========================================================================
 * 1. H14G-51 & H14G-43 & H14G-28: AMStreamEnumPins::Skip, GetCurrentStreamTime,
 *    and AMStreamPin::ReceiveConnection rollback
 * ========================================================================= */
typedef struct {
    const IReferenceClockVtbl *lpVtbl;
    LONG refs;
} FailClock;

static HRESULT WINAPI fclk_qi(IReferenceClock *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IReferenceClock)) {
        *o = t; ((FailClock *)t)->refs++; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fclk_addref(IReferenceClock *t) { return (ULONG)InterlockedIncrement(&((FailClock *)t)->refs); }
static ULONG WINAPI fclk_release(IReferenceClock *t) { return (ULONG)InterlockedDecrement(&((FailClock *)t)->refs); }
static HRESULT WINAPI fclk_get_time(IReferenceClock *t, REFERENCE_TIME *rt) { (void)t; (void)rt; return E_FAIL; }
static HRESULT WINAPI fclk_adv_t(IReferenceClock *t, REFERENCE_TIME a, REFERENCE_TIME b, HEVENT e, DWORD_PTR *c) { (void)t; (void)a; (void)b; (void)e; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fclk_adv_p(IReferenceClock *t, REFERENCE_TIME a, REFERENCE_TIME b, HSEMAPHORE s, DWORD_PTR *c) { (void)t; (void)a; (void)b; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fclk_unadv(IReferenceClock *t, DWORD_PTR c) { (void)t; (void)c; return S_OK; }
static const IReferenceClockVtbl g_fail_clock_vtbl = {
    fclk_qi, fclk_addref, fclk_release, fclk_get_time, fclk_adv_t, fclk_adv_p, fclk_unadv
};

typedef struct {
    const IPinVtbl *lpVtbl;
    LONG refs;
    HRESULT qa_hr;
} MockUpPin;

static HRESULT WINAPI mup_qi(IPin *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin)) { *o = t; ((MockUpPin *)t)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mup_addref(IPin *t) { return (ULONG)InterlockedIncrement(&((MockUpPin *)t)->refs); }
static ULONG WINAPI mup_release(IPin *t) { return (ULONG)InterlockedDecrement(&((MockUpPin *)t)->refs); }
static HRESULT WINAPI mup_connect(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mup_recv_conn(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI mup_disc(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI mup_conn_to(IPin *t, IPin **p) { (void)t; *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mup_conn_mt(IPin *t, AM_MEDIA_TYPE *m) { (void)t; memset(m, 0, sizeof *m); return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI mup_info(IPin *t, PIN_INFO *i) { (void)t; memset(i, 0, sizeof *i); i->dir = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mup_dir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI mup_id(IPin *t, LPWSTR *id) { (void)t; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mup_qa(IPin *t, const AM_MEDIA_TYPE *m) { (void)m; return ((MockUpPin *)t)->qa_hr; }
static HRESULT WINAPI mup_enum_mt(IPin *t, IEnumMediaTypes **e) { (void)t; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI mup_int_conn(IPin *t, IPin **p, ULONG *n) { (void)t; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI mup_ev(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI mup_seg(IPin *t, REFERENCE_TIME a, REFERENCE_TIME b, double r) { (void)t; (void)a; (void)b; (void)r; return S_OK; }
static const IPinVtbl g_mup_vtbl = {
    mup_qi, mup_addref, mup_release, mup_connect, mup_recv_conn, mup_disc,
    mup_conn_to, mup_conn_mt, mup_info, mup_dir, mup_id, mup_qa,
    mup_enum_mt, mup_int_conn, mup_ev, mup_ev, mup_ev, mup_seg
};

static void test_amstream_fixes(void)
{
    g_wd_stage = "amstream";
    T_IAMMultiMediaStream *mm = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AMMultiMediaStream_t, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IAMMultiMediaStream_t, (void **)&mm);
    CHECK(SUCCEEDED(hr) && mm, "Create AMMultiMediaStream hr=0x%lx", (unsigned long)hr);
    if (!mm) return;
    hr = mm->lpVtbl->Initialize(mm, 0 /* STREAMTYPE_READ */, 0, NULL);
    CHECK(SUCCEEDED(hr), "AMMultiMediaStream::Initialize hr=0x%lx", (unsigned long)hr);
    IUnknown *ms = NULL;
    hr = mm->lpVtbl->AddMediaStream(mm, NULL, &MSPID_PrimaryVideo_t, 0, (void **)&ms);
    CHECK(SUCCEEDED(hr) && ms, "AddMediaStream PrimaryVideo hr=0x%lx", (unsigned long)hr);

    T_IMediaStreamFilter *flt = NULL;
    hr = mm->lpVtbl->GetFilter(mm, (void **)&flt);
    CHECK(SUCCEEDED(hr) && flt, "GetFilter hr=0x%lx", (unsigned long)hr);
    if (flt) {
        /* H14G-51: AMStreamEnumPins::Skip(rem) and Skip(0) at end */
        IEnumPins *ep = NULL;
        hr = flt->lpVtbl->EnumPins(flt, &ep);
        CHECK(SUCCEEDED(hr) && ep, "AMStream EnumPins hr=0x%lx", (unsigned long)hr);
        if (ep) {
            /* Win11 26100 (windows-26100-i386.tsv:21 amstream:amstream ok 4470): Skip(0) before end -> S_OK,
             * Skip(rem) reaching end -> S_FALSE, Skip(0) at end -> S_FALSE, Skip(1) past end -> S_FALSE */
            hr = IEnumPins_Skip(ep, 0);
            CHECK(hr == S_OK, "AMStreamEnumPins::Skip(0) before end = 0x%lx (expected S_OK)", (unsigned long)hr);
            hr = IEnumPins_Skip(ep, 1); /* 1 pin total -> Skip(1) reaches end: Win11 returns S_FALSE */
            CHECK(hr == S_FALSE, "AMStreamEnumPins::Skip(rem) = 0x%lx (expected S_FALSE)", (unsigned long)hr);
            hr = IEnumPins_Skip(ep, 0); /* Skip(0) on exhausted enum: Win11 returns S_FALSE */
            CHECK(hr == S_FALSE, "AMStreamEnumPins::Skip(0) at end = 0x%lx (expected S_FALSE)", (unsigned long)hr);
            hr = IEnumPins_Skip(ep, 1); /* Skip(1) past end: MUST return S_FALSE */
            CHECK(hr == S_FALSE, "AMStreamEnumPins::Skip(1) past end = 0x%lx (expected S_FALSE)", (unsigned long)hr);
            IEnumPins_Release(ep);
        }

        /* H14G-43: GetCurrentStreamTime must propagate clock GetTime failure */
        FailClock fclk = { &g_fail_clock_vtbl, 1 };
        hr = flt->lpVtbl->SetSyncSource(flt, (IReferenceClock *)&fclk);
        CHECK(SUCCEEDED(hr), "SetSyncSource FailClock hr=0x%lx", (unsigned long)hr);
        hr = flt->lpVtbl->Run(flt, 10000);
        CHECK(SUCCEEDED(hr), "MediaStreamFilter::Run hr=0x%lx", (unsigned long)hr);
        REFERENCE_TIME cur = 0x12345678LL;
        hr = flt->lpVtbl->GetCurrentStreamTime(flt, &cur);
        CHECK(hr == E_FAIL, "H14G-43 GetCurrentStreamTime with failing clock = 0x%lx (expected E_FAIL)", (unsigned long)hr);
        flt->lpVtbl->Stop(flt);
        flt->lpVtbl->SetSyncSource(flt, NULL);
        flt->lpVtbl->Release(flt);
    }

    /* H14G-28: AMStreamPin::ReceiveConnection rollback when QueryAccept != S_OK */
    if (ms) {
        IPin *pin = NULL;
        hr = IUnknown_QueryInterface(ms, &IID_IPin, (void **)&pin);
        CHECK(SUCCEEDED(hr) && pin, "MediaStream QI IPin hr=0x%lx", (unsigned long)hr);
        if (pin) {
            VIDEOINFOHEADER vih;
            memset(&vih, 0, sizeof vih);
            vih.bmiHeader.biSize = sizeof vih.bmiHeader;
            vih.bmiHeader.biWidth = 16;
            vih.bmiHeader.biHeight = 16; /* positive = bottom-up */
            vih.bmiHeader.biPlanes = 1;
            vih.bmiHeader.biBitCount = 32;
            vih.bmiHeader.biSizeImage = 16 * 16 * 4;
            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof mt);
            mt.majortype = MEDIATYPE_Video;
            mt.subtype = MEDIASUBTYPE_RGB32;
            mt.bFixedSizeSamples = TRUE;
            mt.lSampleSize = 16 * 16 * 4;
            mt.formattype = FORMAT_VideoInfo;
            mt.cbFormat = sizeof vih;
            mt.pbFormat = (BYTE *)&vih;

            MockUpPin up = { &g_mup_vtbl, 1, S_FALSE };
            hr = IPin_ReceiveConnection(pin, (IPin *)&up, &mt);
            CHECK(hr == VFW_E_TYPE_NOT_ACCEPTED, "H14G-28 ReceiveConnection bottom-up QueryAccept=S_FALSE -> 0x%lx", (unsigned long)hr);
            CHECK(up.refs == 1, "H14G-28 rejected ReceiveConnection must not leak conn refcount (refs=%ld)", (long)up.refs);
            IPin *peer = (IPin *)0x1;
            hr = IPin_ConnectedTo(pin, &peer);
            CHECK(hr == VFW_E_NOT_CONNECTED && peer == NULL, "H14G-28 pin must not remain connected after failed ReceiveConnection (hr=0x%lx)", (unsigned long)hr);
            if (peer && peer != (IPin *)0x1) IPin_Release(peer);

            /* Subsequent ReceiveConnection with QueryAccept == S_OK must succeed (not VFW_E_ALREADY_CONNECTED) */
            up.qa_hr = S_OK;
            hr = IPin_ReceiveConnection(pin, (IPin *)&up, &mt);
            CHECK(hr == S_OK, "H14G-28 subsequent ReceiveConnection after rollback -> 0x%lx", (unsigned long)hr);
            IPin_Disconnect(pin);
            IPin_Release(pin);
        }
        IUnknown_Release(ms);
    }
    mm->lpVtbl->Release(mm);
}

/* =========================================================================
 * 2. H14G-18: Dirty *out COM pointers after FAILED(hr)
 * ========================================================================= */
typedef struct {
    const IPinVtbl *lpVtbl;
    LONG refs;
    int mode; /* 0=ConnectedTo fails with dirty canary, 1=ConnectedTo succeeds returning peer */
    IPin *peer;
} DirtyPin;

static HRESULT WINAPI dpin_qi(IPin *t, REFIID r, void **o)
{
    DirtyPin *dp = (DirtyPin *)t;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin)) { *o = t; dp->refs++; return S_OK; }
    /* Return dirty canary on failed QI (for SeekingPassThru test) */
    *o = &g_canary_obj;
    return E_NOINTERFACE;
}
static ULONG WINAPI dpin_addref(IPin *t) { return (ULONG)InterlockedIncrement(&((DirtyPin *)t)->refs); }
static ULONG WINAPI dpin_release(IPin *t) { return (ULONG)InterlockedDecrement(&((DirtyPin *)t)->refs); }
static HRESULT WINAPI dpin_conn_to(IPin *t, IPin **p)
{
    DirtyPin *dp = (DirtyPin *)t;
    if (dp->mode == 1 && dp->peer) {
        IPin_AddRef(dp->peer);
        *p = dp->peer;
        return S_OK;
    }
    *p = (IPin *)&g_canary_obj;
    return VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI dpin_dir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_OUTPUT; return S_OK; }
static const IPinVtbl g_dpin_vtbl = {
    dpin_qi, dpin_addref, dpin_release, mup_connect, mup_recv_conn, mup_disc,
    dpin_conn_to, mup_conn_mt, mup_info, dpin_dir, mup_id, mup_qa,
    mup_enum_mt, mup_int_conn, mup_ev, mup_ev, mup_ev, mup_seg
};

/* Minimal single-pin IEnumPins + IBaseFilter for RemoveFilter / disconnect_all */
typedef struct {
    const IEnumPinsVtbl *lpVtbl;
    LONG refs;
    IPin *pin;
    int pos;
} OneEnumPins;
static HRESULT WINAPI oep_qi(IEnumPins *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumPins)) { *o = t; ((OneEnumPins *)t)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI oep_addref(IEnumPins *t) { return (ULONG)InterlockedIncrement(&((OneEnumPins *)t)->refs); }
static ULONG WINAPI oep_release(IEnumPins *t)
{
    ULONG r = (ULONG)InterlockedDecrement(&((OneEnumPins *)t)->refs);
    if (!r) free(t);
    return r;
}
static HRESULT WINAPI oep_next(IEnumPins *t, ULONG n, IPin **out, ULONG *got)
{
    OneEnumPins *e = (OneEnumPins *)t;
    if (got) *got = 0;
    if (n == 0) return S_OK;
    if (e->pos == 0 && e->pin) {
        IPin_AddRef(e->pin);
        out[0] = e->pin;
        e->pos = 1;
        if (got) *got = 1;
        return n == 1 ? S_OK : S_FALSE;
    }
    return S_FALSE;
}
static HRESULT WINAPI oep_skip(IEnumPins *t, ULONG n) { ((OneEnumPins *)t)->pos += (int)n; return S_FALSE; }
static HRESULT WINAPI oep_reset(IEnumPins *t) { ((OneEnumPins *)t)->pos = 0; return S_OK; }
static HRESULT WINAPI oep_clone(IEnumPins *t, IEnumPins **o) { (void)t; *o = NULL; return E_NOTIMPL; }
static const IEnumPinsVtbl g_oep_vtbl = { oep_qi, oep_addref, oep_release, oep_next, oep_skip, oep_reset, oep_clone };

typedef struct {
    const IBaseFilterVtbl *lpVtbl;
    LONG refs;
    IPin *pin;
    IFilterGraph *reenter_graph;
    int reenter_done;
    int clock_calls;
    IFilterGraph *probe_graph_on_zero;
    int release_off_lock_ok;
} MockFilter;

static DWORD WINAPI graph_find_worker(void *arg)
{
    IFilterGraph *g = (IFilterGraph *)arg;
    IBaseFilter *tmp = NULL;
    IFilterGraph_FindFilterByName(g, L"NoSuchFilter_H14G", &tmp);
    if (tmp) IBaseFilter_Release(tmp);
    return 0;
}

static HRESULT WINAPI mflt_qi(IBaseFilter *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPersist) ||
        IsEqualIID(r, &IID_IMediaFilter) || IsEqualIID(r, &IID_IBaseFilter)) {
        *o = t; ((MockFilter *)t)->refs++; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mflt_addref(IBaseFilter *t) { return (ULONG)InterlockedIncrement(&((MockFilter *)t)->refs); }
static ULONG WINAPI mflt_release(IBaseFilter *t)
{
    MockFilter *f = (MockFilter *)t;
    LONG r = InterlockedDecrement(&f->refs);
    if (r == 0 && f->probe_graph_on_zero) {
        /* If Graph::lock_ were still held during FilterBox::unpin, FindFilterByName on worker would deadlock */
        HANDLE th = CreateThread(NULL, 0, graph_find_worker, f->probe_graph_on_zero, 0, NULL);
        if (th) {
            if (WaitForSingleObject(th, 2000) == WAIT_OBJECT_0) f->release_off_lock_ok = 1;
            CloseHandle(th);
        }
    }
    return (ULONG)r;
}
static HRESULT WINAPI mflt_clsid(IBaseFilter *t, CLSID *c) { (void)t; memset(c, 0, sizeof *c); return S_OK; }
static HRESULT WINAPI mflt_stop(IBaseFilter *t) { (void)t; return S_OK; }
static HRESULT WINAPI mflt_pause(IBaseFilter *t) { (void)t; return S_OK; }
static HRESULT WINAPI mflt_run(IBaseFilter *t, REFERENCE_TIME s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI mflt_state(IBaseFilter *t, DWORD ms, FILTER_STATE *s) { (void)t; (void)ms; *s = State_Stopped; return S_OK; }
static HRESULT WINAPI mflt_set_clk(IBaseFilter *t, IReferenceClock *c);
static HRESULT WINAPI mflt_get_clk(IBaseFilter *t, IReferenceClock **c) { (void)t; *c = NULL; return S_OK; }
static HRESULT WINAPI mflt_enum_pins(IBaseFilter *t, IEnumPins **o)
{
    MockFilter *f = (MockFilter *)t;
    OneEnumPins *e = (OneEnumPins *)calloc(1, sizeof *e);
    e->lpVtbl = &g_oep_vtbl; e->refs = 1; e->pin = f->pin;
    *o = (IEnumPins *)e;
    return S_OK;
}
static HRESULT WINAPI mflt_find_pin(IBaseFilter *t, LPCWSTR id, IPin **p) { (void)t; (void)id; *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI mflt_info(IBaseFilter *t, FILTER_INFO *i) { (void)t; memset(i, 0, sizeof *i); return S_OK; }
static HRESULT WINAPI mflt_join(IBaseFilter *t, IFilterGraph *g, LPCWSTR n) { (void)t; (void)g; (void)n; return S_OK; }
static HRESULT WINAPI mflt_vendor(IBaseFilter *t, LPWSTR *v) { (void)t; *v = NULL; return E_NOTIMPL; }
static const IBaseFilterVtbl g_mflt_vtbl = {
    mflt_qi, mflt_addref, mflt_release, mflt_clsid, mflt_stop, mflt_pause, mflt_run,
    mflt_state, mflt_set_clk, mflt_get_clk, mflt_enum_pins, mflt_find_pin, mflt_info,
    mflt_join, mflt_vendor
};

static MockFilter g_extra_flts[20];
static HRESULT WINAPI mflt_set_clk(IBaseFilter *t, IReferenceClock *c)
{
    MockFilter *f = (MockFilter *)t;
    (void)c;
    f->clock_calls++;
    if (f->reenter_graph && !f->reenter_done) {
        f->reenter_done = 1;
        /* Mutate Graph::filters_ enough to force vector reallocation */
        for (int i = 0; i < 20; i++) {
            g_extra_flts[i].lpVtbl = &g_mflt_vtbl;
            g_extra_flts[i].refs = 1;
            IFilterGraph_AddFilter(f->reenter_graph, (IBaseFilter *)&g_extra_flts[i], NULL);
        }
        IFilterGraph_RemoveFilter(f->reenter_graph, t);
    }
    return S_OK;
}

/* Bad IMediaSample whose GetPointer returns E_FAIL with dirty (BYTE*)0x1000 */
typedef struct {
    const IMediaSampleVtbl *lpVtbl;
    LONG refs;
    HRESULT get_ptr_hr;
    LONG actual_len;
} DirtySample;
static HRESULT WINAPI dsmp_qi(IMediaSample *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMediaSample)) { *o = t; ((DirtySample *)t)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dsmp_addref(IMediaSample *t) { return (ULONG)InterlockedIncrement(&((DirtySample *)t)->refs); }
static ULONG WINAPI dsmp_release(IMediaSample *t) { return (ULONG)InterlockedDecrement(&((DirtySample *)t)->refs); }
static HRESULT WINAPI dsmp_get_ptr(IMediaSample *t, BYTE **p) { *p = (BYTE *)(uintptr_t)0x1000; return ((DirtySample *)t)->get_ptr_hr; }
static LONG WINAPI dsmp_get_size(IMediaSample *t) { return ((DirtySample *)t)->actual_len; }
static HRESULT WINAPI dsmp_get_time(IMediaSample *t, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)t; *a = 0; *b = 1000; return S_OK; }
static HRESULT WINAPI dsmp_set_time(IMediaSample *t, REFERENCE_TIME *a, REFERENCE_TIME *b) { (void)t; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI dsmp_is_sync(IMediaSample *t) { (void)t; return S_OK; }
static HRESULT WINAPI dsmp_set_sync(IMediaSample *t, BOOL v) { (void)t; (void)v; return S_OK; }
static HRESULT WINAPI dsmp_is_pre(IMediaSample *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI dsmp_set_pre(IMediaSample *t, BOOL v) { (void)t; (void)v; return S_OK; }
static LONG WINAPI dsmp_get_act(IMediaSample *t) { return ((DirtySample *)t)->actual_len; }
static HRESULT WINAPI dsmp_set_act(IMediaSample *t, LONG n) { (void)t; (void)n; return S_OK; }
static HRESULT WINAPI dsmp_get_mt(IMediaSample *t, AM_MEDIA_TYPE **m) { (void)t; *m = NULL; return S_FALSE; }
static HRESULT WINAPI dsmp_set_mt(IMediaSample *t, AM_MEDIA_TYPE *m) { (void)t; (void)m; return S_OK; }
static HRESULT WINAPI dsmp_is_disc(IMediaSample *t) { (void)t; return S_FALSE; }
static HRESULT WINAPI dsmp_set_disc(IMediaSample *t, BOOL v) { (void)t; (void)v; return S_OK; }
static HRESULT WINAPI dsmp_get_mtt(IMediaSample *t, LONGLONG *a, LONGLONG *b) { (void)t; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI dsmp_set_mtt(IMediaSample *t, LONGLONG *a, LONGLONG *b) { (void)t; (void)a; (void)b; return S_OK; }
static const IMediaSampleVtbl g_dsmp_vtbl = {
    dsmp_qi, dsmp_addref, dsmp_release, dsmp_get_ptr, dsmp_get_size, dsmp_get_time, dsmp_set_time,
    dsmp_is_sync, dsmp_set_sync, dsmp_is_pre, dsmp_set_pre, dsmp_get_act, dsmp_set_act,
    dsmp_get_mt, dsmp_set_mt, dsmp_is_disc, dsmp_set_disc, dsmp_get_mtt, dsmp_set_mtt
};

static void test_dirty_out_and_reentrant_graph(void)
{
    g_wd_stage = "dirty_out";
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraphNoThread, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    CHECK(SUCCEEDED(hr) && gb, "Create FilterGraphNoThread hr=0x%lx", (unsigned long)hr);
    if (!gb) return;

    T_IGraphConfig *gc = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &IID_IGraphConfig_t, (void **)&gc);
    CHECK(SUCCEEDED(hr) && gc, "QI IGraphConfig hr=0x%lx", (unsigned long)hr);

    DirtyPin dp = { &g_dpin_vtbl, 1, 0, NULL };
    g_dirty_releases = 0;
    if (gc) {
        hr = gc->lpVtbl->Reconnect(gc, NULL, (IPin *)&dp, NULL, NULL, NULL, 0);
        CHECK(hr == VFW_E_NOT_CONNECTED && g_dirty_releases == 0,
              "H14G-18 GraphConfig::Reconnect dirty *out (hr=0x%lx dirty_rel=%ld)", (unsigned long)hr, (long)g_dirty_releases);

        hr = gc->lpVtbl->PushThroughData(gc, (IPin *)&dp, NULL, NULL);
        CHECK(hr == VFW_E_NOT_CONNECTED && g_dirty_releases == 0,
              "H14G-18 GraphConfig::PushThroughData dirty *out (hr=0x%lx dirty_rel=%ld)", (unsigned long)hr, (long)g_dirty_releases);
        gc->lpVtbl->Release(gc);
    }

    /* disconnect_all via RemoveFilter */
    MockFilter mf = { &g_mflt_vtbl, 1, (IPin *)&dp, NULL, 0, 0, NULL, 0 };
    IFilterGraph_AddFilter((IFilterGraph *)gb, (IBaseFilter *)&mf, L"DirtyFlt");
    g_dirty_releases = 0;
    hr = IFilterGraph_RemoveFilter((IFilterGraph *)gb, (IBaseFilter *)&mf);
    CHECK(SUCCEEDED(hr) && g_dirty_releases == 0,
          "H14G-18 disconnect_all dirty *out (hr=0x%lx dirty_rel=%ld)", (unsigned long)hr, (long)g_dirty_releases);

    /* SeekingPassThru dirty *out on peer->QueryInterface(IID_IMediaSeeking) */
    T_ISeekingPassThru *spt = NULL;
    hr = CoCreateInstance(&CLSID_SeekingPassThru_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISeekingPassThru_t, (void **)&spt);
    if (SUCCEEDED(hr) && spt) {
        DirtyPin peer_dirty = { &g_dpin_vtbl, 1, 0, NULL };
        DirtyPin in_pin = { &g_dpin_vtbl, 1, 1, (IPin *)&peer_dirty };
        spt->lpVtbl->Init(spt, FALSE, (IPin *)&in_pin);
        IMediaSeeking *ms = NULL;
        if (SUCCEEDED(spt->lpVtbl->QueryInterface(spt, &IID_IMediaSeeking, (void **)&ms)) && ms) {
            DWORD caps = 0;
            g_dirty_releases = 0;
            hr = IMediaSeeking_GetCapabilities(ms, &caps);
            CHECK(SUCCEEDED(hr) && g_dirty_releases == 0,
                  "H14G-18 SeekingPassThru::upstream dirty *out (hr=0x%lx dirty_rel=%ld)", (unsigned long)hr, (long)g_dirty_releases);
            IMediaSeeking_Release(ms);
        }
        spt->lpVtbl->Release(spt);
    }

    /* Grabber::receive dirty *out from GetPointer returning E_FAIL */
    IBaseFilter *sgf = NULL;
    hr = CoCreateInstance(&CLSID_SampleGrabber_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&sgf);
    if (SUCCEEDED(hr) && sgf) {
        T_ISampleGrabber *sg = NULL;
        IPin *sgin = NULL;
        IMemInputPin *sgmem = NULL;
        if (SUCCEEDED(IBaseFilter_QueryInterface(sgf, &IID_ISampleGrabber_t, (void **)&sg)) &&
            SUCCEEDED(IBaseFilter_FindPin(sgf, L"In", &sgin)) &&
            SUCCEEDED(IPin_QueryInterface(sgin, &IID_IMemInputPin, (void **)&sgmem))) {
            sg->lpVtbl->SetBufferSamples(sg, TRUE);
            IBaseFilter_Pause(sgf);
            DirtySample dsmp = { &g_dsmp_vtbl, 1, E_FAIL, 16 };
            g_seh_caught = 0;
            InterlockedExchange(&g_seh_armed, 1);
            if (setjmp(g_seh_jb) == 0) {
                hr = IMemInputPin_Receive(sgmem, (IMediaSample *)&dsmp);
                InterlockedExchange(&g_seh_armed, 0);
                CHECK(SUCCEEDED(hr), "H14G-18 Grabber::receive failed GetPointer dirty *p hr=0x%lx", (unsigned long)hr);
            } else {
                CHECK(0, "H14G-18 Grabber::receive faulted (0x%lx) reading dirty GetPointer *p!", (unsigned long)g_seh_caught);
            }
            IBaseFilter_Stop(sgf);
        }
        if (sgmem) IMemInputPin_Release(sgmem);
        if (sgin) IPin_Release(sgin);
        if (sg) sg->lpVtbl->Release(sg);
        IBaseFilter_Release(sgf);
    }

    /* H14G-19 + R1#5: Graph filters_ iterator invalidation & off-lock FilterBox Release on re-entrant SetSyncSource */
    g_wd_stage = "graph_reenter";
    MockFilter f1 = { &g_mflt_vtbl, 1, NULL, (IFilterGraph *)gb, 0, 0, (IFilterGraph *)gb, 0 };
    MockFilter f2 = { &g_mflt_vtbl, 1, NULL, NULL, 0, 0, NULL, 0 };
    IFilterGraph_AddFilter((IFilterGraph *)gb, (IBaseFilter *)&f1, L"F1");
    IFilterGraph_AddFilter((IFilterGraph *)gb, (IBaseFilter *)&f2, L"F2");
    /* Drop caller's own ref on f1 so Graph::FilterBox is its last reference; when f1 removes itself inside
     * SetSyncSource, set_clock_locked's outer CallRefs must unpin f1 AFTER Graph::lock_ is released. */
    IBaseFilter_Release((IBaseFilter *)&f1);
    IMediaFilter *gmf = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &IID_IMediaFilter, (void **)&gmf);
    if (SUCCEEDED(hr) && gmf) {
        hr = IMediaFilter_SetSyncSource(gmf, NULL);
        CHECK(SUCCEEDED(hr) && f1.clock_calls == 1 && f2.clock_calls == 1,
              "H14G-19 re-entrant SetSyncSource mutated filters_ cleanly (hr=0x%lx f1=%d f2=%d)",
              (unsigned long)hr, f1.clock_calls, f2.clock_calls);
        CHECK(f1.refs == 0 && f1.release_off_lock_ok == 1,
              "R1#5 Graph::set_clock_locked must release FilterBox off lock_ (refs=%ld off_lock=%d)",
              (long)f1.refs, f1.release_off_lock_ok);
        IMediaFilter_Release(gmf);
    }
    IGraphBuilder_Release(gb);
}

/* =========================================================================
 * 3. H14G-21: OutputPin missing ~OutputPin() leaking alloc_ and input_
 * ========================================================================= */
typedef struct {
    const IMemAllocatorVtbl *lpVtbl;
    LONG refs;
    int decommits;
    int raise_in_decommit;
    ALLOCATOR_PROPERTIES props;
} TrackAlloc;

static HRESULT WINAPI talloc_qi(IMemAllocator *t, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMemAllocator)) { *o = t; ((TrackAlloc *)t)->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI talloc_addref(IMemAllocator *t) { return (ULONG)InterlockedIncrement(&((TrackAlloc *)t)->refs); }
static ULONG WINAPI talloc_release(IMemAllocator *t) { return (ULONG)InterlockedDecrement(&((TrackAlloc *)t)->refs); }
static HRESULT WINAPI talloc_set_props(IMemAllocator *t, ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *act)
{
    TrackAlloc *a = (TrackAlloc *)t;
    a->props = *req;
    if (a->props.cBuffers < 1) a->props.cBuffers = 1;
    if (a->props.cbBuffer < 64) a->props.cbBuffer = 64;
    if (a->props.cbAlign < 1) a->props.cbAlign = 1;
    *act = a->props;
    return S_OK;
}
static HRESULT WINAPI talloc_get_props(IMemAllocator *t, ALLOCATOR_PROPERTIES *p) { *p = ((TrackAlloc *)t)->props; return S_OK; }
static HRESULT WINAPI talloc_commit(IMemAllocator *t) { (void)t; return S_OK; }
static HRESULT WINAPI talloc_decommit(IMemAllocator *t)
{
    TrackAlloc *a = (TrackAlloc *)t;
    a->decommits++;
    if (a->raise_in_decommit) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI talloc_get_buf(IMemAllocator *t, IMediaSample **s, REFERENCE_TIME *a, REFERENCE_TIME *b, DWORD f)
{ (void)t; (void)s; (void)a; (void)b; (void)f; return E_FAIL; }
static HRESULT WINAPI talloc_rel_buf(IMemAllocator *t, IMediaSample *s) { (void)t; (void)s; return S_OK; }
static const IMemAllocatorVtbl g_talloc_vtbl = {
    talloc_qi, talloc_addref, talloc_release, talloc_set_props, talloc_get_props,
    talloc_commit, talloc_decommit, talloc_get_buf, talloc_rel_buf
};

typedef struct TrackInPin TrackInPin;
typedef struct {
    const IMemInputPinVtbl *lpVtbl;
    TrackInPin *owner;
} TrackMemIn;
struct TrackInPin {
    const IPinVtbl *lpVtbl;
    TrackMemIn mem;
    LONG refs;
    LONG memin_releases;
    TrackAlloc *alloc;
};
static HRESULT WINAPI tip_qi(IPin *t, REFIID r, void **o)
{
    TrackInPin *p = (TrackInPin *)t;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin)) { *o = t; p->refs++; return S_OK; }
    if (IsEqualIID(r, &IID_IMemInputPin)) { *o = &p->mem; p->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tip_addref(IPin *t) { return (ULONG)InterlockedIncrement(&((TrackInPin *)t)->refs); }
static ULONG WINAPI tip_release(IPin *t) { return (ULONG)InterlockedDecrement(&((TrackInPin *)t)->refs); }
static HRESULT WINAPI tip_recv_conn(IPin *t, IPin *c, const AM_MEDIA_TYPE *m) { (void)t; (void)c; (void)m; return S_OK; }
static HRESULT WINAPI tip_dir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_INPUT; return S_OK; }
static const IPinVtbl g_tip_vtbl = {
    tip_qi, tip_addref, tip_release, mup_connect, tip_recv_conn, mup_disc,
    mup_conn_to, mup_conn_mt, mup_info, tip_dir, mup_id, mup_qa,
    mup_enum_mt, mup_int_conn, mup_ev, mup_ev, mup_ev, mup_seg
};
static HRESULT WINAPI tmi_qi(IMemInputPin *t, REFIID r, void **o) { return tip_qi((IPin *)((TrackMemIn *)t)->owner, r, o); }
static ULONG WINAPI tmi_addref(IMemInputPin *t) { return tip_addref((IPin *)((TrackMemIn *)t)->owner); }
static ULONG WINAPI tmi_release(IMemInputPin *t)
{
    TrackInPin *p = ((TrackMemIn *)t)->owner;
    InterlockedIncrement(&p->memin_releases);
    return tip_release((IPin *)p);
}
static HRESULT WINAPI tmi_get_alloc(IMemInputPin *t, IMemAllocator **a)
{
    TrackAlloc *al = ((TrackMemIn *)t)->owner->alloc;
    talloc_addref((IMemAllocator *)al);
    *a = (IMemAllocator *)al;
    return S_OK;
}
static HRESULT WINAPI tmi_notify_alloc(IMemInputPin *t, IMemAllocator *a, BOOL ro) { (void)t; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI tmi_get_req(IMemInputPin *t, ALLOCATOR_PROPERTIES *p) { (void)t; memset(p, 0, sizeof *p); return E_NOTIMPL; }
static HRESULT WINAPI tmi_recv(IMemInputPin *t, IMediaSample *s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI tmi_recv_m(IMemInputPin *t, IMediaSample **s, LONG n, LONG *d) { (void)t; (void)s; (void)n; *d = 0; return S_OK; }
static HRESULT WINAPI tmi_can_blk(IMemInputPin *t) { (void)t; return S_FALSE; }
static const IMemInputPinVtbl g_tmi_vtbl = {
    tmi_qi, tmi_addref, tmi_release, tmi_get_alloc, tmi_notify_alloc, tmi_get_req, tmi_recv, tmi_recv_m, tmi_can_blk
};

static void test_output_pin_dtor(void)
{
    g_wd_stage = "output_pin_dtor";
    IBaseFilter *sgf = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SampleGrabber_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&sgf);
    CHECK(SUCCEEDED(hr) && sgf, "Create SampleGrabber hr=0x%lx", (unsigned long)hr);
    if (!sgf) return;

    IPin *out = NULL;
    hr = IBaseFilter_FindPin(sgf, L"Out", &out);
    CHECK(SUCCEEDED(hr) && out, "SampleGrabber FindPin(Out) hr=0x%lx", (unsigned long)hr);
    if (out) {
        TrackAlloc alloc = { &g_talloc_vtbl, 1, 0, 0, { 0, 0, 0, 0 } };
        TrackInPin tip;
        memset(&tip, 0, sizeof tip);
        tip.lpVtbl = &g_tip_vtbl;
        tip.mem.lpVtbl = &g_tmi_vtbl;
        tip.mem.owner = &tip;
        tip.refs = 1;
        tip.alloc = &alloc;

        VIDEOINFOHEADER vih;
        memset(&vih, 0, sizeof vih);
        vih.bmiHeader.biSize = sizeof vih.bmiHeader;
        vih.bmiHeader.biWidth = 16;
        vih.bmiHeader.biHeight = 16;
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 32;
        vih.bmiHeader.biSizeImage = 16 * 16 * 4;
        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof mt);
        mt.majortype = MEDIATYPE_Video;
        mt.subtype = MEDIASUBTYPE_RGB32;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = 16 * 16 * 4;
        mt.formattype = FORMAT_VideoInfo;
        mt.cbFormat = sizeof vih;
        mt.pbFormat = (BYTE *)&vih;

        hr = IPin_Connect(out, (IPin *)&tip, &mt);
        CHECK(SUCCEEDED(hr), "GrabOut::Connect hr=0x%lx", (unsigned long)hr);
        CHECK(alloc.refs > 1 && tip.refs > 1, "GrabOut holds alloc/input refs (alloc=%ld tip=%ld)", (long)alloc.refs, (long)tip.refs);
        IPin_Release(out);
        /* Release SampleGrabber WITHOUT calling Disconnect()! */
        ULONG r = IBaseFilter_Release(sgf);
        sgf = NULL;
        CHECK(r == 0, "SampleGrabber final release = %lu", (unsigned long)r);
        CHECK(alloc.refs == 1 && alloc.decommits >= 1,
              "H14G-21 ~OutputPin must Decommit & release alloc_ (refs=%ld decommits=%d)",
              (long)alloc.refs, alloc.decommits);
        CHECK(tip.refs == 1,
              "H14G-21 ~OutputPin must release input_ & peer_ (tip.refs=%ld)", (long)tip.refs);
    }
    if (sgf) IBaseFilter_Release(sgf);

    /* R1#7: ~OutputPin must still release input_ when alloc_->Decommit() raises SEH */
    sgf = NULL;
    hr = CoCreateInstance(&CLSID_SampleGrabber_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&sgf);
    if (SUCCEEDED(hr) && sgf) {
        IPin *out2 = NULL;
        if (SUCCEEDED(IBaseFilter_FindPin(sgf, L"Out", &out2)) && out2) {
            TrackAlloc alloc2 = { &g_talloc_vtbl, 1, 0, 1, { 0, 0, 0, 0 } };
            TrackInPin tip2;
            memset(&tip2, 0, sizeof tip2);
            tip2.lpVtbl = &g_tip_vtbl;
            tip2.mem.lpVtbl = &g_tmi_vtbl;
            tip2.mem.owner = &tip2;
            tip2.refs = 1;
            tip2.alloc = &alloc2;
            VIDEOINFOHEADER vih2;
            memset(&vih2, 0, sizeof vih2);
            vih2.bmiHeader.biSize = sizeof vih2.bmiHeader;
            vih2.bmiHeader.biWidth = 16; vih2.bmiHeader.biHeight = 16;
            vih2.bmiHeader.biPlanes = 1; vih2.bmiHeader.biBitCount = 32;
            vih2.bmiHeader.biSizeImage = 16 * 16 * 4;
            AM_MEDIA_TYPE mt2;
            memset(&mt2, 0, sizeof mt2);
            mt2.majortype = MEDIATYPE_Video; mt2.subtype = MEDIASUBTYPE_RGB32;
            mt2.bFixedSizeSamples = TRUE; mt2.lSampleSize = 16 * 16 * 4;
            mt2.formattype = FORMAT_VideoInfo; mt2.cbFormat = sizeof vih2; mt2.pbFormat = (BYTE *)&vih2;
            hr = IPin_Connect(out2, (IPin *)&tip2, &mt2);
            IPin_Release(out2);
            if (SUCCEEDED(hr)) {
                LONG tip_before = tip2.refs;
                g_seh_caught = 0;
                InterlockedExchange(&g_seh_armed, 1);
                if (setjmp(g_seh_jb) == 0) {
                    IBaseFilter_Release(sgf);
                    InterlockedExchange(&g_seh_armed, 0);
                    CHECK(0, "R1#7 expected SEH from TrackAlloc::Decommit in ~OutputPin");
                } else {
                    sgf = NULL;
                    CHECK(g_seh_caught == TEST_SEH_CODE, "R1#7 ~OutputPin Decommit SEH caught");
                    CHECK(alloc2.refs == 1 && tip2.memin_releases >= 1 && tip2.refs == 1 && tip2.refs == tip_before - 2,
                          "R1#7 ~OutputPin Decommit SEH must release alloc_, input_, and peer_ (alloc=%ld memin_rel=%ld tip=%ld/%ld)",
                          (long)alloc2.refs, (long)tip2.memin_releases, (long)tip2.refs, (long)tip_before);
                }
            }
        }
        if (sgf) IBaseFilter_Release(sgf);
    }
}

/* =========================================================================
 * 4. H14G-24: SmartTee GenericOutPin::check_type unprobed memcmp(mt->pbFormat)
 * ========================================================================= */
static void test_smarttee_unprobed_pbformat(void)
{
    g_wd_stage = "smarttee_pbformat";
    IBaseFilter *tee = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SmartTee_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&tee);
    CHECK(SUCCEEDED(hr) && tee, "Create SmartTee hr=0x%lx", (unsigned long)hr);
    if (!tee) return;
    IPin *in_pin = NULL, *cap_pin = NULL;
    IBaseFilter_FindPin(tee, L"Input", &in_pin);
    IBaseFilter_FindPin(tee, L"Capture", &cap_pin);
    if (in_pin && cap_pin) {
        BYTE fmt_buf[16];
        memset(fmt_buf, 0x5A, sizeof fmt_buf);
        AM_MEDIA_TYPE good_mt;
        memset(&good_mt, 0, sizeof good_mt);
        good_mt.majortype = MEDIATYPE_Video;
        good_mt.subtype = MEDIASUBTYPE_RGB32;
        good_mt.formattype = FORMAT_VideoInfo;
        good_mt.cbFormat = sizeof fmt_buf;
        good_mt.pbFormat = fmt_buf;

        MockUpPin up = { &g_mup_vtbl, 1, S_FALSE };
        hr = IPin_ReceiveConnection(in_pin, (IPin *)&up, &good_mt);
        CHECK(SUCCEEDED(hr), "SmartTee Input ReceiveConnection hr=0x%lx", (unsigned long)hr);

        AM_MEDIA_TYPE bad_mt = good_mt;
        bad_mt.pbFormat = (BYTE *)(uintptr_t)0x1000; /* unmapped! */
        hr = IPin_QueryAccept(cap_pin, &bad_mt);
        CHECK(hr == S_FALSE, "H14G-24 SmartTee QueryAccept bad pbFormat -> 0x%lx (expected S_FALSE)", (unsigned long)hr);
        IPin_Disconnect(in_pin);
    }
    if (cap_pin) IPin_Release(cap_pin);
    if (in_pin) IPin_Release(in_pin);
    IBaseFilter_Release(tee);
}

/* =========================================================================
 * 5. H14G-25 & H14G-26: VMR9 copy_rows stride/pitch OOB + AllocateSurfaceHelper
 * ========================================================================= */
typedef struct { UINT Format, Type; DWORD Usage; UINT Pool, MultiSampleType; DWORD MultiSampleQuality; UINT Width, Height; } T_D3DSURFACE_DESC;
typedef struct { INT Pitch; void *pBits; } T_D3DLOCKED_RECT;

typedef struct {
    const void *lpVtbl;
    LONG refs;
    UINT w, h;
    INT pitch;
    BYTE buf[512];
} MockD3D9Surf;

static HRESULT WINAPI msurf_qi(void *t, REFIID r, void **o) { (void)r; *o = t; InterlockedIncrement(&((MockD3D9Surf *)t)->refs); return S_OK; }
static ULONG WINAPI msurf_addref(void *t) { return (ULONG)InterlockedIncrement(&((MockD3D9Surf *)t)->refs); }
static ULONG WINAPI msurf_release(void *t) { return (ULONG)InterlockedDecrement(&((MockD3D9Surf *)t)->refs); }
static HRESULT WINAPI msurf_stub(void *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI msurf_get_desc(void *t, T_D3DSURFACE_DESC *d)
{
    MockD3D9Surf *s = (MockD3D9Surf *)t;
    memset(d, 0, sizeof *d);
    d->Format = 22; /* D3DFMT_X8R8G8B8 */
    d->Pool = 2; /* D3DPOOL_SYSTEMMEM */
    d->Width = s->w;
    d->Height = s->h;
    return S_OK;
}
static HRESULT WINAPI msurf_lock(void *t, T_D3DLOCKED_RECT *lr, const RECT *rc, DWORD fl)
{
    MockD3D9Surf *s = (MockD3D9Surf *)t;
    (void)rc; (void)fl;
    lr->Pitch = s->pitch;
    lr->pBits = s->buf;
    return S_OK;
}
static HRESULT WINAPI msurf_unlock(void *t) { (void)t; return S_OK; }

/* IDirect3DSurface9 vtable: 0..2 IUnknown, 3..11 resource, 12 GetDesc, 13 LockRect, 14 UnlockRect */
static const void *g_msurf_vtbl[16] = {
    (void *)msurf_qi, (void *)msurf_addref, (void *)msurf_release,
    (void *)msurf_stub, (void *)msurf_stub, (void *)msurf_stub, (void *)msurf_stub,
    (void *)msurf_stub, (void *)msurf_stub, (void *)msurf_stub, (void *)msurf_stub,
    (void *)msurf_stub, (void *)msurf_get_desc, (void *)msurf_lock, (void *)msurf_unlock,
    (void *)msurf_stub
};

typedef struct {
    const void *lpVtbl;
    LONG refs;
    int raise_on_release;
    MockD3D9Surf *lvl0;
} MockD3D9Tex;

static HRESULT WINAPI mtex_qi(void *t, REFIID r, void **o) { (void)r; *o = t; InterlockedIncrement(&((MockD3D9Tex *)t)->refs); return S_OK; }
static ULONG WINAPI mtex_addref(void *t) { return (ULONG)InterlockedIncrement(&((MockD3D9Tex *)t)->refs); }
static ULONG WINAPI mtex_release(void *t)
{
    MockD3D9Tex *tx = (MockD3D9Tex *)t;
    LONG r = InterlockedDecrement(&tx->refs);
    if (tx->raise_on_release) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static HRESULT WINAPI mtex_stub(void *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mtex_get_lvl(void *t, UINT lvl, void **out)
{
    MockD3D9Tex *tx = (MockD3D9Tex *)t;
    (void)lvl;
    tx->lvl0->refs = 1;
    *out = tx->lvl0;
    return S_OK;
}
static const void *g_mtex_vtbl[20];

typedef struct {
    const void *lpVtbl;
    LONG refs;
    int create_count;
    int raise_on_idx;
    MockD3D9Surf created[4];
    MockD3D9Tex tex;
    MockD3D9Surf tex_surf;
} MockD3D9Dev;

static HRESULT WINAPI mdev_qi(void *t, REFIID r, void **o) { (void)r; *o = t; InterlockedIncrement(&((MockD3D9Dev *)t)->refs); return S_OK; }
static ULONG WINAPI mdev_addref(void *t) { return (ULONG)InterlockedIncrement(&((MockD3D9Dev *)t)->refs); }
static ULONG WINAPI mdev_release(void *t) { return (ULONG)InterlockedDecrement(&((MockD3D9Dev *)t)->refs); }
static HRESULT WINAPI mdev_stub(void *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mdev_create_tex(void *t, UINT w, UINT h, UINT lvls, DWORD usage, UINT fmt, UINT pool, void **out, HANDLE *sh)
{
    MockD3D9Dev *d = (MockD3D9Dev *)t;
    (void)lvls; (void)usage; (void)fmt; (void)pool; (void)sh;
    d->tex_surf.lpVtbl = g_msurf_vtbl;
    d->tex_surf.refs = 0;
    d->tex_surf.w = w; d->tex_surf.h = h; d->tex_surf.pitch = (INT)(w * 4);
    d->tex.lpVtbl = g_mtex_vtbl;
    d->tex.refs = 1;
    d->tex.raise_on_release = 1;
    d->tex.lvl0 = &d->tex_surf;
    *out = &d->tex;
    return S_OK;
}
static HRESULT WINAPI mdev_create_offscreen(void *t, UINT w, UINT h, UINT fmt, UINT pool, void **out, HANDLE *sh)
{
    MockD3D9Dev *d = (MockD3D9Dev *)t;
    (void)fmt; (void)pool; (void)sh;
    int idx = d->create_count++;
    if (d->raise_on_idx >= 0 && idx == d->raise_on_idx)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (idx >= 4) return E_OUTOFMEMORY;
    MockD3D9Surf *s = &d->created[idx];
    s->lpVtbl = g_msurf_vtbl;
    s->refs = 1;
    s->w = w; s->h = h; s->pitch = (INT)(w * 4);
    *out = s;
    return S_OK;
}
/* IDirect3DDevice9 vtable: slot 36 = CreateOffscreenPlainSurface */
static const void *g_mdev_vtbl[40];

typedef struct {
    const void *lpVtbl;
    const void *pres_vtbl;
    LONG refs;
    MockD3D9Surf *surf;
    int presents;
} MockVmr9AP;

typedef struct { const void *lpVtbl; MockVmr9AP *owner; } MockVmr9Pres;
static MockVmr9Pres g_mock_pres;

static HRESULT WINAPI map_qi(void *t, REFIID r, void **o)
{
    MockVmr9AP *a = (MockVmr9AP *)t;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IVMRSurfaceAllocator9_t)) { *o = t; a->refs++; return S_OK; }
    if (IsEqualIID(r, &IID_IVMRImagePresenter9_t)) { g_mock_pres.owner = a; *o = &g_mock_pres; a->refs++; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI map_addref(void *t) { return (ULONG)InterlockedIncrement(&((MockVmr9AP *)t)->refs); }
static ULONG WINAPI map_release(void *t) { return (ULONG)InterlockedDecrement(&((MockVmr9AP *)t)->refs); }
static HRESULT WINAPI map_init_dev(void *t, DWORD_PTR id, T_VMR9AllocInfo *info, DWORD *n) { (void)t; (void)id; (void)info; *n = 1; return S_OK; }
static HRESULT WINAPI map_term_dev(void *t, DWORD_PTR id) { (void)t; (void)id; return S_OK; }
static HRESULT WINAPI map_get_surf(void *t, DWORD_PTR id, DWORD idx, DWORD fl, void **out)
{
    MockVmr9AP *a = (MockVmr9AP *)t;
    (void)id; (void)idx; (void)fl;
    msurf_addref(a->surf);
    *out = a->surf;
    return S_OK;
}
static HRESULT WINAPI map_advise(void *t, void *n) { (void)t; (void)n; return S_OK; }
static const void *g_map_vtbl[7] = {
    (void *)map_qi, (void *)map_addref, (void *)map_release,
    (void *)map_init_dev, (void *)map_term_dev, (void *)map_get_surf, (void *)map_advise
};

static HRESULT WINAPI mpres_qi(void *t, REFIID r, void **o) { return map_qi(((MockVmr9Pres *)t)->owner, r, o); }
static ULONG WINAPI mpres_addref(void *t) { return map_addref(((MockVmr9Pres *)t)->owner); }
static ULONG WINAPI mpres_release(void *t) { return map_release(((MockVmr9Pres *)t)->owner); }
static HRESULT WINAPI mpres_start(void *t, DWORD_PTR id, REFERENCE_TIME a, REFERENCE_TIME b) { (void)t; (void)id; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mpres_stop(void *t, DWORD_PTR id) { (void)t; (void)id; return S_OK; }
static HRESULT WINAPI mpres_present(void *t, DWORD_PTR id, T_VMR9PresInfo *pi) { (void)id; (void)pi; ((MockVmr9Pres *)t)->owner->presents++; return S_OK; }
static const void *g_mpres_vtbl[6] = {
    (void *)mpres_qi, (void *)mpres_addref, (void *)mpres_release,
    (void *)mpres_start, (void *)mpres_stop, (void *)mpres_present
};

static DWORD WINAPI release_filter_worker(void *arg)
{
    IBaseFilter_Release((IBaseFilter *)arg);
    return 0;
}

static void test_vmr9_copy_rows_and_alloc_helper(void)
{
    g_wd_stage = "vmr9_copy_rows";
    for (int i = 0; i < 40; i++) g_mdev_vtbl[i] = (void *)mdev_stub;
    g_mdev_vtbl[0] = (void *)mdev_qi;
    g_mdev_vtbl[1] = (void *)mdev_addref;
    g_mdev_vtbl[2] = (void *)mdev_release;
    g_mdev_vtbl[23] = (void *)mdev_create_tex;
    g_mdev_vtbl[36] = (void *)mdev_create_offscreen;
    for (int i = 0; i < 20; i++) g_mtex_vtbl[i] = (void *)mtex_stub;
    g_mtex_vtbl[0] = (void *)mtex_qi;
    g_mtex_vtbl[1] = (void *)mtex_addref;
    g_mtex_vtbl[2] = (void *)mtex_release;
    g_mtex_vtbl[18] = (void *)mtex_get_lvl;
    g_mock_pres.lpVtbl = g_mpres_vtbl;

    IBaseFilter *vmr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VideoMixingRenderer9_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vmr);
    CHECK(SUCCEEDED(hr) && vmr, "Create VMR9 hr=0x%lx", (unsigned long)hr);
    if (!vmr) return;

    T_IVMRFilterConfig9 *cfg = NULL;
    hr = IBaseFilter_QueryInterface(vmr, &IID_IVMRFilterConfig9_t, (void **)&cfg);
    CHECK(SUCCEEDED(hr) && cfg, "VMR9 QI IVMRFilterConfig9");
    if (cfg) {
        hr = cfg->lpVtbl->SetRenderingMode(cfg, 4 /* VMR9Mode_Renderless */);
        CHECK(SUCCEEDED(hr), "VMR9 SetRenderingMode(Renderless) hr=0x%lx", (unsigned long)hr);
        cfg->lpVtbl->Release(cfg);
    }

    T_IVMRSurfaceAllocatorNotify9 *notify = NULL;
    hr = IBaseFilter_QueryInterface(vmr, &IID_IVMRSurfaceAllocatorNotify9_t, (void **)&notify);
    CHECK(SUCCEEDED(hr) && notify, "VMR9 QI IVMRSurfaceAllocatorNotify9");
    if (!notify) { IBaseFilter_Release(vmr); return; }

    MockD3D9Dev dev;
    memset(&dev, 0, sizeof dev);
    dev.lpVtbl = g_mdev_vtbl;
    dev.refs = 1;
    dev.raise_on_idx = -1;
    notify->lpVtbl->SetD3DDevice(notify, &dev, NULL);

    /* H14G-26: AllocateSurfaceHelper uncapped *n, unwritable s[], and SEH unwind leak */
    {
        T_VMR9AllocInfo ai;
        memset(&ai, 0, sizeof ai);
        ai.dwFlags = 2; /* OffscreenSurface */
        ai.dwWidth = 16; ai.dwHeight = 16;
        ai.Format = 22; ai.Pool = 2;
        ai.MinBuffers = 1;

        DWORD huge_n = 0x1000000u;
        void *dummy_s[4] = { NULL };
        hr = notify->lpVtbl->AllocateSurfaceHelper(notify, &ai, &huge_n, dummy_s);
        CHECK(FAILED(hr), "H14G-26 AllocateSurfaceHelper huge *n must fail (hr=0x%lx)", (unsigned long)hr);

        DWORD n1 = 1;
        hr = notify->lpVtbl->AllocateSurfaceHelper(notify, &ai, &n1, (void **)(uintptr_t)0x1000);
        CHECK(hr == E_POINTER, "H14G-26 AllocateSurfaceHelper bad s[] -> 0x%lx (expected E_POINTER)", (unsigned long)hr);

        /* SEH unwind on surface #1 must release surface #0 and dev_b refcount */
        LONG dev_refs_before = dev.refs;
        dev.create_count = 0;
        dev.raise_on_idx = 1;
        DWORD n2 = 2;
        void *out2[2] = { NULL, NULL };
        g_seh_caught = 0;
        InterlockedExchange(&g_seh_armed, 1);
        if (setjmp(g_seh_jb) == 0) {
            notify->lpVtbl->AllocateSurfaceHelper(notify, &ai, &n2, out2);
            InterlockedExchange(&g_seh_armed, 0);
            CHECK(0, "H14G-26 expected SEH unwind from CreateOffscreenPlainSurface");
        } else {
            CHECK(g_seh_caught == TEST_SEH_CODE, "H14G-26 caught SEH 0x%lx", (unsigned long)g_seh_caught);
            CHECK(dev.created[0].refs == 0, "H14G-26 surface[0] leaked on SEH unwind (refs=%ld)", (long)dev.created[0].refs);
            CHECK(dev.refs == dev_refs_before, "H14G-26 dev_box_ leaked on SEH unwind (before=%ld after=%ld)",
                  (long)dev_refs_before, (long)dev.refs);
        }
        dev.raise_on_idx = -1;

        /* R1#1a: TextureSurface path: GetSurfaceLevel succeeds, then t->Release() raises SEH -> sf must not leak! */
        T_VMR9AllocInfo tai = ai;
        tai.dwFlags = 4; /* VMR9AllocFlag_TextureSurface */
        DWORD tn1 = 1;
        void *tout1[1] = { NULL };
        g_seh_caught = 0;
        InterlockedExchange(&g_seh_armed, 1);
        if (setjmp(g_seh_jb) == 0) {
            notify->lpVtbl->AllocateSurfaceHelper(notify, &tai, &tn1, tout1);
            InterlockedExchange(&g_seh_armed, 0);
            CHECK(0, "R1#1 expected SEH from IDirect3DTexture9::Release");
        } else {
            CHECK(g_seh_caught == TEST_SEH_CODE, "R1#1 TextureSurface Release SEH caught");
            CHECK(dev.tex_surf.refs == 0, "R1#1 sf leaked when Texture::Release raised SEH (refs=%ld)", (long)dev.tex_surf.refs);
        }
    }

    /* H14G-25: VideoRenderer::copy_rows src_w stride & dst_pitch OOB write */
    MockD3D9Surf surf;
    memset(&surf, 0, sizeof surf);
    surf.lpVtbl = g_msurf_vtbl;
    surf.refs = 1;
    surf.w = 4; /* narrower than 8-pixel video frame! */
    surf.h = 4;
    surf.pitch = 16;
    MockVmr9AP ap = { g_map_vtbl, g_mpres_vtbl, 1, &surf, 0 };
    hr = notify->lpVtbl->AdviseSurfaceAllocator(notify, 1, &ap);
    CHECK(SUCCEEDED(hr), "VMR9 AdviseSurfaceAllocator hr=0x%lx", (unsigned long)hr);

    IPin *in_pin = NULL;
    IMemInputPin *mem_in = NULL;
    IMemAllocator *alloc = NULL;
    IBaseFilter_FindPin(vmr, L"VMR Input0", &in_pin);
    if (in_pin) {
        IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mem_in);
        VIDEOINFOHEADER vih;
        memset(&vih, 0, sizeof vih);
        vih.bmiHeader.biSize = sizeof vih.bmiHeader;
        vih.bmiHeader.biWidth = 8;
        vih.bmiHeader.biHeight = -4; /* top-down 8x4 RGB32 */
        vih.bmiHeader.biPlanes = 1;
        vih.bmiHeader.biBitCount = 32;
        vih.bmiHeader.biSizeImage = 8 * 4 * 4;
        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof mt);
        mt.majortype = MEDIATYPE_Video;
        mt.subtype = MEDIASUBTYPE_RGB32;
        mt.bFixedSizeSamples = TRUE;
        mt.lSampleSize = 8 * 4 * 4;
        mt.formattype = FORMAT_VideoInfo;
        mt.cbFormat = sizeof vih;
        mt.pbFormat = (BYTE *)&vih;

        MockUpPin up = { &g_mup_vtbl, 1, S_OK };
        hr = IPin_ReceiveConnection(in_pin, (IPin *)&up, &mt);
        CHECK(SUCCEEDED(hr), "VMR9 ReceiveConnection 8x4 hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && mem_in) {
            IMemInputPin_GetAllocator(mem_in, &alloc);
            if (alloc) {
                ALLOCATOR_PROPERTIES req = { 2, 8 * 4 * 4, 1, 0 }, act = { 0, 0, 0, 0 };
                IMemAllocator_SetProperties(alloc, &req, &act);
                IMemInputPin_NotifyAllocator(mem_in, alloc, FALSE);
                IMemAllocator_Commit(alloc);
                IBaseFilter_Run(vmr, 0);

                IMediaSample *smp = NULL;
                if (SUCCEEDED(IMemAllocator_GetBuffer(alloc, &smp, NULL, NULL, 0)) && smp) {
                    BYTE *p = NULL;
                    IMediaSample_GetPointer(smp, &p);
                    uint32_t *px = (uint32_t *)p;
                    for (uint32_t y = 0; y < 4; y++)
                        for (uint32_t x = 0; x < 8; x++)
                            px[y * 8 + x] = 0x00000000u | (y << 8) | x;
                    IMediaSample_SetActualDataLength(smp, 8 * 4 * 4);
                    memset(surf.buf, 0xCC, sizeof surf.buf);
                    IMemInputPin_Receive(mem_in, smp);
                    IMediaSample_Release(smp);

                    /* Row 0 col 0 = 0xFF000000, Row 1 col 0 MUST be 0xFF000100 (NOT 0xFF000004!) */
                    uint32_t *dst = (uint32_t *)surf.buf;
                    CHECK(ap.presents >= 1, "VMR9 presented frame (%d)", ap.presents);
                    CHECK(dst[0] == 0xFF000000u && dst[4] == 0xFF000100u && dst[8] == 0xFF000200u,
                          "H14G-25 copy_rows src_w stride: row0=0x%08x row1=0x%08x row2=0x%08x (want 0xFF000000, 0xFF000100, 0xFF000200)",
                          dst[0], dst[4], dst[8]);

                    /* Case B: w=8, h=4, but pitch=16 (< 8*4=32) -> must NOT overwrite bytes past pitch! */
                    surf.w = 8;
                    surf.pitch = 16;
                    memset(surf.buf, 0xCC, sizeof surf.buf);
                    if (SUCCEEDED(IMemAllocator_GetBuffer(alloc, &smp, NULL, NULL, 0)) && smp) {
                        IMediaSample_GetPointer(smp, &p);
                        px = (uint32_t *)p;
                        for (uint32_t y = 0; y < 4; y++)
                            for (uint32_t x = 0; x < 8; x++)
                                px[y * 8 + x] = 0x00110000u | (y << 8) | x;
                        IMediaSample_SetActualDataLength(smp, 8 * 4 * 4);
                        IMemInputPin_Receive(mem_in, smp);
                        IMediaSample_Release(smp);
                        /* Row 1 starts at byte offset 16 (dst[4]); row 0 MUST NOT spill into dst[4..7]
                         * and row 3 (offset 48..63) MUST NOT spill into sentinel at byte 64 (dst[16])! */
                        CHECK(dst[16] == 0xCCCCCCCCu,
                              "H14G-25 copy_rows dst_pitch OOB sentinel = 0x%08x (expected 0xCCCCCCCC)", dst[16]);
                        CHECK(dst[4] == 0xFF110100u,
                              "H14G-25 copy_rows row1[0] = 0x%08x (expected 0xFF110100)", dst[4]);
                    }

                    /* R1#2: VideoRenderer::prepare reading unmapped guest sample pointer via tt_guest_read
                     * under BaseFilter::lock_ must raise AV cleanly without hanging Stop/Disconnect */
                    DirtySample bad_smp = { &g_dsmp_vtbl, 1, S_OK, 8 * 4 * 4 };
                    g_seh_caught = 0;
                    InterlockedExchange(&g_seh_armed, 1);
                    if (setjmp(g_seh_jb) == 0) {
                        IMemInputPin_Receive(mem_in, (IMediaSample *)&bad_smp);
                        InterlockedExchange(&g_seh_armed, 0);
                        CHECK(0, "R1#2 expected AV reading unmapped sample pointer in VideoRenderer::prepare");
                    } else {
                        CHECK(g_seh_caught == EXCEPTION_ACCESS_VIOLATION,
                              "R1#2 VideoRenderer::prepare unmapped sample caught AV (0x%lx)", (unsigned long)g_seh_caught);
                    }
                }
                IBaseFilter_Stop(vmr);
                IMemAllocator_Decommit(alloc);
                IMemAllocator_Release(alloc);
            }
            IPin_Disconnect(in_pin);
        }
        if (mem_in) IMemInputPin_Release(mem_in);
        IPin_Release(in_pin);
    }
    notify->lpVtbl->Release(notify);
    /* R1#1b: Destroy VMR9 on another thread to prove Notify9Pin did not leak this thread's TID on SEH */
    HANDLE rel_th = CreateThread(NULL, 0, release_filter_worker, vmr, 0, NULL);
    CHECK(rel_th != NULL, "R1#1b CreateThread for VMR9 release");
    if (rel_th) {
        DWORD w = WaitForSingleObject(rel_th, 2000);
        CHECK(w == WAIT_OBJECT_0, "R1#1b cross-thread VMR9 destroy must not deadlock on leaked Notify9Pin (w=%lu)", (unsigned long)w);
        CloseHandle(rel_th);
    } else {
        IBaseFilter_Release(vmr);
    }
}

/* =========================================================================
 * 6. H14G-40 & H14G-41: BasicVideo SetSourcePosition overflow & EVR GetCurrentImage
 * ========================================================================= */
static void test_basic_video_and_evr(void)
{
    g_wd_stage = "basic_video_evr";
    IBaseFilter *vr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VideoRenderer_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
    if (SUCCEEDED(hr) && vr) {
        IPin *in_pin = NULL;
        IBasicVideo *bv = NULL;
        IBaseFilter_FindPin(vr, L"In", &in_pin);
        IBaseFilter_QueryInterface(vr, &IID_IBasicVideo, (void **)&bv);
        if (in_pin && bv) {
            VIDEOINFOHEADER vih;
            memset(&vih, 0, sizeof vih);
            vih.bmiHeader.biSize = sizeof vih.bmiHeader;
            vih.bmiHeader.biWidth = 16;
            vih.bmiHeader.biHeight = 16;
            vih.bmiHeader.biPlanes = 1;
            vih.bmiHeader.biBitCount = 32;
            vih.bmiHeader.biSizeImage = 16 * 16 * 4;
            AM_MEDIA_TYPE mt;
            memset(&mt, 0, sizeof mt);
            mt.majortype = MEDIATYPE_Video;
            mt.subtype = MEDIASUBTYPE_RGB32;
            mt.bFixedSizeSamples = TRUE;
            mt.lSampleSize = 16 * 16 * 4;
            mt.formattype = FORMAT_VideoInfo;
            mt.cbFormat = sizeof vih;
            mt.pbFormat = (BYTE *)&vih;

            MockUpPin up = { &g_mup_vtbl, 1, S_OK };
            hr = IPin_ReceiveConnection(in_pin, (IPin *)&up, &mt);
            CHECK(SUCCEEDED(hr), "VideoRenderer ReceiveConnection hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                /* H14G-40: signed 32-bit l + w wraps negative! */
                hr = IBasicVideo_SetSourcePosition(bv, 0x7FFFFFF0, 0, 0x20, 4);
                CHECK(hr == E_INVALIDARG, "H14G-40 SetSourcePosition signed overflow = 0x%lx (expected E_INVALIDARG)", (unsigned long)hr);
                hr = IBasicVideo_SetSourcePosition(bv, 0, 0x7FFFFFF0, 4, 0x20);
                CHECK(hr == E_INVALIDARG, "H14G-40 SetSourcePosition t+h overflow = 0x%lx (expected E_INVALIDARG)", (unsigned long)hr);
                IPin_Disconnect(in_pin);
            }
        }
        if (bv) IBasicVideo_Release(bv);
        if (in_pin) IPin_Release(in_pin);
        IBaseFilter_Release(vr);
    }

    /* H14G-41: EvrDisplay::GetCurrentImage unprobed pointers */
    IBaseFilter *evr = NULL;
    hr = CoCreateInstance(&CLSID_EnhancedVideoRenderer_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&evr);
    if (SUCCEEDED(hr) && evr) {
        T_IMFGetService *gs = NULL;
        T_IMFVideoDisplayControl *vdc = NULL;
        if (SUCCEEDED(IBaseFilter_QueryInterface(evr, &IID_IMFGetService_t, (void **)&gs)) && gs) {
            gs->lpVtbl->GetService(gs, &MR_VIDEO_RENDER_SERVICE_t, &IID_IMFVideoDisplayControl_t, (void **)&vdc);
            gs->lpVtbl->Release(gs);
        }
        if (vdc) {
            BITMAPINFOHEADER bih;
            memset(&bih, 0, sizeof bih);
            bih.biSize = sizeof bih;
            BYTE *dib = NULL;
            DWORD sz = 0;
            hr = vdc->lpVtbl->GetCurrentImage(vdc, (BITMAPINFOHEADER *)(uintptr_t)0x1000, &dib, &sz, NULL);
            CHECK(hr == E_POINTER, "H14G-41 EvrDisplay::GetCurrentImage bad bih = 0x%lx (expected E_POINTER)", (unsigned long)hr);
            hr = vdc->lpVtbl->GetCurrentImage(vdc, &bih, (BYTE **)(uintptr_t)0x1000, &sz, NULL);
            CHECK(hr == E_POINTER, "H14G-41 EvrDisplay::GetCurrentImage bad dib = 0x%lx (expected E_POINTER)", (unsigned long)hr);
            hr = vdc->lpVtbl->GetCurrentImage(vdc, &bih, &dib, (DWORD *)(uintptr_t)0x1000, NULL);
            CHECK(hr == E_POINTER, "H14G-41 EvrDisplay::GetCurrentImage bad size = 0x%lx (expected E_POINTER)", (unsigned long)hr);

            /* R1#4: With a real rendered frame, bad `time` pointer must NOT leave a freed pointer in *dib and must zero *size */
            IPin *evr_in = NULL;
            IMemInputPin *evr_mem = NULL;
            if (SUCCEEDED(IBaseFilter_FindPin(evr, L"EVR Input0", &evr_in)) && evr_in) {
                IPin_QueryInterface(evr_in, &IID_IMemInputPin, (void **)&evr_mem);
                VIDEOINFOHEADER evih;
                memset(&evih, 0, sizeof evih);
                evih.bmiHeader.biSize = sizeof evih.bmiHeader;
                evih.bmiHeader.biWidth = 8; evih.bmiHeader.biHeight = -4;
                evih.bmiHeader.biPlanes = 1; evih.bmiHeader.biBitCount = 32;
                evih.bmiHeader.biSizeImage = 8 * 4 * 4;
                AM_MEDIA_TYPE emt;
                memset(&emt, 0, sizeof emt);
                emt.majortype = MEDIATYPE_Video; emt.subtype = MEDIASUBTYPE_RGB32;
                emt.bFixedSizeSamples = TRUE; emt.lSampleSize = 8 * 4 * 4;
                emt.formattype = FORMAT_VideoInfo; emt.cbFormat = sizeof evih; emt.pbFormat = (BYTE *)&evih;
                MockUpPin eup = { &g_mup_vtbl, 1, S_OK };
                if (SUCCEEDED(IPin_ReceiveConnection(evr_in, (IPin *)&eup, &emt)) && evr_mem) {
                    IMemAllocator *ea = NULL;
                    if (SUCCEEDED(IMemInputPin_GetAllocator(evr_mem, &ea)) && ea) {
                        ALLOCATOR_PROPERTIES req = { 1, 8 * 4 * 4, 1, 0 }, act = { 0, 0, 0, 0 };
                        IMemAllocator_SetProperties(ea, &req, &act);
                        IMemInputPin_NotifyAllocator(evr_mem, ea, FALSE);
                        IMemAllocator_Commit(ea);
                        IBaseFilter_Run(evr, 0);
                        IMediaSample *esmp = NULL;
                        if (SUCCEEDED(IMemAllocator_GetBuffer(ea, &esmp, NULL, NULL, 0)) && esmp) {
                            BYTE *ep = NULL;
                            IMediaSample_GetPointer(esmp, &ep);
                            if (ep) memset(ep, 0x42, 8 * 4 * 4);
                            IMediaSample_SetActualDataLength(esmp, 8 * 4 * 4);
                            IMemInputPin_Receive(evr_mem, esmp);
                            IMediaSample_Release(esmp);
                            BYTE *sentinel = (BYTE *)(uintptr_t)0xDEADBEEFu;
                            dib = sentinel;
                            sz = 0x1234u;
                            hr = vdc->lpVtbl->GetCurrentImage(vdc, &bih, &dib, &sz, (LONGLONG *)(uintptr_t)0x1000);
                            CHECK(hr == E_POINTER && dib == sentinel,
                                  "R1#4 EvrDisplay::GetCurrentImage bad time must fail E_POINTER without publishing freed dib (hr=0x%lx dib=%p)",
                                  (unsigned long)hr, (void *)dib);
                            LONGLONG ts = -1;
                            dib = NULL; sz = 0;
                            hr = vdc->lpVtbl->GetCurrentImage(vdc, &bih, &dib, &sz, &ts);
                            CHECK(SUCCEEDED(hr) && dib != NULL && sz == 8 * 4 * 4,
                                  "R1#4 EvrDisplay::GetCurrentImage valid frame succeeds (hr=0x%lx dib=%p sz=%lu)",
                                  (unsigned long)hr, (void *)dib, (unsigned long)sz);
                            if (dib) CoTaskMemFree(dib);
                        }
                        IBaseFilter_Stop(evr);
                        IMemAllocator_Decommit(ea);
                        IMemAllocator_Release(ea);
                    }
                    IPin_Disconnect(evr_in);
                }
                if (evr_mem) IMemInputPin_Release(evr_mem);
                IPin_Release(evr_in);
            }
            vdc->lpVtbl->Release(vdc);
        }
        IBaseFilter_Release(evr);
    }
}

/* =========================================================================
 * 7. H14G-45: SEH unwind leaks (CopyCaptureFile, AudioRenderer Save, DeviceMoniker)
 * ========================================================================= */
typedef struct {
    const void *lpVtbl;
    LONG refs;
} RaisingProgCb;
static HRESULT WINAPI rpc_qi(void *t, REFIID r, void **o) { (void)r; *o = t; ((RaisingProgCb *)t)->refs++; return S_OK; }
static ULONG WINAPI rpc_addref(void *t) { return (ULONG)InterlockedIncrement(&((RaisingProgCb *)t)->refs); }
static ULONG WINAPI rpc_release(void *t) { return (ULONG)InterlockedDecrement(&((RaisingProgCb *)t)->refs); }
static HRESULT WINAPI rpc_progress(void *t, int pct) { (void)t; (void)pct; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return S_OK; }
static const void *g_rpc_vtbl[4] = { (void *)rpc_qi, (void *)rpc_addref, (void *)rpc_release, (void *)rpc_progress };

typedef struct {
    const void *lpVtbl;
    LONG refs;
} RaisingMoniker;
static HRESULT WINAPI rmk_qi(void *t, REFIID r, void **o) { (void)r; *o = t; ((RaisingMoniker *)t)->refs++; return S_OK; }
static ULONG WINAPI rmk_addref(void *t) { return (ULONG)InterlockedIncrement(&((RaisingMoniker *)t)->refs); }
static ULONG WINAPI rmk_release(void *t) { return (ULONG)InterlockedDecrement(&((RaisingMoniker *)t)->refs); }
static HRESULT WINAPI rmk_stub(void *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI rmk_get_dn(void *t, void *a, void *b, LPOLESTR *o) { (void)t; (void)a; (void)b; (void)o; RaiseException(TEST_SEH_CODE, 0, 0, NULL); return S_OK; }
static const void *g_rmk_vtbl[24];

/* R1#3: IPropertyBag::Write that longjmps directly (without RaiseException) so tt_undo_left runs lazily */
static HRESULT WINAPI ljbag_read(void *t, LPCOLESTR n, VARIANT *v, void *e) { (void)t; (void)n; (void)v; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI ljbag_write(void *t, LPCOLESTR n, VARIANT *v)
{
    (void)t; (void)n; (void)v;
    longjmp(g_seh_jb, 2);
    return S_OK;
}
static const void *g_ljbag_vtbl[5] = {
    (void *)canary_qi, (void *)canary_addref, (void *)canary_release,
    (void *)ljbag_read, (void *)ljbag_write
};
static __attribute__((noinline)) void clobber_stack_frame(void)
{
    volatile BYTE junk[2048];
    for (size_t i = 0; i < sizeof junk; i++) junk[i] = 0xCC;
}

/* R1#6: Mock COM object with configurable raise on AddRef / Release for WMP OleObject tests */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int raise_addref;
    int raise_release;
} WmpMockUnk;

static HRESULT WINAPI wmu_qi(IUnknown *t, REFIID r, void **o)
{
    (void)r; *o = t; InterlockedIncrement(&((WmpMockUnk *)t)->refs); return S_OK;
}
static ULONG WINAPI wmu_addref(IUnknown *t)
{
    WmpMockUnk *m = (WmpMockUnk *)t;
    if (m->raise_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI wmu_release(IUnknown *t)
{
    WmpMockUnk *m = (WmpMockUnk *)t;
    LONG r = InterlockedDecrement(&m->refs);
    if (m->raise_release) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static const IUnknownVtbl g_wmu_vtbl = { wmu_qi, wmu_addref, wmu_release };

static void test_wmp_ole_seh_safety(void)
{
    g_wd_stage = "wmp_ole_seh";
    IOleObject *ole = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WindowsMediaPlayer_t, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IOleObject, (void **)&ole);
    CHECK(SUCCEEDED(hr) && ole, "Create WMP IOleObject hr=0x%lx", (unsigned long)hr);
    if (!ole) return;

    /* R1#6a: SetMoniker SEH in old->Release() must NOT leak `next` */
    WmpMockUnk mk1 = { &g_wmu_vtbl, 1, 0, 0 };
    WmpMockUnk mk2 = { &g_wmu_vtbl, 1, 0, 0 };
    hr = IOleObject_SetMoniker(ole, 0, (IMoniker *)&mk1);
    CHECK(SUCCEEDED(hr) && mk1.refs == 2, "WMP SetMoniker(mk1) hr=0x%lx refs=%ld", (unsigned long)hr, (long)mk1.refs);
    mk1.raise_release = 1;
    g_seh_caught = 0;
    InterlockedExchange(&g_seh_armed, 1);
    if (setjmp(g_seh_jb) == 0) {
        IOleObject_SetMoniker(ole, 0, (IMoniker *)&mk2);
        InterlockedExchange(&g_seh_armed, 0);
        CHECK(0, "R1#6a expected SEH from mk1::Release in SetMoniker");
    } else {
        CHECK(g_seh_caught == TEST_SEH_CODE, "R1#6a SetMoniker SEH caught");
        CHECK(mk1.refs == 1 && mk2.refs == 2,
              "R1#6a SetMoniker must move `next` before old.reset (mk1=%ld mk2=%ld)", (long)mk1.refs, (long)mk2.refs);
    }
    hr = IOleObject_SetMoniker(ole, 0, NULL);
    CHECK(SUCCEEDED(hr) && mk2.refs == 1, "R1#6a SetMoniker(NULL) drops mk2 to 1 (refs=%ld)", (long)mk2.refs);

    /* R1#6b: GetMoniker SEH in cur->AddRef() must NOT leak `cur` shared_ptr */
    WmpMockUnk mk3 = { &g_wmu_vtbl, 1, 0, 0 };
    IOleObject_SetMoniker(ole, 0, (IMoniker *)&mk3);
    mk3.raise_addref = 1;
    IMoniker *got_mk = NULL;
    g_seh_caught = 0;
    InterlockedExchange(&g_seh_armed, 1);
    if (setjmp(g_seh_jb) == 0) {
        IOleObject_GetMoniker(ole, 0, 0, &got_mk);
        InterlockedExchange(&g_seh_armed, 0);
        CHECK(0, "R1#6b expected SEH from mk3::AddRef in GetMoniker");
    } else {
        CHECK(g_seh_caught == TEST_SEH_CODE, "R1#6b GetMoniker SEH caught");
    }
    IOleObject_SetMoniker(ole, 0, NULL);
    CHECK(mk3.refs == 1, "R1#6b GetMoniker SEH must not leak moniker shared_ptr (mk3.refs=%ld)", (long)mk3.refs);

    /* R1#6c: WmpEnumStatData::Next SEH on 2nd sink AddRef must not leak 1st sink or entry shared_ptr */
    WmpMockUnk s1 = { &g_wmu_vtbl, 1, 0, 0 };
    WmpMockUnk s2 = { &g_wmu_vtbl, 1, 0, 0 };
    DWORD c1 = 0, c2 = 0;
    IOleObject_Advise(ole, (IAdviseSink *)&s1, &c1);
    IOleObject_Advise(ole, (IAdviseSink *)&s2, &c2);
    IEnumSTATDATA *esd = NULL;
    hr = IOleObject_EnumAdvise(ole, &esd);
    CHECK(SUCCEEDED(hr) && esd, "WMP EnumAdvise hr=0x%lx", (unsigned long)hr);
    if (esd) {
        LONG s1_before = s1.refs;
        s2.raise_addref = 1;
        STATDATA out_sd[2];
        memset(out_sd, 0, sizeof out_sd);
        ULONG fetched = 0;
        g_seh_caught = 0;
        InterlockedExchange(&g_seh_armed, 1);
        if (setjmp(g_seh_jb) == 0) {
            IEnumSTATDATA_Next(esd, 2, out_sd, &fetched);
            InterlockedExchange(&g_seh_armed, 0);
            CHECK(0, "R1#6c expected SEH from s2::AddRef in WmpEnumStatData::Next");
        } else {
            CHECK(g_seh_caught == TEST_SEH_CODE, "R1#6c WmpEnumStatData::Next SEH caught");
            CHECK(s1.refs == s1_before,
                  "R1#6c WmpEnumStatData::Next SEH must release staged s1 (before=%ld after=%ld)",
                  (long)s1_before, (long)s1.refs);
        }
        s2.raise_addref = 0;
        IEnumSTATDATA_Release(esd);
    }
    IOleObject_Unadvise(ole, c1);
    IOleObject_Unadvise(ole, c2);
    IOleObject_Release(ole);
    CHECK(s1.refs == 1 && s2.refs == 1, "R1#6c WMP sinks fully released (s1=%ld s2=%ld)", (long)s1.refs, (long)s2.refs);
}

static void test_seh_unwind_leaks(void)
{
    g_wd_stage = "seh_leaks";
    /* 7a. CopyCaptureFile SEH unwind closes hsrc & hdst */
    ICaptureGraphBuilder2 *cgb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CaptureGraphBuilder2_t, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_ICaptureGraphBuilder2_t, (void **)&cgb);
    CHECK(SUCCEEDED(hr) && cgb, "Create CaptureGraphBuilder2 hr=0x%lx", (unsigned long)hr);
    if (cgb) {
        WCHAR dir[MAX_PATH], src_p[MAX_PATH], dst_p[MAX_PATH];
        GetTempPathW(MAX_PATH, dir);
        GetTempFileNameW(dir, L"h14", 0, src_p);
        GetTempFileNameW(dir, L"h14", 0, dst_p);
        HANDLE hf = CreateFileW(src_p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "ABCDEFGH", 8, &wr, NULL);
            CloseHandle(hf);
        }
        RaisingProgCb cb = { g_rpc_vtbl, 1 };
        g_seh_caught = 0;
        InterlockedExchange(&g_seh_armed, 1);
        if (setjmp(g_seh_jb) == 0) {
            ICaptureGraphBuilder2_CopyCaptureFile(cgb, src_p, dst_p, 0, (IAMCopyCaptureFileProgress *)&cb);
            InterlockedExchange(&g_seh_armed, 0);
            CHECK(0, "H14G-45 expected SEH from CopyCaptureFile progress callback");
        } else {
            CHECK(g_seh_caught == TEST_SEH_CODE, "H14G-45 CopyCaptureFile caught SEH");
            /* If hsrc or hdst leaked, exclusive open (share=0) fails with ERROR_SHARING_VIOLATION! */
            HANDLE hcheck_src = CreateFileW(src_p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            HANDLE hcheck_dst = CreateFileW(dst_p, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hcheck_src != INVALID_HANDLE_VALUE, "H14G-45 CopyCaptureFile hsrc closed on SEH (gle=%lu)", (unsigned long)GetLastError());
            CHECK(hcheck_dst != INVALID_HANDLE_VALUE, "H14G-45 CopyCaptureFile hdst closed on SEH (gle=%lu)", (unsigned long)GetLastError());
            if (hcheck_src != INVALID_HANDLE_VALUE) CloseHandle(hcheck_src);
            if (hcheck_dst != INVALID_HANDLE_VALUE) CloseHandle(hcheck_dst);
        }
        DeleteFileW(src_p);
        DeleteFileW(dst_p);
        ICaptureGraphBuilder2_Release(cgb);
    }

    /* 7b. AudioRenderer::PersistPropBagTearOff::Save probes slot 4 (not just 0..2) */
    IBaseFilter *dsr = NULL;
    hr = CoCreateInstance(&CLSID_DSoundRender_t, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&dsr);
    if (SUCCEEDED(hr) && dsr) {
        T_IPersistPropertyBag *ppb = NULL;
        if (SUCCEEDED(IBaseFilter_QueryInterface(dsr, &IID_IPersistPropertyBag_t, (void **)&ppb)) && ppb) {
            /* Allocate a 2-page block where vtable sits at the very end of page 1 (only 3 slots readable, slot 4 is NOACCESS!) */
            BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pages) {
                DWORD oldp = 0;
                VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
                void **vt = (void **)(pages + 4096 - 3 * sizeof(void *));
                vt[0] = (void *)canary_qi;
                vt[1] = (void *)canary_addref;
                vt[2] = (void *)canary_release;
                struct { void **lpVtbl; } bad_bag = { vt };
                g_seh_caught = 0;
                InterlockedExchange(&g_seh_armed, 1);
                if (setjmp(g_seh_jb) == 0) {
                    hr = ppb->lpVtbl->Save(ppb, &bad_bag, FALSE, FALSE);
                    InterlockedExchange(&g_seh_armed, 0);
                    CHECK(hr == E_POINTER, "H14G-45 AudioRenderer::Save 3-slot bag = 0x%lx (expected E_POINTER)", (unsigned long)hr);
                } else {
                    CHECK(0, "H14G-45 AudioRenderer::Save faulted (0x%lx) reading unprobed slot 4!", (unsigned long)g_seh_caught);
                }
                VirtualFree(pages, 0, MEM_RELEASE);
            }
            /* R1#3: direct longjmp out of bag->Write must NOT leave a stack &v pointer in tt_undo_stack */
            struct { const void **lpVtbl; } lj_bag = { g_ljbag_vtbl };
            int jv = setjmp(g_seh_jb);
            if (jv == 0) {
                ppb->lpVtbl->Save(ppb, &lj_bag, FALSE, FALSE);
                CHECK(0, "R1#3 expected longjmp out of AudioRenderer::Save");
            } else {
                clobber_stack_frame();
                HRESULT ihr = ppb->lpVtbl->InitNew(ppb); /* triggers tt_undo_left() after dead stack clobber */
                CHECK(SUCCEEDED(ihr), "R1#3 lazy tt_undo_left after longjmp in AudioRenderer::Save (hr=0x%lx)", (unsigned long)ihr);
            }
            ppb->lpVtbl->Release(ppb);
        }
        IBaseFilter_Release(dsr);
    }

    /* 7c. DeviceMonikerImpl::IsEqual SEH unwind must not leak self refcount */
    ICreateDevEnum *cde = NULL;
    hr = CoCreateInstance(&CLSID_SystemDeviceEnum_t, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&cde);
    if (SUCCEEDED(hr) && cde) {
        IEnumMoniker *em = NULL;
        if (ICreateDevEnum_CreateClassEnumerator(cde, &CLSID_AudioRendererCategory_t, &em, 0) == S_OK && em) {
            IMoniker *mk = NULL;
            HRESULT nhr = IEnumMoniker_Next(em, 1, &mk, NULL);
            IEnumMoniker_Release(em); /* drop enumerator's own ref so mk baseline refcount is 1 */
            if (nhr == S_OK && mk) {
                for (int i = 0; i < 24; i++) g_rmk_vtbl[i] = (void *)rmk_stub;
                g_rmk_vtbl[0] = (void *)rmk_qi;
                g_rmk_vtbl[1] = (void *)rmk_addref;
                g_rmk_vtbl[2] = (void *)rmk_release;
                g_rmk_vtbl[20] = (void *)rmk_get_dn;
                RaisingMoniker rmk = { g_rmk_vtbl, 1 };
                g_seh_caught = 0;
                InterlockedExchange(&g_seh_armed, 1);
                if (setjmp(g_seh_jb) == 0) {
                    IMoniker_IsEqual(mk, (IMoniker *)&rmk);
                    InterlockedExchange(&g_seh_armed, 0);
                    CHECK(0, "H14G-45 expected SEH from DeviceMoniker::IsEqual");
                } else {
                    CHECK(g_seh_caught == TEST_SEH_CODE, "H14G-45 DeviceMoniker::IsEqual caught SEH");
                    ULONG rem = IMoniker_Release(mk);
                    mk = NULL;
                    CHECK(rem == 0, "H14G-45 DeviceMoniker::IsEqual leaked self refcount on SEH (rem=%lu)", (unsigned long)rem);
                }
                if (mk) IMoniker_Release(mk);
            }
        }
        ICreateDevEnum_Release(cde);
    }
}

int main(void)
{
    HANDLE wd = start_watchdog(10000);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_amstream_fixes();
    test_dirty_out_and_reentrant_graph();
    test_output_pin_dtor();
    test_smarttee_unprobed_pbformat();
    test_vmr9_copy_rows_and_alloc_helper();
    test_basic_video_and_evr();
    test_seh_unwind_leaks();
    test_wmp_ole_seh_safety();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    stop_watchdog(wd);

    printf("TEST_H14G_DSHOW_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H14G_DSHOW_1440 OK\n");
        return 0;
    }
    return 1;
}
