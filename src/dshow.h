/*
 * DirectShow (quartz.dll, qedit.dll): interfaces in the SDK's vtable order (strmif.h, control.h, vmr9.h,
 * qedit.h) and the base classes the filters share (src/dshow_base.cpp): filters, pins, the memory
 * allocator and its samples, media type helpers, enumerators, the system reference clock and a table
 * of the Win32 functions the renderers call. The filter graph manager is src/quartz.cpp, the source
 * and the FFmpeg splitter src/dshow_source.cpp, the renderers src/dshow_render.cpp, the sample
 * grabber src/qedit.cpp.
 *
 * Interfaces Titania calls on objects from applications (pins, filters, allocators, samples, clocks,
 * callbacks) are declared outside anonymous namespaces (CLAUDE.md).
 */
#pragma once
#include "mf.h"
#include "oleauto.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/io_threads.h"
#include "util/sent_messages.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include <pthread.h>
#include <vector>
#include <string>

extern bool tt_process_is_terminating(void);
extern bool tt_process_only_exiter(void);

typedef double REFTIME;
typedef LONG_PTR OAHWND, OAEVENT;
typedef LONG OAFilterState;
typedef DWORD COLORREF_;
#define DSW(s) ((const WCHAR *)u##s)

/* ---- HRESULTs (vfwmsgs.h) ---- */
constexpr HRESULT VFW_E_INVALIDMEDIATYPE = (HRESULT)0x80040200, VFW_E_NEED_OWNER = (HRESULT)0x80040202,
    VFW_E_ALREADY_CONNECTED = (HRESULT)0x80040204, VFW_E_NO_ACCEPTABLE_TYPES = (HRESULT)0x80040207,
    VFW_E_INVALID_DIRECTION = (HRESULT)0x80040208, VFW_E_NOT_CONNECTED = (HRESULT)0x80040209,
    VFW_E_NO_ALLOCATOR = (HRESULT)0x8004020A, VFW_E_BUFFER_OVERFLOW = (HRESULT)0x8004020D,
    VFW_E_BADALIGN = (HRESULT)0x8004020E, VFW_E_ALREADY_COMMITTED = (HRESULT)0x8004020F,
    VFW_E_BUFFERS_OUTSTANDING = (HRESULT)0x80040210, VFW_E_NOT_COMMITTED = (HRESULT)0x80040211,
    VFW_E_SIZENOTSET = (HRESULT)0x80040212, VFW_E_NO_CLOCK = (HRESULT)0x80040213, VFW_E_NOT_FOUND = (HRESULT)0x80040216,
    VFW_E_CANNOT_CONNECT = (HRESULT)0x80040217, VFW_E_CANNOT_RENDER = (HRESULT)0x80040218,
    VFW_E_NOT_STOPPED = (HRESULT)0x80040224, VFW_E_WRONG_STATE = (HRESULT)0x80040227,
    VFW_E_START_TIME_AFTER_END = (HRESULT)0x80040228, VFW_E_INVALID_RECT = (HRESULT)0x80040229,
    VFW_E_TYPE_NOT_ACCEPTED = (HRESULT)0x8004022A, VFW_E_SAMPLE_REJECTED = (HRESULT)0x8004022B,
    VFW_E_SAMPLE_REJECTED_EOS = (HRESULT)0x8004022C, VFW_S_DUPLICATE_NAME = (HRESULT)0x0004022D,
    VFW_E_DUPLICATE_NAME = (HRESULT)0x8004022D, VFW_E_TIMEOUT = (HRESULT)0x8004022E,
    VFW_E_TIME_ALREADY_PASSED = (HRESULT)0x80040233, VFW_S_STATE_INTERMEDIATE = (HRESULT)0x00040237,
    VFW_E_NO_ADVISE_SET = (HRESULT)0x80040239, VFW_E_UNKNOWN_FILE_TYPE = (HRESULT)0x80040240,
    VFW_S_PARTIAL_RENDER = (HRESULT)0x00040242, VFW_E_INVALID_FILE_FORMAT = (HRESULT)0x8004022F,
    VFW_S_VIDEO_NOT_RENDERED = (HRESULT)0x00040257, VFW_S_AUDIO_NOT_RENDERED = (HRESULT)0x00040258,
    VFW_E_NOT_IN_GRAPH = (HRESULT)0x8004025F, VFW_E_UNSUPPORTED_STREAM = (HRESULT)0x80040265,
    VFW_E_SAMPLE_TIME_NOT_SET_ = (HRESULT)0x80040249, VFW_S_NO_MORE_ITEMS = (HRESULT)0x00040103, VFW_E_ENUM_OUT_OF_SYNC = (HRESULT)0x80040203,
    VFW_E_NO_AUDIO_HARDWARE = (HRESULT)0x80040256, VFW_E_NO_TIME_FORMAT_SET = (HRESULT)0x80040252,
    VFW_E_VMR_NOT_IN_MIXER_MODE = (HRESULT)0x80040296, VFW_E_VMR_NO_AP_SUPPLIED = (HRESULT)0x80040297,
    E_ABORT = (HRESULT)0x80004004, E_UNEXPECTED = (HRESULT)0x8000FFFF;

/* ---- event codes (evcode.h) ---- */
enum : LONG {
    EC_COMPLETE = 0x01, EC_USERABORT = 0x02, EC_ERRORABORT = 0x03, EC_TIME = 0x04, EC_REPAINT = 0x05,
    EC_STREAM_ERROR_STOPPED = 0x06, EC_STREAM_ERROR_STILLPLAYING = 0x07, EC_ERROR_STILLPLAYING = 0x08,
    EC_VIDEO_SIZE_CHANGED = 0x0A, EC_SHUTTING_DOWN = 0x0C, EC_CLOCK_CHANGED = 0x0D, EC_PAUSED = 0x0E,
    EC_ACTIVATE = 0x13, EC_NEED_RESTART = 0x14, EC_WINDOW_DESTROYED = 0x15, EC_DISPLAY_CHANGED = 0x16,
    EC_STARVATION = 0x17, EC_STEP_COMPLETE = 0x24, EC_CLOCK_UNSET = 0x51, EC_VMR_RENDERDEVICE_SET = 0x53,
};

enum FILTER_STATE { State_Stopped = 0, State_Paused = 1, State_Running = 2 };
enum PIN_DIRECTION { PINDIR_INPUT = 0, PINDIR_OUTPUT = 1 };

/* ---- GUIDs (uuids.h) ---- */
#define DS_FOURCC(name, fcc) TT_GUID(name, fcc, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71)
DS_FOURCC(MEDIATYPE_Video, 0x73646976);
DS_FOURCC(MEDIATYPE_Audio, 0x73647561);
TT_GUID(MEDIATYPE_Stream, 0xe436eb83, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_RGB8, 0xe436eb7a, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_RGB565, 0xe436eb7b, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_RGB555, 0xe436eb7c, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_RGB24, 0xe436eb7d, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_RGB32, 0xe436eb7e, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_ARGB32, 0x773c9ac0, 0x3274, 0x11d0, 0xb7, 0x24, 0x00, 0xaa, 0x00, 0x6c, 0x1a, 0x01);
TT_GUID(MEDIASUBTYPE_Avi, 0xe436eb88, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_MPEG1System, 0xe436eb84, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_WAVE, 0xe436eb8b, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(MEDIASUBTYPE_Asf, 0x3db80f90, 0x9412, 0x11d1, 0xad, 0xed, 0x00, 0x00, 0xf8, 0x75, 0x4b, 0x99);
DS_FOURCC(MEDIASUBTYPE_YUY2, 0x32595559);
DS_FOURCC(MEDIASUBTYPE_YV12, 0x32315659);
DS_FOURCC(MEDIASUBTYPE_NV12, 0x3231564E);
DS_FOURCC(MEDIASUBTYPE_IYUV, 0x56555949);
DS_FOURCC(MEDIASUBTYPE_I420, 0x30323449);
DS_FOURCC(MEDIASUBTYPE_PCM, 0x00000001);
DS_FOURCC(MEDIASUBTYPE_IEEE_FLOAT, 0x00000003);
DS_FOURCC(MEDIASUBTYPE_MPEG1AudioPayload, 0x00000050);
TT_GUID(FORMAT_VideoInfo, 0x05589f80, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
TT_GUID(FORMAT_MPEGVideo, 0x05589f82, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
TT_GUID(FORMAT_VideoInfo2, 0xf72a76a0, 0xeb0a, 0x11d0, 0xac, 0xe4, 0x00, 0x00, 0xc0, 0xcc, 0x16, 0xba);
TT_GUID(TIME_FORMAT_MEDIA_TIME, 0x7b785574, 0x8c82, 0x11cf, 0xbc, 0x0c, 0x00, 0xaa, 0x00, 0xac, 0x74, 0xf6);
TT_GUID(TIME_FORMAT_BYTE, 0x7b785571, 0x8c82, 0x11cf, 0xbc, 0x0c, 0x00, 0xaa, 0x00, 0xac, 0x74, 0xf6);
TT_GUID(TIME_FORMAT_FRAME, 0x7b785570, 0x8c82, 0x11cf, 0xbc, 0x0c, 0x00, 0xaa, 0x00, 0xac, 0x74, 0xf6);

TT_GUID(IID_IPersist, 0x0000010c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDispatch_, 0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
#define DS_IID(name, a) TT_GUID(name, a, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70)
DS_IID(IID_IPin, 0x56a86891);
DS_IID(IID_IEnumPins, 0x56a86892);
DS_IID(IID_IEnumFilters, 0x56a86893);
DS_IID(IID_IBaseFilter, 0x56a86895);
DS_IID(IID_IReferenceClock, 0x56a86897);
DS_IID(IID_IMediaFilter, 0x56a86899);
DS_IID(IID_IMediaSample, 0x56a8689a);
DS_IID(IID_IMemAllocator, 0x56a8689c);
DS_IID(IID_IMemInputPin, 0x56a8689d);
DS_IID(IID_IFilterGraph, 0x56a8689f);
DS_IID(IID_IMediaEventSink, 0x56a868a2);
DS_IID(IID_IQualityControl, 0x56a868a5);
DS_IID(IID_IFileSourceFilter, 0x56a868a6);
DS_IID(IID_IGraphBuilder, 0x56a868a9);
DS_IID(IID_IAsyncReader, 0x56a868aa);
TT_GUID(IID_IEnumMediaTypes, 0x89c31040, 0x846b, 0x11ce, 0x97, 0xd3, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
TT_GUID(IID_IMediaSample2, 0x36b73884, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
TT_GUID(IID_IFilterGraph2, 0x36b73882, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
TT_GUID(IID_IMediaSeeking, 0x36b73880, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
TT_GUID(IID_IAMFilterMiscFlags, 0x2dd74950, 0xa890, 0x11d1, 0xab, 0xe8, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
#define DS_CIID(name, a) TT_GUID(name, a, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70)
DS_CIID(IID_IMediaControl, 0x56a868b1);
DS_CIID(IID_IMediaPosition, 0x56a868b2);
DS_CIID(IID_IBasicAudio, 0x56a868b3);
DS_CIID(IID_IVideoWindow, 0x56a868b4);
DS_CIID(IID_IBasicVideo, 0x56a868b5);
DS_CIID(IID_IMediaEvent, 0x56a868b6);
DS_CIID(IID_IMediaEventEx, 0x56a868c0);
TT_GUID(IID_IBasicVideo2, 0x329bb360, 0xf6ea, 0x11d1, 0x90, 0x38, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x98);
TT_GUID(IID_IVideoFrameStep, 0xe46a9787, 0x2b71, 0x444d, 0xa4, 0xb5, 0x1f, 0xab, 0x7b, 0x70, 0x8d, 0x6a);
TT_GUID(IID_IVMRFilterConfig9, 0x5a804648, 0x4f66, 0x4867, 0x9c, 0x43, 0x4f, 0x5c, 0x82, 0x2c, 0xf1, 0xb8);
TT_GUID(IID_IVMRWindowlessControl9, 0x8f537d09, 0xf85e, 0x4414, 0xb2, 0x3b, 0x50, 0x2e, 0x54, 0xc7, 0x99, 0x27);
TT_GUID(IID_IVMRSurfaceAllocatorNotify9, 0xdca3f5df, 0xbb3a, 0x4d03, 0xbd, 0x81, 0x84, 0x61, 0x4b, 0xfb, 0xfa, 0x0c);
TT_GUID(IID_IVMRFilterConfig, 0x9e5530c5, 0x7034, 0x48b4, 0xbb, 0x46, 0x0b, 0x8a, 0x6e, 0xfc, 0x8e, 0x36);
TT_GUID(IID_IVMRWindowlessControl, 0x0eb1088c, 0x4dcd, 0x46f0, 0x87, 0x8f, 0x39, 0xda, 0xe8, 0x6a, 0x51, 0xb7);
TT_GUID(IID_IEVRFilterConfig, 0x83e91e85, 0x82c1, 0x4ea7, 0x80, 0x1d, 0x85, 0xdc, 0x50, 0xb7, 0x50, 0x86);
TT_GUID(IID_ISampleGrabber, 0x6b652fff, 0x11fe, 0x4fce, 0x92, 0xad, 0x02, 0x66, 0xb5, 0xd7, 0xc7, 0x8f);

TT_GUID(CLSID_FilterGraph, 0xe436ebb3, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(CLSID_FilterGraphNoThread, 0xe436ebb8, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(CLSID_SystemClock, 0xe436ebb1, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(CLSID_AsyncReader, 0xe436ebb5, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(CLSID_MemoryAllocator, 0x1e651cc0, 0xb199, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
TT_GUID(CLSID_VideoRenderer, 0x70e102b0, 0x5556, 0x11ce, 0x97, 0xc0, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
TT_GUID(CLSID_VideoRendererDefault, 0x6bc1cffa, 0x8fc1, 0x4261, 0xac, 0x22, 0xcf, 0xb4, 0xcc, 0x38, 0xdb, 0x50);
TT_GUID(CLSID_VideoMixingRenderer, 0xb87beb7b, 0x8d29, 0x423f, 0xae, 0x4d, 0x65, 0x82, 0xc1, 0x01, 0x75, 0xac);
TT_GUID(CLSID_VideoMixingRenderer9, 0x51b4abf3, 0x748f, 0x4e3b, 0xa2, 0x76, 0xc8, 0x28, 0x33, 0x0e, 0x92, 0x6a);
TT_GUID(CLSID_EnhancedVideoRenderer, 0xfa10746c, 0x9b63, 0x4b6c, 0xbc, 0x49, 0xfc, 0x30, 0x0e, 0xa5, 0xf2, 0x56);
TT_GUID(CLSID_DSoundRender, 0x79376820, 0x07d0, 0x11cf, 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67);
TT_GUID(CLSID_AudioRender, 0xe30629d1, 0x27e5, 0x11ce, 0x87, 0x5d, 0x00, 0x60, 0x8c, 0xb7, 0x80, 0x66);
TT_GUID(CLSID_NullRenderer, 0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
TT_GUID(CLSID_SampleGrabber, 0xc1f400a0, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
/* Titania's own: the FFmpeg splitter/decoder */
TT_GUID(CLSID_TtFFmpegSplitter, 0x7d1d4b62, 0x3c6e, 0x4f0a, 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01);

/* ---- structures ---- */
struct AM_MEDIA_TYPE {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    tt::IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
};
static_assert(sizeof(AM_MEDIA_TYPE) == (TT_64 ? 88 : 72));
struct VIDEOINFOHEADER_ { RECT rcSource, rcTarget; DWORD dwBitRate, dwBitErrorRate; REFERENCE_TIME AvgTimePerFrame; BITMAPINFOHEADER_ bmiHeader; };
struct VIDEOINFOHEADER2_ {
    RECT rcSource, rcTarget; DWORD dwBitRate, dwBitErrorRate; REFERENCE_TIME AvgTimePerFrame;
    DWORD dwInterlaceFlags, dwCopyProtectFlags, dwPictAspectRatioX, dwPictAspectRatioY, dwControlFlags, dwReserved2;
    BITMAPINFOHEADER_ bmiHeader;
};
static_assert(sizeof(VIDEOINFOHEADER_) == 88 && sizeof(VIDEOINFOHEADER2_) == 112);
struct WAVEFORMATEX_DS { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; } __attribute__((packed));
struct ALLOCATOR_PROPERTIES { LONG cBuffers, cbBuffer, cbAlign, cbPrefix; };
struct IFilterGraph_;
struct IBaseFilter_;
struct FILTER_INFO { WCHAR achName[128]; IFilterGraph_ *pGraph; };
struct PIN_INFO { IBaseFilter_ *pFilter; PIN_DIRECTION dir; WCHAR achName[128]; };
struct AM_SAMPLE2_PROPERTIES {
    DWORD cbData, dwTypeSpecificFlags, dwSampleFlags; LONG lActual; REFERENCE_TIME tStart, tStop;
    DWORD dwStreamId; AM_MEDIA_TYPE *pMediaType; BYTE *pbBuffer; LONG cbBuffer;
};
enum : DWORD { AM_SAMPLE_SPLICEPOINT = 1, AM_SAMPLE_PREROLL = 2, AM_SAMPLE_DATADISCONTINUITY = 4, AM_SAMPLE_TYPECHANGED = 8,
               AM_SAMPLE_TIMEVALID = 0x10, AM_SAMPLE_STOPVALID = 0x100 };

/* ---- interfaces (strmif.h) ---- */
struct IPin_;
struct IEnumMediaTypes_;
struct IMemAllocator_;
struct IReferenceClock_ : tt::IUnknown {
    virtual HRESULT WINAPI GetTime(REFERENCE_TIME *t) = 0;
    virtual HRESULT WINAPI AdviseTime(REFERENCE_TIME base, REFERENCE_TIME offset, HANDLE event, DWORD_PTR *cookie) = 0;
    virtual HRESULT WINAPI AdvisePeriodic(REFERENCE_TIME start, REFERENCE_TIME period, HANDLE sem, DWORD_PTR *cookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD_PTR cookie) = 0;
};
struct IEnumPins_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, IPin_ **pins, ULONG *got) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumPins_ **out) = 0;
};
struct IEnumMediaTypes_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, AM_MEDIA_TYPE **types, ULONG *got) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumMediaTypes_ **out) = 0;
};
struct IPin_ : tt::IUnknown {
    virtual HRESULT WINAPI Connect(IPin_ *receiver, const AM_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI ReceiveConnection(IPin_ *connector, const AM_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI Disconnect() = 0;
    virtual HRESULT WINAPI ConnectedTo(IPin_ **pin) = 0;
    virtual HRESULT WINAPI ConnectionMediaType(AM_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI QueryPinInfo(PIN_INFO *info) = 0;
    virtual HRESULT WINAPI QueryDirection(PIN_DIRECTION *dir) = 0;
    virtual HRESULT WINAPI QueryId(WCHAR **id) = 0;
    virtual HRESULT WINAPI QueryAccept(const AM_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI EnumMediaTypes(IEnumMediaTypes_ **out) = 0;
    virtual HRESULT WINAPI QueryInternalConnections(IPin_ **pins, ULONG *n) = 0;
    virtual HRESULT WINAPI EndOfStream() = 0;
    virtual HRESULT WINAPI BeginFlush() = 0;
    virtual HRESULT WINAPI EndFlush() = 0;
    virtual HRESULT WINAPI NewSegment(REFERENCE_TIME start, REFERENCE_TIME stop, double rate) = 0;
};
struct IPersist_ : tt::IUnknown { virtual HRESULT WINAPI GetClassID(GUID *clsid) = 0; };
struct IPersistStream_ : IPersist_ {
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *pStm) = 0;
    virtual HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) = 0;
};
struct IMediaFilter_ : IPersist_ {
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Run(REFERENCE_TIME start) = 0;
    virtual HRESULT WINAPI GetState(DWORD ms, FILTER_STATE *state) = 0;
    virtual HRESULT WINAPI SetSyncSource(IReferenceClock_ *clock) = 0;
    virtual HRESULT WINAPI GetSyncSource(IReferenceClock_ **clock) = 0;
};
struct IBaseFilter_ : IMediaFilter_ {
    virtual HRESULT WINAPI EnumPins(IEnumPins_ **out) = 0;
    virtual HRESULT WINAPI FindPin(const WCHAR *id, IPin_ **pin) = 0;
    virtual HRESULT WINAPI QueryFilterInfo(FILTER_INFO *info) = 0;
    virtual HRESULT WINAPI JoinFilterGraph(IFilterGraph_ *graph, const WCHAR *name) = 0;
    virtual HRESULT WINAPI QueryVendorInfo(WCHAR **info) = 0;
};
struct IEnumFilters_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, IBaseFilter_ **filters, ULONG *got) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumFilters_ **out) = 0;
};
struct IFilterGraph_ : tt::IUnknown {
    virtual HRESULT WINAPI AddFilter(IBaseFilter_ *filter, const WCHAR *name) = 0;
    virtual HRESULT WINAPI RemoveFilter(IBaseFilter_ *filter) = 0;
    virtual HRESULT WINAPI EnumFilters(IEnumFilters_ **out) = 0;
    virtual HRESULT WINAPI FindFilterByName(const WCHAR *name, IBaseFilter_ **filter) = 0;
    virtual HRESULT WINAPI ConnectDirect(IPin_ *out, IPin_ *in, const AM_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI Reconnect(IPin_ *pin) = 0;
    virtual HRESULT WINAPI Disconnect(IPin_ *pin) = 0;
    virtual HRESULT WINAPI SetDefaultSyncSource() = 0;
};
struct IGraphBuilder_ : IFilterGraph_ {
    virtual HRESULT WINAPI Connect(IPin_ *out, IPin_ *in) = 0;
    virtual HRESULT WINAPI Render(IPin_ *out) = 0;
    virtual HRESULT WINAPI RenderFile(const WCHAR *file, const WCHAR *playlist) = 0;
    virtual HRESULT WINAPI AddSourceFilter(const WCHAR *file, const WCHAR *name, IBaseFilter_ **filter) = 0;
    virtual HRESULT WINAPI SetLogFile(DWORD_PTR file) = 0;
    virtual HRESULT WINAPI Abort() = 0;
    virtual HRESULT WINAPI ShouldOperationContinue() = 0;
};
struct IFilterGraph2_ : IGraphBuilder_ {
    virtual HRESULT WINAPI AddSourceFilterForMoniker(tt::IUnknown *moniker, tt::IUnknown *ctx, const WCHAR *name, IBaseFilter_ **filter) = 0;
    virtual HRESULT WINAPI ReconnectEx(IPin_ *pin, const AM_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI RenderEx(IPin_ *pin, DWORD flags, DWORD *ctx) = 0;
};
struct IMediaSample_ : tt::IUnknown {
    virtual HRESULT WINAPI GetPointer(BYTE **p) = 0;
    virtual LONG WINAPI GetSize() = 0;
    virtual HRESULT WINAPI GetTime(REFERENCE_TIME *start, REFERENCE_TIME *end) = 0;
    virtual HRESULT WINAPI SetTime(REFERENCE_TIME *start, REFERENCE_TIME *end) = 0;
    virtual HRESULT WINAPI IsSyncPoint() = 0;
    virtual HRESULT WINAPI SetSyncPoint(BOOL v) = 0;
    virtual HRESULT WINAPI IsPreroll() = 0;
    virtual HRESULT WINAPI SetPreroll(BOOL v) = 0;
    virtual LONG WINAPI GetActualDataLength() = 0;
    virtual HRESULT WINAPI SetActualDataLength(LONG n) = 0;
    virtual HRESULT WINAPI GetMediaType(AM_MEDIA_TYPE **mt) = 0;
    virtual HRESULT WINAPI SetMediaType(AM_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI IsDiscontinuity() = 0;
    virtual HRESULT WINAPI SetDiscontinuity(BOOL v) = 0;
    virtual HRESULT WINAPI GetMediaTime(LONGLONG *start, LONGLONG *end) = 0;
    virtual HRESULT WINAPI SetMediaTime(LONGLONG *start, LONGLONG *end) = 0;
};
struct IMediaSample2_ : IMediaSample_ {
    virtual HRESULT WINAPI GetProperties(DWORD size, BYTE *props) = 0;
    virtual HRESULT WINAPI SetProperties(DWORD size, const BYTE *props) = 0;
};
struct IMemAllocator_ : tt::IUnknown {
    virtual HRESULT WINAPI SetProperties(ALLOCATOR_PROPERTIES *req, ALLOCATOR_PROPERTIES *actual) = 0;
    virtual HRESULT WINAPI GetProperties(ALLOCATOR_PROPERTIES *props) = 0;
    virtual HRESULT WINAPI Commit() = 0;
    virtual HRESULT WINAPI Decommit() = 0;
    virtual HRESULT WINAPI GetBuffer(IMediaSample_ **sample, REFERENCE_TIME *start, REFERENCE_TIME *end, DWORD flags) = 0;
    virtual HRESULT WINAPI ReleaseBuffer(IMediaSample_ *sample) = 0;
};
struct IMemInputPin_ : tt::IUnknown {
    virtual HRESULT WINAPI GetAllocator(IMemAllocator_ **alloc) = 0;
    virtual HRESULT WINAPI NotifyAllocator(IMemAllocator_ *alloc, BOOL readonly) = 0;
    virtual HRESULT WINAPI GetAllocatorRequirements(ALLOCATOR_PROPERTIES *props) = 0;
    virtual HRESULT WINAPI Receive(IMediaSample_ *sample) = 0;
    virtual HRESULT WINAPI ReceiveMultiple(IMediaSample_ **samples, LONG n, LONG *done) = 0;
    virtual HRESULT WINAPI ReceiveCanBlock() = 0;
};
struct IAsyncReader_ : tt::IUnknown {
    virtual HRESULT WINAPI RequestAllocator(IMemAllocator_ *preferred, ALLOCATOR_PROPERTIES *props, IMemAllocator_ **actual) = 0;
    virtual HRESULT WINAPI Request(IMediaSample_ *sample, DWORD_PTR user) = 0;
    virtual HRESULT WINAPI WaitForNext(DWORD timeout, IMediaSample_ **sample, DWORD_PTR *user) = 0;
    virtual HRESULT WINAPI SyncReadAligned(IMediaSample_ *sample) = 0;
    virtual HRESULT WINAPI SyncRead(LONGLONG pos, LONG len, BYTE *buf) = 0;
    virtual HRESULT WINAPI Length(LONGLONG *total, LONGLONG *available) = 0;
    virtual HRESULT WINAPI BeginFlush() = 0;
    virtual HRESULT WINAPI EndFlush() = 0;
};
struct IFileSourceFilter_ : tt::IUnknown {
    virtual HRESULT WINAPI Load(const WCHAR *file, const AM_MEDIA_TYPE *mt) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **file, AM_MEDIA_TYPE *mt) = 0;
};
struct IMediaEventSink_ : tt::IUnknown {
    virtual HRESULT WINAPI Notify(LONG code, LONG_PTR p1, LONG_PTR p2) = 0;
};
struct Quality_ {
    int Type;
    LONG Proportion;
    REFERENCE_TIME Late;
    REFERENCE_TIME TimeStamp;
};
static_assert(sizeof(Quality_) == 24, "Quality_ ABI layout");
struct IQualityControl_ : tt::IUnknown {
    virtual HRESULT WINAPI Notify(IBaseFilter_ *pSelf, Quality_ q) = 0;
    virtual HRESULT WINAPI SetSink(IQualityControl_ *piqc) = 0;
};
struct IAMFilterMiscFlags_ : tt::IUnknown {
    virtual ULONG WINAPI GetMiscFlags() = 0;
};
struct IMediaSeeking_ : tt::IUnknown {
    virtual HRESULT WINAPI GetCapabilities(DWORD *caps) = 0;
    virtual HRESULT WINAPI CheckCapabilities(DWORD *caps) = 0;
    virtual HRESULT WINAPI IsFormatSupported(const GUID *fmt) = 0;
    virtual HRESULT WINAPI QueryPreferredFormat(GUID *fmt) = 0;
    virtual HRESULT WINAPI GetTimeFormat(GUID *fmt) = 0;
    virtual HRESULT WINAPI IsUsingTimeFormat(const GUID *fmt) = 0;
    virtual HRESULT WINAPI SetTimeFormat(const GUID *fmt) = 0;
    virtual HRESULT WINAPI GetDuration(LONGLONG *d) = 0;
    virtual HRESULT WINAPI GetStopPosition(LONGLONG *stop) = 0;
    virtual HRESULT WINAPI GetCurrentPosition(LONGLONG *cur) = 0;
    virtual HRESULT WINAPI ConvertTimeFormat(LONGLONG *target, const GUID *target_fmt, LONGLONG src, const GUID *src_fmt) = 0;
    virtual HRESULT WINAPI SetPositions(LONGLONG *cur, DWORD cur_flags, LONGLONG *stop, DWORD stop_flags) = 0;
    virtual HRESULT WINAPI GetPositions(LONGLONG *cur, LONGLONG *stop) = 0;
    virtual HRESULT WINAPI GetAvailable(LONGLONG *earliest, LONGLONG *latest) = 0;
    virtual HRESULT WINAPI SetRate(double rate) = 0;
    virtual HRESULT WINAPI GetRate(double *rate) = 0;
    virtual HRESULT WINAPI GetPreroll(LONGLONG *preroll) = 0;
};
enum : DWORD { AM_SEEKING_CanSeekAbsolute = 1, AM_SEEKING_CanSeekForwards = 2, AM_SEEKING_CanSeekBackwards = 4,
               AM_SEEKING_CanGetCurrentPos = 8, AM_SEEKING_CanGetStopPos = 0x10, AM_SEEKING_CanGetDuration = 0x20,
               AM_SEEKING_CanPlayBackwards = 0x40, AM_SEEKING_CanDoSegments = 0x80, AM_SEEKING_Source = 0x100 };
enum : DWORD { AM_SEEKING_NoPositioning = 0, AM_SEEKING_AbsolutePositioning = 1, AM_SEEKING_RelativePositioning = 2,
               AM_SEEKING_IncrementalPositioning = 3, AM_SEEKING_PositioningBitsMask = 3, AM_SEEKING_SeekToKeyFrame = 4,
               AM_SEEKING_ReturnTime = 8 };

/* ---- control.h (IDispatch-based) ---- */
struct IMediaControl_ : IDispatch {
    virtual HRESULT WINAPI Run() = 0;
    virtual HRESULT WINAPI Pause() = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI GetState(LONG ms, OAFilterState *state) = 0;
    virtual HRESULT WINAPI RenderFile(BSTR file) = 0;
    virtual HRESULT WINAPI AddSourceFilter(BSTR file, IDispatch **out) = 0;
    virtual HRESULT WINAPI get_FilterCollection(IDispatch **out) = 0;
    virtual HRESULT WINAPI get_RegFilterCollection(IDispatch **out) = 0;
    virtual HRESULT WINAPI StopWhenReady() = 0;
};
struct IMediaEventEx_ : IDispatch {
    virtual HRESULT WINAPI GetEventHandle(OAEVENT *h) = 0;
    virtual HRESULT WINAPI GetEvent(LONG *code, LONG_PTR *p1, LONG_PTR *p2, LONG ms) = 0;
    virtual HRESULT WINAPI WaitForCompletion(LONG ms, LONG *code) = 0;
    virtual HRESULT WINAPI CancelDefaultHandling(LONG code) = 0;
    virtual HRESULT WINAPI RestoreDefaultHandling(LONG code) = 0;
    virtual HRESULT WINAPI FreeEventParams(LONG code, LONG_PTR p1, LONG_PTR p2) = 0;
    /* IMediaEventEx */
    virtual HRESULT WINAPI SetNotifyWindow(OAHWND hwnd, LONG msg, LONG_PTR inst) = 0;
    virtual HRESULT WINAPI SetNotifyFlags(LONG flags) = 0;
    virtual HRESULT WINAPI GetNotifyFlags(LONG *flags) = 0;
};
struct IMediaPosition_ : IDispatch {
    virtual HRESULT WINAPI get_Duration(REFTIME *t) = 0;
    virtual HRESULT WINAPI put_CurrentPosition(REFTIME t) = 0;
    virtual HRESULT WINAPI get_CurrentPosition(REFTIME *t) = 0;
    virtual HRESULT WINAPI get_StopTime(REFTIME *t) = 0;
    virtual HRESULT WINAPI put_StopTime(REFTIME t) = 0;
    virtual HRESULT WINAPI get_PrerollTime(REFTIME *t) = 0;
    virtual HRESULT WINAPI put_PrerollTime(REFTIME t) = 0;
    virtual HRESULT WINAPI put_Rate(double r) = 0;
    virtual HRESULT WINAPI get_Rate(double *r) = 0;
    virtual HRESULT WINAPI CanSeekForward(LONG *v) = 0;
    virtual HRESULT WINAPI CanSeekBackward(LONG *v) = 0;
};
struct IBasicAudio_ : IDispatch {
    virtual HRESULT WINAPI put_Volume(LONG v) = 0;
    virtual HRESULT WINAPI get_Volume(LONG *v) = 0;
    virtual HRESULT WINAPI put_Balance(LONG v) = 0;
    virtual HRESULT WINAPI get_Balance(LONG *v) = 0;
};
struct IBasicVideo_ : IDispatch {
    virtual HRESULT WINAPI get_AvgTimePerFrame(REFTIME *t) = 0;
    virtual HRESULT WINAPI get_BitRate(LONG *v) = 0;
    virtual HRESULT WINAPI get_BitErrorRate(LONG *v) = 0;
    virtual HRESULT WINAPI get_VideoWidth(LONG *v) = 0;
    virtual HRESULT WINAPI get_VideoHeight(LONG *v) = 0;
    virtual HRESULT WINAPI put_SourceLeft(LONG v) = 0;
    virtual HRESULT WINAPI get_SourceLeft(LONG *v) = 0;
    virtual HRESULT WINAPI put_SourceWidth(LONG v) = 0;
    virtual HRESULT WINAPI get_SourceWidth(LONG *v) = 0;
    virtual HRESULT WINAPI put_SourceTop(LONG v) = 0;
    virtual HRESULT WINAPI get_SourceTop(LONG *v) = 0;
    virtual HRESULT WINAPI put_SourceHeight(LONG v) = 0;
    virtual HRESULT WINAPI get_SourceHeight(LONG *v) = 0;
    virtual HRESULT WINAPI put_DestinationLeft(LONG v) = 0;
    virtual HRESULT WINAPI get_DestinationLeft(LONG *v) = 0;
    virtual HRESULT WINAPI put_DestinationWidth(LONG v) = 0;
    virtual HRESULT WINAPI get_DestinationWidth(LONG *v) = 0;
    virtual HRESULT WINAPI put_DestinationTop(LONG v) = 0;
    virtual HRESULT WINAPI get_DestinationTop(LONG *v) = 0;
    virtual HRESULT WINAPI put_DestinationHeight(LONG v) = 0;
    virtual HRESULT WINAPI get_DestinationHeight(LONG *v) = 0;
    virtual HRESULT WINAPI SetSourcePosition(LONG l, LONG t, LONG w, LONG h) = 0;
    virtual HRESULT WINAPI GetSourcePosition(LONG *l, LONG *t, LONG *w, LONG *h) = 0;
    virtual HRESULT WINAPI SetDefaultSourcePosition() = 0;
    virtual HRESULT WINAPI SetDestinationPosition(LONG l, LONG t, LONG w, LONG h) = 0;
    virtual HRESULT WINAPI GetDestinationPosition(LONG *l, LONG *t, LONG *w, LONG *h) = 0;
    virtual HRESULT WINAPI SetDefaultDestinationPosition() = 0;
    virtual HRESULT WINAPI GetVideoSize(LONG *w, LONG *h) = 0;
    virtual HRESULT WINAPI GetVideoPaletteEntries(LONG start, LONG n, LONG *got, LONG *pal) = 0;
    virtual HRESULT WINAPI GetCurrentImage(LONG *size, LONG *image) = 0;
    virtual HRESULT WINAPI IsUsingDefaultSource() = 0;
    virtual HRESULT WINAPI IsUsingDefaultDestination() = 0;
    /* IBasicVideo2 */
    virtual HRESULT WINAPI GetPreferredAspectRatio(LONG *x, LONG *y) = 0;
};
struct IVideoWindow_ : IDispatch {
    virtual HRESULT WINAPI put_Caption(BSTR v) = 0;
    virtual HRESULT WINAPI get_Caption(BSTR *v) = 0;
    virtual HRESULT WINAPI put_WindowStyle(LONG v) = 0;
    virtual HRESULT WINAPI get_WindowStyle(LONG *v) = 0;
    virtual HRESULT WINAPI put_WindowStyleEx(LONG v) = 0;
    virtual HRESULT WINAPI get_WindowStyleEx(LONG *v) = 0;
    virtual HRESULT WINAPI put_AutoShow(LONG v) = 0;
    virtual HRESULT WINAPI get_AutoShow(LONG *v) = 0;
    virtual HRESULT WINAPI put_WindowState(LONG v) = 0;
    virtual HRESULT WINAPI get_WindowState(LONG *v) = 0;
    virtual HRESULT WINAPI put_BackgroundPalette(LONG v) = 0;
    virtual HRESULT WINAPI get_BackgroundPalette(LONG *v) = 0;
    virtual HRESULT WINAPI put_Visible(LONG v) = 0;
    virtual HRESULT WINAPI get_Visible(LONG *v) = 0;
    virtual HRESULT WINAPI put_Left(LONG v) = 0;
    virtual HRESULT WINAPI get_Left(LONG *v) = 0;
    virtual HRESULT WINAPI put_Width(LONG v) = 0;
    virtual HRESULT WINAPI get_Width(LONG *v) = 0;
    virtual HRESULT WINAPI put_Top(LONG v) = 0;
    virtual HRESULT WINAPI get_Top(LONG *v) = 0;
    virtual HRESULT WINAPI put_Height(LONG v) = 0;
    virtual HRESULT WINAPI get_Height(LONG *v) = 0;
    virtual HRESULT WINAPI put_Owner(OAHWND v) = 0;
    virtual HRESULT WINAPI get_Owner(OAHWND *v) = 0;
    virtual HRESULT WINAPI put_MessageDrain(OAHWND v) = 0;
    virtual HRESULT WINAPI get_MessageDrain(OAHWND *v) = 0;
    virtual HRESULT WINAPI get_BorderColor(LONG *v) = 0;
    virtual HRESULT WINAPI put_BorderColor(LONG v) = 0;
    virtual HRESULT WINAPI get_FullScreenMode(LONG *v) = 0;
    virtual HRESULT WINAPI put_FullScreenMode(LONG v) = 0;
    virtual HRESULT WINAPI SetWindowForeground(LONG focus) = 0;
    virtual HRESULT WINAPI NotifyOwnerMessage(OAHWND hwnd, LONG msg, LONG_PTR wp, LONG_PTR lp) = 0;
    virtual HRESULT WINAPI SetWindowPosition(LONG l, LONG t, LONG w, LONG h) = 0;
    virtual HRESULT WINAPI GetWindowPosition(LONG *l, LONG *t, LONG *w, LONG *h) = 0;
    virtual HRESULT WINAPI GetMinIdealImageSize(LONG *w, LONG *h) = 0;
    virtual HRESULT WINAPI GetMaxIdealImageSize(LONG *w, LONG *h) = 0;
    virtual HRESULT WINAPI GetRestorePosition(LONG *l, LONG *t, LONG *w, LONG *h) = 0;
    virtual HRESULT WINAPI HideCursor(LONG hide) = 0;
    virtual HRESULT WINAPI IsCursorHidden(LONG *hidden) = 0;
};

/* ---- helpers (src/dshow_base.cpp) ---- */
namespace ds {

/* the access violation Windows quartz raises where it dereferences a NULL argument unchecked (write: 1 a store,
 * 0 a load); E_POINTER when the caller's handler continues */
HRESULT null_arg_fault(ULONG_PTR write);
/* AM_MEDIA_TYPE ownership: the format block is CoTaskMemAlloc'd, pUnk holds a reference */
void mt_free(AM_MEDIA_TYPE *mt);                                   /* FreeMediaType */
HRESULT mt_copy(AM_MEDIA_TYPE *dst, const AM_MEDIA_TYPE *src);     /* CopyMediaType into an empty dst */
AM_MEDIA_TYPE *mt_dup(const AM_MEDIA_TYPE *src);                   /* CreateMediaType (CoTaskMemAlloc'd struct) */
WINAPI void mt_delete(AM_MEDIA_TYPE *mt);                                 /* DeleteMediaType */
bool mt_match(const AM_MEDIA_TYPE *partial, const AM_MEDIA_TYPE *full);   /* GUID_NULL fields match anything */
HRESULT mt_set_format(AM_MEDIA_TYPE *mt, const GUID &fmt, const void *data, ULONG size);   /* E_OUTOFMEMORY: format left empty */
/* the BITMAPINFOHEADER of a VideoInfo/VideoInfo2 type (nullptr: neither) */
const BITMAPINFOHEADER_ *mt_bih(const AM_MEDIA_TYPE *mt);
REFERENCE_TIME mt_frame_time(const AM_MEDIA_TYPE *mt);

/* Win32 entry points the filters call (Titania's builtins) */
struct WNDCLASSW_ { UINT style; WNDPROC proc; int cls, wnd; HINSTANCE inst; HICON icon; HCURSOR cursor; HBRUSH bg; const WCHAR *menu, *name; };
struct PAINTSTRUCT_ { HDC hdc; BOOL erase; RECT rc; BOOL restore, incupdate; BYTE reserved[32]; };
struct BITMAPINFO_ { BITMAPINFOHEADER_ h; DWORD colors[3]; };
struct Win32 {
    HANDLE (WINAPI *CreateEventW)(void *, BOOL, BOOL, const WCHAR *);
    BOOL (WINAPI *SetEvent)(HANDLE);
    BOOL (WINAPI *ResetEvent)(HANDLE);
    BOOL (WINAPI *ReleaseSemaphore)(HANDLE, LONG, LONG *);
    BOOL (WINAPI *CloseHandle)(HANDLE);
    DWORD (WINAPI *WaitForSingleObject)(HANDLE, DWORD);
    HANDLE (WINAPI *CreateThread)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    DWORD (WINAPI *GetLastError)(void);
    HANDLE (WINAPI *CreateFileW)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    BOOL (WINAPI *ReadFile)(HANDLE, void *, DWORD, DWORD *, void *);
    BOOL (WINAPI *SetFilePointerEx)(HANDLE, LONGLONG, LONGLONG *, DWORD);
    BOOL (WINAPI *GetFileSizeEx)(HANDLE, LONGLONG *);
    DWORD (WINAPI *GetCurrentThreadId)(void);
    DWORD (WINAPI *GetThreadId)(HANDLE);
    ATOM (WINAPI *RegisterClassW)(const WNDCLASSW_ *);
    HWND (WINAPI *CreateWindowExW)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *);
    BOOL (WINAPI *DestroyWindow)(HWND);
    LRESULT (WINAPI *DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
    BOOL (WINAPI *GetMessageW)(MSG *, HWND, UINT, UINT);
    BOOL (WINAPI *TranslateMessage)(const MSG *);
    LRESULT (WINAPI *DispatchMessageW)(const MSG *);
    BOOL (WINAPI *PostMessageW)(HWND, UINT, WPARAM, LPARAM);
    BOOL (WINAPI *PostThreadMessageW)(DWORD, UINT, WPARAM, LPARAM);
    LRESULT (WINAPI *SendMessageW)(HWND, UINT, WPARAM, LPARAM);
    BOOL (WINAPI *IsWindow)(HWND);
    BOOL (WINAPI *IsWindowVisible)(HWND);
    BOOL (WINAPI *ShowWindow)(HWND, int);
    HWND (WINAPI *SetParent)(HWND, HWND);
    HWND (WINAPI *GetParent)(HWND);
    LONG_PTR (WINAPI *SetWindowLongPtrW)(HWND, int, LONG_PTR);
    LONG_PTR (WINAPI *GetWindowLongPtrW)(HWND, int);
    BOOL (WINAPI *SetWindowPos)(HWND, HWND, int, int, int, int, UINT);
    BOOL (WINAPI *GetWindowRect)(HWND, RECT *);
    BOOL (WINAPI *GetClientRect)(HWND, RECT *);
    BOOL (WINAPI *MapWindowPoints)(HWND, HWND, POINT *, UINT);
    BOOL (WINAPI *SetWindowTextW)(HWND, const WCHAR *);
    int (WINAPI *GetWindowTextW)(HWND, WCHAR *, int);
    BOOL (WINAPI *InvalidateRect)(HWND, const RECT *, BOOL);
    HDC (WINAPI *BeginPaint)(HWND, PAINTSTRUCT_ *);
    BOOL (WINAPI *EndPaint)(HWND, const PAINTSTRUCT_ *);
    HDC (WINAPI *GetDC)(HWND);
    int (WINAPI *ReleaseDC)(HWND, HDC);
    int (WINAPI *GetSystemMetrics)(int);
    BOOL (WINAPI *SetForegroundWindow)(HWND);
    HWND (WINAPI *SetFocus)(HWND);
    int (WINAPI *ShowCursor)(BOOL);
    int (WINAPI *StretchDIBits)(HDC, int, int, int, int, int, int, int, int, const void *, const BITMAPINFO_ *, UINT, DWORD);
    int (WINAPI *SetStretchBltMode)(HDC, int);
    BOOL (WINAPI *PatBlt)(HDC, int, int, int, int, DWORD);
    HBRUSH (WINAPI *CreateSolidBrush)(DWORD);
    void *(WINAPI *SelectObject)(HDC, void *);
    BOOL (WINAPI *DeleteObject)(void *);
    DWORD (WINAPI *timeGetTime)(void);
};
extern Win32 w32;
WINAPI void w32_load(void);

/* a Windows thread that can be joined (filters' streaming threads call into application objects) */
HANDLE thread_start(void (*fn)(void *), void *ctx);
void thread_wait(HANDLE h);
void thread_join(HANDLE h);
/* waits on `cond` for at most `ms` */
void cond_wait_ms(pthread_cond_t *cond, pthread_mutex_t *lock, DWORD ms);
extern "C" {
WINAPI uint64_t tt_qpc_fast_100ns(void);
}
inline REFERENCE_TIME now_100ns(void) { return (REFERENCE_TIME)tt_qpc_fast_100ns(); }
WCHAR *co_wcsdup(const WCHAR *s);
void *co_alloc(size_t n);
inline void wcopy(WCHAR *dst, size_t n, const WCHAR *src)
{
    size_t i = 0;
    if (src) for (; i + 1 < n && src[i]; i++) dst[i] = src[i];
    dst[i] = 0;
}
bool weq(const WCHAR *a, const WCHAR *b);

/* Unwind/terminate/re-entrancy-safe weak COM pointer pin & condvar drain (dshow_base.cpp). */
struct WeakStripe;
WeakStripe *weak_pin_enter(const void *key, tt::UnwindUndo &u);
void weak_pin_leave(WeakStripe *st, tt::UnwindUndo &u);
void weak_pin_undo(void *arg);
void weak_drain(const void *key);

template <class T>
static inline T locked_copy(pthread_mutex_t &m, const T &v)
{
    tt::UnwindLock l(m);
    return v;
}

template <class T>
static inline T *weak_addref(pthread_mutex_t *lock, T *const *slot, const void *key)
{
    tt::UnwindUndo u(nullptr, weak_pin_undo, true);
    T *p = nullptr;
    WeakStripe *st = nullptr;
    {
        tt::UnwindLock l(*lock);
        p = *slot;
        if (p) st = weak_pin_enter(key, u);
    }
    if (!p || !st) return nullptr;
    {
        tt::AppCall app;
        p->AddRef();
    }
    weak_pin_leave(st, u);
    return p;
}

#define DS_DELEGATE_UNKNOWN(outer)                                                                              \
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return (outer)->QueryInterface(iid, out); } \
    ULONG WINAPI AddRef() override { return (outer)->AddRef(); }                                                \
    ULONG WINAPI Release() override { return (outer)->Release(); }
#define DS_DISPATCH_STUBS                                                                                       \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n) return E_POINTER; *n = 0; return S_OK; }      \
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ti) override { if (ti) *ti = nullptr; return E_NOTIMPL; } \
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return E_NOTIMPL; } \
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }

/* ---- the memory allocator (CLSID_MemoryAllocator) & IDispatch typeinfo ---- */
HRESULT create_mem_allocator(IMemAllocator_ **out);
HRESULT create_dispatch_typeinfo(const GUID &iid, ITypeInfo **out);

/* ---- filters and pins ---- */
class BaseFilter;
class BasePin;
class PinQualityControl final : public IQualityControl_ {
public:
    BasePin *pin_;
    explicit PinQualityControl(BasePin *p) : pin_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Notify(IBaseFilter_ *pSelf, Quality_ q) override;
    HRESULT WINAPI SetSink(IQualityControl_ *piqc) override;
};
class BasePin : public IPin_ {
public:
    BaseFilter *filter_;
    PIN_DIRECTION dir_;
    WCHAR name_[128];
    WCHAR id_[128];
    IPin_ *peer_ = nullptr;
    AM_MEDIA_TYPE mt_ = {};
    PinQualityControl qc_{ this };
    IQualityControl_ *qc_sink_ = nullptr;   /* weak ref per DirectShow CBasePin::SetSink spec */
    BasePin(BaseFilter *f, PIN_DIRECTION d, const WCHAR *name, const WCHAR *id = nullptr);
    virtual ~BasePin();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Disconnect() override;
    HRESULT WINAPI ConnectedTo(IPin_ **pin) override;
    HRESULT WINAPI ConnectionMediaType(AM_MEDIA_TYPE *mt) override;
    HRESULT WINAPI QueryPinInfo(PIN_INFO *info) override;
    HRESULT WINAPI QueryDirection(PIN_DIRECTION *dir) override;
    HRESULT WINAPI QueryId(WCHAR **id) override;
    HRESULT WINAPI QueryAccept(const AM_MEDIA_TYPE *mt) override;
    HRESULT WINAPI EnumMediaTypes(IEnumMediaTypes_ **out) override;
    HRESULT WINAPI QueryInternalConnections(IPin_ **pins, ULONG *n) override;
    /* hooks */
    virtual HRESULT check_type(const AM_MEDIA_TYPE *mt) = 0;        /* S_OK: accepted */
    virtual HRESULT get_type(int i, AM_MEDIA_TYPE *mt) { (void)i; (void)mt; return VFW_S_NO_MORE_ITEMS; }
    virtual HRESULT query_extra(const GUID &iid, void **out) { (void)iid; *out = nullptr; return E_NOINTERFACE; }
    virtual HRESULT on_connect(IPin_ *peer) { (void)peer; return S_OK; }   /* the connection is being completed */
    virtual void on_disconnect() {}
    virtual HRESULT qc_notify(IBaseFilter_ *sender, Quality_ q);
    bool connected() const { return peer_ != nullptr; }
};
class OutputPin : public BasePin {
public:
    IMemInputPin_ *input_ = nullptr;
    IMemAllocator_ *alloc_ = nullptr;
    OutputPin(BaseFilter *f, const WCHAR *name, const WCHAR *id = nullptr) : BasePin(f, PINDIR_OUTPUT, name, id) {}
    ~OutputPin() override = default;
    [[gnu::cold]] static void destroy(void *p);
    HRESULT WINAPI Connect(IPin_ *receiver, const AM_MEDIA_TYPE *mt) override;
    HRESULT WINAPI ReceiveConnection(IPin_ *, const AM_MEDIA_TYPE *) override { return E_UNEXPECTED; }
    HRESULT WINAPI EndOfStream() override { return E_UNEXPECTED; }
    HRESULT WINAPI BeginFlush() override { return E_UNEXPECTED; }
    HRESULT WINAPI EndFlush() override { return E_UNEXPECTED; }
    HRESULT WINAPI NewSegment(REFERENCE_TIME, REFERENCE_TIME, double) override { return S_OK; }
    HRESULT WINAPI Disconnect() override;
    /* buffer requirements for the allocator negotiation */
    virtual void buffer_props(ALLOCATOR_PROPERTIES *p) { p->cBuffers = 1; p->cbBuffer = mt_.lSampleSize ? (LONG)mt_.lSampleSize : 65536; p->cbAlign = 1; p->cbPrefix = 0; }
    HRESULT on_connect(IPin_ *peer) override;   /* allocator negotiation */
    HRESULT try_connect(IPin_ *receiver, const AM_MEDIA_TYPE *mt);
    bool adopt_conn(IMemInputPin_ *in, IMemAllocator_ *a, tt::CallRefs &refs);
    bool connected_locked();
    IMemAllocator_ *pin_alloc();
    IMemInputPin_ *pin_input();
    IPin_ *pin_peer() { IPin_ *p = nullptr; return ConnectedTo(&p) >= 0 ? p : nullptr; }
    HRESULT deliver(IMediaSample_ *s);
    HRESULT deliver_eos();
    HRESULT deliver_begin_flush();
    HRESULT deliver_end_flush();
    HRESULT deliver_new_segment(REFERENCE_TIME a, REFERENCE_TIME b, double r);
    HRESULT get_buffer(IMediaSample_ **s, DWORD flags = 0);
};
class InputPin;
class MemInput final : public IMemInputPin_ {
public:
    InputPin *pin_;
    explicit MemInput(InputPin *p) : pin_(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetAllocator(IMemAllocator_ **alloc) override;
    HRESULT WINAPI NotifyAllocator(IMemAllocator_ *alloc, BOOL readonly) override;
    HRESULT WINAPI GetAllocatorRequirements(ALLOCATOR_PROPERTIES *props) override;
    HRESULT WINAPI Receive(IMediaSample_ *sample) override;
    HRESULT WINAPI ReceiveMultiple(IMediaSample_ **samples, LONG n, LONG *done) override;
    HRESULT WINAPI ReceiveCanBlock() override;
};
class InputPin : public BasePin {
public:
    MemInput mem_{ this };
    IMemAllocator_ *alloc_ = nullptr;
    bool readonly_ = false;
    bool no_allocator_ = false;
    InputPin(BaseFilter *f, const WCHAR *name, const WCHAR *id = nullptr) : BasePin(f, PINDIR_INPUT, name, id) {}
    ~InputPin();
    HRESULT WINAPI Connect(IPin_ *, const AM_MEDIA_TYPE *) override { return E_UNEXPECTED; }
    HRESULT WINAPI ReceiveConnection(IPin_ *connector, const AM_MEDIA_TYPE *mt) override;
    HRESULT WINAPI Disconnect() override;
    HRESULT WINAPI EndOfStream() override;
    HRESULT WINAPI BeginFlush() override;
    HRESULT WINAPI EndFlush() override;
    HRESULT WINAPI NewSegment(REFERENCE_TIME start, REFERENCE_TIME stop, double rate) override;
    HRESULT query_extra(const GUID &iid, void **out) override;
    virtual bool uses_memory() { return true; }   /* exposes IMemInputPin */
    virtual HRESULT allocator_requirements(ALLOCATOR_PROPERTIES *props) { (void)props; return E_NOTIMPL; }
    virtual HRESULT create_pin_allocator(IMemAllocator_ **out);
    virtual HRESULT notify_allocator(IMemAllocator_ *alloc, BOOL readonly);
    virtual HRESULT receive_can_block() { return S_OK; }
};

class BaseFilter : public IBaseFilter_ {
    struct InnerUnk final : tt::IUnknown {
        BaseFilter *self_;
        explicit InnerUnk(BaseFilter *s) : self_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            const GUID *piid = tt_refiid_ptr(iid);
            if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
            if (*piid == IID_IUnknown) {
                self_->inner_addref();
                *out = static_cast<tt::IUnknown *>(this);
                return S_OK;
            }
            return self_->inner_qi(*piid, out);
        }
        ULONG WINAPI AddRef() override { return self_->inner_addref(); }
        ULONG WINAPI Release() override { return self_->inner_release(); }
    };
    LONG refs_ = 1;
    tt::IUnknown *outer_ = nullptr;
    InnerUnk inner_{ this };
    pthread_mutex_t cond_mu_ = PTHREAD_MUTEX_INITIALIZER; /* non-recursive leaf lock paired with cond_cv_ */
    pthread_cond_t cond_cv_ = PTHREAD_COND_INITIALIZER;
    uint64_t cond_gen_ = 0;
public:
    pthread_mutex_t lock_;                 /* recursive: state, pins */
    pthread_mutex_t stream_lock_;          /* streaming calls (Receive/EndOfStream) vs. flushes */
    void cond_broadcast()
    {
        tt::ScopedLock cl(cond_mu_);
        cond_gen_++;
        pthread_cond_broadcast(&cond_cv_);
    }
    void cond_broadcast_plain()
    {
        tt_mutex_lock_plain(&cond_mu_);
        cond_gen_++;
        pthread_cond_broadcast(&cond_cv_);
        tt_mutex_unlock_plain(&cond_mu_);
    }
    /* Unwind-safe temporary full unlock of a recursive mutex that may be tracked in tt_unwind_locks.
     * Clears matching tt_unwind_locks entries atomically under NoStop while unlocked so TerminateThread
     * or SEH unwind from guest callbacks never double-unlocks or blocks in pthread_mutex_lock during unwind. */
    struct RecursiveUnwindUnlock {
        static constexpr unsigned kCap = sizeof(tt_unwind_locks.e) / sizeof(*tt_unwind_locks.e);
        pthread_mutex_t *m_ = nullptr;
        unsigned depth_ = 0;
        unsigned saved_[kCap];
        unsigned nsaved_ = 0;
        void unlock(pthread_mutex_t *m)
        {
            m_ = m;
            depth_ = 0;
            nsaved_ = 0;
            tt::NoStop ns;
            unsigned n = tt_unwind_locks.n;
            if (n > kCap) n = kCap;
            for (unsigned i = 0; i < n; i++) {
                if (tt_unwind_locks.e[i].obj == (void *)m) {
                    tt_unwind_locks.e[i].obj = nullptr;
                    saved_[nsaved_++] = i;
                }
            }
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            while (pthread_mutex_unlock(m) == 0) depth_++;
        }
        void relock()
        {
            if (!m_ || !depth_) return;
            unsigned d = depth_;
            depth_ = 0;
            if (tt_mutex_is_region(m_)) {
                for (unsigned i = 0; i < d; i++) pthread_mutex_lock(m_);
                tt::NoStop ns;
                for (unsigned k = 0; k < nsaved_; k++)
                    if (saved_[k] < tt_unwind_locks.n) tt_unwind_locks.e[saved_[k]].obj = (void *)m_;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
            } else {
                tt::NoStop ns;
                tt_mutex_lock_blocked(m_);
                for (unsigned i = 1; i < d; i++) tt_mutex_lock_plain(m_);
                for (unsigned k = 0; k < nsaved_; k++)
                    if (saved_[k] < tt_unwind_locks.n) tt_unwind_locks.e[saved_[k]].obj = (void *)m_;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
            }
            nsaved_ = 0;
        }
    };
    /* lock_ held (any recursion depth >= 1): unwinds lock_ completely while waiting on non-recursive cond_mu_ */
    void cond_wait_until(const struct timespec *until)
    {
        int64_t deadline_ns = until ? (int64_t)until->tv_sec * 1000000000LL + (int64_t)until->tv_nsec : -1;
        RecursiveUnwindUnlock u;
        {
            tt::ScopedLock cl(cond_mu_);
            uint64_t gen = cond_gen_;
            u.unlock(&lock_);
            while (cond_gen_ == gen && !tt_process_is_terminating() && !tt_process_only_exiter()) {
                if (!tt_cond_wait_look(&cond_cv_, &cond_mu_, deadline_ns)) break;
            }
        }
        u.relock();
    }
    void cond_wait() { cond_wait_until(nullptr); }
    /* one turn of a wait for a thread that can be calling the program (util/sent_messages.h), lock_ as in cond_wait() */
    void cond_wait_answering(DWORD ms = 10)
    {
        cond_wait_ms(ms < 10 ? ms : 10);
        RecursiveUnwindUnlock u;
        u.unlock(&lock_);
        tt::answer_sent_messages();
        u.relock();
    }
    void cond_wait_ms(DWORD ms)
    {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        ts.tv_sec += ms / 1000;
        ts.tv_nsec += (long)(ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        cond_wait_until(&ts);
    }
    GUID clsid_;
    FILTER_STATE state_ = State_Stopped;
    IReferenceClock_ *clock_ = nullptr;
    REFERENCE_TIME start_ = 0;
    IFilterGraph_ *graph_ = nullptr;       /* not referenced (the graph holds the filter) */
    IMediaEventSink_ *sink_ = nullptr;     /* the graph's, not referenced */
    pthread_mutex_t sink_lock_ = PTHREAD_MUTEX_INITIALIZER;
    WCHAR name_[128] = {};
    std::vector<BasePin *> pins_;
    explicit BaseFilter(const GUID &clsid);
    virtual ~BaseFilter();
    void set_outer(tt::IUnknown *outer) { outer_ = outer; }
    tt::IUnknown *outer() const { return outer_; }
    tt::IUnknown *controlling_unknown() { return outer_ ? outer_ : static_cast<IBaseFilter_ *>(this); }
    tt::IUnknown *inner_unknown() { return &inner_; }
    ULONG inner_addref() { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI inner_release();
    virtual HRESULT inner_qi(const GUID &iid, void **out);
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override
    {
        if (outer_) {
            if (!tt::com_outer_slot_ok(outer_, 1)) return 0;
            tt::AppCall app;
            return outer_->AddRef();
        }
        return inner_addref();
    }
    ULONG WINAPI Release() override
    {
        if (outer_) {
            if (!tt::com_outer_slot_ok(outer_, 2)) return 0;
            tt::AppCall app;
            return outer_->Release();
        }
        return inner_release();
    }
    HRESULT WINAPI GetClassID(GUID *clsid) override { if (!clsid) return E_POINTER; *clsid = clsid_; return S_OK; }
    HRESULT WINAPI Stop() override;
    HRESULT WINAPI Pause() override;
    HRESULT WINAPI Run(REFERENCE_TIME start) override;
    HRESULT WINAPI GetState(DWORD ms, FILTER_STATE *state) override;
    HRESULT WINAPI SetSyncSource(IReferenceClock_ *clock) override;
    HRESULT WINAPI GetSyncSource(IReferenceClock_ **clock) override;
    HRESULT WINAPI EnumPins(IEnumPins_ **out) override;
    HRESULT WINAPI FindPin(const WCHAR *id, IPin_ **pin) override;
    HRESULT WINAPI QueryFilterInfo(FILTER_INFO *info) override;
    HRESULT WINAPI JoinFilterGraph(IFilterGraph_ *graph, const WCHAR *name) override;
    HRESULT WINAPI QueryVendorInfo(WCHAR **info) override { if (info) *info = nullptr; return E_NOTIMPL; }
    /* hooks, called with lock_ held */
    virtual HRESULT query_extra(const GUID &iid, void **out) { (void)iid; *out = nullptr; return E_NOINTERFACE; }
    virtual HRESULT on_stop() { return S_OK; }
    virtual HRESULT on_pause() { return S_OK; }   /* from stopped or running */
    virtual HRESULT on_run() { return S_OK; }
    virtual HRESULT intermediate() { return S_OK; }   /* GetState while paused: VFW_S_STATE_INTERMEDIATE until ready */
    virtual void destroy() {}                     /* last reference gone: stop threads before members go */
    /* pin hooks: input pins of this filter */
    virtual HRESULT receive(InputPin *pin, IMediaSample_ *s) { (void)pin; (void)s; return S_OK; }
    virtual HRESULT end_of_stream(InputPin *pin) { (void)pin; return S_OK; }
    virtual HRESULT begin_flush(InputPin *pin) { (void)pin; return S_OK; }
    virtual HRESULT end_flush(InputPin *pin) { (void)pin; return S_OK; }
    virtual HRESULT new_segment(InputPin *pin, REFERENCE_TIME start, REFERENCE_TIME stop, double rate) { (void)pin; (void)start; (void)stop; (void)rate; return S_OK; }
    /* Pin sink_ via weak_addref and invoke Notify outside sink_lock_ (dshow_base.cpp). */
    void notify(LONG code, LONG_PTR p1, LONG_PTR p2);
    BasePin *pin(size_t i) { return i < pins_.size() ? pins_[i] : nullptr; }
};

inline void OutputPin::destroy(void *p)
{
    auto *self = static_cast<OutputPin *>(p);
    if (!self || tt_unwind_ending) return;
    if (self->alloc_ || self->input_) {
        tt::UnwindUndo retry(self, destroy);
        if (IMemAllocator_ *alloc = self->alloc_) {
            self->alloc_ = nullptr;
            weak_drain(&self->alloc_);
            tt::UnwindUndo u_al(alloc, [](void *x) {
                if (x && !tt_unwind_ending) tt::com_release_safe(static_cast<IMemAllocator_ *>(x));
            });
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (tt_probe_com_slots(alloc, { 6 })) {
                tt::AppCall app;
                alloc->Decommit();
            }
            u_al.end();
            tt::com_release_safe(alloc);
        }
        if (IMemInputPin_ *input = self->input_) {
            self->input_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(input);
        }
        retry.end();
    }
}
inline bool OutputPin::adopt_conn(IMemInputPin_ *in, IMemAllocator_ *a, tt::CallRefs &refs)
{
    IMemInputPin_ *old_in = nullptr;
    IMemAllocator_ *old_a = nullptr;
    bool ok = false;
    {
        tt::UnwindLock l(filter_->lock_);
        if (peer_) {
            old_in = input_; input_ = in;
            old_a = alloc_; alloc_ = a;
            ok = true;
        }
    }
    if (!ok) return false;
    refs.give(in);
    refs.give(a);
    tt::CallRefs old_refs;
    if (old_in) old_refs.hold(old_in, [](void *p) { tt::com_release_safe(static_cast<IMemInputPin_ *>(p)); });
    if (old_a) {
        weak_drain(&alloc_);
        old_refs.hold(old_a, [](void *p) { tt::com_release_safe(static_cast<IMemAllocator_ *>(p)); });
    }
    return true;
}
inline bool OutputPin::connected_locked()
{
    tt::UnwindLock l(filter_->lock_);
    return peer_ != nullptr;
}
inline IMemAllocator_ *OutputPin::pin_alloc()
{
    tt::UnwindUndo u(nullptr, weak_pin_undo, true);
    IMemAllocator_ *a = nullptr;
    WeakStripe *st = nullptr;
    {
        tt::UnwindLock l(filter_->lock_);
        a = alloc_;
        if (a) st = weak_pin_enter(&alloc_, u);
    }
    if (!a || !st) return nullptr;
    bool ok = tt::com_addref_safe(a);
    weak_pin_leave(st, u);
    return ok ? a : nullptr;
}
inline IMemInputPin_ *OutputPin::pin_input()
{
    tt::UnwindUndo u(nullptr, weak_pin_undo, true);
    IMemInputPin_ *in = nullptr;
    WeakStripe *st = nullptr;
    {
        tt::UnwindLock l(filter_->lock_);
        in = input_;
        if (in) st = weak_pin_enter(alloc_ ? (const void *)&alloc_ : (const void *)&input_, u);
    }
    if (!in || !st) return nullptr;
    bool ok = tt::com_addref_safe(in);
    weak_pin_leave(st, u);
    return ok ? in : nullptr;
}
inline HRESULT OutputPin::deliver(IMediaSample_ *s)
{
    IMemInputPin_ *in = pin_input();
    if (!in) return VFW_E_NOT_CONNECTED;
    tt::CallRefs refs;
    refs.hold(in, [](void *p) { tt::com_release_safe(static_cast<IMemInputPin_ *>(p)); });
    if (!tt_probe_com_slots(in, { 6 })) return E_POINTER;
    tt::AppCall app;
    return in->Receive(s);
}
inline HRESULT OutputPin::deliver_eos()
{
    IPin_ *p = pin_peer();
    if (!p) return VFW_E_NOT_CONNECTED;
    tt::CallRefs refs;
    refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<IPin_ *>(x)); });
    if (!tt_probe_com_slots(p, { 14 })) return E_POINTER;
    tt::AppCall app;
    return p->EndOfStream();
}
inline HRESULT OutputPin::deliver_begin_flush()
{
    IPin_ *p = pin_peer();
    if (!p) return VFW_E_NOT_CONNECTED;
    tt::CallRefs refs;
    refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<IPin_ *>(x)); });
    if (!tt_probe_com_slots(p, { 15 })) return E_POINTER;
    tt::AppCall app;
    return p->BeginFlush();
}
inline HRESULT OutputPin::deliver_end_flush()
{
    IPin_ *p = pin_peer();
    if (!p) return VFW_E_NOT_CONNECTED;
    tt::CallRefs refs;
    refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<IPin_ *>(x)); });
    if (!tt_probe_com_slots(p, { 16 })) return E_POINTER;
    tt::AppCall app;
    return p->EndFlush();
}
inline HRESULT OutputPin::deliver_new_segment(REFERENCE_TIME a, REFERENCE_TIME b, double r)
{
    IPin_ *p = pin_peer();
    if (!p) return VFW_E_NOT_CONNECTED;
    tt::CallRefs refs;
    refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<IPin_ *>(x)); });
    if (!tt_probe_com_slots(p, { 17 })) return E_POINTER;
    tt::AppCall app;
    return p->NewSegment(a, b, r);
}
inline HRESULT OutputPin::get_buffer(IMediaSample_ **s, DWORD flags)
{
    IMemAllocator_ *a = pin_alloc();
    if (!a) return VFW_E_NO_ALLOCATOR;
    tt::CallRefs refs;
    refs.hold(a, [](void *p) { tt::com_release_safe(static_cast<IMemAllocator_ *>(p)); });
    if (!tt_probe_com_slots(a, { 7 })) return E_POINTER;
    tt::AppCall app;
    return a->GetBuffer(s, nullptr, nullptr, flags);
}

/* IMediaSeeking that forwards to the pin connected to `pin` (renderers, transforms) */
class Renderer;
class PassThruSeeking final : public IMediaSeeking_ {
public:
    tt::IUnknown *outer_;
    BasePin *pin_;      /* the input pin whose upstream peer does the seeking */
    Renderer *renderer_ = nullptr;
    PassThruSeeking(tt::IUnknown *outer, BasePin *in, Renderer *r = nullptr) : outer_(outer), pin_(in), renderer_(r) {}
    DS_DELEGATE_UNKNOWN(outer_)
    WINAPI IMediaSeeking_ *up();
#define DS_FWD(call) { IMediaSeeking_ *s = up(); if (!s) return E_NOTIMPL; HRESULT hr = s->call; s->Release(); return hr; }
    HRESULT WINAPI GetCapabilities(DWORD *c) override DS_FWD(GetCapabilities(c))
    HRESULT WINAPI CheckCapabilities(DWORD *c) override DS_FWD(CheckCapabilities(c))
    HRESULT WINAPI IsFormatSupported(const GUID *f) override DS_FWD(IsFormatSupported(f))
    HRESULT WINAPI QueryPreferredFormat(GUID *f) override DS_FWD(QueryPreferredFormat(f))
    HRESULT WINAPI GetTimeFormat(GUID *f) override DS_FWD(GetTimeFormat(f))
    HRESULT WINAPI IsUsingTimeFormat(const GUID *f) override DS_FWD(IsUsingTimeFormat(f))
    HRESULT WINAPI SetTimeFormat(const GUID *f) override DS_FWD(SetTimeFormat(f))
    HRESULT WINAPI GetDuration(LONGLONG *d) override DS_FWD(GetDuration(d))
    HRESULT WINAPI GetStopPosition(LONGLONG *s_) override DS_FWD(GetStopPosition(s_))
    HRESULT WINAPI GetCurrentPosition(LONGLONG *c) override;
    HRESULT WINAPI ConvertTimeFormat(LONGLONG *t, const GUID *tf, LONGLONG src, const GUID *sf) override DS_FWD(ConvertTimeFormat(t, tf, src, sf))
    HRESULT WINAPI SetPositions(LONGLONG *c, DWORD cf, LONGLONG *st, DWORD sf) override DS_FWD(SetPositions(c, cf, st, sf))
    HRESULT WINAPI GetPositions(LONGLONG *c, LONGLONG *st) override DS_FWD(GetPositions(c, st))
    HRESULT WINAPI GetAvailable(LONGLONG *e, LONGLONG *l) override DS_FWD(GetAvailable(e, l))
    HRESULT WINAPI SetRate(double r) override DS_FWD(SetRate(r))
    HRESULT WINAPI GetRate(double *r) override DS_FWD(GetRate(r))
    HRESULT WINAPI GetPreroll(LONGLONG *p) override DS_FWD(GetPreroll(p))
#undef DS_FWD
};

class PassThruPosition final : public IMediaPosition_ {
public:
    tt::IUnknown *outer_;
    IMediaSeeking_ *seeking_;
    PassThruPosition(tt::IUnknown *outer, IMediaSeeking_ *s) : outer_(outer), seeking_(s) {}
    DS_DELEGATE_UNKNOWN(outer_)
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n || !tt_mem_writable(n, sizeof(*n))) return E_POINTER; *n = 1; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { if (!ti || !tt_mem_writable(ti, sizeof(*ti))) return E_POINTER; *ti = nullptr; if (i != 0) return (HRESULT)0x8002000Bu /* DISP_E_BADINDEX */; return create_dispatch_typeinfo(IID_IMediaPosition, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return E_NOTIMPL; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_Duration(REFTIME *t) override;
    HRESULT WINAPI put_CurrentPosition(REFTIME t) override;
    HRESULT WINAPI get_CurrentPosition(REFTIME *t) override;
    HRESULT WINAPI get_StopTime(REFTIME *t) override;
    HRESULT WINAPI put_StopTime(REFTIME t) override;
    HRESULT WINAPI get_PrerollTime(REFTIME *t) override;
    HRESULT WINAPI put_PrerollTime(REFTIME t) override;
    HRESULT WINAPI put_Rate(double r) override;
    HRESULT WINAPI get_Rate(double *r) override;
    HRESULT WINAPI CanSeekForward(LONG *v) override;
    HRESULT WINAPI CanSeekBackward(LONG *v) override;
};

/* the renderer base (CBaseRenderer): one input pin, samples presented at their time on the
 * reference clock, the first sample of a pause held (preroll), EC_COMPLETE after the end of stream */
class Renderer;
class RendererPin : public InputPin {
public:
    Renderer *r_;
    RendererPin(Renderer *r, const WCHAR *name, const WCHAR *id = nullptr);
    HRESULT check_type(const AM_MEDIA_TYPE *mt) override;
    HRESULT get_type(int i, AM_MEDIA_TYPE *mt) override;
    HRESULT on_connect(IPin_ *peer) override;
    void on_disconnect() override;
    HRESULT create_pin_allocator(IMemAllocator_ **out) override;
    HRESULT notify_allocator(IMemAllocator_ *alloc, BOOL readonly) override;
    HRESULT query_extra(const GUID &iid, void **out) override;
};
class MiscFlags final : public IAMFilterMiscFlags_ {
public:
    tt::IUnknown *outer_;
    explicit MiscFlags(tt::IUnknown *o) : outer_(o) {}
    DS_DELEGATE_UNKNOWN(outer_)
    ULONG WINAPI GetMiscFlags() override { return 1; /* AM_FILTER_MISC_FLAGS_IS_RENDERER */ }
};
class RendererQualityControl final : public IQualityControl_ {
public:
    Renderer *r_;
    explicit RendererQualityControl(Renderer *r) : r_(r) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Notify(IBaseFilter_ *pSelf, Quality_ q) override;
    HRESULT WINAPI SetSink(IQualityControl_ *piqc) override;
};
class Renderer : public BaseFilter {
public:
    RendererPin *in_;
    PassThruSeeking seeking_;
    PassThruPosition position_;
    RendererQualityControl qc_{ this };
    MiscFlags misc_{ this };
    bool flushing_ = false, eos_ = false, ready_ = false, complete_sent_ = false;
    int rendering_ = 0;          /* Receive calls currently snapshotting, prerolling, or rendering off-lock */
    int stopping_ = 0;           /* calls of on_stop() that wait, without lock_: one can come from a message that another answers */
    REFERENCE_TIME last_end_ = 0;  /* stream time of the end of the last sample */
    bool have_cur_time_ = false;
    REFERENCE_TIME cur_sample_start_ = 0;
    unsigned eos_gen_ = 0;
    HANDLE eos_thread_ = nullptr;
    explicit Renderer(const GUID &clsid, const WCHAR *pin_name = DSW("In"), const WCHAR *pin_id = nullptr);
    ~Renderer();
    void stop_eos_thread();
    static void eos_thread_proc(void *arg);
    HRESULT query_extra(const GUID &iid, void **out) override;
    void destroy() override;
    HRESULT on_stop() override;
    HRESULT on_pause() override;
    HRESULT on_run() override;
    HRESULT WINAPI Run(REFERENCE_TIME start) override;
    HRESULT intermediate() override;
    HRESULT receive(InputPin *pin, IMediaSample_ *s) override;
    HRESULT end_of_stream(InputPin *pin) override;
    void deliver_eos();
    HRESULT begin_flush(InputPin *pin) override;
    HRESULT end_flush(InputPin *pin) override;
    HRESULT new_segment(InputPin *pin, REFERENCE_TIME start, REFERENCE_TIME stop, double rate) override;
    /* renderer hooks */
    virtual HRESULT accept(const AM_MEDIA_TYPE *mt) = 0;
    virtual HRESULT type_at(int i, AM_MEDIA_TYPE *mt) { (void)i; (void)mt; return VFW_S_NO_MORE_ITEMS; }
    virtual HRESULT connected(const AM_MEDIA_TYPE *mt) { (void)mt; return S_OK; }
    virtual void disconnected() {}
    struct SampleSnap {
        BYTE *ptr = nullptr;
        LONG actual = 0;
        REFERENCE_TIME st = 0, en = 0;
        bool timed = false;
        bool have_ptr = false;
    };
    virtual void prepare(const SampleSnap &snap) { (void)snap; } /* before waiting (copy the frame, queue audio) */
    virtual void render(const SampleSnap &snap) { (void)snap; }  /* at its time */
    virtual void show_preroll(IMediaSample_ *s) { (void)s; } /* the first sample while paused */
    virtual REFERENCE_TIME lead() { return 0; }              /* how long before its time a sample is rendered */
    virtual REFERENCE_TIME eos_due_time() { return last_end_; }
    virtual void started() {}                                /* running */
    virtual void paused() {}                                 /* paused from running */
    virtual void stopped() {}                                /* after a render in progress ended */
    virtual void flushed() {}                                /* after a render in progress ended */
    virtual void abort_render() {}                           /* lock_ held: make a render in progress return soon */
    virtual bool drop_late() { return false; }               /* skip samples that are more than a frame late */
    virtual HRESULT pin_query_extra(const GUID &iid, void **out) { (void)iid; *out = nullptr; return E_NOINTERFACE; }
    virtual HRESULT create_allocator(IMemAllocator_ **out);
    virtual HRESULT notify_allocator(IMemAllocator_ *alloc, BOOL readonly);
    virtual bool track_current_position() const { return false; }
    virtual bool block_in_pause() const { return true; }
    virtual bool decommit_on_stop() const { return true; }
    virtual HRESULT stopped_receive_hr() const { return E_FAIL; }
    virtual HRESULT flushing_receive_hr() const { return S_FALSE; }
    virtual HRESULT eos_receive_hr() const { return VFW_E_SAMPLE_REJECTED_EOS; }
    /* the clock time the stream time `t` is due (state running), or -1 */
    REFERENCE_TIME stream_now();
    void wait_render();
    static void render_unwound(void *self);
    bool wait_until(REFERENCE_TIME stream_t);   /* lock_ held; false: interrupted (stop, flush, pause) */
};

/* filter factories (CoCreateInstance) */
HRESULT create_filter_graph(const GUID &iid, void **out);
HRESULT create_system_clock(const GUID &iid, void **out);
HRESULT create_async_reader(const GUID &iid, void **out);
HRESULT create_ffmpeg_splitter(const GUID &iid, void **out);
HRESULT create_video_renderer(const GUID &iid, void **out);
HRESULT create_vmr7(const GUID &iid, void **out);
HRESULT create_vmr9(const GUID &iid, void **out);
HRESULT create_evr(const GUID &iid, void **out);
HRESULT create_dsound_renderer(const GUID &iid, void **out);
HRESULT create_waveout_renderer(const GUID &iid, void **out);
HRESULT create_null_renderer(const GUID &iid, void **out);
HRESULT create_sample_grabber(const GUID &iid, void **out);

/* open a file through the File Source (Async) */
HRESULT async_reader_load(IBaseFilter_ *f, const WCHAR *file);
void dshow_set_threaded_graph(bool on);
bool dshow_in_threaded_graph();

} // namespace ds
