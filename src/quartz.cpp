/*
 * DirectShow filter graph manager (quartz.dll: CLSID_FilterGraph, CLSID_FilterGraphNoThread).
 *
 * IFilterGraph2 keeps the filters (AddFilter/RemoveFilter, unique names, EnumFilters in reverse order of
 * addition) and connects them: ConnectDirect, and intelligent connect (Connect, Render, RenderFile,
 * AddSourceFilter) that first tries the filters already in the graph (an application's VMR-9 or sample
 * grabber), then Titania's own: the File Source (Async), the FFmpeg splitter for byte streams, the
 * default video renderer and the DirectSound renderer.
 *
 * State changes (IMediaControl, IMediaFilter) go to the filters downstream first. Stream time 0 is
 * the position the graph started from: Run gives the filters tStart = clock + 10 ms - the stream time
 * of a pause; a seek while running pauses, seeks and runs again from the new position; Stop keeps the
 * position (the next run resumes there). The clock is the system clock unless the application sets
 * another one or none (SetSyncSource(NULL): the renderers present at once).
 *
 * IMediaSeeking/IMediaPosition fan out to the renderers (which pass seeks upstream to the splitter);
 * IBasicAudio, IBasicVideo and IVideoWindow forward to the first filter that has them. Events from the
 * filters (IMediaEventSink) are queued for IMediaEventEx with Windows' default handling: EC_COMPLETE
 * reaches the application once every renderer has finished, EC_REPAINT/EC_ACTIVATE/... are handled here.
 */
#include "dshow.h"
#include "util/sysv_lock.h"
#define TT_BUILTIN_CACHED(dll, name) __extension__ ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include "com_server.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/fiber_tls.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/guid.h"
#include "util/locked_copy.h"
#include "util/sent_messages.h"
#include "util/retire_drain.h"
#include "util/call_refs.h"
#include "util/disp_table.h"
#include "util/unwind_lock.h"
#include "util/plain_lock.h"
#include "util/io_threads.h"
#include "util/box_vec.h"
#include "util/peek_len.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include <optional>
#include <deque>
#include <unordered_set>
#include <math.h>
#include <new>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif


namespace ds {

static HRESULT q_qi(tt::IUnknown *u, const GUID &iid, void **out)
{
    if (!u || !out) return E_POINTER;
    *out = nullptr;
    tt::StackGuid sg(iid);
    if (!sg) return E_OUTOFMEMORY;
    tt::AppCall ac;
    return u->QueryInterface(sg, out);
}

TT_GUID(IID_IObjectWithSite_, 0xfc4801a3, 0x2ba9, 0x11cf, 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52);
TT_GUID(IID_IGraphVersion_,   0x56a868ab, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(IID_IVideoFrameStep_, 0xe46a9787, 0x2b71, 0x444d, 0xa4, 0xb5, 0x1f, 0xab, 0x7b, 0x70, 0x8d, 0x6a);
TT_GUID(IID_IGraphConfig_,    0x03a1eb8e, 0x32bf, 0x4245, 0x85, 0x02, 0x11, 0x4d, 0x08, 0xa9, 0xcb, 0x88);
TT_GUID(IID_IGraphConfigCallback_, 0xade0fd60, 0xd19d, 0x11d2, 0xab, 0xf6, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
TT_GUID(IID_IPinConnection_q, 0x4a9a62d3, 0x27d4, 0x403d, 0x91, 0xe9, 0x89, 0xf5, 0x40, 0xe5, 0x55, 0x34);
TT_GUID(IID_IMoniker_q,       0x0000000f, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAMCollection_q,  0x56a868b9, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(IID_IFilterInfo_q,    0x56a868ba, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(CLSID_FilterMapper2_, 0xcda42200, 0xbd88, 0x11d0, 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
TT_GUID(IID_IFilterMapper_,   0x56a868a3, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
TT_GUID(IID_IFilterMapper2_,  0xb79bb0b0, 0x33c1, 0x11d1, 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
TT_GUID(IID_IFilterMapper3_,  0xb79bb0b1, 0x33c1, 0x11d1, 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
TT_GUID(IID_IAMFilterData_,   0x97f7c4d4, 0x547b, 0x4a5f, 0x83, 0x32, 0x53, 0x64, 0x30, 0xad, 0x2e, 0x4d);

struct IObjectWithSite_ : tt::IUnknown {
    virtual HRESULT WINAPI SetSite(tt::IUnknown *pUnkSite) = 0;
    virtual HRESULT WINAPI GetSite(const GUID &riid, void **ppvSite) = 0;
};
struct IGraphVersion_ : tt::IUnknown {
    virtual HRESULT WINAPI QueryVersion(LONG *pVersion) = 0;
};
struct IVideoFrameStep_ : tt::IUnknown {
    virtual HRESULT WINAPI Step(DWORD dwFrames, tt::IUnknown *pStepObject) = 0;
    virtual HRESULT WINAPI CanStep(LONG bMultiple, tt::IUnknown *pStepObject) = 0;
    virtual HRESULT WINAPI CancelStep() = 0;
};
struct IGraphConfig_ : tt::IUnknown {
    virtual HRESULT WINAPI Reconnect(IPin_ *, IPin_ *, const AM_MEDIA_TYPE *, IBaseFilter_ *, HANDLE, DWORD) = 0;
    virtual HRESULT WINAPI Reconfigure(void *, void *, DWORD, HANDLE) = 0;
    virtual HRESULT WINAPI AddFilterToCache(IBaseFilter_ *) = 0;
    virtual HRESULT WINAPI EnumCacheFilter(void **) = 0;
    virtual HRESULT WINAPI RemoveFilterFromCache(IBaseFilter_ *) = 0;
    virtual HRESULT WINAPI GetStartTime(REFERENCE_TIME *) = 0;
    virtual HRESULT WINAPI PushThroughData(IPin_ *, void *, HANDLE) = 0;
    virtual HRESULT WINAPI SetFilterFlags(IBaseFilter_ *, DWORD) = 0;
    virtual HRESULT WINAPI GetFilterFlags(IBaseFilter_ *, DWORD *) = 0;
    virtual HRESULT WINAPI RemoveFilterEx(IBaseFilter_ *, DWORD) = 0;
};
struct IGraphConfigCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI Reconfigure(void *pvContext, DWORD dwFlags) = 0;
};
struct IPinConnection_q : tt::IUnknown {
    virtual HRESULT WINAPI DynamicQueryAccept(const AM_MEDIA_TYPE *pmt) = 0;
    virtual HRESULT WINAPI NotifyEndOfStream(HANDLE hNotifyEvent) = 0;
    virtual HRESULT WINAPI IsEndPin() = 0;
    virtual HRESULT WINAPI DynamicDisconnect() = 0;
};
struct IAMCollection_q : IDispatch {
    virtual HRESULT WINAPI get_Count(LONG *plCount) = 0;
    virtual HRESULT WINAPI Item(LONG lItem, tt::IUnknown **ppUnk) = 0;
    virtual HRESULT WINAPI get__NewEnum(tt::IUnknown **ppUnk) = 0;
};
struct IFilterInfo_q : IDispatch {
    virtual HRESULT WINAPI FindPin(BSTR strPinID, IDispatch **ppUnk) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *strName) = 0;
    virtual HRESULT WINAPI get_VendorInfo(BSTR *strVendorInfo) = 0;
    virtual HRESULT WINAPI get_Filter(tt::IUnknown **ppUnk) = 0;
    virtual HRESULT WINAPI get_Pins(IDispatch **ppUnk) = 0;
    virtual HRESULT WINAPI get_IsFileSource(LONG *pbIsSource) = 0;
    virtual HRESULT WINAPI get_Filename(BSTR *pstrFilename) = 0;
    virtual HRESULT WINAPI put_Filename(BSTR strFilename) = 0;
};
struct IMoniker_q : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *) = 0;
    virtual HRESULT WINAPI Save(void *, BOOL) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *) = 0;
    virtual HRESULT WINAPI BindToObject(void *, IMoniker_q *, const GUID &, void **) = 0;
};
struct IEnumMoniker_q : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, IMoniker_q **rgelt, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumMoniker_q **ppenum) = 0;
};
struct IFilterMapper2_q : tt::IUnknown {
    virtual HRESULT WINAPI CreateCategory(const GUID &, DWORD, const WCHAR *) = 0;
    virtual HRESULT WINAPI UnregisterFilter(const GUID *, const WCHAR *, const GUID &) = 0;
    virtual HRESULT WINAPI RegisterFilter(const GUID &, const WCHAR *, void **, const GUID *, const WCHAR *, const void *) = 0;
    virtual HRESULT WINAPI EnumMatchingFilters(IEnumMoniker_q **, DWORD, BOOL, DWORD, BOOL, DWORD, const GUID *, const void *, const GUID *, BOOL, BOOL, DWORD, const GUID *, const void *, const GUID *) = 0;
};
struct IOverlayQ_ : tt::IUnknown {
    virtual HRESULT WINAPI GetPalette(DWORD *, void **) = 0;
    virtual HRESULT WINAPI SetPalette(DWORD, void *) = 0;
    virtual HRESULT WINAPI GetDefaultColorKey(void *) = 0;
    virtual HRESULT WINAPI GetColorKey(void *) = 0;
    virtual HRESULT WINAPI SetColorKey(void *) = 0;
    virtual HRESULT WINAPI GetWindowHandle(HWND *pHwnd) = 0;
};
static const GUID IID_IOverlayQ_ = { 0x56a868a1, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

namespace {

constexpr LONG AM_MEDIAEVENT_NONOTIFY = 1;
constexpr REFERENCE_TIME START_DELAY = 100000;   /* 10 ms between Run and stream time 0 */
constexpr HRESULT VFW_E_CIRCULAR_GRAPH_ = (HRESULT)0x80040231, VFW_S_CANT_CUE_ = (HRESULT)0x00040268;

class Graph;

/* Helpers for DirectShow automation types: REFTIME/double is VT_R8 (not VT_DATE) and OAHWND/OAEVENT/LONG_PTR is 32/64-bit. */
template <auto M, class I>
HRESULT ds_get_r8(void *self, VARIANT *const *, VARIANT *res, DISPID, size_t *)
{
    double v = 0;
    HRESULT hr = (static_cast<I *>(self)->*M)(&v);
    if (hr >= 0) { res->vt = VT_R8; res->dblVal = v; }
    return hr;
}
template <auto M, class I>
HRESULT ds_put_r8(void *self, VARIANT *const *args, VARIANT *, DISPID, size_t *bad)
{
    VARIANT v; tt_VariantInit(&v);
    HRESULT hr = tt_VariantCopyInd(&v, args[0]);
    if (hr >= 0) hr = tt_VariantChangeType(&v, &v, 0, VT_R8);
    double d = v.dblVal;
    tt_VariantClear(&v);
    if (hr < 0) { *bad = 0; return hr; }
    return (static_cast<I *>(self)->*M)(d);
}
inline HRESULT ds_arg_i4(VARIANT *src, LONG *out)
{
    VARIANT v; tt_VariantInit(&v);
    HRESULT hr = tt_VariantCopyInd(&v, src);
    if (hr >= 0) hr = tt_VariantChangeType(&v, &v, 0, VT_I4);
    if (hr >= 0) *out = v.lVal;
    tt_VariantClear(&v);
    return hr;
}
inline HRESULT ds_arg_lptr(VARIANT *src, LONG_PTR *out)
{
    VARIANT v; tt_VariantInit(&v);
    HRESULT hr = tt_VariantCopyInd(&v, src);
    if (hr >= 0) hr = tt_VariantChangeType(&v, &v, 0, sizeof(LONG_PTR) == 8 ? VT_I8 : VT_I4);
    if (hr >= 0) *out = sizeof(LONG_PTR) == 8 ? (LONG_PTR)v.llVal : (LONG_PTR)v.lVal;
    tt_VariantClear(&v);
    return hr;
}
template <auto M, class I>
HRESULT ds_get_lptr(void *self, VARIANT *const *, VARIANT *res, DISPID, size_t *)
{
    LONG_PTR v = 0;
    HRESULT hr = (static_cast<I *>(self)->*M)(&v);
    if (hr >= 0) {
        if (v == (LONG)v) { res->vt = VT_I4; res->lVal = (LONG)v; }
        else { res->vt = VT_I8; res->llVal = (LONGLONG)v; }
    }
    return hr;
}
template <auto M, class I>
HRESULT ds_put_lptr(void *self, VARIANT *const *args, VARIANT *, DISPID, size_t *bad)
{
    LONG_PTR lp = 0;
    HRESULT hr = ds_arg_lptr(args[0], &lp);
    if (hr < 0) { *bad = 0; return hr; }
    return (static_cast<I *>(self)->*M)(lp);
}
HRESULT ds_free_event_params(void *self, VARIANT *const *args, VARIANT *, DISPID, size_t *bad)
{
    LONG code = 0;
    LONG_PTR p1 = 0, p2 = 0;
    HRESULT hr;
    if ((hr = ds_arg_i4(args[0], &code)) < 0) { *bad = 0; return hr; }
    if ((hr = ds_arg_lptr(args[1], &p1)) < 0) { *bad = 1; return hr; }
    if ((hr = ds_arg_lptr(args[2], &p2)) < 0) { *bad = 2; return hr; }
    return static_cast<IMediaEventEx_ *>(self)->FreeEventParams(code, p1, p2);
}
HRESULT ds_set_notify_window(void *self, VARIANT *const *args, VARIANT *, DISPID, size_t *bad)
{
    LONG_PTR hw = 0, inst = 0;
    LONG msg = 0;
    HRESULT hr;
    if ((hr = ds_arg_lptr(args[0], &hw)) < 0) { *bad = 0; return hr; }
    if ((hr = ds_arg_i4(args[1], &msg)) < 0) { *bad = 1; return hr; }
    if ((hr = ds_arg_lptr(args[2], &inst)) < 0) { *bad = 2; return hr; }
    return static_cast<IMediaEventEx_ *>(self)->SetNotifyWindow((OAHWND)hw, msg, inst);
}
HRESULT ds_notify_owner_msg(void *self, VARIANT *const *args, VARIANT *, DISPID, size_t *bad)
{
    LONG_PTR hw = 0, wp = 0, lp = 0;
    LONG msg = 0;
    HRESULT hr;
    if ((hr = ds_arg_lptr(args[0], &hw)) < 0) { *bad = 0; return hr; }
    if ((hr = ds_arg_i4(args[1], &msg)) < 0) { *bad = 1; return hr; }
    if ((hr = ds_arg_lptr(args[2], &wp)) < 0) { *bad = 2; return hr; }
    if ((hr = ds_arg_lptr(args[3], &lp)) < 0) { *bad = 3; return hr; }
    return static_cast<IVideoWindow_ *>(self)->NotifyOwnerMessage((OAHWND)hw, msg, wp, lp);
}
#define DS_PROP_R8(I, name, id) \
    tt::disp_custom(#name, id, tt::DISP_GET, &ds_get_r8<&I::get_##name, I>), \
    tt::DispMember{ #name, id, tt::DISP_PUT, 1, &ds_put_r8<&I::put_##name, I> }
#define DS_PROP_LPTR(I, name, id) \
    tt::disp_custom(#name, id, tt::DISP_GET, &ds_get_lptr<&I::get_##name, I>), \
    tt::DispMember{ #name, id, tt::DISP_PUT, 1, &ds_put_lptr<&I::put_##name, I> }

/* QuartzTypeLib (control.odl) dual-interface DISPIDs */
static constexpr tt::DispMember kMediaControl[] = {
    TT_DISP_METHOD(IMediaControl_, Run, "", 0x60020000),
    TT_DISP_METHOD(IMediaControl_, Pause, "", 0x60020001),
    TT_DISP_METHOD(IMediaControl_, Stop, "", 0x60020002),
    TT_DISP_METHOD(IMediaControl_, GetState, " msTimeout", 0x60020003),
    TT_DISP_METHOD(IMediaControl_, RenderFile, " strFilename", 0x60020004),
    TT_DISP_METHOD(IMediaControl_, AddSourceFilter, " strFilename", 0x60020005),
    TT_DISP_GET(IMediaControl_, FilterCollection, 0x60020006),
    TT_DISP_GET(IMediaControl_, RegFilterCollection, 0x60020007),
    TT_DISP_METHOD(IMediaControl_, StopWhenReady, "", 0x60020008),
};
static constexpr tt::DispTable kMediaControlTable = { kMediaControl, std::size(kMediaControl) };

static constexpr tt::DispMember kMediaEvent[] = {
    tt::disp_custom("GetEventHandle", 0x60020000, tt::DISP_METHOD, &ds_get_lptr<&IMediaEventEx_::GetEventHandle, IMediaEventEx_>),
    TT_DISP_METHOD(IMediaEventEx_, WaitForCompletion, " msTimeout", 0x60020002),
    TT_DISP_METHOD(IMediaEventEx_, CancelDefaultHandling, " lEvCode", 0x60020003),
    TT_DISP_METHOD(IMediaEventEx_, RestoreDefaultHandling, " lEvCode", 0x60020004),
    tt::disp_custom("FreeEventParams lEvCode lParam1 lParam2", 0x60020005, tt::DISP_METHOD, &ds_free_event_params),
    tt::disp_custom("SetNotifyWindow hwnd lMsg lInstanceData", 0x60030000, tt::DISP_METHOD, &ds_set_notify_window),
    TT_DISP_METHOD(IMediaEventEx_, SetNotifyFlags, " lNoNotifyFlags", 0x60030001),
    TT_DISP_METHOD(IMediaEventEx_, GetNotifyFlags, "", 0x60030002),
};
static constexpr tt::DispTable kMediaEventTable = { kMediaEvent, std::size(kMediaEvent) };

static constexpr tt::DispMember kMediaPosition[] = {
    tt::disp_custom("Duration", 0x60020000, tt::DISP_GET, &ds_get_r8<&IMediaPosition_::get_Duration, IMediaPosition_>),
    DS_PROP_R8(IMediaPosition_, CurrentPosition, 0x60020001),
    DS_PROP_R8(IMediaPosition_, StopTime, 0x60020002),
    DS_PROP_R8(IMediaPosition_, PrerollTime, 0x60020003),
    DS_PROP_R8(IMediaPosition_, Rate, 0x60020004),
    TT_DISP_METHOD(IMediaPosition_, CanSeekForward, "", 0x60020005),
    TT_DISP_METHOD(IMediaPosition_, CanSeekBackward, "", 0x60020006),
};
static constexpr tt::DispTable kMediaPositionTable = { kMediaPosition, std::size(kMediaPosition) };

static constexpr tt::DispMember kBasicAudio[] = {
    TT_DISP_PROP(IBasicAudio_, Volume, 0x60020000),
    TT_DISP_PROP(IBasicAudio_, Balance, 0x60020001),
};
static constexpr tt::DispTable kBasicAudioTable = { kBasicAudio, std::size(kBasicAudio) };

static constexpr tt::DispMember kBasicVideo[] = {
    tt::disp_custom("AvgTimePerFrame", 0x60020000, tt::DISP_GET, &ds_get_r8<&IBasicVideo_::get_AvgTimePerFrame, IBasicVideo_>),
    TT_DISP_GET(IBasicVideo_, BitRate, 0x60020001),
    TT_DISP_GET(IBasicVideo_, BitErrorRate, 0x60020002),
    TT_DISP_GET(IBasicVideo_, VideoWidth, 0x60020003),
    TT_DISP_GET(IBasicVideo_, VideoHeight, 0x60020004),
    TT_DISP_PROP(IBasicVideo_, SourceLeft, 0x60020005),
    TT_DISP_PROP(IBasicVideo_, SourceWidth, 0x60020006),
    TT_DISP_PROP(IBasicVideo_, SourceTop, 0x60020007),
    TT_DISP_PROP(IBasicVideo_, SourceHeight, 0x60020008),
    TT_DISP_PROP(IBasicVideo_, DestinationLeft, 0x60020009),
    TT_DISP_PROP(IBasicVideo_, DestinationWidth, 0x6002000A),
    TT_DISP_PROP(IBasicVideo_, DestinationTop, 0x6002000B),
    TT_DISP_PROP(IBasicVideo_, DestinationHeight, 0x6002000C),
    TT_DISP_METHOD(IBasicVideo_, SetSourcePosition, " Left Top Width Height", 0x6002000D),
    TT_DISP_METHOD(IBasicVideo_, SetDefaultSourcePosition, "", 0x6002000F),
    TT_DISP_METHOD(IBasicVideo_, SetDestinationPosition, " Left Top Width Height", 0x60020010),
    TT_DISP_METHOD(IBasicVideo_, SetDefaultDestinationPosition, "", 0x60020012),
    TT_DISP_METHOD(IBasicVideo_, IsUsingDefaultSource, "", 0x60020016),
    TT_DISP_METHOD(IBasicVideo_, IsUsingDefaultDestination, "", 0x60020017),
};
static constexpr tt::DispTable kBasicVideoTable = { kBasicVideo, std::size(kBasicVideo) };

static constexpr tt::DispMember kVideoWindow[] = {
    TT_DISP_PROP(IVideoWindow_, Caption, 0x60020000),
    TT_DISP_PROP(IVideoWindow_, WindowStyle, 0x60020001),
    TT_DISP_PROP(IVideoWindow_, WindowStyleEx, 0x60020002),
    TT_DISP_PROP(IVideoWindow_, AutoShow, 0x60020003),
    TT_DISP_PROP(IVideoWindow_, WindowState, 0x60020004),
    TT_DISP_PROP(IVideoWindow_, BackgroundPalette, 0x60020005),
    TT_DISP_PROP(IVideoWindow_, Visible, 0x60020006),
    TT_DISP_PROP(IVideoWindow_, Left, 0x60020007),
    TT_DISP_PROP(IVideoWindow_, Width, 0x60020008),
    TT_DISP_PROP(IVideoWindow_, Top, 0x60020009),
    TT_DISP_PROP(IVideoWindow_, Height, 0x6002000A),
    DS_PROP_LPTR(IVideoWindow_, Owner, 0x6002000B),
    DS_PROP_LPTR(IVideoWindow_, MessageDrain, 0x6002000C),
    TT_DISP_PROP(IVideoWindow_, BorderColor, 0x6002000D),
    TT_DISP_PROP(IVideoWindow_, FullScreenMode, 0x6002000E),
    TT_DISP_METHOD(IVideoWindow_, SetWindowForeground, " Focus=-1", 0x6002000F),
    tt::disp_custom("NotifyOwnerMessage hwnd uMsg wParam lParam", 0x60020010, tt::DISP_METHOD, &ds_notify_owner_msg),
    TT_DISP_METHOD(IVideoWindow_, SetWindowPosition, " Left Top Width Height", 0x60020011),
    TT_DISP_METHOD(IVideoWindow_, HideCursor, " HideCursor", 0x60020016),
    TT_DISP_METHOD(IVideoWindow_, IsCursorHidden, "", 0x60020017),
};
static constexpr tt::DispTable kVideoWindowTable = { kVideoWindow, std::size(kVideoWindow) };

static constexpr tt::DispMember kFilterInfo[] = {
    TT_DISP_METHOD(IFilterInfo_q, FindPin, " strPinID", 0x60020000),
    TT_DISP_GET(IFilterInfo_q, Name, 0x60020001),
    TT_DISP_GET(IFilterInfo_q, VendorInfo, 0x60020002),
    TT_DISP_GET(IFilterInfo_q, Filter, 0x60020003),
    TT_DISP_GET(IFilterInfo_q, Pins, 0x60020004),
    TT_DISP_GET(IFilterInfo_q, IsFileSource, 0x60020005),
    TT_DISP_PROP(IFilterInfo_q, Filename, 0x60020006),
};
static constexpr tt::DispTable kFilterInfoTable = { kFilterInfo, std::size(kFilterInfo) };

static constexpr tt::DispMember kAMCollection[] = {
    TT_DISP_GET(IAMCollection_q, Count, 0x60020000),
    TT_DISP_METHOD(IAMCollection_q, Item, " lItem", 0x60020001),
    TT_DISP_GET(IAMCollection_q, _NewEnum, tt::DISPID_NEWENUM_),
};
static constexpr tt::DispTable kAMCollectionTable = { kAMCollection, std::size(kAMCollection) };

#define DS_GRAPH_UNKNOWN DS_DELEGATE_UNKNOWN(u)
#define DS_GRAPH_DISPATCH(iface_iid, iface_type, table)                                                                        \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), 1u) ? S_OK : E_POINTER; } \
    HRESULT WINAPI TT_NOSP GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { if (!ti) return E_POINTER; if (!tt_poke_zero(ti, sizeof(*ti))) return E_POINTER; if (i != 0) return (HRESULT)0x8002000Bu; ITypeInfo *info = nullptr; HRESULT hr = create_dispatch_typeinfo(iface_iid, &info); if (hr < 0) return hr; return tt::com_publish_guest_owned(ti, info); } \
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override                              \
    { return tt::disp_get_ids(table, names, n, ids); }                                                                         \
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID lcid, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae) override \
    { return tt::disp_invoke(table, static_cast<iface_type *>(this), id, lcid, flags, dp, res, ei, ae); }

class MediaControl final : public IMediaControl_ {
public:
    Graph *g; tt::IUnknown *u;
    MediaControl(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    DS_GRAPH_DISPATCH(IID_IMediaControl, IMediaControl_, kMediaControlTable)
    HRESULT WINAPI Run() override;
    HRESULT WINAPI Pause() override;
    HRESULT WINAPI Stop() override;
    HRESULT WINAPI GetState(LONG ms, OAFilterState *state) override;
    HRESULT WINAPI RenderFile(BSTR file) override;
    HRESULT WINAPI AddSourceFilter(BSTR file, IDispatch **out) override;
    HRESULT WINAPI get_FilterCollection(IDispatch **out) override;
    HRESULT WINAPI get_RegFilterCollection(IDispatch **out) override;
    HRESULT WINAPI StopWhenReady() override;
};
class MediaEvent final : public IMediaEventEx_ {
public:
    Graph *g; tt::IUnknown *u;
    MediaEvent(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    DS_GRAPH_DISPATCH(IID_IMediaEvent, IMediaEventEx_, kMediaEventTable)   /* Windows: the IMediaEvent type info, also through IMediaEventEx */
    HRESULT WINAPI GetEventHandle(OAEVENT *h) override;
    HRESULT WINAPI GetEvent(LONG *code, LONG_PTR *p1, LONG_PTR *p2, LONG ms) override;
    HRESULT WINAPI WaitForCompletion(LONG ms, LONG *code) override;
    HRESULT WINAPI CancelDefaultHandling(LONG code) override;
    HRESULT WINAPI RestoreDefaultHandling(LONG code) override;
    HRESULT WINAPI FreeEventParams(LONG, LONG_PTR, LONG_PTR) override { return S_OK; }
    HRESULT WINAPI SetNotifyWindow(OAHWND hwnd, LONG msg, LONG_PTR inst) override;
    HRESULT WINAPI SetNotifyFlags(LONG flags) override;
    HRESULT WINAPI GetNotifyFlags(LONG *flags) override;
};
class EventSink final : public IMediaEventSink_ {
public:
    Graph *g; tt::IUnknown *u;
    EventSink(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    HRESULT WINAPI Notify(LONG code, LONG_PTR p1, LONG_PTR p2) override;
};
class Seeking final : public IMediaSeeking_ {
public:
    Graph *g; tt::IUnknown *u;
    Seeking(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    HRESULT WINAPI GetCapabilities(DWORD *caps) override;
    HRESULT WINAPI CheckCapabilities(DWORD *caps) override;
    HRESULT WINAPI IsFormatSupported(const GUID *fmt) override;
    HRESULT WINAPI QueryPreferredFormat(GUID *fmt) override { return (fmt && tt_poke_copy(fmt, &TIME_FORMAT_MEDIA_TIME, sizeof(*fmt))) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTimeFormat(GUID *fmt) override;
    HRESULT WINAPI IsUsingTimeFormat(const GUID *fmt) override;
    HRESULT WINAPI SetTimeFormat(const GUID *fmt) override;
    HRESULT WINAPI GetDuration(LONGLONG *d) override;
    HRESULT WINAPI GetStopPosition(LONGLONG *stop) override;
    HRESULT WINAPI GetCurrentPosition(LONGLONG *cur) override;
    HRESULT WINAPI ConvertTimeFormat(LONGLONG *target, const GUID *tf, LONGLONG src, const GUID *sf) override;
    HRESULT WINAPI SetPositions(LONGLONG *cur, DWORD cf, LONGLONG *stop, DWORD sf) override;
    HRESULT WINAPI GetPositions(LONGLONG *cur, LONGLONG *stop) override;
    HRESULT WINAPI GetAvailable(LONGLONG *early, LONGLONG *late) override;
    HRESULT WINAPI SetRate(double rate) override;
    HRESULT WINAPI GetRate(double *rate) override;
    HRESULT WINAPI GetPreroll(LONGLONG *p) override;
};
class Position final : public IMediaPosition_ {
public:
    Graph *g; tt::IUnknown *u;
    Position(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    DS_GRAPH_DISPATCH(IID_IMediaPosition, IMediaPosition_, kMediaPositionTable)
    HRESULT WINAPI get_Duration(REFTIME *t) override;
    HRESULT WINAPI put_CurrentPosition(REFTIME t) override;
    HRESULT WINAPI get_CurrentPosition(REFTIME *t) override;
    HRESULT WINAPI get_StopTime(REFTIME *t) override;
    HRESULT WINAPI put_StopTime(REFTIME t) override;
    HRESULT WINAPI get_PrerollTime(REFTIME *t) override { return (t && tt_poke_zero(t, sizeof(*t))) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_PrerollTime(REFTIME) override { return S_OK; }
    HRESULT WINAPI put_Rate(double r) override;
    HRESULT WINAPI get_Rate(double *r) override;
    HRESULT WINAPI CanSeekForward(LONG *v) override;
    HRESULT WINAPI CanSeekBackward(LONG *v) override;
};
class GraphMediaFilter final : public IMediaFilter_ {
public:
    Graph *g; tt::IUnknown *u;
    GraphMediaFilter(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    HRESULT WINAPI GetClassID(GUID *clsid) override { return (clsid && tt_poke_copy(clsid, &CLSID_FilterGraph, sizeof(*clsid))) ? S_OK : E_POINTER; }
    HRESULT WINAPI Stop() override;
    HRESULT WINAPI Pause() override;
    HRESULT WINAPI Run(REFERENCE_TIME start) override;
    HRESULT WINAPI GetState(DWORD ms, FILTER_STATE *state) override;
    HRESULT WINAPI SetSyncSource(IReferenceClock_ *clock) override;
    HRESULT WINAPI GetSyncSource(IReferenceClock_ **clock) override;
};
class GraphObjectWithSite final : public IObjectWithSite_ {
public:
    Graph *g; tt::IUnknown *u;
    GraphObjectWithSite(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    HRESULT WINAPI SetSite(tt::IUnknown *pUnkSite) override;
    HRESULT WINAPI GetSite(const GUID &riid, void **ppvSite) override;
};
class GraphVersionImpl final : public IGraphVersion_ {
public:
    Graph *g; tt::IUnknown *u;
    GraphVersionImpl(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    HRESULT WINAPI QueryVersion(LONG *pVersion) override;
};
class GraphVideoFrameStep final : public IVideoFrameStep_ {
public:
    Graph *g; tt::IUnknown *u;
    GraphVideoFrameStep(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    HRESULT WINAPI Step(DWORD dwFrames, tt::IUnknown *pStepObject) override;
    HRESULT WINAPI CanStep(LONG bMultiple, tt::IUnknown *pStepObject) override;
    HRESULT WINAPI CancelStep() override;
};
class GraphConfigImpl final : public IGraphConfig_ {
public:
    Graph *g; tt::IUnknown *u;
    GraphConfigImpl(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    HRESULT WINAPI Reconnect(IPin_ *pOut, IPin_ *pIn, const AM_MEDIA_TYPE *pmt, IBaseFilter_ *pUsing, HANDLE hAbort, DWORD flags) override;
    HRESULT WINAPI Reconfigure(void *pCb, void *pvCtx, DWORD flags, HANDLE hAbort) override;
    HRESULT WINAPI AddFilterToCache(IBaseFilter_ *pFilter) override;
    HRESULT WINAPI EnumCacheFilter(void **ppEnum) override;
    HRESULT WINAPI RemoveFilterFromCache(IBaseFilter_ *pFilter) override;
    HRESULT WINAPI GetStartTime(REFERENCE_TIME *prtStart) override;
    HRESULT WINAPI PushThroughData(IPin_ *pOut, void *pConn, HANDLE hAbort) override;
    HRESULT WINAPI SetFilterFlags(IBaseFilter_ *pFilter, DWORD dwFlags) override;
    HRESULT WINAPI GetFilterFlags(IBaseFilter_ *pFilter, DWORD *pdwFlags) override;
    HRESULT WINAPI RemoveFilterEx(IBaseFilter_ *pFilter, DWORD flags) override;
};

/* forwarders to the first filter with the interface */
static void release_com_safe_undo(void *p);
template <class I> I *find_iface(Graph *g, const GUID &iid);
#define DS_FWD(I, iid, missing, name, decl, args) \
    HRESULT WINAPI name decl override { \
        tt::CallRefs refs; \
        I *i = find_iface<I>(g, iid); \
        if (!i) return missing; \
        refs.hold(i, release_com_safe_undo); \
        tt::AppCall app; \
        return i->name args; \
    }
class BasicAudio final : public IBasicAudio_ {
public:
    Graph *g; tt::IUnknown *u;
    BasicAudio(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    DS_GRAPH_DISPATCH(IID_IBasicAudio, IBasicAudio_, kBasicAudioTable)
#define F(name, decl, args) DS_FWD(IBasicAudio_, IID_IBasicAudio, E_NOTIMPL, name, decl, args)
    F(put_Volume, (LONG v), (v)) F(get_Volume, (LONG *v), (v)) F(put_Balance, (LONG v), (v)) F(get_Balance, (LONG *v), (v))
#undef F
};
class BasicVideo final : public IBasicVideo_ {
public:
    Graph *g; tt::IUnknown *u;
    BasicVideo(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    DS_GRAPH_DISPATCH(IID_IBasicVideo, IBasicVideo_, kBasicVideoTable)
#define F(name, decl, args) DS_FWD(IBasicVideo_, IID_IBasicVideo, E_NOINTERFACE, name, decl, args)
    F(get_AvgTimePerFrame, (REFTIME *t), (t)) F(get_BitRate, (LONG *v), (v)) F(get_BitErrorRate, (LONG *v), (v))
    F(get_VideoWidth, (LONG *v), (v)) F(get_VideoHeight, (LONG *v), (v))
    F(put_SourceLeft, (LONG v), (v)) F(get_SourceLeft, (LONG *v), (v)) F(put_SourceWidth, (LONG v), (v)) F(get_SourceWidth, (LONG *v), (v))
    F(put_SourceTop, (LONG v), (v)) F(get_SourceTop, (LONG *v), (v)) F(put_SourceHeight, (LONG v), (v)) F(get_SourceHeight, (LONG *v), (v))
    F(put_DestinationLeft, (LONG v), (v)) F(get_DestinationLeft, (LONG *v), (v)) F(put_DestinationWidth, (LONG v), (v))
    F(get_DestinationWidth, (LONG *v), (v)) F(put_DestinationTop, (LONG v), (v)) F(get_DestinationTop, (LONG *v), (v))
    F(put_DestinationHeight, (LONG v), (v)) F(get_DestinationHeight, (LONG *v), (v))
    F(SetSourcePosition, (LONG l, LONG t, LONG w, LONG h), (l, t, w, h)) F(GetSourcePosition, (LONG *l, LONG *t, LONG *w, LONG *h), (l, t, w, h))
    F(SetDefaultSourcePosition, (), ()) F(SetDestinationPosition, (LONG l, LONG t, LONG w, LONG h), (l, t, w, h))
    F(GetDestinationPosition, (LONG *l, LONG *t, LONG *w, LONG *h), (l, t, w, h)) F(SetDefaultDestinationPosition, (), ())
    F(GetVideoSize, (LONG *w, LONG *h), (w, h)) F(GetVideoPaletteEntries, (LONG s, LONG n, LONG *got, LONG *p), (s, n, got, p))
    F(GetCurrentImage, (LONG *size, LONG *img), (size, img)) F(IsUsingDefaultSource, (), ()) F(IsUsingDefaultDestination, (), ())
    F(GetPreferredAspectRatio, (LONG *x, LONG *y), (x, y))
#undef F
};
class VideoWindow final : public IVideoWindow_ {
public:
    Graph *g; tt::IUnknown *u;
    VideoWindow(Graph *g_, tt::IUnknown *u_) : g(g_), u(u_) {}
    DS_GRAPH_UNKNOWN
    DS_GRAPH_DISPATCH(IID_IVideoWindow, IVideoWindow_, kVideoWindowTable)
    WINAPI bool in_fs() const;
#define F(name, decl, args) HRESULT WINAPI name decl override { \
        if (in_fs()) return (HRESULT)0x8004023B; \
        tt::CallRefs refs; \
        IVideoWindow_ *i = find_iface<IVideoWindow_>(g, IID_IVideoWindow); \
        if (!i) return E_NOINTERFACE; \
        refs.hold(i, release_com_safe_undo); \
        tt::AppCall app; \
        return i->name args; \
    }
#define P(name, T) F(put_##name, (T v), (v)) F(get_##name, (T *v), (v))
    P(Caption, BSTR) P(WindowStyle, LONG) P(WindowStyleEx, LONG) P(AutoShow, LONG) P(WindowState, LONG) P(BackgroundPalette, LONG)
    P(Visible, LONG) P(Left, LONG) P(Width, LONG) P(Top, LONG) P(Height, LONG) P(Owner, OAHWND)
    HRESULT WINAPI put_MessageDrain(OAHWND v) override;
    F(get_MessageDrain, (OAHWND *v), (v))
    F(get_BorderColor, (LONG *v), (v)) F(put_BorderColor, (LONG v), (v))
    HRESULT WINAPI TT_NOSP get_FullScreenMode(LONG *v) override;
    HRESULT WINAPI put_FullScreenMode(LONG v) override;
    F(SetWindowForeground, (LONG f), (f)) F(NotifyOwnerMessage, (OAHWND h, LONG m, LONG_PTR w, LONG_PTR l), (h, m, w, l))
    F(SetWindowPosition, (LONG l, LONG t, LONG w, LONG h), (l, t, w, h)) F(GetWindowPosition, (LONG *l, LONG *t, LONG *w, LONG *h), (l, t, w, h))
    F(GetMinIdealImageSize, (LONG *w, LONG *h), (w, h)) F(GetMaxIdealImageSize, (LONG *w, LONG *h), (w, h))
    F(GetRestorePosition, (LONG *l, LONG *t, LONG *w, LONG *h), (l, t, w, h)) F(HideCursor, (LONG h), (h)) F(IsCursorHidden, (LONG *h), (h))
#undef P
#undef F
};

struct FilterBox {
    LONG refs = 1;
    IBaseFilter_ *f;
    explicit FilterBox(IBaseFilter_ *p) : f(p) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IBaseFilter_ *p = f;
            delete this;
            tt::com_release_safe(p);
        }
    }
};
struct ComBoxQ {
    LONG refs = 1;
    tt::IUnknown *p;
    explicit ComBoxQ(tt::IUnknown *u) : p(u) {}
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
    void unpin()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            tt::IUnknown *u = p;
            delete this;
            tt::com_release_safe(u);
        }
    }
};
struct Entry { IBaseFilter_ *f; FilterBox *box; WCHAR name[128]; ComBoxQ *seek = nullptr; DWORD flags = 0; /* cached on first use, kept until removal (Windows) */ };
struct Event { LONG code; LONG_PTR p1, p2; };
struct RenderResult { int ok = 0, failed = 0, failed_audio = 0, failed_video = 0; bool unsupported = false; };

class EnumFilters final : public tt::Com<EnumFilters, IEnumFilters_> {
    LONG own_refs_ = 1;
    Graph *g_;
    std::vector<FilterBox *> f_;
    LONG ver_;
    size_t pos_;
    static void drop_boxes(std::vector<FilterBox *> &v)
    {
        for (auto *b : v) if (b) b->unpin();
        v.clear();
    }
public:
    EnumFilters(Graph *g, std::vector<FilterBox *> boxes, LONG ver, size_t pos);
    ~EnumFilters() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumFilters }); }
    HRESULT WINAPI Next(ULONG n, IBaseFilter_ **out, ULONG *got) override;
    HRESULT WINAPI Skip(ULONG n) override;
    HRESULT WINAPI Reset() override;
    HRESULT WINAPI Clone(IEnumFilters_ **out) override;
};

static void release_com_safe_undo(void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
static void unpin_filter_box_undo(void *p) { static_cast<FilterBox *>(p)->unpin(); }
static void unpin_com_box_q_undo(void *p) { static_cast<ComBoxQ *>(p)->unpin(); }
static void drop_filter_boxes(void *p)
{
    auto *vec = static_cast<std::vector<FilterBox *> *>(p);
    if (!vec) return;
    if (!tt_unwind_ending) {
        tt::UnwindUndo retry(vec, drop_filter_boxes);
        while (!vec->empty()) {
            FilterBox *b = vec->back();
            vec->pop_back();
            if (b) b->unpin();
        }
        retry.end();
    }
    delete vec;
}

void filter_pins(IBaseFilter_ *f, int dir /* -1: all */, std::vector<IPin_ *> &out, tt::CallRefs &refs)
{
    if (!f || !tt_probe_com_slots(f, { 10 })) return;
    IEnumPins_ *e = nullptr;
    HRESULT ehr;
    { tt::AppCall app; ehr = f->EnumPins(&e); }
    if (ehr < 0 || !e) return;
    tt::CallRefs erefs;
    erefs.hold(e, release_com_safe_undo);
    if (!tt_probe_com_slots(e, { 3 })) return;
    IPin_ *p = nullptr; ULONG got = 0;
    for (;;) {
        HRESULT nhr;
        { tt::AppCall app; nhr = e->Next(1, &p, &got); }
        if (nhr != S_OK || got != 1) break;
        if (!p) continue;
        erefs.hold(p, release_com_safe_undo);
        PIN_DIRECTION d;
        HRESULT qhr = E_FAIL;
        if (dir >= 0 && tt_probe_com_slots(p, { 9 })) { tt::AppCall app; qhr = p->QueryDirection(&d); }
        if ((dir < 0 || (qhr >= 0 && (int)d == dir)) && tt::try_vec_grow(out, out.size() + 1)) {
            refs.hold(p, release_com_safe_undo);
            erefs.give(p);
            out.push_back(p);
        } else {
            erefs.undo(p);
        }
        p = nullptr;
    }
}
IBaseFilter_ *pin_filter(IPin_ *p)
{
    if (!p || !tt_probe_com_slots(p, { 8 })) return nullptr;
    PIN_INFO i = {};
    HRESULT hr;
    { tt::AppCall app; hr = p->QueryPinInfo(&i); }
    if (hr < 0) return nullptr;
    if (i.pFilter) tt::com_release_safe(i.pFilter);   /* the graph holds it */
    return i.pFilter;
}
bool is_connected(IPin_ *p) { if (!p || !tt_probe_com_slots(p, { 6 })) return false; IPin_ *x = nullptr; HRESULT hr; { tt::AppCall app; hr = p->ConnectedTo(&x); } if (hr >= 0 && x) { tt::com_release_safe(x); return true; } return false; }

/* the other codes the graph handles by default: one bit each */
static uint32_t other_bit(LONG code)
{
    static const LONG codes[] = { EC_ACTIVATE, EC_DISPLAY_CHANGED, EC_CLOCK_CHANGED, EC_NEED_RESTART, EC_STARVATION,
                                  EC_WINDOW_DESTROYED, EC_VMR_RENDERDEVICE_SET, EC_CLOCK_UNSET };
    for (uint32_t i = 0; i < sizeof codes / sizeof *codes; i++)
        if (codes[i] == code) return 1u << i;
    return 0;
}

TT_GUID(IID_IPersistStream_q, 0x00000109, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

class GraphPersistStream final : public IPersistStream_ {
    tt::IUnknown *outer_;
public:
    explicit GraphPersistStream(tt::IUnknown *o) : outer_(o) {}
    DS_DELEGATE_UNKNOWN(outer_)
    HRESULT WINAPI GetClassID(GUID *clsid) override
    {
        return (clsid && tt_poke_copy(clsid, &CLSID_FilterGraph, sizeof(*clsid))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(void *pStm) override { return pStm ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI Save(void *pStm, BOOL) override { return pStm ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) override
    {
        return (pcbSize && tt_poke_zero(pcbSize, sizeof(*pcbSize))) ? S_OK : E_POINTER;
    }
};

class Graph final : public IFilterGraph2_ {
    struct InnerUnk final : tt::IUnknown {
        Graph *self_;
        explicit InnerUnk(Graph *s) : self_(s) {}
        HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
        {
            GUID g{};
            if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
            if (g == IID_IUnknown) {
                self_->inner_addref();
                return tt_com_qi_publish_ref(out, static_cast<tt::IUnknown *>(this), static_cast<tt::IUnknown *>(this));
            }
            return self_->inner_qi(g, out);
        }
        ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return self_->inner_addref(); }
        ULONG WINAPI __attribute__((no_stack_protector)) Release() override { return self_->inner_release(); }
    };
    LONG own_refs_ = 1;
    tt::IUnknown *outer_ = nullptr;
    InnerUnk inner_{ this };
    bool destroying_ = false;
    bool run_cancelled_ = false;
    size_t disconnect_idx_ = 0;
    std::vector<Entry> teardown_filters_;
public:
    void set_outer(tt::IUnknown *outer) { outer_ = outer; }
    tt::IUnknown *outer() const { return outer_; }
    tt::IUnknown *controlling_unknown() { return outer_ ? outer_ : static_cast<IFilterGraph2_ *>(this); }
    tt::IUnknown *inner_unknown() { return &inner_; }
    ULONG __attribute__((always_inline)) inner_addref() { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG __attribute__((always_inline)) inner_release()
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
    {
        if (tt::IUnknown *o = outer_) return tt_com_outer_qi(o, tt_refiid_ptr(iid), out);
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        return inner_qi(g, out);
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override
    {
        if (tt::IUnknown *o = outer_; __builtin_expect(o != nullptr, 0))
            return (ULONG)TT_COLD_CALL(tt::com_agg_cold<>::addref, o, 0);
        return inner_addref();
    }
    /* Fiber-keyed recursive lock (program code runs under it in places, so no no-suspend region): taken with
     * tt::CallLock, or tt::UnwindLock where the program is called */
    tt::CallMutex lock_;
    template <class T> T copied(const T &v) { tt::CallLock l(&lock_); return v; }
    using UnwindLock = tt::UnwindLock<tt::CallMutex>;
    pthread_mutex_t ev_lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t ev_cond_ = PTHREAD_COND_INITIALIZER;
    MediaControl mc_{ this, this };
    MediaEvent me_{ this, this };
    EventSink es_{ this, this };
    Seeking ms_{ this, this };
    Position mp_{ this, this };
    BasicAudio ba_{ this, this };
    BasicVideo bv_{ this, this };
    VideoWindow vw_{ this, this };
    GraphMediaFilter mf_{ this, this };
    GraphObjectWithSite ows_{ this, this };
    GraphVersionImpl gv_{ this, this };
    GraphVideoFrameStep vfs_{ this, this };
    GraphConfigImpl gc_{ this, this };
    GraphPersistStream ps_{ this };
    ComBoxQ *site_ = nullptr;
    tt::IUnknown *mapper_unk_ = nullptr;
    LONG version_ = 0;
    std::optional<tt_com_mta_hold> mta_;   /* CLSID_FilterGraph's worker thread keeps the MTA: filters make objects on their streaming threads */
    std::vector<Entry> filters_;     /* in order of addition */
    std::vector<FilterBox *> cached_filters_; /* IGraphConfig filter cache */
    ComBoxQ *clock_ = nullptr;
    bool clock_chosen_ = false;      /* the application set a clock (or none) */
    FILTER_STATE state_ = State_Stopped;   /* written under lock_ (set_state), read without it by notify() */
    /* IMediaControl::Run while a filter is still cueing: the graph is running, its filters stay paused until the
     * worker sees every filter cued and runs them (Windows) */
    bool run_pending_ = false, async_quit_ = false, async_dead_ = false, async_spawning_ = false;
    bool worker_starting_ = false;        /* async_run_main is in start_filters() */
    bool worker_ref_ = false;             /* and holds a reference of the graph (Release) */
    bool worker_ref_abandoned_ = false;   /* worker_ref_ left by a dead worker; dropped on next Release() */
    std::vector<FilterBox *> worker_boxes_;     /* active async_run_main snapshot (deferred on unwind/exit) */
    std::vector<FilterBox *> abandoned_boxes_;  /* boxes left by a dead worker; drained on app thread */
    struct AsyncGate {
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        Graph *g = nullptr;
        bool cleaned = false;
        bool abandoned = false;
        int refs = 2;   /* 1 held by Graph::async_gate_ (or spawning_gate_), 1 held by async_run_main */
        AsyncGate *next_retired = nullptr;
        static inline AsyncGate *retired_head = nullptr;
        explicit AsyncGate(Graph *graph) : g(graph) {}
        void destroy_self()
        {
            pthread_mutex_destroy(&mu);
            delete this;
        }
        void drop()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) destroy_self();
        }
        void drop_deferred()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                AsyncGate *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
                do { next_retired = h; }
                while (!__atomic_compare_exchange_n(&retired_head, &h, this, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
                tt_retire_drain_mark(&quartz_drain_hook_);
            }
        }
        static void repush_retired(void *p)
        {
            auto *rem = static_cast<AsyncGate *>(p);
            if (!rem) return;
            AsyncGate *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            AsyncGate *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&quartz_drain_hook_);
        }
        static WINAPI __attribute__((noinline, cold)) void drain_retired_slow()
        {
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
                tt_retire_drain_mark(&quartz_drain_hook_);
                return;
            }
            tt::UnwindUndo repush(nullptr, repush_retired, /*at_end=*/true);
            AsyncGate *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_head, (AsyncGate *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                AsyncGate *n = nullptr;
                {
                    tt::NoStop ns;
                    n = list->next_retired;
                    repush.held(n);
                    list->next_retired = nullptr;
                }
                list->destroy_self();
                list = n;
            }
            repush.end();
        }
        static inline void drain_retired()
        {
            if (__builtin_expect(__atomic_load_n(&retired_head, __ATOMIC_ACQUIRE) != nullptr, 0))
                drain_retired_slow();
        }
    };
    AsyncGate *async_gate_ = nullptr;     /* protected by lock_; lock order: lock_ -> gate->mu -> async_lock_ */
    AsyncGate *spawning_gate_ = nullptr;  /* protected by async_lock_; in-flight gate while async_spawning_ is true */
    unsigned run_gen_ = 0;           /* the run that counts: a start whose number is older has been cancelled */
    FILTER_STATE want_ = State_Stopped;   /* what the last Run, Pause or Stop asked for */
    struct ChangeToken {
        Graph *g = nullptr;
        uint64_t tid = 0;
        ChangeToken *next_retired = nullptr;
        static inline ChangeToken *retired_head = nullptr;
        static void repush_retired(void *p)
        {
            auto *rem = static_cast<ChangeToken *>(p);
            if (!rem) return;
            ChangeToken *tail = rem;
            while (tail->next_retired) tail = tail->next_retired;
            ChangeToken *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
            do { tail->next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_head, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&quartz_drain_hook_);
        }
        static WINAPI __attribute__((noinline, cold)) void drain_retired_slow()
        {
            if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
                tt_retire_drain_mark(&quartz_drain_hook_);
                return;
            }
            tt::UnwindUndo repush(nullptr, repush_retired, /*at_end=*/true);
            ChangeToken *list = nullptr;
            {
                tt::NoStop ns;
                list = __atomic_exchange_n(&retired_head, (ChangeToken *)nullptr, __ATOMIC_ACQ_REL);
                repush.held(list);
            }
            while (list) {
                ChangeToken *n = nullptr;
                {
                    tt::NoStop ns;
                    n = list->next_retired;
                    repush.held(n);
                    list->next_retired = nullptr;
                }
                delete list;
                list = n;
            }
            repush.end();
        }
        static inline void drain_retired()
        {
            if (__builtin_expect(__atomic_load_n(&retired_head, __ATOMIC_ACQUIRE) != nullptr, 0))
                drain_retired_slow();
        }
        void retire()
        {
            ChangeToken *h = __atomic_load_n(&retired_head, __ATOMIC_RELAXED);
            do { next_retired = h; }
            while (!__atomic_compare_exchange_n(&retired_head, &h, this, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
            tt_retire_drain_mark(&quartz_drain_hook_);
        }
    };
    static inline tt_retire_drain_hook quartz_drain_hook_ = {
        [] { AsyncGate::drain_retired(); ChangeToken::drain_retired(); }, nullptr, 0u, 0u
    };
    struct Changer { uint64_t thread; enum Kind { Change, Start, Stop } kind; };
    std::vector<Changer> changers_;       /* the fibers in start_filters() (Start), in stop() (Stop) and those with another Changing */
    unsigned late_stops_ = 0;             /* Stops of fibers that are not in changers_ */
    HANDLE async_thread_ = nullptr;
    pthread_mutex_t async_lock_ = PTHREAD_MUTEX_INITIALIZER;   /* leaf lock for async_cond_ and the members above from run_pending_ on */
    pthread_cond_t async_cond_ = PTHREAD_COND_INITIALIZER;   /* with async_lock_ (non-recursive) */
    uint64_t async_tid_ = 0;
    bool async_tid_set_ = false;
    REFERENCE_TIME start_ = 0, pause_stream_ = 0;
    bool started_ = false;           /* the filters were told to run at start_ since the state became State_Running */
    REFERENCE_TIME told_ = INT64_MIN;   /* the latest stream time GetCurrentPosition gave since start_ */
    bool settled_ = false;           /* pause_stream_ is the position already: the state follows once every filter has paused or stopped */
    REFERENCE_TIME resume_pos_ = -1; /* where the next start begins (after Stop) */
    LONGLONG seg_start_ = 0;         /* media time of stream time 0 */
    LONGLONG cached_stop_ = 0;       /* last valid GetStopPosition for completed graphs */
    GUID time_format_ = TIME_FORMAT_MEDIA_TIME;
    double rate_ = 1.0;
    bool threaded_ = false;          /* CLSID_FilterGraph vs CLSID_FilterGraphNoThread */
    /* events */
    std::deque<Event> events_;
    HANDLE ev_handle_ = nullptr;
    HWND notify_hwnd_ = nullptr; LONG notify_msg_ = 0; LONG_PTR notify_inst_ = 0; LONG notify_flags_ = 0;
    bool handle_complete_ = true, handle_repaint_ = true;
    uint32_t cancelled_other_ = 0;   /* per code, other_bit() (bug: one flag, so cancelling one code cancelled them all) */
    int renderers_ = 0, completed_ = 0;
    std::vector<IBaseFilter_ *> pending_;   /* the renderers whose EC_COMPLETE is still due (not referenced) */
    LONG completion_ = 0;            /* the code that ended playback, 0 while it runs */
    bool completion_consumed_ = false;
    bool complete_ = false;          /* every renderer has finished */
    struct FullscreenState {
        bool active = false;
        bool delegated = false;
        LONG style = 0, style_ex = 0, cursor_hidden = 0;
        OAHWND owner = 0, drain = 0, last_drain = 0;
        LONG sl = 0, st = 0, sw = 0, sh = 0;
        LONG dl = 0, dt = 0, dw = 0, dh = 0;
        LONG rl = 0, rt = 0, rw = 0, rh = 0;
        HRESULT def_src = S_FALSE, def_dst = S_FALSE;
    } fs_;

    /* A method that handles sent messages while it waits holds a reference of its own: the program's window procedure
     * can release the last one. */
    struct Pin {
        struct Ref { Graph *g; ~Ref() { g->inner_release(); } } ref;
        tt_unwind_entry on_unwind;
        __attribute__((always_inline)) explicit Pin(Graph *g)
            : ref{ (g->inner_addref(), g) }, on_unwind(g, [](void *p) { if (!tt_unwind_ending) static_cast<Graph *>(p)->inner_release(); }) {}
    };

    /* this thread handles a message that another thread sent and still waits for */
    static bool in_sent_message() { return (tt_user_in_send_message_ex(nullptr) & 9u /* ISMEX_SEND | ISMEX_REPLIED */) == 1u; }
    /* A filter's Run on the worker can be sending the message whose handler releases the graph. The graph cannot go
     * before that Run is back, which waits for the handler: the worker takes the reference over. */
    void drain_abandoned_boxes()
    {
        AsyncGate::drain_retired();
        ChangeToken::drain_retired();
        std::vector<FilterBox *> drop, drop_worker;
        {
            tt::SysvScopedLock al(async_lock_);
            drop.swap(abandoned_boxes_);
            if (async_dead_) drop_worker.swap(worker_boxes_);
        }
        for (auto *b : drop) b->unpin();
        for (auto *b : drop_worker) b->unpin();
    }
    ULONG WINAPI Release() override
    {
        if (__builtin_expect(__atomic_load_n(&worker_ref_abandoned_, __ATOMIC_ACQUIRE), 0)) {
            bool drop = false;
            {
                tt::ScopedLock al(async_lock_);
                if (worker_ref_abandoned_) {
                    __atomic_store_n(&worker_ref_abandoned_, false, __ATOMIC_RELEASE);
                    drop = true;
                }
            }
            if (drop) inner_release();   /* caller holds >= 1 ref, so this never reaches 0 */
        }
        if (tt::IUnknown *o = outer_) return tt::com_agg_cold<>::release(o);
        if (!in_sent_message()) return inner_release();
        bool worker;
        {
            tt::ScopedLock al(async_lock_);
            if (!worker_ref_ && worker_starting_) { worker_ref_ = true; inner_addref(); }
            worker = worker_ref_ && worker_starting_;   /* else it is giving the reference back */
        }
        const ULONG r = inner_release();
        return r && worker ? r - 1 : r;
    }

    Graph()
    {
        w32_load();
        ev_handle_ = w32.CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Graph *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->destroying_) {
            self->destroying_ = true;
            self->inner_addref(); /* a filter's AddRef and Release on the graph from here on do not reach 0 again */
        }
        tt::UnwindUndo retry(self, destroy);
        if (!self->run_cancelled_) {
            self->run_cancelled_ = true;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            self->cancel_run(State_Stopped);
            self->wait_starts();
        }
        HANDLE t = nullptr;
        AsyncGate *gate = nullptr;
        {
            tt::CallLock l(&self->lock_);
            {
                tt::SysvScopedLock al(self->async_lock_);
                self->async_quit_ = true;
                pthread_cond_broadcast(&self->async_cond_);
            }
            t = self->async_thread_;
            self->async_thread_ = nullptr;
            gate = self->async_gate_;
            self->async_gate_ = nullptr;
        }
        thread_join(t);
        if (gate) {
            {
                tt::SysvScopedLock gl(gate->mu);
                if (gate->g && !gate->cleaned) {
                    gate->cleaned = true;
                    self->cleanup_dead_worker_locked();
                }
                gate->g = nullptr;
            }
            gate->drop();
        }
        for (;;) {
            FilterBox *b = nullptr;
            {
                tt::SysvScopedLock al(self->async_lock_);
                if (!self->abandoned_boxes_.empty()) {
                    b = self->abandoned_boxes_.back();
                    self->abandoned_boxes_.pop_back();
                } else if (self->async_dead_ && !self->worker_boxes_.empty()) {
                    b = self->worker_boxes_.back();
                    self->worker_boxes_.pop_back();
                }
            }
            if (!b) break;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            b->unpin();
        }
        if (self->state_ != State_Stopped) {
            self->state_ = State_Stopped;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            self->stop_filters();
            self->set_state(State_Stopped);
        }
        { tt::SysvScopedLock el(self->ev_lock_); pthread_cond_broadcast(&self->ev_cond_); }
        /* Move filters_ into private teardown_filters_ so reentrant AddFilter/RemoveFilter
         * cannot dangle Entry references or observe internal teardown flag bits. */
        for (;;) {
            if (self->teardown_filters_.empty()) {
                tt::CallLock l(&self->lock_);
                if (self->filters_.empty()) break;
                self->teardown_filters_.swap(self->filters_);
                self->disconnect_idx_ = 0;
            }
            /* break connections on both sides first: external filters may hold refs on our pins */
            while (self->disconnect_idx_ < self->teardown_filters_.size()) {
                IBaseFilter_ *f = self->teardown_filters_[self->disconnect_idx_++].f;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (f) self->disconnect_all(f);
            }
            while (!self->teardown_filters_.empty()) {
                Entry &e = self->teardown_filters_.back();
                if (!(e.flags & 0x100u)) {
                    e.flags |= 0x100u;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    if (e.f) e.f->SetSyncSource(nullptr);
                }
                if (!(e.flags & 0x200u)) {
                    e.flags |= 0x200u;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    if (e.f) e.f->JoinFilterGraph(nullptr, nullptr);
                }
                if (ComBoxQ *sk = e.seek) { e.seek = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); sk->unpin(); }
                if (FilterBox *bx = e.box) { e.box = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); bx->unpin(); }
                self->teardown_filters_.pop_back();
            }
        }
        while (!self->cached_filters_.empty()) {
            FilterBox *cb = self->cached_filters_.back();
            self->cached_filters_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (cb) cb->unpin();
        }
        if (tt::IUnknown *m = self->mapper_unk_) { self->mapper_unk_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt::com_release_safe(m); }
        if (ComBoxQ *s = self->site_) { self->site_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); s->unpin(); }
        if (ComBoxQ *c = self->clock_) { self->clock_ = nullptr; __atomic_signal_fence(__ATOMIC_SEQ_CST); c->unpin(); }
        HANDLE ev = std::exchange(self->ev_handle_, nullptr);
        retry.end();
        delete self;
        if (ev) { if (tt::Ref o = tt::handle(ev, 0)) tt_handle_close_if(ev, o.get()); }
    }
    ~Graph()
    {
        if (ev_handle_) { if (tt::Ref o = tt::handle(ev_handle_, 0)) tt_handle_close_if(ev_handle_, o.get()); }
        pthread_cond_destroy(&async_cond_);
        pthread_mutex_destroy(&async_lock_);
        pthread_cond_destroy(&ev_cond_);
        pthread_mutex_destroy(&ev_lock_);
    }
    tt::IUnknown *ensure_mapper()
    {
        tt::IUnknown *m = __atomic_load_n(&mapper_unk_, __ATOMIC_ACQUIRE);
        if (m) return m;
        typedef HRESULT (WINAPI *cci_t)(const GUID &, tt::IUnknown *, DWORD, const GUID &, void **);
        cci_t cci = (cci_t)TT_BUILTIN_CACHED("ole32", "CoCreateInstance");
        if (!cci) return nullptr;
        tt::IUnknown *ctrl = outer() ? outer() : static_cast<IFilterGraph2_ *>(this);
        tt::IUnknown *created = nullptr;
        if (cci(CLSID_FilterMapper2_, ctrl, 1 /* CLSCTX_INPROC_SERVER */, IID_IUnknown, (void **)&created) < 0 || !created)
            return nullptr;
        tt::IUnknown *expected = nullptr;
        if (!__atomic_compare_exchange_n(&mapper_unk_, &expected, created, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            created->Release();
            return expected;
        }
        return created;
    }
    HRESULT inner_qi(const GUID &iid, void **out)
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
        if (g == IID_IFilterMapper_ || g == IID_IFilterMapper2_ || g == IID_IFilterMapper3_ || g == IID_IAMFilterData_) {
            tt::IUnknown *m = ensure_mapper();
            return m ? m->QueryInterface(g, out) : E_NOINTERFACE;
        }
        void *p = nullptr;
        if ((!outer() && g == IID_IUnknown) || g == IID_IFilterGraph || g == IID_IGraphBuilder || g == IID_IFilterGraph2) p = static_cast<IFilterGraph2_ *>(this);
        else if (g == IID_IMediaControl) p = static_cast<IMediaControl_ *>(&mc_);
        else if (g == IID_IMediaEvent || g == IID_IMediaEventEx) p = static_cast<IMediaEventEx_ *>(&me_);
        else if (g == IID_IMediaEventSink) p = static_cast<IMediaEventSink_ *>(&es_);
        else if (g == IID_IMediaSeeking) p = static_cast<IMediaSeeking_ *>(&ms_);
        else if (g == IID_IMediaPosition) p = static_cast<IMediaPosition_ *>(&mp_);
        else if (g == IID_IBasicAudio) p = static_cast<IBasicAudio_ *>(&ba_);
        else if (g == IID_IBasicVideo || g == IID_IBasicVideo2) p = static_cast<IBasicVideo_ *>(&bv_);
        else if (g == IID_IVideoWindow) p = static_cast<IVideoWindow_ *>(&vw_);
        else if (g == IID_IMediaFilter || g == IID_IPersist) p = static_cast<IMediaFilter_ *>(&mf_);
        else if (g == IID_IObjectWithSite_) p = static_cast<IObjectWithSite_ *>(&ows_);
        else if (g == IID_IGraphVersion_) p = static_cast<IGraphVersion_ *>(&gv_);
        else if (g == IID_IVideoFrameStep_) p = static_cast<IVideoFrameStep_ *>(&vfs_);
        else if (g == IID_IGraphConfig_) p = static_cast<IGraphConfig_ *>(&gc_);
        else if (g == IID_IPersistStream_q) p = static_cast<IPersistStream_ *>(&ps_);
        if (!p) return tt_com_qi_ftm(controlling_unknown(), g, out);
        if (outer() && !tt::com_outer_slot_ok(outer(), 1)) return E_FAIL;
        AddRef();
        if (!tt::com_poke_ptr_ms(out, p)) {
            Release();
            return E_POINTER;
        }
        return S_OK;
    }

    /* ---- filters ---- */
    Entry *find(IBaseFilter_ *f) { for (auto &e : filters_) if (e.f == f) return &e; return nullptr; }
    bool name_taken(const WCHAR *n) { for (auto &e : filters_) if (weq(e.name, n)) return true; return false; }
    HRESULT WINAPI AddFilter(IBaseFilter_ *filter, const WCHAR *name) override
    {
        if (!filter) return E_POINTER;
        WCHAR name_snap[128] = {};
        if (name) {
            for (size_t i = 0; i < 127; i++) {
                if (!tt_mem_readable(name + i, sizeof(WCHAR))) return E_POINTER;
                if (!name[i]) break;
                name_snap[i] = name[i];
            }
        }
        const WCHAR *safe_name = name_snap[0] ? name_snap : nullptr;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        if (!tt::com_addref_safe(filter)) return E_POINTER;
        FilterBox *box = new (std::nothrow) FilterBox(filter);
        if (!box) { tt::com_release_safe(filter); return E_OUTOFMEMORY; }
        refs.hold(box, unpin_filter_box_undo);
        HRESULT ret = S_OK;
        bool already = false;
        bool rename = false;
        bool set_clk = false;
        ComBoxQ *clk = nullptr;
        WCHAR chosen[128] = {};
        {
            tt::CallLock l(&lock_);
            if (find(filter)) {
                already = true;
                if (safe_name && !name_taken(safe_name)) {
                    wcopy(chosen, 128, safe_name);
                    rename = true;
                }
            } else {
                if (safe_name) {
                    wcopy(chosen, 128, safe_name);
                    if (name_taken(chosen)) {   /* "name 0001" */
                        size_t n = 0; while (n < 122 && chosen[n]) n++;
                        for (int i = 1; i < 10000; i++) {
                            WCHAR suffix[6] = { ' ', (WCHAR)('0' + i / 1000), (WCHAR)('0' + i / 100 % 10), (WCHAR)('0' + i / 10 % 10), (WCHAR)('0' + i % 10), 0 };
                            memcpy(chosen + n, suffix, sizeof suffix);
                            if (!name_taken(chosen)) break;
                        }
                        ret = VFW_S_DUPLICATE_NAME;
                    }
                } else {
                    for (int i = 1; i < 10000; i++) {
                        WCHAR gen[5] = { (WCHAR)('0' + i / 1000), (WCHAR)('0' + i / 100 % 10), (WCHAR)('0' + i / 10 % 10), (WCHAR)('0' + i % 10), 0 };
                        wcopy(chosen, 128, gen);
                        if (!name_taken(chosen)) break;
                    }
                }
                set_clk = (clock_chosen_ || clock_);
                clk = clock_;
                if (clk) clk->pin();
            }
        }
        if (clk) refs.hold(clk, unpin_com_box_q_undo);
        if (already) {
            /* already in this graph: Win11 26100 takes it again (S_OK) under the new name, FindFilterByName finds
             * it by that; one entry still (a single RemoveFilter takes it out) */
            if (rename && tt_probe_com_slots(filter, { 13 })) {
                HRESULT jhr;
                { tt::AppCall app; jhr = filter->JoinFilterGraph(this, chosen); }
                if (jhr >= 0) {
                    tt::CallLock l(&lock_);
                    if (Entry *cur = find(filter)) wcopy(cur->name, 128, chosen);
                }
            }
        } else {
            if (!tt_probe_com_slots(filter, { 13 })) return E_POINTER;
            HRESULT hr;
            { tt::AppCall app; hr = filter->JoinFilterGraph(this, chosen); }
            if (hr < 0) {
                ret = hr;
            } else {
                if (set_clk && tt_probe_com_slots(filter, { 8 })) {
                    tt::AppCall app;
                    filter->SetSyncSource(clk ? static_cast<IReferenceClock_ *>(clk->p) : nullptr);
                }
                bool oom = false;
                bool adopted = false;
                {
                    tt::CallLock l(&lock_);
                    if (Entry *cur = find(filter)) {
                        wcopy(cur->name, 128, chosen);
                    } else if (!tt::try_vec_grow(filters_, filters_.size() + 1u)) {
                        oom = true;
                    } else {
                        Entry e;
                        e.f = filter;
                        e.box = box;
                        wcopy(e.name, 128, chosen);
                        filters_.push_back(e);
                        __atomic_add_fetch(&version_, 1, __ATOMIC_RELEASE);
                        adopted = true;
                    }
                }
                if (adopted) refs.give(box);
                if (oom) {
                    if (tt_probe_com_slots(filter, { 13 })) {
                        tt::AppCall app;
                        filter->JoinFilterGraph(nullptr, nullptr);
                    }
                    return E_OUTOFMEMORY;
                }
            }
        }
        return ret;
    }
    /* the peer first, then the pin; `stop_on_error`: give up at the first failure and return it */
    HRESULT disconnect_all(IBaseFilter_ *f, bool stop_on_error = false)
    {
        tt::CallRefs refs;
        tt::BoxVec<IPin_ *> pins;
        if (!pins.v) return E_OUTOFMEMORY;
        filter_pins(f, -1, *pins.v, refs);
        HRESULT res = S_OK;
        for (auto *p : *pins.v) {
            if (!tt_probe_com_slots(p, { 5, 6 })) continue;
            IPin_ *peer = nullptr;
            HRESULT chr;
            { tt::AppCall app; chr = p->ConnectedTo(&peer); }
            if (chr < 0 || !peer) continue;
            refs.hold(peer, release_com_safe_undo);
            HRESULT hr = S_OK;
            if (tt_probe_com_slots(peer, { 5 })) { tt::AppCall app; hr = peer->Disconnect(); }
            refs.undo(peer);
            if (hr >= 0) { tt::AppCall app; hr = p->Disconnect(); }
            if (hr < 0 && res >= 0) res = hr;
            if (res < 0 && stop_on_error) break;
        }
        return res;
    }
    HRESULT WINAPI RemoveFilter(IBaseFilter_ *filter) override
    {
        if (!filter) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        FilterBox *pin_box = nullptr;
        {
            tt::CallLock l(&lock_);
            Entry *e = find(filter);
            if (!e) return S_OK;
            pin_box = e->box;
            if (pin_box) pin_box->pin();
        }
        if (pin_box) refs.hold(pin_box, unpin_filter_box_undo);
        /* Windows leaves the filter's state alone, and keeps it in the graph when a pin cannot be disconnected
         * (bug: it was stopped first, so a paused graph lost a running filter's state) */
        if (HRESULT hr = disconnect_all(filter, true); hr < 0)
            return hr;
        if (tt_probe_com_slots(filter, { 13 })) { tt::AppCall app; filter->JoinFilterGraph(nullptr, nullptr); }
        FilterBox *drop = nullptr;
        ComBoxQ *seek = nullptr;
        {
            tt::CallLock l(&lock_);
            /* the guest callbacks above may have added or removed filters (filters_ reallocated) */
            Entry *e = find(filter);
            if (e) {
                drop = e->box;
                seek = e->seek;
                filters_.erase(filters_.begin() + (e - filters_.data()));
                cached_stop_ = 0;
                __atomic_add_fetch(&version_, 1, __ATOMIC_RELEASE);
            }
        }
        if (seek) refs.hold(seek, unpin_com_box_q_undo);
        if (drop) refs.hold(drop, unpin_filter_box_undo);
        return S_OK;
    }
    void snapshot_filter_boxes(std::vector<FilterBox *> &out, LONG *ver)
    {
        out.clear();
        tt::CallLock l(&lock_);
        if (tt::try_vec_grow(out, filters_.size())) {
            for (size_t i = filters_.size(); i-- > 0;) {
                if (filters_[i].box) {
                    filters_[i].box->pin();
                    out.push_back(filters_[i].box);
                }
            }
        }
        *ver = __atomic_load_n(&version_, __ATOMIC_ACQUIRE);
    }
    HRESULT WINAPI EnumFilters(IEnumFilters_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        std::vector<FilterBox *> v;
        LONG ver = 0;
        snapshot_filter_boxes(v, &ver);
        auto *e = new (std::nothrow) class EnumFilters(this, std::move(v), ver, 0);
        if (!e) {
            for (auto *b : v) if (b) b->unpin();
            return E_OUTOFMEMORY;
        }
        return tt::com_publish_owned(out, static_cast<IEnumFilters_ *>(e), e);
    }
    HRESULT WINAPI FindFilterByName(const WCHAR *name, IBaseFilter_ **filter) override
    {
        if (!name || !tt::com_clear(filter)) return E_POINTER;
        FilterBox *found = nullptr;
        {
            std::u16string name_snap;
            for (;;) {
                bool oom = false;
                if (tt_peek_guest_wstr(name, name_snap, false, &oom)) break;
                if (oom) return E_OUTOFMEMORY;
                std::u16string().swap(name_snap);
                tt_raise_guest_fault(false);
            }
            tt::UnwindLock l(lock_);
            for (auto &e : filters_) if (weq(e.name, (const WCHAR *)name_snap.c_str())) { found = e.box; if (found) found->pin(); break; }
        }
        if (!found) return VFW_E_NOT_FOUND;
        tt::CallRefs refs;
        IBaseFilter_ *f = nullptr;
        {
            tt::UnwindUndo found_u(found, [](void *p) { if (p && !tt_unwind_ending) static_cast<FilterBox *>(p)->unpin(); });
            f = found->f;
            if (!tt::com_addref_safe(f)) { found_u.end(); found->unpin(); return E_FAIL; }
            refs.hold(f, [](void *p) { tt::com_release_safe(static_cast<IBaseFilter_ *>(p)); });
            found_u.back();
            found_u.end();
            found->unpin();
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(filter), f)) return E_POINTER;
        refs.give(f);
        return S_OK;
    }
    HRESULT WINAPI ConnectDirect(IPin_ *out, IPin_ *in, const AM_MEDIA_TYPE *mt) override
    {
        if (!out || !in || !tt_probe_com_slots(out, { 3, 9 }) || !tt_probe_com_slots(in, { 9 })) return E_POINTER;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        PIN_DIRECTION d1 = PINDIR_OUTPUT, d2 = PINDIR_INPUT;
        HRESULT q1, q2;
        { tt::AppCall app; q1 = out->QueryDirection(&d1); }
        if (q1 < 0) return VFW_E_INVALID_DIRECTION;
        { tt::AppCall app; q2 = in->QueryDirection(&d2); }
        if (q2 < 0 || d1 == d2) return VFW_E_INVALID_DIRECTION;
        IBaseFilter_ *fo = pin_filter(out), *fi = pin_filter(in);
        if (!fo || !fi) return VFW_E_NOT_IN_GRAPH;
        {
            tt::CallLock l(&lock_);
            if (!find(fo) || !find(fi)) return VFW_E_NOT_IN_GRAPH;
        }
        if (flows_to(in, out)) return VFW_E_CIRCULAR_GRAPH_;
        { tt::AppCall app; return out->Connect(in, mt); }
    }
    /* whether data entering input pin `in` reaches output pin `target`: through the pins QueryInternalConnections
     * names (E_NOTIMPL or another failure: every output pin of the filter) and the existing connections downstream */
    bool flows_to(IPin_ *start_in, IPin_ *target)
    {
        if (!start_in) return false;
        tt::BoxVec<IPin_ *> work_box;
        tt::Box<std::unordered_set<IPin_ *>> seen_box;
        if (!work_box.v || !seen_box) return false;
        tt::CallRefs work_refs;
        if (!tt::try_vec_grow(*work_box.v, 1) || !tt::try_hash_insert_probe(*seen_box)) return false;
        seen_box->insert(start_in);
        work_box.v->push_back(start_in);
        while (!work_box.v->empty()) {
            IPin_ *in = work_box.v->back();
            work_box.v->pop_back();
            IBaseFilter_ *f = pin_filter(in);
            if (!f) continue;
            tt::BoxVec<IPin_ *> outs_box;
            if (!outs_box.v) return false;
            tt::CallRefs refs;
            ULONG n = 0;
            HRESULT hr = E_NOTIMPL;
            if (tt_probe_com_slots(in, { 13 })) {
                tt::AppCall app;
                hr = in->QueryInternalConnections(nullptr, &n);
            }
            if (hr < 0) {
                filter_pins(f, PINDIR_OUTPUT, *outs_box.v, refs);
            } else if (n && tt::try_vec_grow(*outs_box.v, n)) {
                outs_box.v->assign(n, nullptr);
                HRESULT hr2;
                { tt::AppCall app; hr2 = in->QueryInternalConnections(outs_box.v->data(), &n); }
                if (hr2 != S_OK) n = 0;
                outs_box.v->resize(n < outs_box.v->size() ? n : outs_box.v->size());
                for (auto *o : *outs_box.v) if (o) refs.hold(o, release_com_safe_undo);
            }
            for (auto *o : *outs_box.v) {
                if (!o) continue;
                if (o == target) return true;
                if (tt_probe_com_slots(o, { 6 })) {
                    IPin_ *peer = nullptr;
                    HRESULT chr;
                    { tt::AppCall app; chr = o->ConnectedTo(&peer); }
                    if (chr >= 0 && peer) {
                        if (seen_box->count(peer)) {
                            tt::com_release_safe(peer);
                        } else if (tt::try_vec_grow(*work_box.v, work_box.v->size() + 1) &&
                                   tt::try_hash_insert_probe(*seen_box)) {
                            seen_box->insert(peer);
                            work_box.v->push_back(peer);
                            work_refs.hold(peer, release_com_safe_undo);
                        } else {
                            tt::com_release_safe(peer);
                        }
                    }
                }
            }
        }
        return false;
    }
    HRESULT WINAPI Reconnect(IPin_ *pin) override { return ReconnectEx(pin, nullptr); }
    HRESULT WINAPI ReconnectEx(IPin_ *pin, const AM_MEDIA_TYPE *mt) override
    {
        if (!pin) return E_POINTER;
        {
            tt::CallLock l(&lock_);
            if (state_ != State_Stopped) return VFW_E_WRONG_STATE;
        }
        IPin_ *peer = nullptr;
        if (pin->ConnectedTo(&peer) < 0 || !peer) return VFW_E_NOT_CONNECTED;
        PIN_DIRECTION d;
        pin->QueryDirection(&d);
        IPin_ *out = d == PINDIR_OUTPUT ? pin : peer, *in = d == PINDIR_OUTPUT ? peer : pin;
        /* Windows passes the caller's type as is: Reconnect (NULL) lets the pins negotiate again
         * (bug: the old connection type was forced) */
        out->Disconnect(); in->Disconnect();
        HRESULT hr = out->Connect(in, mt);
        peer->Release();
        return hr;
    }
    HRESULT WINAPI Disconnect(IPin_ *pin) override
    {
        if (!pin) return E_POINTER;
        return pin->Disconnect();
    }
    HRESULT WINAPI SetDefaultSyncSource() override
    {
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IReferenceClock_ *c = nullptr;
        {
            BoxList boxes;
            if (!boxes.v) return E_OUTOFMEMORY;
            LONG ver = 0;
            snapshot_filter_boxes(*boxes.v, &ver);
            for (size_t i = boxes.v->size(); i-- > 0; ) {
                HRESULT qhr = q_qi((*boxes.v)[i]->f, IID_IReferenceClock, (void **)&c);
                if (qhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
                if (qhr >= 0 && c) { refs.hold(c, release_com_safe_undo); break; }
                c = nullptr;
            }
        }
        HRESULT hr = S_OK;
        if (!c) {
            hr = create_system_clock(IID_IReferenceClock, (void **)&c);
            if (hr >= 0 && c) refs.hold(c, release_com_safe_undo);
        }
        if (hr < 0 || !c) return hr < 0 ? hr : E_FAIL;
        ComBoxQ *nb = new (std::nothrow) ComBoxQ(c);
        if (!nb) return E_OUTOFMEMORY;
        refs.hold(nb, unpin_com_box_q_undo);
        refs.give(c);
        ComBoxQ *old = nullptr;
        bool changed = false;
        bool adopted = false;
        BoxList snap;
        {
            tt::UnwindLock l(lock_);   /* calls the program's filters */
            if (state_ != State_Stopped) { hr = VFW_E_NOT_STOPPED; }   /* Win11 26100 */
            else {
                hr = snap.v ? set_clock_locked(nb, &old, *snap.v, &changed) : E_OUTOFMEMORY;
                adopted = (hr >= 0);
            }
        }
        if (adopted) refs.give(nb);
        if (old) old->unpin();
        if (changed) post(EC_CLOCK_CHANGED, 0, 0);
        return hr;
    }
    HRESULT set_clock_locked(ComBoxQ *nb, ComBoxQ **old_out, std::vector<FilterBox *> &snap, bool *changed_out = nullptr)
    {
        IReferenceClock_ *c = nb ? static_cast<IReferenceClock_ *>(nb->p) : nullptr;
        bool changed = (clock_ ? clock_->p : nullptr) != (nb ? nb->p : nullptr);
        if (!tt::try_vec_grow(snap, filters_.size())) return E_OUTOFMEMORY;
        for (auto &e : filters_) {
            if (e.box) {
                e.box->pin();
                snap.push_back(e.box);
            }
        }
        for (auto *b : snap) {
            if (b->f && tt_probe_com_slots(b->f, { 8 })) { tt::AppCall app; b->f->SetSyncSource(c); }
        }
        *old_out = clock_;
        clock_ = nb;
        clock_chosen_ = true;
        if (changed_out) *changed_out = changed;
        return S_OK;
    }

    /* ---- intelligent connect ---- */
    struct ThreadedScope {
        bool prev_;
        explicit ThreadedScope(bool on) : prev_(dshow_in_threaded_graph()) { dshow_set_threaded_graph(on); }
        ~ThreadedScope() { dshow_set_threaded_graph(prev_); }
    };
    HRESULT add_new(HRESULT (*create)(const GUID &, void **), const WCHAR *name, IBaseFilter_ **out)
    {
        ThreadedScope ts(threaded_);
        IBaseFilter_ *f = nullptr;
        HRESULT hr = create(IID_IBaseFilter, (void **)&f);
        if (hr < 0) return hr;
        hr = AddFilter(f, name);
        if (hr < 0) { f->Release(); return hr; }
        *out = f;   /* the caller's reference */
        return S_OK;
    }
    void remove_new(IBaseFilter_ *f) { RemoveFilter(f); f->Release(); }
    /* an unconnected output pin that rendering would follow (a "~" pin name is not rendered: Windows) */
    static bool has_free_out(IBaseFilter_ *f)
    {
        tt::CallRefs refs;
        tt::BoxVec<IPin_ *> outs;
        if (!outs.v) return false;
        filter_pins(f, PINDIR_OUTPUT, *outs.v, refs);
        bool any = false;
        for (auto *o : *outs.v) any = any || (!is_connected(o) && !pin_is_hidden(o));
        return any;
    }
    /* Connect through `mid`: VFW_S_PARTIAL_RENDER when it has another output left unconnected (Windows) */
    static HRESULT linked_hr(IBaseFilter_ *mid) { return has_free_out(mid) ? VFW_S_PARTIAL_RENDER : S_OK; }
    /* the (major, sub) types `out` offers, each tried against FilterMapper2 (Windows: not only the first) */
    static void pin_types(IPin_ *out, std::vector<std::pair<GUID, GUID>> &v)
    {
        v.clear();
        if (!out || !tt_probe_com_slots(out, { 12 })) return;
        IEnumMediaTypes_ *e = nullptr;
        HRESULT ehr;
        { tt::AppCall app; ehr = out->EnumMediaTypes(&e); }
        if (ehr < 0 || !e) return;
        tt::CallRefs refs;
        refs.hold(e, release_com_safe_undo);
        if (!tt_probe_com_slots(e, { 3 })) return;
        AM_MEDIA_TYPE *t = nullptr; ULONG got = 0;
        while (v.size() < 32) {
            HRESULT nhr;
            { tt::AppCall app; nhr = e->Next(1, &t, &got); }
            if (nhr != S_OK || got != 1 || !t) break;
            if (tt::try_vec_grow(v, v.size() + 1)) v.emplace_back(t->majortype, t->subtype);
            mt_delete(t);
            t = nullptr;
        }
    }
    /* the first unconnected input pin of `f` that `out` connects to */
    HRESULT connect_to_filter(IPin_ *out, IBaseFilter_ *f, IPin_ *only_in)
    {
        if (!out || !tt_probe_com_slots(out, { 3 })) return VFW_E_CANNOT_CONNECT;
        tt::CallRefs refs;
        tt::BoxVec<IPin_ *> ins;
        if (!ins.v) return E_OUTOFMEMORY;
        filter_pins(f, PINDIR_INPUT, *ins.v, refs);
        HRESULT hr = VFW_E_CANNOT_CONNECT;
        for (auto *in : *ins.v) {
            if (is_connected(in)) continue;
            if (only_in && in != only_in) continue;
            { tt::AppCall app; hr = out->Connect(in, nullptr); }
            if (hr >= 0) break;
        }
        return hr;
    }
    static bool is_stub_mapper_clsid(const GUID &c)
    {
        static const GUID stubs[] = {
            { 0x1b544c20, 0xfd0b, 0x11ce, { 0x8c, 0x63, 0x00, 0xaa, 0x00, 0x44, 0xb5, 0x1e } }, /* CLSID_AviSplitter */
            { 0x336475d0, 0x942a, 0x11ce, { 0xa8, 0x70, 0x00, 0xaa, 0x00, 0x2f, 0xea, 0xb5 } }, /* CLSID_MPEG1Splitter */
            { 0xd51bd5a1, 0x7548, 0x11cf, { 0xa5, 0x20, 0x00, 0x80, 0xc7, 0x7e, 0xf5, 0x8a } }, /* CLSID_WAVEParser */
            { 0xcf49d4e0, 0x1115, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } }, /* CLSID_AVIDec */
            { 0x1643e180, 0x90f5, 0x11ce, { 0x97, 0xd5, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } }, /* CLSID_Colour */
            { 0x6a08cf80, 0x0e18, 0x11cf, { 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67 } }, /* CLSID_ACMWrapper */
            { 0x4a2286e0, 0x7bef, 0x11ce, { 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c } }, /* CLSID_CMpegAudioCodec */
            { 0xfeb50740, 0x7bef, 0x11ce, { 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c } }, /* CLSID_CMpegVideoCodec */
            { 0x38be3000, 0xdbf4, 0x11d0, { 0x86, 0x0e, 0x00, 0xa0, 0x24, 0xcf, 0xef, 0x6d } }, /* CLSID_MPEGLayer3Decoder */
            { 0x94297043, 0xbd82, 0x4dfd, { 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20 } }, /* CLSID_DMOWrapperFilter */
        };
        for (const auto &s : stubs) if (c == s) return true;
        return false;
    }
    static bool has_filter(const std::vector<IBaseFilter_ *> &v, IBaseFilter_ *f)
    {
        for (auto *x : v) if (x == f) return true;
        return false;
    }
    static bool has_clsid(const std::vector<GUID> &v, const GUID &g)
    {
        for (const auto &x : v) if (x == g) return true;
        return false;
    }
    void render_outputs(IBaseFilter_ *f, RenderResult *r, std::vector<IBaseFilter_ *> &visited,
                        std::vector<GUID> &visited_clsids, tt::CallRefs &refs)
    {
        bool pushed = false;
        if (f && !has_filter(visited, f)) { visited.push_back(f); pushed = true; }
        tt::CallRefs pin_refs;
        tt::BoxVec<IPin_ *> outs;
        if (outs.v) {
            filter_pins(f, PINDIR_OUTPUT, *outs.v, pin_refs);
            for (auto *o : *outs.v) {
                if (is_connected(o)) continue;
                PIN_INFO pi = {};
                HRESULT phr = E_FAIL;
                if (tt_probe_com_slots(o, { 8 })) { tt::AppCall app; phr = o->QueryPinInfo(&pi); }
                if (phr >= 0) {
                    if (pi.pFilter) tt::com_release_safe(pi.pFilter);
                    if (pi.achName[0] == '~') continue;   /* "~" pin name (not ID) is not rendered (Windows) */
                }
                render_pin(o, r, visited, visited_clsids, refs);
            }
        }
        if (pushed) visited.pop_back();
    }
    bool pin_major(IPin_ *p, GUID *major, GUID *sub = nullptr)
    {
        if (!p) return false;
        AM_MEDIA_TYPE mt = {};
        if (is_connected(p) && tt_probe_com_slots(p, { 7 })) {
            HRESULT chr;
            { tt::AppCall app; chr = p->ConnectionMediaType(&mt); }
            if (chr >= 0) {
                *major = mt.majortype;
                if (sub) *sub = mt.subtype;
                mt_free(&mt);
                return true;
            }
        }
        IEnumMediaTypes_ *e = nullptr;
        bool ok = false;
        HRESULT ehr = E_FAIL;
        if (tt_probe_com_slots(p, { 12 })) { tt::AppCall app; ehr = p->EnumMediaTypes(&e); }
        if (ehr >= 0 && e) {
            tt::CallRefs refs;
            refs.hold(e, release_com_safe_undo);
            if (tt_probe_com_slots(e, { 3 })) {
                AM_MEDIA_TYPE *t = nullptr; ULONG got = 0;
                HRESULT nhr;
                { tt::AppCall app; nhr = e->Next(1, &t, &got); }
                if (nhr == S_OK && got == 1 && t) {
                    *major = t->majortype;
                    if (sub) *sub = t->subtype;
                    mt_delete(t);
                    ok = true;
                }
            }
        }
        return ok;
    }
    bool try_mapper_render(IPin_ *out, const GUID &major, const GUID &sub, RenderResult *r,
                           std::vector<IBaseFilter_ *> &visited, std::vector<GUID> &visited_clsids, tt::CallRefs &refs)
    {
        if (tt_stack_ends(65536) || major == GUID_NULL_) return false;
        tt::IUnknown *mu = ensure_mapper();
        if (!mu) return false;
        IFilterMapper2_q *fm = nullptr;
        if (q_qi(mu, IID_IFilterMapper2_, (void **)&fm) < 0 || !fm) return false;
        GUID types[2] = { major, sub };
        IEnumMoniker_q *em = nullptr;
        HRESULT hr = fm->EnumMatchingFilters(&em, 0, FALSE, 0x00200001u /* MERIT_DO_NOT_USE + 1 */,
                                             TRUE, 1, types, nullptr, nullptr, FALSE, FALSE, 0, nullptr, nullptr, nullptr);
        fm->Release();
        if (hr < 0 || !em) return false;
        tt::CallRefs mrefs;
        mrefs.hold(em, release_com_safe_undo);
        if (!tt_probe_com_slots(em, { 3 })) return false;
        bool rendered = false;
        IMoniker_q *mk = nullptr;
        ULONG got = 0;
        for (int tried = 0; !rendered && tried < 32; ++tried) {
            HRESULT nhr;
            { tt::AppCall app; nhr = em->Next(1, &mk, &got); }
            if (nhr != S_OK || got != 1 || !mk) break;
            mrefs.hold(mk, release_com_safe_undo);
            IBaseFilter_ *f = nullptr;
            HRESULT bhr = E_FAIL;
            if (tt_probe_com_slots(mk, { 8 })) {
                tt::StackGuid sg_bf(IID_IBaseFilter);
                if (sg_bf) { tt::AppCall app; bhr = mk->BindToObject(nullptr, nullptr, sg_bf, (void **)&f); }
            }
            if (bhr >= 0 && f) {
                mrefs.hold(f, release_com_safe_undo);
                GUID clsid = {};
                HRESULT ghr = E_FAIL;
                if (tt_probe_com_slots(f, { 3 })) { tt::AppCall app; ghr = f->GetClassID(&clsid); }
                bool have_clsid = ghr >= 0 && !(clsid == GUID_NULL_);
                if ((!have_clsid || (!is_stub_mapper_clsid(clsid) && !has_clsid(visited_clsids, clsid))) && AddFilter(f, nullptr) >= 0) {
                    if (connect_to_filter(out, f, nullptr) >= 0) {
                        if (!has_free_out(f)) {
                            r->ok++;
                            rendered = true;
                        } else {
                            if (have_clsid) visited_clsids.push_back(clsid);
                            RenderResult subr;
                            render_outputs(f, &subr, visited, visited_clsids, refs);
                            if (have_clsid) visited_clsids.pop_back();
                            if (subr.ok) {
                                r->ok += subr.ok; r->failed += subr.failed;
                                r->failed_audio += subr.failed_audio; r->failed_video += subr.failed_video;
                                rendered = true;
                            } else {
                                disconnect_all(f);
                                RemoveFilter(f);
                            }
                        }
                    } else {
                        RemoveFilter(f);
                    }
                }
                mrefs.undo(f);
            }
            mrefs.undo(mk);
            mk = nullptr;
        }
        return rendered;
    }
    bool try_mapper_connect(IPin_ *out, IPin_ *in, const GUID &major, const GUID &sub, HRESULT *res)
    {
        if (major == GUID_NULL_) return false;
        tt::IUnknown *mu = ensure_mapper();
        if (!mu || !tt_probe_com_slots(mu, {})) return false;
        tt::CallRefs mrefs;
        IFilterMapper2_q *fm = nullptr;
        HRESULT qhr = q_qi(mu, IID_IFilterMapper2_, (void **)&fm);
        if (qhr < 0 || !fm) return false;
        mrefs.hold(fm, release_com_safe_undo);
        if (!tt_probe_com_slots(fm, { 6 })) return false;
        GUID types[2] = { major, sub };
        IEnumMoniker_q *em = nullptr;
        HRESULT hr;
        {
            tt::AppCall app;
            hr = fm->EnumMatchingFilters(&em, 0, FALSE, 0x00200001u,
                                         TRUE, 1, types, nullptr, nullptr, FALSE, TRUE, 0, nullptr, nullptr, nullptr);
        }
        mrefs.undo(fm);
        if (hr < 0 || !em) return false;
        mrefs.hold(em, release_com_safe_undo);
        if (!tt_probe_com_slots(em, { 3 })) return false;
        bool linked = false;
        IMoniker_q *mk = nullptr;
        ULONG got = 0;
        for (int tried = 0; !linked && tried < 32; ++tried) {
            HRESULT nhr;
            { tt::AppCall app; nhr = em->Next(1, &mk, &got); }
            if (nhr != S_OK || got != 1 || !mk) break;
            mrefs.hold(mk, release_com_safe_undo);
            IBaseFilter_ *f = nullptr;
            HRESULT bhr = E_FAIL;
            if (tt_probe_com_slots(mk, { 8 })) {
                tt::StackGuid sg_bf(IID_IBaseFilter);
                if (sg_bf) { tt::AppCall app; bhr = mk->BindToObject(nullptr, nullptr, sg_bf, (void **)&f); }
            }
            if (bhr >= 0 && f) {
                mrefs.hold(f, release_com_safe_undo);
                GUID clsid = {};
                HRESULT ghr = E_FAIL;
                if (tt_probe_com_slots(f, { 3 })) { tt::AppCall app; ghr = f->GetClassID(&clsid); }
                bool skip = ghr >= 0 && is_stub_mapper_clsid(clsid);
                if (!skip && AddFilter(f, nullptr) >= 0) {
                    if (connect_to_filter(out, f, nullptr) >= 0) {
                        tt::CallRefs orefs;
                        tt::BoxVec<IPin_ *> outs;
                        if (outs.v) {
                            filter_pins(f, PINDIR_OUTPUT, *outs.v, orefs);
                            for (auto *o : *outs.v) {
                                if (is_connected(o) || !tt_probe_com_slots(o, { 3 })) continue;
                                HRESULT chr;
                                { tt::AppCall app; chr = o->Connect(in, nullptr); }
                                if (chr >= 0) {
                                    __atomic_add_fetch(&version_, 1, __ATOMIC_RELEASE);
                                    linked = true;
                                    break;
                                }
                            }
                        }
                        if (linked) *res = linked_hr(f);
                    }
                    if (!linked) {
                        disconnect_all(f);
                        RemoveFilter(f);
                    }
                }
                mrefs.undo(f);
            }
            mrefs.undo(mk);
            mk = nullptr;
        }
        return linked;
    }
    /* renders the output pin `out`: filters already in the graph (LIFO), then Titania's built-ins, then FilterMapper2 */
    void render_pin(IPin_ *out, RenderResult *r, std::vector<IBaseFilter_ *> &visited,
                    std::vector<GUID> &visited_clsids, tt::CallRefs &refs)
    {
        GUID major = {}, sub = {};
        pin_major(out, &major, &sub);
        bool video = major == MEDIATYPE_Video, audio = major == MEDIATYPE_Audio;
        if (tt_stack_ends(65536)) { r->failed++; return; }
        IBaseFilter_ *self = pin_filter(out);
        bool pushed_self = false;
        if (self && !has_filter(visited, self)) { visited.push_back(self); pushed_self = true; }
        /* filters in the graph (LIFO: most recently added first), pinned via FilterBox on caller's outer CallRefs */
        tt::BoxVec<FilterBox *> existing;
        if (existing.v) {
            {
                tt::CallLock l(&lock_);
                if (tt::try_vec_grow(*existing.v, filters_.size())) {
                    for (size_t idx = filters_.size(); idx-- > 0; ) {
                        if (filters_[idx].box && !has_filter(visited, filters_[idx].f)) {
                            filters_[idx].box->pin();
                            existing.v->push_back(filters_[idx].box);
                        }
                    }
                }
            }
            for (auto *eb : *existing.v) refs.hold(eb, unpin_filter_box_undo);
            for (auto *eb : *existing.v) {
                IBaseFilter_ *f = eb->f;
                if (!has_filter_locked(f)) continue;
                if (connect_to_filter(out, f, nullptr) < 0) continue;
                if (!has_free_out(f)) { r->ok++; if (pushed_self) visited.pop_back(); return; }
                RenderResult subr;
                render_outputs(f, &subr, visited, visited_clsids, refs);
                if (subr.ok) {
                    r->ok += subr.ok; r->failed += subr.failed;
                    r->failed_audio += subr.failed_audio; r->failed_video += subr.failed_video;
                    if (pushed_self) visited.pop_back();
                    return;
                }
                if (tt_probe_com_slots(out, { 5, 6 })) {
                    IPin_ *peer = nullptr;
                    HRESULT chr;
                    { tt::AppCall app; chr = out->ConnectedTo(&peer); }
                    if (chr >= 0 && peer) {
                        tt::UnwindUndo peer_u(peer, [](void *p) {
                            if (!tt_unwind_ending) tt::com_release_safe(static_cast<IPin_ *>(p));
                        });
                        if (tt_probe_com_slots(peer, { 5 })) { tt::AppCall app; peer->Disconnect(); }
                        peer_u.end();
                        tt::com_release_safe(peer);
                    }
                    { tt::AppCall app; out->Disconnect(); }
                }
            }
        }
        /* If user-added filters exist in the graph and we are rendering an MPEG stream, try MPEG1Splitter
         * first when its output connects directly to an existing filter (e.g. compressed MPEG sink). */
        if (major == MEDIATYPE_Stream && existing.v && !existing.v->empty()) {
            static const GUID kCLSID_MPEG1Splitter = { 0x336475d0, 0x942a, 0x11ce, { 0xa8, 0x70, 0x00, 0xaa, 0x00, 0x2f, 0xea, 0xb5 } };
            typedef HRESULT (WINAPI *cci_t)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
            auto cci = (cci_t)TT_BUILTIN_CACHED("ole32", "CoCreateInstance");
            IBaseFilter_ *ms = nullptr;
            if (cci && cci(&kCLSID_MPEG1Splitter, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_IBaseFilter, (void **)&ms) >= 0 && ms) {
                tt::UnwindUndo ms_u(ms, [](void *p) {
                    if (!tt_unwind_ending) tt::com_release_safe(static_cast<IBaseFilter_ *>(p));
                });
                if (AddFilter(ms, DSW("MPEG-I Stream Splitter")) >= 0) {
                    if (connect_to_filter(out, ms, nullptr) >= 0) {
                        bool hit_existing = false;
                        {
                            tt::CallRefs ms_orefs;
                            tt::BoxVec<IPin_ *> outs;
                            if (outs.v) {
                                filter_pins(ms, PINDIR_OUTPUT, *outs.v, ms_orefs);
                                for (auto *o : *outs.v) {
                                    for (auto *eb : *existing.v) {
                                        IBaseFilter_ *ef = eb->f;
                                        if (!has_filter_locked(ef)) continue;
                                        if (connect_to_filter(o, ef, nullptr) >= 0) { hit_existing = true; r->ok++; break; }
                                    }
                                }
                            }
                        }
                        if (hit_existing) {
                            ms_u.end();
                            tt::com_release_safe(ms);
                            if (pushed_self) visited.pop_back();
                            return;
                        }
                        disconnect_all(ms);
                    }
                    RemoveFilter(ms);
                }
                ms_u.end();
                tt::com_release_safe(ms);
            }
        }
        /* Titania's real built-in splitter/renderers first so stub mapper entries cannot preempt playback */
        struct Cand { HRESULT (*create)(const GUID &, void **); const WCHAR *name; };
        Cand cands[2];
        size_t ncands = 0;
        if (major == MEDIATYPE_Stream) cands[ncands++] = { create_ffmpeg_splitter, DSW("Splitter") };
        else if (video) cands[ncands++] = { create_vmr7, DSW("Video Renderer") };
        else if (audio) { cands[ncands++] = { create_dsound_renderer, DSW("Default DirectSound Device") }; cands[ncands++] = { create_waveout_renderer, DSW("Default WaveOut Device") }; }
        else if (major == GUID_NULL_) { cands[ncands++] = { create_ffmpeg_splitter, DSW("Splitter") }; cands[ncands++] = { create_vmr7, DSW("Video Renderer") }; }
        for (size_t ci = 0; ci < ncands; ci++) {
            const auto &c = cands[ci];
            IBaseFilter_ *f = nullptr;
            if (add_new(c.create, c.name, &f) < 0) continue;
            if (connect_to_filter(out, f, nullptr) < 0) { remove_new(f); continue; }
            bool has_outputs = false;
            {
                tt::CallRefs f_orefs;
                tt::BoxVec<IPin_ *> outs;
                if (outs.v) {
                    filter_pins(f, PINDIR_OUTPUT, *outs.v, f_orefs);
                    has_outputs = !outs.v->empty();
                }
            }
            if (!has_outputs) { f->Release(); r->ok++; if (pushed_self) visited.pop_back(); return; }
            RenderResult sub;
            render_outputs(f, &sub, visited, visited_clsids, refs);
            if (!sub.ok) { disconnect_all(f); remove_new(f); r->failed += sub.failed ? sub.failed : 1; continue; }
            r->ok += sub.ok; r->failed += sub.failed; r->failed_audio += sub.failed_audio; r->failed_video += sub.failed_video;
            f->Release();
            if (pushed_self) visited.pop_back();
            return;
        }
        {
            tt::BoxVec<std::pair<GUID, GUID>> types_box;
            if (types_box.v) {
                pin_types(out, *types_box.v);
                for (auto &t : *types_box.v) {
                    if (!try_mapper_render(out, t.first, t.second, r, visited, visited_clsids, refs)) continue;
                    if (pushed_self) visited.pop_back();
                    return;
                }
            }
        }
        if (pushed_self) visited.pop_back();
        if (major == MEDIATYPE_Stream) r->unsupported = true;
        r->failed++;
        if (video) r->failed_video++;
        if (audio) r->failed_audio++;
    }
    HRESULT result_of(const RenderResult &r)
    {
        if (!r.ok) return r.unsupported ? VFW_E_UNSUPPORTED_STREAM : VFW_E_CANNOT_RENDER;
        if (!r.failed) return S_OK;
        if (r.failed == r.failed_audio) return VFW_S_AUDIO_NOT_RENDERED;
        if (r.failed == r.failed_video) return VFW_S_VIDEO_NOT_RENDERED;
        return VFW_S_PARTIAL_RENDER;
    }
    static bool pin_is_hidden(IPin_ *p)
    {
        if (!p || !tt_probe_com_slots(p, { 8 })) return false;
        PIN_INFO pi{};
        HRESULT hr;
        { tt::AppCall app; hr = p->QueryPinInfo(&pi); }
        if (hr < 0) return false;
        if (pi.pFilter) tt::com_release_safe(pi.pFilter);
        return pi.achName[0] == u'~';
    }
    void collect_upstream(IBaseFilter_ *f, std::vector<IBaseFilter_ *> &used)
    {
        if (!f) return;
        for (auto *u : used) if (u == f) return;
        if (!tt::try_vec_grow(used, used.size() + 1)) return;
        used.push_back(f);
        tt::CallRefs refs;
        tt::BoxVec<IPin_ *> ins;
        if (!ins.v) return;
        filter_pins(f, PINDIR_INPUT, *ins.v, refs);
        for (auto *ip : *ins.v) {
            if (!tt_probe_com_slots(ip, { 6 })) continue;
            IPin_ *peer = nullptr;
            HRESULT chr;
            { tt::AppCall app; chr = ip->ConnectedTo(&peer); }
            if (chr >= 0 && peer) {
                refs.hold(peer, release_com_safe_undo);
                collect_upstream(pin_filter(peer), used);
                refs.undo(peer);
            }
        }
    }
    bool has_filter_locked(IBaseFilter_ *f)
    {
        tt::CallLock l(&lock_);
        return find(f) != nullptr;
    }
    bool connect_via_existing(IPin_ *out, IPin_ *in, IBaseFilter_ *fo, IBaseFilter_ *fi,
                              std::vector<IBaseFilter_ *> &used, HRESULT *out_hr)
    {
        if (tt_stack_ends(65536)) return false;
        tt::CallRefs eg;
        tt::BoxVec<FilterBox *> existing;
        if (!existing.v) return false;
        LONG ver = 0;
        snapshot_filter_boxes(*existing.v, &ver);
        for (auto *b : *existing.v) if (b) eg.hold(b, unpin_filter_box_undo);
        for (auto *box : *existing.v) {
            IBaseFilter_ *mid = box ? box->f : nullptr;
            if (!mid || mid == fo || mid == fi || !has_filter_locked(mid)) continue;
            bool seen = false;
            for (auto *u : used) if (u == mid) { seen = true; break; }
            if (seen) continue;
            tt::CallRefs irefs;
            tt::BoxVec<IPin_ *> ins;
            if (!ins.v) continue;
            filter_pins(mid, PINDIR_INPUT, *ins.v, irefs);
            for (auto *ip : *ins.v) {
                if (is_connected(ip)) continue;
                HRESULT chr;
                { tt::AppCall app; chr = out->Connect(ip, nullptr); }
                if (chr < 0) continue;
                if (!tt::try_vec_grow(used, used.size() + 1)) {
                    if (tt_probe_com_slots(out, { 5 })) { tt::AppCall app; out->Disconnect(); }
                    if (tt_probe_com_slots(ip, { 5 })) { tt::AppCall app; ip->Disconnect(); }
                    continue;
                }
                used.push_back(mid);
                bool linked = false;
                {
                    tt::CallRefs orefs;
                    tt::BoxVec<IPin_ *> outs;
                    if (outs.v) {
                        filter_pins(mid, PINDIR_OUTPUT, *outs.v, orefs);
                        for (auto *op : *outs.v) {
                            if (is_connected(op) || pin_is_hidden(op) || !tt_probe_com_slots(op, { 3 })) continue;
                            HRESULT ohr;
                            { tt::AppCall app; ohr = op->Connect(in, nullptr); }
                            if (ohr >= 0) {
                                __atomic_add_fetch(&version_, 1, __ATOMIC_RELEASE);
                                *out_hr = linked_hr(mid);
                                linked = true;
                                break;
                            }
                            if (connect_via_existing(op, in, mid, fi, used, out_hr)) {
                                if (has_free_out(mid)) *out_hr = VFW_S_PARTIAL_RENDER;
                                linked = true;
                                break;
                            }
                        }
                    }
                }
                used.pop_back();
                if (linked) return true;
                if (tt_probe_com_slots(out, { 5 })) { tt::AppCall app; out->Disconnect(); }
                if (tt_probe_com_slots(ip, { 5 })) { tt::AppCall app; ip->Disconnect(); }
            }
        }
        return false;
    }
    HRESULT WINAPI Connect(IPin_ *out, IPin_ *in) override
    {
        if (!out || !in || !tt_probe_com_slots(out, { 3, 9, 12 }) || !tt_probe_com_slots(in, { 9 })) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IBaseFilter_ *f = nullptr;
        IEnumMediaTypes_ *em = nullptr;
        HRESULT res = VFW_E_CANNOT_CONNECT;
        do {
            PIN_DIRECTION d1 = PINDIR_OUTPUT, d2 = PINDIR_INPUT;
            HRESULT q1, q2;
            { tt::AppCall app; q1 = out->QueryDirection(&d1); }
            if (q1 < 0) { res = VFW_E_INVALID_DIRECTION; break; }
            { tt::AppCall app; q2 = in->QueryDirection(&d2); }
            if (q2 < 0 || d1 == d2) { res = VFW_E_INVALID_DIRECTION; break; }
            if (is_connected(out) || is_connected(in)) { res = VFW_E_ALREADY_CONNECTED; break; }
            IBaseFilter_ *fo = pin_filter(out), *fi = pin_filter(in);
            if (fo && fi && fo == fi) {
                ULONG n = 0;
                HRESULT qic = E_NOTIMPL;
                if (tt_probe_com_slots(in, { 13 })) { tt::AppCall app; qic = in->QueryInternalConnections(nullptr, &n); }
                if (qic != S_OK || n != 0) { res = VFW_E_CANNOT_CONNECT; break; }
            }
            HRESULT dhr;
            { tt::AppCall app; dhr = out->Connect(in, nullptr); }
            if (dhr >= 0) { __atomic_add_fetch(&version_, 1, __ATOMIC_RELEASE); res = dhr; break; }
            if (dhr == VFW_E_NOT_CONNECTED || dhr == VFW_E_NO_AUDIO_HARDWARE) { res = dhr; break; }
            HRESULT ehr;
            { tt::AppCall app; ehr = out->EnumMediaTypes(&em); }
            if (ehr < 0) { res = ehr; break; }
            if (em) refs.hold(em, release_com_safe_undo);
            /* try intermediate filters already in the graph (LIFO, multi-hop, cycle-free) before creating a splitter */
            tt::BoxVec<IBaseFilter_ *> used_box;
            if (!used_box.v) { res = E_OUTOFMEMORY; break; }
            collect_upstream(fo, *used_box.v);
            if (connect_via_existing(out, in, fo, fi, *used_box.v, &res)) break;
            /* through Titania's real splitter/decoder first, then FilterMapper2 for custom types */
            if (add_new(create_ffmpeg_splitter, DSW("Splitter"), &f) >= 0) {
                if (f) refs.hold(f, release_com_safe_undo);
                if (connect_to_filter(out, f, nullptr) >= 0) {
                    tt::BoxVec<IPin_ *> outs_box;
                    if (!outs_box.v) {
                        res = E_OUTOFMEMORY;
                    } else {
                        tt::CallRefs pin_refs;
                        filter_pins(f, PINDIR_OUTPUT, *outs_box.v, pin_refs);
                        for (auto *o : *outs_box.v) {
                            if (!tt_probe_com_slots(o, { 3 })) continue;
                            HRESULT ohr;
                            { tt::AppCall app; ohr = o->Connect(in, nullptr); }
                            if (ohr >= 0) { res = linked_hr(f); break; }
                        }
                    }
                }
                if (res < 0) {
                    disconnect_all(f);
                    RemoveFilter(f);
                    if (f) { refs.undo(f); f = nullptr; }
                }
            }
            if (res >= 0 || res == E_OUTOFMEMORY) break;
            tt::BoxVec<std::pair<GUID, GUID>> types_box;
            if (!types_box.v) { res = E_OUTOFMEMORY; break; }
            pin_types(out, *types_box.v);
            for (auto &t : *types_box.v)
                if (try_mapper_connect(out, in, t.first, t.second, &res)) break;
        } while (0);
        return res;
    }
    HRESULT WINAPI Render(IPin_ *out) override
    {
        if (!out || !tt_probe_com_slots(out, { 3, 6, 9 })) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::BoxVec<IBaseFilter_ *> visited;
        tt::BoxVec<GUID> visited_clsids;
        {
            tt::CallLock l(&lock_);
            if (state_ != State_Stopped) return VFW_E_NOT_STOPPED;
        }
        PIN_DIRECTION d;
        HRESULT qhr;
        { tt::AppCall app; qhr = out->QueryDirection(&d); }
        if (qhr < 0 || d != PINDIR_OUTPUT) return VFW_E_INVALID_DIRECTION;
        if (is_connected(out)) return VFW_E_ALREADY_CONNECTED;
        RenderResult r;
        if (!visited.v || !visited_clsids.v) return E_OUTOFMEMORY;
        render_pin(out, &r, *visited.v, *visited_clsids.v, refs);
        return result_of(r);
    }
    HRESULT WINAPI RenderEx(IPin_ *pin, DWORD flags, DWORD *ctx) override
    {
        (void)ctx;
        if (flags & ~1u) return E_INVALIDARG;
        if (!(flags & 1 /* AM_RENDEREX_RENDERTOEXISTINGRENDERERS */)) return Render(pin);
        if (!pin || !tt_probe_com_slots(pin, { 3, 8 })) return E_POINTER;
        tt::CallRefs frefs;
        AddRef();
        frefs.hold(this);
        tt::BoxVec<FilterBox *> snap;
        IBaseFilter_ *self = pin_filter(pin);
        {
            tt::CallLock l(&lock_);
            if (!snap.v || !tt::try_vec_grow(*snap.v, filters_.size())) return E_OUTOFMEMORY;
            for (auto &e : filters_) {
                if (e.box && e.f != self) {
                    e.box->pin();
                    snap.v->push_back(e.box);
                }
            }
        }
        for (auto *b : *snap.v) frefs.hold(b, unpin_filter_box_undo);
        for (auto *b : *snap.v) {
            if (has_filter_locked(b->f) && connect_to_filter(pin, b->f, nullptr) >= 0) return S_OK;
        }
        return VFW_E_CANNOT_RENDER;
    }
    static bool parse_guid_ascii(const char *s, GUID *out)
    {
        return tt_guid_parse_a(s, out, TT_GUID_BRACES_OPT);
    }
    static bool parse_guid_w(const WCHAR *ws, GUID *out)
    {
        return tt_guid_parse_w(ws, out, TT_GUID_BRACES_OPT);
    }
    static bool match_check_bytes_rule(const char *rule, HANDLE fh, LONGLONG file_size)
    {
        const char *p = rule;
        bool any = false;
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == ',') p++;
            if (!*p) break;
            char *end = nullptr;
            long long off = strtoll(p, &end, 10);
            if (end == p || *end != ',') return false;
            p = end + 1;
            long long cb = strtoll(p, &end, 10);
            if (end == p || cb <= 0 || cb > 256 || *end != ',') return false;
            p = end + 1;
            const char *mask_start = p;
            while (*p && *p != ',') p++;
            size_t mask_len = (size_t)(p - mask_start);
            if (*p != ',') return false;
            p++;
            const char *val_start = p;
            while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
            size_t val_len = (size_t)(p - val_start);
            if (val_len < (size_t)cb * 2) return false;
            LONGLONG pos = off < 0 ? file_size + off : off;
            if (pos < 0 || pos > file_size || cb > file_size - pos) return false;
            BYTE buf[256] = {};
            if (!w32.SetFilePointerEx(fh, pos, nullptr, 0 /* FILE_BEGIN */)) return false;
            DWORD got = 0;
            if (!w32.ReadFile(fh, buf, (DWORD)cb, &got, nullptr) || got < (DWORD)cb) return false;
            for (long long i = 0; i < cb; i++) {
                int vh = tt_hex_val((unsigned char)val_start[i * 2]), vl = tt_hex_val((unsigned char)val_start[i * 2 + 1]);
                if (vh < 0 || vl < 0) return false;
                BYTE vb = (BYTE)((vh << 4) | vl);
                BYTE mb = 0xff;
                if (mask_len >= (size_t)(i * 2 + 2)) {
                    int mh = tt_hex_val((unsigned char)mask_start[i * 2]), ml = tt_hex_val((unsigned char)mask_start[i * 2 + 1]);
                    if (mh >= 0 && ml >= 0) mb = (BYTE)((mh << 4) | ml);
                }
                if ((buf[i] & mb) != (vb & mb)) return false;
            }
            any = true;
        }
        return any;
    }
    static bool detect_source_for_file(const WCHAR *file, HANDLE fh, LONGLONG file_size, AM_MEDIA_TYPE *mt, GUID *src_clsid)
    {
        memset(mt, 0, sizeof(*mt));
        *src_clsid = GUID_NULL_;
        /* 1. Extension lookup: HKCR\Media Type\Extensions\.ext (plus built-in .mp3). */
        const WCHAR *dot = nullptr;
        for (const WCHAR *q = file; *q; ++q) {
            if (*q == u'/' || *q == u'\\') dot = nullptr;
            else if (*q == u'.') dot = q;
        }
        using HKEY_q = void *;
        typedef LONG (WINAPI *open_t)(HKEY_q, const WCHAR *, DWORD, DWORD, HKEY_q *);
        typedef LONG (WINAPI *enumk_t)(HKEY_q, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
        typedef LONG (WINAPI *enumv_t)(HKEY_q, DWORD, char *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
        typedef LONG (WINAPI *querya_t)(HKEY_q, const char *, DWORD *, DWORD *, BYTE *, DWORD *);
        typedef LONG (WINAPI *close_t)(HKEY_q);
        auto fn_open = (open_t)TT_BUILTIN_CACHED("advapi32", "RegOpenKeyExW");
        auto fn_enumk = (enumk_t)TT_BUILTIN_CACHED("advapi32", "RegEnumKeyExW");
        auto fn_enumv = (enumv_t)TT_BUILTIN_CACHED("advapi32", "RegEnumValueA");
        auto fn_querya = (querya_t)TT_BUILTIN_CACHED("advapi32", "RegQueryValueExA");
        auto fn_close = (close_t)TT_BUILTIN_CACHED("advapi32", "RegCloseKey");
        static const GUID kMEDIASUBTYPE_MPEG1Audio = { 0xe436eb87, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
        static const GUID kMEDIATYPE_Midi = { 0x7364696d, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
        if (dot) {
            char ext[16] = {};
            size_t ei = 0;
            for (const WCHAR *q = dot; *q && ei + 1 < sizeof(ext); ++q) {
                WCHAR c = *q;
                if (c >= u'A' && c <= u'Z') c = (WCHAR)(c - u'A' + u'a');
                ext[ei++] = (char)c;
            }
            if (fn_open && fn_querya && fn_close) {
                std::u16string ek = u"Media Type\\Extensions\\";
                for (size_t i = 0; i < ei; i++) ek.push_back((char16_t)(unsigned char)ext[i]);
                HKEY_q hk = nullptr;
                if (fn_open((HKEY_q)(ULONG_PTR)0x80000000u /* HKEY_CLASSES_ROOT */, (const WCHAR *)ek.c_str(), 0, 0x20019 /* KEY_READ */, &hk) == 0 && hk) {
                    char buf[128] = {};
                    DWORD sz = sizeof(buf) - 1, tp = 0;
                    bool ok_mt = false;
                    if (fn_querya(hk, "Media Type", nullptr, &tp, (BYTE *)buf, &sz) == 0 && tp == 1 /* REG_SZ */) {
                        buf[sz] = 0;
                        if (parse_guid_ascii(buf, &mt->majortype)) ok_mt = true;
                    }
                    sz = sizeof(buf) - 1; tp = 0;
                    if (fn_querya(hk, "Subtype", nullptr, &tp, (BYTE *)buf, &sz) == 0 && tp == 1 /* REG_SZ */) {
                        buf[sz] = 0;
                        parse_guid_ascii(buf, &mt->subtype);
                    }
                    sz = sizeof(buf) - 1; tp = 0;
                    if (fn_querya(hk, "Source Filter", nullptr, &tp, (BYTE *)buf, &sz) == 0 && tp == 1 /* REG_SZ */) {
                        buf[sz] = 0;
                        parse_guid_ascii(buf, src_clsid);
                    }
                    fn_close(hk);
                    if (ok_mt || !(*src_clsid == GUID_NULL_)) {
                        if (mt->majortype == GUID_NULL_) mt->majortype = MEDIATYPE_Stream;
                        return true;
                    }
                }
            }
            if (!strcmp(ext, ".mp3") || !strcmp(ext, ".mpa") || !strcmp(ext, ".mp2")) {
                mt->majortype = MEDIATYPE_Stream;
                mt->subtype = kMEDIASUBTYPE_MPEG1Audio;
                return true;
            }
        }
        /* 2. Registry byte-pattern scan: HKCR\Media Type\<major>\<subkey>. */
        if (fn_open && fn_enumk && fn_enumv && fn_querya && fn_close) {
            HKEY_q root = nullptr;
            if (fn_open((HKEY_q)(ULONG_PTR)0x80000000u, DSW("Media Type"), 0, 0x20019, &root) == 0 && root) {
                for (DWORD mi = 0; ; ++mi) {
                    WCHAR maj_name[128] = {};
                    DWORD maj_len = 128;
                    if (fn_enumk(root, mi, maj_name, &maj_len, nullptr, nullptr, nullptr, nullptr) != 0) break;
                    GUID maj_g{};
                    if (!parse_guid_w(maj_name, &maj_g)) continue;
                    HKEY_q mk = nullptr;
                    if (fn_open(root, maj_name, 0, 0x20019, &mk) != 0 || !mk) continue;
                    for (DWORD si = 0; ; ++si) {
                        WCHAR sub_name[128] = {};
                        DWORD sub_len = 128;
                        if (fn_enumk(mk, si, sub_name, &sub_len, nullptr, nullptr, nullptr, nullptr) != 0) break;
                        GUID sub_g{};
                        if (!parse_guid_w(sub_name, &sub_g)) continue;
                        HKEY_q sk = nullptr;
                        if (fn_open(mk, sub_name, 0, 0x20019, &sk) != 0 || !sk) continue;
                        bool matched = false;
                        for (DWORD vi = 0; !matched; ++vi) {
                            char vname[64] = {}, vdata[512] = {};
                            DWORD vnl = sizeof(vname), vdl = sizeof(vdata) - 1, tp = 0;
                            if (fn_enumv(sk, vi, vname, &vnl, nullptr, &tp, (BYTE *)vdata, &vdl) != 0) break;
                            if (tp != 1 /* REG_SZ */) continue;
                            if (!strcmp(vname, "Source Filter")) continue;
                            vdata[vdl] = 0;
                            if (match_check_bytes_rule(vdata, fh, file_size)) matched = true;
                        }
                        if (matched) {
                            mt->majortype = maj_g;
                            mt->subtype = sub_g;
                            char sf[128] = {};
                            DWORD sfl = sizeof(sf) - 1, tp = 0;
                            if (fn_querya(sk, "Source Filter", nullptr, &tp, (BYTE *)sf, &sfl) == 0 && tp == 1 /* REG_SZ */) {
                                sf[sfl] = 0;
                                parse_guid_ascii(sf, src_clsid);
                            }
                            fn_close(sk);
                            fn_close(mk);
                            fn_close(root);
                            return true;
                        }
                        fn_close(sk);
                    }
                    fn_close(mk);
                }
                fn_close(root);
            }
        }
        /* 3. Built-in byte signatures (MIDI "MThd"). */
        if (file_size >= 4) {
            BYTE hdr[4] = {};
            DWORD got = 0;
            if (w32.SetFilePointerEx(fh, 0, nullptr, 0) && w32.ReadFile(fh, hdr, 4, &got, nullptr) && got == 4) {
                if (!memcmp(hdr, "MThd", 4)) {
                    mt->majortype = MEDIATYPE_Stream;
                    mt->subtype = kMEDIATYPE_Midi;
                    return true;
                }
            }
        }
        return false;
    }
    HRESULT WINAPI AddSourceFilter(const WCHAR *file, const WCHAR *name, IBaseFilter_ **filter) override
    {
        if (!file || !filter || !tt_mem_writable(filter, sizeof(*filter))) return E_POINTER;
        if (!*file) return VFW_E_NOT_FOUND;   /* direct read preserves Win11 AV on BAD(WCHAR) for AddSourceFilter & RenderFile; *filter left alone on failure */
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        AM_MEDIA_TYPE mt{};
        GUID src_clsid = GUID_NULL_;
        bool have_mt = false;
        HANDLE fh = w32.CreateFileW(file, 0x80000000u /* GENERIC_READ */, 7 /* FILE_SHARE_ALL */, nullptr, 3 /* OPEN_EXISTING */, 0x80, nullptr);
        if (fh != INVALID_HANDLE_VALUE && fh) {
            LONGLONG fsz = 0;
            w32.GetFileSizeEx(fh, &fsz);
            have_mt = detect_source_for_file(file, fh, fsz, &mt, &src_clsid);
            w32.CloseHandle(fh);
        }
        IBaseFilter_ *f = nullptr;
        HRESULT hr = S_OK;
        static const GUID kCLSID_AsyncReader = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
        if (!(src_clsid == GUID_NULL_) && !(src_clsid == kCLSID_AsyncReader)) {
            typedef HRESULT (WINAPI *cci_t)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
            auto cci = (cci_t)TT_BUILTIN_CACHED("ole32", "CoCreateInstance");
            if (cci) { tt::AppCall app; hr = cci(&src_clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_IBaseFilter, (void **)&f); }
            else hr = E_FAIL;
            if (hr < 0 || !f) return hr < 0 ? hr : E_FAIL;
        } else {
            hr = create_async_reader(IID_IBaseFilter, (void **)&f);
            if (hr < 0) return hr;
        }
        refs.hold(f, release_com_safe_undo);
        if (!tt_probe_com_iface(f, 3, true)) return E_POINTER;
        IFileSourceFilter_ *fs = nullptr;
        hr = q_qi(f, IID_IFileSourceFilter, (void **)&fs);
        if (hr < 0 || !fs) return hr < 0 ? hr : E_NOINTERFACE;
        refs.hold(fs, release_com_safe_undo);
        if (!tt_probe_com_slots(fs, { 3 })) return E_POINTER;
        { tt::AppCall app; hr = fs->Load(file, have_mt ? &mt : nullptr); }
        refs.undo(fs);
        if (hr < 0) {
            /* a missing file, folder or drive and a bad name (sweep131 addsource.*); not when the extension alone names a type
             * (a missing .mp3 is 80070002, quartz filtergraph.c:5471), and not for a URL (not recorded: RED3-16) */
            bool missing = hr == (HRESULT)0x80070002u || hr == (HRESULT)0x80070003u || hr == (HRESULT)0x8007007Bu;
            size_t cur_len = 0;
            bool readable = tt_peek_len(file, &cur_len);
            return missing && fh == INVALID_HANDLE_VALUE && readable &&
                   std::u16string_view((const char16_t *)file, cur_len).find(u"://") == std::u16string_view::npos &&
                   !detect_source_for_file(file, fh, 0, &mt, &src_clsid) ? VFW_E_NOT_FOUND : hr;
        }
        if ((hr = AddFilter(f, name ? name : file)) < 0) return hr;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(filter), f)) { RemoveFilter(f); return E_POINTER; }
        refs.give(f);
        return S_OK;
    }
    HRESULT WINAPI RenderFile(const WCHAR *file, const WCHAR *playlist) override
    {
        (void)playlist;
        if (!file) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        tt::BoxVec<IBaseFilter_ *> visited;
        tt::BoxVec<GUID> visited_clsids;
        IBaseFilter_ *src = nullptr;
        HRESULT hr;
        {
            tt::CallLock l(&lock_);
            if (state_ != State_Stopped) return VFW_E_NOT_STOPPED;
        }
        hr = AddSourceFilter(file, file, &src);
        if (hr < 0) return (hr == (HRESULT)0x80070002u || hr == (HRESULT)0x80070003u) ? VFW_E_NOT_FOUND : hr;
        refs.hold(src, release_com_safe_undo);
        RenderResult r;
        if (!visited.v || !visited_clsids.v) { disconnect_all(src); RemoveFilter(src); return E_OUTOFMEMORY; }
        render_outputs(src, &r, *visited.v, *visited_clsids.v, refs);
        hr = result_of(r);
        if (hr < 0) { disconnect_all(src); RemoveFilter(src); }
        return hr;
    }
    HRESULT WINAPI SetLogFile(DWORD_PTR) override { return S_OK; }
    HRESULT WINAPI Abort() override { return S_OK; }
    HRESULT WINAPI ShouldOperationContinue() override { return S_OK; }
    HRESULT WINAPI AddSourceFilterForMoniker(tt::IUnknown *moniker, tt::IUnknown *ctx, const WCHAR *name, IBaseFilter_ **f) override
    {
        if (!tt::com_clear(f)) return E_POINTER;
        if (!moniker || !tt_probe_com_iface(moniker)) return E_POINTER;
        if (ctx && !tt_probe_com_iface(ctx)) return E_POINTER;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        IMoniker_q *mk = nullptr;
        HRESULT hr = q_qi(moniker, IID_IMoniker_q, (void **)&mk);
        if (hr < 0 || !mk) return hr < 0 ? hr : E_NOINTERFACE;
        refs.hold(mk, release_com_safe_undo);
        if (!tt_probe_com_iface(mk, 9, true)) return E_FAIL;
        IBaseFilter_ *flt = nullptr;
        {
            tt::StackGuid sg_bf(IID_IBaseFilter);
            if (!sg_bf) return E_OUTOFMEMORY;
            tt::AppCall ac;
            hr = mk->BindToObject(ctx, nullptr, sg_bf, (void **)&flt);
        }
        if (hr >= 0 && flt) refs.hold(flt, release_com_safe_undo);
        refs.undo(mk);
        if (hr < 0 || !flt) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(flt)) return E_FAIL;
        hr = AddFilter(flt, name);
        if (hr < 0) return hr;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(f), flt)) { RemoveFilter(flt); return E_POINTER; }
        refs.give(flt);
        return S_OK;
    }

    /* ---- state ---- */
    /* downstream filters first; heap-boxed under re-arming UnwindUndo so guest SEH/longjmp never leaks FilterBox pins */
    struct BoxList {
        std::vector<FilterBox *> *v;
        tt::UnwindUndo u;
        [[gnu::always_inline]] BoxList()
            : v(new (std::nothrow) std::vector<FilterBox *>()), u(v, drop_filter_boxes) {}
        [[gnu::always_inline]] ~BoxList()
        {
            if (v) {
                while (!v->empty()) {
                    FilterBox *b = v->back();
                    v->pop_back();
                    if (b) b->unpin();
                }
                u.end();
                delete v;
            } else {
                u.end();
            }
        }
        BoxList(const BoxList &) = delete;
        BoxList &operator=(const BoxList &) = delete;
    };
    /* downstream first, pinned via FilterBox outside lock_ so guest COM calls never run under lock_ */
    void snapshot_ordered_boxes(std::vector<FilterBox *> &dst)
    {
        BoxList all;
        if (!all.v) {
            LONG ver = 0;
            snapshot_filter_boxes(dst, &ver);
            for (size_t i = 0, j = dst.size(); i + 1 < j; i++, j--) std::swap(dst[i], dst[j - 1]);
            return;
        }
        LONG ver = 0;
        snapshot_filter_boxes(*all.v, &ver);
        for (size_t i = 0, j = all.v->size(); i + 1 < j; i++, j--) std::swap((*all.v)[i], (*all.v)[j - 1]);
        tt::BoxVec<FilterBox *> out;
        tt::BoxVec<IBaseFilter_ *> seen;
        if (!out.v || !seen.v || !tt::try_vec_grow(*out.v, all.v->size()) || !tt::try_vec_grow(*seen.v, all.v->size())) {
            dst.swap(*all.v);
            return;
        }
        struct V {
            static void visit(FilterBox *b, std::vector<FilterBox *> &all,
                              std::vector<IBaseFilter_ *> &seen, std::vector<FilterBox *> &out)
            {
                if (!b || !b->f) return;
                for (auto *s : seen) if (s == b->f) return;
                seen.push_back(b->f);
                {
                    tt::BoxVec<IPin_ *> outs;
                    tt::CallRefs pin_refs;
                    if (outs.v) {
                        filter_pins(b->f, PINDIR_OUTPUT, *outs.v, pin_refs);
                        for (auto *o : *outs.v) {
                            if (!o || !tt_probe_com_slots(o, { 6 })) continue;
                            IPin_ *peer = nullptr;
                            HRESULT chr;
                            { tt::AppCall app; chr = o->ConnectedTo(&peer); }
                            if (chr < 0 || !peer) continue;
                            pin_refs.hold(peer, release_com_safe_undo);
                            IBaseFilter_ *d = pin_filter(peer);
                            pin_refs.undo(peer);
                            if (d) {
                                for (auto *db : all) if (db && db->f == d) { visit(db, all, seen, out); break; }
                            }
                        }
                    }
                }
                out.push_back(b);
            }
        };
        for (auto *b : *all.v) V::visit(b, *all.v, *seen.v, *out.v);
        if (out.v->size() == all.v->size()) {
            dst.swap(*out.v);
            all.v->clear();
        } else {
            dst.swap(*all.v);
        }
    }
    /* the filter's IMediaSeeking, if it supports media time: queried when first needed, then kept (Windows).
     * Runs strictly outside lock_ so guest COM calls never happen under lock_. */
    ComBoxQ *filter_seek_box(IBaseFilter_ *f)
    {
        ComBoxQ *cached = nullptr;
        {
            tt::CallLock l(&lock_);
            if (Entry *e = find(f)) {
                cached = e->seek;
                if (cached) cached->pin();
            }
        }
        if (cached) return cached;
        IMediaSeeking_ *s = nullptr;
        if (q_qi(f, IID_IMediaSeeking, (void **)&s) < 0 || !s) return nullptr;
        tt::CallRefs refs;
        refs.hold(s, release_com_safe_undo);
        if (!tt_probe_com_slots(s, { 5 })) return nullptr;
        tt::StackGuid fmt_mt(TIME_FORMAT_MEDIA_TIME);
        if (!fmt_mt) return nullptr;
        HRESULT fhr;
        { tt::AppCall ac; fhr = s->IsFormatSupported(fmt_mt.ptr()); }
        if (fhr != S_OK) return nullptr;
        ComBoxQ *nb = new (std::nothrow) ComBoxQ(s);
        if (!nb) return nullptr;
        refs.give(s);
        ComBoxQ *ret = nb;
        bool drop_nb = false;
        {
            tt::CallLock l(&lock_);
            if (Entry *e = find(f)) {
                if (e->seek) {
                    ret = e->seek;
                    ret->pin();
                    drop_nb = true;
                } else {
                    e->seek = nb;
                    nb->pin();   /* one ref for Entry, one returned to caller */
                }
            }
        }
        if (drop_nb) nb->unpin();
        return ret;
    }
    /* the renderers' IMediaSeeking (referenced, held in refs), the most recently added first like Windows.
     * Runs strictly outside lock_. */
    void seekers(tt::BoxVec<IMediaSeeking_ *> &out, tt::CallRefs &refs)
    {
        if (!out.v) return;
        out.v->clear();
        BoxList boxes;
        if (!boxes.v) return;
        LONG ver = 0;
        snapshot_filter_boxes(*boxes.v, &ver);
        for (auto *b : *boxes.v) {
            if (!is_renderer_filter(b->f)) continue;
            ComBoxQ *sb = filter_seek_box(b->f);
            if (!sb) continue;
            IMediaSeeking_ *s = static_cast<IMediaSeeking_ *>(sb->p);
            bool ok = false;
            {
                tt::UnwindUndo sb_u(sb, [](void *p) { if (p && !tt_unwind_ending) static_cast<ComBoxQ *>(p)->unpin(); });
                ok = tt::com_addref_safe(s);
                if (ok) refs.hold(s, release_com_safe_undo);
                sb_u.back();
                sb_u.end();
                sb->unpin();
            }
            if (ok) {
                if (tt::try_vec_grow(*out.v, out.v->size() + 1u)) out.v->push_back(s);
                else break;
            }
        }
    }
    bool is_renderer_filter(IBaseFilter_ *f)
    {
        IAMFilterMiscFlags_ *m = nullptr;
        if (q_qi(f, IID_IAMFilterMiscFlags, (void **)&m) >= 0 && m) {
            tt::CallRefs refs;
            refs.hold(m, release_com_safe_undo);
            ULONG fl = 0;
            if (tt_probe_com_slots(m, { 3 })) { tt::AppCall ac; fl = m->GetMiscFlags(); }
            return (fl & 1) != 0;
        }
        ComBoxQ *sb = filter_seek_box(f);
        bool seeks = sb != nullptr;
        if (sb) sb->unpin();
        bool has_out = false;
        {
            tt::BoxVec<IPin_ *> outs;
            tt::CallRefs pin_refs;
            if (outs.v) {
                filter_pins(f, PINDIR_OUTPUT, *outs.v, pin_refs);
                has_out = !outs.v->empty();
            }
        }
        if (has_out) return false;
        if (seeks) return true;
        IMediaPosition_ *mp = nullptr;
        if (q_qi(f, IID_IMediaPosition, (void **)&mp) >= 0 && mp) {
            tt::com_release_safe(mp);
            return true;
        }
        return false;
    }
    void reset_completion()
    {
        BoxList boxes;
        tt::BoxVec<IBaseFilter_ *> rends;
        if (boxes.v && rends.v) {
            LONG ver = 0;
            snapshot_filter_boxes(*boxes.v, &ver);
            for (size_t i = 0, j = boxes.v->size(); i + 1 < j; i++, j--) std::swap((*boxes.v)[i], (*boxes.v)[j - 1]);
            for (auto *b : *boxes.v) {
                if (is_renderer_filter(b->f) && tt::try_vec_grow(*rends.v, rends.v->size() + 1u))
                    rends.v->push_back(b->f);
            }
        }
        tt::SysvScopedLock l(ev_lock_);
        completed_ = 0; complete_ = false; completion_ = 0; completion_consumed_ = false;
        if (rends.v) {
            renderers_ = (int)rends.v->size();
            pending_ = std::move(*rends.v);
        } else {
            renderers_ = 0;
            pending_.clear();
        }
    }
    /* entering the running state: Windows drops the EC_COMPLETE still queued from before, also with default
     * handling cancelled; with notification off the handle is reset */
    void begin_running()
    {
        reset_completion();
        tt::SysvScopedLock l(ev_lock_);
        for (auto it = events_.begin(); it != events_.end();) it = it->code == EC_COMPLETE ? events_.erase(it) : it + 1;
        if (events_.empty() || (notify_flags_ & AM_MEDIAEVENT_NONOTIFY)) w32.ResetEvent(ev_handle_);
    }
    REFERENCE_TIME clock_now()
    {
        REFERENCE_TIME t = now_100ns();
        if (clock_) static_cast<IReferenceClock_ *>(clock_->p)->GetTime(&t);
        return t;
    }
    void set_state(FILTER_STATE s)
    {
        __atomic_store_n(&settled_, false, __ATOMIC_RELEASE);
        started_ = false;
        __atomic_store_n(&state_, s, __ATOMIC_RELEASE);
        if (s != State_Running) {
            tt::SysvScopedLock el(ev_lock_);
            pthread_cond_broadcast(&ev_cond_);
        }
    }
    bool stopped() { return __atomic_load_n(&state_, __ATOMIC_ACQUIRE) == State_Stopped; }
    bool is_run_pending() { tt::SysvScopedLock al(async_lock_); return run_pending_; }
    /* running with the filters started (not waiting for them to cue, and not cancelled before that; lock_ held) */
    bool running_now() { return state_ == State_Running && started_; }
    /* the stream time now (running: from the clock) */
    REFERENCE_TIME stream_time()
    {
        if (running_now() && clock_) return clock_now() - start_;
        return pause_stream_;
    }
    void prepare_from_stopped()
    {
        bool need_default = false;
        {
            tt::CallLock l(&lock_);
            need_default = (!clock_ && !clock_chosen_);
        }
        if (need_default) SetDefaultSyncSource();
        tt::CallLock l(&lock_);
        if (resume_pos_ >= 0) { seg_start_ = resume_pos_; resume_pos_ = -1; }
        pause_stream_ = 0;
    }
    /* the position stops here, at `clk`'s time (pinned; the graph ran since `st`). Bug: until every filter had paused or
     * stopped it ran on for other threads, then stepped back */
    void settle(ComBoxQ *clk, REFERENCE_TIME st)
    {
        tt::CallRefs refs;
        refs.hold(clk, unpin_com_box_q_undo);
        REFERENCE_TIME t = now_100ns();
        static_cast<IReferenceClock_ *>(clk->p)->GetTime(&t);
        refs.undo(clk);
        tt::CallLock l(&lock_);
        pause_stream_ = std::max(t - st, told_);
        __atomic_store_n(&settled_, true, __ATOMIC_RELEASE);
    }
    WINAPI HRESULT pause()
    {
        Pin pin(this);
        Changing here(this);   /* before the state is looked at (bug: a Pause during another thread's seek or Run was lost) */
        if (stop_elsewhere()) return S_OK;
        unsigned stops;
        { tt::SysvScopedLock al(async_lock_); stops = late_stops_; }
        bool from_stopped = false;
        ComBoxQ *clk = nullptr;
        REFERENCE_TIME st = 0;
        {
            tt::CallLock l(&lock_);
            if (state_ == State_Paused) return S_OK;
            from_stopped = (state_ == State_Stopped);
            if (!from_stopped && running_now() && clock_ && !__atomic_load_n(&settled_, __ATOMIC_ACQUIRE)) {
                clk = clock_;
                clk->pin();
                st = start_;
            }
            cancel_run(State_Paused);
        }
        if (clk) settle(clk, st);
        if (from_stopped) prepare_from_stopped();
        reset_completion();
        HRESULT ret = S_OK;
        {
            BoxList fs;
            if (!fs.v) return E_OUTOFMEMORY;
            snapshot_ordered_boxes(*fs.v);
            for (auto *b : *fs.v) {
                if (!b || !b->f || !tt_probe_com_slots(b->f, { 5 })) continue;
                HRESULT hr;
                { tt::AppCall app; hr = b->f->Pause(); }
                if (hr < 0) { stop_filters(); tt::CallLock l(&lock_); __atomic_store_n(&settled_, false, __ATOMIC_RELEASE); return hr; }
                if (hr == S_FALSE) ret = S_FALSE;
            }
        }
        bool late;   /* stopped by another thread, which waits for this one or did not wait any longer */
        { tt::SysvScopedLock al(async_lock_); late = stops != late_stops_ && want_ == State_Stopped; }
        if (late) { stop_filters(); return ret; }
        tt::CallLock l(&lock_);
        set_state(State_Paused);
        return ret;
    }
    /* IMediaControl::Run's start: 10 ms from now, after the stream time of a pause; no clock: just the delay */
    REFERENCE_TIME default_start()
    {
        ComBoxQ *clk = nullptr;
        REFERENCE_TIME ps = 0;
        {
            tt::CallLock l(&lock_);
            clk = clock_;
            if (clk) clk->pin();
            ps = pause_stream_;
        }
        REFERENCE_TIME now = 0;
        if (clk) {
            tt::CallRefs refs;
            refs.hold(clk, unpin_com_box_q_undo);
            now = now_100ns();
            static_cast<IReferenceClock_ *>(clk->p)->GetTime(&now);
        }
        return now + START_DELAY - ps;
    }
    /* the number of a new run, for start_filters() */
    unsigned new_run()
    {
        tt::SysvScopedLock al(async_lock_);
        want_ = State_Running;
        run_pending_ = false;
        return ++run_gen_;
    }
    /* Pause or Stop: ends a run that is still cueing or in the middle of its start, but not the start that this call
     * comes from (a filter's Run calls Stop): that one goes on with the other filters (Windows). */
    void cancel_run(FILTER_STATE want)
    {
        tt::CallLock l(&lock_);
        tt::SysvScopedLock al(async_lock_);
        want_ = want;
        run_pending_ = false;
        if (!changing_here_locked(true)) run_gen_++;
        if (want == State_Stopped && !changing_here_locked()) late_stops_++;
        pthread_cond_broadcast(&async_cond_);   /* get_state waits for the pending run to end */
    }
    /* Waits until no other thread is telling a filter to run, so that this call comes after it. Windows holds the
     * graph's lock across both. The wait ends after a second, for a filter whose Run waits for this very thread:
     * start_filters() then stops that filter itself. For Stop, after cancel_run(); a Run from a message handled in the
     * wait is cancelled too. entry: then this thread is listed as stopping, with no moment in between and no second wait. */
    void wait_starts(ChangeToken *tok = nullptr)
    {
        const uint64_t deadline = tt_monotonic_100ns() + 10000000;
        tt::SysvScopedLock al(async_lock_);
        for (;;) {
            want_ = State_Stopped;   /* also for a Run that came since cancel_run() */
            run_pending_ = false;
            if (!changing_here_locked(true)) run_gen_++;
            if (!changing_elsewhere_locked() || tt_monotonic_100ns() >= deadline || tt_process_only_exiter()) break;
            tt::cond_wait_answering(&async_cond_, &async_lock_);
        }
        if (!tok || !tt::try_vec_grow(changers_, changers_.size() + 1)) return;
        uint64_t tid = tt_fiber_id();
        changers_.push_back({ tid, Changer::Stop });
        tok->tid = tid;
        tok->g = this;
    }
    /* called from a filter's Run (`start`) or from any change of state on this fiber (async_lock_ held) */
    bool changing_here_locked(bool start = false)
    {
        uint64_t self = tt_fiber_id();
        for (const Changer &c : changers_) if (c.thread == self && (c.kind == Changer::Start || !start)) return true;
        return false;
    }
    /* another fiber is in the middle of a change, or the worker still has the graph's reference from one (async_lock_ held;
     * bug: GetState came back first, and the graph lived on for a moment after its last Release). stops: a Stop counts too */
    bool changing_elsewhere_locked(bool stops = false)
    {
        if (worker_ref_ && !(async_tid_set_ && async_tid_ == tt_fiber_id())) return true;
        if (changing_here_locked()) return false;
        for (const Changer &c : changers_) if (stops || c.kind != Changer::Stop) return true;
        return false;
    }
    /* a Run or Pause gave up waiting for another fiber's Stop, which waits for this very fiber (a streaming thread that it
     * joins; Windows hangs there): the Stop wins, no filter is started behind its back */
    bool stop_elsewhere()
    {
        uint64_t self = tt_fiber_id();
        tt::SysvScopedLock al(async_lock_);
        for (const Changer &c : changers_) if (c.kind == Changer::Stop && c.thread != self) return true;
        return false;
    }
    /* This thread changes the filters' state or is about to, and the calls of other threads wait for it. Windows holds the graph's lock over the whole of Run, Pause and a seek (bug: Stop on another thread
     * saw the state from before or in between, did nothing, and the graph ran on after it). */
    struct Changing {
        Graph *g;
        ChangeToken *tok;
        tt::UnwindUndo entry;   /* at_end=true: PlainLock-only teardown using stored tid */
        __attribute__((always_inline)) explicit Changing(Graph *graph, bool on = true, bool stop = false)
            : g(on ? graph : nullptr),
              tok(g ? (ChangeToken::drain_retired(), new (std::nothrow) ChangeToken()) : nullptr),
              entry(tok, change_over, /*at_end=*/true)
        {
            if (stop) g->wait_starts(tok);
            else if (g) g->change_begin(tok);
        }
        ~Changing()
        {
            if (!tok) return;
            if (tok->g) {
                tt::SysvScopedLock al(g->async_lock_);
                g->change_over_locked(tok->tid);
                entry.held(nullptr);
                entry.end();
            } else {
                tt::NoStop ns;
                entry.held(nullptr);
                entry.end();
            }
            delete tok;
        }
    };
    void change_begin(ChangeToken *tok)
    {
        const uint64_t deadline = tt_monotonic_100ns() + 10000000;
        tt::SysvScopedLock al(async_lock_);
        while (changing_elsewhere_locked(true) && tt_monotonic_100ns() < deadline && !tt_process_only_exiter()) tt::cond_wait_answering(&async_cond_, &async_lock_);
        if (!tok || !tt::try_vec_grow(changers_, changers_.size() + 1)) return;
        uint64_t tid = tt_fiber_id();
        changers_.push_back({ tid, Changer::Change });
        tok->tid = tid;
        tok->g = this;
    }
    void change_over_locked(uint64_t tid)
    {
        for (size_t i = changers_.size(); i--;)
            if (changers_[i].thread == tid) { changers_.erase(changers_.begin() + (long)i); break; }
        pthread_cond_broadcast(&async_cond_);
    }
    static void change_over(void *p)   /* at_end=true safe: an exception, longjmp, or TerminateThread leaves the change */
    {
        auto *tok = static_cast<ChangeToken *>(p);
        if (!tok) return;
        if (Graph *g = tok->g) {
            if (__atomic_load_n(&g->state_, __ATOMIC_ACQUIRE) == State_Running)
                __atomic_store_n(&g->settled_, false, __ATOMIC_RELEASE);   /* the graph runs on (bug: its position stood still) */
            tt::PlainLock al(g->async_lock_);
            g->change_over_locked(tok->tid);
        }
        tok->retire();
    }
    /* cancelled while `f` was told to run: it follows the call that cancelled the start. False: not cancelled. */
    bool start_cancelled(unsigned gen, IBaseFilter_ *f)
    {
        FILTER_STATE want;
        {
            tt::SysvScopedLock al(async_lock_);
            if (gen == run_gen_) return false;
            want = want_;
        }
        if (f && want == State_Stopped && tt_probe_com_slots(f, { 4 })) { tt::AppCall app; f->Stop(); }
        else if (f && want == State_Paused && tt_probe_com_slots(f, { 5 })) { tt::AppCall app; f->Pause(); }
        return true;
    }
    /* the filters run with stream time 0 at `start`, passed as given (IMediaFilter::Run(0) means 0); `gen` from
     * new_run(): a Pause or Stop after it wins */
    HRESULT start_filters(REFERENCE_TIME start, unsigned gen)
    {
        ChangeToken::drain_retired();
        ChangeToken *tok = new (std::nothrow) ChangeToken();
        tt::UnwindUndo entry(tok, change_over, /*at_end=*/true);   /* as Changing's */
        bool cancelled = false;
        {
            tt::CallLock l(&lock_);
            tt::SysvScopedLock al(async_lock_);
            if (gen != run_gen_) {
                cancelled = true;
            } else {
                run_pending_ = false;
                start_ = start;
                started_ = true;
                told_ = INT64_MIN;
                if (tok && tt::try_vec_grow(changers_, changers_.size() + 1)) {
                    uint64_t tid = tt_fiber_id();
                    changers_.push_back({ tid, Changer::Start });
                    tok->tid = tid;
                    tok->g = this;
                }
            }
        }
        if (cancelled) {
            if (tok) {
                { tt::NoStop ns; entry.held(nullptr); entry.end(); }
                delete tok;
            }
            return S_OK;
        }
        if (tok && !tok->g) {
            { tt::NoStop ns; entry.held(nullptr); entry.end(); }
            delete tok;
            tok = nullptr;
        }
        HRESULT hr = run_filters(start, gen);
        if (tok) {
            {
                tt::SysvScopedLock al(async_lock_);
                change_over_locked(tok->tid);
                entry.held(nullptr);
                entry.end();
            }
            delete tok;
        }
        return hr;
    }
    HRESULT run_filters(REFERENCE_TIME start, unsigned gen)
    {
        HRESULT ret = S_OK;
        BoxList fs;
        if (!fs.v) return E_OUTOFMEMORY;
        snapshot_ordered_boxes(*fs.v);
        tt::BoxVec<FilterBox *> worker_iter;
        bool on_worker = false;
        bool oom = false;
        size_t base = 0;
        {
            tt::SysvScopedLock al(async_lock_);
            on_worker = async_tid_set_ && async_tid_ == tt_fiber_id();
            if (on_worker) {
                base = worker_boxes_.size();
                if (!worker_iter.v || !tt::try_vec_grow(*worker_iter.v, fs.v->size()) ||
                    !tt::try_vec_grow(worker_boxes_, base + fs.v->size())) {
                    oom = true;
                } else {
                    worker_boxes_.insert(worker_boxes_.end(), fs.v->begin(), fs.v->end());
                    worker_iter.v->swap(*fs.v);
                }
            }
        }
        if (oom) return E_OUTOFMEMORY;
        auto drop_worker = [&] {
            if (!on_worker) return;
            for (;;) {
                FilterBox *b = nullptr;
                {
                    tt::SysvScopedLock al(async_lock_);
                    if (worker_boxes_.size() <= base) break;
                    b = worker_boxes_.back();
                    worker_boxes_.pop_back();
                }
                b->unpin();
            }
        };
        const auto &iter = on_worker ? *worker_iter.v : *fs.v;
        for (auto *b : iter) {
            if (start_cancelled(gen, nullptr)) { drop_worker(); return S_OK; }
            HRESULT hr = S_OK;
            if (b && b->f && tt_probe_com_slots(b->f, { 6 })) { tt::AppCall app; hr = b->f->Run(start); }
            if (start_cancelled(gen, b ? b->f : nullptr)) { drop_worker(); return S_OK; }
            if (hr < 0) {
                drop_worker();
                stop_filters();
                tt::CallLock l(&lock_);
                set_state(State_Stopped);
                return hr;
            }
            if (hr == S_FALSE) ret = S_FALSE;
        }
        drop_worker();
        return ret;
    }
    /* every filter has cued after a pause; VFW_S_CANT_CUE (a live source) means run now */
    static bool all_cued(const std::vector<IBaseFilter_ *> &fs, DWORD ms)
    {
        bool waiting = false;
        for (auto *f : fs) {
            if (!f || !tt_probe_com_slots(f, { 7 })) continue;
            FILTER_STATE s;
            HRESULT hr;
            { tt::AppCall app; hr = f->GetState(ms, &s); }
            if (hr == VFW_S_CANT_CUE_) return true;
            if (hr == VFW_S_STATE_INTERMEDIATE) waiting = true;
        }
        return !waiting;
    }
    void cleanup_dead_worker_locked(bool plain = false)
    {
        if (plain) tt_mutex_lock_plain(&async_lock_);
        else pthread_mutex_lock(&async_lock_);
        const bool ref = worker_ref_;
        worker_starting_ = false;
        worker_ref_ = false;
        run_pending_ = false;
        async_dead_ = true;
        if (ref) __atomic_store_n(&worker_ref_abandoned_, true, __ATOMIC_RELEASE);
        if (!plain || (!tt_unwind_ending && !tt_nosuspend)) {
            if (abandoned_boxes_.empty()) {
                abandoned_boxes_.swap(worker_boxes_);
            } else if (tt::try_vec_grow(abandoned_boxes_, abandoned_boxes_.size() + worker_boxes_.size())) {
                abandoned_boxes_.insert(abandoned_boxes_.end(), worker_boxes_.begin(), worker_boxes_.end());
                worker_boxes_.clear();
            }
        }
        if (async_tid_set_) {
            for (size_t i = changers_.size(); i--;)
                if (changers_[i].thread == async_tid_)
                    changers_.erase(changers_.begin() + (long)i);
        }
        pthread_cond_broadcast(&async_cond_);
        if (plain) tt_mutex_unlock_plain(&async_lock_);
        else pthread_mutex_unlock(&async_lock_);
    }
    /* Runs on SEH unwind, ExitThread, or TerminateThread (at_end=true): NEVER calls guest COM or inner_release(). */
    static void worker_gate_undo(void *p)
    {
        auto *gate = static_cast<AsyncGate *>(p);
        if (!gate) return;
        tt_mutex_lock_plain(&gate->mu);
        if (gate->g && !gate->cleaned && !__atomic_load_n(&gate->abandoned, __ATOMIC_ACQUIRE)) {
            gate->cleaned = true;
            gate->g->cleanup_dead_worker_locked(/*plain=*/true);
        }
        gate->g = nullptr;
        tt_mutex_unlock_plain(&gate->mu);
        if (tt_unwind_ending || tt_nosuspend) gate->drop_deferred();
        else gate->drop();
    }
    static void async_run_main(void *p)
    {
        auto *gate = static_cast<AsyncGate *>(p);
        tt::UnwindUndo worker_undo(gate, worker_gate_undo, /*at_end=*/true);
        Graph *g = nullptr;
        {
            tt::SysvScopedLock gl(gate->mu);
            g = gate->g;
        }
        if (g) {
            tt::SysvScopedLock al(g->async_lock_);
            while (g->async_spawning_ && !__atomic_load_n(&gate->abandoned, __ATOMIC_ACQUIRE) &&
                   !g->async_quit_ && !tt_process_only_exiter())
                tt_cond_wait_look(&g->async_cond_, &g->async_lock_);
            if (__atomic_load_n(&gate->abandoned, __ATOMIC_ACQUIRE) || g->async_quit_ || tt_process_only_exiter()) {
                g = nullptr;
            } else {
                g->async_tid_ = tt_fiber_id();
                g->async_tid_set_ = true;
            }
        }
        if (!g) {
            {
                tt::NoStop ns;
                {
                    tt::SysvScopedLock gl(gate->mu);
                    gate->cleaned = true;
                    gate->g = nullptr;
                    worker_undo.end();
                }
                gate->drop_deferred();
            }
            AsyncGate::drain_retired();
            return;
        }
        for (;;) {
            unsigned gen;
            {
                tt::SysvScopedLock al(g->async_lock_);
                while (!g->async_quit_ && !g->run_pending_ && !tt_process_only_exiter()) tt_cond_wait_look(&g->async_cond_, &g->async_lock_);
                if (g->async_quit_ || tt_process_only_exiter()) break;
                gen = g->run_gen_;
            }
            std::vector<FilterBox *> boxes;
            LONG ver;
            {
                tt::CallLock l(&g->lock_);
                g->snapshot_filter_boxes(boxes, &ver);
            }
            /* GetState can block until a renderer gets its sample: not under the graph lock */
            tt::BoxVec<IBaseFilter_ *> fs;
            bool fs_ok = fs.v && tt::try_vec_grow(*fs.v, boxes.size());
            if (fs_ok) for (auto *b : boxes) fs.v->push_back(b->f);
            {
                tt::SysvScopedLock al(g->async_lock_);
                g->worker_boxes_.swap(boxes);
            }
            bool cued = fs_ok && all_cued(*fs.v, 10), ref = false;
            if (cued) {
                /* after another thread's seek or IMediaFilter::Run (bug: in the middle of it, so a filter was told to run
                 * twice at once); after a seek the filters cue again */
                Changing here(g);
                cued = all_cued(*fs.v, 0);
                if (cued) {
                    {
                        tt::SysvScopedLock al(g->async_lock_);
                        g->worker_starting_ = true;
                    }
                    g->start_filters(g->default_start(), gen);
                    tt::SysvScopedLock al(g->async_lock_);
                    ref = g->worker_ref_;
                    g->worker_starting_ = false;
                }
            }
            for (;;) {
                FilterBox *b = nullptr;
                {
                    tt::SysvScopedLock al(g->async_lock_);
                    if (g->worker_boxes_.empty()) break;
                    b = g->worker_boxes_.back();
                    g->worker_boxes_.pop_back();
                }
                b->unpin();
            }
            if (ref) {
                if (!g->inner_release()) {
                    {
                        tt::NoStop ns;
                        {
                            tt::SysvScopedLock gl(gate->mu);
                            gate->cleaned = true;
                            gate->g = nullptr;
                            worker_undo.end();
                        }
                        gate->drop_deferred();
                    }
                    AsyncGate::drain_retired();
                    return;   /* the graph is gone (~Graph detached gate->g = nullptr) */
                }
                tt::SysvScopedLock al(g->async_lock_);
                g->worker_ref_ = false;
                pthread_cond_broadcast(&g->async_cond_);
            }
            if (!cued) {
                tt::SysvScopedLock al(g->async_lock_);
                if (!g->async_quit_ && g->run_pending_ && gen == g->run_gen_)
                    cond_wait_ms(&g->async_cond_, &g->async_lock_, 10);
            }
        }
        {
            tt::NoStop ns;
            {
                tt::SysvScopedLock gl(gate->mu);
                gate->cleaned = true;
                gate->g = nullptr;
                worker_undo.end();
            }
            gate->drop_deferred();
        }
        AsyncGate::drain_retired();
    }
    static void undo_spawning(void *p)
    {
        auto *g = static_cast<Graph *>(p);
        if (!g) return;
        AsyncGate *abandoned_gate = nullptr;
        {
            tt::PlainLock al(g->async_lock_);
            abandoned_gate = g->spawning_gate_;
            g->spawning_gate_ = nullptr;
            if (abandoned_gate) __atomic_store_n(&abandoned_gate->abandoned, true, __ATOMIC_RELEASE);
            g->async_spawning_ = false;
            pthread_cond_broadcast(&g->async_cond_);
        }
        if (abandoned_gate) abandoned_gate->drop_deferred();
    }
    HRESULT schedule_run(unsigned gen)
    {
        drain_abandoned_boxes();
        bool have_thread = false;
        HANDLE dead = nullptr;
        AsyncGate *old_gate = nullptr;
        tt::UnwindUndo spawn_undo(nullptr, undo_spawning, /*at_end=*/true);
        bool do_spawn = false;
        for (;;) {
            tt::Ref th_ref;
            bool dead_flag = false;
            {
                tt::CallLock l(&lock_);
                { tt::SysvScopedLock al(async_lock_); dead_flag = async_dead_; }
                if (async_thread_ && !dead_flag)
                    th_ref = tt::handle(async_thread_, TT_OBJ_THREAD);
                bool is_dead = async_thread_ && (dead_flag || !th_ref ||
                               (th_ref->u.thread.t && __atomic_load_n(&th_ref->u.thread.t->finished, __ATOMIC_ACQUIRE) == 1));
                if (is_dead) {
                    dead = async_thread_;
                    async_thread_ = nullptr;
                    old_gate = async_gate_;
                    async_gate_ = nullptr;
                    if (old_gate) {
                        tt::SysvScopedLock gl(old_gate->mu);
                        if (old_gate->g && !old_gate->cleaned) {
                            old_gate->cleaned = true;
                            cleanup_dead_worker_locked();
                        }
                        old_gate->g = nullptr;
                    }
                }
                if (async_thread_) {
                    have_thread = true;
                    break;
                }
                tt::SysvScopedLock al(async_lock_);
                if (!async_spawning_) {
                    if (!worker_boxes_.empty()) {
                        if (abandoned_boxes_.empty()) {
                            abandoned_boxes_.swap(worker_boxes_);
                        } else if (tt::try_vec_grow(abandoned_boxes_, abandoned_boxes_.size() + worker_boxes_.size())) {
                            abandoned_boxes_.insert(abandoned_boxes_.end(), worker_boxes_.begin(), worker_boxes_.end());
                            worker_boxes_.clear();
                        } else {
                            break;
                        }
                    }
                    async_dead_ = false;
                    async_spawning_ = true;
                    spawn_undo.held(this);
                    tt_nosuspend_enter();
                    do_spawn = true;
                    break;
                }
            }
            if (old_gate) { old_gate->drop(); old_gate = nullptr; }
            if (dead) { w32.CloseHandle(dead); dead = nullptr; }
            tt::SysvScopedLock al(async_lock_);
            while (async_spawning_ && !tt_process_only_exiter())
                tt_cond_wait_look(&async_cond_, &async_lock_);
            if (tt_process_only_exiter()) break;
        }
        if (do_spawn) {
            HANDLE new_th = nullptr;
            AsyncGate *failed_gate = nullptr;
            AsyncGate *gate = new (std::nothrow) AsyncGate(this);
            if (gate) {
                {
                    tt::SysvScopedLock al(async_lock_);
                    spawning_gate_ = gate;
                }
                new_th = thread_start(async_run_main, gate);
                if (!new_th) {
                    {
                        tt::SysvScopedLock al(async_lock_);
                        spawning_gate_ = nullptr;
                    }
                    gate->g = nullptr;
                    failed_gate = gate;
                    gate = nullptr;
                }
            }
            {
                tt::CallLock l(&lock_);
                if (new_th) {
                    async_thread_ = new_th;
                    async_gate_ = gate;
                    have_thread = true;
                }
                tt::SysvScopedLock al(async_lock_);
                spawning_gate_ = nullptr;
                async_spawning_ = false;
                spawn_undo.end();
                pthread_cond_broadcast(&async_cond_);
            }
            tt_nosuspend_leave();
            if (failed_gate) {
                failed_gate->drop();
                failed_gate->drop();
            }
        }
        if (old_gate) old_gate->drop();
        if (dead) w32.CloseHandle(dead);
        drain_abandoned_boxes();
        if (!have_thread) return start_filters(default_start(), gen);   /* no worker: run at once */
        {
            tt::SysvScopedLock al(async_lock_);
            if (gen == run_gen_) run_pending_ = true;
            pthread_cond_broadcast(&async_cond_);
        }
        return S_FALSE;
    }
    /* A Run has nothing to do, also in the handler of a message from a filter's Run. Not while another thread pauses
     * the graph: this Run comes after that Pause (bug: it was lost). */
    bool runs_already()
    {
        tt::CallLock l(&lock_);
        tt::SysvScopedLock al(async_lock_);
        return state_ == State_Running && want_ == State_Running;
    }
    /* IMediaControl::Run: pause first; while a filter is still cueing, S_FALSE and the filters run later */
    WINAPI HRESULT run()
    {
        Pin pin(this);
        bool was_stopped = false;
        if (runs_already()) return is_run_pending() ? S_FALSE : S_OK;
        Changing here(this);
        if (stop_elsewhere()) return S_OK;
        {
            tt::CallLock l(&lock_);   /* again: after another thread's Run, Pause or Stop */
            if (state_ == State_Running) return is_run_pending() ? S_FALSE : S_OK;
            was_stopped = (state_ == State_Stopped);
        }
        HRESULT ret = S_OK;
        if (was_stopped && (ret = pause()) < 0) return ret;
        begin_running();
        unsigned gen;
        {
            tt::CallLock l(&lock_);
            if (state_ == State_Stopped) return ret;   /* another thread's Stop ended the pause */
            set_state(State_Running);
            gen = new_run();
        }
        bool cued = false;
        {
            BoxList boxes;
            tt::BoxVec<IBaseFilter_ *> fs;
            LONG ver = 0;
            if (boxes.v) snapshot_filter_boxes(*boxes.v, &ver);
            if (!boxes.v || !fs.v || !tt::try_vec_grow(*fs.v, boxes.v->size())) {
                tt::CallLock l(&lock_);
                if (state_ == State_Running && !started_) {
                    set_state(State_Paused);
                    tt::SysvScopedLock al(async_lock_);
                    if (want_ == State_Running && run_gen_ == gen) want_ = State_Paused;
                }
                return E_OUTOFMEMORY;
            }
            for (auto *b : *boxes.v) fs.v->push_back(b->f);
            cued = all_cued(*fs.v, 0);
        }
        if (!cued) return schedule_run(gen);
        HRESULT hr = start_filters(default_start(), gen);
        return hr == S_OK ? ret : hr;
    }
    /* IMediaFilter::Run: the filters run at once, from stopped without a pause (Windows) */
    HRESULT filter_run(REFERENCE_TIME start)
    {
        Pin pin(this);
        bool was_stopped = false;
        if (runs_already() && !is_run_pending()) return S_OK;
        Changing here(this);   /* a filter that is still in the Run before gets this start time last */
        if (stop_elsewhere()) return S_OK;
        {
            tt::CallLock l(&lock_);
            if (running_now()) return S_OK;   /* still cueing after IMediaControl::Run: start the filters now */
            was_stopped = (state_ == State_Stopped);
        }
        if (was_stopped) prepare_from_stopped();
        begin_running();
        unsigned gen;
        {
            tt::CallLock l(&lock_);
            set_state(State_Running);
            gen = new_run();
        }
        return start_filters(start, gen);
    }
    HRESULT stop_filters()
    {
        HRESULT res = S_OK;
        BoxList fs;
        if (!fs.v) return E_OUTOFMEMORY;
        snapshot_ordered_boxes(*fs.v);
        for (auto *b : *fs.v) {
            if (!b || !b->f || !tt_probe_com_slots(b->f, { 4 })) continue;
            HRESULT hr;
            { tt::AppCall app; hr = b->f->Stop(); }
            if (hr < 0 && res >= 0) res = hr;
            else if (hr == S_FALSE && res == S_OK) res = S_FALSE;
        }
        return res;
    }
    /* to stopped: running filters pause first, downstream first */
    WINAPI HRESULT stop()
    {
        Pin pin(this);
        {
            tt::CallLock l(&lock_);
            tt::SysvScopedLock al(async_lock_);
            if (state_ == State_Stopped && !changing_elsewhere_locked()) return S_OK;
        }
        cancel_run(State_Stopped);
        Changing here(this, true, true);
        /* from here on no other thread changes the state or the position (bug: it was read before the wait for another
         * thread's seek, and the graph went back there) */
        bool ran;
        ComBoxQ *clk = nullptr;
        REFERENCE_TIME st = 0;
        {
            tt::CallLock l(&lock_);
            ran = running_now();
            if (ran && clock_ && !__atomic_load_n(&settled_, __ATOMIC_ACQUIRE)) { clk = clock_; clk->pin(); st = start_; }
        }
        if (clk) settle(clk, st);
        LONGLONG pos = 0;
        ms_.GetCurrentPosition(&pos);
        if (ran) {
            BoxList fs;
            if (fs.v) {
                snapshot_ordered_boxes(*fs.v);
                for (auto *b : *fs.v) {
                    if (b && b->f && tt_probe_com_slots(b->f, { 5 })) { tt::AppCall app; b->f->Pause(); }
                }
            }
        }
        HRESULT hr = stop_filters();
        {
            tt::CallLock l(&lock_);
            set_state(State_Stopped);
            resume_pos_ = pos;
            pause_stream_ = 0;
        }
        /* Windows seeks the renderers to where playback stopped; the position is then what they report */
        ms_.SetPositions(&pos, AM_SEEKING_AbsolutePositioning, nullptr, AM_SEEKING_NoPositioning);
        return hr;
    }
    WINAPI HRESULT get_state(DWORD ms, FILTER_STATE *st)
    {
        if (!st || !tt_mem_writable(st, sizeof(*st))) return E_POINTER;
        Pin pin(this);
        const uint64_t now0 = tt_monotonic_100ns();
        const uint64_t deadline = now0 + (uint64_t)ms * 10000;
        /* A run still cueing: until `ms` is over. A start in progress: whatever `ms` is (Windows waits for the graph's
         * lock there), but like wait_starts() not longer than a second for a filter that waits for this thread. Outside
         * lock_, so async_run_main can finish. */
        {
            const uint64_t start_deadline = std::max(deadline, now0 + 10000000);
            tt::SysvScopedLock al(async_lock_);
            bool on_async = async_tid_set_ && async_tid_ == tt_fiber_id();
            const bool in_sent = in_sent_message();   /* that can be from the filter's Run, which waits for this very handler */
            while (!on_async) {
                const uint64_t end = run_pending_ ? deadline : !in_sent && changing_elsewhere_locked() ? start_deadline : 0;
                const uint64_t n = tt_monotonic_100ns();
                if (!end || (ms != 0xFFFFFFFF && n >= end)) break;
                tt::cond_wait_answering(&async_cond_, &async_lock_, ms == 0xFFFFFFFF ? 10 : (DWORD)std::min<uint64_t>((end - n) / 10000 + 1, 10));
            }
        }
        FILTER_STATE cur_state;
        BoxList boxes;
        if (!boxes.v) return E_OUTOFMEMORY;
        LONG ver = 0;
        {
            tt::CallLock l(&lock_);
            cur_state = state_;
            snapshot_filter_boxes(*boxes.v, &ver);
        }
        for (size_t i = 0, j = boxes.v->size(); i + 1 < j; i++, j--) std::swap((*boxes.v)[i], (*boxes.v)[j - 1]);
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(st), static_cast<uint32_t>(cur_state))) return E_POINTER;
        HRESULT ret = S_OK;
        for (auto *b : *boxes.v) {
            if (!b || !b->f || !tt_probe_com_slots(b->f, { 7 })) continue;
            uint64_t n = tt_monotonic_100ns();
            uint64_t left = deadline > n ? (deadline - n) / 10000 : 0;
            FILTER_STATE fs;
            HRESULT hr;
            { tt::AppCall app; hr = b->f->GetState(ms == 0xFFFFFFFF ? 0xFFFFFFFF : (DWORD)left, &fs); }
            if (hr < 0) return hr;
            if (hr == VFW_S_CANT_CUE_) ret = hr;   /* wins over VFW_S_STATE_INTERMEDIATE (Windows) */
            else if (hr == VFW_S_STATE_INTERMEDIATE && ret == S_OK) ret = hr;
            if (fs == cur_state) continue;
            if (fs != State_Paused) return E_FAIL;   /* running while paused or stopped, stopped while running or paused */
            if (ret == S_OK) ret = VFW_S_STATE_INTERMEDIATE;
        }
        return ret;
    }

    /* ---- events ---- */
    void post(LONG code, LONG_PTR p1, LONG_PTR p2)
    {
        HWND hwnd; LONG msg; LONG_PTR inst; bool notify;
        {
            tt::SysvScopedLock l(ev_lock_);
            if (code == EC_COMPLETE || code == EC_ERRORABORT || code == EC_USERABORT) {
                if (!completion_ || completion_consumed_) { completion_ = code; completion_consumed_ = false; }
            }
            notify = !(notify_flags_ & AM_MEDIAEVENT_NONOTIFY);
            hwnd = notify_hwnd_; msg = notify_msg_; inst = notify_inst_;
            /* notification off: nothing queued, the handle is signalled at the end of the stream (Windows) */
            if (notify) {
                if (tt::try_deque_push_ok(events_)) events_.push_back({ code, p1, p2 });
                else notify = false;
            }
            if (notify || code == EC_COMPLETE) w32.SetEvent(ev_handle_);
            pthread_cond_broadcast(&ev_cond_);
        }
        if (notify && hwnd) w32.PostMessageW(hwnd, (UINT)msg, 0, inst);
    }
    void notify(LONG code, LONG_PTR p1, LONG_PTR p2)
    {
        switch (code) {
        case EC_COMPLETE:
            if (handle_complete_) {
                /* ignored while stopped or paused (Windows) */
                if (__atomic_load_n(&state_, __ATOMIC_ACQUIRE) != State_Running) return;
                bool all;
                {
                    tt::SysvScopedLock l(ev_lock_);
                    /* only the renderers counted at the start, each once (bug: any filter's EC_COMPLETE,
                     * such as a one-shot Sample Grabber's or an unconnected renderer's, completed the graph early) */
                    bool counted = false;
                    for (size_t i = 0; i < pending_.size(); i++)
                        if (pending_[i] == (IBaseFilter_ *)p2) { pending_.erase(pending_.begin() + (long)i); counted = true; break; }
                    if (!counted && !p2 && !pending_.empty()) { pending_.pop_back(); counted = true; }   /* a renderer that does not name itself */
                    if (counted) ++completed_;
                    all = completed_ >= renderers_ && !complete_ && counted;
                    if (all) complete_ = true;
                }
                if (all) post(EC_COMPLETE, S_OK, 0);
                return;
            }
            break;
        case EC_REPAINT:
            if (handle_repaint_) return;
            break;
        default:
            if (uint32_t b = other_bit(code)) if (!(cancelled_other_ & b)) return;
            break;
        }
        post(code, p1, p2);
    }
};

template <class I> I *find_iface(Graph *g, const GUID &iid)
{
    I *found = nullptr;
    I *first = nullptr;
    tt::CallRefs refs;
    {
        Graph::BoxList boxes;
        if (!boxes.v) return nullptr;
        LONG ver = 0;
        g->snapshot_filter_boxes(*boxes.v, &ver);
        for (size_t i = 0, j = boxes.v->size(); i + 1 < j; i++, j--) std::swap((*boxes.v)[i], (*boxes.v)[j - 1]);
        for (auto *b : *boxes.v) {
            if (!b || !b->f) continue;
            I *i = nullptr;
            if (q_qi(b->f, iid, (void **)&i) < 0 || !i) continue;
            if (!tt_probe_com_iface(i, 3, true)) { tt::com_release_safe(i); continue; }
            refs.hold(i, release_com_safe_undo);
            bool conn = false;
            {
                tt::BoxVec<IPin_ *> ins;
                tt::CallRefs pin_refs;
                if (ins.v) {
                    filter_pins(b->f, PINDIR_INPUT, *ins.v, pin_refs);
                    for (auto *p : *ins.v) conn = conn || is_connected(p);
                }
            }
            if (conn) {
                if (first) { refs.undo(first); first = nullptr; }
                found = i;
                break;
            }
            if (!first) first = i;
            else refs.undo(i);
        }
    }
    if (!found) found = first;
    if (found) refs.give(found);
    return found;
}

/* ---- IEnumFilters ---- */
static HRESULT enum_filters_next_impl(tt::IUnknown *self, const std::vector<FilterBox *> &f, size_t &pos,
                                      ULONG n, IBaseFilter_ **out, ULONG *got)
{
    if (!n) return S_OK;
    tt::CallRefs refs;
    self->AddRef();
    refs.hold(self);
    tt::BoxVec<IBaseFilter_ *> handed;
    if (!handed.v) return E_OUTOFMEMORY;
    size_t cur = pos;
    ULONG i = 0;
    while (i < n && cur < f.size()) {
        FilterBox *b = f[cur++];
        IBaseFilter_ *flt = b ? b->f : nullptr;
        if (!flt) continue;
        if (!tt::try_vec_grow(*handed.v, handed.v->size() + 1)) return E_OUTOFMEMORY;
        if (!tt::com_addref_safe(flt)) return E_POINTER;
        refs.hold(flt, release_com_safe_undo);
        handed.v->push_back(flt);
        i++;
    }
    for (ULONG k = 0; k < i; k++) {
        IBaseFilter_ *flt = (*handed.v)[k];
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out + k), flt)) {
            for (ULONG j = 0; j < k; j++) (void)tt::com_clear(out + j);
            return E_POINTER;
        }
    }
    if (got && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), i)) {
        for (ULONG j = 0; j < i; j++) (void)tt::com_clear(out + j);
        return E_POINTER;
    }
    pos = cur;
    for (auto *flt : *handed.v) refs.give(flt);
    return i == n ? S_OK : S_FALSE;
}
EnumFilters::EnumFilters(Graph *g, std::vector<FilterBox *> boxes, LONG ver, size_t pos)
    : g_(g), f_(std::move(boxes)), ver_(ver), pos_(pos)
{
    if (g_) g_->AddRef();
}
[[gnu::noinline, gnu::cold]] void EnumFilters::destroy(void *p)
{
    auto *self = static_cast<EnumFilters *>(p);
    if (!self || tt_unwind_ending) return;
    if (!self->f_.empty() || self->g_) {
        tt::UnwindUndo retry(self, destroy);
        while (!self->f_.empty()) {
            FilterBox *b = self->f_.back();
            self->f_.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (b) b->unpin();
        }
        if (Graph *g = self->g_) {
            self->g_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            g->Release();
        }
        retry.end();
    }
    delete self;
}
HRESULT WINAPI TT_NOSP EnumFilters::Next(ULONG n, IBaseFilter_ **out, ULONG *got)
{
    if ((got && !tt_mem_writable(got, sizeof(*got))) || !out || (n > 1 && !got) ||
        !tt_probe_write_array(out, n, sizeof(*out))) return E_POINTER;
    if (got && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0u)) return E_POINTER;
    if (g_ && __atomic_load_n(&g_->version_, __ATOMIC_ACQUIRE) != ver_)
        return VFW_E_ENUM_OUT_OF_SYNC;
    return enum_filters_next_impl(this, f_, pos_, n, out, got);
}
HRESULT WINAPI EnumFilters::Skip(ULONG n)
{
    if (g_ && __atomic_load_n(&g_->version_, __ATOMIC_ACQUIRE) != ver_) return VFW_E_ENUM_OUT_OF_SYNC;
    if (pos_ >= f_.size()) return E_INVALIDARG;
    if (n > f_.size() - pos_) { pos_ = f_.size(); return S_FALSE; }
    pos_ += n;
    return S_OK;
}
HRESULT WINAPI EnumFilters::Reset()
{
    std::vector<FilterBox *> next;
    LONG ver = ver_;
    if (g_) g_->snapshot_filter_boxes(next, &ver);
    std::vector<FilterBox *> old;
    old.swap(f_);
    f_.swap(next);
    ver_ = ver;
    pos_ = 0;
    drop_boxes(old);
    return S_OK;
}
HRESULT WINAPI EnumFilters::Clone(IEnumFilters_ **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (g_ && __atomic_load_n(&g_->version_, __ATOMIC_ACQUIRE) != ver_) return VFW_E_ENUM_OUT_OF_SYNC;
    std::vector<FilterBox *> copy;
    if (!tt::try_vec_grow(copy, f_.size())) return E_OUTOFMEMORY;
    for (auto *b : f_) { if (b) b->pin(); copy.push_back(b); }
    auto *c = new (std::nothrow) EnumFilters(g_, std::move(copy), ver_, pos_);
    if (!c) { drop_boxes(copy); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<IEnumFilters_ *>(c), c);
}

/* ---- IMediaControl ---- */
HRESULT MediaControl::Run() { return g->run(); }
HRESULT MediaControl::Pause() { return g->pause(); }
HRESULT MediaControl::Stop() { return g->stop(); }
TT_NOSP HRESULT MediaControl::GetState(LONG ms, OAFilterState *state)
{
    if (!state || !tt_mem_writable(state, sizeof(*state))) return E_POINTER;
    FILTER_STATE s = State_Stopped;
    HRESULT hr = g->get_state((DWORD)ms, &s);
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(state), static_cast<uint32_t>(s))) return E_POINTER;
    return hr;
}
HRESULT MediaControl::RenderFile(BSTR file) { return g->RenderFile(file, nullptr); }
TT_NOSP HRESULT MediaControl::StopWhenReady()
{
    Graph::Pin pin(g);
    HRESULT hr = g->pause();
    if (hr < 0) return hr;
    FILTER_STATE s;
    g->get_state(10000, &s);
    return g->stop();
}

/* ---- IMediaFilter ---- */
HRESULT GraphMediaFilter::Stop() { return g->stop(); }
HRESULT GraphMediaFilter::Pause() { return g->pause(); }
HRESULT GraphMediaFilter::Run(REFERENCE_TIME start) { return g->filter_run(start); }
HRESULT GraphMediaFilter::GetState(DWORD ms, FILTER_STATE *state) { return g->get_state(ms, state); }
HRESULT GraphMediaFilter::SetSyncSource(IReferenceClock_ *clock)
{
    tt::CallRefs refs;
    g->AddRef();
    refs.hold(g);
    ComBoxQ *nb = nullptr;
    if (clock) {
        if (!tt::com_addref_safe(clock)) return E_POINTER;
        nb = new (std::nothrow) ComBoxQ(clock);
        if (!nb) { tt::com_release_safe(clock); return E_OUTOFMEMORY; }
        refs.hold(nb, unpin_com_box_q_undo);
    }
    ComBoxQ *old = nullptr;
    HRESULT hr = S_OK;
    bool changed = false;
    bool adopted = false;
    Graph::BoxList snap;
    {
        tt::UnwindLock l(g->lock_);   /* calls the program's filters */
        IReferenceClock_ *cur = g->clock_ ? static_cast<IReferenceClock_ *>(g->clock_->p) : nullptr;
        if (g->state_ != State_Stopped) { hr = clock && clock == cur ? S_OK : VFW_E_NOT_STOPPED; }   /* the same clock: S_OK (Win11 26100) */
        else {
            hr = snap.v ? g->set_clock_locked(nb, &old, *snap.v, &changed) : E_OUTOFMEMORY;
            adopted = (hr >= 0 && nb != nullptr);
        }
    }
    if (adopted) refs.give(nb);
    if (old) old->unpin();
    if (hr >= 0) g->post(EC_CLOCK_CHANGED, 0, 0);   /* on every call, the same clock too (Win11 26100) */
    return hr;
}
HRESULT GraphMediaFilter::GetSyncSource(IReferenceClock_ **clock)
{
    if (!tt::com_clear(clock)) return E_POINTER;
    ComBoxQ *c = nullptr;
    {
        tt::CallLock l(&g->lock_);
        c = g->clock_;
        if (c) c->pin();
    }
    if (!c) return S_FALSE;
    tt::UnwindUndo cu(c, unpin_com_box_q_undo);
    IReferenceClock_ *out = static_cast<IReferenceClock_ *>(c->p);
    if (!tt::com_addref_safe(out)) {
        cu.end();
        c->unpin();
        return E_FAIL;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(clock), out)) {
        tt::com_release_safe(out);
        cu.end();
        c->unpin();
        return E_POINTER;
    }
    cu.end();
    c->unpin();
    return S_OK;
}

/* ---- events ---- */
HRESULT EventSink::Notify(LONG code, LONG_PTR p1, LONG_PTR p2) { g->notify(code, p1, p2); return S_OK; }
HRESULT MediaEvent::GetEventHandle(OAEVENT *h)
{
    if (!h) return E_POINTER;
    if (!g->ev_handle_) return E_FAIL;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(h), g->ev_handle_) ? S_OK : E_POINTER;
}
HRESULT MediaEvent::GetEvent(LONG *code, LONG_PTR *p1, LONG_PTR *p2, LONG ms)
{
    if (!code || !p1 || !p2) return null_arg_fault(1);
    if (!tt_mem_writable(code, sizeof(*code)) || !tt_mem_writable(p1, sizeof(*p1)) || !tt_mem_writable(p2, sizeof(*p2)))
        return E_POINTER;
    Graph::Pin pin(g);
    pthread_mutex_lock(&g->ev_lock_);
    struct timespec ts = {};
    if (ms != -1) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t add_ns = (uint64_t)(DWORD)ms * 1000000ULL + (uint64_t)ts.tv_nsec;
        ts.tv_sec += (time_t)(add_ns / 1000000000ULL);
        ts.tv_nsec = (long)(add_ns % 1000000000ULL);
    }
    while (g->events_.empty() && !tt_process_only_exiter()) {
        if (ms == 0) break;
        if (ms == -1) tt_cond_wait_look(&g->ev_cond_, &g->ev_lock_);
        else if (!tt_cond_wait_look(&g->ev_cond_, &g->ev_lock_, (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec)) break;
    }
    if (g->events_.empty()) {
        w32.ResetEvent(g->ev_handle_);   /* Windows: also when signalled without a queued event (notification off) */
        pthread_mutex_unlock(&g->ev_lock_);
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(code), 0u) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(p1), nullptr) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(p2), nullptr))
            return E_POINTER;
        return E_ABORT;
    }
    Event e = g->events_.front();
    g->events_.pop_front();
    if (g->events_.empty()) w32.ResetEvent(g->ev_handle_);
    pthread_mutex_unlock(&g->ev_lock_);
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(code), static_cast<uint32_t>(e.code)) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(p1), reinterpret_cast<void *>(e.p1)) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(p2), reinterpret_cast<void *>(e.p2))) {
        pthread_mutex_lock(&g->ev_lock_);
        if (!(g->notify_flags_ & AM_MEDIAEVENT_NONOTIFY)) {
            if (tt::try_deque_push_ok(g->events_)) g->events_.push_front(e);
            if (!g->events_.empty()) {
                w32.SetEvent(g->ev_handle_);
                pthread_cond_signal(&g->ev_cond_);
            }
        }
        pthread_mutex_unlock(&g->ev_lock_);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT MediaEvent::WaitForCompletion(LONG ms, LONG *code)
{
    if (!code) return null_arg_fault(1);   /* Win11: unchecked, like GetEvent, GetRate, GetCapabilities */
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(code), 0u)) return E_POINTER;
    Graph::Pin pin(g);
    struct timespec ts = {};
    if (ms != -1) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t add_ns = (uint64_t)(DWORD)ms * 1000000ULL + (uint64_t)ts.tv_nsec;
        ts.tv_sec += (time_t)(add_ns / 1000000000ULL);
        ts.tv_nsec = (long)(add_ns % 1000000000ULL);
    }
    if (g->is_run_pending() && ms != 0) {
        /* Wait briefly for fast local-file filters to finish cueing after Run() without answering
         * sent messages (PLY-1); a never-cueing graph still returns VFW_E_WRONG_STATE promptly. */
        struct timespec cue_ts = {};
        clock_gettime(CLOCK_MONOTONIC, &cue_ts);
        uint64_t cue_ms = (ms == -1 || (DWORD)ms > 150u) ? 150u : (DWORD)ms;
        uint64_t cue_ns = cue_ms * 1000000ULL + (uint64_t)cue_ts.tv_nsec;
        cue_ts.tv_sec += (time_t)(cue_ns / 1000000000ULL);
        cue_ts.tv_nsec = (long)(cue_ns % 1000000000ULL);
        int64_t cue_deadline = (int64_t)cue_ts.tv_sec * 1000000000LL + (int64_t)cue_ts.tv_nsec;
        tt::SysvScopedLock al(g->async_lock_);
        while (g->run_pending_ && __atomic_load_n(&g->state_, __ATOMIC_ACQUIRE) == State_Running &&
               !tt_process_only_exiter() && !tt_process_is_terminating()) {
            if (!tt_cond_wait_look(&g->async_cond_, &g->async_lock_, cue_deadline))
                break;
        }
    }
    {
        tt::CallLock l(&g->lock_);
        if (g->state_ != State_Running || g->is_run_pending()) return VFW_E_WRONG_STATE;
    }
    pthread_mutex_lock(&g->ev_lock_);
    bool nonotify0 = (g->notify_flags_ & AM_MEDIAEVENT_NONOTIFY) != 0;
    if (g->completion_consumed_ && !nonotify0) {
        pthread_mutex_unlock(&g->ev_lock_);
        return VFW_E_WRONG_STATE;
    }
    while (!g->completion_ && !tt_process_only_exiter()) {
        if (__atomic_load_n(&g->state_, __ATOMIC_ACQUIRE) != State_Running) break;
        if (ms == 0) break;
        if (ms == -1) tt_cond_wait_look(&g->ev_cond_, &g->ev_lock_);
        else if (!tt_cond_wait_look(&g->ev_cond_, &g->ev_lock_, (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec)) break;
    }
    LONG c = g->completion_;
    bool nonotify = g->notify_flags_ & AM_MEDIAEVENT_NONOTIFY;
    if (c && !nonotify) g->completion_consumed_ = true;
    pthread_mutex_unlock(&g->ev_lock_);
    if (!c) return E_ABORT;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(code), static_cast<uint32_t>(nonotify ? 0 : c)) ? S_OK : E_POINTER;   /* notification off: completed, but no event code (Windows) */
}
HRESULT MediaEvent::CancelDefaultHandling(LONG code)
{
    tt::ScopedLock l(g->ev_lock_);
    switch (code) {
    case EC_COMPLETE: g->handle_complete_ = false; return S_OK;
    case EC_REPAINT: g->handle_repaint_ = false; return S_OK;
    default:
        if (uint32_t b = other_bit(code)) { g->cancelled_other_ |= b; return S_OK; }
        return E_INVALIDARG;
    }
}
HRESULT MediaEvent::RestoreDefaultHandling(LONG code)
{
    tt::ScopedLock l(g->ev_lock_);
    switch (code) {
    case EC_COMPLETE: g->handle_complete_ = true; return S_OK;
    case EC_REPAINT: g->handle_repaint_ = true; return S_OK;
    default:
        if (uint32_t b = other_bit(code)) { g->cancelled_other_ &= ~b; return S_OK; }
        return E_INVALIDARG;
    }
}
HRESULT MediaEvent::SetNotifyWindow(OAHWND hwnd, LONG msg, LONG_PTR inst)
{
    tt::ScopedLock l(g->ev_lock_);
    g->notify_hwnd_ = (HWND)hwnd; g->notify_msg_ = msg; g->notify_inst_ = inst;
    return S_OK;
}
HRESULT MediaEvent::SetNotifyFlags(LONG flags)
{
    if (flags & ~AM_MEDIAEVENT_NONOTIFY) return E_INVALIDARG;
    tt::SysvScopedLock l(g->ev_lock_);
    g->notify_flags_ = flags;
    if (flags & AM_MEDIAEVENT_NONOTIFY) { g->events_.clear(); w32.ResetEvent(g->ev_handle_); }
    else if (!g->events_.empty()) w32.SetEvent(g->ev_handle_);
    return S_OK;
}
HRESULT MediaEvent::GetNotifyFlags(LONG *flags)
{
    if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
    LONG v = tt::locked_copy(g->ev_lock_, g->notify_flags_);
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(flags), static_cast<uint32_t>(v)) ? S_OK : E_POINTER;
}

/* ---- IMediaSeeking ---- */
HRESULT Seeking::GetCapabilities(DWORD *caps)
{
    if (!caps) return null_arg_fault(1);
    if (!tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
    tt::CallRefs refs;
    tt::BoxVec<IMediaSeeking_ *> s;
    g->seekers(s, refs);
    DWORD c = (!s.v || s.v->empty()) ? 0 : 0xFFFFFFFF;
    if (s.v) {
        for (auto *x : *s.v) {
            DWORD v = 0;
            HRESULT hr;
            { tt::AppCall ac; hr = x->GetCapabilities(&v); }
            if (hr >= 0) c &= v; else c = 0;
        }
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(caps), c) ? S_OK : E_POINTER;
}
TT_NOSP HRESULT Seeking::CheckCapabilities(DWORD *caps)
{
    if (!caps || !tt_mem_writable(caps, sizeof(*caps))) return E_POINTER;
    DWORD want = 0;
    if (!tt_peek_copy(&want, caps, sizeof(want))) return E_POINTER;
    DWORD have = 0;
    GetCapabilities(&have);
    DWORD res = want & have;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(caps), res)) return E_POINTER;
    if (!res) return E_FAIL;
    return res == want ? S_OK : S_FALSE;
}
TT_NOSP HRESULT Seeking::GetTimeFormat(GUID *fmt)
{
    if (!fmt || !tt_mem_writable(fmt, sizeof(*fmt))) return E_POINTER;
    GUID cur = g->copied(g->time_format_);
    return tt_poke_copy(fmt, &cur, sizeof(cur)) ? S_OK : E_POINTER;
}
TT_NOSP HRESULT Seeking::IsUsingTimeFormat(const GUID *fmt)
{
    GUID f{};
    if (!fmt || !tt_probe_read_guid(fmt, &f)) return E_POINTER;
    return f == g->copied(g->time_format_) ? S_OK : S_FALSE;
}
HRESULT Seeking::IsFormatSupported(const GUID *fmt)
{
    {
        tt::CallLock l(&g->lock_);
        if (g->filters_.empty()) return E_NOTIMPL;
    }
    GUID f{};
    if (!fmt || !tt_probe_read_guid(fmt, &f)) return E_POINTER;
    if (f == TIME_FORMAT_MEDIA_TIME) return S_OK;
    tt::StackGuid sg(f);
    if (!sg) return E_OUTOFMEMORY;
    tt::CallRefs refs;
    tt::BoxVec<IMediaSeeking_ *> s;
    g->seekers(s, refs);
    HRESULT ret = S_FALSE;
    if (s.v) {
        for (auto *x : *s.v) {
            HRESULT hr;
            { tt::AppCall ac; hr = x->IsFormatSupported(sg.ptr()); }
            if (hr == S_OK) { ret = S_OK; break; }
        }
    }
    return ret;
}
HRESULT Seeking::SetTimeFormat(const GUID *fmt)
{
    if (!fmt) return null_arg_fault(0);
    if (!tt_mem_readable(fmt, sizeof(*fmt))) return E_POINTER;
    GUID f{};
    if (!tt_probe_read_guid(fmt, &f)) return E_POINTER;
    const GUID target = (f == GUID_NULL_) ? TIME_FORMAT_MEDIA_TIME : f;
    if (target == TIME_FORMAT_MEDIA_TIME) {
        tt::StackGuid fmt_mt(TIME_FORMAT_MEDIA_TIME);
        if (!fmt_mt) return E_OUTOFMEMORY;
        {
            tt::CallRefs refs;
            tt::BoxVec<IMediaSeeking_ *> s;
            g->seekers(s, refs);
            if (s.v) for (auto *x : *s.v) { tt::AppCall ac; x->SetTimeFormat(fmt_mt.ptr()); }
        }
        tt::CallLock l(&g->lock_);
        g->time_format_ = TIME_FORMAT_MEDIA_TIME;
        return S_OK;
    }
    {
        tt::CallLock l(&g->lock_);
        if (g->state_ != State_Stopped) return VFW_E_WRONG_STATE;
    }
    tt::StackGuid fmt_target(target);
    tt::StackGuid fmt_mt(TIME_FORMAT_MEDIA_TIME);
    if (!fmt_target || !fmt_mt) return E_OUTOFMEMORY;
    {
        tt::CallRefs refs;
        tt::BoxVec<IMediaSeeking_ *> s;
        g->seekers(s, refs);
        if (!s.v || s.v->empty()) return E_NOTIMPL;
        auto &sv = *s.v;
        size_t winner = sv.size();
        for (size_t i = 0; i < sv.size(); ++i) {
            HRESULT shr;
            { tt::AppCall ac; shr = sv[i]->SetTimeFormat(fmt_target.ptr()); }
            if (shr == S_OK) { winner = i; break; }
        }
        if (winner == sv.size()) return E_FAIL;
        for (size_t i = 0; i < sv.size(); ++i) {
            if (i != winner) { tt::AppCall ac; sv[i]->SetTimeFormat(fmt_mt.ptr()); }
        }
    }
    tt::CallLock l(&g->lock_);
    g->time_format_ = target;
    return S_OK;
}
/* GetDuration/GetStopPosition: the longest of the renderers'; E_NOTIMPL from one is skipped, any other failure
 * is the result (Windows) */
static WINAPI HRESULT seek_longest(Graph *g, LONGLONG *out, HRESULT (*get)(IMediaSeeking_ *, LONGLONG *))
{
    if (!out || !tt_poke_zero(out, sizeof(*out))) return E_POINTER;   /* Windows zeroes it even when no filter can answer (wave_982) */
    tt::CallRefs refs;
    tt::BoxVec<IMediaSeeking_ *> s;
    g->seekers(s, refs);
    HRESULT ret = E_NOTIMPL;
    LONGLONG best = 0;
    if (s.v) {
        for (auto *x : *s.v) {
            LONGLONG v = 0;
            HRESULT hr;
            { tt::AppCall ac; hr = get(x, &v); }
            if (hr == E_NOTIMPL) continue;
            if (hr < 0) { ret = hr; break; }
            if (ret != S_OK || v > best) best = v;
            ret = S_OK;
        }
    }
    if (ret == S_OK && !tt_poke_copy(out, &best, sizeof(best))) return E_POINTER;
    return ret;
}
HRESULT Seeking::GetDuration(LONGLONG *d)
{
    return seek_longest(g, d, [](IMediaSeeking_ *x, LONGLONG *v) { return x->GetDuration(v); });
}
HRESULT Seeking::GetStopPosition(LONGLONG *stop)
{
    return seek_longest(g, stop, [](IMediaSeeking_ *x, LONGLONG *v) { return x->GetStopPosition(v); });
}
HRESULT Seeking::GetCurrentPosition(LONGLONG *cur)
{
    if (!cur || !tt_mem_writable(cur, sizeof(*cur))) return E_POINTER;
    LONGLONG pos = 0;
    double rate = 1.0;
    bool use_clock = false;
    bool run_clock = false;
    REFERENCE_TIME start_t = 0, pause_st = 0;
    LONGLONG held = -1;   /* where it stopped; the clock's release and the program's memory wait for the unlock */
    ComBoxQ *clk = nullptr;
    {
        tt::CallLock l(&g->lock_);
        if (g->state_ == State_Stopped) held = g->resume_pos_;
        pos = g->seg_start_;
        rate = g->rate_;
        pause_st = g->pause_stream_;
        start_t = g->start_;
        use_clock = (g->clock_ != nullptr || g->state_ == State_Stopped);
        if (use_clock && g->running_now() && g->clock_ && !__atomic_load_n(&g->settled_, __ATOMIC_ACQUIRE)) {
            run_clock = true;
            clk = g->clock_;
            clk->pin();
        }
    }
    if (use_clock) {   /* (stream time is negative until the start a run schedules slightly ahead) */
        REFERENCE_TIME st = pause_st;
        if (run_clock && clk) {
            tt::CallRefs refs;
            refs.hold(clk, unpin_com_box_q_undo);
            REFERENCE_TIME now = now_100ns();
            static_cast<IReferenceClock_ *>(clk->p)->GetTime(&now);
            st = now - start_t;
            {
                tt::CallLock l(&g->lock_);
                if (g->start_ != start_t || g->seg_start_ != pos) {}   /* (another run) */
                else if (g->state_ == State_Running && !__atomic_load_n(&g->settled_, __ATOMIC_ACQUIRE)) g->told_ = std::max(g->told_, st);
                else if (g->state_ != State_Stopped) st = g->pause_stream_;   /* (it settled meanwhile) */
                else held = g->resume_pos_;
            }
        }
        if (held >= 0) return tt_poke_copy(cur, &held, sizeof(held)) ? S_OK : E_POINTER;
        if (st > 0) pos += (LONGLONG)(st * rate);
    } else {   /* no clock: what the renderers' upstream has delivered (stopped: the cached position, Windows) */
        tt::CallRefs refs;
        tt::BoxVec<IMediaSeeking_ *> s;
        g->seekers(s, refs);
        if (s.v) {
            for (auto *x : *s.v) {
                LONGLONG v;
                HRESULT hr;
                { tt::AppCall ac; hr = x->GetCurrentPosition(&v); }
                if (hr >= 0 && v > pos) pos = v;
            }
        }
    }
    LONGLONG stop = 0;
    bool complete;
    { tt::SysvScopedLock e(g->ev_lock_); complete = g->complete_; }
    if (GetStopPosition(&stop) >= 0 && stop > 0) {
        tt::CallLock l(&g->lock_);
        g->cached_stop_ = stop;
    } else {
        tt::CallLock l(&g->lock_);
        stop = g->cached_stop_;
    }
    if (stop > 0 && (pos > stop || complete)) pos = stop;
    if (pos < 0) pos = 0;
    return tt_poke_copy(cur, &pos, sizeof(pos)) ? S_OK : E_POINTER;
}
TT_NOSP HRESULT Seeking::ConvertTimeFormat(LONGLONG *target, const GUID *tf, LONGLONG src, const GUID *sf)
{
    if (!target || !tt_mem_writable(target, sizeof(*target))) return E_POINTER;
    GUID t = TIME_FORMAT_MEDIA_TIME, s = TIME_FORMAT_MEDIA_TIME;
    if (tf && !tt_probe_read_guid(tf, &t)) return E_POINTER;
    if (sf && !tt_probe_read_guid(sf, &s)) return E_POINTER;
    if (t == s) return tt_poke_copy(target, &src, sizeof(src)) ? S_OK : E_POINTER;
    return E_NOTIMPL; /* Win11 quartz: FilterGraph never forwards ConvertTimeFormat to filter seekers */
}
/* a guest LONGLONG SetPositions reads (positioning bits) or writes back (AM_SEEKING_ReturnTime) */
static bool seek_ptr_bad(LONGLONG *p, DWORD f)
{
    return p && (((f & AM_SEEKING_ReturnTime) && !tt_mem_writable(p, sizeof(*p))) ||
                 ((f & AM_SEEKING_PositioningBitsMask) && !tt_mem_readable(p, sizeof(*p))));
}
HRESULT Seeking::SetPositions(LONGLONG *cur, DWORD cf, LONGLONG *stop, DWORD sf)
{
    DWORD cpos = cf & AM_SEEKING_PositioningBitsMask, spos = sf & AM_SEEKING_PositioningBitsMask;
    if ((cpos && !cur) || (spos && !stop) || seek_ptr_bad(cur, cf) || seek_ptr_bad(stop, sf)) return E_POINTER;
    if (cpos == AM_SEEKING_IncrementalPositioning) return E_INVALIDARG;
    LONGLONG in_cur = 0, in_stop = 0;
    if (cpos && !tt_peek_copy(&in_cur, cur, sizeof(in_cur))) return E_POINTER;
    if (spos && !tt_peek_copy(&in_stop, stop, sizeof(in_stop))) return E_POINTER;
    tt::CallRefs refs;
    tt::BoxVec<IMediaSeeking_ *> s;
    g->seekers(s, refs);
    if (!s.v || s.v->empty()) return E_NOTIMPL;
    LONGLONG newcur = 0;
    if (cpos) {
        LONGLONG now = 0;
        if (cpos == AM_SEEKING_RelativePositioning) GetCurrentPosition(&now);
        newcur = cpos == AM_SEEKING_RelativePositioning ? now + in_cur : in_cur;
        if (newcur < 0) newcur = 0;
    }
    LONGLONG newstop = 0;
    if (spos) {
        LONGLONG st = 0;
        if (spos == AM_SEEKING_RelativePositioning) GetStopPosition(&st);
        newstop = spos == AM_SEEKING_RelativePositioning ? st + in_stop : spos == AM_SEEKING_IncrementalPositioning ? newcur + in_stop : in_stop;
    }
    Graph::Pin pin(g);
    Graph::Changing here(g, cpos != 0);
    /* running: paused around the seek; not while the filters still cue after Run (they are paused) */
    bool was_running = false;
    {
        tt::CallLock l(&g->lock_);
        was_running = g->running_now();
    }
    if (cpos && was_running) g->pause();
    /* Windows: each renderer, newest first, gets the caller's flags; a time it returns is what the next
     * one gets only with AM_SEEKING_ReturnTime; E_NOTIMPL is skipped, another failure ends the seek */
    DWORD cfl = (cf & ~(DWORD)AM_SEEKING_PositioningBitsMask) | (cpos ? (DWORD)(AM_SEEKING_AbsolutePositioning | AM_SEEKING_ReturnTime) : 0);
    DWORD sfl = (sf & ~(DWORD)AM_SEEKING_PositioningBitsMask) | (spos ? (DWORD)AM_SEEKING_AbsolutePositioning : 0);
    LONGLONG rc = newcur, rs = newstop, got = newcur;
    HRESULT ret = E_NOTIMPL;
    for (auto *x : *s.v) {
        LONGLONG c = rc, st = rs;
        HRESULT hr;
        { tt::AppCall ac; hr = x->SetPositions(&c, cfl, &st, sfl); }
        if (hr == E_NOTIMPL) continue;
        if (hr < 0) { ret = hr; break; }
        ret = S_OK;
        got = c;
        if (cf & AM_SEEKING_ReturnTime) rc = c;
        if (sf & AM_SEEKING_ReturnTime) rs = st;
    }
    bool need_reset_completion = false;
    if (cpos && ret >= 0) {   /* the position is where the renderers say they went */
        tt::CallLock l(&g->lock_);
        g->seg_start_ = got;
        g->pause_stream_ = 0;
        if (g->state_ == State_Stopped) g->resume_pos_ = got;
        else need_reset_completion = true;
    }
    if (need_reset_completion) g->reset_completion();
    if (cpos && was_running && !g->stopped()) g->run();
    if (ret >= 0) {
        if (cur && (cf & AM_SEEKING_ReturnTime) && !tt_poke_copy(cur, &rc, sizeof(rc))) return E_POINTER;
        if (stop && (sf & AM_SEEKING_ReturnTime) && !tt_poke_copy(stop, &rs, sizeof(rs))) return E_POINTER;
    }
    return ret;
}
HRESULT Seeking::GetPositions(LONGLONG *cur, LONGLONG *stop)
{
    if ((cur && !tt_mem_writable(cur, sizeof(*cur))) || (stop && !tt_mem_writable(stop, sizeof(*stop))))
        return E_POINTER;
    HRESULT hr = S_OK;   /* (NULL, NULL): S_OK (Windows) */
    if (cur) hr = GetCurrentPosition(cur);
    if (stop && hr >= 0) hr = GetStopPosition(stop);
    return hr;
}
HRESULT Seeking::GetAvailable(LONGLONG *early, LONGLONG *late)
{
    if ((early && !tt_mem_writable(early, sizeof(*early))) || (late && !tt_mem_writable(late, sizeof(*late)))) return E_POINTER;
    tt::CallRefs refs;
    tt::BoxVec<IMediaSeeking_ *> s;
    g->seekers(s, refs);
    if (!s.v || s.v->empty()) return E_NOTIMPL;
    HRESULT ret = E_NOTIMPL;
    LONGLONG e = 0, lt = 0;
    bool have = false;
    for (auto *x : *s.v) {
        LONGLONG xe = 0, xl = 0;
        HRESULT hr;
        { tt::AppCall ac; hr = x->GetAvailable(early ? &xe : nullptr, late ? &xl : nullptr); }
        if (hr >= 0) {
            if (!have) { e = xe; lt = xl; have = true; }
            else { if (xe > e) e = xe; if (xl < lt) lt = xl; }
            ret = S_OK;
        }
    }
    if (ret >= 0) {
        if (early && !tt_poke_copy(early, &e, sizeof(e))) return E_POINTER;
        if (late && !tt_poke_copy(late, &lt, sizeof(lt))) return E_POINTER;
    }
    return ret;
}
HRESULT Seeking::GetPreroll(LONGLONG *p)
{
    if (!p || !tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    tt::CallRefs refs;
    tt::BoxVec<IMediaSeeking_ *> s;
    g->seekers(s, refs);
    if (!s.v || s.v->empty()) return E_NOTIMPL;
    HRESULT ret = E_NOTIMPL;
    LONGLONG best = 0;
    for (auto *x : *s.v) {
        LONGLONG v = 0;
        HRESULT hr;
        { tt::AppCall ac; hr = x->GetPreroll(&v); }
        if (hr >= 0) { if (ret < 0 || v > best) best = v; ret = S_OK; }
    }
    if (ret >= 0 && !tt_poke_copy(p, &best, sizeof(best))) return E_POINTER;
    return ret;
}
HRESULT Seeking::SetRate(double rate)
{
    if (rate == 0.0) return E_INVALIDARG;
    tt::CallRefs refs;
    tt::BoxVec<IMediaSeeking_ *> s, s2;
    g->seekers(s, refs);
    if (!s.v || s.v->empty()) {
        tt::CallLock l(&g->lock_);
        return rate == g->rate_ ? S_OK : E_NOTIMPL;
    }
    Graph::Pin pin(g);
    Graph::Changing here(g);
    FILTER_STATE was = State_Stopped;
    bool was_running = false;
    {
        tt::CallLock l(&g->lock_);
        was = g->state_;
        was_running = g->running_now();
    }
    LONGLONG pos = 0;
    GetCurrentPosition(&pos);
    if (was_running) g->pause();
    HRESULT ret = S_OK;
    for (auto *x : *s.v) {
        HRESULT hr;
        { tt::AppCall ac; hr = x->SetRate(rate); }
        if (hr < 0) ret = hr;
    }
    if (ret >= 0) {
        {
            tt::CallLock l(&g->lock_);
            g->rate_ = rate;
        }
        if (was != State_Stopped) {
            g->seekers(s2, refs);
            if (s2.v) {
                for (auto *x : *s2.v) {
                    LONGLONG p = pos, st = 0;
                    { tt::AppCall ac; x->SetPositions(&p, AM_SEEKING_AbsolutePositioning, &st, 0); }
                }
            }
            tt::CallLock l(&g->lock_);
            g->seg_start_ = pos;
            g->pause_stream_ = 0;
        }
    }
    if (was_running && !g->stopped()) g->run();
    return ret;
}
TT_NOSP HRESULT Seeking::GetRate(double *rate)
{
    if (!rate) return null_arg_fault(1);
    if (!tt_mem_writable(rate, sizeof(*rate))) return E_POINTER;
    double r = g->copied(g->rate_);
    return tt_poke_copy(rate, &r, sizeof(r)) ? S_OK : E_POINTER;
}

/* ---- IMediaPosition ---- */
HRESULT Position::get_Duration(REFTIME *t)
{
    if (!t) return null_arg_fault(1);
    if (!tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    LONGLONG d = 0;
    HRESULT hr = g->ms_.GetDuration(&d);
    double val = d / 1e7;
    if (!tt_poke_copy(t, &val, sizeof(val))) return E_POINTER;
    return hr;
}
static bool reftime_to_100ns(REFTIME t, LONGLONG *out)
{
    if (!isfinite(t) || t < 0.0 || t > 922337203685.0) return false;
    *out = (LONGLONG)(t * 1e7);
    return true;
}
TT_NOSP HRESULT Position::put_CurrentPosition(REFTIME t)
{
    LONGLONG p = 0;
    if (!reftime_to_100ns(t, &p)) return E_INVALIDARG;
    return g->ms_.SetPositions(&p, AM_SEEKING_AbsolutePositioning, nullptr, AM_SEEKING_NoPositioning);
}
TT_NOSP HRESULT Position::get_CurrentPosition(REFTIME *t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    LONGLONG p = 0;
    HRESULT hr = g->ms_.GetCurrentPosition(&p);
    if (hr >= 0) {
        double val = p / 1e7;
        if (!tt_poke_copy(t, &val, sizeof(val))) return E_POINTER;
    }
    return hr;
}
TT_NOSP HRESULT Position::get_StopTime(REFTIME *t)
{
    if (!t || !tt_mem_writable(t, sizeof(*t))) return E_POINTER;
    LONGLONG p = 0;
    HRESULT hr = g->ms_.GetStopPosition(&p);
    if (hr >= 0) {
        double val = p / 1e7;
        if (!tt_poke_copy(t, &val, sizeof(val))) return E_POINTER;
    }
    return hr;
}
TT_NOSP HRESULT Position::put_StopTime(REFTIME t)
{
    LONGLONG p = 0;
    if (!reftime_to_100ns(t, &p)) return E_INVALIDARG;
    return g->ms_.SetPositions(nullptr, AM_SEEKING_NoPositioning, &p, AM_SEEKING_AbsolutePositioning);
}
HRESULT Position::put_Rate(double r) { return g->ms_.SetRate(r); }
HRESULT Position::get_Rate(double *r) { return g->ms_.GetRate(r); }
TT_NOSP HRESULT Position::CanSeekForward(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    DWORD c = AM_SEEKING_CanSeekForwards;
    LONG res = g->ms_.CheckCapabilities(&c) == S_OK ? -1 : 0;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), static_cast<uint32_t>(res)) ? S_OK : E_POINTER;
}
TT_NOSP HRESULT Position::CanSeekBackward(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    DWORD c = AM_SEEKING_CanSeekBackwards;
    LONG res = g->ms_.CheckCapabilities(&c) == S_OK ? -1 : 0;
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), static_cast<uint32_t>(res)) ? S_OK : E_POINTER;
}

WINAPI bool VideoWindow::in_fs() const
{
    tt::CallLock l(&g->lock_);
    return g->fs_.active;
}
HRESULT VideoWindow::put_MessageDrain(OAHWND v)
{
    if (in_fs()) return (HRESULT)0x8004023B;
    tt::CallRefs refs;
    IVideoWindow_ *i = find_iface<IVideoWindow_>(g, IID_IVideoWindow);
    if (!i) return E_NOINTERFACE;
    refs.hold(i, release_com_safe_undo);
    HRESULT hr;
    { tt::AppCall app; hr = i->put_MessageDrain(v); }
    refs.undo(i);
    if (hr >= 0) { tt::CallLock l(&g->lock_); g->fs_.last_drain = v; }
    return hr;
}
[[gnu::noinline]] static HRESULT get_fullscreen_mode_slow(const VideoWindow *self, LONG *v)
{
    tt::CallRefs refs;
    IVideoWindow_ *vw = find_iface<IVideoWindow_>(self->g, IID_IVideoWindow);
    if (!vw) return E_NOINTERFACE;
    refs.hold(vw, release_com_safe_undo);
    refs.undo(vw);
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(v), static_cast<uint32_t>(self->in_fs() ? -1 : 0))) return E_POINTER;
    return S_OK;
}
HRESULT VideoWindow::get_FullScreenMode(LONG *v)
{
    if (!v || !tt_mem_writable(v, sizeof(*v))) return E_POINTER;
    return get_fullscreen_mode_slow(this, v);
}
HRESULT VideoWindow::put_FullScreenMode(LONG v)
{
    if (v != 0 && v != -1) return E_INVALIDARG;
    tt::CallRefs refs;
    IVideoWindow_ *vw = find_iface<IVideoWindow_>(g, IID_IVideoWindow);
    if (!vw) return E_NOINTERFACE;
    refs.hold(vw, release_com_safe_undo);
    bool want = (v != 0);
    bool already = false;
    {
        tt::CallLock l(&g->lock_);
        already = (g->fs_.active == want);
    }
    if (already) return S_FALSE;
    IBasicVideo_ *bv = nullptr;
    {
        HRESULT qhr = q_qi(vw, IID_IBasicVideo, (void **)&bv);
        if (qhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (qhr >= 0 && bv) refs.hold(bv, release_com_safe_undo);
        else bv = nullptr;
    }
    IOverlayQ_ *ov = nullptr;
    {
        HRESULT qhr = q_qi(vw, IID_IOverlayQ_, (void **)&ov);
        if (qhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (qhr >= 0 && ov) refs.hold(ov, release_com_safe_undo);
        else ov = nullptr;
    }
    if (!ov) {
        IBaseFilter_ *rf = nullptr;
        HRESULT rf_hr = q_qi(vw, IID_IBaseFilter, (void **)&rf);
        if (rf_hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (rf_hr >= 0 && rf) {
            refs.hold(rf, release_com_safe_undo);
            tt::BoxVec<IPin_ *> ins;
            if (ins.v) {
                filter_pins(rf, PINDIR_INPUT, *ins.v, refs);
                for (auto *ip : *ins.v) {
                    IOverlayQ_ *cand = nullptr;
                    HRESULT chr = q_qi(ip, IID_IOverlayQ_, (void **)&cand);
                    if (chr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
                    if (chr >= 0 && cand) {
                        ov = cand;
                        refs.hold(ov, release_com_safe_undo);
                        break;
                    }
                }
                for (auto *ip : *ins.v) refs.undo(ip);
            }
            refs.undo(rf);
        }
    }
    auto get_monitor_rect = [](HWND hwnd, LONG &mx, LONG &my, LONG &mw, LONG &mh) {
        typedef HANDLE (WINAPI *mfw_t)(HWND, DWORD);
        struct MIW { DWORD cbSize; RECT rcMonitor; RECT rcWork; DWORD dwFlags; };
        typedef BOOL (WINAPI *gmi_t)(HANDLE, MIW *);
        auto fn_mfw = (mfw_t)TT_BUILTIN_CACHED("user32", "MonitorFromWindow");
        auto fn_gmi = (gmi_t)TT_BUILTIN_CACHED("user32", "GetMonitorInfoW");
        tt::GuestScratch<MIW> mi;
        if (mi.get()) {
            memset(mi.get(), 0, sizeof(MIW));
            mi.get()->cbSize = sizeof(MIW);
            if (fn_mfw && fn_gmi && fn_gmi(fn_mfw(hwnd, 2 /* MONITOR_DEFAULTTONEAREST */), mi.get())) {
                mx = mi.get()->rcMonitor.left; my = mi.get()->rcMonitor.top;
                mw = mi.get()->rcMonitor.right - mi.get()->rcMonitor.left; mh = mi.get()->rcMonitor.bottom - mi.get()->rcMonitor.top;
                return;
            }
        }
        mx = 0; my = 0;
        mw = w32.GetSystemMetrics ? w32.GetSystemMetrics(0) : 1024;
        mh = w32.GetSystemMetrics ? w32.GetSystemMetrics(1) : 768;
    };
    HRESULT out_hr = S_OK;
    if (want) {
        LONG tmp = 0;
        if (vw->get_FullScreenMode(&tmp) == S_OK) {
            out_hr = vw->put_FullScreenMode(-1);
            if (out_hr >= 0) {
                tt::CallLock l(&g->lock_);
                g->fs_.active = true;
                g->fs_.delegated = true;
                return out_hr;
            }
            if (out_hr != E_NOTIMPL) return out_hr;
        }
        Graph::FullscreenState fs{};
        LONG as = 0;
        out_hr = vw->get_AutoShow(&as);
        if (out_hr < 0) return out_hr;
        vw->put_AutoShow(0);
        LONG vid_w = 0, vid_h = 0;
        if (bv) bv->GetVideoSize(&vid_w, &vid_h);
        HWND hwnd = nullptr;
        if (ov) ov->GetWindowHandle(&hwnd);
        LONG max_w = 0, max_h = 0;
        vw->GetMaxIdealImageSize(&max_w, &max_h);
        vw->put_AutoShow(-1);
        vw->put_Visible(0);
        vw->IsCursorHidden(&fs.cursor_hidden);
        vw->HideCursor(-1);
        LONG mx = 0, my = 0, mw = 1024, mh = 768;
        get_monitor_rect(hwnd, mx, my, mw, mh);
        if (bv) {
            bv->GetSourcePosition(&fs.sl, &fs.st, &fs.sw, &fs.sh);
            bv->GetDestinationPosition(&fs.dl, &fs.dt, &fs.dw, &fs.dh);
            fs.def_src = bv->IsUsingDefaultSource();
            fs.def_dst = bv->IsUsingDefaultDestination();
            bv->SetDefaultSourcePosition();
            LONG dw = mw, dh = mh;
            if (vid_w > 0 && vid_h > 0) {
                if ((int64_t)vid_w * mh > (int64_t)mw * vid_h) {
                    dw = mw;
                    dh = (LONG)((int64_t)mw * vid_h / vid_w);
                } else {
                    dh = mh;
                    dw = (LONG)((int64_t)mh * vid_w / vid_h);
                }
            }
            bv->SetDestinationPosition((mw - dw) / 2, (mh - dh) / 2, dw, dh);
        }
        vw->GetRestorePosition(&fs.rl, &fs.rt, &fs.rw, &fs.rh);
        out_hr = vw->get_WindowStyle(&fs.style);
        if (out_hr < 0) return out_hr;
        vw->put_WindowStyle((LONG)0x80000000u /* WS_POPUP */);
        vw->get_Owner(&fs.owner);
        vw->put_Owner(0);
        if (ov) ov->GetWindowHandle(&hwnd);
        get_monitor_rect(hwnd, mx, my, mw, mh);
        vw->SetWindowPosition(mx, my, mw, mh);
        OAHWND saved_last_drain = 0;
        { tt::CallLock l(&g->lock_); saved_last_drain = g->fs_.last_drain; }
        vw->get_MessageDrain(&fs.drain);
        vw->put_MessageDrain(saved_last_drain ? saved_last_drain : (fs.drain ? fs.drain : fs.owner));
        vw->put_Visible(-1);
        vw->SetWindowForeground(-1);
        vw->get_WindowStyleEx(&fs.style_ex);
        vw->put_WindowStyleEx(0x00000008 /* WS_EX_TOPMOST */);
        fs.last_drain = saved_last_drain;
        fs.active = true;
        fs.delegated = false;
        { tt::CallLock l(&g->lock_); g->fs_ = fs; }
    } else {
        Graph::FullscreenState fs{};
        { tt::CallLock l(&g->lock_); fs = g->fs_; g->fs_.active = false; g->fs_.delegated = false; }
        if (fs.delegated) {
            out_hr = vw->put_FullScreenMode(0);
        } else {
            vw->SetWindowPosition(0, 0, 0, 0);
            vw->put_WindowStyleEx(fs.style_ex);
            vw->put_Visible(0);
            vw->put_WindowStyle(fs.style);
            vw->put_MessageDrain(fs.drain);
            vw->HideCursor(fs.cursor_hidden);
            if (bv) {
                bv->SetSourcePosition(fs.sl, fs.st, fs.sw, fs.sh);
                bv->SetDestinationPosition(fs.dl, fs.dt, fs.dw, fs.dh);
                if (fs.def_src == S_OK) bv->SetDefaultSourcePosition();
                if (fs.def_dst == S_OK) bv->SetDefaultDestinationPosition();
            }
            vw->put_Owner(fs.owner);
            vw->SetWindowPosition(fs.rl, fs.rt, fs.rw, fs.rh);
            vw->put_WindowState(1 /* SW_NORMAL */);
        }
    }
    return out_hr;
}

} // namespace

HRESULT GraphObjectWithSite::SetSite(tt::IUnknown *pUnkSite)
{
    tt::CallRefs refs;
    g->AddRef();
    refs.hold(g);
    ComBoxQ *nb = nullptr;
    if (pUnkSite) {
        if (!tt::com_addref_safe(pUnkSite)) return E_POINTER;
        nb = new (std::nothrow) ComBoxQ(pUnkSite);
        if (!nb) { tt::com_release_safe(pUnkSite); return E_OUTOFMEMORY; }
        refs.hold(nb, unpin_com_box_q_undo);
    }
    ComBoxQ *old = nullptr;
    {
        tt::CallLock l(&g->lock_);
        old = g->site_;
        g->site_ = nb;
        if (nb) refs.give(nb);
    }
    if (old) old->unpin();
    return S_OK;
}
TT_NOSP HRESULT GraphObjectWithSite::GetSite(const GUID &riid, void **ppvSite)
{
    if (!ppvSite) return E_POINTER;
    if (!tt_poke_zero(ppvSite, sizeof(*ppvSite))) return E_POINTER;
    GUID g_iid{};
    if (!tt_probe_read_guid(tt_refiid_ptr(riid), &g_iid)) return E_POINTER;
    ComBoxQ *s = nullptr;
    {
        tt::CallLock l(&g->lock_);
        s = g->site_;
        if (s) s->pin();
    }
    if (!s) return E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(s, unpin_com_box_q_undo);
    void *res = nullptr;
    HRESULT hr = q_qi(s->p, g_iid, &res);
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(ppvSite, res);
}
HRESULT GraphVersionImpl::QueryVersion(LONG *pVersion)
{
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pVersion),
                               static_cast<uint32_t>(__atomic_load_n(&g->version_, __ATOMIC_ACQUIRE))) ? S_OK : E_POINTER;
}
HRESULT GraphVideoFrameStep::Step(DWORD dwFrames, tt::IUnknown *pStepObject)
{
    (void)pStepObject;
    return dwFrames == 0 ? E_INVALIDARG : S_OK;
}
HRESULT GraphVideoFrameStep::CanStep(LONG bMultiple, tt::IUnknown *pStepObject)
{
    (void)bMultiple; (void)pStepObject;
    return S_OK;
}
HRESULT GraphVideoFrameStep::CancelStep() { return S_OK; }

namespace {

class FilterInfoImpl final : public tt::Com<FilterInfoImpl, IFilterInfo_q> {
    LONG own_refs_ = 1;
    IBaseFilter_ *f_;
public:
    explicit FilterInfoImpl(IBaseFilter_ *f) : f_(tt::com_addref_safe(f) ? f : nullptr) {}
    ~FilterInfoImpl() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<FilterInfoImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (auto *f = self->f_) {
            self->f_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::UnwindUndo retry(self, destroy, false, true);
            tt::com_release_safe(f);
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(FilterInfoImpl *self) { destroy(self); }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IFilterInfo_q, &IID_IDispatch_ }); }
    DS_GRAPH_DISPATCH(IID_IFilterInfo_q, IFilterInfo_q, kFilterInfoTable)
    HRESULT WINAPI FindPin(BSTR id, IDispatch **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!id) return E_POINTER;
        if (!f_) return E_FAIL;
        IPin_ *p = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall ac; hr = f_->FindPin(id, &p); }
        if (hr < 0 || !p) return hr < 0 ? hr : VFW_E_NOT_FOUND;
        tt::com_release_safe(p);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI get_Name(BSTR *out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!f_) return E_FAIL;
        FILTER_INFO fi{};
        HRESULT hr = E_FAIL;
        { tt::AppCall ac; hr = f_->QueryFilterInfo(&fi); }
        if (hr < 0) return hr;
        tt::com_release_safe(fi.pGraph);
        fi.achName[127] = 0;
        BSTR b = tt_SysAllocString(fi.achName);
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_VendorInfo(BSTR *out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!f_) return E_FAIL;
        WCHAR *v = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall ac; hr = f_->QueryVendorInfo(&v); }
        if (hr < 0) return hr;
        BSTR b = nullptr;
        if (v) {
            size_t len = 0;
            bool ok = tt_safe_cwcsnlen(v, 65536, &len);
            if (ok) b = tt_alloc_bstr(v, len);
            tt_CoTaskMemFree(v);
            if (!ok) return E_POINTER;
        } else {
            b = tt_SysAllocString(DSW(""));
        }
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP get_Filter(tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        IBaseFilter_ *f = f_;
        if (!f) return E_FAIL;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        if (!tt::com_addref_safe(f)) return E_FAIL;
        return tt::com_publish_guest_owned(out, static_cast<tt::IUnknown *>(f));
    }
    HRESULT WINAPI get_Pins(IDispatch **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return E_NOINTERFACE;
    }
    HRESULT WINAPI TT_NOSP get_IsFileSource(LONG *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        IFileSourceFilter_ *fs = nullptr;
        HRESULT hr = f_ ? q_qi(f_, IID_IFileSourceFilter, (void **)&fs) : E_NOINTERFACE;
        if (hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        bool is_src = (hr >= 0 && fs != nullptr);
        if (is_src) tt::com_release_safe(fs);
        LONG val = is_src ? -1 : 0;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out), static_cast<uint32_t>(val)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Filename(BSTR *out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!f_) return E_NOINTERFACE;
        IFileSourceFilter_ *fs = nullptr;
        HRESULT hr = q_qi(f_, IID_IFileSourceFilter, (void **)&fs);
        if (hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (hr < 0 || !fs || !tt_probe_com_iface(fs, 5, true)) { if (hr >= 0 && fs) tt::com_release_safe(fs); return E_NOINTERFACE; }
        tt::CallRefs refs;
        refs.hold(fs, release_com_safe_undo);
        WCHAR *fn = nullptr;
        { tt::AppCall ac; hr = fs->GetCurFile(&fn, nullptr); }
        refs.undo(fs);
        if (hr < 0) return hr;
        BSTR b = nullptr;
        if (fn) {
            size_t len = 0;
            bool ok = tt_safe_cwcsnlen(fn, 65536, &len);
            if (ok) b = tt_alloc_bstr(fn, len);
            tt_CoTaskMemFree(fn);
            if (!ok) return E_POINTER;
        } else {
            b = tt_SysAllocString(DSW(""));
        }
        if (!b) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI put_Filename(BSTR file) override
    {
        if (!file) return E_POINTER;
        if (!f_) return E_NOINTERFACE;
        IFileSourceFilter_ *fs = nullptr;
        HRESULT hr = q_qi(f_, IID_IFileSourceFilter, (void **)&fs);
        if (hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (hr < 0 || !fs || !tt_probe_com_iface(fs, 5, true)) { if (hr >= 0 && fs) tt::com_release_safe(fs); return E_NOINTERFACE; }
        tt::CallRefs refs;
        refs.hold(fs, release_com_safe_undo);
        { tt::AppCall ac; hr = fs->Load(file, nullptr); }
        return hr;
    }
};

class AMCollectionImpl final : public tt::Com<AMCollectionImpl, IAMCollection_q> {
    LONG own_refs_ = 1;
    std::vector<tt::IUnknown *> items_;
public:
    explicit AMCollectionImpl(std::vector<tt::IUnknown *> items) : items_(std::move(items)) {}
    ~AMCollectionImpl() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AMCollectionImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->items_.empty()) {
                tt::IUnknown *u = self->items_.back();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (u) tt::com_release_safe(u);
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IAMCollection_q, &IID_IDispatch_ }); }
    DS_GRAPH_DISPATCH(IID_IAMCollection_q, IAMCollection_q, kAMCollectionTable)
    HRESULT WINAPI get_Count(LONG *c) override
    {
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), static_cast<uint32_t>(items_.size())) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP Item(LONG idx, tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (idx < 0 || (size_t)idx >= items_.size()) return E_INVALIDARG;
        tt::IUnknown *item = items_[(size_t)idx];
        if (!item) return tt::com_clear(out) ? S_OK : E_POINTER;
        tt::CallRefs self;
        AddRef();
        self.hold(this);
        if (!tt::com_addref_safe(item)) return E_FAIL;
        return tt::com_publish_guest_owned(out, item);
    }
    HRESULT WINAPI get__NewEnum(tt::IUnknown **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return E_NOINTERFACE;
    }
};

class CacheEnumFilters final : public tt::Com<CacheEnumFilters, IEnumFilters_> {
    LONG own_refs_ = 1;
    std::vector<FilterBox *> f_;
    size_t pos_;
public:
    CacheEnumFilters(std::vector<FilterBox *> boxes, size_t pos) : f_(std::move(boxes)), pos_(pos) {}
    ~CacheEnumFilters() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CacheEnumFilters *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->f_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->f_.empty()) {
                FilterBox *b = self->f_.back();
                self->f_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->unpin();
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumFilters }); }
    HRESULT WINAPI TT_NOSP Next(ULONG n, IBaseFilter_ **out, ULONG *got) override
    {
        if ((got && !tt_mem_writable(got, sizeof(*got))) || !out || (n > 1 && !got) ||
            !tt_probe_write_array(out, n, sizeof(*out))) return E_POINTER;
        if (got && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(got), 0u)) return E_POINTER;
        return enum_filters_next_impl(this, f_, pos_, n, out, got);
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        if (pos_ + n > f_.size() || pos_ + n < pos_) { pos_ = f_.size(); return S_FALSE; }
        pos_ += n;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumFilters_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        std::vector<FilterBox *> copy;
        if (!tt::try_vec_grow(copy, f_.size())) return E_OUTOFMEMORY;
        for (auto *b : f_) { if (b) b->pin(); copy.push_back(b); }
        auto *e = new (std::nothrow) CacheEnumFilters(std::move(copy), pos_);
        if (!e) { for (auto *b : copy) if (b) b->unpin(); return E_OUTOFMEMORY; }
        return tt::com_publish_owned(out, static_cast<IEnumFilters_ *>(e), e);
    }
};

} // namespace

HRESULT MediaControl::AddSourceFilter(BSTR file, IDispatch **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (!file) return E_POINTER;
    IBaseFilter_ *flt = nullptr;
    HRESULT hr = g->AddSourceFilter(file, file, &flt);
    if (hr < 0 || !flt) return hr < 0 ? hr : E_FAIL;
    auto *fi = new (std::nothrow) FilterInfoImpl(flt);
    flt->Release();
    return tt::com_publish_owned(out, static_cast<IDispatch *>(fi), fi);
}
HRESULT MediaControl::get_FilterCollection(IDispatch **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    std::vector<FilterBox *> boxes;
    LONG ver = 0;
    g->snapshot_filter_boxes(boxes, &ver);
    std::vector<tt::IUnknown *> items;
    items.reserve(boxes.size());
    for (auto *b : boxes) {
        if (b && b->f) {
            if (auto *fi = new (std::nothrow) FilterInfoImpl(b->f))
                items.push_back(static_cast<IFilterInfo_q *>(fi));
        }
        if (b) b->unpin();
    }
    auto *col = new (std::nothrow) AMCollectionImpl(std::move(items));
    if (!col) {
        for (auto *u : items) tt::com_release_safe(u);
        return E_OUTOFMEMORY;
    }
    return tt::com_publish_owned(out, static_cast<IDispatch *>(col), col);
}
HRESULT MediaControl::get_RegFilterCollection(IDispatch **out)
{
    if (!out) return E_POINTER;
    if (!tt::com_clear(out)) return E_POINTER;
    auto *col = new (std::nothrow) AMCollectionImpl({});
    return tt::com_publish_owned(out, static_cast<IDispatch *>(col), col);
}

HRESULT GraphConfigImpl::Reconnect(IPin_ *pOut, IPin_ *pIn, const AM_MEDIA_TYPE *pmt, IBaseFilter_ *pUsing, HANDLE hAbort, DWORD flags)
{
    if (!pOut && !pIn) return E_INVALIDARG;
    if (pOut && !tt_probe_com_slots(pOut, { 5, 6 })) return E_POINTER;
    if (pIn && !tt_probe_com_slots(pIn, { 5, 6 })) return E_POINTER;
    if (pUsing && !tt_probe_com_iface(pUsing)) return E_POINTER;
    if (pmt && !tt_mem_readable(pmt, sizeof(*pmt))) return E_POINTER;
    if (hAbort && w32.WaitForSingleObject && w32.WaitForSingleObject(hAbort, 0) == 0) return E_ABORT;
    tt::CallRefs refs;
    g->AddRef();
    refs.hold(g);
    IPin_ *out = nullptr, *in = nullptr;
    if (pOut) {
        if (!tt::com_addref_safe(pOut)) return E_POINTER;
        out = pOut;
        refs.hold(out, release_com_safe_undo);
    } else {
        HRESULT chr = VFW_E_NOT_CONNECTED;
        { tt::AppCall ac; chr = pIn->ConnectedTo(&out); }
        if (chr < 0 || !out) return VFW_E_NOT_CONNECTED;
        refs.hold(out, release_com_safe_undo);
        if (!tt_probe_com_slots(out, { 5, 6 })) return VFW_E_NOT_CONNECTED;
    }
    if (pIn) {
        if (!tt::com_addref_safe(pIn)) return E_POINTER;
        in = pIn;
        refs.hold(in, release_com_safe_undo);
    } else {
        HRESULT chr = VFW_E_NOT_CONNECTED;
        { tt::AppCall ac; chr = out->ConnectedTo(&in); }
        if (chr < 0 || !in) return VFW_E_NOT_CONNECTED;
        refs.hold(in, release_com_safe_undo);
        if (!tt_probe_com_slots(in, { 5, 6 })) return VFW_E_NOT_CONNECTED;
    }
    auto disc_pin = [&](IPin_ *p) {
        IPin_ *peer = nullptr;
        HRESULT chr = E_FAIL;
        { tt::AppCall ac; chr = p->ConnectedTo(&peer); }
        if (chr >= 0 && peer) {
            refs.hold(peer, release_com_safe_undo);
            if (tt_probe_com_slots(peer, { 5 })) { tt::AppCall ac; peer->Disconnect(); }
            refs.undo(peer);
        }
        { tt::AppCall ac; p->Disconnect(); }
    };
    disc_pin(out);
    disc_pin(in);
    HRESULT hr = VFW_E_CANNOT_CONNECT;
    bool direct = (flags & 1u /* AM_GRAPH_CONFIG_RECONNECT_DIRECTCONNECT */) != 0;
    if (pUsing) {
        RemoveFilterFromCache(pUsing);
        if (!g->has_filter_locked(pUsing)) {
            hr = g->AddFilter(pUsing, nullptr);
            if (hr < 0) return hr;
        }
        tt::BoxVec<IPin_ *> ins, outs;
        if (!ins.v || !outs.v) return E_OUTOFMEMORY;
        filter_pins(pUsing, PINDIR_INPUT, *ins.v, refs);
        filter_pins(pUsing, PINDIR_OUTPUT, *outs.v, refs);
        hr = VFW_E_CANNOT_CONNECT;
        for (auto *ip : *ins.v) {
            if (is_connected(ip)) continue;
            HRESULT h1 = (direct || pmt) ? g->ConnectDirect(out, ip, pmt) : g->Connect(out, ip);
            if (h1 < 0) continue;
            bool ok2 = false;
            for (auto *op : *outs.v) {
                if (is_connected(op)) continue;
                HRESULT h2 = direct ? g->ConnectDirect(op, in, nullptr) : g->Connect(op, in);
                if (h2 >= 0) { hr = h2; ok2 = true; break; }
            }
            if (ok2) break;
            disc_pin(out);
        }
    } else if (direct || pmt) {
        hr = g->ConnectDirect(out, in, pmt);
    } else {
        hr = g->Connect(out, in);
    }
    return hr;
}
HRESULT GraphConfigImpl::Reconfigure(void *pCb, void *pvCtx, DWORD flags, HANDLE hAbort)
{
    if (!pCb || !tt_probe_com_slots(pCb, { 3 })) return E_POINTER;
    if (hAbort && w32.WaitForSingleObject && w32.WaitForSingleObject(hAbort, 0) == 0) return E_ABORT;
    auto *cb = static_cast<IGraphConfigCallback_ *>(pCb);
    HRESULT hr = E_FAIL;
    { tt::AppCall ac; hr = cb->Reconfigure(pvCtx, flags); }
    return hr;
}
HRESULT GraphConfigImpl::AddFilterToCache(IBaseFilter_ *pFilter)
{
    if (!pFilter || !tt_probe_com_iface(pFilter)) return E_POINTER;
    tt::CallRefs grefs;
    g->AddRef();
    grefs.hold(g);
    bool any_conn = false;
    {
        tt::CallRefs refs;
        tt::BoxVec<IPin_ *> pins;
        if (!pins.v) return E_OUTOFMEMORY;
        filter_pins(pFilter, -1, *pins.v, refs);
        for (auto *p : *pins.v) if (is_connected(p)) { any_conn = true; break; }
    }
    if (any_conn) return VFW_E_ALREADY_CONNECTED;
    if (g->has_filter_locked(pFilter)) {
        HRESULT hr = g->RemoveFilter(pFilter);
        if (hr < 0) return hr;
    }
    if (!tt::com_addref_safe(pFilter)) return E_POINTER;
    auto *box = new (std::nothrow) FilterBox(pFilter);
    if (!box) { tt::com_release_safe(pFilter); return E_OUTOFMEMORY; }
    grefs.hold(box, unpin_filter_box_undo);
    bool dup = false, oom = false;
    {
        tt::CallLock l(&g->lock_);
        for (auto *b : g->cached_filters_) {
            if (b && b->f == pFilter) { dup = true; break; }
        }
        if (!dup) {
            if (!tt::try_vec_grow(g->cached_filters_, g->cached_filters_.size() + 1)) oom = true;
            else { g->cached_filters_.push_back(box); grefs.give(box); }
        }
    }
    return oom ? E_OUTOFMEMORY : S_OK;
}
[[gnu::noinline]] static HRESULT enum_cache_filter_body(Graph *g, void **ppEnum)
{
    if (!tt::com_clear(ppEnum)) return E_POINTER;
    std::vector<FilterBox *> snap;
    bool oom = false;
    {
        tt::CallLock l(&g->lock_);
        if (!tt::try_vec_grow(snap, g->cached_filters_.size())) oom = true;
        else {
            for (auto *b : g->cached_filters_) {
                if (b) { b->pin(); snap.push_back(b); }
            }
        }
    }
    if (oom) return E_OUTOFMEMORY;
    auto *e = new (std::nothrow) CacheEnumFilters(std::move(snap), 0);
    if (!e) { for (auto *b : snap) if (b) b->unpin(); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(ppEnum, static_cast<IEnumFilters_ *>(e), e);
}
HRESULT GraphConfigImpl::EnumCacheFilter(void **ppEnum)
{
    if (!ppEnum) return E_POINTER;
    return enum_cache_filter_body(g, ppEnum);
}
HRESULT GraphConfigImpl::RemoveFilterFromCache(IBaseFilter_ *pFilter)
{
    if (!pFilter || !tt_probe_com_iface(pFilter)) return E_POINTER;
    FilterBox *drop = nullptr;
    {
        tt::CallLock l(&g->lock_);
        for (size_t i = 0; i < g->cached_filters_.size(); ++i) {
            if (g->cached_filters_[i] && g->cached_filters_[i]->f == pFilter) {
                drop = g->cached_filters_[i];
                g->cached_filters_.erase(g->cached_filters_.begin() + (ptrdiff_t)i);
                break;
            }
        }
    }
    if (!drop) return S_FALSE;
    drop->unpin();
    return S_OK;
}
HRESULT GraphConfigImpl::GetStartTime(REFERENCE_TIME *prtStart)
{
    if (!prtStart || !tt_mem_writable(prtStart, sizeof(*prtStart))) return E_POINTER;
    REFERENCE_TIME start = 0;
    {
        tt::UnwindLock l(g->lock_);
        if (g->state_ != State_Running) return VFW_E_WRONG_STATE;
        start = g->start_;
    }
    return tt_poke_copy(prtStart, &start, sizeof(start)) ? S_OK : E_POINTER;
}
HRESULT GraphConfigImpl::PushThroughData(IPin_ *pOut, void *pConn, HANDLE hAbort)
{
    if (!pOut || !tt_probe_com_slots(pOut, { 6, 9 })) return E_POINTER;
    if (pConn && !tt_probe_com_iface(pConn)) return E_POINTER;
    if (hAbort && w32.WaitForSingleObject && w32.WaitForSingleObject(hAbort, 0) == 0) return E_ABORT;
    PIN_DIRECTION dir = PINDIR_INPUT;
    HRESULT hr = E_FAIL;
    { tt::AppCall ac; hr = pOut->QueryDirection(&dir); }
    if (hr < 0 || dir != PINDIR_OUTPUT) return VFW_E_INVALID_DIRECTION;
    tt::CallRefs refs;
    IPin_ *peer = nullptr;
    { tt::AppCall ac; hr = pOut->ConnectedTo(&peer); }
    if (hr < 0 || !peer) return VFW_E_NOT_CONNECTED;
    refs.hold(peer, release_com_safe_undo);
    if (!tt_probe_com_slots(peer, { 14 })) return VFW_E_NOT_CONNECTED;
    IPinConnection_q *pc = nullptr;
    bool owned_pc = false;
    if (pConn) {
        if (tt_probe_com_iface(pConn, 5, true)) pc = static_cast<IPinConnection_q *>(pConn);
    } else {
        HRESULT qhr = q_qi(peer, IID_IPinConnection_q, (void **)&pc);
        if (qhr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (qhr >= 0 && pc) {
            refs.hold(pc, release_com_safe_undo);
            if (tt_probe_com_iface(pc, 5, true)) owned_pc = true;
            else { refs.undo(pc); pc = nullptr; }
        }
    }
    if (pc) {
        tt::AppCall ac;
        pc->NotifyEndOfStream(nullptr);
    }
    if (owned_pc && pc) refs.undo(pc);
    { tt::AppCall ac; peer->EndOfStream(); }
    return S_OK;
}
HRESULT GraphConfigImpl::SetFilterFlags(IBaseFilter_ *pFilter, DWORD dwFlags)
{
    if (!pFilter || !tt_probe_com_iface(pFilter)) return E_POINTER;
    if (dwFlags & ~1u /* AM_FILTER_FLAGS_REMOVABLE */) return E_INVALIDARG;
    tt::CallLock l(&g->lock_);
    Entry *e = g->find(pFilter);
    if (!e) return VFW_E_NOT_IN_GRAPH;
    e->flags = dwFlags;
    return S_OK;
}
HRESULT GraphConfigImpl::GetFilterFlags(IBaseFilter_ *pFilter, DWORD *pdwFlags)
{
    if (!pFilter || !tt_probe_com_iface(pFilter)) return E_POINTER;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwFlags), 0u)) return E_POINTER;
    DWORD flags = 0;
    {
        tt::UnwindLock l(g->lock_);
        Entry *e = g->find(pFilter);
        if (!e) return VFW_E_NOT_IN_GRAPH;
        flags = e->flags;
    }
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pdwFlags), flags) ? S_OK : E_POINTER;
}
HRESULT GraphConfigImpl::RemoveFilterEx(IBaseFilter_ *pFilter, DWORD flags)
{
    if (!pFilter || !tt_probe_com_slots(pFilter, { 13 })) return E_POINTER;
    if (flags & ~1u /* REMFILTERF_LEAVECONNECTED */) return E_INVALIDARG;
    if (!(flags & 1u)) return g->RemoveFilter(pFilter);
    tt::CallRefs refs;
    FilterBox *pin_box = nullptr;
    {
        tt::CallLock l(&g->lock_);
        Entry *e = g->find(pFilter);
        if (!e) return S_OK;
        pin_box = e->box;
        if (pin_box) pin_box->pin();
    }
    if (pin_box) refs.hold(pin_box, unpin_filter_box_undo);
    { tt::AppCall ac; pFilter->JoinFilterGraph(nullptr, nullptr); }
    FilterBox *drop = nullptr;
    ComBoxQ *seek = nullptr;
    {
        tt::CallLock l(&g->lock_);
        Entry *e = g->find(pFilter);
        if (e) {
            drop = e->box;
            seek = e->seek;
            g->filters_.erase(g->filters_.begin() + (e - g->filters_.data()));
            g->cached_stop_ = 0;
            __atomic_add_fetch(&g->version_, 1, __ATOMIC_RELEASE);
        }
    }
    if (drop) refs.hold(drop, unpin_filter_box_undo);
    if (seek) refs.hold(seek, unpin_com_box_q_undo);
    if (pin_box) refs.undo(pin_box);
    return S_OK;
}

static HRESULT create_filter_graph_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g_iid{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g_iid)) return E_POINTER;
    if (outer && !(g_iid == IID_IUnknown)) return E_NOINTERFACE;
    using GraphEv = decltype(std::declval<Graph>().events_)::value_type;
    constexpr size_t g_probe = sizeof(Graph) + (sizeof(GraphEv) > 512u ? sizeof(GraphEv) : 512u) + 32u * sizeof(void *);
    Graph *g = tt::try_alloc_probe(g_probe) ? new (std::nothrow) Graph() : nullptr;
    if (!g || !g->ev_handle_) {
        if (g) g->Release();
        return E_OUTOFMEMORY;
    }
    g->mta_.emplace();
    g->threaded_ = true;
    return tt::finish_agg(g, outer, g_iid, out);
}
HRESULT create_filter_graph(const GUID &iid, void **out)
{
    return create_filter_graph_agg(nullptr, iid, out);
}
static HRESULT create_filter_graph_no_thread_agg(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g_iid{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g_iid)) return E_POINTER;
    if (outer && !(g_iid == IID_IUnknown)) return E_NOINTERFACE;
    using GraphEv = decltype(std::declval<Graph>().events_)::value_type;
    constexpr size_t g_probe = sizeof(Graph) + (sizeof(GraphEv) > 512u ? sizeof(GraphEv) : 512u) + 32u * sizeof(void *);
    Graph *g = tt::try_alloc_probe(g_probe) ? new (std::nothrow) Graph() : nullptr;
    if (!g || !g->ev_handle_) {
        if (g) g->Release();
        return E_OUTOFMEMORY;
    }
    return tt::finish_agg(g, outer, g_iid, out);
}

} // namespace ds

/* ================================================================== quartz.dll exports */

static const struct { HRESULT hr; const char *text; } error_texts[] = {
    { (HRESULT)0x80040200, "An invalid media type was specified." },
    { (HRESULT)0x80040204, "The pin is already connected." },
    { (HRESULT)0x80040207, "No combination of intermediate filters could be found to make the connection." },
    { (HRESULT)0x80040209, "The operation cannot be performed because the pins are not connected." },
    { (HRESULT)0x80040216, "The requested object was not found." },
    { (HRESULT)0x80040217, "No combination of intermediate filters could be found to make the connection." },
    { (HRESULT)0x80040218, "No combination of filters could be found to render the stream." },
    { (HRESULT)0x80040224, "The operation could not be performed because the filter graph is not stopped." },
    { (HRESULT)0x80040227, "The operation could not be performed because the filter is in the wrong state." },
    { (HRESULT)0x8004022A, "The specified media type is not accepted." },
    { (HRESULT)0x80040240, "The media type of this file is not recognized." },
    { (HRESULT)0x80040256, "An audio device error has occurred. The sound card might be in use by another application." },
    { (HRESULT)0x80040265, "Cannot play back the file. The format is not supported." },
    { (HRESULT)0x00040257, "Some of the streams in this movie are in an unsupported format." },
    { (HRESULT)0x00040258, "Some of the streams in this movie are in an unsupported format." },
    { (HRESULT)0x00040242, "Some of the streams in this movie are in an unsupported format." },
    { (HRESULT)0x00000000, "The operation completed successfully." },
    { (HRESULT)0x00000001, "Incorrect function." },
    { (HRESULT)0x80070002, "The system cannot find the file specified." },
    { (HRESULT)0x80004005, "Unspecified error." },
    { (HRESULT)0x80070057, "The parameter is incorrect." },
};
static const char *error_text(HRESULT hr)
{
    for (auto &e : error_texts) if (e.hr == hr) return e.text;
    return nullptr;
}
static WINAPI DWORD tt_AMGetErrorTextA(HRESULT hr, char *buf, DWORD max)
{
    if (!buf || !max) return 0;
    const char *t = error_text(hr);
    if (!t) return 0;
    DWORD n = (DWORD)strlen(t);
    if (max <= n || !tt_poke_copy(buf, t, n + 1)) return 0;
    return n;
}
static WINAPI DWORD tt_AMGetErrorTextW(HRESULT hr, WCHAR *buf, DWORD max)
{
    if (!buf || !max) return 0;
    const char *t = error_text(hr);
    if (!t) return 0;
    DWORD n = (DWORD)strlen(t);
    if (max <= n || !tt_mem_writable(buf, (size_t)(n + 1) * sizeof(WCHAR))) return 0;
    WCHAR chunk[64];
    DWORD pos = 0;
    while (pos <= n) {
        DWORD take = (n + 1 - pos) < 64u ? (n + 1 - pos) : 64u;
        for (DWORD i = 0; i < take; i++) chunk[i] = (WCHAR)(unsigned char)t[pos + i];
        if (!tt_poke_copy(buf + pos, chunk, (size_t)take * sizeof(WCHAR))) return 0;
        pos += take;
    }
    return n;
}
/* Quartz's 0.1 dB (10 centibel) volume conversion matching Windows quartz.dll:
 * DBToAmpFactor rounds db to tenths of a dB (0 -> 65535, <=-10000 -> 0);
 * AmpFactorToDB treats its argument as unsigned (0 -> -10000, >=65535 -> 0) and
 * returns the exact 10-centibel inverse of the table. */
static DWORD quartz_db_idx_to_amp(int idx)
{
    if (idx <= 0) return 65535u;
    if (idx >= 1000) return 0u;
    return (DWORD)(65536.0 * pow(10.0, -(double)idx / 200.0));
}
static WINAPI LONG tt_AmpFactorToDB(LONG amp)
{
    DWORD u = (DWORD)amp;
    if (u == 0) return -10000;
    if (u >= 65535u) return 0;
    int lo = 0, hi = 1000;
    while (lo < hi) {
        int mid = (lo + hi + 1) / 2;
        if (quartz_db_idx_to_amp(mid) >= u) lo = mid;
        else hi = mid - 1;
    }
    return -10 * lo;
}
static WINAPI LONG tt_DBToAmpFactor(LONG db)
{
    if (db >= 0) return 65535;
    if (db <= -10000) return 0;
    int idx = (int)((-db + 5) / 10);
    return (LONG)quartz_db_idx_to_amp(idx);
}
static WINAPI HRESULT tt_quartz_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI TT_NOSP HRESULT tt_quartz_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (!tt::com_clear(out)) return E_POINTER;
    GUID c{}, i{};
    if (!clsid || !iid || !tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &i))
        return E_POINTER;
    void *obj = nullptr;
    HRESULT hr = tt_dll_get_class_object(&c, &i, &obj);
    if (hr == (HRESULT)0x80040154) hr = (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE */
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(out, obj);
}
static WINAPI HRESULT tt_quartz_DllRegisterServer(void) { return S_OK; }

TT_COM_CLASS_AGG(FilterGraph, CLSID_FilterGraph, ds::create_filter_graph_agg)
TT_COM_CLASS_AGG(FilterGraphNoThread, CLSID_FilterGraphNoThread, ds::create_filter_graph_no_thread_agg)

TT_EXPORTS("quartz", quartz, TT_X(AMGetErrorTextA), TT_X(AMGetErrorTextW), TT_X(AmpFactorToDB), TT_X(DBToAmpFactor),
    { "DllCanUnloadNow", (void *)tt_quartz_DllCanUnloadNow }, { "DllGetClassObject", (void *)tt_quartz_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_quartz_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_quartz_DllRegisterServer })
TT_EXPORTS("qedit", qedit, { "DllCanUnloadNow", (void *)tt_quartz_DllCanUnloadNow }, { "DllGetClassObject", (void *)tt_quartz_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_quartz_DllRegisterServer }, { "DllUnregisterServer", (void *)tt_quartz_DllRegisterServer })
