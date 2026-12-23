/*
 * sweep207_oracle.c - suite "q1440held2": the open answers behind finished work (RUN17-QUESTIONS.md, first part), windows and media.
 *   eos      225  amstream.c test_async line by line (as it is on main and in the new branch), then: when does the event of
 *                 IMultiMediaStream::GetEndOfStreamEventHandle come, with and without SupportSeeking and IMediaSeeking of the peer
 *   procs    222  the procedure that every getter gives for the system classes: an address in which module, or a procedure handle
 *   line575  222  wndproc_image_575.c test_class, line by line (only the lines that do not hold, and a count)
 *   text     222  WM_SETTEXT and WM_GETTEXT through the procedure of either getter and CallWindowProcA or W
 *   awmsg    223  codepage.c test_awmsg(1252, 20AC), line by line (the same)
 *   msclose  223  when IMFMediaSession::Close shuts the activated sinks down
 * Frame and output: see q1440.h; the lines of the tests: lines17.h.
 */
#define main main151
#define groups groups151
#include "sweep151_oracle.c"
#undef main
#undef groups
#include <commctrl.h>
#include <shlwapi.h>
#include <dshow.h>
#include <ddraw.h>
#include <amstream.h>
#ifdef _MSC_VER
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shlwapi.lib")
#endif
#include "lines17.h"

/* ==== 225 ==== */
/* names of our own, see sweep170_oracle.c */
DEFINE_GUID(U_CLSID_AMMMS, 0x49c47ce5, 0x9ba4, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(U_IAMMMS, 0xbebe595c, 0x9a6f, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
DEFINE_GUID(U_IDDMS, 0xf4104fce, 0x9a70, 0x11d0, 0x8f, 0xde, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
DEFINE_GUID(U_VIDEO, 0xa35ff56a, 0x9fda, 0x11d0, 0x8f, 0xdf, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
DEFINE_GUID(U_IPin, 0x56a86891, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(U_IMemInputPin, 0x56a8689d, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(U_IMemAllocator, 0x56a8689c, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(U_CLSID_MemoryAllocator, 0x1e651cc0, 0xb199, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(U_IMediaSeeking, 0x36b73880, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
DEFINE_GUID(U_MEDIA_TIME, 0x7b785574, 0x8c82, 0x11cf, 0xbc, 0x0c, 0x00, 0xaa, 0x00, 0xac, 0x74, 0xf6);
DEFINE_GUID(U_MT_Video, 0x73646976, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(U_RGB32, 0xe436eb7e, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(U_VideoInfo, 0x05589f80, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
#undef TIME_FORMAT_MEDIA_TIME
#define CLSID_AMMultiMediaStream U_CLSID_AMMMS
#define IID_IAMMultiMediaStream U_IAMMMS
#define IID_IDirectDrawMediaStream U_IDDMS
#define MSPID_PrimaryVideo U_VIDEO
#define IID_IPin U_IPin
#define IID_IMemInputPin U_IMemInputPin
#define IID_IMemAllocator U_IMemAllocator
#define CLSID_MemoryAllocator U_CLSID_MemoryAllocator
#define IID_IMediaSeeking U_IMediaSeeking
#define TIME_FORMAT_MEDIA_TIME U_MEDIA_TIME
#define MEDIATYPE_Video U_MT_Video
#define MEDIASUBTYPE_RGB32 U_RGB32
#define FORMAT_VideoInfo U_VideoInfo
#define AVI_W 4
#define AVI_H 4
static IAMMultiMediaStream *new_mmstream(void)
{
    IAMMultiMediaStream *mm = NULL;
    CoCreateInstance(&CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream, (void **)&mm);
    if (mm) IAMMultiMediaStream_Initialize(mm, STREAMTYPE_READ, 0, NULL);
    return mm;
}
#include "lines17/eos_pin.inc"
static int g_peer;              /* the peer: 0 no IMediaSeeking, 1 one that answers E_NOTIMPL and S_FALSE, 2 the one of the new test */
/* The peer belongs to a filter of ours (push 15: without one amstream's ReceiveConnection raises an access violation), settles the allocator
 * and notes what it was asked, so that a row can say how far a call came. */
static char g_asked[300], g_at[80]; static const AM_MEDIA_TYPE *g_mt; static IPin *g_to; static IFilterGraph *g_graph; static LONG g_fst;
static void asked(const char *n) { size_t l = strlen(g_asked), k = strlen(n); if (l + k + 2 < sizeof g_asked && !(l > k && !strcmp(g_asked + l - k, n))) { if (l) strcat(g_asked, ","); strcat(g_asked, n); } }
DEFINE_GUID(U_IBaseFilter, 0x56a86895, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70); DEFINE_GUID(U_IMediaFilter, 0x56a86899, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70); DEFINE_GUID(U_IEnumPins, 0x56a86892, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
typedef struct { IEnumPinsVtbl *v; ULONG i; } Enp;
static HRESULT WINAPI ep_qi(IEnumPins *i, REFIID r, void **o) { *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &U_IEnumPins)) return E_NOINTERFACE; *o = i; return S_OK; }
static ULONG WINAPI ep_ref(IEnumPins *i) { (void)i; return 2; }
static HRESULT WINAPI ep_next(IEnumPins *i, ULONG n, IPin **p, ULONG *d) { Enp *e = (Enp *)i; ULONG k = 0; if (n && !e->i) { p[0] = &fake_pin; e->i = 1; k = 1; } if (d) *d = k; return k == n ? S_OK : S_FALSE; }
static HRESULT WINAPI ep_skip(IEnumPins *i, ULONG n) { ((Enp *)i)->i += n; return S_OK; }
static HRESULT WINAPI ep_reset(IEnumPins *i) { ((Enp *)i)->i = 0; return S_OK; }
static HRESULT WINAPI ep_clone(IEnumPins *i, IEnumPins **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static IEnumPinsVtbl ep_vt = { ep_qi, ep_ref, ep_ref, ep_next, ep_skip, ep_reset, ep_clone };
static HRESULT WINAPI f_qi(IBaseFilter *i, REFIID r, void **o) { asked("filter.QueryInterface"); *o = NULL; if (!IsEqualGUID(r, &IID_IUnknown) && !IsEqualGUID(r, &IID_IPersist) && !IsEqualGUID(r, &U_IMediaFilter) && !IsEqualGUID(r, &U_IBaseFilter)) return E_NOINTERFACE; *o = i; return S_OK; }
static ULONG WINAPI f_ref(IBaseFilter *i) { (void)i; return 2; }
static HRESULT WINAPI f_id(IBaseFilter *i, CLSID *c) { (void)i; memset(c, 0x44, sizeof *c); return S_OK; }
static HRESULT WINAPI f_stop(IBaseFilter *i) { (void)i; g_fst = State_Stopped; return S_OK; }
static HRESULT WINAPI f_pause(IBaseFilter *i) { (void)i; g_fst = State_Paused; return S_OK; }
static HRESULT WINAPI f_run(IBaseFilter *i, REFERENCE_TIME t) { (void)i; (void)t; g_fst = State_Running; return S_OK; }
static HRESULT WINAPI f_state(IBaseFilter *i, DWORD ms, FILTER_STATE *s) { (void)i; (void)ms; *s = (FILTER_STATE)g_fst; return S_OK; }
static HRESULT WINAPI f_setc(IBaseFilter *i, IReferenceClock *c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI f_getc(IBaseFilter *i, IReferenceClock **c) { (void)i; *c = NULL; return S_OK; }
static HRESULT WINAPI f_enum(IBaseFilter *i, IEnumPins **o) { Enp *e = calloc(1, sizeof *e); (void)i; e->v = &ep_vt; *o = (IEnumPins *)e; return S_OK; }
static HRESULT WINAPI f_find(IBaseFilter *i, LPCWSTR n, IPin **o) { (void)i; (void)n; *o = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI f_info(IBaseFilter *i, FILTER_INFO *f) { asked("filter.QueryFilterInfo"); (void)i; memset(f, 0, sizeof *f); wcscpy(f->achName, L"q1440"); f->pGraph = g_graph; if (g_graph) IFilterGraph_AddRef(g_graph); return S_OK; }
static HRESULT WINAPI f_join(IBaseFilter *i, IFilterGraph *g, LPCWSTR n) { (void)i; (void)n; g_graph = g; return S_OK; }
static HRESULT WINAPI f_vend(IBaseFilter *i, LPWSTR *s) { (void)i; (void)s; return E_NOTIMPL; }
static IBaseFilterVtbl f_vt = { f_qi, f_ref, f_ref, f_id, f_stop, f_pause, f_run, f_state, f_setc, f_getc, f_enum, f_find, f_info, f_join, f_vend };
static IBaseFilter g_flt = { &f_vt };
static HRESULT WINAPI no_format(IMediaSeeking *t, const GUID *f) { (void)t; (void)f; return S_FALSE; }
static HRESULT WINAPI no_time(IMediaSeeking *t, LONGLONG *d) { (void)t; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI peer_qi(IPin *t, REFIID iid, void **out) { if (IsEqualIID(iid, &IID_IMediaSeeking)) { asked("IMediaSeeking"); if (!g_peer) { *out = NULL; return E_NOINTERFACE; } } else asked("QueryInterface"); return fake_pin_qi(t, iid, out); }
static HRESULT WINAPI peer_info(IPin *t, PIN_INFO *i) { (void)t; asked("QueryPinInfo"); memset(i, 0, sizeof *i); i->dir = PINDIR_OUTPUT; i->pFilter = &g_flt; wcscpy(i->achName, L"Out"); return S_OK; }
static HRESULT WINAPI peer_dir(IPin *t, PIN_DIRECTION *d) { (void)t; asked("QueryDirection"); *d = PINDIR_OUTPUT; return S_OK; }
static HRESULT WINAPI peer_to(IPin *t, IPin **p) { (void)t; asked("ConnectedTo"); *p = g_to; if (g_to) IPin_AddRef(g_to); return g_to ? S_OK : VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI peer_type(IPin *t, AM_MEDIA_TYPE *mt) { (void)t; asked("ConnectionMediaType"); if (!g_mt) { memset(mt, 0, sizeof *mt); return VFW_E_NOT_CONNECTED; } *mt = *g_mt; mt->pbFormat = CoTaskMemAlloc(mt->cbFormat); memcpy(mt->pbFormat, g_mt->pbFormat, mt->cbFormat); return S_OK; }
static HRESULT WINAPI peer_id(IPin *t, LPWSTR *id) { (void)t; asked("QueryId"); *id = CoTaskMemAlloc(8); wcscpy(*id, L"Out"); return S_OK; }
static HRESULT receive_connection(IPin *pin, IPin *from, const AM_MEDIA_TYPE *mt)
{
    HRESULT hr; IMemInputPin *mem = NULL; IMemAllocator *al = NULL; ALLOCATOR_PROPERTIES want = { 1, 88200, 1, 0 }, got;
    g_mt = mt; g_to = pin; asked("[ReceiveConnection"); hr = pin->lpVtbl->ReceiveConnection(pin, from, mt); asked("]"); if (hr != S_OK) { g_to = NULL; return hr; }
    IPin_AddRef(pin); if (IPin_QueryInterface(pin, &IID_IMemInputPin, (void **)&mem) != S_OK) return hr;
    CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&al);
    if (al) { IMemAllocator_SetProperties(al, &want, &got); IMemInputPin_NotifyAllocator(mem, al, FALSE); IMemAllocator_Release(al); }
    IMemInputPin_Release(mem); return hr;
}
static HRESULT WINAPI peer_connect(IPin *t, IPin *to, const AM_MEDIA_TYPE *mt) { asked("Connect"); return receive_connection(to, t, mt); }
static void peer(int kind)
{
    g_peer = kind; fake_pin_vtbl.QueryInterface = peer_qi; fake_pin_vtbl.QueryPinInfo = peer_info; fake_pin_vtbl.QueryDirection = peer_dir; fake_pin_vtbl.ConnectedTo = peer_to; fake_pin_vtbl.ConnectionMediaType = peer_type; fake_pin_vtbl.QueryId = peer_id; fake_pin_vtbl.Connect = peer_connect;
    if (kind == 1) { fake_seek_vtbl.IsFormatSupported = no_format; fake_seek_vtbl.GetDuration = no_time; fake_seek_vtbl.GetStopPosition = no_time; }
}
static LONG CALLBACK crash_place(EXCEPTION_POINTERS *x)     /* module and offset of the first access violation */
{
    HMODULE m = NULL; char f[MAX_PATH] = "", *b; ULONG_PTR a = x->ExceptionRecord->NumberParameters > 1 ? x->ExceptionRecord->ExceptionInformation[1] : 0;
    if (x->ExceptionRecord->ExceptionCode != STATUS_ACCESS_VIOLATION || g_at[0]) return EXCEPTION_CONTINUE_SEARCH;
    GetModuleHandleExW(6, (LPCWSTR)x->ExceptionRecord->ExceptionAddress, &m); if (m) GetModuleFileNameA(m, f, MAX_PATH);
    b = strrchr(f, '\\'); snprintf(g_at, sizeof g_at, "%.30s+%lX:address_%s", b ? b + 1 : "no_module", m ? (unsigned long)((char *)x->ExceptionRecord->ExceptionAddress - (char *)m) : 0ul, a < 0x1000 ? "near_0" : "other"); return EXCEPTION_CONTINUE_SEARCH;
}
#undef IPin_ReceiveConnection
#define IPin_ReceiveConnection(p, f, m) receive_connection(p, f, m)
#define test_async test_async_old
#include "lines17/eos_old.inc"
#undef test_async
#define test_async test_async_new
#include "lines17/eos_new.inc"
#undef test_async
DEFINE_GUID(U_AUDIO, 0xa35ff56b, 0x9fda, 0x11d0, 0x8f, 0xdf, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d); DEFINE_GUID(U_MT_Audio, 0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71); DEFINE_GUID(U_PCM, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71); DEFINE_GUID(U_WaveFormatEx, 0x05589f81, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
static void grp_eos(int arg)
{
    static const char *const pn[] = { "peer_without_IMediaSeeking", "peer_whose_IMediaSeeking_supports_nothing", "peer_with_IMediaSeeking" }, *const kn[] = { "video", "audio", "video_without_a_graph" }; int kind, p, s, f, k; (void)arg; CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (kind = 0; kind < 3; kind++) for (p = 0; p < 3; p++) for (s = 0; s < 3; s++) for (f = 0; f < 2; f++) {
        IAMMultiMediaStream *mm; IMediaStream *ms = NULL; IDirectDrawMediaStream *dds = NULL; IDirectDrawStreamSample *smp = NULL; IPin *pin = NULL; IMemInputPin *mem = NULL; IMediaStreamFilter *flt = NULL; IGraphBuilder *g = NULL;
        IMemAllocator *al = NULL; IMediaSample *med = NULL; HANDLE eos = NULL; static VIDEOINFO vih; static WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 1, 11025, 22050, 2, 16, 0 }; AM_MEDIA_TYPE mt; ALLOCATOR_PROPERTIES req = { 1, 64, 1, 0 }, got; char o[1500] = ""; HRESULT hr, hc;
        if ((kind && f) || (kind == 2 && s == 2)) continue;
        if (!CASE("event.%s.%s.%s.%s", kn[kind], pn[p], s == 0 ? "no_SupportSeeking" : s == 1 ? "SupportSeeking_TRUE" : "SupportSeeking_FALSE", f ? "after_a_frame" : "no_frame")) continue;
        AddVectoredExceptionHandler(1, crash_place); peer(p); mm = new_mmstream(); hr = mm ? IAMMultiMediaStream_AddMediaStream(mm, NULL, kind == 1 ? &U_AUDIO : &MSPID_PrimaryVideo, 0, &ms) : E_FAIL;
        if (ms) { if (kind != 1) IMediaStream_QueryInterface(ms, &IID_IDirectDrawMediaStream, (void **)&dds); IMediaStream_QueryInterface(ms, &IID_IPin, (void **)&pin); IMediaStream_QueryInterface(ms, &IID_IMemInputPin, (void **)&mem); }
        if ((kind != 1 && !dds) || !pin || !mem) { g_ret = hr; g_exc = 0; ROWST("NOT_REACHED: no stream"); NEXT_PROCESS(); }
        memset(&vih, 0, sizeof vih); vih.bmiHeader.biSize = sizeof vih.bmiHeader; vih.bmiHeader.biWidth = 4; vih.bmiHeader.biHeight = 4; vih.bmiHeader.biPlanes = 1; vih.bmiHeader.biBitCount = 32; vih.bmiHeader.biSizeImage = 64;
        memset(&mt, 0, sizeof mt); mt.bFixedSizeSamples = TRUE; if (kind == 1) { mt.majortype = U_MT_Audio; mt.subtype = U_PCM; mt.formattype = U_WaveFormatEx; mt.lSampleSize = 2; mt.cbFormat = sizeof wfx; mt.pbFormat = (BYTE *)&wfx; } else { mt.majortype = MEDIATYPE_Video; mt.subtype = MEDIASUBTYPE_RGB32; mt.formattype = FORMAT_VideoInfo; mt.lSampleSize = 64; mt.cbFormat = sizeof(VIDEOINFOHEADER); mt.pbFormat = (BYTE *)&vih; }
#define STEP(name, expr) do { hr = 0x77777777; g_exc = 0; TRY hr = (expr); CATCH sprintf(o + strlen(o), g_exc ? "%s=EXC:%08lX " : "%s=%08lX ", name, g_exc ? (unsigned long)g_exc : (unsigned long)hr); } while (0)
#define SEEN(name, ms) do { DWORD w_ = eos ? WaitForSingleObject(eos, ms) : 99; sprintf(o + strlen(o), "%s=%s ", name, w_ == 0 ? "SET" : w_ == WAIT_TIMEOUT ? "not_set" : "no_handle"); } while (0)
        if (kind != 2) { IAMMultiMediaStream_GetFilterGraph(mm, &g); if (g) STEP("AddFilter", IGraphBuilder_AddFilter(g, &g_flt, L"q1440")); }
        if (g) STEP("ConnectDirect", IGraphBuilder_ConnectDirect(g, &fake_pin, pin, &mt)); else STEP("ReceiveConnection", receive_connection(pin, &fake_pin, &mt));
        hc = hr; if (hc != S_OK) { g_ret = hc; g_err = SEED; ROWST("NOT_REACHED: %s first_exception=%s asked=%s", o, g_at[0] ? g_at : "none", g_asked); NEXT_PROCESS(); }
        if (dds) STEP("CreateSample", IDirectDrawMediaStream_CreateSample(dds, NULL, NULL, 0, &smp));
        if (s) { IAMMultiMediaStream_GetFilter(mm, &flt); if (flt) STEP("SupportSeeking", IMediaStreamFilter_SupportSeeking(flt, s == 1)); }
        STEP("GetEndOfStreamEventHandle", IAMMultiMediaStream_GetEndOfStreamEventHandle(mm, &eos)); STEP("RUN", IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN));
        if (f && smp) {
            CoCreateInstance(&CLSID_MemoryAllocator, NULL, CLSCTX_INPROC_SERVER, &IID_IMemAllocator, (void **)&al); IMemAllocator_SetProperties(al, &req, &got); IMemAllocator_Commit(al); IMemAllocator_GetBuffer(al, &med, NULL, NULL, 0); IMediaSample_SetActualDataLength(med, 64);
            STEP("Update_async", IDirectDrawStreamSample_Update(smp, SSUPDATE_ASYNC, NULL, NULL, 0)); if (hr == MS_S_PENDING) STEP("Receive", IMemInputPin_Receive(mem, med));
        }
        SEEN("event_before", 0); STEP("EndOfStream", IPin_EndOfStream(pin)); SEEN("event_after", 400); if (smp) { STEP("Update_async", IDirectDrawStreamSample_Update(smp, SSUPDATE_ASYNC, NULL, NULL, 0)); SEEN("event_after_Update", 50); }
        for (k = 0; k < 2; k++) { STEP("STOP", IAMMultiMediaStream_SetState(mm, STREAMSTATE_STOP)); if (!k) { SEEN("event_stopped", 0); STEP("RUN", IAMMultiMediaStream_SetState(mm, STREAMSTATE_RUN)); SEEN("event_in_the_second_run", 0); STEP("EndOfStream", IPin_EndOfStream(pin)); SEEN("event_after", 200); } }
        g_ret = 0; g_exc = 0; g_err = SEED; ROWST("%sfirst_exception=%s asked=%s", o, g_at[0] ? g_at : "none", g_asked); NEXT_PROCESS();
    }
    for (k = 0; k < 3; k++) if (CASE("test_async.%s", k == 0 ? "old_lines" : k == 1 ? "new_lines" : "old_lines_peer_with_IMediaSeeking")) {
        char o[420]; AddVectoredExceptionHandler(1, crash_place); peer(k ? 2 : 0); t_begin(0); if (k == 1) test_async_new(); else test_async_old(); snprintf(o, sizeof o, "first_exception=%s asked=%s", g_at[0] ? g_at : "none", g_asked); t_end(o); NEXT_PROCESS();
    }
}

/* ==== 222 ==== */
#include "lines17/wndproc.inc"
typedef struct { const char *cls, *dll; int text; } Cls;     /* text 1: keeps its text, 2: of a RichEdit library, 3: address of the class only */
static const Cls g_cls[] = {
    { "STATIC", "user32", 1 }, { "BUTTON", "user32", 1 }, { "EDIT", "user32", 1 }, { "LISTBOX", "user32", 0 }, { "COMBOBOX", "user32", 0 }, { "SCROLLBAR", "user32", 0 }, { "ComboLBox", "user32", 0 }, { "MDICLIENT", "user32", 0 },
    { "SysListView32", "comctl32", 0 }, { "SysHeader32", "comctl32", 0 }, { "SysTreeView32", "comctl32", 0 }, { "msctls_progress32", "comctl32", 0 }, { "msctls_statusbar32", "comctl32", 0 }, { "msctls_trackbar32", "comctl32", 0 },
    { "msctls_updown32", "comctl32", 0 }, { "msctls_hotkey32", "comctl32", 0 }, { "tooltips_class32", "comctl32", 0 }, { "ToolbarWindow32", "comctl32", 0 }, { "SysTabControl32", "comctl32", 0 }, { "SysLink", "comctl32", 0 }, { "ReBarWindow32", "comctl32", 0 },
    { "RichEdit20W", "riched20", 2 }, { "RichEdit20A", "riched20", 2 }, { "RICHEDIT50W", "msftedit", 2 }, { "RichEdit", "riched32", 2 },
};
static LRESULT CALLBACK wp575(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcA(h, m, w, l); }
static HMODULE libs(const char *dll, int six)       /* the module a class comes from; six: the common controls 6 are active */
{
    static const char man[] = "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>";
    WNDCLASSA wc; HMODULE c; PF(BOOL, (WINAPI *init))(const INITCOMMONCONTROLSEX *); INITCOMMONCONTROLSEX ic = { sizeof ic, 0xFFFF };
    if (six) {
        WCHAR f[MAX_PATH]; HANDLE h; DWORD n; ACTCTXW ac; ULONG_PTR ck; path_in(f, L"six.manifest"); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, man, sizeof man - 1, &n, NULL); CloseHandle(h);
        memset(&ac, 0, sizeof ac); ac.cbSize = sizeof ac; ac.lpSource = f; h = CreateActCtxW(&ac); if (h == INVALID_HANDLE_VALUE || !ActivateActCtx(h, &ck)) return NULL;
    }
    c = LoadLibraryW(L"comctl32.dll"); init = GET(c, "InitCommonControlsEx"); if (init) init(&ic);
    memset(&wc, 0, sizeof wc); wc.lpfnWndProc = wp575; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = "wp575"; RegisterClassA(&wc);
    return LoadLibraryA(dll);
}
static const char *where(LONG_PTR p)      /* module, or "handle", and a letter per different value */
{
    static LONG_PTR seen_[8]; static int n; static char b[8][60]; static int k; char *s = b[k++ & 7], f[MAX_PATH] = "", *c; HMODULE m = NULL; int i;
    if (p == 1) { n = 0; return ""; }
    for (i = 0; i < n && seen_[i] != p; i++) ;
    if (i == n && n < 8) seen_[n++] = p;
    if (!p) strcpy(f, "NULL"); else if (IS_HANDLE(p)) strcpy(f, "HANDLE");
    else if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (const WCHAR *)p, &m)) strcpy(f, "no_module");
    else { GetModuleFileNameA(m, f, MAX_PATH); if ((c = strrchr(f, '\\'))) memmove(f, c + 1, strlen(c)); _strlwr(f); if ((c = strchr(f, '.'))) *c = 0; }
    snprintf(s, 60, "%.40s/%c", f, 'a' + i); return s;
}
static void grp_procs(int six)
{
    size_t i; int w;
    for (i = 0; i < sizeof g_cls / sizeof *g_cls; i++) for (w = 0; w < 2; w++) {
        const Cls *c = &g_cls[i]; WCHAR wc[64]; WNDCLASSEXA ca = { sizeof ca }; WNDCLASSEXW cw = { sizeof cw }; HWND top, h; BOOL ia, iw; char o[600];
        if (six && strcmp(c->dll, "comctl32") && strcmp(c->dll, "user32")) continue;
        if (!CASE("%s.made_%s", c->cls, w ? "W" : "A")) continue;
        MultiByteToWideChar(1252, 0, c->cls, -1, wc, 64); libs(c->dll, six); ia = GetClassInfoExA(NULL, c->cls, &ca); iw = GetClassInfoExW(NULL, wc, &cw);
        top = CreateWindowExA(0, "wp575", "p", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
        if (!strcmp(c->cls, "MDICLIENT")) { CLIENTCREATESTRUCT cc; memset(&cc, 0, sizeof cc); cc.idFirstChild = 1; h = w ? CreateWindowExW(0, wc, L"one", WS_CHILD, 0, 0, 80, 40, top, NULL, NULL, &cc) : CreateWindowExA(0, c->cls, "one", WS_CHILD, 0, 0, 80, 40, top, NULL, NULL, &cc); }
        else h = w ? CreateWindowExW(0, wc, L"one", WS_CHILD | WS_VISIBLE, 0, 0, 80, 40, top, NULL, NULL, NULL) : CreateWindowExA(0, c->cls, "one", WS_CHILD | WS_VISIBLE, 0, 0, 80, 40, top, NULL, NULL, NULL);
        where(1); snprintf(o, sizeof o, "GetClassInfoEx A=%s W=%s", ia ? where((LONG_PTR)ca.lpfnWndProc) : "none", iw ? where((LONG_PTR)cw.lpfnWndProc) : "none");
        if (h) { snprintf(o + strlen(o), 200, " GetWindowLongPtr A=%s", where(GetWindowLongPtrA(h, GWLP_WNDPROC))); snprintf(o + strlen(o), 100, " W=%s", where(GetWindowLongPtrW(h, GWLP_WNDPROC)));
                 snprintf(o + strlen(o), 100, " GetClassLongPtr A=%s", where((LONG_PTR)GetClassLongPtrA(h, GCLP_WNDPROC))); snprintf(o + strlen(o), 100, " W=%s", where((LONG_PTR)GetClassLongPtrW(h, GCLP_WNDPROC))); }
        g_ret = h ? IsWindowUnicode(h) : -1; g_err = SEED; g_exc = 0; ROW("%s", o); NEXT_PROCESS();
    }
}
static void grp_line575(int arg)
{
    size_t i; int w; (void)arg;
    for (i = 0; i < sizeof g_cls / sizeof *g_cls; i++) for (w = 0; w < 2; w++) {
        const Cls *c = &g_cls[i]; HMODULE m; int rich = c->text == 2, wide = !strcmp(c->cls, "RichEdit20W") || !strcmp(c->cls, "RICHEDIT50W");
        if (!strcmp(c->cls, "MDICLIENT") || !strcmp(c->cls, "ReBarWindow32") || (rich && w != wide)) continue;
        if (!CASE("test_class.%s.made_%s", c->cls, w ? "W" : "A")) continue;
        m = libs(c->dll, 0); t_begin(1);
        if (rich) test_class(c->cls, m, TRUE, wide, wide); else if (!strcmp(c->dll, "user32")) test_class(c->cls, m, c->text, w, w); else test_class(c->cls, m, FALSE, w, TRUE);
        t_end(""); NEXT_PROCESS();
    }
}
static void grp_text(int arg)
{
    static const char *const cls[] = { "EDIT", "STATIC", "BUTTON", "RichEdit20W" }; int c, w, g, by, k; (void)arg;
    for (c = 0; c < 4; c++) for (w = 0; w < 2; w++) if (CASE("%s.made_%s", cls[c], w ? "W" : "A")) {
        char key[120]; WCHAR wc[32]; HWND top, h; libs("riched20", 0); snprintf(key, sizeof key, "%.119s", g_key); MultiByteToWideChar(1252, 0, cls[c], -1, wc, 32);
        top = CreateWindowExA(0, "wp575", "p", WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, NULL, NULL); h = w ? CreateWindowExW(0, wc, L"one", WS_CHILD, 0, 0, 80, 40, top, NULL, NULL, NULL) : CreateWindowExA(0, cls[c], "one", WS_CHILD, 0, 0, 80, 40, top, NULL, NULL, NULL);
        for (g = 0; g < 2; g++) for (by = 0; by < 2; by++) {
            WNDPROC p = (WNDPROC)(g ? GetWindowLongPtrW(h, GWLP_WNDPROC) : GetWindowLongPtrA(h, GWLP_WNDPROC)); LRESULT (WINAPI *call)(WNDPROC, HWND, UINT, WPARAM, LPARAM) = by ? CallWindowProcW : CallWindowProcA;
            BYTE b[80]; char o[300] = "", kk[260]; WCHAR s[32] = L""; LRESULT r = -1; DWORD x;
            SetWindowTextW(h, L"drei"); memset(b, 0xCC, sizeof b); g_exc = 0; TRY r = call(p, h, WM_GETTEXT, 32, (LPARAM)b); CATCH x = g_exc; for (k = 0; k < 12; k++) sprintf(o + strlen(o), "%02X", b[k]);
            snprintf(kk, sizeof kk, "%s.WM_GETTEXT.procedure_from_the_%s_getter.CallWindowProc%s", key, g ? "W" : "A", by ? "W" : "A"); { char st[24] = "OK", rr[24]; if (x) snprintf(st, sizeof st, "EXC:%08lX", (unsigned long)x); snprintf(rr, sizeof rr, "%ld", (long)r); line(kk, st, rr, "-", o); }
            o[0] = 0; r = -1; g_exc = 0; TRY r = call(p, h, WM_SETTEXT, 0, by ? (LPARAM)L"vier!" : (LPARAM)"vier!"); CATCH x = g_exc; g_exc = 0; TRY GetWindowTextW(h, s, 32); CATCH for (k = 0; s[k] && k < 10; k++) sprintf(o + strlen(o), "%04X ", s[k]);
            snprintf(kk, sizeof kk, "%s.WM_SETTEXT_of_the_caller's_kind.procedure_from_the_%s_getter.CallWindowProc%s", key, g ? "W" : "A", by ? "W" : "A"); { char st[24] = "OK", rr[24], d[340]; if (x) snprintf(st, sizeof st, "EXC:%08lX", (unsigned long)x); snprintf(rr, sizeof rr, "%ld", (long)r); snprintf(d, sizeof d, "GetWindowTextW=%s", o); line(kk, st, rr, "-", d); }
        }
        CALL(h != NULL); g_err = SEED; ROW("the rows above have their own keys"); NEXT_PROCESS();
    }
}

/* ==== 223 ==== */
#include "lines17/awmsg.inc"
static void grp_awmsg(int arg) { (void)arg; if (CASE("test_awmsg.1252_20AC")) { char o[80]; BOOL used = 0; char a[4] = ""; const WCHAR e = 0x20AC; WideCharToMultiByte(CP_ACP, 0, &e, 1, a, 4, NULL, &used); snprintf(o, sizeof o, "GetACP=%u euro_is_80=%d layout=%08lX", GetACP(), (BYTE)a[0] == 0x80, (unsigned long)(ULONG_PTR)GetKeyboardLayout(0) & 0xFFFFFFFF); t_begin(1); test_awmsg(1252, 0x20AC); t_end(o); NEXT_PROCESS(); } }

static volatile LONG gb_downs;
static HRESULT WINAPI gb_count(IMFSampleGrabberSinkCallback *i) { (void)i; gb_downs++; return S_OK; }
static int until(IMFMediaSession *s, MediaEventType want, DWORD ms) { DWORD t = GetTickCount(); for (;;) { IMFMediaEvent *e = NULL; if (IMFMediaSession_GetEvent(s, MF_EVENT_FLAG_NO_WAIT, &e) == S_OK) { MediaEventType et = 0; IMFMediaEvent_GetType(e, &et); IMFMediaEvent_Release(e); if (et == want) return 1; } else { if (GetTickCount() - t > ms) return 0; Sleep(2); } } }
static void grp_msclose(int arg)
{
    static const char *const n[] = { "Close_after_the_end", "Close_after_the_end.ignore_clock", "Close_while_running", "Close_after_Stop", "Close_without_Start", "Close_without_Start.the_sink_activated_by_the_program", "Shutdown_without_Close" }; int k; (void)arg;
    for (k = 0; k < 7; k++) if (CASE("%s", n[k])) {
        IMFSampleGrabberSinkCallbackVtbl vt = gb_vt; IMFSampleGrabberSinkCallback cb = { &vt }; IMFSourceResolver *rs = NULL; MF_OBJECT_TYPE ty; IUnknown *u = NULL; IMFMediaSource *src = NULL; IMFPresentationDescriptor *pd = NULL; IMFStreamDescriptor *sd = NULL; BOOL sel; DWORD c;
        IMFTopology *tp = NULL; IMFTopologyNode *sn = NULL, *on = NULL; IMFMediaType *mt = NULL; IMFActivate *ac = NULL; IMFMediaSession *s = NULL; IMFMediaSink *sink = NULL; PROPVARIANT pv; HRESULT hr = mf(); char o[1200] = ""; int ok; vt.OnShutdown = gb_count;
        if (SUCCEEDED(hr)) hr = MFCreateSourceResolver(&rs);
        if (SUCCEEDED(hr)) hr = IMFSourceResolver_CreateObjectFromURL(rs, g_wav, MF_RESOLUTION_MEDIASOURCE, NULL, &ty, &u);
        if (SUCCEEDED(hr)) hr = IUnknown_QueryInterface(u, &IID_IMFMediaSource, (void **)&src);
        if (SUCCEEDED(hr)) hr = IMFMediaSource_CreatePresentationDescriptor(src, &pd);
        if (SUCCEEDED(hr)) hr = IMFPresentationDescriptor_GetStreamDescriptorByIndex(pd, 0, &sel, &sd);
        if (FAILED(hr)) { g_ret = hr; g_exc = 0; g_err = SEED; ROWST("NOT_REACHED: no source"); NEXT_PROCESS(); }
        MFCreateMediaType(&mt); IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio); IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM); MFCreateSampleGrabberSinkActivate(mt, &cb, &ac); if (k == 1) IMFActivate_SetUINT32(ac, &MF_SAMPLEGRABBERSINK_IGNORE_CLOCK, TRUE);
        MFCreateTopology(&tp); MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &sn); IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_SOURCE, (IUnknown *)src); IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd); IMFTopologyNode_SetUnknown(sn, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd);
        MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &on); IMFTopologyNode_SetObject(on, (IUnknown *)ac); IMFTopology_AddNode(tp, sn); IMFTopology_AddNode(tp, on); IMFTopologyNode_ConnectOutput(sn, 0, on, 0);
        if (k == 5) { hr = IMFActivate_ActivateObject(ac, &IID_IMFMediaSink, (void **)&sink); sprintf(o, "ActivateObject=%08lX ", (unsigned long)hr); }
        MFCreateMediaSession(NULL, &s); IMFMediaSession_SetTopology(s, 0, tp); ok = until(s, MESessionTopologySet, 4000); memset(&pv, 0, sizeof pv); sprintf(o + strlen(o), "TopologySet=%d ", ok);
        if (k < 4 || k == 6) { hr = IMFMediaSession_Start(s, &T_NULL, &pv); ok = until(s, MESessionStarted, 4000); sprintf(o + strlen(o), "Start=%08lX Started=%d ", (unsigned long)hr, ok); }
        if (k < 2) { ok = until(s, MESessionEnded, 5000); sprintf(o + strlen(o), "Ended=%d ", ok); } else if (k < 4 || k == 6) Sleep(500);
        if (k == 3) { IMFMediaSession_Stop(s); ok = until(s, MESessionStopped, 3000); sprintf(o + strlen(o), "Stopped=%d ", ok); }
        sprintf(o + strlen(o), "OnShutdown_calls: before=%ld", gb_downs);
        if (k < 6) { hr = IMFMediaSession_Close(s); ok = until(s, MESessionClosed, 4000); sprintf(o + strlen(o), " after_Close(%08lX,Closed=%d)=%ld", (unsigned long)hr, ok, gb_downs); Sleep(200); sprintf(o + strlen(o), " 200_ms_later=%ld", gb_downs);
            if (!sink) { hr = IMFActivate_ActivateObject(ac, &IID_IMFMediaSink, (void **)&sink); sprintf(o + strlen(o), " ActivateObject_again=%08lX", (unsigned long)hr); }
            if (sink) { hr = IMFMediaSink_GetCharacteristics(sink, &c); sprintf(o + strlen(o), " the_sink's_GetCharacteristics=%08lX", (unsigned long)hr); } }
        hr = IMFMediaSession_Shutdown(s); Sleep(100); sprintf(o + strlen(o), " after_the_session's_Shutdown(%08lX)=%ld", (unsigned long)hr, gb_downs); hr = IMFActivate_ShutdownObject(ac); sprintf(o + strlen(o), " after_ShutdownObject(%08lX)=%ld", (unsigned long)hr, gb_downs);
        if (sink) IMFMediaSink_Release(sink);
        IMFMediaSession_Release(s); IMFTopologyNode_Release(sn); IMFTopologyNode_Release(on); IMFTopology_Release(tp); IMFMediaSource_Shutdown(src); IMFActivate_Release(ac); Sleep(100); sprintf(o + strlen(o), " after_all_Releases=%ld", gb_downs);
        g_ret = 0; g_exc = 0; g_err = SEED; ROWST("%s", o); NEXT_PROCESS();
    }
}

static const Group groups[] = {
    { "held2_env", grp_env, 0, 0, 5000 }, { "eos", grp_eos, 0, 0, 45000 }, { "msclose", grp_msclose, 0, 0, 30000 }, { "procs", grp_procs, 0, 0, 12000 }, { "procs_v6", grp_procs, 1, 0, 10000 }, { "text", grp_text, 0, 0, 6000 }, { "line575", grp_line575, 0, 0, 14000 },
    { "awmsg", grp_awmsg, 0, 0, 16000 },
};
int main(int argc, char **argv) { (void)guarded; (void)t_quiet; (void)groups151; (void)main151; (void)U_VideoInfo; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440held2"); }
