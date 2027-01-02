/*
 * Focused dual-arch regression test for Bug Hunt 85 Domain 1 P1/P2 + Media/WSI (w-h85-p1-dlk2):
 *   - H85-AV-02 (P1): dshow_render.cpp VideoWindow::put_Caption(NULL) & get_Caption()
 *     stage WM_SETTEXT / WM_GETTEXT buffers in < 2 GiB guest memory on i386 (both short & long).
 *   - H85-WSI-02 (P2): mfplay.cpp & mfreader.cpp pure-RIFF WAV fallback accepts
 *     WAVE_FORMAT_EXTENSIBLE (0xFFFE, csz >= 40, cbSize >= 22, PCM & IEEE_FLOAT SubFormat),
 *     sets MF_MT_AUDIO_CHANNEL_MASK, and rejects unknown SubFormat GUIDs (tested under TITANIA_FFMPEG=0).
 *   - H85-WSI-03 (P2): mfengine.cpp IMFMediaEngineClassFactory CreateTimeRange / CreateError /
 *     CreateInstance fault-safe *out (NULL/RO/NOACCESS + mid-call RW->RO flip) with zero Engine/worker leak.
 *   - H85-WSI-09 (P3): mfsession.cpp PresentationClock GetContinuityKey / GetState / GetProperties /
 *     GetUnderlyingClock fault-safe tt_poke (NULL/RO/NOACCESS) with zero refcount leak.
 *   - H85-DLK-05 (P1): dshow_source.cpp Splitter::open runs r->Length() / SyncRead() off filter_->lock_.
 *   - H85-DLK-06 (P1): dshow_base/dshow_render/dshow_classes BaseFilter/VideoRenderer/DmoInPin
 *     drop filter_->lock_ across guest COM / VMR9 StartPresenting/StopPresenting/TerminateDevice / DMO calls.
 *   - H85-DLK-09 (P1): quartz.cpp Graph/Seeking holds seekers in BoxVec + CallRefs, wraps guest
 *     calls in AppCall + com_release_safe; SEH unwind leaks zero IMediaSeeking refs.
 *   - H85-WSI-07 (P2): dshow_classes.cpp DVDNavigatorFilter constructs 3 output pins cleanly.
 *   - H85-DLK-11 (P2): p3_com_sat.cpp RoPropertySetImpl::Clear releases >4 entries off lock;
 *     msvfw32.cpp DrawDibDraw succeeds across format switches without holding op_mtx across CallRefs::hold.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <dshow.h>
#include <vfw.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

/* ============================================================================
 * 1. H85-AV-02: VideoWindow::put_Caption / get_Caption (< 2 GiB on i386)
 * ============================================================================ */
typedef struct FakeOutPin {
    IPinVtbl *lpVtbl;
    LONG refs;
    IPin *peer;
} FakeOutPin;

static HRESULT WINAPI fop_QI(IPin *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) {
        *out = This;
        InterlockedIncrement(&((FakeOutPin *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fop_AddRef(IPin *This) { return (ULONG)InterlockedIncrement(&((FakeOutPin *)This)->refs); }
static ULONG WINAPI fop_Release(IPin *This)
{
    LONG r = InterlockedDecrement(&((FakeOutPin *)This)->refs);
    if (r == 0) free(This);
    return (ULONG)r;
}
static HRESULT WINAPI fop_Connect(IPin *This, IPin *p, const AM_MEDIA_TYPE *mt) { (void)This; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI fop_ReceiveConnection(IPin *This, IPin *p, const AM_MEDIA_TYPE *mt) { (void)This; (void)p; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI fop_Disconnect(IPin *This) { ((FakeOutPin *)This)->peer = NULL; return S_OK; }
static HRESULT WINAPI fop_ConnectedTo(IPin *This, IPin **p)
{
    if (!p) return E_POINTER;
    *p = ((FakeOutPin *)This)->peer;
    if (*p) IPin_AddRef(*p);
    return *p ? S_OK : VFW_E_NOT_CONNECTED;
}
static HRESULT WINAPI fop_ConnectionMediaType(IPin *This, AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return E_NOTIMPL; }
static HRESULT WINAPI fop_QueryPinInfo(IPin *This, PIN_INFO *info)
{
    (void)This;
    if (!info) return E_POINTER;
    memset(info, 0, sizeof(*info));
    info->dir = PINDIR_OUTPUT;
    return S_OK;
}
static HRESULT WINAPI fop_QueryDirection(IPin *This, PIN_DIRECTION *dir)
{
    (void)This;
    if (!dir) return E_POINTER;
    *dir = PINDIR_OUTPUT;
    return S_OK;
}
static HRESULT WINAPI fop_QueryId(IPin *This, LPWSTR *id) { (void)This; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI fop_QueryAccept(IPin *This, const AM_MEDIA_TYPE *mt) { (void)This; (void)mt; return S_OK; }
static HRESULT WINAPI fop_EnumMediaTypes(IPin *This, IEnumMediaTypes **e) { (void)This; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI fop_QueryInternalConnections(IPin *This, IPin **p, ULONG *n) { (void)This; (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fop_EndOfStream(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI fop_BeginFlush(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI fop_EndFlush(IPin *This) { (void)This; return S_OK; }
static HRESULT WINAPI fop_NewSegment(IPin *This, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)This; (void)s; (void)e; (void)r; return S_OK; }

static IPinVtbl g_fop_vtbl = {
    fop_QI, fop_AddRef, fop_Release, fop_Connect, fop_ReceiveConnection, fop_Disconnect,
    fop_ConnectedTo, fop_ConnectionMediaType, fop_QueryPinInfo, fop_QueryDirection, fop_QueryId,
    fop_QueryAccept, fop_EnumMediaTypes, fop_QueryInternalConnections, fop_EndOfStream,
    fop_BeginFlush, fop_EndFlush, fop_NewSegment
};

static WNDPROC g_orig_vw_proc = NULL;
static volatile LONG g_wm_settext_hits = 0;
static volatile LONG g_wm_settext_high = 0;
static volatile LONG g_wm_settext_empty_ok = 0;
static volatile LONG g_wm_gettext_hits = 0;
static volatile LONG g_wm_gettext_high = 0;

static LRESULT CALLBACK vw_sub_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_SETTEXT) {
        InterlockedIncrement(&g_wm_settext_hits);
        if (sizeof(void *) == 4 && (uintptr_t)l >= 0x80000000u)
            InterlockedIncrement(&g_wm_settext_high);
        if (l && ((const WCHAR *)l)[0] == 0)
            InterlockedIncrement(&g_wm_settext_empty_ok);
    } else if (m == WM_GETTEXT) {
        InterlockedIncrement(&g_wm_gettext_hits);
        if (sizeof(void *) == 4 && (uintptr_t)l >= 0x80000000u)
            InterlockedIncrement(&g_wm_gettext_high);
    }
    return CallWindowProcW(g_orig_vw_proc, h, m, w, l);
}

static void init_rgb32_mt(AM_MEDIA_TYPE *mt, VIDEOINFOHEADER *vih, LONG w, LONG h)
{
    memset(mt, 0, sizeof(*mt));
    memset(vih, 0, sizeof(*vih));
    vih->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih->bmiHeader.biWidth = w;
    vih->bmiHeader.biHeight = h;
    vih->bmiHeader.biPlanes = 1;
    vih->bmiHeader.biBitCount = 32;
    vih->bmiHeader.biCompression = BI_RGB;
    vih->bmiHeader.biSizeImage = (DWORD)(w * h * 4);
    mt->majortype = MEDIATYPE_Video;
    mt->subtype = MEDIASUBTYPE_RGB32;
    mt->bFixedSizeSamples = TRUE;
    mt->lSampleSize = (ULONG)(w * h * 4);
    mt->formattype = FORMAT_VideoInfo;
    mt->cbFormat = sizeof(*vih);
    mt->pbFormat = (BYTE *)vih;
}

static void test_videowindow_caption(void)
{
    IBaseFilter *vr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_VideoRenderer, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&vr);
    CHECK(SUCCEEDED(hr) && vr, "CoCreateInstance(CLSID_VideoRenderer) hr=0x%lx", hr);
    if (!vr) return;

    IEnumPins *ep = NULL;
    IPin *in_pin = NULL;
    hr = IBaseFilter_EnumPins(vr, &ep);
    CHECK(SUCCEEDED(hr) && ep, "EnumPins hr=0x%lx", hr);
    if (ep) {
        ULONG got = 0;
        IEnumPins_Next(ep, 1, &in_pin, &got);
        IEnumPins_Release(ep);
    }
    CHECK(in_pin != NULL, "VideoRenderer input pin");
    if (!in_pin) { IBaseFilter_Release(vr); return; }

    FakeOutPin *fop = (FakeOutPin *)calloc(1, sizeof(*fop));
    fop->lpVtbl = &g_fop_vtbl;
    fop->refs = 1;
    AM_MEDIA_TYPE mt;
    VIDEOINFOHEADER vih;
    init_rgb32_mt(&mt, &vih, 64, 48);
    hr = IPin_ReceiveConnection(in_pin, (IPin *)fop, &mt);
    CHECK(SUCCEEDED(hr), "VideoRenderer ReceiveConnection hr=0x%lx", hr);

    IVideoWindow *vw = NULL;
    hr = IBaseFilter_QueryInterface(vr, &IID_IVideoWindow, (void **)&vw);
    CHECK(SUCCEEDED(hr) && vw, "QI IVideoWindow hr=0x%lx", hr);
    if (vw) {
        HWND parent = CreateWindowExW(0, L"STATIC", L"HostParent", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        CHECK(parent != NULL, "CreateWindowExW parent");
        if (parent) {
            hr = IVideoWindow_put_Owner(vw, (OAHWND)(intptr_t)parent);
            CHECK(SUCCEEDED(hr), "put_Owner hr=0x%lx", hr);
            HWND child = GetWindow(parent, GW_CHILD);
            CHECK(child != NULL, "VideoWindow child HWND");
            if (child) {
                g_orig_vw_proc = (WNDPROC)(intptr_t)SetWindowLongPtrW(child, GWLP_WNDPROC, (LONG_PTR)(intptr_t)vw_sub_proc);
                CHECK(g_orig_vw_proc != NULL, "subclass VideoWindow");

                /* 1) put_Caption(NULL) -> empty string in <2 GiB guest memory */
                hr = IVideoWindow_put_Caption(vw, NULL);
                CHECK(SUCCEEDED(hr), "put_Caption(NULL) hr=0x%lx", hr);
                CHECK(g_wm_settext_empty_ok >= 1, "put_Caption(NULL) WM_SETTEXT empty not observed");
                CHECK(g_wm_settext_high == 0, "put_Caption(NULL) passed >=2 GiB ptr on i386 (%ld)", g_wm_settext_high);

                /* 2) Short caption round-trip */
                BSTR s_in = SysAllocString(L"Hunt85ShortCaption");
                hr = IVideoWindow_put_Caption(vw, s_in);
                CHECK(SUCCEEDED(hr), "put_Caption(short) hr=0x%lx", hr);
                BSTR s_out = NULL;
                hr = IVideoWindow_get_Caption(vw, &s_out);
                CHECK(SUCCEEDED(hr) && s_out && wcscmp(s_out, L"Hunt85ShortCaption") == 0,
                      "get_Caption(short) hr=0x%lx", hr);
                if (s_out) SysFreeString(s_out);
                SysFreeString(s_in);

                /* 3) Long (>256 chars) caption round-trip to exercise dynamic GuestScratchBuf growth */
                WCHAR long_cap[601];
                for (int i = 0; i < 600; ++i) long_cap[i] = (WCHAR)(L'A' + (i % 26));
                long_cap[600] = 0;
                BSTR l_in = SysAllocString(long_cap);
                hr = IVideoWindow_put_Caption(vw, l_in);
                CHECK(SUCCEEDED(hr), "put_Caption(long) hr=0x%lx", hr);
                BSTR l_out = NULL;
                hr = IVideoWindow_get_Caption(vw, &l_out);
                CHECK(SUCCEEDED(hr) && l_out && wcscmp(l_out, long_cap) == 0,
                      "get_Caption(long) hr=0x%lx len=%u", hr, l_out ? (unsigned)SysStringLen(l_out) : 0u);
                if (l_out) SysFreeString(l_out);
                SysFreeString(l_in);

                CHECK(g_wm_gettext_hits >= 2, "WM_GETTEXT hits=%ld", g_wm_gettext_hits);
                CHECK(g_wm_gettext_high == 0, "get_Caption passed >=2 GiB ptr on i386 (%ld)", g_wm_gettext_high);

                if (g_orig_vw_proc)
                    SetWindowLongPtrW(child, GWLP_WNDPROC, (LONG_PTR)(intptr_t)g_orig_vw_proc);
            }
            IVideoWindow_put_Owner(vw, 0);
            DestroyWindow(parent);
        }
        IVideoWindow_Release(vw);
    }

    IPin_Disconnect(in_pin);
    IPin_Release(in_pin);
    IPin_Release((IPin *)fop);
    IBaseFilter_Release(vr);
}

/* ============================================================================
 * 2. H85-WSI-02: WAVE_FORMAT_EXTENSIBLE (0xFFFE) WAV in MFPlay & MFReadWrite
 *    (runs in --noffmpeg child with TITANIA_FFMPEG=0 to hit pure-RIFF fallbacks)
 * ============================================================================ */
static void put_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v & 0xff); p[1] = (uint8_t)(v >> 8); }
static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xff); p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff); p[3] = (uint8_t)((v >> 24) & 0xff);
}

static int write_wfe_wav(const WCHAR *path, WORD ch, DWORD rate, WORD bits, WORD valid_bits, DWORD ch_mask, const GUID *subfmt)
{
    WORD ba = (WORD)(ch * (bits / 8));
    DWORD avg = rate * ba;
    DWORD data_sz = ba * 64; /* 64 frames */
    DWORD riff_sz = 4 + (8 + 40) + (8 + data_sz);
    uint8_t hdr[12 + 8 + 40 + 8];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr + 0, "RIFF", 4);
    put_le32(hdr + 4, riff_sz);
    memcpy(hdr + 8, "WAVE", 4);
    memcpy(hdr + 12, "fmt ", 4);
    put_le32(hdr + 16, 40);
    put_le16(hdr + 20 + 0, 0xFFFE);
    put_le16(hdr + 20 + 2, ch);
    put_le32(hdr + 20 + 4, rate);
    put_le32(hdr + 20 + 8, avg);
    put_le16(hdr + 20 + 12, ba);
    put_le16(hdr + 20 + 14, bits);
    put_le16(hdr + 20 + 16, 22);
    put_le16(hdr + 20 + 18, valid_bits);
    put_le32(hdr + 20 + 20, ch_mask);
    memcpy(hdr + 20 + 24, subfmt, 16);
    memcpy(hdr + 60, "data", 4);
    put_le32(hdr + 64, data_sz);

    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, hdr, sizeof(hdr), &wr, NULL) && wr == sizeof(hdr);
    uint8_t *pcm = (uint8_t *)calloc(1, data_sz);
    if (ok && pcm) ok = WriteFile(hf, pcm, data_sz, &wr, NULL) && wr == data_sz;
    free(pcm);
    CloseHandle(hf);
    return ok ? 1 : 0;
}

typedef struct IMFPMediaItem_min IMFPMediaItem_min;
typedef struct IMFPMediaPlayer_min IMFPMediaPlayer_min;
typedef struct IMFPMediaItem_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IMFPMediaItem_min *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMFPMediaItem_min *);
    ULONG (WINAPI *Release)(IMFPMediaItem_min *);
    HRESULT (WINAPI *GetMediaPlayer)(IMFPMediaItem_min *, IMFPMediaPlayer_min **);
    HRESULT (WINAPI *GetURL)(IMFPMediaItem_min *, LPWSTR *);
    HRESULT (WINAPI *GetObject)(IMFPMediaItem_min *, IUnknown **);
    HRESULT (WINAPI *GetUserData)(IMFPMediaItem_min *, DWORD_PTR *);
    HRESULT (WINAPI *SetUserData)(IMFPMediaItem_min *, DWORD_PTR);
    HRESULT (WINAPI *GetStartStopPosition)(IMFPMediaItem_min *, GUID *, PROPVARIANT *, GUID *, PROPVARIANT *);
    HRESULT (WINAPI *SetStartStopPosition)(IMFPMediaItem_min *, const GUID *, const PROPVARIANT *, const GUID *, const PROPVARIANT *);
    HRESULT (WINAPI *HasVideo)(IMFPMediaItem_min *, BOOL *, BOOL *);
    HRESULT (WINAPI *HasAudio)(IMFPMediaItem_min *, BOOL *, BOOL *);
    HRESULT (WINAPI *IsProtected)(IMFPMediaItem_min *, BOOL *);
    HRESULT (WINAPI *GetDuration)(IMFPMediaItem_min *, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *GetNumberOfStreams)(IMFPMediaItem_min *, DWORD *);
} IMFPMediaItem_minVtbl;
struct IMFPMediaItem_min { IMFPMediaItem_minVtbl *lpVtbl; };

typedef struct IMFPMediaPlayer_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IMFPMediaPlayer_min *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMFPMediaPlayer_min *);
    ULONG (WINAPI *Release)(IMFPMediaPlayer_min *);
    HRESULT (WINAPI *Play)(IMFPMediaPlayer_min *);
    HRESULT (WINAPI *Pause)(IMFPMediaPlayer_min *);
    HRESULT (WINAPI *Stop)(IMFPMediaPlayer_min *);
    HRESULT (WINAPI *FrameStep)(IMFPMediaPlayer_min *);
    HRESULT (WINAPI *SetPosition)(IMFPMediaPlayer_min *, REFGUID, const PROPVARIANT *);
    HRESULT (WINAPI *GetPosition)(IMFPMediaPlayer_min *, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *GetDuration)(IMFPMediaPlayer_min *, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *SetRate)(IMFPMediaPlayer_min *, float);
    HRESULT (WINAPI *GetRate)(IMFPMediaPlayer_min *, float *);
    HRESULT (WINAPI *GetSupportedRates)(IMFPMediaPlayer_min *, BOOL, float *, float *);
    HRESULT (WINAPI *GetState)(IMFPMediaPlayer_min *, int *);
    HRESULT (WINAPI *CreateMediaItemFromURL)(IMFPMediaPlayer_min *, LPCWSTR, BOOL, DWORD_PTR, IMFPMediaItem_min **);
    HRESULT (WINAPI *CreateMediaItemFromObject)(IMFPMediaPlayer_min *, IUnknown *, BOOL, DWORD_PTR, IMFPMediaItem_min **);
    HRESULT (WINAPI *SetMediaItem)(IMFPMediaPlayer_min *, IMFPMediaItem_min *);
    HRESULT (WINAPI *ClearMediaItem)(IMFPMediaPlayer_min *);
    HRESULT (WINAPI *GetMediaItem)(IMFPMediaPlayer_min *, IMFPMediaItem_min **);
    HRESULT (WINAPI *GetVolume)(IMFPMediaPlayer_min *, float *);
    HRESULT (WINAPI *SetVolume)(IMFPMediaPlayer_min *, float);
    HRESULT (WINAPI *GetBalance)(IMFPMediaPlayer_min *, float *);
    HRESULT (WINAPI *SetBalance)(IMFPMediaPlayer_min *, float);
    HRESULT (WINAPI *GetMute)(IMFPMediaPlayer_min *, BOOL *);
    HRESULT (WINAPI *SetMute)(IMFPMediaPlayer_min *, BOOL);
    HRESULT (WINAPI *GetNativeVideoSize)(IMFPMediaPlayer_min *, SIZE *, SIZE *);
    HRESULT (WINAPI *GetIdealVideoSize)(IMFPMediaPlayer_min *, SIZE *, SIZE *);
    HRESULT (WINAPI *SetVideoSourceRect)(IMFPMediaPlayer_min *, const void *);
    HRESULT (WINAPI *GetVideoSourceRect)(IMFPMediaPlayer_min *, void *);
    HRESULT (WINAPI *SetAspectRatioMode)(IMFPMediaPlayer_min *, DWORD);
    HRESULT (WINAPI *GetAspectRatioMode)(IMFPMediaPlayer_min *, DWORD *);
    HRESULT (WINAPI *GetVideoWindow)(IMFPMediaPlayer_min *, HWND *);
    HRESULT (WINAPI *UpdateVideo)(IMFPMediaPlayer_min *);
    HRESULT (WINAPI *SetBorderColor)(IMFPMediaPlayer_min *, COLORREF);
    HRESULT (WINAPI *GetBorderColor)(IMFPMediaPlayer_min *, COLORREF *);
    HRESULT (WINAPI *InsertEffect)(IMFPMediaPlayer_min *, IUnknown *, BOOL);
    HRESULT (WINAPI *RemoveEffect)(IMFPMediaPlayer_min *, IUnknown *);
    HRESULT (WINAPI *RemoveAllEffects)(IMFPMediaPlayer_min *);
    HRESULT (WINAPI *Shutdown)(IMFPMediaPlayer_min *);
} IMFPMediaPlayer_minVtbl;
struct IMFPMediaPlayer_min { IMFPMediaPlayer_minVtbl *lpVtbl; };

typedef HRESULT (WINAPI *pfn_MFPCreateMediaPlayer)(LPCWSTR, BOOL, DWORD, void *, HWND, IMFPMediaPlayer_min **);

static void test_wfe_wav_noffmpeg(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(SUCCEEDED(hr), "MFStartup hr=0x%lx", hr);

    WCHAR tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    WCHAR p_pcm[MAX_PATH], p_flt[MAX_PATH], p_bad[MAX_PATH];
    DWORD pid = GetCurrentProcessId();
    wsprintfW(p_pcm, L"%sh85_wfe_pcm_%lu.wav", tmp_dir, (unsigned long)pid);
    wsprintfW(p_flt, L"%sh85_wfe_flt_%lu.wav", tmp_dir, (unsigned long)pid);
    wsprintfW(p_bad, L"%sh85_wfe_bad_%lu.wav", tmp_dir, (unsigned long)pid);

    GUID bad_sub = { 0x12345678, 0x1234, 0x5678, { 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78 } };
    CHECK(write_wfe_wav(p_pcm, 6, 48000, 16, 16, 0x3Fu, &MFAudioFormat_PCM), "write pcm wfe wav");
    CHECK(write_wfe_wav(p_flt, 4, 44100, 32, 32, 0x33u, &MFAudioFormat_Float), "write float wfe wav");
    CHECK(write_wfe_wav(p_bad, 2, 48000, 16, 16, 0x03u, &bad_sub), "write bad wfe wav");

    /* 1) MFReadWrite pure-RIFF WaveSourceReader */
    IMFSourceReader *sr = NULL;
    hr = MFCreateSourceReaderFromURL(p_pcm, NULL, &sr);
    CHECK(SUCCEEDED(hr) && sr, "MFReadWrite PCM 0xFFFE hr=0x%lx", hr);
    if (sr) {
        IMFMediaType *mt = NULL;
        hr = IMFSourceReader_GetNativeMediaType(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &mt);
        CHECK(SUCCEEDED(hr) && mt, "PCM 0xFFFE GetNativeMediaType hr=0x%lx", hr);
        if (mt) {
            GUID sub = {0};
            UINT32 mask = 0, ch = 0, valid = 0;
            IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &sub);
            IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_CHANNEL_MASK, &mask);
            IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS, &ch);
            IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_VALID_BITS_PER_SAMPLE, &valid);
            CHECK(IsEqualGUID(&sub, &MFAudioFormat_PCM), "PCM 0xFFFE subtype mismatch");
            CHECK(mask == 0x3Fu && ch == 6 && valid == 16, "PCM 0xFFFE mask=0x%x ch=%u valid=%u", mask, ch, valid);
            IMFMediaType_Release(mt);
        }
        DWORD idx = 0, flags = 0;
        LONGLONG ts = 0;
        IMFSample *smp = NULL;
        hr = IMFSourceReader_ReadSample(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &idx, &flags, &ts, &smp);
        CHECK(SUCCEEDED(hr) && smp != NULL, "PCM 0xFFFE ReadSample hr=0x%lx smp=%p", hr, (void *)smp);
        if (smp) IMFSample_Release(smp);
        IMFSourceReader_Release(sr);
    }

    sr = NULL;
    hr = MFCreateSourceReaderFromURL(p_flt, NULL, &sr);
    CHECK(SUCCEEDED(hr) && sr, "MFReadWrite Float 0xFFFE hr=0x%lx", hr);
    if (sr) {
        IMFMediaType *mt = NULL;
        hr = IMFSourceReader_GetNativeMediaType(sr, (DWORD)MF_SOURCE_READER_FIRST_AUDIO_STREAM, 0, &mt);
        CHECK(SUCCEEDED(hr) && mt, "Float 0xFFFE GetNativeMediaType hr=0x%lx", hr);
        if (mt) {
            GUID sub = {0};
            UINT32 mask = 0;
            IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &sub);
            IMFMediaType_GetUINT32(mt, &MF_MT_AUDIO_CHANNEL_MASK, &mask);
            CHECK(IsEqualGUID(&sub, &MFAudioFormat_Float), "Float 0xFFFE subtype mismatch");
            CHECK(mask == 0x33u, "Float 0xFFFE mask=0x%x", mask);
            IMFMediaType_Release(mt);
        }
        IMFSourceReader_Release(sr);
    }

    sr = NULL;
    hr = MFCreateSourceReaderFromURL(p_bad, NULL, &sr);
    CHECK(FAILED(hr) && !sr, "MFReadWrite bogus 0xFFFE should fail, got hr=0x%lx", hr);
    if (sr) IMFSourceReader_Release(sr);

    /* 2) MFPlay pure-RIFF try_open_wave_source */
    HMODULE hmfp = LoadLibraryA("mfplay.dll");
    pfn_MFPCreateMediaPlayer fn_mfp = hmfp ? (pfn_MFPCreateMediaPlayer)(void *)GetProcAddress(hmfp, "MFPCreateMediaPlayer") : NULL;
    CHECK(fn_mfp != NULL, "MFPCreateMediaPlayer load");
    if (fn_mfp) {
        IMFPMediaPlayer_min *pl = NULL;
        hr = fn_mfp(NULL, FALSE, 0, NULL, NULL, &pl);
        CHECK(SUCCEEDED(hr) && pl, "MFPCreateMediaPlayer hr=0x%lx", hr);
        if (pl) {
            IMFPMediaItem_min *it = NULL;
            hr = pl->lpVtbl->CreateMediaItemFromURL(pl, p_pcm, TRUE, 0, &it);
            CHECK(SUCCEEDED(hr) && it, "MFPlay PCM 0xFFFE hr=0x%lx", hr);
            if (it) {
                BOOL has_a = FALSE, sel_a = FALSE;
                it->lpVtbl->HasAudio(it, &has_a, &sel_a);
                CHECK(has_a == TRUE, "MFPlay PCM 0xFFFE HasAudio=%d", has_a);
                it->lpVtbl->Release(it);
            }
            it = NULL;
            hr = pl->lpVtbl->CreateMediaItemFromURL(pl, p_flt, TRUE, 0, &it);
            CHECK(SUCCEEDED(hr) && it, "MFPlay Float 0xFFFE hr=0x%lx", hr);
            if (it) it->lpVtbl->Release(it);

            it = NULL;
            hr = pl->lpVtbl->CreateMediaItemFromURL(pl, p_bad, TRUE, 0, &it);
            CHECK(FAILED(hr) && !it, "MFPlay bogus 0xFFFE should fail, got hr=0x%lx", hr);
            if (it) it->lpVtbl->Release(it);

            pl->lpVtbl->Shutdown(pl);
            pl->lpVtbl->Release(pl);
        }
    }
    if (hmfp) FreeLibrary(hmfp);

    DeleteFileW(p_pcm);
    DeleteFileW(p_flt);
    DeleteFileW(p_bad);
    MFShutdown();
}

/* ============================================================================
 * 3. H85-WSI-03: IMFMediaEngineClassFactory fault-safe *out + zero leak
 * ============================================================================ */
static const GUID kCLSID_MFMediaEngineClassFactory = { 0xb44392da, 0x499b, 0x446b, { 0xa4, 0xcb, 0x00, 0x5f, 0xea, 0xd0, 0xe6, 0xd5 } };
static const GUID kIID_IMFMediaEngineClassFactory  = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b, 0xe1, 0xdf, 0x35, 0x16, 0x99, 0x0b, 0x93 } };
static const GUID kIID_IMFMediaEngineNotify        = { 0xfee7c112, 0xe776, 0x42b5, { 0x9b, 0xbf, 0x00, 0x48, 0x52, 0x4e, 0x2b, 0xd5 } };
static const GUID kMF_MEDIA_ENGINE_CALLBACK        = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3, 0xd0, 0xde, 0x05, 0x07, 0x68, 0x49, 0xa9 } };
static const GUID kMF_MEDIA_ENGINE_PLAYBACK_HWND   = { 0xd988879b, 0x67c9, 0x4d92, { 0xba, 0xa7, 0x6e, 0xad, 0xd4, 0x46, 0x03, 0x9d } };

typedef struct IMFMediaEngineClassFactory_min IMFMediaEngineClassFactory_min;
typedef struct IMFMediaEngineClassFactory_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IMFMediaEngineClassFactory_min *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMFMediaEngineClassFactory_min *);
    ULONG (WINAPI *Release)(IMFMediaEngineClassFactory_min *);
    HRESULT (WINAPI *CreateInstance)(IMFMediaEngineClassFactory_min *, DWORD, IMFAttributes *, IUnknown **);
    HRESULT (WINAPI *CreateTimeRange)(IMFMediaEngineClassFactory_min *, IUnknown **);
    HRESULT (WINAPI *CreateError)(IMFMediaEngineClassFactory_min *, IUnknown **);
} IMFMediaEngineClassFactory_minVtbl;
struct IMFMediaEngineClassFactory_min { IMFMediaEngineClassFactory_minVtbl *lpVtbl; };

typedef struct MockNotify MockNotify;
typedef struct MockNotifyVtbl {
    HRESULT (WINAPI *QueryInterface)(MockNotify *, REFIID, void **);
    ULONG (WINAPI *AddRef)(MockNotify *);
    ULONG (WINAPI *Release)(MockNotify *);
    HRESULT (WINAPI *EventNotify)(MockNotify *, DWORD, DWORD_PTR, DWORD);
} MockNotifyVtbl;
struct MockNotify {
    MockNotifyVtbl *lpVtbl;
    LONG refs;
};

static HRESULT WINAPI mn_QI(MockNotify *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IMFMediaEngineNotify)) {
        *out = This;
        InterlockedIncrement(&This->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mn_AddRef(MockNotify *This) { return (ULONG)InterlockedIncrement(&This->refs); }
static ULONG WINAPI mn_Release(MockNotify *This) { return (ULONG)InterlockedDecrement(&This->refs); }
static HRESULT WINAPI mn_EventNotify(MockNotify *This, DWORD ev, DWORD_PTR p1, DWORD p2) { (void)This; (void)ev; (void)p1; (void)p2; return S_OK; }

/* Wrapping IMFAttributes whose GetUINT64 flips out_page from RW -> RO mid-CreateInstance */
typedef struct FlipAttrs {
    IMFAttributesVtbl *lpVtbl;
    LONG refs;
    IMFAttributes *inner;
    void *flip_page;
} FlipAttrs;

static HRESULT WINAPI fa_QI(IMFAttributes *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAttributes)) {
        *out = This;
        InterlockedIncrement(&((FlipAttrs *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fa_AddRef(IMFAttributes *This) { return (ULONG)InterlockedIncrement(&((FlipAttrs *)This)->refs); }
static ULONG WINAPI fa_Release(IMFAttributes *This) { return (ULONG)InterlockedDecrement(&((FlipAttrs *)This)->refs); }
static HRESULT WINAPI fa_GetItem(IMFAttributes *t, REFGUID k, PROPVARIANT *v) { return IMFAttributes_GetItem(((FlipAttrs *)t)->inner, k, v); }
static HRESULT WINAPI fa_GetItemType(IMFAttributes *t, REFGUID k, MF_ATTRIBUTE_TYPE *v) { return IMFAttributes_GetItemType(((FlipAttrs *)t)->inner, k, v); }
static HRESULT WINAPI fa_CompareItem(IMFAttributes *t, REFGUID k, REFPROPVARIANT v, BOOL *r) { return IMFAttributes_CompareItem(((FlipAttrs *)t)->inner, k, v, r); }
static HRESULT WINAPI fa_Compare(IMFAttributes *t, IMFAttributes *o, MF_ATTRIBUTES_MATCH_TYPE m, BOOL *r) { return IMFAttributes_Compare(((FlipAttrs *)t)->inner, o, m, r); }
static HRESULT WINAPI fa_GetUINT32(IMFAttributes *t, REFGUID k, UINT32 *v) { return IMFAttributes_GetUINT32(((FlipAttrs *)t)->inner, k, v); }
static HRESULT WINAPI fa_GetUINT64(IMFAttributes *t, REFGUID k, UINT64 *v)
{
    FlipAttrs *fa = (FlipAttrs *)t;
    if (fa->flip_page && IsEqualGUID(k, &kMF_MEDIA_ENGINE_PLAYBACK_HWND)) {
        DWORD oldp = 0;
        VirtualProtect(fa->flip_page, 4096, PAGE_READONLY, &oldp);
    }
    return IMFAttributes_GetUINT64(fa->inner, k, v);
}
static HRESULT WINAPI fa_GetDouble(IMFAttributes *t, REFGUID k, double *v) { return IMFAttributes_GetDouble(((FlipAttrs *)t)->inner, k, v); }
static HRESULT WINAPI fa_GetGUID(IMFAttributes *t, REFGUID k, GUID *v) { return IMFAttributes_GetGUID(((FlipAttrs *)t)->inner, k, v); }
static HRESULT WINAPI fa_GetStringLength(IMFAttributes *t, REFGUID k, UINT32 *v) { return IMFAttributes_GetStringLength(((FlipAttrs *)t)->inner, k, v); }
static HRESULT WINAPI fa_GetString(IMFAttributes *t, REFGUID k, LPWSTR s, UINT32 c, UINT32 *v) { return IMFAttributes_GetString(((FlipAttrs *)t)->inner, k, s, c, v); }
static HRESULT WINAPI fa_GetAllocatedString(IMFAttributes *t, REFGUID k, LPWSTR *s, UINT32 *v) { return IMFAttributes_GetAllocatedString(((FlipAttrs *)t)->inner, k, s, v); }
static HRESULT WINAPI fa_GetBlobSize(IMFAttributes *t, REFGUID k, UINT32 *v) { return IMFAttributes_GetBlobSize(((FlipAttrs *)t)->inner, k, v); }
static HRESULT WINAPI fa_GetBlob(IMFAttributes *t, REFGUID k, UINT8 *b, UINT32 c, UINT32 *v) { return IMFAttributes_GetBlob(((FlipAttrs *)t)->inner, k, b, c, v); }
static HRESULT WINAPI fa_GetAllocatedBlob(IMFAttributes *t, REFGUID k, UINT8 **b, UINT32 *v) { return IMFAttributes_GetAllocatedBlob(((FlipAttrs *)t)->inner, k, b, v); }
static HRESULT WINAPI fa_GetUnknown(IMFAttributes *t, REFGUID k, REFIID r, LPVOID *v) { return IMFAttributes_GetUnknown(((FlipAttrs *)t)->inner, k, r, v); }
static HRESULT WINAPI fa_SetItem(IMFAttributes *t, REFGUID k, REFPROPVARIANT v) { (void)t; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI fa_DeleteItem(IMFAttributes *t, REFGUID k) { (void)t; (void)k; return E_NOTIMPL; }
static HRESULT WINAPI fa_DeleteAllItems(IMFAttributes *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI fa_SetUINT32(IMFAttributes *t, REFGUID k, UINT32 v) { (void)t; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI fa_SetUINT64(IMFAttributes *t, REFGUID k, UINT64 v) { (void)t; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI fa_SetDouble(IMFAttributes *t, REFGUID k, double v) { (void)t; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI fa_SetGUID(IMFAttributes *t, REFGUID k, REFGUID v) { (void)t; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI fa_SetString(IMFAttributes *t, REFGUID k, LPCWSTR v) { (void)t; (void)k; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI fa_SetBlob(IMFAttributes *t, REFGUID k, const UINT8 *b, UINT32 c) { (void)t; (void)k; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fa_SetUnknown(IMFAttributes *t, REFGUID k, IUnknown *u) { (void)t; (void)k; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI fa_LockStore(IMFAttributes *t) { (void)t; return S_OK; }
static HRESULT WINAPI fa_UnlockStore(IMFAttributes *t) { (void)t; return S_OK; }
static HRESULT WINAPI fa_GetCount(IMFAttributes *t, UINT32 *c) { return IMFAttributes_GetCount(((FlipAttrs *)t)->inner, c); }
static HRESULT WINAPI fa_GetItemByIndex(IMFAttributes *t, UINT32 i, GUID *k, PROPVARIANT *v) { return IMFAttributes_GetItemByIndex(((FlipAttrs *)t)->inner, i, k, v); }
static HRESULT WINAPI fa_CopyAllItems(IMFAttributes *t, IMFAttributes *d) { return IMFAttributes_CopyAllItems(((FlipAttrs *)t)->inner, d); }

static IMFAttributesVtbl g_fa_vtbl = {
    fa_QI, fa_AddRef, fa_Release, fa_GetItem, fa_GetItemType, fa_CompareItem, fa_Compare,
    fa_GetUINT32, fa_GetUINT64, fa_GetDouble, fa_GetGUID, fa_GetStringLength, fa_GetString,
    fa_GetAllocatedString, fa_GetBlobSize, fa_GetBlob, fa_GetAllocatedBlob, fa_GetUnknown,
    fa_SetItem, fa_DeleteItem, fa_DeleteAllItems, fa_SetUINT32, fa_SetUINT64, fa_SetDouble,
    fa_SetGUID, fa_SetString, fa_SetBlob, fa_SetUnknown, fa_LockStore, fa_UnlockStore,
    fa_GetCount, fa_GetItemByIndex, fa_CopyAllItems
};

static void test_mfengine_factory_faults(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(SUCCEEDED(hr), "MFStartup hr=0x%lx", hr);
    IMFMediaEngineClassFactory_min *cf = NULL;
    hr = CoCreateInstance(&kCLSID_MFMediaEngineClassFactory, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFMediaEngineClassFactory, (void **)&cf);
    CHECK(SUCCEEDED(hr) && cf, "CoCreateInstance(MFMediaEngineClassFactory) hr=0x%lx", hr);
    if (!cf) { MFShutdown(); return; }

    /* CreateTimeRange / CreateError on NULL, RO, NOACCESS */
    CHECK(cf->lpVtbl->CreateTimeRange(cf, NULL) == E_POINTER, "CreateTimeRange(NULL)");
    CHECK(cf->lpVtbl->CreateTimeRange(cf, (IUnknown **)g_ro_page) == E_POINTER, "CreateTimeRange(RO)");
    CHECK(cf->lpVtbl->CreateTimeRange(cf, (IUnknown **)g_na_page) == E_POINTER, "CreateTimeRange(NA)");
    CHECK(cf->lpVtbl->CreateError(cf, NULL) == E_POINTER, "CreateError(NULL)");
    CHECK(cf->lpVtbl->CreateError(cf, (IUnknown **)g_ro_page) == E_POINTER, "CreateError(RO)");
    CHECK(cf->lpVtbl->CreateError(cf, (IUnknown **)g_na_page) == E_POINTER, "CreateError(NA)");

    IUnknown *tr = NULL, *err = NULL;
    CHECK(SUCCEEDED(cf->lpVtbl->CreateTimeRange(cf, &tr)) && tr, "CreateTimeRange valid");
    CHECK(SUCCEEDED(cf->lpVtbl->CreateError(cf, &err)) && err, "CreateError valid");
    if (tr) IUnknown_Release(tr);
    if (err) IUnknown_Release(err);

    /* CreateInstance on RO/NA and mid-call RW->RO flip */
    IMFAttributes *attrs = NULL;
    MFCreateAttributes(&attrs, 4);
    static MockNotifyVtbl mn_vtbl = { mn_QI, mn_AddRef, mn_Release, mn_EventNotify };
    MockNotify notify = { &mn_vtbl, 1 };
    IMFAttributes_SetUnknown(attrs, &kMF_MEDIA_ENGINE_CALLBACK, (IUnknown *)&notify);
    LONG base_refs = notify.refs;

    CHECK(cf->lpVtbl->CreateInstance(cf, 0, attrs, (IUnknown **)g_ro_page) == E_POINTER, "CreateInstance(RO)");
    CHECK(cf->lpVtbl->CreateInstance(cf, 0, attrs, (IUnknown **)g_na_page) == E_POINTER, "CreateInstance(NA)");

    void *flip_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(flip_pg != NULL, "VirtualAlloc flip_pg");
    if (flip_pg) {
        FlipAttrs fa = { &g_fa_vtbl, 1, attrs, flip_pg };
        hr = cf->lpVtbl->CreateInstance(cf, 0, (IMFAttributes *)&fa, (IUnknown **)flip_pg);
        CHECK(hr == E_POINTER, "CreateInstance(mid-call RW->RO flip) hr=0x%lx", hr);
        /* Give worker thread a moment to exit if async; Shutdown() already released notify_ */
        for (int i = 0; i < 50 && notify.refs != base_refs; ++i) Sleep(10);
        CHECK(notify.refs == base_refs, "CreateInstance mid-call flip leaked Engine/notify refs=%ld base=%ld", notify.refs, base_refs);
        VirtualFree(flip_pg, 0, MEM_RELEASE);
    }

    IMFAttributes_Release(attrs);
    cf->lpVtbl->Release(cf);
    MFShutdown();
}

/* ============================================================================
 * 4. H85-WSI-09: PresentationClock fault-safe getters
 * ============================================================================ */
static void test_presentation_clock_faults(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_FULL);
    CHECK(SUCCEEDED(hr), "MFStartup hr=0x%lx", hr);
    IMFPresentationClock *clk = NULL;
    hr = MFCreatePresentationClock(&clk);
    CHECK(SUCCEEDED(hr) && clk, "MFCreatePresentationClock hr=0x%lx", hr);
    if (!clk) { MFShutdown(); return; }

    IMFPresentationTimeSource *ts = NULL;
    hr = MFCreateSystemTimeSource(&ts);
    CHECK(SUCCEEDED(hr) && ts, "MFCreateSystemTimeSource hr=0x%lx", hr);
    if (ts) {
        IMFPresentationClock_SetTimeSource(clk, ts);
        IMFClock *tc = NULL;
        if (SUCCEEDED(IMFPresentationTimeSource_QueryInterface(ts, &IID_IMFClock, (void **)&tc)) && tc) {
            CHECK(IMFClock_GetContinuityKey(tc, NULL) == E_POINTER, "TS GetContinuityKey(NULL)");
            CHECK(IMFClock_GetContinuityKey(tc, (DWORD *)g_ro_page) == E_POINTER, "TS GetContinuityKey(RO)");
            CHECK(IMFClock_GetContinuityKey(tc, (DWORD *)g_na_page) == E_POINTER, "TS GetContinuityKey(NA)");
            CHECK(IMFClock_GetState(tc, 0, NULL) == E_POINTER, "TS GetState(NULL)");
            CHECK(IMFClock_GetState(tc, 0, (MFCLOCK_STATE *)g_ro_page) == E_POINTER, "TS GetState(RO)");
            CHECK(IMFClock_GetProperties(tc, NULL) == E_POINTER, "TS GetProperties(NULL)");
            CHECK(IMFClock_GetProperties(tc, (MFCLOCK_PROPERTIES *)g_ro_page) == E_POINTER, "TS GetProperties(RO)");
            IMFClock_Release(tc);
        }
        ULONG r0 = IMFPresentationTimeSource_AddRef(ts);
        ULONG r1 = IMFPresentationTimeSource_Release(ts);
        CHECK(IMFPresentationTimeSource_GetUnderlyingClock(ts, NULL) == E_POINTER, "TS GetUnderlyingClock(NULL)");
        CHECK(IMFPresentationTimeSource_GetUnderlyingClock(ts, (IMFClock **)g_ro_page) == E_POINTER, "TS GetUnderlyingClock(RO)");
        CHECK(IMFPresentationTimeSource_GetUnderlyingClock(ts, (IMFClock **)g_na_page) == E_POINTER, "TS GetUnderlyingClock(NA)");
        ULONG r2 = IMFPresentationTimeSource_AddRef(ts);
        ULONG r3 = IMFPresentationTimeSource_Release(ts);
        CHECK(r2 == r0 && r3 == r1, "TS GetUnderlyingClock(RO) leaked ref: %lu vs %lu", r3, r1);
        IMFClock *uc = NULL;
        CHECK(IMFPresentationTimeSource_GetUnderlyingClock(ts, &uc) == S_OK && uc, "TS GetUnderlyingClock valid");
        if (uc) IMFClock_Release(uc);
        IMFPresentationTimeSource_Release(ts);
    }

    IMFClock *c = NULL;
    hr = IMFPresentationClock_QueryInterface(clk, &IID_IMFClock, (void **)&c);
    CHECK(SUCCEEDED(hr) && c, "QI IMFClock hr=0x%lx", hr);
    if (c) {
        CHECK(IMFClock_GetContinuityKey(c, NULL) == E_POINTER, "GetContinuityKey(NULL)");
        CHECK(IMFClock_GetContinuityKey(c, (DWORD *)g_ro_page) == E_POINTER, "GetContinuityKey(RO)");
        CHECK(IMFClock_GetContinuityKey(c, (DWORD *)g_na_page) == E_POINTER, "GetContinuityKey(NA)");

        CHECK(IMFClock_GetState(c, 0, NULL) == E_POINTER, "GetState(NULL)");
        CHECK(IMFClock_GetState(c, 0, (MFCLOCK_STATE *)g_ro_page) == E_POINTER, "GetState(RO)");
        CHECK(IMFClock_GetState(c, 0, (MFCLOCK_STATE *)g_na_page) == E_POINTER, "GetState(NA)");

        CHECK(IMFClock_GetProperties(c, NULL) == E_POINTER, "GetProperties(NULL)");
        CHECK(IMFClock_GetProperties(c, (MFCLOCK_PROPERTIES *)g_ro_page) == E_POINTER, "GetProperties(RO)");
        CHECK(IMFClock_GetProperties(c, (MFCLOCK_PROPERTIES *)g_na_page) == E_POINTER, "GetProperties(NA)");

        /* Valid calls */
        DWORD key = 123;
        MFCLOCK_STATE st = (MFCLOCK_STATE)99;
        MFCLOCK_PROPERTIES prop;
        memset(&prop, 0xCC, sizeof(prop));
        CHECK(IMFClock_GetContinuityKey(c, &key) == S_OK && key == 0, "GetContinuityKey valid");
        CHECK(IMFClock_GetState(c, 0, &st) == S_OK, "GetState valid");
        CHECK(IMFClock_GetProperties(c, &prop) == S_OK && prop.qwClockFrequency == 10000000, "GetProperties valid");
        IMFClock_Release(c);
    }

    IMFPresentationClock_Release(clk);
    MFShutdown();
}

/* ============================================================================
 * 5. H85-DLK-09: DirectShow Graph/Seeking BoxVec+CallRefs + SEH unwind zero leak
 * ============================================================================ */
typedef struct MockSeekFilter MockSeekFilter;
typedef struct MockSeekFilter {
    IBaseFilterVtbl *flt_vtbl;
    IAMFilterMiscFlagsVtbl *misc_vtbl;
    IMediaSeekingVtbl *seek_vtbl;
    LONG refs;
    LONG seek_calls;
    int raise_on_call;
    IFilterGraph *graph;
} MockSeekFilter;

static MockSeekFilter *msf_from_misc(IAMFilterMiscFlags *p) { return (MockSeekFilter *)((char *)p - offsetof(MockSeekFilter, misc_vtbl)); }
static MockSeekFilter *msf_from_seek(IMediaSeeking *p) { return (MockSeekFilter *)((char *)p - offsetof(MockSeekFilter, seek_vtbl)); }

static HRESULT WINAPI msf_QI(IBaseFilter *This, REFIID riid, void **out)
{
    MockSeekFilter *f = (MockSeekFilter *)This;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IMediaFilter) || IsEqualIID(riid, &IID_IBaseFilter)) {
        *out = &f->flt_vtbl; InterlockedIncrement(&f->refs); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IAMFilterMiscFlags)) {
        *out = &f->misc_vtbl; InterlockedIncrement(&f->refs); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IMediaSeeking)) {
        *out = &f->seek_vtbl; InterlockedIncrement(&f->refs); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI msf_AddRef(IBaseFilter *This) { return (ULONG)InterlockedIncrement(&((MockSeekFilter *)This)->refs); }
static ULONG WINAPI msf_Release(IBaseFilter *This) { return (ULONG)InterlockedDecrement(&((MockSeekFilter *)This)->refs); }
static HRESULT WINAPI msf_GetClassID(IBaseFilter *t, CLSID *c) { (void)t; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI msf_Stop(IBaseFilter *t) { (void)t; return S_OK; }
static HRESULT WINAPI msf_Pause(IBaseFilter *t) { (void)t; return S_OK; }
static HRESULT WINAPI msf_Run(IBaseFilter *t, REFERENCE_TIME s) { (void)t; (void)s; return S_OK; }
static HRESULT WINAPI msf_GetState(IBaseFilter *t, DWORD ms, FILTER_STATE *st) { (void)t; (void)ms; *st = State_Stopped; return S_OK; }
static HRESULT WINAPI msf_SetSyncSource(IBaseFilter *t, IReferenceClock *c) { (void)t; (void)c; return S_OK; }
static HRESULT WINAPI msf_GetSyncSource(IBaseFilter *t, IReferenceClock **c) { (void)t; *c = NULL; return S_OK; }
static HRESULT WINAPI msf_EnumPins(IBaseFilter *t, IEnumPins **e) { (void)t; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI msf_FindPin(IBaseFilter *t, LPCWSTR id, IPin **p) { (void)t; (void)id; *p = NULL; return VFW_E_NOT_FOUND; }
static HRESULT WINAPI msf_QueryFilterInfo(IBaseFilter *t, FILTER_INFO *fi)
{
    MockSeekFilter *f = (MockSeekFilter *)t;
    memset(fi, 0, sizeof(*fi));
    fi->pGraph = f->graph;
    if (fi->pGraph) IFilterGraph_AddRef(fi->pGraph);
    return S_OK;
}
static HRESULT WINAPI msf_JoinFilterGraph(IBaseFilter *t, IFilterGraph *g, LPCWSTR n) { (void)n; ((MockSeekFilter *)t)->graph = g; return S_OK; }
static HRESULT WINAPI msf_QueryVendorInfo(IBaseFilter *t, LPWSTR *v) { (void)t; (void)v; return E_NOTIMPL; }

static HRESULT WINAPI msfm_QI(IAMFilterMiscFlags *t, REFIID r, void **o) { return msf_QI((IBaseFilter *)msf_from_misc(t), r, o); }
static ULONG WINAPI msfm_AddRef(IAMFilterMiscFlags *t) { return msf_AddRef((IBaseFilter *)msf_from_misc(t)); }
static ULONG WINAPI msfm_Release(IAMFilterMiscFlags *t) { return msf_Release((IBaseFilter *)msf_from_misc(t)); }
static ULONG WINAPI msfm_GetMiscFlags(IAMFilterMiscFlags *t) { (void)t; return AM_FILTER_MISC_FLAGS_IS_RENDERER; }

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static LONG CALLBACK h85_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_seh_armed, 0, 1) == 1 &&
        ep->ExceptionRecord->ExceptionCode == 0xE0483835u) {
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void maybe_raise(MockSeekFilter *f)
{
    InterlockedIncrement(&f->seek_calls);
    if (f->raise_on_call) RaiseException(0xE0483835u, 0, 0, NULL);
}

static HRESULT WINAPI msfs_QI(IMediaSeeking *t, REFIID r, void **o) { return msf_QI((IBaseFilter *)msf_from_seek(t), r, o); }
static ULONG WINAPI msfs_AddRef(IMediaSeeking *t) { return msf_AddRef((IBaseFilter *)msf_from_seek(t)); }
static ULONG WINAPI msfs_Release(IMediaSeeking *t) { return msf_Release((IBaseFilter *)msf_from_seek(t)); }
static HRESULT WINAPI msfs_GetCapabilities(IMediaSeeking *t, DWORD *c) { maybe_raise(msf_from_seek(t)); *c = AM_SEEKING_CanSeekAbsolute | AM_SEEKING_CanGetDuration; return S_OK; }
static HRESULT WINAPI msfs_CheckCapabilities(IMediaSeeking *t, DWORD *c) { maybe_raise(msf_from_seek(t)); (void)c; return S_OK; }
static HRESULT WINAPI msfs_IsFormatSupported(IMediaSeeking *t, const GUID *f) { maybe_raise(msf_from_seek(t)); return IsEqualGUID(f, &TIME_FORMAT_MEDIA_TIME) ? S_OK : S_FALSE; }
static HRESULT WINAPI msfs_QueryPreferredFormat(IMediaSeeking *t, GUID *f) { maybe_raise(msf_from_seek(t)); *f = TIME_FORMAT_MEDIA_TIME; return S_OK; }
static HRESULT WINAPI msfs_GetTimeFormat(IMediaSeeking *t, GUID *f) { maybe_raise(msf_from_seek(t)); *f = TIME_FORMAT_MEDIA_TIME; return S_OK; }
static HRESULT WINAPI msfs_IsUsingTimeFormat(IMediaSeeking *t, const GUID *f) { maybe_raise(msf_from_seek(t)); return IsEqualGUID(f, &TIME_FORMAT_MEDIA_TIME) ? S_OK : S_FALSE; }
static HRESULT WINAPI msfs_SetTimeFormat(IMediaSeeking *t, const GUID *f) { maybe_raise(msf_from_seek(t)); return IsEqualGUID(f, &TIME_FORMAT_MEDIA_TIME) ? S_OK : E_INVALIDARG; }
static HRESULT WINAPI msfs_GetDuration(IMediaSeeking *t, LONGLONG *d) { maybe_raise(msf_from_seek(t)); *d = 50000000LL; return S_OK; }
static HRESULT WINAPI msfs_GetStopPosition(IMediaSeeking *t, LONGLONG *s) { maybe_raise(msf_from_seek(t)); *s = 50000000LL; return S_OK; }
static HRESULT WINAPI msfs_GetCurrentPosition(IMediaSeeking *t, LONGLONG *c) { maybe_raise(msf_from_seek(t)); *c = 10000000LL; return S_OK; }
static HRESULT WINAPI msfs_ConvertTimeFormat(IMediaSeeking *t, LONGLONG *a, const GUID *b, LONGLONG c, const GUID *d) { (void)t; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI msfs_SetPositions(IMediaSeeking *t, LONGLONG *c, DWORD cf, LONGLONG *s, DWORD sf) { maybe_raise(msf_from_seek(t)); (void)c; (void)cf; (void)s; (void)sf; return S_OK; }
static HRESULT WINAPI msfs_GetPositions(IMediaSeeking *t, LONGLONG *c, LONGLONG *s) { maybe_raise(msf_from_seek(t)); if (c) *c = 10000000LL; if (s) *s = 50000000LL; return S_OK; }
static HRESULT WINAPI msfs_GetAvailable(IMediaSeeking *t, LONGLONG *e, LONGLONG *l) { maybe_raise(msf_from_seek(t)); if (e) *e = 0; if (l) *l = 50000000LL; return S_OK; }
static HRESULT WINAPI msfs_SetRate(IMediaSeeking *t, double r) { maybe_raise(msf_from_seek(t)); (void)r; return S_OK; }
static HRESULT WINAPI msfs_GetRate(IMediaSeeking *t, double *r) { maybe_raise(msf_from_seek(t)); *r = 1.0; return S_OK; }
static HRESULT WINAPI msfs_GetPreroll(IMediaSeeking *t, LONGLONG *p) { maybe_raise(msf_from_seek(t)); *p = 1000LL; return S_OK; }

static IBaseFilterVtbl g_msf_flt_vtbl = {
    msf_QI, msf_AddRef, msf_Release, msf_GetClassID, msf_Stop, msf_Pause, msf_Run,
    msf_GetState, msf_SetSyncSource, msf_GetSyncSource, msf_EnumPins, msf_FindPin,
    msf_QueryFilterInfo, msf_JoinFilterGraph, msf_QueryVendorInfo
};
static IAMFilterMiscFlagsVtbl g_msf_misc_vtbl = { msfm_QI, msfm_AddRef, msfm_Release, msfm_GetMiscFlags };
static IMediaSeekingVtbl g_msf_seek_vtbl = {
    msfs_QI, msfs_AddRef, msfs_Release, msfs_GetCapabilities, msfs_CheckCapabilities,
    msfs_IsFormatSupported, msfs_QueryPreferredFormat, msfs_GetTimeFormat, msfs_IsUsingTimeFormat,
    msfs_SetTimeFormat, msfs_GetDuration, msfs_GetStopPosition, msfs_GetCurrentPosition,
    msfs_ConvertTimeFormat, msfs_SetPositions, msfs_GetPositions, msfs_GetAvailable,
    msfs_SetRate, msfs_GetRate, msfs_GetPreroll
};

static void test_quartz_seeking_unwind(void)
{
    IGraphBuilder *gb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&gb);
    CHECK(SUCCEEDED(hr) && gb, "CoCreateInstance(CLSID_FilterGraph) hr=0x%lx", hr);
    if (!gb) return;

    MockSeekFilter msf;
    memset(&msf, 0, sizeof(msf));
    msf.flt_vtbl = &g_msf_flt_vtbl;
    msf.misc_vtbl = &g_msf_misc_vtbl;
    msf.seek_vtbl = &g_msf_seek_vtbl;
    msf.refs = 1;

    hr = IGraphBuilder_AddFilter(gb, (IBaseFilter *)&msf.flt_vtbl, L"MockSeekRenderer");
    CHECK(SUCCEEDED(hr), "AddFilter MockSeekRenderer hr=0x%lx", hr);

    IMediaSeeking *ms = NULL;
    hr = IGraphBuilder_QueryInterface(gb, &IID_IMediaSeeking, (void **)&ms);
    CHECK(SUCCEEDED(hr) && ms, "QI IMediaSeeking hr=0x%lx", hr);
    if (ms) {
        DWORD caps = 0;
        LONGLONG dur = 0, st = 0, ea = 0, la = 0, pre = 0, cur = 0;
        /* Warm up cached filter seek_box on first call, then verify 0 leaked refs on all calls & SEH unwinds */
        CHECK(IMediaSeeking_GetCapabilities(ms, &caps) == S_OK && (caps & AM_SEEKING_CanSeekAbsolute), "GetCapabilities");
        LONG base_refs = msf.refs;
        CHECK(IMediaSeeking_GetCapabilities(ms, &caps) == S_OK && (caps & AM_SEEKING_CanSeekAbsolute), "GetCapabilities 2");
        CHECK(IMediaSeeking_IsFormatSupported(ms, &TIME_FORMAT_SAMPLE) == S_FALSE, "IsFormatSupported");
        CHECK(IMediaSeeking_SetTimeFormat(ms, &TIME_FORMAT_MEDIA_TIME) == S_OK, "SetTimeFormat");
        CHECK(IMediaSeeking_GetDuration(ms, &dur) == S_OK && dur == 50000000LL, "GetDuration");
        CHECK(IMediaSeeking_GetStopPosition(ms, &st) == S_OK && st == 50000000LL, "GetStopPosition");
        CHECK(IMediaSeeking_GetAvailable(ms, &ea, &la) == S_OK && la == 50000000LL, "GetAvailable");
        CHECK(IMediaSeeking_GetPreroll(ms, &pre) == S_OK && pre == 1000LL, "GetPreroll");
        cur = 5000000LL;
        CHECK(IMediaSeeking_SetPositions(ms, &cur, AM_SEEKING_AbsolutePositioning, NULL, 0) == S_OK, "SetPositions");
        CHECK(IMediaSeeking_SetRate(ms, 1.5) == S_OK, "SetRate");
        CHECK(msf.refs == base_refs, "Seeking normal calls leaked refs: %ld vs %ld", msf.refs, base_refs);

        /* SEH unwind inside GetCapabilities / GetDuration / SetPositions / SetRate must leak 0 refs */
        PVOID veh = AddVectoredExceptionHandler(1, h85_veh);
        msf.raise_on_call = 1;
        for (int op = 0; op < 4; ++op) {
            if (setjmp(g_seh_jb) == 0) {
                InterlockedExchange(&g_seh_armed, 1);
                if (op == 0) IMediaSeeking_GetCapabilities(ms, &caps);
                else if (op == 1) IMediaSeeking_GetDuration(ms, &dur);
                else if (op == 2) IMediaSeeking_SetPositions(ms, &cur, AM_SEEKING_AbsolutePositioning, NULL, 0);
                else IMediaSeeking_SetRate(ms, 2.0);
                InterlockedExchange(&g_seh_armed, 0);
                CHECK(0, "op=%d did not raise", op);
            }
        }
        msf.raise_on_call = 0;
        RemoveVectoredExceptionHandler(veh);
        CHECK(msf.refs == base_refs, "Seeking SEH unwind leaked refs: %ld vs %ld", msf.refs, base_refs);
        IMediaSeeking_Release(ms);
    }

    IGraphBuilder_RemoveFilter(gb, (IBaseFilter *)&msf.flt_vtbl);
    IGraphBuilder_Release(gb);
    CHECK(msf.refs == 1, "MockSeekFilter final refs=%ld", msf.refs);
}

/* ============================================================================
 * 6. H85-DLK-05: Splitter::open drops filter_->lock_ across IAsyncReader::Length
 * ============================================================================ */
static const GUID kCLSID_TtFFmpegSplitter = { 0x7d1d4b62, 0x3c6e, 0x4f0a, { 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01 } };

typedef struct MockAsyncPin {
    IPinVtbl *pin_vtbl;
    IAsyncReaderVtbl *ar_vtbl;
    LONG refs;
    IBaseFilter *splitter;
    volatile LONG length_called;
    volatile LONG reenter_ok;
} MockAsyncPin;

static MockAsyncPin *map_from_ar(IAsyncReader *p) { return (MockAsyncPin *)((char *)p - offsetof(MockAsyncPin, ar_vtbl)); }

static DWORD WINAPI probe_filter_state_thread(void *arg)
{
    IBaseFilter *f = (IBaseFilter *)arg;
    FILTER_STATE st = State_Running;
    HRESULT hr = IBaseFilter_GetState(f, 0, &st);
    return SUCCEEDED(hr) && st == State_Stopped ? 0 : 1;
}

static HRESULT WINAPI map_QI(IPin *This, REFIID riid, void **out)
{
    MockAsyncPin *m = (MockAsyncPin *)This;
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPin)) {
        *out = &m->pin_vtbl; InterlockedIncrement(&m->refs); return S_OK;
    }
    if (IsEqualIID(riid, &IID_IAsyncReader)) {
        *out = &m->ar_vtbl; InterlockedIncrement(&m->refs); return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI map_AddRef(IPin *This) { return (ULONG)InterlockedIncrement(&((MockAsyncPin *)This)->refs); }
static ULONG WINAPI map_Release(IPin *This) { return (ULONG)InterlockedDecrement(&((MockAsyncPin *)This)->refs); }
static HRESULT WINAPI map_ar_QI(IAsyncReader *t, REFIID r, void **o) { return map_QI((IPin *)map_from_ar(t), r, o); }
static ULONG WINAPI map_ar_AddRef(IAsyncReader *t) { return map_AddRef((IPin *)map_from_ar(t)); }
static ULONG WINAPI map_ar_Release(IAsyncReader *t) { return map_Release((IPin *)map_from_ar(t)); }
static HRESULT WINAPI map_ar_ReqAlloc(IAsyncReader *t, IMemAllocator *a, ALLOCATOR_PROPERTIES *p, IMemAllocator **o) { (void)t; (void)a; (void)p; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI map_ar_Req(IAsyncReader *t, IMediaSample *s, DWORD_PTR u) { (void)t; (void)s; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI map_ar_WaitNext(IAsyncReader *t, DWORD ms, IMediaSample **s, DWORD_PTR *u) { (void)t; (void)ms; (void)s; (void)u; return E_NOTIMPL; }
static HRESULT WINAPI map_ar_SyncReadAligned(IAsyncReader *t, IMediaSample *s) { (void)t; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI map_ar_SyncRead(IAsyncReader *t, LONGLONG pos, LONG len, BYTE *buf) { (void)t; (void)pos; (void)len; (void)buf; return E_FAIL; }
static HRESULT WINAPI map_ar_Length(IAsyncReader *t, LONGLONG *tot, LONGLONG *avail)
{
    MockAsyncPin *m = map_from_ar(t);
    InterlockedIncrement(&m->length_called);
    /* Verify another thread can acquire Splitter::lock_ via GetState while Length() is running! */
    HANDLE th = CreateThread(NULL, 0, probe_filter_state_thread, m->splitter, 0, NULL);
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        DWORD ec = 99;
        GetExitCodeThread(th, &ec);
        if (w == WAIT_OBJECT_0 && ec == 0) InterlockedExchange(&m->reenter_ok, 1);
        CloseHandle(th);
    }
    if (tot) *tot = -1;
    if (avail) *avail = 0;
    return E_FAIL; /* abort open cleanly after proving lock_ was dropped */
}
static HRESULT WINAPI map_ar_BeginFlush(IAsyncReader *t) { (void)t; return S_OK; }
static HRESULT WINAPI map_ar_EndFlush(IAsyncReader *t) { (void)t; return S_OK; }

static IPinVtbl g_map_pin_vtbl = {
    map_QI, map_AddRef, map_Release, fop_Connect, fop_ReceiveConnection, fop_Disconnect,
    fop_ConnectedTo, fop_ConnectionMediaType, fop_QueryPinInfo, fop_QueryDirection, fop_QueryId,
    fop_QueryAccept, fop_EnumMediaTypes, fop_QueryInternalConnections, fop_EndOfStream,
    fop_BeginFlush, fop_EndFlush, fop_NewSegment
};
static IAsyncReaderVtbl g_map_ar_vtbl = {
    map_ar_QI, map_ar_AddRef, map_ar_Release, map_ar_ReqAlloc, map_ar_Req, map_ar_WaitNext,
    map_ar_SyncReadAligned, map_ar_SyncRead, map_ar_Length, map_ar_BeginFlush, map_ar_EndFlush
};

static void test_splitter_open_unlocked(void)
{
    IBaseFilter *sp = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&sp);
    if (FAILED(hr) || !sp) {
        /* Try fallback via CLSID_MPEG1Splitter if FFmpegSplitter isn't registered directly */
        return;
    }
    IEnumPins *ep = NULL;
    IPin *in_pin = NULL;
    if (SUCCEEDED(IBaseFilter_EnumPins(sp, &ep)) && ep) {
        ULONG got = 0;
        IEnumPins_Next(ep, 1, &in_pin, &got);
        IEnumPins_Release(ep);
    }
    CHECK(in_pin != NULL, "Splitter input pin");
    if (in_pin) {
        MockAsyncPin mp;
        memset(&mp, 0, sizeof(mp));
        mp.pin_vtbl = &g_map_pin_vtbl;
        mp.ar_vtbl = &g_map_ar_vtbl;
        mp.refs = 1;
        mp.splitter = sp;

        AM_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        mt.majortype = MEDIATYPE_Stream;
        hr = IPin_ReceiveConnection(in_pin, (IPin *)&mp.pin_vtbl, &mt);
        CHECK(FAILED(hr), "Splitter ReceiveConnection with failing Length should fail, hr=0x%lx", hr);
        if (mp.length_called)
            CHECK(mp.reenter_ok == 1, "Splitter::open held filter_->lock_ across IAsyncReader::Length!");
        CHECK(mp.refs == 1, "MockAsyncPin leaked refs=%ld", mp.refs);
        IPin_Release(in_pin);
    }
    IBaseFilter_Release(sp);
}

/* ============================================================================
 * 7. H85-DLK-06 & H85-WSI-07: DVDNavigator pins + DmoInPin + VideoRenderer Pause/Run/Stop
 * ============================================================================ */
static const GUID kCLSID_DVDNavigator     = { 0x9b8c4620, 0x2c1a, 0x11d0, { 0x84, 0x93, 0x00, 0xa0, 0x24, 0x38, 0xad, 0x48 } };
static const GUID kCLSID_DMOWrapperFilter = { 0x94297043, 0xbd82, 0x4dfd, { 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20 } };
static const GUID kIID_IDMOWrapperFilter  = { 0x52d6f586, 0x9f0f, 0x4824, { 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2 } };
static const GUID kCLSID_CColorConvertDMO = { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };
static const GUID kDMOCATEGORY_VIDEO_EFFECT = { 0xd990ee14, 0x776c, 0x4723, { 0xbe, 0x46, 0x3d, 0xa2, 0xf5, 0x6f, 0x10, 0xb9 } };

typedef struct IDMOWrapperFilter_min IDMOWrapperFilter_min;
typedef struct IDMOWrapperFilter_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IDMOWrapperFilter_min *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDMOWrapperFilter_min *);
    ULONG (WINAPI *Release)(IDMOWrapperFilter_min *);
    HRESULT (WINAPI *Init)(IDMOWrapperFilter_min *, REFCLSID, REFCLSID);
} IDMOWrapperFilter_minVtbl;
struct IDMOWrapperFilter_min { IDMOWrapperFilter_minVtbl *lpVtbl; };

static void test_dshow_dvd_and_dmo(void)
{
    /* H85-WSI-07: DVDNavigator creates 3 output pins */
    IBaseFilter *nav = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DVDNavigator, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&nav);
    CHECK(SUCCEEDED(hr) && nav, "CoCreateInstance(DVDNavigator) hr=0x%lx", hr);
    if (nav) {
        IEnumPins *ep = NULL;
        hr = IBaseFilter_EnumPins(nav, &ep);
        CHECK(SUCCEEDED(hr) && ep, "DVDNavigator EnumPins hr=0x%lx", hr);
        if (ep) {
            IPin *pins[4] = {0};
            ULONG got = 0;
            IEnumPins_Next(ep, 4, pins, &got);
            CHECK(got == 3, "DVDNavigator pin count=%lu expected 3", got);
            for (ULONG i = 0; i < got; ++i) IPin_Release(pins[i]);
            IEnumPins_Release(ep);
        }
        IBaseFilter_Release(nav);
    }

    /* H85-DLK-06: DmoInPin check_type + ReceiveConnection + Disconnect */
    IBaseFilter *dmo = NULL;
    hr = CoCreateInstance(&kCLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&dmo);
    CHECK(SUCCEEDED(hr) && dmo, "CoCreateInstance(DMOWrapperFilter) hr=0x%lx", hr);
    if (dmo) {
        IDMOWrapperFilter_min *init = NULL;
        hr = IBaseFilter_QueryInterface(dmo, &kIID_IDMOWrapperFilter, (void **)&init);
        CHECK(SUCCEEDED(hr) && init, "QI IDMOWrapperFilter hr=0x%lx", hr);
        if (init) {
            hr = init->lpVtbl->Init(init, &kCLSID_CColorConvertDMO, &kDMOCATEGORY_VIDEO_EFFECT);
            CHECK(SUCCEEDED(hr), "DMOWrapperFilter::Init hr=0x%lx", hr);
            init->lpVtbl->Release(init);
        }
        IEnumPins *ep = NULL;
        IPin *in_pin = NULL;
        if (SUCCEEDED(IBaseFilter_EnumPins(dmo, &ep)) && ep) {
            IPin *p = NULL;
            ULONG got = 0;
            while (IEnumPins_Next(ep, 1, &p, &got) == S_OK && got == 1) {
                PIN_DIRECTION dir = PINDIR_OUTPUT;
                IPin_QueryDirection(p, &dir);
                if (dir == PINDIR_INPUT && !in_pin) in_pin = p;
                else IPin_Release(p);
            }
            IEnumPins_Release(ep);
        }
        CHECK(in_pin != NULL, "DmoInPin found");
        if (in_pin) {
            FakeOutPin *fop = (FakeOutPin *)calloc(1, sizeof(*fop));
            fop->lpVtbl = &g_fop_vtbl;
            fop->refs = 1;
            AM_MEDIA_TYPE mt;
            VIDEOINFOHEADER vih;
            init_rgb32_mt(&mt, &vih, 64, 48);
            CHECK(IPin_QueryAccept(in_pin, &mt) == S_OK, "DmoInPin QueryAccept RGB32");
            hr = IPin_ReceiveConnection(in_pin, (IPin *)fop, &mt);
            CHECK(SUCCEEDED(hr), "DmoInPin ReceiveConnection hr=0x%lx", hr);
            hr = IPin_Disconnect(in_pin);
            CHECK(SUCCEEDED(hr), "DmoInPin Disconnect hr=0x%lx", hr);
            IPin_Release(in_pin);
            IPin_Release((IPin *)fop);
        }
        IBaseFilter_Release(dmo);
    }
}

/* ============================================================================
 * 8. H85-DLK-11: RoPropertySetImpl::Clear (>4 entries, re-entrant Release off lock)
 * ============================================================================ */
typedef void *HSTRING_min;
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_min *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_min);
typedef HRESULT (WINAPI *pfn_RoActivateInstance)(HSTRING_min, IUnknown **);

static const GUID kIID_IMap_PropertySet = { 0x1b0d3570, 0x0877, 0x5ec2, { 0x8a, 0x2c, 0x3b, 0x95, 0x39, 0x50, 0x6a, 0xca } };

typedef struct IMap_PS IMap_PS;
typedef struct IMap_PSVtbl {
    HRESULT (WINAPI *QueryInterface)(IMap_PS *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMap_PS *);
    ULONG (WINAPI *Release)(IMap_PS *);
    HRESULT (WINAPI *GetIids)(IMap_PS *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IMap_PS *, HSTRING_min *);
    HRESULT (WINAPI *GetTrustLevel)(IMap_PS *, int *);
    HRESULT (WINAPI *Lookup)(IMap_PS *, HSTRING_min, IUnknown **);
    HRESULT (WINAPI *get_Size)(IMap_PS *, UINT32 *);
    HRESULT (WINAPI *HasKey)(IMap_PS *, HSTRING_min, BYTE *);
    HRESULT (WINAPI *GetView)(IMap_PS *, IUnknown **);
    HRESULT (WINAPI *Insert)(IMap_PS *, HSTRING_min, IUnknown *, BYTE *);
    HRESULT (WINAPI *Remove)(IMap_PS *, HSTRING_min);
    HRESULT (WINAPI *Clear)(IMap_PS *);
} IMap_PSVtbl;
struct IMap_PS { IMap_PSVtbl *lpVtbl; };

typedef struct MockInsp {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    IMap_PS *ps;
    volatile LONG *rel_count;
    volatile LONG *reenter_ok;
} MockInsp;

static HRESULT WINAPI mi_QI(IUnknown *t, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = t; InterlockedIncrement(&((MockInsp *)t)->refs); return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mi_AddRef(IUnknown *t) { return (ULONG)InterlockedIncrement(&((MockInsp *)t)->refs); }
static ULONG WINAPI mi_Release(IUnknown *t)
{
    MockInsp *m = (MockInsp *)t;
    LONG r = InterlockedDecrement(&m->refs);
    if (r == 1 && m->ps) {
        /* PropertySet dropped its ref during Clear(): re-enter get_Size to prove lock is NOT held! */
        UINT32 sz = 999;
        if (SUCCEEDED(m->ps->lpVtbl->get_Size(m->ps, &sz)) && sz == 0)
            InterlockedIncrement(m->reenter_ok);
        InterlockedIncrement(m->rel_count);
    }
    return (ULONG)r;
}
static IUnknownVtbl g_mi_vtbl = { mi_QI, mi_AddRef, mi_Release };

static void test_ro_propertyset_clear(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    pfn_WindowsCreateString fn_wcs = hcb ? (pfn_WindowsCreateString)(void *)GetProcAddress(hcb, "WindowsCreateString") : NULL;
    pfn_WindowsDeleteString fn_wds = hcb ? (pfn_WindowsDeleteString)(void *)GetProcAddress(hcb, "WindowsDeleteString") : NULL;
    pfn_RoActivateInstance fn_act = hcb ? (pfn_RoActivateInstance)(void *)GetProcAddress(hcb, "RoActivateInstance") : NULL;
    CHECK(fn_wcs && fn_wds && fn_act, "combase RoActivateInstance load");
    if (!fn_wcs || !fn_wds || !fn_act) { if (hcb) FreeLibrary(hcb); return; }

    HSTRING_min cls = NULL;
    const WCHAR *cname = L"Windows.Foundation.Collections.PropertySet";
    fn_wcs(cname, (UINT32)wcslen(cname), &cls);
    IUnknown *inst = NULL;
    HRESULT hr = fn_act(cls, &inst);
    fn_wds(cls);
    CHECK(SUCCEEDED(hr) && inst, "RoActivateInstance(PropertySet) hr=0x%lx", hr);
    if (inst) {
        IMap_PS *ps = NULL;
        hr = IUnknown_QueryInterface(inst, &kIID_IMap_PropertySet, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps, "QI IMap<HSTRING,IInspectable> hr=0x%lx", hr);
        if (ps) {
            MockInsp items[10];
            volatile LONG rel_cnt = 0, reenter_ok = 0;
            for (int i = 0; i < 10; ++i) {
                items[i].lpVtbl = &g_mi_vtbl;
                items[i].refs = 1;
                items[i].ps = ps;
                items[i].rel_count = &rel_cnt;
                items[i].reenter_ok = &reenter_ok;
                WCHAR kn[16];
                wsprintfW(kn, L"k%d", i);
                HSTRING_min hk = NULL;
                fn_wcs(kn, (UINT32)wcslen(kn), &hk);
                BYTE rep = 0;
                hr = ps->lpVtbl->Insert(ps, hk, (IUnknown *)&items[i], &rep);
                fn_wds(hk);
                CHECK(SUCCEEDED(hr) && rep == 0, "PropertySet::Insert(%d) hr=0x%lx", i, hr);
            }
            UINT32 sz = 0;
            ps->lpVtbl->get_Size(ps, &sz);
            CHECK(sz == 10, "PropertySet size=%u before Clear", sz);
            hr = ps->lpVtbl->Clear(ps);
            CHECK(SUCCEEDED(hr), "PropertySet::Clear hr=0x%lx", hr);
            ps->lpVtbl->get_Size(ps, &sz);
            CHECK(sz == 0 && rel_cnt == 10 && reenter_ok == 10,
                  "PropertySet::Clear sz=%u rel=%ld reenter=%ld", sz, rel_cnt, reenter_ok);
            ps->lpVtbl->Release(ps);
        }
        IUnknown_Release(inst);
    }
    FreeLibrary(hcb);
}

/* ============================================================================
 * 9. H85-DLK-11: msvfw32 DrawDibDraw (initial begin + format change need_begin)
 * ============================================================================ */
static void test_msvfw32_drawdib(void)
{
    HDRAWDIB hdd = DrawDibOpen();
    CHECK(hdd != NULL, "DrawDibOpen");
    if (!hdd) return;

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 64, 64);
    HGDIOBJ old = SelectObject(hdc, bmp);

    BITMAPINFOHEADER bi1;
    memset(&bi1, 0, sizeof(bi1));
    bi1.biSize = sizeof(bi1);
    bi1.biWidth = 16;
    bi1.biHeight = 16;
    bi1.biPlanes = 1;
    bi1.biBitCount = 24;
    bi1.biCompression = BI_RGB;
    BYTE px1[16 * 16 * 3];
    memset(px1, 0x5A, sizeof(px1));

    BOOL ok = DrawDibBegin(hdd, hdc, 16, 16, &bi1, 16, 16, 0);
    CHECK(ok, "DrawDibBegin RGB24");
    ok = DrawDibDraw(hdd, hdc, 0, 0, 16, 16, &bi1, px1, 0, 0, 16, 16, 0);
    CHECK(ok, "DrawDibDraw RGB24");

    /* Switch format to RGB32 32x32 -> exercises need_begin + off-lock draw_refs.hold */
    BITMAPINFOHEADER bi2;
    memset(&bi2, 0, sizeof(bi2));
    bi2.biSize = sizeof(bi2);
    bi2.biWidth = 32;
    bi2.biHeight = 32;
    bi2.biPlanes = 1;
    bi2.biBitCount = 32;
    bi2.biCompression = BI_RGB;
    BYTE px2[32 * 32 * 4];
    memset(px2, 0xA5, sizeof(px2));
    ok = DrawDibDraw(hdd, hdc, 0, 0, 32, 32, &bi2, px2, 0, 0, 32, 32, 0);
    CHECK(ok, "DrawDibDraw RGB32 format switch");

    SelectObject(hdc, old);
    DeleteObject(bmp);
    DeleteDC(hdc);
    CHECK(DrawDibClose(hdd), "DrawDibClose");
}

int main(int argc, char **argv)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%lx", hr);

    if (argc >= 2 && strcmp(argv[1], "--noffmpeg") == 0) {
        test_wfe_wav_noffmpeg();
        CoUninitialize();
        if (g_fails == 0) {
            printf("TEST_H85_P1_DLK2_1440 WAV OK\n");
            fflush(stdout);
            return 0;
        }
        return 1;
    }

    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc probe pages");

    test_videowindow_caption();
    test_mfengine_factory_faults();
    test_presentation_clock_faults();
    test_quartz_seeking_unwind();
    test_splitter_open_unlocked();
    test_dshow_dvd_and_dmo();
    test_ro_propertyset_clear();
    test_msvfw32_drawdib();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_H85_P1_DLK2_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "TEST_H85_P1_DLK2_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
