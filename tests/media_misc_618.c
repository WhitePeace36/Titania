/*
 * Regression tests for Wave 618: DirectMusic, DirectShow extras (qasf/qdvd/devenum), WMP, WMVCore.
 * Covers all 12 Wine conformance crash fixes + specific Windows HRESULT/error-code contracts.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <oaidl.h>
#include <ocidl.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

#define CHECK_HR(expr, exp, msg) do { \
    HRESULT _hr = (expr); \
    if (_hr == (exp)) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s: got 0x%08lx expected 0x%08lx\n", __FILE__, __LINE__, msg, (unsigned long)_hr, (unsigned long)(exp)); } \
} while (0)

/* ---- DirectMusic GUIDs & minimal C vtables ---- */
DEFINE_GUID(T_CLSID_DirectMusic,          0x636b9f10, 0x0c7d, 0x11d1, 0x95, 0xb2, 0x00, 0x20, 0xaf, 0xdc, 0x74, 0x21);
DEFINE_GUID(T_CLSID_DirectMusicSynth,     0x58c2b4d0, 0x46e7, 0x11d1, 0x89, 0xac, 0x00, 0xa0, 0xc9, 0x05, 0x41, 0x29);
DEFINE_GUID(T_CLSID_DirectMusicBand,      0x79ba9e00, 0xb6ee, 0x11d1, 0x86, 0xbe, 0x00, 0xc0, 0x4f, 0xbf, 0x8f, 0xef);
DEFINE_GUID(T_CLSID_DirectMusicBandTrack, 0xd2ac2894, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_CLSID_DirectMusicPerf,      0xd2ac2881, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_CLSID_DirectMusicGraph,     0xd2ac2884, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_CLSID_DirectMusicAPConfig,  0xee0b9ca0, 0xa81e, 0x11d3, 0x9b, 0xd1, 0x00, 0x80, 0xc7, 0x15, 0x0a, 0x74);
DEFINE_GUID(T_IID_IDirectMusic8,          0x2d3629f7, 0x813d, 0x4939, 0x85, 0x08, 0xf0, 0x5c, 0x6b, 0x75, 0xfd, 0x97);
DEFINE_GUID(T_IID_IDirectMusicPortDL,     0xd2ac287a, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_IID_IDirectMusicTrack8,     0x0e018500, 0xf8eb, 0x4b01, 0x8d, 0xee, 0x4f, 0x3b, 0x89, 0x38, 0x8a, 0x92);
DEFINE_GUID(T_IID_IDirectMusicTrack,      0xf96029a1, 0x4282, 0x11d2, 0x87, 0x17, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_IID_IDirectMusicBand,       0xd2ac28c0, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_IID_IDirectMusicPerf8,      0x679c4137, 0xc62e, 0x4147, 0xb2, 0xb4, 0x9d, 0x56, 0x9a, 0xcb, 0x25, 0x4c);
DEFINE_GUID(T_IID_IDirectMusicGraph,      0x2befc277, 0x5497, 0x11d2, 0xbc, 0xcb, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xeb);
DEFINE_GUID(T_IID_IDirectMusicObject,     0xd2ac28b5, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_IID_IDirectMusicSynth,      0x09823661, 0x5c85, 0x11d2, 0xaf, 0xa6, 0x00, 0xaa, 0x00, 0x24, 0xd8, 0xb6);
DEFINE_GUID(T_IID_IDirectSoundBuffer,     0x279afa85, 0x4981, 0x11ce, 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60);
DEFINE_GUID(T_IID_IDirectSoundBuffer8,    0x6825a449, 0x7524, 0x4d82, 0x92, 0x0f, 0x50, 0xe3, 0x6a, 0xb3, 0xab, 0x1e);
DEFINE_GUID(T_IID_IDirectSoundNotify,     0xb0210783, 0x89cd, 0x11d0, 0xaf, 0x08, 0x00, 0xa0, 0xc9, 0x25, 0xcd, 0x16);
DEFINE_GUID(T_IID_IDirectSound3DBuffer,   0x279afa86, 0x4981, 0x11ce, 0xa5, 0x21, 0x00, 0x20, 0xaf, 0x0b, 0xe5, 0x60);
DEFINE_GUID(T_GUID_BandParam,             0x02bb1938, 0xcb8b, 0x11d2, 0x8b, 0xb9, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xb6);
DEFINE_GUID(T_GUID_TempoParam,            0xd2ac2885, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_GUID_Clear_All_Bands,       0xd2ac28ab, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(T_GUID_NULL,                  0x00000000, 0x0000, 0x0000, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);

/* ---- DirectShow / WMP / WMVCore GUIDs ---- */
DEFINE_GUID(T_CLSID_WMAsfReader,          0x187463a0, 0x5bb7, 0x11d3, 0xac, 0xbe, 0x00, 0x80, 0xc7, 0x5e, 0x24, 0x6e);
DEFINE_GUID(T_CLSID_DMOWrapperFilter,     0x94297043, 0xbd82, 0x4dfd, 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20);
DEFINE_GUID(T_CLSID_CResizerDMO,          0x1ea1ea14, 0x48f4, 0x4054, 0xad, 0x1a, 0xe8, 0xae, 0xe1, 0x0a, 0xc8, 0x05);
DEFINE_GUID(T_CLSID_DVDNavigator,         0x9b8c4620, 0x2c1a, 0x11d0, 0x84, 0x93, 0x00, 0xa0, 0x24, 0x38, 0xad, 0x48);
DEFINE_GUID(T_CLSID_FilterGraph,          0xe436ebb3, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_CLSID_WindowsMediaPlayer,   0x6bf52a52, 0x394a, 0x11d3, 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
DEFINE_GUID(T_CLSID_DeviceMoniker,        0x4315d437, 0x5b8c, 0x11d0, 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_IID_IBaseFilter,            0x56a86895, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IFilterGraph,           0x56a8689f, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IFileSourceFilter,      0x56a868a6, 0x0ad4, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_IID_IDMOWrapperFilter,      0x52d6f586, 0x9f0f, 0x4824, 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2);
DEFINE_GUID(T_IID_IMediaSeeking,          0x36b73880, 0xc2c8, 0x11cf, 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60);
DEFINE_GUID(T_IID_IAMFilterMiscFlags,     0x2dd74950, 0xa890, 0x11d1, 0xab, 0xe8, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
DEFINE_GUID(T_IID_IDvdControl2,           0x33bc7430, 0xeec0, 0x11d2, 0x82, 0x01, 0x00, 0xa0, 0xc9, 0xd7, 0x48, 0x42);
DEFINE_GUID(T_IID_IDvdInfo2,              0x34151510, 0xeec0, 0x11d2, 0x82, 0x01, 0x00, 0xa0, 0xc9, 0xd7, 0x48, 0x42);
DEFINE_GUID(T_IID_IWMPPlayer4,            0x6c497d62, 0x8919, 0x413c, 0x82, 0xdb, 0xe9, 0x35, 0xfb, 0x3e, 0xc5, 0x84);
DEFINE_GUID(T_IID_IWMPPlayer,             0x6bf52a4f, 0x394a, 0x11d3, 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
DEFINE_GUID(T_IID_IWMPPlaylist,           0xd5f0f4f1, 0x130c, 0x11d3, 0xb1, 0x4e, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
DEFINE_GUID(T_IID_IWMPMedia,              0x94d55e95, 0x3fac, 0x11d3, 0xb1, 0x55, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
DEFINE_GUID(T_IID_IWMPControls,           0x74c09e02, 0xf828, 0x11d2, 0xa7, 0x4b, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x6e);
DEFINE_GUID(T_IID_IWMPSettings,           0x9104d1ab, 0x80c9, 0x4fed, 0xab, 0xf0, 0x2e, 0x64, 0x17, 0xa6, 0xdf, 0x14);
DEFINE_GUID(T_IID_IWMPNetwork,            0xec21b779, 0xedef, 0x462d, 0xbb, 0xa4, 0xad, 0x9d, 0xde, 0x2b, 0x29, 0xa7);
DEFINE_GUID(T_IID__WMPOCXEvents,          0x6bf52a51, 0x394a, 0x11d3, 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
DEFINE_GUID(T_IID_IWMWriter,              0x96406bd4, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
DEFINE_GUID(T_IID_IWMWriterAdvanced,      0x96406be3, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
DEFINE_GUID(T_IID_IWMWriterAdvanced2,     0x962dc1ec, 0xc046, 0x4db8, 0x9c, 0xc7, 0x26, 0xce, 0xae, 0x50, 0x08, 0x17);
DEFINE_GUID(T_IID_IWMWriterAdvanced3,     0x2cd6492d, 0x7c37, 0x4e76, 0x9d, 0x3b, 0x59, 0x26, 0x11, 0x83, 0xa2, 0x2e);
DEFINE_GUID(T_IID_IWMWriterPreprocess,    0xfc54a285, 0x38c4, 0x45b5, 0xaa, 0x23, 0x85, 0xb9, 0xf7, 0xcb, 0x42, 0x4b);
DEFINE_GUID(T_IID_IWMHeaderInfo,          0x96406bda, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);
DEFINE_GUID(T_IID_IWMHeaderInfo3,         0x15cc68e3, 0x27cc, 0x4ecd, 0xb2, 0x22, 0x3f, 0x5d, 0x02, 0xd8, 0x0b, 0xd5);
DEFINE_GUID(T_IID_IWMWriterSink,          0x96406be4, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);

#define T_DMUS_E_INVALID_DOWNLOADID      ((HRESULT)0x88781119)
#define T_DMUS_E_NOT_DOWNLOADED_TO_PORT  ((HRESULT)0x88781120)
#define T_DMUS_E_ALREADY_DOWNLOADED      ((HRESULT)0x88781121)
#define T_DMUS_E_UNKNOWNDOWNLOAD         ((HRESULT)0x8878112D)
#define T_DMUS_E_NOSYNTHSINK             ((HRESULT)0x8878112E)
#define T_DMUS_E_SYNTHNOTCONFIGURED      ((HRESULT)0x88781131)
#define T_DMUS_E_DSOUND_NOT_SET          ((HRESULT)0x88781139)
#define T_DMUS_E_NOT_FOUND               ((HRESULT)0x88781161)
#define T_DMUS_E_TYPE_UNSUPPORTED        ((HRESULT)0x88781164)
#define T_DMUS_S_LAST_TOOL               ((HRESULT)0x08781211)
#define T_NS_S_WMPCORE_CMD_UNAVAIL       ((HRESULT)0x000D0FE8)
#define T_NS_E_INVALID_REQUEST           ((HRESULT)0xC00D002B)
#define T_CONNECT_E_NOCONNECTION         ((HRESULT)0x80040200)

/* ---- Minimal COM vtable structs ---- */
typedef struct T_IDirectMusicDownloadVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, void **, DWORD *);
} T_IDirectMusicDownloadVtbl;
typedef struct { T_IDirectMusicDownloadVtbl *lpVtbl; } T_IDirectMusicDownload;

typedef struct T_IDirectMusicPortDLVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, DWORD, T_IDirectMusicDownload **);
    HRESULT (WINAPI *AllocateBuffer)(void *, DWORD, T_IDirectMusicDownload **);
    HRESULT (WINAPI *GetDLId)(void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetAppend)(void *, DWORD *);
    HRESULT (WINAPI *Download)(void *, T_IDirectMusicDownload *);
    HRESULT (WINAPI *Unload)(void *, T_IDirectMusicDownload *);
} T_IDirectMusicPortDLVtbl;
typedef struct { T_IDirectMusicPortDLVtbl *lpVtbl; } T_IDirectMusicPortDL;

typedef struct T_IDirectMusic8Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *EnumPort)(void *, DWORD, void *);
    HRESULT (WINAPI *CreateMusicBuffer)(void *, void *, void **, IUnknown *);
    HRESULT (WINAPI *CreatePort)(void *, REFCLSID, void *, IUnknown **, IUnknown *);
    void *slots_6_to_10[5];   /* EnumMasterClock, GetMasterClock, SetMasterClock, Activate, GetDefaultPort */
    HRESULT (WINAPI *SetDirectSound)(void *, void *, HWND);
} T_IDirectMusic8Vtbl;
typedef struct { T_IDirectMusic8Vtbl *lpVtbl; } T_IDirectMusic8;

typedef struct T_DMUS_DOWNLOADINFO {
    DWORD dwDLType, dwDLId, dwNumOffsetTableEntries, cbSize;
} T_DMUS_DOWNLOADINFO;

typedef struct T_DMUS_BAND_PARAM {
    LONG mtTimePhysical;
    IUnknown *pBand;
} T_DMUS_BAND_PARAM;

typedef struct T_IDirectMusicTrackVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, void *);
    HRESULT (WINAPI *InitPlay)(void *, void *, void *, void **, DWORD, DWORD);
    HRESULT (WINAPI *EndPlay)(void *, void *);
    HRESULT (WINAPI *Play)(void *, void *, LONG, LONG, LONG, DWORD, void *, void *, DWORD);
    HRESULT (WINAPI *GetParam)(void *, REFGUID, LONG, LONG *, void *);
    HRESULT (WINAPI *SetParam)(void *, REFGUID, LONG, void *);
    HRESULT (WINAPI *IsParamSupported)(void *, REFGUID);
} T_IDirectMusicTrackVtbl;
typedef struct { T_IDirectMusicTrackVtbl *lpVtbl; } T_IDirectMusicTrack;

typedef struct T_IDirectMusicAudioPathVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetObjectInPath)(void *, DWORD, DWORD, DWORD, REFGUID, DWORD, REFIID, void **);
} T_IDirectMusicAudioPathVtbl;
typedef struct { T_IDirectMusicAudioPathVtbl *lpVtbl; } T_IDirectMusicAudioPath;

typedef struct T_IDirectMusicPerf8Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *pad1[41]; /* slots 3..43 */
    HRESULT (WINAPI *InitAudio)(void *, void **, void **, HWND, DWORD, DWORD, DWORD, void *);
    void *pad2[6]; /* slots 45..50 */
    HRESULT (WINAPI *GetDefaultAudioPath)(void *, T_IDirectMusicAudioPath **);
} T_IDirectMusicPerf8Vtbl;
typedef struct { T_IDirectMusicPerf8Vtbl *lpVtbl; } T_IDirectMusicPerf8;

typedef struct T_IDirectMusicSynthVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Open)(void *, void *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *SetNumChannelGroups)(void *, DWORD);
    HRESULT (WINAPI *Download)(void *, HANDLE *, void *, BOOL *);
    HRESULT (WINAPI *Unload)(void *, HANDLE, void *, HANDLE);
    HRESULT (WINAPI *PlayBuffer)(void *, LONGLONG, BYTE *, DWORD);
    HRESULT (WINAPI *GetRunningStats)(void *, void *);
    HRESULT (WINAPI *GetPortCaps)(void *, void *);
    HRESULT (WINAPI *SetMasterClock)(void *, IUnknown *);
    HRESULT (WINAPI *GetLatencyClock)(void *, IUnknown **);
    HRESULT (WINAPI *Activate)(void *, BOOL);
    HRESULT (WINAPI *SetSynthSink)(void *, IUnknown *);
    HRESULT (WINAPI *Render)(void *, short *, DWORD, LONGLONG);
    HRESULT (WINAPI *SetChannelPriority)(void *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetChannelPriority)(void *, DWORD, DWORD, DWORD *);
    HRESULT (WINAPI *GetFormat)(void *, void *, DWORD *);
} T_IDirectMusicSynthVtbl;
typedef struct { T_IDirectMusicSynthVtbl *lpVtbl; } T_IDirectMusicSynth;

/* ---- Custom IDirectMusicSynthSink for dmsynth test ---- */
typedef struct FakeSynthSink {
    void *lpVtbl;
    LONG refs;
    void *attached_synth;
    int init_calls;
    BOOL allow_activate;
} FakeSynthSink;

static HRESULT WINAPI fake_sink_QI(void *self, REFIID riid, void **ppv) {
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *ppv = self; ((FakeSynthSink *)self)->refs++; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fake_sink_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((FakeSynthSink *)self)->refs); }
static ULONG WINAPI fake_sink_Release(void *self) { return (ULONG)InterlockedDecrement(&((FakeSynthSink *)self)->refs); }
static HRESULT WINAPI fake_sink_Init(void *self, void *synth) {
    FakeSynthSink *s = (FakeSynthSink *)self;
    s->attached_synth = synth;
    s->init_calls++;
    return S_OK;
}
static HRESULT WINAPI fake_sink_SetMasterClock(void *self, void *clk) { (void)self; (void)clk; return S_OK; }
static HRESULT WINAPI fake_sink_GetLatencyClock(void *self, IUnknown **clk) {
    if (!clk) return E_POINTER;
    *clk = (IUnknown *)self;
    fake_sink_AddRef(self);
    return S_OK;
}
static HRESULT WINAPI fake_sink_Activate(void *self, BOOL en) {
    FakeSynthSink *s = (FakeSynthSink *)self;
    if (en && !s->allow_activate) return (HRESULT)0x88781134; /* DMUS_E_NO_MASTER_CLOCK */
    return S_OK;
}
static void *g_fake_sink_vtbl[] = {
    (void *)fake_sink_QI, (void *)fake_sink_AddRef, (void *)fake_sink_Release,
    (void *)fake_sink_Init, (void *)fake_sink_SetMasterClock, (void *)fake_sink_GetLatencyClock,
    (void *)fake_sink_Activate
};

static void test_dmusic_port_download(void)
{
    T_IDirectMusic8 *dm = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusic8, (void **)&dm), S_OK, "CoCreate DirectMusic");
    if (!dm) return;

    IUnknown *port = NULL;
    DWORD port_params[9] = { 36, 0, 0, 0, 0, 0, 0, 0, 0 }; /* DMUS_PORTPARAMS8 */
    CHECK_HR(dm->lpVtbl->CreatePort(dm, &T_CLSID_DirectMusicSynth, port_params, &port, NULL), T_DMUS_E_DSOUND_NOT_SET, "CreatePort before SetDirectSound");
    CHECK(!port, "no port before SetDirectSound");
    CHECK_HR(dm->lpVtbl->SetDirectSound(dm, NULL, NULL), S_OK, "SetDirectSound");
    CHECK_HR(dm->lpVtbl->CreatePort(dm, &T_CLSID_DirectMusicSynth, port_params, &port, NULL), S_OK, "CreatePort");
    if (!port) { dm->lpVtbl->Release(dm); return; }

    T_IDirectMusicPortDL *pdl = NULL;
    CHECK_HR(IUnknown_QueryInterface(port, &T_IID_IDirectMusicPortDL, (void **)&pdl), S_OK, "QI PortDownload");
    IUnknown_Release(port);
    if (!pdl) { dm->lpVtbl->Release(dm); return; }

    T_IDirectMusicDownload *dl = NULL, *tmp = NULL;
    CHECK_HR(pdl->lpVtbl->GetBuffer(pdl, 0, NULL), E_POINTER, "GetBuffer NULL out");
    CHECK_HR(pdl->lpVtbl->GetBuffer(pdl, 0, &dl), T_DMUS_E_INVALID_DOWNLOADID, "GetBuffer unallocated id 0");
    CHECK_HR(pdl->lpVtbl->GetDLId(pdl, NULL, 0), E_POINTER, "GetDLId NULL");
    DWORD ids[4] = { 99, 99, 99, 99 };
    CHECK_HR(pdl->lpVtbl->GetDLId(pdl, ids, 0), E_INVALIDARG, "GetDLId count 0");
    CHECK_HR(pdl->lpVtbl->GetDLId(pdl, ids, 4), S_OK, "GetDLId 4");
    CHECK(ids[0] == 0 && ids[1] == 99, "GetDLId starts at 0 and writes single start id");
    CHECK_HR(pdl->lpVtbl->GetBuffer(pdl, 2, &dl), T_DMUS_E_NOT_DOWNLOADED_TO_PORT, "GetBuffer allocated-not-downloaded");

    CHECK_HR(pdl->lpVtbl->AllocateBuffer(pdl, sizeof(T_DMUS_DOWNLOADINFO) + 16, &dl), S_OK, "AllocateBuffer");
    if (dl) {
        T_DMUS_DOWNLOADINFO *info = NULL;
        DWORD sz = 0;
        CHECK_HR(dl->lpVtbl->GetBuffer(dl, (void **)&info, &sz), S_OK, "Download::GetBuffer");
        if (info) {
            info->cbSize = sz;
            info->dwDLId = 2;
            info->dwDLType = 0;
            info->dwNumOffsetTableEntries = 0;
            CHECK_HR(pdl->lpVtbl->Download(pdl, NULL), E_POINTER, "Download NULL");
            CHECK_HR(pdl->lpVtbl->Download(pdl, dl), T_DMUS_E_UNKNOWNDOWNLOAD, "Download invalid dwDLType 0");

            info->dwDLType = 2; /* DMUS_DOWNLOADINFO_WAVE */
            CHECK_HR(pdl->lpVtbl->Download(pdl, dl), S_OK, "Download valid wave");
            CHECK_HR(pdl->lpVtbl->Download(pdl, dl), T_DMUS_E_ALREADY_DOWNLOADED, "Download duplicate");

            CHECK_HR(pdl->lpVtbl->GetBuffer(pdl, 2, &tmp), S_OK, "GetBuffer downloaded");
            CHECK(tmp == dl, "GetBuffer returned exact download pointer");
            if (tmp) tmp->lpVtbl->Release(tmp);

            CHECK_HR(pdl->lpVtbl->Unload(pdl, NULL), E_POINTER, "Unload NULL");
            CHECK_HR(pdl->lpVtbl->Unload(pdl, dl), S_OK, "Unload");
            CHECK_HR(pdl->lpVtbl->GetBuffer(pdl, 2, &tmp), T_DMUS_E_NOT_DOWNLOADED_TO_PORT, "GetBuffer after Unload");
            CHECK_HR(pdl->lpVtbl->Unload(pdl, dl), S_OK, "Unload idempotent");
        }
        dl->lpVtbl->Release(dl);
    }

    CHECK_HR(pdl->lpVtbl->GetDLId(pdl, ids, 1), S_OK, "GetDLId next");
    CHECK(ids[0] == 4, "GetDLId monotonic after 4");

    pdl->lpVtbl->Release(pdl);
    dm->lpVtbl->Release(dm);
}

static void test_dmband_track(void)
{
    T_IDirectMusicTrack *trk = NULL;
#ifdef _WIN64
    /* Win11 26100 (sweep101 d4_dll:1 / dmusic:2): dmband.dll is 32-bit WOW64-only */
    CHECK_HR(CoCreateInstance(&T_CLSID_DirectMusicBandTrack, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicTrack, (void **)&trk), REGDB_E_CLASSNOTREG, "CoCreate BandTrack x64 absent");
    return;
#else
    CHECK_HR(CoCreateInstance(&T_CLSID_DirectMusicBandTrack, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicTrack, (void **)&trk), S_OK, "CoCreate BandTrack");
    if (!trk) return;
#endif

    IUnknown *b0 = NULL, *b1 = NULL, *b2 = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_DirectMusicBand, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicBand, (void **)&b0), S_OK, "Band 0");
    CHECK_HR(CoCreateInstance(&T_CLSID_DirectMusicBand, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicBand, (void **)&b1), S_OK, "Band 1");
    CHECK_HR(CoCreateInstance(&T_CLSID_DirectMusicBand, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicBand, (void **)&b2), S_OK, "Band 2");

    BYTE dummy[32] = { 0 };
    CHECK_HR(trk->lpVtbl->SetParam(trk, &T_GUID_TempoParam, 0, dummy), T_DMUS_E_TYPE_UNSUPPORTED, "BandTrack SetParam unsupported -> TYPE_UNSUPPORTED");

    T_DMUS_BAND_PARAM bp = { 0, NULL };
    LONG next_mt = -1;
    CHECK_HR(trk->lpVtbl->GetParam(trk, &T_GUID_BandParam, 0, &next_mt, &bp), T_DMUS_E_NOT_FOUND, "BandTrack empty GetParam");
    CHECK(bp.pBand == NULL, "BandTrack empty pBand NULL");

    bp.pBand = NULL;
    CHECK_HR(trk->lpVtbl->SetParam(trk, &T_GUID_BandParam, 0, &bp), E_POINTER, "BandTrack SetParam NULL pBand");

    if (b0 && b1 && b2) {
        bp.mtTimePhysical = 10; bp.pBand = b0;
        CHECK_HR(trk->lpVtbl->SetParam(trk, &T_GUID_BandParam, 10, &bp), S_OK, "SetParam band 0");

        bp.mtTimePhysical = 0; bp.pBand = NULL; next_mt = -1;
        CHECK_HR(trk->lpVtbl->GetParam(trk, &T_GUID_BandParam, 1, &next_mt, &bp), S_OK, "GetParam before first band");
        CHECK(bp.pBand == b0 && bp.mtTimePhysical == 10 && next_mt == 0, "GetParam before first returns band 0");
        if (bp.pBand) IUnknown_Release(bp.pBand);

        bp.mtTimePhysical = 100; bp.pBand = b1;
        CHECK_HR(trk->lpVtbl->SetParam(trk, &T_GUID_BandParam, 100, &bp), S_OK, "SetParam band 1");
        bp.mtTimePhysical = 250; bp.pBand = b2;
        CHECK_HR(trk->lpVtbl->SetParam(trk, &T_GUID_BandParam, 250, &bp), S_OK, "SetParam band 2");

        bp.mtTimePhysical = 0; bp.pBand = NULL; next_mt = -1;
        CHECK_HR(trk->lpVtbl->GetParam(trk, &T_GUID_BandParam, 120, &next_mt, &bp), S_OK, "GetParam t=120");
        CHECK(bp.pBand == b1 && bp.mtTimePhysical == 100 && next_mt == 250, "GetParam t=120 returns band 1 and next=250");
        if (bp.pBand) IUnknown_Release(bp.pBand);

        CHECK_HR(trk->lpVtbl->SetParam(trk, &T_GUID_Clear_All_Bands, 0, NULL), S_OK, "ClearAllBands");
        bp.pBand = (IUnknown *)(uintptr_t)0x1;
        CHECK_HR(trk->lpVtbl->GetParam(trk, &T_GUID_BandParam, 0, NULL, &bp), T_DMUS_E_NOT_FOUND, "GetParam after ClearAllBands");
        CHECK(bp.pBand == NULL, "pBand cleared on NOT_FOUND");
    }

    if (b0) IUnknown_Release(b0);
    if (b1) IUnknown_Release(b1);
    if (b2) IUnknown_Release(b2);
    trk->lpVtbl->Release(trk);
}

static void test_dmime_audiopath_and_perf_graph(void)
{
    /* AudioPathConfig still exposes IDirectMusicObject + IPersistStream (dmime.dll is 32-bit WOW64-only on Win11 26100) */
    IUnknown *apc = NULL;
#ifdef _WIN64
    CHECK_HR(CoCreateInstance(&T_CLSID_DirectMusicAPConfig, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&apc), REGDB_E_CLASSNOTREG, "CoCreate AudioPathConfig x64 absent");
    return;
#else
    CHECK_HR(CoCreateInstance(&T_CLSID_DirectMusicAPConfig, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&apc), S_OK, "CoCreate AudioPathConfig");
#endif
    if (apc) {
        IUnknown *u = NULL;
        CHECK_HR(IUnknown_QueryInterface(apc, &T_IID_IDirectMusicObject, (void **)&u), S_OK, "AudioPathConfig QI DMObject");
        if (u) IUnknown_Release(u);
        u = NULL;
        CHECK_HR(IUnknown_QueryInterface(apc, &IID_IPersistStream, (void **)&u), S_OK, "AudioPathConfig QI PersistStream");
        if (u) IUnknown_Release(u);
        IUnknown_Release(apc);
    }

    T_IDirectMusicPerf8 *perf = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_DirectMusicPerf, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicPerf8, (void **)&perf), S_OK, "CoCreate Perf8");
    if (!perf) return;

    /* Performance QI IDirectMusicGraph */
    IUnknown *pgraph = NULL;
    CHECK_HR(perf->lpVtbl->QueryInterface(perf, &T_IID_IDirectMusicGraph, (void **)&pgraph), S_OK, "Perf QI IDirectMusicGraph");
    if (pgraph) IUnknown_Release(pgraph);

    CHECK_HR(perf->lpVtbl->InitAudio(perf, NULL, NULL, NULL, 1 /* SHARED_STEREOPLUSREVERB */, 64, 0x3F, NULL), S_OK, "Perf InitAudio");
    T_IDirectMusicAudioPath *ap = NULL;
    CHECK_HR(perf->lpVtbl->GetDefaultAudioPath(perf, &ap), S_OK, "GetDefaultAudioPath");
    if (ap) {
        IUnknown *u = NULL;
        CHECK_HR(ap->lpVtbl->QueryInterface(ap, &T_IID_IDirectMusicObject, (void **)&u), E_NOINTERFACE, "Live AudioPath rejects IDirectMusicObject");
        CHECK_HR(ap->lpVtbl->QueryInterface(ap, &IID_IPersistStream, (void **)&u), E_NOINTERFACE, "Live AudioPath rejects IPersistStream");

        CHECK_HR(ap->lpVtbl->GetObjectInPath(ap, 0xFFFFFFFF, 0x6000 /* DMUS_PATH_BUFFER */, 0, &T_GUID_NULL, 0, &T_IID_IDirectSoundBuffer, (void **)&u), S_OK, "GetObjectInPath DSBuffer");
        CHECK(u != NULL, "DSBuffer non-NULL");
        if (u) IUnknown_Release(u);

        u = NULL;
        CHECK_HR(ap->lpVtbl->GetObjectInPath(ap, 0xFFFFFFFF, 0x6000, 0, &T_GUID_NULL, 0, &T_IID_IDirectSoundBuffer8, (void **)&u), S_OK, "GetObjectInPath DSBuffer8");
        if (u) IUnknown_Release(u);

        u = NULL;
        CHECK_HR(ap->lpVtbl->GetObjectInPath(ap, 0xFFFFFFFF, 0x6000, 0, &T_GUID_NULL, 0, &T_IID_IDirectSoundNotify, (void **)&u), E_NOINTERFACE, "GetObjectInPath rejects DSNotify");
        CHECK_HR(ap->lpVtbl->GetObjectInPath(ap, 0xFFFFFFFF, 0x6000, 0, &T_GUID_NULL, 0, &T_IID_IDirectSound3DBuffer, (void **)&u), E_NOINTERFACE, "GetObjectInPath rejects DS3DBuffer");
        CHECK_HR(ap->lpVtbl->GetObjectInPath(ap, 0xFFFFFFFF, 0x6000, 0, &T_GUID_NULL, 0, &T_GUID_NULL, (void **)&u), E_NOINTERFACE, "GetObjectInPath rejects GUID_NULL");

        ap->lpVtbl->Release(ap);
    }

    perf->lpVtbl->Release(perf);
}

static void test_dmsynth_sink_init(void)
{
    T_IDirectMusicSynth *synth = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicSynth, (void **)&synth), S_OK, "CoCreate Synth");
    if (!synth) return;

    DWORD fsz = 18;
    CHECK_HR(synth->lpVtbl->GetFormat(synth, NULL, &fsz), T_DMUS_E_SYNTHNOTCONFIGURED, "Synth GetFormat before Open");
    IUnknown *lc = NULL;
    CHECK_HR(synth->lpVtbl->GetLatencyClock(synth, &lc), T_DMUS_E_NOSYNTHSINK, "Synth GetLatencyClock without sink");

    CHECK_HR(synth->lpVtbl->Open(synth, NULL), S_OK, "Synth Open");
    CHECK_HR(synth->lpVtbl->Activate(synth, TRUE), T_DMUS_E_NOSYNTHSINK, "Synth Activate(TRUE) without sink");
    CHECK_HR(synth->lpVtbl->Activate(synth, FALSE), S_FALSE, "Synth Activate(FALSE) when inactive");

    FakeSynthSink sink = { g_fake_sink_vtbl, 1, NULL, 0, FALSE };
    CHECK_HR(synth->lpVtbl->SetSynthSink(synth, (IUnknown *)&sink), S_OK, "SetSynthSink");
    CHECK(sink.attached_synth == synth && sink.init_calls == 1, "SetSynthSink called sink->Init(synth)");

    CHECK_HR(synth->lpVtbl->Activate(synth, TRUE), T_DMUS_E_SYNTHNOTCONFIGURED, "Activate fails when sink fails");
    sink.allow_activate = TRUE;
    CHECK_HR(synth->lpVtbl->Activate(synth, TRUE), S_OK, "Activate succeeds when sink ready");
    CHECK_HR(synth->lpVtbl->Activate(synth, TRUE), S_FALSE, "Double Activate returns S_FALSE");

    CHECK_HR(synth->lpVtbl->GetLatencyClock(synth, &lc), S_OK, "GetLatencyClock delegates to sink");
    CHECK(lc == (IUnknown *)&sink, "LatencyClock came from sink");
    if (lc) IUnknown_Release(lc);

    CHECK_HR(synth->lpVtbl->Unload(synth, 0, NULL, NULL), E_FAIL, "Unload invalid handle -> E_FAIL");
    CHECK_HR(synth->lpVtbl->Activate(synth, FALSE), S_OK, "Activate(FALSE)");
    CHECK_HR(synth->lpVtbl->SetSynthSink(synth, NULL), S_OK, "Detach sink");
    CHECK(sink.attached_synth == NULL && sink.init_calls == 2, "SetSynthSink(NULL) called sink->Init(NULL)");

    CHECK_HR(synth->lpVtbl->Close(synth), S_OK, "Synth Close");
    synth->lpVtbl->Release(synth);
}

/* ---- DirectShow minimal vtables ---- */
typedef struct T_AM_MEDIA_TYPE {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} T_AM_MEDIA_TYPE;

typedef struct T_IFileSourceFilterVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Load)(void *, LPCOLESTR, const T_AM_MEDIA_TYPE *);
    HRESULT (WINAPI *GetCurFile)(void *, LPOLESTR *, T_AM_MEDIA_TYPE *);
} T_IFileSourceFilterVtbl;
typedef struct { T_IFileSourceFilterVtbl *lpVtbl; } T_IFileSourceFilter;

typedef struct T_IBaseFilterVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, CLSID *);
    HRESULT (WINAPI *Stop)(void *);
    HRESULT (WINAPI *Pause)(void *);
    HRESULT (WINAPI *Run)(void *, LONGLONG);
    HRESULT (WINAPI *GetState)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *SetSyncSource)(void *, IUnknown *);
    HRESULT (WINAPI *GetSyncSource)(void *, IUnknown **);
    HRESULT (WINAPI *EnumPins)(void *, IUnknown **);
    HRESULT (WINAPI *FindPin)(void *, LPCWSTR, IUnknown **);
} T_IBaseFilterVtbl;
typedef struct { T_IBaseFilterVtbl *lpVtbl; } T_IBaseFilter;

typedef struct T_IFilterGraphVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddFilter)(void *, T_IBaseFilter *, LPCWSTR);
} T_IFilterGraphVtbl;
typedef struct { T_IFilterGraphVtbl *lpVtbl; } T_IFilterGraph;

typedef struct T_IDMOWrapperFilterVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, REFCLSID, REFCLSID);
} T_IDMOWrapperFilterVtbl;
typedef struct { T_IDMOWrapperFilterVtbl *lpVtbl; } T_IDMOWrapperFilter;

/* Fake outer IUnknown that flags unexpected calls (matches qasf:dmowrapper aggregation test) */
static int g_outer_calls = 0;
static HRESULT WINAPI bad_outer_QI(IUnknown *s, REFIID r, void **o) { (void)s; (void)r; (void)o; g_outer_calls++; return E_NOINTERFACE; }
static ULONG WINAPI bad_outer_AR(IUnknown *s) { (void)s; g_outer_calls++; return 2; }
static ULONG WINAPI bad_outer_Rel(IUnknown *s) { (void)s; g_outer_calls++; return 1; }
static IUnknownVtbl g_bad_outer_vtbl = { bad_outer_QI, bad_outer_AR, bad_outer_Rel };
static IUnknown g_bad_outer = { &g_bad_outer_vtbl };

static void test_qasf_and_qdvd(void)
{
    /* qasf:asfreader */
    T_IBaseFilter *asf = NULL;
    T_IFileSourceFilter *fs = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_WMAsfReader, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&asf), S_OK, "CoCreate WMAsfReader");
    if (asf) {
        CHECK_HR(asf->lpVtbl->QueryInterface(asf, &T_IID_IFileSourceFilter, (void **)&fs), S_OK, "WMAsfReader QI IFileSourceFilter");
        if (fs) {
            T_AM_MEDIA_TYPE bogus, got_mt;
            memset(&bogus, 0x11, sizeof(bogus));
            CHECK_HR(fs->lpVtbl->Load(fs, L"nonexistent_618.wmv", &bogus), S_OK, "AsfReader Load ignores bogus pmt");
            CHECK_HR(fs->lpVtbl->Load(fs, L"second_618.wmv", NULL), E_FAIL, "AsfReader Load rejects reload");
            LPOLESTR cur = NULL;
            memset(&got_mt, 0x22, sizeof(got_mt));
            CHECK_HR(fs->lpVtbl->GetCurFile(fs, &cur, &got_mt), S_OK, "AsfReader GetCurFile");
            CHECK(cur != NULL && wcscmp(cur, L"nonexistent_618.wmv") == 0, "AsfReader kept original filename");
            /* Windows clears the type, sample size, pUnk and cbFormat but leaves formattype (Wine qasf asfreader.c
             * test_filesourcefilter: expect_mt is the 0x22 fill with only those fields reset) */
            GUID fill; memset(&fill, 0x22, sizeof fill);
            CHECK(IsEqualGUID(&got_mt.majortype, &T_GUID_NULL) && IsEqualGUID(&got_mt.subtype, &T_GUID_NULL) &&
                  got_mt.lSampleSize == 0 && got_mt.pUnk == NULL && got_mt.cbFormat == 0 && IsEqualGUID(&got_mt.formattype, &fill),
                  "AsfReader GetCurFile clears type/size/pUnk/cbFormat, keeps formattype");
            if (cur) CoTaskMemFree(cur);

            CHECK_HR(asf->lpVtbl->Pause(asf), E_FAIL, "AsfReader Pause before graph join");
            T_IFilterGraph *fg = NULL;
            if (CoCreateInstance(&T_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFilterGraph, (void **)&fg) == S_OK && fg) {
                CHECK_HR(fg->lpVtbl->AddFilter(fg, asf, NULL), HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "AsfReader AddFilter missing file");
                fg->lpVtbl->Release(fg);
            }
            fs->lpVtbl->Release(fs);
        }
        asf->lpVtbl->Release(asf);
    }

    /* Real temp file for WMAsfReader pins + IMediaSeeking */
    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"asf", 0, tfile)) {
        asf = NULL; fs = NULL;
        if (CoCreateInstance(&T_CLSID_WMAsfReader, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&asf) == S_OK && asf) {
            if (asf->lpVtbl->QueryInterface(asf, &T_IID_IFileSourceFilter, (void **)&fs) == S_OK && fs) {
                CHECK_HR(fs->lpVtbl->Load(fs, tfile, NULL), S_OK, "AsfReader Load real file");
                T_IFilterGraph *fg = NULL;
                if (CoCreateInstance(&T_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFilterGraph, (void **)&fg) == S_OK && fg) {
                    CHECK_HR(fg->lpVtbl->AddFilter(fg, asf, NULL), S_OK, "AsfReader AddFilter real file");
                    IUnknown *vpin = NULL, *apin = NULL, *seek = NULL;
                    CHECK_HR(asf->lpVtbl->FindPin(asf, L"Raw Video 0", &vpin), S_OK, "AsfReader FindPin Raw Video 0");
                    CHECK_HR(asf->lpVtbl->FindPin(asf, L"Raw Audio 1", &apin), S_OK, "AsfReader FindPin Raw Audio 1");
                    if (vpin) {
                        CHECK_HR(IUnknown_QueryInterface(vpin, &T_IID_IMediaSeeking, (void **)&seek), S_OK, "AsfOutPin QI IMediaSeeking");
                        if (seek) IUnknown_Release(seek);
                        IUnknown_Release(vpin);
                    }
                    if (apin) IUnknown_Release(apin);
                    fg->lpVtbl->Release(fg);
                }
                fs->lpVtbl->Release(fs);
            }
            asf->lpVtbl->Release(asf);
        }
        DeleteFileW(tfile);
    }

    /* qasf:dmowrapper fake aggregation + uninitialized state */
    g_outer_calls = 0;
    IUnknown *bad_f = (IUnknown *)(uintptr_t)0xdeadbeef;
    CHECK_HR(CoCreateInstance(&T_CLSID_DMOWrapperFilter, &g_bad_outer, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&bad_f), E_NOINTERFACE, "DMOWrapper agg non-IUnknown -> E_NOINTERFACE");
    CHECK(bad_f == NULL, "DMOWrapper agg failure zeroes out");
    IUnknown *unk = NULL, *unk2 = NULL;
    T_IBaseFilter *flt = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_DMOWrapperFilter, &g_bad_outer, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk), S_OK, "DMOWrapper agg IUnknown");
    if (unk) {
        CHECK(unk != &g_bad_outer, "DMOWrapper returns own IUnknown");
        CHECK_HR(IUnknown_QueryInterface(unk, &T_IID_IBaseFilter, (void **)&flt), S_OK, "DMOWrapper QI IBaseFilter");
        if (flt) {
            CHECK_HR(flt->lpVtbl->QueryInterface(flt, &IID_IUnknown, (void **)&unk2), S_OK, "DMOWrapper filter->QI(IUnknown)");
            CHECK(unk2 == unk, "DMOWrapper identity without outer delegation");
            if (unk2) IUnknown_Release(unk2);
            CHECK_HR(flt->lpVtbl->Pause(flt), E_FAIL, "DMOWrapper uninit Pause -> E_FAIL");
            CHECK_HR(flt->lpVtbl->Stop(flt), E_FAIL, "DMOWrapper uninit Stop -> E_FAIL");
            flt->lpVtbl->Release(flt);
        }
        IUnknown_Release(unk);
    }
    CHECK(g_outer_calls == 0, "DMOWrapper never delegated to outer");

    /* qdvd:navigator */
    T_IBaseFilter *nav = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_DVDNavigator, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&nav), S_OK, "CoCreate DVDNavigator");
    if (nav) {
        IUnknown *u = NULL;
        CHECK_HR(nav->lpVtbl->QueryInterface(nav, &T_IID_IDvdControl2, (void **)&u), S_OK, "DVDNavigator QI IDvdControl2");
        if (u) IUnknown_Release(u);
        u = NULL;
        CHECK_HR(nav->lpVtbl->QueryInterface(nav, &T_IID_IDvdInfo2, (void **)&u), S_OK, "DVDNavigator QI IDvdInfo2");
        if (u) IUnknown_Release(u);
        u = NULL;
        CHECK_HR(nav->lpVtbl->QueryInterface(nav, &T_IID_IAMFilterMiscFlags, (void **)&u), E_NOINTERFACE, "DVDNavigator rejects IAMFilterMiscFlags");
        nav->lpVtbl->Release(nav);
    }
}

/* ---- WMP minimal vtables ---- */
typedef struct T_IWMPPlaylistVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    HRESULT (WINAPI *get_count)(void *, LONG *);
    HRESULT (WINAPI *get_name)(void *, BSTR *);
    HRESULT (WINAPI *put_name)(void *, BSTR);
} T_IWMPPlaylistVtbl;
typedef struct { T_IWMPPlaylistVtbl *lpVtbl; } T_IWMPPlaylist;

typedef struct T_IWMPMediaVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    HRESULT (WINAPI *get_isIdentical)(void *, void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_sourceURL)(void *, BSTR *);
    HRESULT (WINAPI *get_name)(void *, BSTR *);
    HRESULT (WINAPI *put_name)(void *, BSTR);
} T_IWMPMediaVtbl;
typedef struct { T_IWMPMediaVtbl *lpVtbl; } T_IWMPMedia;

typedef struct T_IWMPControlsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    HRESULT (WINAPI *get_isAvailable)(void *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *play)(void *);
    HRESULT (WINAPI *stop)(void *);
} T_IWMPControlsVtbl;
typedef struct { T_IWMPControlsVtbl *lpVtbl; } T_IWMPControls;

typedef struct T_IWMPSettingsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    HRESULT (WINAPI *get_isAvailable)(void *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *get_autoStart)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_autoStart)(void *, VARIANT_BOOL);
    void *pad[4]; /* baseURL, defaultFrame */
    HRESULT (WINAPI *get_invokeURLs)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_invokeURLs)(void *, VARIANT_BOOL);
    void *pad2[8]; /* mute, playCount, rate, balance */
    HRESULT (WINAPI *get_volume)(void *, LONG *);
    HRESULT (WINAPI *put_volume)(void *, LONG);
    void *pad3[2]; /* getMode, setMode */
    HRESULT (WINAPI *get_enableErrorDialogs)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_enableErrorDialogs)(void *, VARIANT_BOOL);
} T_IWMPSettingsVtbl;
typedef struct { T_IWMPSettingsVtbl *lpVtbl; } T_IWMPSettings;

typedef struct T_IWMPPlayer4Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    HRESULT (WINAPI *close)(void *);
    HRESULT (WINAPI *get_URL)(void *, BSTR *);
    HRESULT (WINAPI *put_URL)(void *, BSTR);
    HRESULT (WINAPI *get_openState)(void *, LONG *);
    HRESULT (WINAPI *get_playState)(void *, LONG *);
    HRESULT (WINAPI *get_controls)(void *, T_IWMPControls **);
    HRESULT (WINAPI *get_settings)(void *, T_IWMPSettings **);
    HRESULT (WINAPI *get_currentMedia)(void *, T_IWMPMedia **);
    HRESULT (WINAPI *put_currentMedia)(void *, T_IWMPMedia *);
    HRESULT (WINAPI *get_mediaCollection)(void *, void **);
    HRESULT (WINAPI *get_playlistCollection)(void *, void **);
    HRESULT (WINAPI *get_versionInfo)(void *, BSTR *);
    HRESULT (WINAPI *launchURL)(void *, BSTR);
    HRESULT (WINAPI *get_network)(void *, IUnknown **);
    HRESULT (WINAPI *get_currentPlaylist)(void *, T_IWMPPlaylist **);
    HRESULT (WINAPI *put_currentPlaylist)(void *, T_IWMPPlaylist *);
    void *pad[5]; /* cdrom, closedCaption, isOnline, Error, status */
    HRESULT (WINAPI *get_dvd)(void *, void **);
    HRESULT (WINAPI *newPlaylist)(void *, BSTR, BSTR, T_IWMPPlaylist **);
    HRESULT (WINAPI *newMedia)(void *, BSTR, T_IWMPMedia **);
} T_IWMPPlayer4Vtbl;
typedef struct { T_IWMPPlayer4Vtbl *lpVtbl; } T_IWMPPlayer4;

static void test_wmp_media_and_oleobj(void)
{
    T_IWMPPlayer4 *p4 = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWMPPlayer4, (void **)&p4), S_OK, "CoCreate WMP");
    if (!p4) return;

    /* Playlist */
    T_IWMPPlaylist *pl = NULL, *pl2 = NULL;
    CHECK_HR(p4->lpVtbl->get_currentPlaylist(p4, &pl), S_OK, "get_currentPlaylist");
    CHECK(pl != NULL, "currentPlaylist non-NULL");
    if (pl) {
        LONG cnt = -1;
        CHECK_HR(pl->lpVtbl->get_count(pl, NULL), E_POINTER, "playlist get_count NULL");
        CHECK_HR(pl->lpVtbl->get_count(pl, &cnt), S_OK, "playlist get_count");
        CHECK(cnt == 0, "playlist initially empty");
        BSTR nm = SysAllocString(L"CustomPL");
        CHECK_HR(p4->lpVtbl->newPlaylist(p4, nm, NULL, &pl2), S_OK, "newPlaylist");
        if (pl2) {
            BSTR got = NULL;
            CHECK(pl2 != pl, "newPlaylist distinct instance");
            CHECK_HR(pl2->lpVtbl->get_name(pl2, &got), S_OK, "newPlaylist get_name");
            CHECK(got && wcscmp(got, L"CustomPL") == 0, "newPlaylist name matches");
            if (got) SysFreeString(got);
            pl2->lpVtbl->Release(pl2);
        }
        SysFreeString(nm);
        pl->lpVtbl->Release(pl);
    }

    /* Media */
    T_IWMPMedia *m = NULL, *m2 = NULL;
    CHECK_HR(p4->lpVtbl->get_currentMedia(p4, &m), S_FALSE, "get_currentMedia initially S_FALSE");
    CHECK(m == NULL, "get_currentMedia initially NULL");
    BSTR u1 = SysAllocString(L"http://example.org/dir/track.mp3");
    CHECK_HR(p4->lpVtbl->newMedia(p4, u1, &m), S_OK, "newMedia http path");
    SysFreeString(u1);
    if (m) {
        BSTR mn = NULL;
        CHECK_HR(m->lpVtbl->get_name(m, NULL), E_POINTER, "media get_name NULL");
        CHECK_HR(m->lpVtbl->put_name(m, NULL), E_POINTER, "media put_name NULL");
        CHECK_HR(m->lpVtbl->get_name(m, &mn), S_OK, "media get_name");
        CHECK(mn && wcscmp(mn, L"track") == 0, "media name derived from path");
        if (mn) SysFreeString(mn);
        CHECK_HR(p4->lpVtbl->put_currentMedia(p4, m), S_OK, "put_currentMedia");
        CHECK_HR(p4->lpVtbl->get_currentMedia(p4, &m2), S_OK, "get_currentMedia after put");
        CHECK(m2 != NULL && m2 != m, "get_currentMedia returns fresh wrapper");
        if (m2) m2->lpVtbl->Release(m2);
        m->lpVtbl->Release(m);
    }
    BSTR u2 = SysAllocString(L"http://invalid_url.mp3");
    CHECK_HR(p4->lpVtbl->newMedia(p4, u2, &m), S_OK, "newMedia host-only");
    SysFreeString(u2);
    if (m) {
        BSTR mn = NULL;
        CHECK_HR(m->lpVtbl->get_name(m, &mn), S_OK, "media host-only get_name");
        CHECK(mn && wcscmp(mn, L"invalid_url.mp3") == 0, "media host-only keeps ext");
        if (mn) SysFreeString(mn);
        m->lpVtbl->Release(m);
    }

    /* Controls / Network / Settings identity */
    T_IWMPControls *ctrl = NULL;
    CHECK_HR(p4->lpVtbl->get_controls(p4, &ctrl), S_OK, "get_controls");
    if (ctrl) {
        IUnknown *bad = NULL;
        CHECK_HR(ctrl->lpVtbl->QueryInterface(ctrl, &T_IID_IWMPPlayer, (void **)&bad), E_NOINTERFACE, "controls rejects QI IWMPPlayer");
        ctrl->lpVtbl->Release(ctrl);
    }
    IUnknown *net = NULL;
    CHECK_HR(p4->lpVtbl->get_network(p4, &net), S_OK, "get_network");
    if (net) {
        IUnknown *bad = NULL;
        CHECK_HR(IUnknown_QueryInterface(net, &T_IID_IWMPPlayer, (void **)&bad), E_NOINTERFACE, "network rejects QI IWMPPlayer");
        IUnknown_Release(net);
    }
    T_IWMPSettings *set1 = NULL, *set2 = NULL;
    CHECK_HR(p4->lpVtbl->get_settings(p4, &set1), S_OK, "get_settings");
    CHECK_HR(p4->lpVtbl->QueryInterface(p4, &T_IID_IWMPSettings, (void **)&set2), S_OK, "QI IWMPSettings");
    CHECK(set1 != NULL && set1 == set2, "get_settings matches QI IWMPSettings");
    if (set1) {
        VARIANT_BOOL vb = 0;
        LONG vol = -1;
        CHECK_HR(set1->lpVtbl->get_autoStart(set1, &vb), S_OK, "get_autoStart");
        CHECK(vb == VARIANT_TRUE, "autoStart default TRUE");
        CHECK_HR(set1->lpVtbl->put_autoStart(set1, VARIANT_FALSE), S_OK, "put_autoStart FALSE");
        CHECK_HR(set1->lpVtbl->get_autoStart(set1, &vb), S_OK, "get_autoStart updated");
        CHECK(vb == VARIANT_FALSE, "autoStart FALSE");
        CHECK_HR(set1->lpVtbl->put_volume(set1, 77), S_OK, "put_volume");
        CHECK_HR(set1->lpVtbl->get_volume(set1, &vol), S_OK, "get_volume");
        CHECK(vol == 77, "volume 77");
        set1->lpVtbl->Release(set1);
    }
    if (set2) set2->lpVtbl->Release(set2);

    /* IProvideClassInfo2 + ITypeInfo */
    IProvideClassInfo2 *pci = NULL;
    CHECK_HR(p4->lpVtbl->QueryInterface(p4, &IID_IProvideClassInfo2, (void **)&pci), S_OK, "WMP QI IProvideClassInfo2");
    if (pci) {
        GUID g = { 0 };
        CHECK_HR(IProvideClassInfo2_GetGUID(pci, GUIDKIND_DEFAULT_SOURCE_DISP_IID, &g), S_OK, "GetGUID source disp");
        CHECK(IsEqualGUID(&g, &T_IID__WMPOCXEvents), "GetGUID == _WMPOCXEvents");
        ITypeInfo *ti = NULL;
        CHECK_HR(IProvideClassInfo2_GetClassInfo(pci, &ti), S_OK, "GetClassInfo");
        if (ti) {
            TYPEATTR *ta = NULL;
            CHECK_HR(ITypeInfo_GetTypeAttr(ti, &ta), S_OK, "GetTypeAttr");
            if (ta) {
                CHECK(IsEqualGUID(&ta->guid, &T_CLSID_WindowsMediaPlayer), "TypeAttr guid == CLSID_WMP");
                ITypeInfo_ReleaseTypeAttr(ti, ta);
            }
            ITypeInfo_Release(ti);
        }
        IProvideClassInfo2_Release(pci);
    }

    /* IConnectionPointContainer */
    IConnectionPointContainer *cpc = NULL;
    CHECK_HR(p4->lpVtbl->QueryInterface(p4, &IID_IConnectionPointContainer, (void **)&cpc), S_OK, "WMP QI CPC");
    if (cpc) {
        IConnectionPoint *cp = NULL;
        CHECK_HR(IConnectionPointContainer_FindConnectionPoint(cpc, &IID_IPropertyNotifySink, &cp), T_CONNECT_E_NOCONNECTION, "CPC rejects IPropertyNotifySink");
        CHECK_HR(IConnectionPointContainer_FindConnectionPoint(cpc, &T_IID__WMPOCXEvents, &cp), S_OK, "CPC finds _WMPOCXEvents");
        if (cp) {
            DWORD cookie = 0;
            CHECK_HR(IConnectionPoint_Advise(cp, (IUnknown *)p4, &cookie), S_OK, "CP Advise");
            CHECK(cookie == 1, "CP cookie == 1");
            CHECK_HR(IConnectionPoint_Unadvise(cp, cookie), S_OK, "CP Unadvise");
            CHECK_HR(IConnectionPoint_Unadvise(cp, cookie), T_CONNECT_E_NOCONNECTION, "CP double Unadvise");
            IConnectionPoint_Release(cp);
        }
        IConnectionPointContainer_Release(cpc);
    }

    /* IPersistStreamInit + IOleInPlaceObjectWindowless + IOleObject */
    IPersistStreamInit *psi = NULL;
    CHECK_HR(p4->lpVtbl->QueryInterface(p4, &IID_IPersistStreamInit, (void **)&psi), S_OK, "WMP QI IPersistStreamInit");
    if (psi) {
        CHECK_HR(IPersistStreamInit_InitNew(psi), E_FAIL, "InitNew before SetClientSite -> E_FAIL");
        IPersistStreamInit_Release(psi);
    }
    IOleInPlaceObject *ip = NULL;
    CHECK_HR(p4->lpVtbl->QueryInterface(p4, &IID_IOleInPlaceObjectWindowless, (void **)&ip), S_OK, "WMP QI IOleInPlaceObjectWindowless");
    if (ip) {
        HWND hw = (HWND)(uintptr_t)0xdeadbeef;
        CHECK_HR(IOleInPlaceObject_GetWindow(ip, &hw), E_UNEXPECTED, "GetWindow before activate -> E_UNEXPECTED");
        CHECK(hw == NULL, "GetWindow zeroes hwnd");
        IOleInPlaceObject_Release(ip);
    }
    IOleObject *ole = NULL;
    CHECK_HR(p4->lpVtbl->QueryInterface(p4, &IID_IOleObject, (void **)&ole), S_OK, "WMP QI IOleObject");
    if (ole) {
        SIZEL ext = { 0, 0 };
        CHECK_HR(IOleObject_GetExtent(ole, DVASPECT_CONTENT, &ext), S_OK, "GetExtent CONTENT");
        CHECK(ext.cx > 0 && ext.cy > 0, "default extent non-zero");
        CHECK_HR(IOleObject_GetExtent(ole, 0, &ext), E_FAIL, "GetExtent aspect 0 -> E_FAIL");
        CHECK_HR(IOleObject_SetExtent(ole, 0, &ext), DV_E_DVASPECT, "SetExtent aspect 0 -> DV_E_DVASPECT");
        IOleClientSite *cs = (IOleClientSite *)(uintptr_t)0xdeadbeef;
        CHECK_HR(IOleObject_GetClientSite(ole, &cs), E_FAIL, "GetClientSite unset -> E_FAIL");
        CHECK(cs == NULL, "GetClientSite zeroes out");
        IOleObject_Release(ole);
    }

    p4->lpVtbl->Release(p4);
}

static void test_devenum_propertybag_safearray(void)
{
    IParseDisplayName *parser = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_DeviceMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&parser), S_OK, "CoCreate DeviceMoniker");
    if (!parser) return;

    IMoniker *mon = NULL;
    ULONG eaten = 0;
    CHECK_HR(IParseDisplayName_ParseDisplayName(parser, NULL, (LPOLESTR)L"@device:sw:test618", &eaten, &mon), S_OK, "ParseDisplayName");
    IParseDisplayName_Release(parser);
    if (!mon) return;

    IPropertyBag *bag = NULL;
    CHECK_HR(IMoniker_BindToStorage(mon, NULL, NULL, &IID_IPropertyBag, (void **)&bag), S_OK, "BindToStorage IPropertyBag");
    if (bag) {
        VARIANT v;
        VariantInit(&v);
        V_VT(&v) = VT_UI4;
        V_UI4(&v) = 1234;
        CHECK_HR(IPropertyBag_Write(bag, L"foobar", &v), E_INVALIDARG, "PropertyBag Write VT_UI4 -> E_INVALIDARG");

        SAFEARRAYBOUND bnd = { 10, 0 };
        V_VT(&v) = VT_ARRAY | VT_UI1;
        V_ARRAY(&v) = SafeArrayCreate(VT_UI1, 1, &bnd);
        CHECK(V_ARRAY(&v) != NULL, "SafeArrayCreate VT_UI1");
        if (V_ARRAY(&v)) {
            void *p = NULL;
            if (SafeArrayAccessData(V_ARRAY(&v), &p) == S_OK && p) {
                memcpy(p, "test data", 10);
                SafeArrayUnaccessData(V_ARRAY(&v));
            }
            CHECK_HR(IPropertyBag_Write(bag, L"foobar", &v), S_OK, "PropertyBag Write VT_ARRAY|VT_UI1");
            VariantClear(&v);

            V_VT(&v) = VT_EMPTY;
            CHECK_HR(IPropertyBag_Read(bag, L"foobar", &v, NULL), S_OK, "PropertyBag Read VT_ARRAY|VT_UI1");
            CHECK(V_VT(&v) == (VT_ARRAY | VT_UI1) && V_ARRAY(&v) != NULL, "Read returned byte SAFEARRAY");
            if (V_VT(&v) == (VT_ARRAY | VT_UI1) && V_ARRAY(&v)) {
                void *p2 = NULL;
                CHECK_HR(SafeArrayAccessData(V_ARRAY(&v), &p2), S_OK, "SafeArrayAccessData readback");
                if (p2) {
                    CHECK(memcmp(p2, "test data", 10) == 0, "SafeArray bytes match");
                    SafeArrayUnaccessData(V_ARRAY(&v));
                }
            }
            VariantClear(&v);
        }
        IPropertyBag_Release(bag);
    }
    IMoniker_Release(mon);
}

typedef struct T_IWMWriterVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProfileByID)(void *, REFGUID);
    HRESULT (WINAPI *SetProfile)(void *, void *);
    HRESULT (WINAPI *SetOutputFilename)(void *, LPCWSTR);
    HRESULT (WINAPI *GetInputCount)(void *, DWORD *);
    HRESULT (WINAPI *GetInputProps)(void *, DWORD, void **);
    HRESULT (WINAPI *SetInputProps)(void *, DWORD, void *);
    HRESULT (WINAPI *GetInputFormatCount)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputFormat)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *BeginWriting)(void *);
    HRESULT (WINAPI *EndWriting)(void *);
    HRESULT (WINAPI *AllocateSample)(void *, DWORD, IUnknown **);
} T_IWMWriterVtbl;
typedef struct { T_IWMWriterVtbl *lpVtbl; } T_IWMWriter;

static volatile LONG g_wmv_av_armed = 0;
static volatile DWORD g_wmv_av_code = 0;
static DWORD g_wmv_av_tid = 0;
static jmp_buf g_wmv_av_jb;

static LONG CALLBACK wmv_av_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_wmv_av_armed || GetCurrentThreadId() != g_wmv_av_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_wmv_av_armed = 0;
        g_wmv_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_wmv_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_wmvcore_writer(void)
{
    HMODULE mod = LoadLibraryW(L"wmvcore.dll");
    CHECK(mod != NULL, "LoadLibrary wmvcore.dll");
    if (!mod) return;

    typedef HRESULT (WINAPI *p_WMCreateWriter)(IUnknown *, T_IWMWriter **);
    typedef HRESULT (WINAPI *p_WMCreateWriterPriv)(T_IWMWriter **);
    p_WMCreateWriter volatile fn_w = (p_WMCreateWriter)(void *)GetProcAddress(mod, "WMCreateWriter");
    p_WMCreateWriterPriv volatile fn_wp = (p_WMCreateWriterPriv)(void *)GetProcAddress(mod, "WMCreateWriterPriv");
    CHECK(fn_w != NULL && fn_wp != NULL, "GetProcAddress WMCreateWriter(Priv)");
    if (!fn_w || !fn_wp) { FreeLibrary(mod); return; }

    /* Win11 26100: WMCreateWriter(NULL, NULL) and WMCreateWriterPriv(NULL) raise STATUS_ACCESS_VIOLATION. */
    g_wmv_av_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, wmv_av_veh);
    g_wmv_av_code = 0;
    if (setjmp(g_wmv_av_jb) == 0) { g_wmv_av_armed = 1; (void)fn_w(NULL, NULL); g_wmv_av_armed = 0; }
    CHECK(g_wmv_av_code == EXCEPTION_ACCESS_VIOLATION, "WMCreateWriter NULL out raises AV");
    g_wmv_av_code = 0;
    if (setjmp(g_wmv_av_jb) == 0) { g_wmv_av_armed = 1; (void)fn_wp(NULL); g_wmv_av_armed = 0; }
    CHECK(g_wmv_av_code == EXCEPTION_ACCESS_VIOLATION, "WMCreateWriterPriv NULL out raises AV");
    if (veh) RemoveVectoredExceptionHandler(veh);

    T_IWMWriter *w = NULL, *w2 = NULL;
    CHECK_HR(fn_w(NULL, &w), S_OK, "WMCreateWriter");
    if (w) {
        IUnknown *u = NULL;
        CHECK_HR(w->lpVtbl->QueryInterface(w, &T_IID_IWMWriterSink, (void **)&u), E_NOINTERFACE, "Writer rejects IWMWriterSink");
        CHECK_HR(w->lpVtbl->QueryInterface(w, &T_IID_IWMWriter, (void **)&u), S_OK, "Writer QI IWMWriter"); if (u) IUnknown_Release(u);
        CHECK_HR(w->lpVtbl->QueryInterface(w, &T_IID_IWMWriterAdvanced, (void **)&u), S_OK, "Writer QI Advanced"); if (u) IUnknown_Release(u);
        CHECK_HR(w->lpVtbl->QueryInterface(w, &T_IID_IWMWriterAdvanced2, (void **)&u), S_OK, "Writer QI Advanced2"); if (u) IUnknown_Release(u);
        CHECK_HR(w->lpVtbl->QueryInterface(w, &T_IID_IWMWriterAdvanced3, (void **)&u), S_OK, "Writer QI Advanced3"); if (u) IUnknown_Release(u);
        CHECK_HR(w->lpVtbl->QueryInterface(w, &T_IID_IWMWriterPreprocess, (void **)&u), S_OK, "Writer QI Preprocess"); if (u) IUnknown_Release(u);
        CHECK_HR(w->lpVtbl->QueryInterface(w, &T_IID_IWMHeaderInfo, (void **)&u), S_OK, "Writer QI HeaderInfo"); if (u) IUnknown_Release(u);
        CHECK_HR(w->lpVtbl->QueryInterface(w, &T_IID_IWMHeaderInfo3, (void **)&u), S_OK, "Writer QI HeaderInfo3"); if (u) IUnknown_Release(u);

        CHECK_HR(w->lpVtbl->EndWriting(w), T_NS_E_INVALID_REQUEST, "EndWriting before BeginWriting");
        CHECK_HR(w->lpVtbl->BeginWriting(w), S_OK, "BeginWriting");
        IUnknown *samp = NULL;
        CHECK_HR(w->lpVtbl->AllocateSample(w, 256, &samp), S_OK, "AllocateSample");
        CHECK(samp != NULL, "AllocateSample non-NULL");
        if (samp) IUnknown_Release(samp);
        CHECK_HR(w->lpVtbl->EndWriting(w), S_OK, "EndWriting");
        w->lpVtbl->Release(w);
    }

    CHECK_HR(fn_wp(&w2), S_OK, "WMCreateWriterPriv");
    if (w2) {
        IUnknown *u = NULL;
        CHECK_HR(w2->lpVtbl->QueryInterface(w2, &T_IID_IWMWriter, (void **)&u), S_OK, "WriterPriv QI IWMWriter");
        if (u) IUnknown_Release(u);
        w2->lpVtbl->Release(w2);
    }

    FreeLibrary(mod);
}

/* ---- rev-618 regression checks (H1-H6, M1, M3, M5, M6, L1, L2, L9) ---- */
typedef struct { void **v; LONG refs; } CountUnk;
static HRESULT WINAPI cu_qi(IUnknown *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&((CountUnk *)s)->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cu_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((CountUnk *)s)->refs); }
static ULONG WINAPI cu_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((CountUnk *)s)->refs); }
static void *g_cu_vtbl[3] = { (void *)cu_qi, (void *)cu_ar, (void *)cu_rel };

static volatile LONG g_sink_stop = 0;
static void *g_sink_adv = NULL;
static DWORD WINAPI writer_sink_reader(void *arg)
{
    typedef HRESULT (WINAPI *get_sink_t)(void *, DWORD, IUnknown **);
    (void)arg;
    while (!g_sink_stop) {
        IUnknown *s = NULL;
        if (((get_sink_t)((void ***)g_sink_adv)[0][4])(g_sink_adv, 0, &s) == S_OK && s)
            IUnknown_Release(s);
    }
    return 0;
}

typedef struct {
    IOleInPlaceSiteVtbl *lpVtbl;
    LONG refs;
    HWND parent;
    int can_activate_calls;
    int on_activate_calls;
    int on_deactivate_calls;
    int get_ctx_calls;
} PlainInPlaceSite;

static HRESULT WINAPI pips_qi(IOleInPlaceSite *s, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IOleWindow) || IsEqualIID(riid, &IID_IOleInPlaceSite)) {
        InterlockedIncrement(&((PlainInPlaceSite *)s)->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pips_ar(IOleInPlaceSite *s) { return (ULONG)InterlockedIncrement(&((PlainInPlaceSite *)s)->refs); }
static ULONG WINAPI pips_rel(IOleInPlaceSite *s) { return (ULONG)InterlockedDecrement(&((PlainInPlaceSite *)s)->refs); }
static HRESULT WINAPI pips_getwin(IOleInPlaceSite *s, HWND *ph) { *ph = ((PlainInPlaceSite *)s)->parent; return S_OK; }
static HRESULT WINAPI pips_csh(IOleInPlaceSite *s, BOOL f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI pips_can(IOleInPlaceSite *s) { ((PlainInPlaceSite *)s)->can_activate_calls++; return S_OK; }
static HRESULT WINAPI pips_onact(IOleInPlaceSite *s) { ((PlainInPlaceSite *)s)->on_activate_calls++; return S_OK; }
static HRESULT WINAPI pips_onui(IOleInPlaceSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI pips_ctx(IOleInPlaceSite *s, IOleInPlaceFrame **f, IOleInPlaceUIWindow **d, LPRECT pr, LPRECT cr, LPOLEINPLACEFRAMEINFO fi)
{
    (void)fi;
    ((PlainInPlaceSite *)s)->get_ctx_calls++;
    if (f) *f = NULL;
    if (d) *d = NULL;
    if (pr) { pr->left = 0; pr->top = 0; pr->right = 80; pr->bottom = 60; }
    if (cr) { cr->left = 0; cr->top = 0; cr->right = 80; cr->bottom = 60; }
    return S_OK;
}
static HRESULT WINAPI pips_scroll(IOleInPlaceSite *s, SIZE sz) { (void)s; (void)sz; return S_OK; }
static HRESULT WINAPI pips_onuideact(IOleInPlaceSite *s, BOOL f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI pips_ondeact(IOleInPlaceSite *s) { ((PlainInPlaceSite *)s)->on_deactivate_calls++; return S_OK; }
static HRESULT WINAPI pips_disc(IOleInPlaceSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI pips_undo(IOleInPlaceSite *s) { (void)s; return S_OK; }
static HRESULT WINAPI pips_pos(IOleInPlaceSite *s, LPCRECT r) { (void)s; (void)r; return S_OK; }
static IOleInPlaceSiteVtbl g_pips_vtbl = {
    pips_qi, pips_ar, pips_rel, pips_getwin, pips_csh, pips_can, pips_onact, pips_onui,
    pips_ctx, pips_scroll, pips_onuideact, pips_ondeact, pips_disc, pips_undo, pips_pos
};

static void test_rev618_fixes(void)
{
    /* H1: Writer::Advanced::GetSink vs RemoveSink race */
    {
        HMODULE mod = LoadLibraryW(L"wmvcore.dll");
        typedef HRESULT (WINAPI *p_WMCreateWriter)(IUnknown *, T_IWMWriter **);
        p_WMCreateWriter fn_w = mod ? (p_WMCreateWriter)(void *)GetProcAddress(mod, "WMCreateWriter") : NULL;
        T_IWMWriter *w = NULL;
        if (fn_w && fn_w(NULL, &w) == S_OK && w) {
            void *adv = NULL;
            if (w->lpVtbl->QueryInterface(w, &T_IID_IWMWriterAdvanced, &adv) == S_OK && adv) {
                typedef HRESULT (WINAPI *sink_op_t)(void *, IUnknown *);
                CountUnk s1 = { g_cu_vtbl, 1 }, s2 = { g_cu_vtbl, 1 };
                g_sink_adv = adv; g_sink_stop = 0;
                HANDLE th = CreateThread(NULL, 0, writer_sink_reader, NULL, 0, NULL);
                for (int i = 0; i < 10000; ++i) {
                    IUnknown *cur = (i & 1) ? (IUnknown *)&s1 : (IUnknown *)&s2;
                    ((sink_op_t)((void ***)adv)[0][5])(adv, cur);
                    ((sink_op_t)((void ***)adv)[0][6])(adv, cur);
                }
                g_sink_stop = 1;
                if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
                CHECK(s1.refs == 1 && s2.refs == 1, "H1 Writer::Advanced GetSink/RemoveSink race ref balance");
                IUnknown_Release((IUnknown *)adv);
            }
            w->lpVtbl->Release(w);
        }
        if (mod) FreeLibrary(mod);
    }

    /* H2 + H5 + M5 + M6 + L9: WMP fixes */
    {
        T_IWMPPlayer4 *p4 = NULL;
        if (CoCreateInstance(&T_CLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWMPPlayer4, (void **)&p4) == S_OK && p4) {
            /* H2: get_currentItem(NULL) -> E_POINTER */
            T_IWMPControls *ctrl = NULL;
            if (p4->lpVtbl->get_controls(p4, &ctrl) == S_OK && ctrl) {
                typedef HRESULT (WINAPI *get_ci_t)(void *, void **);
                CHECK_HR(((get_ci_t)((void ***)ctrl)[0][18])(ctrl, NULL), E_POINTER, "H2 get_currentItem(NULL) -> E_POINTER (no media)");
                BSTR u = SysAllocString(L"C:\\h2\\song.mp3");
                p4->lpVtbl->put_URL(p4, u);
                SysFreeString(u);
                CHECK_HR(((get_ci_t)((void ***)ctrl)[0][18])(ctrl, NULL), E_POINTER, "H2 get_currentItem(NULL) -> E_POINTER (with media)");
                ctrl->lpVtbl->Release(ctrl);
            }

            /* M6: repeated get_currentMedia shares cached wrapper; put_currentPlaylist keeps items & identity */
            T_IWMPMedia *m1 = NULL, *m2 = NULL;
            CHECK_HR(p4->lpVtbl->get_currentMedia(p4, &m1), S_OK, "M6 get_currentMedia #1");
            CHECK_HR(p4->lpVtbl->get_currentMedia(p4, &m2), S_OK, "M6 get_currentMedia #2");
            CHECK(m1 != NULL && m1 == m2, "M6 repeated get_currentMedia shares cached object");
            if (m2) m2->lpVtbl->Release(m2);

            T_IWMPPlaylist *pl = NULL, *pl2 = NULL;
            BSTR pn = SysAllocString(L"CustomPL");
            if (p4->lpVtbl->newPlaylist(p4, pn, NULL, &pl) == S_OK && pl) {
                typedef HRESULT (WINAPI *append_t)(void *, void *);
                if (m1) ((append_t)((void ***)pl)[0][18])(pl, m1);
                CHECK_HR(p4->lpVtbl->put_currentPlaylist(p4, pl), S_OK, "M6 put_currentPlaylist");
                CHECK_HR(p4->lpVtbl->get_currentPlaylist(p4, &pl2), S_OK, "M6 get_currentPlaylist");
                LONG cnt = -1;
                if (pl2) pl2->lpVtbl->get_count(pl2, &cnt);
                CHECK(pl2 == pl && cnt == 1, "M6 put_currentPlaylist preserves identity and items");
                if (pl2) pl2->lpVtbl->Release(pl2);
                pl->lpVtbl->Release(pl);
            }
            SysFreeString(pn);
            if (m1) m1->lpVtbl->Release(m1);

            /* M5 + L9: persistent connection points across FindConnectionPoint + Advise QI check */
            IConnectionPointContainer *cpc = NULL;
            if (p4->lpVtbl->QueryInterface(p4, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc) {
                IConnectionPoint *cp1 = NULL, *cp2 = NULL;
                if (IConnectionPointContainer_FindConnectionPoint(cpc, &T_IID__WMPOCXEvents, &cp1) == S_OK && cp1) {
                    CountUnk bad_sink = { g_cu_vtbl, 1 };
                    DWORD cookie = 99;
                    CHECK_HR(IConnectionPoint_Advise(cp1, (IUnknown *)&bad_sink, &cookie), (HRESULT)0x80040202, "L9 Advise non-IDispatch -> CONNECT_E_CANNOTCONNECT");
                    CHECK(cookie == 0 && bad_sink.refs == 1, "L9 rejected Advise zeroes cookie and doesn't leak ref");
                    CHECK_HR(IConnectionPoint_Advise(cp1, (IUnknown *)p4, &cookie), S_OK, "M5 Advise on cp1");
                    IConnectionPoint_Release(cp1);
                    CHECK_HR(IConnectionPointContainer_FindConnectionPoint(cpc, &T_IID__WMPOCXEvents, &cp2), S_OK, "M5 re-fetch cp2");
                    if (cp2) {
                        CHECK_HR(IConnectionPoint_Unadvise(cp2, cookie), S_OK, "M5 Unadvise on re-fetched cp2 succeeds");
                        IConnectionPoint_Release(cp2);
                    }
                }
                IConnectionPointContainer_Release(cpc);
            }

            /* H5: DoVerb IOleInPlaceSite fallback + single InPlaceDeactivate */
            IOleObject *ole = NULL;
            IOleInPlaceObject *ip = NULL;
            if (p4->lpVtbl->QueryInterface(p4, &IID_IOleObject, (void **)&ole) == S_OK && ole &&
                p4->lpVtbl->QueryInterface(p4, &IID_IOleInPlaceObject, (void **)&ip) == S_OK && ip) {
                HWND parent = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
                PlainInPlaceSite site = { &g_pips_vtbl, 1, parent, 0, 0, 0, 0 };
                RECT rc = { 0, 0, 80, 60 };
                CHECK_HR(IOleObject_SetClientSite(ole, (IOleClientSite *)&site), S_OK, "H5 SetClientSite(plain IOleInPlaceSite)");
                CHECK_HR(IOleObject_DoVerb(ole, OLEIVERB_INPLACEACTIVATE, NULL, (IOleClientSite *)&site, 0, NULL, &rc), S_OK, "H5 DoVerb INPLACEACTIVATE");
                CHECK(site.can_activate_calls == 1 && site.on_activate_calls == 1 && site.get_ctx_calls == 1,
                      "H5 DoVerb called IOleInPlaceSite fallback");
                HWND hw = NULL;
                if (parent) {
                    CHECK_HR(IOleInPlaceObject_GetWindow(ip, &hw), S_OK, "H5 GetWindow after DoVerb");
                    CHECK(hw != NULL, "H5 host window created");
                }
                CHECK_HR(IOleInPlaceObject_InPlaceDeactivate(ip), S_OK, "H5 InPlaceDeactivate #1");
                CHECK_HR(IOleInPlaceObject_InPlaceDeactivate(ip), S_OK, "H5 InPlaceDeactivate #2");
                CHECK(site.on_deactivate_calls == (hw ? 1 : 0), "H5 OnInPlaceDeactivate called once");
                IOleObject_SetClientSite(ole, NULL);
                if (parent) DestroyWindow(parent);
            }
            if (ip) IOleInPlaceObject_Release(ip);
            if (ole) IOleObject_Release(ole);
            p4->lpVtbl->Release(p4);
        }
    }

    /* H3: Pause/Run failure does not corrupt state_ to State_Paused / State_Running */
    {
        T_IBaseFilter *flt = NULL;
        if (CoCreateInstance(&T_CLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&flt) == S_OK && flt) {
            DWORD st = 99;
            CHECK_HR(flt->lpVtbl->Pause(flt), E_FAIL, "H3 DMOWrapper Pause #1 -> E_FAIL");
            CHECK_HR(flt->lpVtbl->Pause(flt), E_FAIL, "H3 DMOWrapper Pause #2 -> E_FAIL (not cached S_OK)");
            CHECK_HR(flt->lpVtbl->Run(flt, 0), E_FAIL, "H3 DMOWrapper Run -> E_FAIL");
            CHECK_HR(flt->lpVtbl->GetState(flt, 0, &st), S_OK, "H3 DMOWrapper GetState");
            CHECK(st == 0 /* State_Stopped */, "H3 DMOWrapper state stays State_Stopped");
            CHECK_HR(flt->lpVtbl->Stop(flt), E_FAIL, "H3 DMOWrapper Stop uninit -> E_FAIL");
            flt->lpVtbl->Release(flt);
        }
    }

    /* H4 + L1 + L2: WMAsfReaderFilter AddFilter -> Load order + SourcePinSeeking */
    {
        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        if (GetTempPathW(MAX_PATH, tdir) && GetTempFileNameW(tdir, L"af4", 0, tfile)) {
            T_IBaseFilter *asf = NULL;
            T_IFileSourceFilter *fs = NULL;
            T_IFilterGraph *fg = NULL;
            if (CoCreateInstance(&T_CLSID_WMAsfReader, NULL, CLSCTX_INPROC_SERVER, &T_IID_IBaseFilter, (void **)&asf) == S_OK && asf &&
                asf->lpVtbl->QueryInterface(asf, &T_IID_IFileSourceFilter, (void **)&fs) == S_OK && fs &&
                CoCreateInstance(&T_CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &T_IID_IFilterGraph, (void **)&fg) == S_OK && fg) {
                CHECK_HR(fg->lpVtbl->AddFilter(fg, asf, NULL), S_OK, "H4 AddFilter before Load");
                CHECK_HR(fs->lpVtbl->Load(fs, L"Z:\\definitely_missing_618_h4.wmv", NULL),
                         HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND), "H4 Load(missing) after AddFilter fails");
                CHECK_HR(fs->lpVtbl->Load(fs, tfile, NULL), S_OK, "H4 Load(real) after AddFilter succeeds");
                IUnknown *vpin = NULL, *seek = NULL;
                CHECK_HR(asf->lpVtbl->FindPin(asf, L"Raw Video 0", &vpin), S_OK, "H4 pins created on Load after AddFilter");
                if (vpin && IUnknown_QueryInterface(vpin, &T_IID_IMediaSeeking, (void **)&seek) == S_OK && seek) {
                    typedef HRESULT (WINAPI *chk_t)(void *, DWORD *);
                    typedef HRESULT (WINAPI *rate_t)(void *, double);
                    DWORD caps = 0x80000001u;
                    CHECK_HR(((chk_t)((void ***)seek)[0][4])(seek, &caps), S_FALSE, "L2 CheckCapabilities partial -> S_FALSE");
                    CHECK(caps == 1u, "L2 CheckCapabilities masks unsupported bits");
                    caps = 0x80000000u;
                    CHECK_HR(((chk_t)((void ***)seek)[0][4])(seek, &caps), E_FAIL, "L2 CheckCapabilities unsupported -> E_FAIL");
                    volatile double zero = 0.0;
                    CHECK_HR(((rate_t)((void ***)seek)[0][17])(seek, zero / zero), E_INVALIDARG, "L1 SetRate(NaN) -> E_INVALIDARG");
                    IUnknown_Release(seek);
                }
                if (vpin) IUnknown_Release(vpin);
                CHECK_HR(asf->lpVtbl->Pause(asf), S_OK, "H4 Pause succeeds after AddFilter->Load");
                CHECK_HR(asf->lpVtbl->Stop(asf), S_OK, "H4 Stop succeeds after AddFilter->Load");
            }
            if (fg) fg->lpVtbl->Release(fg);
            if (fs) fs->lpVtbl->Release(fs);
            if (asf) asf->lpVtbl->Release(asf);
            DeleteFileW(tfile);
        }
    }

    /* H6: download_buffer with dwDLId == UINT32_MAX does not wrap next_dlid_ to 0 */
    {
        T_IDirectMusic8 *dm = NULL;
        IUnknown *port = NULL;
        T_IDirectMusicPortDL *pdl = NULL;
        if (CoCreateInstance(&T_CLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusic8, (void **)&dm) == S_OK && dm &&
            dm->lpVtbl->CreatePort(dm, &T_CLSID_DirectMusicSynth, NULL, &port, NULL) == S_OK && port &&
            IUnknown_QueryInterface(port, &T_IID_IDirectMusicPortDL, (void **)&pdl) == S_OK && pdl) {
            T_IDirectMusicDownload *dl = NULL, *got = NULL;
            if (pdl->lpVtbl->AllocateBuffer(pdl, sizeof(T_DMUS_DOWNLOADINFO) + 16, &dl) == S_OK && dl) {
                T_DMUS_DOWNLOADINFO *info = NULL;
                DWORD sz = 0, id = 0;
                if (dl->lpVtbl->GetBuffer(dl, (void **)&info, &sz) == S_OK && info) {
                    info->cbSize = sz;
                    info->dwDLId = 0xFFFFFFFFu;
                    info->dwDLType = 2;
                    info->dwNumOffsetTableEntries = 0;
                    CHECK_HR(pdl->lpVtbl->Download(pdl, dl), S_OK, "H6 Download dwDLId=UINT32_MAX");
                    CHECK_HR(pdl->lpVtbl->GetBuffer(pdl, 0xFFFFFFFFu, &got), S_OK, "H6 GetBuffer(UINT32_MAX) succeeds (no wrap)");
                    if (got) got->lpVtbl->Release(got);
                    CHECK_HR(pdl->lpVtbl->GetDLId(pdl, &id, 1), E_OUTOFMEMORY, "H6 GetDLId after UINT32_MAX -> E_OUTOFMEMORY");
                    pdl->lpVtbl->Unload(pdl, dl);
                }
                dl->lpVtbl->Release(dl);
            }
        }
        if (pdl) pdl->lpVtbl->Release(pdl);
        if (port) IUnknown_Release(port);
        if (dm) dm->lpVtbl->Release(dm);
    }

    /* M3: DirectMusicSynthObj::Open resets active_ after Close */
    {
        T_IDirectMusicSynth *synth = NULL;
        if (CoCreateInstance(&T_CLSID_DirectMusicSynth, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDirectMusicSynth, (void **)&synth) == S_OK && synth) {
            FakeSynthSink sink = { g_fake_sink_vtbl, 1, NULL, 0, TRUE };
            CHECK_HR(synth->lpVtbl->SetSynthSink(synth, (IUnknown *)&sink), S_OK, "M3 SetSynthSink");
            CHECK_HR(synth->lpVtbl->Open(synth, NULL), S_OK, "M3 Open #1");
            CHECK_HR(synth->lpVtbl->Activate(synth, TRUE), S_OK, "M3 Activate #1");
            CHECK_HR(synth->lpVtbl->Close(synth), S_OK, "M3 Close");
            CHECK_HR(synth->lpVtbl->Open(synth, NULL), S_OK, "M3 Open #2");
            CHECK_HR(synth->lpVtbl->Activate(synth, TRUE), S_OK, "M3 Activate #2 returns S_OK (not S_FALSE)");
            synth->lpVtbl->Activate(synth, FALSE);
            synth->lpVtbl->SetSynthSink(synth, NULL);
            synth->lpVtbl->Close(synth);
            synth->lpVtbl->Release(synth);
        }
    }

    /* M1: read_byte_safearray unlocks SAFEARRAY when pvData == NULL */
    {
        IParseDisplayName *parser = NULL;
        IMoniker *mon = NULL;
        IPropertyBag *bag = NULL;
        ULONG eaten = 0;
        if (CoCreateInstance(&T_CLSID_DeviceMoniker, NULL, CLSCTX_INPROC_SERVER, &IID_IParseDisplayName, (void **)&parser) == S_OK && parser &&
            IParseDisplayName_ParseDisplayName(parser, NULL, (LPOLESTR)L"@device:sw:m1_618", &eaten, &mon) == S_OK && mon &&
            IMoniker_BindToStorage(mon, NULL, NULL, &IID_IPropertyBag, (void **)&bag) == S_OK && bag) {
            SAFEARRAY *psa = NULL;
            if (SafeArrayAllocDescriptor(1, &psa) == S_OK && psa) {
                psa->cbElements = 1;
                psa->rgsabound[0].cElements = 4;
                VARIANT v;
                VariantInit(&v);
                V_VT(&v) = VT_ARRAY | VT_UI1;
                V_ARRAY(&v) = psa;
                CHECK_HR(IPropertyBag_Write(bag, L"nodata", &v), E_INVALIDARG, "M1 Write pvData==NULL -> E_INVALIDARG");
                CHECK(psa->cLocks == 0, "M1 SAFEARRAY not left locked");
                CHECK_HR(SafeArrayDestroyDescriptor(psa), S_OK, "M1 SafeArrayDestroyDescriptor succeeds");
            }
        }
        if (bag) IPropertyBag_Release(bag);
        if (mon) IMoniker_Release(mon);
        if (parser) IParseDisplayName_Release(parser);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_dmusic_port_download();
    test_dmband_track();
    test_dmime_audiopath_and_perf_graph();
    test_dmsynth_sink_init();
    test_qasf_and_qdvd();
    test_wmp_media_and_oleobj();
    test_devenum_propertybag_safearray();
    test_wmvcore_writer();
    test_rev618_fixes();

    CoUninitialize();

    printf("media_misc_618: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("MEDIA_MISC_618 OK\n");
        return 0;
    }
    return 1;
}
