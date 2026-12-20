/*
 * Topic 483 unit test: all 44 DirectShow / WMP / DirectShow-devenum COM classes
 * plus ksproxy.ax, strmdll, msdmo, msvfw32, quartz, avicap32, dxva2 exports.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <oaidl.h>
#include <oleidl.h>
#include <dshow.h>
#include <amstream.h>
#include <dmodshow.h>
#include <dmo.h>
#include <qedit.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)

/* All 44 CLSIDs (exact values from docs/missing/p1-4-video.md) */
DEFINE_GUID(T_CLSID_AMAudioData,            0xf2468580, 0xaf8a, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(T_CLSID_AMAudioStream,          0x8496e040, 0xaf4c, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(T_CLSID_AMDirectDrawStream,     0x49c47ce4, 0x9ba4, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(T_CLSID_AMMultiMediaStream,     0x49c47ce5, 0x9ba4, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);
DEFINE_GUID(T_CLSID_MediaStreamFilter,      0x49c47ce0, 0x9ba4, 0x11d0, 0x82, 0x12, 0x00, 0xc0, 0x4f, 0xc3, 0x2c, 0x45);

DEFINE_GUID(T_CLSID_ActiveMovieCategories,    0xda4e3da0, 0xd07d, 0x11d0, 0xbd, 0x50, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_AudioCompressorCategory,  0x33d9a761, 0x90c8, 0x11d0, 0xbd, 0x43, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_AudioInputDeviceCategory, 0x33d9a762, 0x90c8, 0x11d0, 0xbd, 0x43, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_AudioRendererCategory,    0xe0f158e1, 0xcb04, 0x11d0, 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_DeviceMoniker,            0x4315d437, 0x5b8c, 0x11d0, 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_LegacyAmFilterCategory,   0x083863f1, 0x70de, 0x11d0, 0xbd, 0x40, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_MidiRendererCategory,     0x4efe2452, 0x168a, 0x11d1, 0xbc, 0x76, 0x00, 0xc0, 0x4f, 0xb9, 0x45, 0x3b);
DEFINE_GUID(T_CLSID_SystemDeviceEnum,         0x62be5d10, 0x60eb, 0x11d0, 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_VideoCompressorCategory,  0x33d9a760, 0x90c8, 0x11d0, 0xbd, 0x43, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_VideoInputDeviceCategory, 0x860bb310, 0x5d01, 0x11d0, 0xbd, 0x3b, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);

DEFINE_GUID(T_CLSID_MPEGLayer3Decoder,      0x38be3000, 0xdbf4, 0x11d0, 0x86, 0x0e, 0x00, 0xa0, 0x24, 0xcf, 0xef, 0x6d);
DEFINE_GUID(T_CLSID_DMOWrapperFilter,       0x94297043, 0xbd82, 0x4dfd, 0xb0, 0xde, 0x81, 0x77, 0x73, 0x9c, 0x6d, 0x20);
DEFINE_GUID(T_CLSID_WMAsfReader,            0x187463a0, 0x5bb7, 0x11d3, 0xac, 0xbe, 0x00, 0x80, 0xc7, 0x5e, 0x24, 0x6e);

DEFINE_GUID(T_CLSID_AVICo,                  0xd76e2820, 0x1563, 0x11cf, 0xac, 0x98, 0x00, 0xaa, 0x00, 0x4c, 0x0f, 0xa9);
DEFINE_GUID(T_CLSID_AudioRecord,            0xe30629d2, 0x27e5, 0x11ce, 0x87, 0x5d, 0x00, 0x60, 0x8c, 0xb7, 0x80, 0x66);
DEFINE_GUID(T_CLSID_AviDest,                0xe2510970, 0xf137, 0x11ce, 0x8b, 0x67, 0x00, 0xaa, 0x00, 0xa3, 0xf1, 0xa6);
DEFINE_GUID(T_CLSID_CaptureGraphBuilder,    0xbf87b6e0, 0x8c27, 0x11d0, 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
DEFINE_GUID(T_CLSID_CaptureGraphBuilder2,   0xbf87b6e1, 0x8c27, 0x11d0, 0xb3, 0xf0, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
DEFINE_GUID(T_CLSID_FileWriter,             0x8596e5f0, 0x0da5, 0x11d0, 0xbd, 0x21, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_SmartTee,               0xcc58e280, 0x8aa1, 0x11d1, 0xb3, 0xf1, 0x00, 0xaa, 0x00, 0x37, 0x61, 0xc5);
DEFINE_GUID(T_CLSID_VfwCapture,             0x1b544c22, 0xfd0b, 0x11ce, 0x8c, 0x63, 0x00, 0xaa, 0x00, 0x44, 0xb5, 0x1e);

DEFINE_GUID(T_CLSID_DVDNavigator,           0x9b8c4620, 0x2c1a, 0x11d0, 0x84, 0x93, 0x00, 0xa0, 0x24, 0x38, 0xad, 0x48);
DEFINE_GUID(T_CLSID_DvdGraphBuilder,        0xfcc152b7, 0xf372, 0x11d0, 0x8e, 0x00, 0x00, 0xc0, 0x4f, 0xd7, 0xc0, 0x8b);

DEFINE_GUID(T_CLSID_AMTimeline,             0x78530b75, 0x61f9, 0x11d2, 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02);
DEFINE_GUID(T_CLSID_MediaDet,               0x65bd0711, 0x24d2, 0x4ff7, 0x93, 0x24, 0xed, 0x2e, 0x5d, 0x3a, 0xba, 0xfa);

DEFINE_GUID(T_CLSID_ACMWrapper,             0x6a08cf80, 0x0e18, 0x11cf, 0xa2, 0x4d, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x67);
DEFINE_GUID(T_CLSID_AVIDec,                 0xcf49d4e0, 0x1115, 0x11ce, 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_CLSID_AllocPresenter,         0x99d54f63, 0x1a69, 0x41ae, 0xaa, 0x4d, 0xc9, 0x76, 0xeb, 0x3f, 0x07, 0x13);
DEFINE_GUID(T_CLSID_AviSplitter,            0x1b544c20, 0xfd0b, 0x11ce, 0x8c, 0x63, 0x00, 0xaa, 0x00, 0x44, 0xb5, 0x1e);
DEFINE_GUID(T_CLSID_CMpegAudioCodec,        0x4a2286e0, 0x7bef, 0x11ce, 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c);
DEFINE_GUID(T_CLSID_CMpegVideoCodec,        0xfeb50740, 0x7bef, 0x11ce, 0x9b, 0xd9, 0x00, 0x00, 0xe2, 0x02, 0x59, 0x9c);
DEFINE_GUID(T_CLSID_Colour,                 0x1643e180, 0x90f5, 0x11ce, 0x97, 0xd5, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEFINE_GUID(T_CLSID_FilterMapper,           0xe436ebb2, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(T_CLSID_FilterMapper2,          0xcda42200, 0xbd88, 0x11d0, 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86);
DEFINE_GUID(T_CLSID_MPEG1Splitter,          0x336475d0, 0x942a, 0x11ce, 0xa8, 0x70, 0x00, 0xaa, 0x00, 0x2f, 0xea, 0xb5);
DEFINE_GUID(T_CLSID_SeekingPassThru,        0x060af76c, 0x68dd, 0x11d0, 0x8f, 0xc1, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0x9d);
DEFINE_GUID(T_CLSID_WAVEParser,             0xd51bd5a1, 0x7548, 0x11cf, 0xa5, 0x20, 0x00, 0x80, 0xc7, 0x7e, 0xf5, 0x8a);

DEFINE_GUID(T_CLSID_CResizerDMO,            0x1ea1ea14, 0x48f4, 0x4054, 0xad, 0x1a, 0xe8, 0xae, 0xe1, 0x0a, 0xc8, 0x05);
DEFINE_GUID(T_CLSID_WindowsMediaPlayer,     0x6bf52a52, 0x394a, 0x11d3, 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
DEFINE_GUID(T_GUID_NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
DEFINE_GUID(T_CLSID_Bogus,                  0xdeadbeef, 0x1234, 0x5678, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44);

/* IIDs not always in older mingw headers */
DEFINE_GUID(T_IID_IWMResizerProps, 0x57665d4c, 0x0414, 0x4faa, 0x90, 0x5b, 0x10, 0xe5, 0x46, 0xf8, 0x1c, 0x33);
DEFINE_GUID(T_IID_IWMPPlayer,      0x6bf52a4f, 0x394a, 0x11d3, 0xb1, 0x53, 0x00, 0xc0, 0x4f, 0x79, 0xfa, 0xa6);
DEFINE_GUID(T_IID_IWMPPlayer4,     0x6c497d62, 0x8919, 0x413c, 0x82, 0xdb, 0xe9, 0x35, 0xfb, 0x3e, 0xc5, 0x84);
DEFINE_GUID(T_IID_IFilterMapper3,  0xb79bb0b1, 0x33c1, 0x11d1, 0xab, 0xe1, 0x00, 0xa0, 0xc9, 0x05, 0xf3, 0x75);
DEFINE_GUID(T_IID_IDMOWrapperFilter, 0x52d6f586, 0x9f0f, 0x4824, 0x8f, 0xc8, 0xe3, 0x2c, 0xa0, 0x49, 0x30, 0xc2);

typedef struct T_IWMResizerProps T_IWMResizerProps;
typedef struct T_IWMResizerPropsVtbl {
    HRESULT (WINAPI *QueryInterface)(T_IWMResizerProps *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMResizerProps *);
    ULONG   (WINAPI *Release)(T_IWMResizerProps *);
    HRESULT (WINAPI *SetResizerQuality)(T_IWMResizerProps *, LONG);
    HRESULT (WINAPI *SetInterlaceMode)(T_IWMResizerProps *, LONG);
    HRESULT (WINAPI *SetClipRegion)(T_IWMResizerProps *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *SetFullCropRegion)(T_IWMResizerProps *, LONG, LONG, LONG, LONG, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *GetFullCropRegion)(T_IWMResizerProps *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *, LONG *);
} T_IWMResizerPropsVtbl;
struct T_IWMResizerProps { const T_IWMResizerPropsVtbl *lpVtbl; };

typedef struct T_IWMPPlayer4 T_IWMPPlayer4;
typedef struct T_IWMPPlayer4Vtbl {
    HRESULT (WINAPI *QueryInterface)(T_IWMPPlayer4 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWMPPlayer4 *);
    ULONG   (WINAPI *Release)(T_IWMPPlayer4 *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_IWMPPlayer4 *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_IWMPPlayer4 *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(T_IWMPPlayer4 *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_IWMPPlayer4 *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *close)(T_IWMPPlayer4 *);
    HRESULT (WINAPI *get_URL)(T_IWMPPlayer4 *, BSTR *);
    HRESULT (WINAPI *put_URL)(T_IWMPPlayer4 *, BSTR);
    HRESULT (WINAPI *get_openState)(T_IWMPPlayer4 *, LONG *);
    HRESULT (WINAPI *get_playState)(T_IWMPPlayer4 *, LONG *);
    HRESULT (WINAPI *get_controls)(T_IWMPPlayer4 *, IDispatch **);
    HRESULT (WINAPI *get_settings)(T_IWMPPlayer4 *, IDispatch **);
    HRESULT (WINAPI *get_currentMedia)(T_IWMPPlayer4 *, IDispatch **);
    HRESULT (WINAPI *put_currentMedia)(T_IWMPPlayer4 *, IDispatch *);
    HRESULT (WINAPI *get_mediaCollection)(T_IWMPPlayer4 *, IDispatch **);
    HRESULT (WINAPI *get_playlistCollection)(T_IWMPPlayer4 *, IDispatch **);
    HRESULT (WINAPI *get_versionInfo)(T_IWMPPlayer4 *, BSTR *);
    HRESULT (WINAPI *launchURL)(T_IWMPPlayer4 *, BSTR);
    HRESULT (WINAPI *get_network)(T_IWMPPlayer4 *, IDispatch **);
    HRESULT (WINAPI *get_currentPlaylist)(T_IWMPPlayer4 *, IDispatch **);
    HRESULT (WINAPI *put_currentPlaylist)(T_IWMPPlayer4 *, IDispatch *);
    HRESULT (WINAPI *get_cdromCollection)(T_IWMPPlayer4 *, IDispatch **);
    HRESULT (WINAPI *get_closedCaption)(T_IWMPPlayer4 *, IDispatch **);
    HRESULT (WINAPI *get_isOnline)(T_IWMPPlayer4 *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Error)(T_IWMPPlayer4 *, IDispatch **);
    HRESULT (WINAPI *get_status)(T_IWMPPlayer4 *, BSTR *);
    HRESULT (WINAPI *get_dvd)(T_IWMPPlayer4 *, IDispatch **);
    HRESULT (WINAPI *newPlaylist)(T_IWMPPlayer4 *, BSTR, BSTR, IDispatch **);
    HRESULT (WINAPI *newMedia)(T_IWMPPlayer4 *, BSTR, IDispatch **);
    HRESULT (WINAPI *get_enabled)(T_IWMPPlayer4 *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_enabled)(T_IWMPPlayer4 *, VARIANT_BOOL);
    HRESULT (WINAPI *get_fullScreen)(T_IWMPPlayer4 *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_fullScreen)(T_IWMPPlayer4 *, VARIANT_BOOL);
    HRESULT (WINAPI *get_enableContextMenu)(T_IWMPPlayer4 *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_enableContextMenu)(T_IWMPPlayer4 *, VARIANT_BOOL);
    HRESULT (WINAPI *put_uiMode)(T_IWMPPlayer4 *, BSTR);
    HRESULT (WINAPI *get_uiMode)(T_IWMPPlayer4 *, BSTR *);
} T_IWMPPlayer4Vtbl;
struct T_IWMPPlayer4 { const T_IWMPPlayer4Vtbl *lpVtbl; };

typedef HRESULT (WINAPI *pfn_DllGetClassObject)(REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *pfn_DllCanUnloadNow)(void);
typedef HRESULT (WINAPI *pfn_DllReg)(void);

static void check_com_identity(IUnknown *a, IUnknown *b)
{
    IUnknown *ua = NULL, *ub = NULL;
    CHECK_HR(IUnknown_QueryInterface(a, &IID_IUnknown, (void **)&ua), S_OK);
    CHECK_HR(IUnknown_QueryInterface(b, &IID_IUnknown, (void **)&ub), S_OK);
    CHECK(ua != NULL && ua == ub);
    if (ua) IUnknown_Release(ua);
    if (ub) IUnknown_Release(ub);
}

static void test_all_44_classes(void)
{
    static const struct { const WCHAR *dll; const CLSID *clsid; const char *name; BOOL has_can_unload; } all[] = {
        /* amstream (5) */
        { L"amstream.dll", &T_CLSID_AMAudioData,            "AMAudioData",            TRUE },
        { L"amstream.dll", &T_CLSID_AMAudioStream,          "AMAudioStream",          TRUE },
        { L"amstream.dll", &T_CLSID_AMDirectDrawStream,     "AMDirectDrawStream",     TRUE },
        { L"amstream.dll", &T_CLSID_AMMultiMediaStream,     "AMMultiMediaStream",     TRUE },
        { L"amstream.dll", &T_CLSID_MediaStreamFilter,      "MediaStreamFilter",      TRUE },
        /* devenum (10) */
        { L"devenum.dll",  &T_CLSID_ActiveMovieCategories,    "ActiveMovieCategories",    TRUE },
        { L"devenum.dll",  &T_CLSID_AudioCompressorCategory,  "AudioCompressorCategory",  TRUE },
        { L"devenum.dll",  &T_CLSID_AudioInputDeviceCategory, "AudioInputDeviceCategory", TRUE },
        { L"devenum.dll",  &T_CLSID_AudioRendererCategory,    "AudioRendererCategory",    TRUE },
        { L"devenum.dll",  &T_CLSID_DeviceMoniker,            "DeviceMoniker",            TRUE },
        { L"devenum.dll",  &T_CLSID_LegacyAmFilterCategory,   "LegacyAmFilterCategory",   TRUE },
        { L"devenum.dll",  &T_CLSID_MidiRendererCategory,     "MidiRendererCategory",     TRUE },
        { L"devenum.dll",  &T_CLSID_SystemDeviceEnum,         "SystemDeviceEnum",         TRUE },
        { L"devenum.dll",  &T_CLSID_VideoCompressorCategory,  "VideoCompressorCategory",  TRUE },
        { L"devenum.dll",  &T_CLSID_VideoInputDeviceCategory, "VideoInputDeviceCategory", TRUE },
        /* quartz (12) */
        { L"quartz.dll",   &T_CLSID_ACMWrapper,             "ACMWrapper",             TRUE },
        { L"quartz.dll",   &T_CLSID_AVIDec,                 "AVIDec",                 TRUE },
        { L"quartz.dll",   &T_CLSID_AllocPresenter,         "AllocPresenter",         TRUE },
        { L"quartz.dll",   &T_CLSID_AviSplitter,            "AviSplitter",            TRUE },
        { L"quartz.dll",   &T_CLSID_CMpegAudioCodec,        "CMpegAudioCodec",        TRUE },
        { L"quartz.dll",   &T_CLSID_CMpegVideoCodec,        "CMpegVideoCodec",        TRUE },
        { L"quartz.dll",   &T_CLSID_Colour,                 "Colour",                 TRUE },
        { L"quartz.dll",   &T_CLSID_FilterMapper,           "FilterMapper",           TRUE },
        { L"quartz.dll",   &T_CLSID_FilterMapper2,          "FilterMapper2",          TRUE },
        { L"quartz.dll",   &T_CLSID_MPEG1Splitter,          "MPEG1Splitter",          TRUE },
        { L"quartz.dll",   &T_CLSID_SeekingPassThru,        "SeekingPassThru",        TRUE },
        { L"quartz.dll",   &T_CLSID_WAVEParser,             "WAVEParser",             TRUE },
        /* qcap (8) */
        { L"qcap.dll",     &T_CLSID_AVICo,                  "AVICo",                  TRUE },
        { L"qcap.dll",     &T_CLSID_AudioRecord,            "AudioRecord",            TRUE },
        { L"qcap.dll",     &T_CLSID_AviDest,                "AviDest",                TRUE },
        { L"qcap.dll",     &T_CLSID_CaptureGraphBuilder,    "CaptureGraphBuilder",    TRUE },
        { L"qcap.dll",     &T_CLSID_CaptureGraphBuilder2,   "CaptureGraphBuilder2",   TRUE },
        { L"qcap.dll",     &T_CLSID_FileWriter,             "FileWriter",             TRUE },
        { L"qcap.dll",     &T_CLSID_SmartTee,               "SmartTee",               TRUE },
        { L"qcap.dll",     &T_CLSID_VfwCapture,             "VfwCapture",             TRUE },
        /* qasf (2) */
        { L"qasf.dll",     &T_CLSID_DMOWrapperFilter,       "DMOWrapperFilter",       TRUE },
        { L"qasf.dll",     &T_CLSID_WMAsfReader,            "WMAsfReader",            TRUE },
        /* qdvd (2) */
        { L"qdvd.dll",     &T_CLSID_DVDNavigator,           "DVDNavigator",           TRUE },
        { L"qdvd.dll",     &T_CLSID_DvdGraphBuilder,        "DvdGraphBuilder",        TRUE },
        /* qedit (2) */
        { L"qedit.dll",    &T_CLSID_AMTimeline,             "AMTimeline",             TRUE },
        { L"qedit.dll",    &T_CLSID_MediaDet,               "MediaDet",               TRUE },
        /* l3codecx.ax (1) */
        { L"l3codecx.ax",  &T_CLSID_MPEGLayer3Decoder,      "MPEGLayer3Decoder",      FALSE },
        /* vidreszr (1) */
        { L"vidreszr.dll", &T_CLSID_CResizerDMO,            "CResizerDMO",            TRUE },
        /* wmp (1) */
        { L"wmp.dll",      &T_CLSID_WindowsMediaPlayer,     "WindowsMediaPlayer",     TRUE },
    };
    CHECK(sizeof(all) / sizeof(*all) == 44);

    for (unsigned i = 0; i < sizeof(all) / sizeof(*all); i++) {
        /* 1. CoCreateInstance */
        IUnknown *u = NULL;
        HRESULT hr = CoCreateInstance(all[i].clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&u);
        if (hr != S_OK || !u) {
            printf("FAIL: CoCreateInstance(%s) = %#lx\n", all[i].name, (unsigned long)hr);
            fails++;
            continue;
        }
        /* QI NULL ppv -> E_POINTER, bogus IID -> E_NOINTERFACE + NULL out */
        CHECK_HR(IUnknown_QueryInterface(u, &IID_IUnknown, NULL), E_POINTER);
        void *bogus = (void *)(uintptr_t)0x1234;
        CHECK_HR(IUnknown_QueryInterface(u, &T_CLSID_Bogus, &bogus), E_NOINTERFACE);
        CHECK(bogus == NULL);
        CHECK(IUnknown_Release(u) == 0);

        /* 2. DllGetClassObject */
        HMODULE mod = LoadLibraryW(all[i].dll);
        CHECK(mod != NULL);
        if (!mod) continue;
        pfn_DllGetClassObject gco = (pfn_DllGetClassObject)GetProcAddress(mod, "DllGetClassObject");
        CHECK(gco != NULL);
        if (all[i].has_can_unload) {
            pfn_DllCanUnloadNow cun = (pfn_DllCanUnloadNow)GetProcAddress(mod, "DllCanUnloadNow");
            CHECK(cun != NULL && cun() == S_FALSE);
        }
        pfn_DllReg reg = (pfn_DllReg)GetProcAddress(mod, "DllRegisterServer");
        pfn_DllReg unreg = (pfn_DllReg)GetProcAddress(mod, "DllUnregisterServer");
        CHECK(reg != NULL && reg() == S_OK);
        CHECK(unreg != NULL && unreg() == S_OK);

        if (gco) {
            IClassFactory *cf = NULL;
            CHECK_HR(gco(all[i].clsid, &IID_IClassFactory, (void **)&cf), S_OK);
            if (cf) {
                IUnknown *u2 = NULL;
                CHECK_HR(IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, (void **)&u2), S_OK);
                CHECK(u2 != NULL);
                if (u2) CHECK(IUnknown_Release(u2) == 0);
                IClassFactory_Release(cf);
            }
            void *bad = (void *)(uintptr_t)0x5678;
            CHECK_HR(gco(&T_CLSID_Bogus, &IID_IClassFactory, &bad), CLASS_E_CLASSNOTAVAILABLE);
            CHECK(bad == NULL);
            CHECK_HR(gco(all[i].clsid, &IID_IClassFactory, NULL), E_POINTER);
        }
    }
}

static void test_devenum(void)
{
    ICreateDevEnum *de = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_SystemDeviceEnum, NULL, CLSCTX_INPROC_SERVER, &IID_ICreateDevEnum, (void **)&de), S_OK);
    if (!de) return;

    CHECK_HR(ICreateDevEnum_CreateClassEnumerator(de, &T_CLSID_AudioRendererCategory, NULL, 0), E_POINTER);

    IEnumMoniker *em = NULL;
    CHECK_HR(ICreateDevEnum_CreateClassEnumerator(de, &T_CLSID_AudioRendererCategory, &em, 0), S_OK);
    CHECK(em != NULL);
    if (em) {
        IMoniker *mk = NULL;
        ULONG got = 0;
        int count = 0;
        while (IEnumMoniker_Next(em, 1, &mk, &got) == S_OK && got == 1 && mk) {
            count++;
            IPropertyBag *bag = NULL;
            CHECK_HR(IMoniker_BindToStorage(mk, NULL, NULL, &IID_IPropertyBag, (void **)&bag), S_OK);
            if (bag) {
                VARIANT v;
                VariantInit(&v);
                CHECK_HR(IPropertyBag_Read(bag, L"FriendlyName", &v, NULL), S_OK);
                CHECK(v.vt == VT_BSTR && v.bstrVal != NULL && wcslen(v.bstrVal) > 0);
                VariantClear(&v);
                VariantInit(&v);
                CHECK_HR(IPropertyBag_Read(bag, L"CLSID", &v, NULL), S_OK);
                CHECK(v.vt == VT_BSTR && v.bstrVal != NULL && v.bstrVal[0] == L'{');
                VariantClear(&v);
                /* H3 regression: uninitialized caller VARIANT with garbage bstrVal + type coercion VT_I4 -> VT_BSTR */
                if (count == 1) {
                    VARIANT dirty;
                    memset(&dirty, 0xCC, sizeof(dirty));
                    dirty.vt = VT_BSTR;
                    dirty.bstrVal = (BSTR)(uintptr_t)0xdeadbeef;
                    CHECK_HR(IPropertyBag_Read(bag, L"WaveOutId", &dirty, NULL), E_INVALIDARG);
                    CHECK(dirty.vt == VT_BSTR && dirty.bstrVal == (BSTR)(uintptr_t)0xdeadbeef);
                }
                IPropertyBag_Release(bag);
            }
            LPOLESTR dn = NULL;
            CHECK_HR(IMoniker_GetDisplayName(mk, NULL, NULL, &dn), S_OK);
            CHECK(dn != NULL && wcsncmp(dn, L"@device:sw:", 11) == 0);
            if (dn) CoTaskMemFree(dn);
            if (count == 1) {
                IBaseFilter *flt = NULL;
                CHECK_HR(IMoniker_BindToObject(mk, NULL, NULL, &IID_IBaseFilter, (void **)&flt), S_OK);
                CHECK(flt != NULL);
                if (flt) IBaseFilter_Release(flt);
            }
            IMoniker_Release(mk);
        }
        CHECK(count >= 2);
        IEnumMoniker_Release(em);
    }

    /* LegacyAmFilterCategory */
    em = NULL;
    CHECK_HR(ICreateDevEnum_CreateClassEnumerator(de, &T_CLSID_LegacyAmFilterCategory, &em, 0), S_OK);
    CHECK(em != NULL);
    if (em) {
        IMoniker *mk = NULL;
        ULONG got = 0;
        CHECK_HR(IEnumMoniker_Next(em, 1, &mk, &got), S_OK);
        CHECK(got == 1 && mk != NULL);
        if (mk) IMoniker_Release(mk);
        IEnumMoniker_Release(em);
    }

    /* ActiveMovieCategories */
    em = NULL;
    CHECK_HR(ICreateDevEnum_CreateClassEnumerator(de, &T_CLSID_ActiveMovieCategories, &em, 0), S_OK);
    CHECK(em != NULL);
    if (em) IEnumMoniker_Release(em);

    /* Unknown category -> S_FALSE and NULL */
    em = (IEnumMoniker *)(uintptr_t)0x1234;
    CHECK_HR(ICreateDevEnum_CreateClassEnumerator(de, &T_CLSID_Bogus, &em, 0), S_FALSE);
    CHECK(em == NULL);

    ICreateDevEnum_Release(de);
}

static void test_filter_mapper_and_seeking(void)
{
    IFilterMapper2 *fm2 = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_FilterMapper2, NULL, CLSCTX_INPROC_SERVER, &IID_IFilterMapper2, (void **)&fm2), S_OK);
    if (fm2) {
        IFilterMapper *fm1 = NULL;
        CHECK_HR(IFilterMapper2_QueryInterface(fm2, &IID_IFilterMapper, (void **)&fm1), S_OK);
        if (fm1) {
            check_com_identity((IUnknown *)fm2, (IUnknown *)fm1);
            IEnumRegFilters *erf = NULL;
            CHECK_HR(IFilterMapper_EnumMatchingFilters(fm1, &erf, 0x200000, FALSE, T_GUID_NULL, T_GUID_NULL, FALSE, FALSE, T_GUID_NULL, T_GUID_NULL), S_OK);
            CHECK(erf != NULL);
            if (erf) {
                REGFILTER *rf = NULL, *rf2 = NULL;
                ULONG got = 0;
                CHECK_HR(IEnumRegFilters_Next(erf, 1, &rf, &got), S_OK);
                CHECK(got == 1 && rf != NULL && rf->Name != NULL);
                /* C1 regression: exercise Skip, Reset, and Clone via SDK macros */
                CHECK_HR(IEnumRegFilters_Skip(erf, 1), S_OK);
                IEnumRegFilters *cloned = NULL;
                CHECK_HR(IEnumRegFilters_Clone(erf, NULL), E_POINTER);
                CHECK_HR(IEnumRegFilters_Clone(erf, &cloned), S_OK);
                CHECK(cloned != NULL);
                if (cloned) {
                    REGFILTER *rfc = NULL;
                    ULONG gc = 0;
                    CHECK_HR(IEnumRegFilters_Next(cloned, 1, &rfc, &gc), S_OK);
                    CHECK(gc == 1 && rfc != NULL);
                    if (rfc) CoTaskMemFree(rfc);
                    IEnumRegFilters_Release(cloned);
                }
                CHECK_HR(IEnumRegFilters_Reset(erf), S_OK);
                CHECK_HR(IEnumRegFilters_Next(erf, 1, &rf2, &got), S_OK);
                CHECK(got == 1 && rf2 != NULL && rf && IsEqualGUID(&rf->Clsid, &rf2->Clsid));
                if (rf) CoTaskMemFree(rf);
                if (rf2) CoTaskMemFree(rf2);
                IEnumRegFilters_Release(erf);
            }
            IFilterMapper_Release(fm1);
        }

        IEnumMoniker *em = NULL;
        CHECK_HR(IFilterMapper2_EnumMatchingFilters(fm2, &em, 0, FALSE, 0x200000, FALSE, 0, NULL, NULL, NULL, FALSE, FALSE, 0, NULL, NULL, NULL), S_OK);
        CHECK(em != NULL);
        if (em) {
            IMoniker *mk = NULL;
            ULONG got = 0;
            CHECK_HR(IEnumMoniker_Next(em, 1, &mk, &got), S_OK);
            CHECK(got == 1 && mk != NULL);
            if (mk) IMoniker_Release(mk);
            IEnumMoniker_Release(em);
        }

        /* Register & unregister custom filter */
        REGFILTER2 rf2;
        memset(&rf2, 0, sizeof(rf2));
        rf2.dwVersion = 1;
        rf2.dwMerit = 0x600000;
        IMoniker *reg_mk = NULL;
        CHECK_HR(IFilterMapper2_RegisterFilter(fm2, &T_CLSID_Bogus, L"TestCustomFilter", &reg_mk, &T_CLSID_LegacyAmFilterCategory, NULL, &rf2), S_OK);
        CHECK(reg_mk != NULL);
        if (reg_mk) IMoniker_Release(reg_mk);
        CHECK_HR(IFilterMapper2_UnregisterFilter(fm2, &T_CLSID_LegacyAmFilterCategory, NULL, &T_CLSID_Bogus), S_OK);

        IFilterMapper2_Release(fm2);
    }

    /* SeekingPassThru */
    ISeekingPassThru *spt = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_SeekingPassThru, NULL, CLSCTX_INPROC_SERVER, &IID_ISeekingPassThru, (void **)&spt), S_OK);
    if (spt) {
        IMediaSeeking *ms = NULL;
        IMediaPosition *mp = NULL;
        CHECK_HR(ISeekingPassThru_QueryInterface(spt, &IID_IMediaSeeking, (void **)&ms), S_OK);
        CHECK_HR(ISeekingPassThru_QueryInterface(spt, &IID_IMediaPosition, (void **)&mp), S_OK);
        if (ms && mp) {
            check_com_identity((IUnknown *)spt, (IUnknown *)ms);
            check_com_identity((IUnknown *)spt, (IUnknown *)mp);
            GUID fmt = { 0 };
            CHECK_HR(IMediaSeeking_QueryPreferredFormat(ms, &fmt), S_OK);
            CHECK(IsEqualGUID(&fmt, &TIME_FORMAT_MEDIA_TIME));
            CHECK_HR(IMediaSeeking_SetRate(ms, 1.5), S_OK);
            double rate = 0.0;
            CHECK_HR(IMediaSeeking_GetRate(ms, &rate), S_OK);
            CHECK(rate > 1.49 && rate < 1.51);
            CHECK_HR(IMediaSeeking_SetRate(ms, 0.0), E_INVALIDARG);
            CHECK_HR(IMediaPosition_put_CurrentPosition(mp, 1e20), E_INVALIDARG);
            CHECK_HR(IMediaPosition_put_StopTime(mp, NAN), E_INVALIDARG);
            CHECK_HR(ISeekingPassThru_Init(spt, FALSE, NULL), E_POINTER);
        }
        if (mp) IMediaPosition_Release(mp);
        if (ms) IMediaSeeking_Release(ms);
        ISeekingPassThru_Release(spt);
    }
}

static void test_amstream(void)
{
    IAMMultiMediaStream *amm = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_AMMultiMediaStream, NULL, CLSCTX_INPROC_SERVER, &IID_IAMMultiMediaStream, (void **)&amm), S_OK);
    if (!amm) return;

    CHECK_HR(IAMMultiMediaStream_Initialize(amm, STREAMTYPE_READ, 0, NULL), S_OK);
    IGraphBuilder *gb = (IGraphBuilder *)(uintptr_t)0x1234;
    CHECK_HR(IAMMultiMediaStream_GetFilterGraph(amm, &gb), S_OK);
    CHECK(gb == NULL); /* Win11 26100: FilterGraph created lazily on AddMediaStream */

    IMediaStreamFilter *flt = NULL;
    CHECK_HR(IAMMultiMediaStream_GetFilter(amm, &flt), S_OK);
    CHECK(flt != NULL);
    if (flt) IMediaStreamFilter_Release(flt);

    IMediaStream *vstream = NULL, *astream = NULL;
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(amm, NULL, &MSPID_PrimaryVideo, 0, &vstream), S_OK);
    CHECK_HR(IAMMultiMediaStream_AddMediaStream(amm, NULL, &MSPID_PrimaryAudio, 0, &astream), S_OK);
    CHECK(vstream != NULL && astream != NULL);

    if (vstream) {
        IDirectDrawMediaStream *dds = NULL;
        CHECK_HR(IMediaStream_QueryInterface(vstream, &IID_IDirectDrawMediaStream, (void **)&dds), S_OK);
        if (dds) {
            check_com_identity((IUnknown *)vstream, (IUnknown *)dds);
            STREAM_TIME ft = 0;
            CHECK_HR(IDirectDrawMediaStream_GetTimePerFrame(dds, &ft), MS_E_NOSTREAM); /* Win11 26100: disconnected */
            IDirectDrawStreamSample *ss = NULL;
            CHECK_HR(IDirectDrawMediaStream_CreateSample(dds, NULL, NULL, 0, &ss), S_OK);
            CHECK(ss != NULL);
            if (ss) IDirectDrawStreamSample_Release(ss);
            IDirectDrawMediaStream_Release(dds);
        }
        IMediaStream_Release(vstream);
    }

    if (astream) {
        IAudioMediaStream *ams = NULL;
        CHECK_HR(IMediaStream_QueryInterface(astream, &IID_IAudioMediaStream, (void **)&ams), S_OK);
        if (ams) {
            IAudioData *ad = NULL;
            CHECK_HR(CoCreateInstance(&T_CLSID_AMAudioData, NULL, CLSCTX_INPROC_SERVER, &IID_IAudioData, (void **)&ad), S_OK);
            if (ad) {
                /* H4 regression: SetBuffer(cb, NULL, 0) allocates internal buffer */
                CHECK_HR(IAudioData_SetBuffer(ad, 256, NULL, 0), S_OK);
                DWORD len = 0, act = 99;
                BYTE *ptr = NULL;
                CHECK_HR(IAudioData_GetInfo(ad, &len, &ptr, &act), S_OK);
                CHECK(len == 256 && ptr != NULL && act == 0);
                if (ptr) { ptr[0] = 0x5A; ptr[255] = 0xA5; }
                /* Switching to caller buffer frees internal buffer cleanly */
                BYTE pcm[128] = { 0 };
                CHECK_HR(IAudioData_SetBuffer(ad, sizeof(pcm), pcm, 0), S_OK);
                CHECK_HR(IAudioData_GetInfo(ad, &len, &ptr, &act), S_OK);
                CHECK(len == sizeof(pcm) && ptr == pcm && act == 0);
                CHECK_HR(IAudioData_SetActual(ad, 64), S_OK);
                IAudioStreamSample *as = NULL;
                CHECK_HR(IAudioMediaStream_CreateSample(ams, ad, 0, &as), S_OK);
                CHECK(as != NULL);
                if (as) IAudioStreamSample_Release(as);
                IAudioData_Release(ad);
            }
            IAudioMediaStream_Release(ams);
        }
        IMediaStream_Release(astream);
    }

    IMediaStream *found = NULL;
    CHECK_HR(IAMMultiMediaStream_GetMediaStream(amm, &MSPID_PrimaryVideo, &found), S_OK);
    CHECK(found != NULL);
    /* C5 regression: release parent AMMultiMediaStream while stream survives -> weak back-pointer cleared, no UAF */
    CHECK(IAMMultiMediaStream_Release(amm) == 0);
    if (found) {
        IMultiMediaStream *parent = (IMultiMediaStream *)(uintptr_t)0x1234;
        CHECK_HR(IMediaStream_GetMultiMediaStream(found, &parent), S_OK); /* Win11 26100: S_OK + NULL when detached */
        CHECK(parent == NULL);
        IMediaStream_Release(found);
    }
}

static void test_qcap_qasf_qdvd_qedit_resizer_wmp(void)
{
    /* ICaptureGraphBuilder2 + FileWriter + AviDest */
    ICaptureGraphBuilder2 *cgb2 = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_CaptureGraphBuilder2, NULL, CLSCTX_INPROC_SERVER, &IID_ICaptureGraphBuilder2, (void **)&cgb2), S_OK);
    if (cgb2) {
        ICaptureGraphBuilder *cgb1 = NULL;
        CHECK_HR(ICaptureGraphBuilder2_QueryInterface(cgb2, &IID_ICaptureGraphBuilder, (void **)&cgb1), S_OK);
        if (cgb1) {
            check_com_identity((IUnknown *)cgb2, (IUnknown *)cgb1);
            ICaptureGraphBuilder_Release(cgb1);
        }
        IBaseFilter *mux = NULL;
        IFileSinkFilter *sink = NULL;
        CHECK_HR(ICaptureGraphBuilder2_SetOutputFileName(cgb2, &MEDIASUBTYPE_Avi, L"C:\\test_out.avi", &mux, &sink), S_OK);
        CHECK(mux != NULL && sink != NULL);
        if (sink) {
            LPOLESTR cur = NULL;
            CHECK_HR(IFileSinkFilter_GetCurFile(sink, &cur, NULL), S_OK);
            CHECK(cur != NULL && wcscmp(cur, L"C:\\test_out.avi") == 0);
            if (cur) CoTaskMemFree(cur);
            IFileSinkFilter2 *sink2 = NULL;
            CHECK_HR(IFileSinkFilter_QueryInterface(sink, &IID_IFileSinkFilter2, (void **)&sink2), S_OK);
            if (sink2) {
                CHECK_HR(IFileSinkFilter2_SetMode(sink2, AM_FILE_OVERWRITE), S_OK);
                DWORD mode = 0;
                CHECK_HR(IFileSinkFilter2_GetMode(sink2, &mode), S_OK);
                CHECK(mode == AM_FILE_OVERWRITE);
                /* H2 regression: invalid pbFormat in AM_MEDIA_TYPE -> E_POINTER (no SIGSEGV) */
                AM_MEDIA_TYPE bad_mt;
                memset(&bad_mt, 0, sizeof(bad_mt));
                bad_mt.majortype = MEDIATYPE_Stream;
                bad_mt.cbFormat = 64;
                bad_mt.pbFormat = (BYTE *)(uintptr_t)0x1234;
                CHECK_HR(IFileSinkFilter_SetFileName(sink, L"C:\\bad.avi", &bad_mt), E_POINTER);
                IFileSinkFilter2_Release(sink2);
            }
            IFileSinkFilter_Release(sink);
        }
        if (mux) IBaseFilter_Release(mux);
        IGraphBuilder *g = NULL;
        CHECK_HR(ICaptureGraphBuilder2_GetFiltergraph(cgb2, &g), S_OK);
        CHECK(g != NULL);
        if (g) IGraphBuilder_Release(g);
        ICaptureGraphBuilder2_Release(cgb2);
    }

    /* DMOWrapperFilter wrapping CResizerDMO (C4 regression: COM identity + re-init safety) */
    IDMOWrapperFilter *dmo_wrap = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDMOWrapperFilter, (void **)&dmo_wrap), S_OK);
    if (dmo_wrap) {
        CHECK_HR(IDMOWrapperFilter_Init(dmo_wrap, &T_CLSID_CResizerDMO, &T_GUID_NULL), S_OK);
        IBaseFilter *bf = NULL;
        IMediaObject *wrap_mo = NULL;
        T_IWMResizerProps *wrap_rp = NULL;
        CHECK_HR(IDMOWrapperFilter_QueryInterface(dmo_wrap, &IID_IBaseFilter, (void **)&bf), S_OK);
        CHECK_HR(IDMOWrapperFilter_QueryInterface(dmo_wrap, &IID_IMediaObject, (void **)&wrap_mo), S_OK);
        CHECK_HR(IDMOWrapperFilter_QueryInterface(dmo_wrap, &T_IID_IWMResizerProps, (void **)&wrap_rp), S_OK);
        if (bf && wrap_mo && wrap_rp) {
            check_com_identity((IUnknown *)dmo_wrap, (IUnknown *)bf);
            check_com_identity((IUnknown *)dmo_wrap, (IUnknown *)wrap_mo);
            check_com_identity((IUnknown *)dmo_wrap, (IUnknown *)wrap_rp);
            IBaseFilter *back = NULL;
            CHECK_HR(IMediaObject_QueryInterface(wrap_mo, &IID_IBaseFilter, (void **)&back), S_OK);
            CHECK(back != NULL);
            if (back) IBaseFilter_Release(back);
        }
        if (bf) {
            IEnumPins *ep = NULL;
            CHECK_HR(IBaseFilter_EnumPins(bf, &ep), S_OK);
            if (ep) {
                IPin *pins[4] = { 0 };
                ULONG got = 0;
                IEnumPins_Next(ep, 4, pins, &got);
                CHECK(got == 2);
                /* Second Init must fail with E_UNEXPECTED and MUST NOT free live pins */
                CHECK_HR(IDMOWrapperFilter_Init(dmo_wrap, &T_CLSID_CResizerDMO, &T_GUID_NULL), E_UNEXPECTED);
                PIN_DIRECTION dir = PINDIR_OUTPUT;
                if (got >= 1) CHECK_HR(IPin_QueryDirection(pins[0], &dir), S_OK);
                for (ULONG k = 0; k < got; k++) IPin_Release(pins[k]);
                IEnumPins_Release(ep);
            }
            IBaseFilter_Release(bf);
        }
        if (wrap_rp) wrap_rp->lpVtbl->Release(wrap_rp);
        if (wrap_mo) IMediaObject_Release(wrap_mo);
        IDMOWrapperFilter_Release(dmo_wrap);
    }

    /* WMAsfReader */
    IFileSourceFilter *asf = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_WMAsfReader, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSourceFilter, (void **)&asf), S_OK);
    if (asf) {
        CHECK_HR(IFileSourceFilter_Load(asf, L"C:\\movie.wmv", NULL), S_OK);
        LPOLESTR fn = NULL;
        CHECK_HR(IFileSourceFilter_GetCurFile(asf, &fn, NULL), S_OK);
        CHECK(fn != NULL && wcscmp(fn, L"C:\\movie.wmv") == 0);
        if (fn) CoTaskMemFree(fn);
        IFileSourceFilter_Release(asf);
    }

    /* DvdGraphBuilder + DVDNavigator */
    IDvdGraphBuilder *dgb = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_DvdGraphBuilder, NULL, CLSCTX_INPROC_SERVER, &IID_IDvdGraphBuilder, (void **)&dgb), S_OK);
    if (dgb) {
        IDvdControl2 *dc = NULL;
        IDvdInfo2 *di = NULL;
        CHECK_HR(IDvdGraphBuilder_GetDvdInterface(dgb, &IID_IDvdControl2, (void **)&dc), S_OK);
        CHECK_HR(IDvdGraphBuilder_GetDvdInterface(dgb, &IID_IDvdInfo2, (void **)&di), S_OK);
        if (dc && di) {
            check_com_identity((IUnknown *)dc, (IUnknown *)di);
            CHECK_HR(IDvdControl2_SetDVDDirectory(dc, L"D:\\VIDEO_TS"), S_OK);
            WCHAR dir[64] = { 0 };
            ULONG rsz = 0;
            CHECK_HR(IDvdInfo2_GetDVDDirectory(di, dir, 64, &rsz), S_OK);
            CHECK(wcscmp(dir, L"D:\\VIDEO_TS") == 0);
            DVD_DECODER_CAPS caps;
            memset(&caps, 0, sizeof(caps));
            CHECK_HR(IDvdInfo2_GetDecoderCaps(di, &caps), S_OK);
            CHECK(caps.dwSize == sizeof(caps));
        }
        if (di) IDvdInfo2_Release(di);
        if (dc) IDvdControl2_Release(dc);
        IDvdGraphBuilder_Release(dgb);
    }

    /* AMTimeline & MediaDet */
    IAMTimeline *tl = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_AMTimeline, NULL, CLSCTX_INPROC_SERVER, &IID_IAMTimeline, (void **)&tl), S_OK);
    if (tl) {
        IAMTimelineObj *grp = NULL;
        CHECK_HR(IAMTimeline_CreateEmptyNode(tl, &grp, TIMELINE_MAJOR_TYPE_GROUP), S_OK);
        CHECK(grp != NULL);
        if (grp) {
            CHECK_HR(IAMTimeline_AddGroup(tl, grp), S_OK);
            LONG cnt = 0;
            CHECK_HR(IAMTimeline_GetGroupCount(tl, &cnt), S_OK);
            CHECK(cnt == 1);
            CHECK_HR(IAMTimeline_RemGroupFromList(tl, grp), S_OK);
            IAMTimelineObj_Release(grp);
        }
        CHECK_HR(IAMTimeline_SetDefaultFPS(tl, 30.0), S_OK);
        double fps = 0.0;
        CHECK_HR(IAMTimeline_GetDefaultFPS(tl, &fps), S_OK);
        CHECK(fps > 29.9 && fps < 30.1);
        IAMTimeline_Release(tl);
    }

    IMediaDet *md = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_MediaDet, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaDet, (void **)&md), S_OK);
    if (md) {
        LONG cnt = -1;
        CHECK_HR(IMediaDet_get_OutputStreams(md, &cnt), E_INVALIDARG);
        CHECK(cnt == -1);
        CHECK_HR(IMediaDet_put_Filename(md, NULL), E_POINTER);
        ISampleGrabber *sg = NULL;
        CHECK_HR(IMediaDet_GetSampleGrabber(md, &sg), S_OK);
        CHECK(sg != NULL);
        if (sg) ISampleGrabber_Release(sg);
        IMediaDet_Release(md);
    }

    /* CResizerDMO (C2 + H2 + L1 regression) */
    IMediaObject *mo = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_CResizerDMO, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject, (void **)&mo), S_OK);
    if (mo) {
        DWORD nin = 0, nout = 0;
        CHECK_HR(IMediaObject_GetStreamCount(mo, &nin, &nout), S_OK);
        CHECK(nin == 1 && nout == 1);
        DMO_MEDIA_TYPE mt;
        memset(&mt, 0, sizeof(mt));
        CHECK_HR(IMediaObject_GetInputType(mo, 0, 0, &mt), S_OK);
        CHECK(IsEqualGUID(&mt.majortype, &MEDIATYPE_Video));
        /* H2 regression: invalid pbFormat pointer -> E_POINTER */
        DMO_MEDIA_TYPE bad_mt = mt;
        bad_mt.cbFormat = 128;
        bad_mt.pbFormat = (BYTE *)(uintptr_t)0x1234;
        CHECK_HR(IMediaObject_SetInputType(mo, 0, &bad_mt, 0), E_POINTER);
        CHECK_HR(IMediaObject_SetInputType(mo, 0, &mt, 0), S_OK);
        CHECK_HR(IMediaObject_SetOutputType(mo, 0, &mt, 0), S_OK);
        /* L1 regression: ProcessOutput requires cOut == 1 */
        DMO_OUTPUT_DATA_BUFFER ob;
        memset(&ob, 0, sizeof(ob));
        DWORD st = 99;
        CHECK_HR(IMediaObject_ProcessOutput(mo, 0, 0, &ob, &st), E_INVALIDARG);
        CHECK_HR(IMediaObject_ProcessOutput(mo, 0, 2, &ob, &st), E_INVALIDARG);
        CHECK_HR(IMediaObject_ProcessOutput(mo, 0, 1, &ob, &st), S_FALSE);
        CHECK(st == 0);
        /* C2 regression: all 5 Windows SDK IWMResizerProps methods in exact wmcodecdsp.h order */
        T_IWMResizerProps *rp = NULL;
        CHECK_HR(IMediaObject_QueryInterface(mo, &T_IID_IWMResizerProps, (void **)&rp), S_OK);
        if (rp) {
            check_com_identity((IUnknown *)mo, (IUnknown *)rp);
            CHECK_HR(rp->lpVtbl->SetResizerQuality(rp, 1), S_OK);
            CHECK_HR(rp->lpVtbl->SetInterlaceMode(rp, 0), S_OK);
            CHECK_HR(rp->lpVtbl->SetClipRegion(rp, 10, 20, 300, 200), S_OK);
            CHECK_HR(rp->lpVtbl->SetClipRegion(rp, 0, 0, -1, 100), E_INVALIDARG);
            CHECK_HR(rp->lpVtbl->SetFullCropRegion(rp, 1, 2, 640, 480, 3, 4, 320, 240), S_OK);
            LONG sx = 0, sy = 0, sw = 0, sh = 0, dx = 0, dy = 0, dw = 0, dh = 0;
            CHECK_HR(rp->lpVtbl->GetFullCropRegion(rp, &sx, &sy, &sw, &sh, &dx, &dy, &dw, &dh), S_OK);
            CHECK(sx == 1 && sy == 2 && sw == 640 && sh == 480 && dx == 3 && dy == 4 && dw == 320 && dh == 240);
            CHECK_HR(rp->lpVtbl->GetFullCropRegion(rp, NULL, &sy, &sw, &sh, &dx, &dy, &dw, &dh), E_POINTER);
            rp->lpVtbl->Release(rp);
        }
        IMediaObject_Release(mo);
    }

    /* WindowsMediaPlayer */
    T_IWMPPlayer4 *wmp4 = NULL;
    CHECK_HR(CoCreateInstance(&T_CLSID_WindowsMediaPlayer, NULL, CLSCTX_INPROC_SERVER, &T_IID_IWMPPlayer4, (void **)&wmp4), S_OK);
    if (wmp4) {
        IUnknown *wmp1 = NULL;
        IOleObject *ole = NULL;
        CHECK_HR(wmp4->lpVtbl->QueryInterface(wmp4, &T_IID_IWMPPlayer, (void **)&wmp1), S_OK);
        CHECK_HR(wmp4->lpVtbl->QueryInterface(wmp4, &IID_IOleObject, (void **)&ole), S_OK);
        if (wmp1) { check_com_identity((IUnknown *)wmp4, wmp1); IUnknown_Release(wmp1); }
        if (ole) {
            check_com_identity((IUnknown *)wmp4, (IUnknown *)ole);
            CLSID uc = { 0 };
            CHECK_HR(IOleObject_GetUserClassID(ole, &uc), S_OK);
            CHECK(IsEqualGUID(&uc, &T_CLSID_WindowsMediaPlayer));
            IOleObject_Release(ole);
        }
        BSTR url_in = SysAllocString(L"C:\\intro.wmv");
        BSTR url_out = NULL, ver = NULL, mode = NULL;
        CHECK_HR(wmp4->lpVtbl->put_URL(wmp4, url_in), S_OK);
        CHECK_HR(wmp4->lpVtbl->get_URL(wmp4, &url_out), S_OK);
        CHECK(url_out != NULL && wcscmp(url_out, L"C:\\intro.wmv") == 0);
        CHECK_HR(wmp4->lpVtbl->get_versionInfo(wmp4, &ver), S_OK);
        CHECK(ver != NULL && wcslen(ver) > 0);
        CHECK_HR(wmp4->lpVtbl->get_uiMode(wmp4, &mode), S_OK);
        CHECK(mode != NULL && wcscmp(mode, L"full") == 0);
        SysFreeString(url_in);
        if (url_out) SysFreeString(url_out);
        if (ver) SysFreeString(ver);
        if (mode) SysFreeString(mode);
        wmp4->lpVtbl->Release(wmp4);
    }
}

static void test_exports(void)
{
    /* ksproxy.ax (6 + COM) */
    HMODULE ks = LoadLibraryW(L"ksproxy.ax");
    CHECK(ks != NULL);
    if (ks) {
        typedef HRESULT (WINAPI *p_KsRes)(void *, void *);
        typedef HRESULT (WINAPI *p_KsOpen)(const GUID *, DWORD, HANDLE *);
        typedef HRESULT (WINAPI *p_KsIoctl)(HANDLE, ULONG, void *, ULONG, void *, ULONG, ULONG *);
        typedef HRESULT (WINAPI *p_KsItems)(HANDLE, ULONG, ULONG, void **);
        typedef HRESULT (WINAPI *p_KsCnt)(HANDLE, ULONG, ULONG *);
        typedef HRESULT (WINAPI *p_KsMt)(int, AM_MEDIA_TYPE *, HANDLE, ULONG);
        p_KsRes f_res = (p_KsRes)GetProcAddress(ks, "KsResolveRequiredAttributes");
        p_KsOpen f_open = (p_KsOpen)GetProcAddress(ks, "KsOpenDefaultDevice");
        p_KsIoctl f_io = (p_KsIoctl)GetProcAddress(ks, "KsSynchronousDeviceControl");
        p_KsItems f_items = (p_KsItems)GetProcAddress(ks, "KsGetMultiplePinFactoryItems");
        p_KsCnt f_cnt = (p_KsCnt)GetProcAddress(ks, "KsGetMediaTypeCount");
        p_KsMt f_mt = (p_KsMt)GetProcAddress(ks, "KsGetMediaType");
        CHECK(f_res && f_open && f_io && f_items && f_cnt && f_mt);
        if (f_res) {
            DWORD dummy = 0;
            CHECK_HR(f_res(NULL, NULL), E_POINTER);
            CHECK_HR(f_res(&dummy, NULL), S_OK);
        }
        if (f_open) {
            HANDLE h = (HANDLE)(uintptr_t)0x1234;
            CHECK_HR(f_open(&T_CLSID_AudioRendererCategory, GENERIC_READ, &h), HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND));
            CHECK(h == NULL);
            CHECK_HR(f_open(NULL, 0, &h), E_POINTER);
            CHECK_HR(f_open(&T_CLSID_AudioRendererCategory, 0, NULL), E_POINTER);
        }
        if (f_io) {
            ULONG br = 42;
            CHECK_HR(f_io(NULL, 0, NULL, 0, NULL, 0, &br), E_HANDLE);
            CHECK(br == 0);
        }
        if (f_items) {
            void *p = (void *)(uintptr_t)1;
            CHECK_HR(f_items(NULL, 0, 0, &p), E_HANDLE);
            CHECK(p == NULL);
            CHECK_HR(f_items(NULL, 0, 0, NULL), E_POINTER);
        }
        if (f_cnt) {
            ULONG c = 9;
            CHECK_HR(f_cnt(NULL, 0, &c), E_HANDLE);
            CHECK(c == 0);
            CHECK_HR(f_cnt(NULL, 0, NULL), E_POINTER);
        }
        if (f_mt) {
            AM_MEDIA_TYPE mt;
            CHECK_HR(f_mt(-1, &mt, NULL, 0), E_INVALIDARG);
            CHECK_HR(f_mt(0, &mt, NULL, 0), E_HANDLE);
            CHECK_HR(f_mt(0, NULL, NULL, 0), E_POINTER);
        }
    }

    /* strmdll (5) */
    HMODULE sd = LoadLibraryW(L"strmdll.dll");
    CHECK(sd != NULL);
    if (sd) {
        typedef HRESULT (WINAPI *p_init)(void);
        typedef HRESULT (WINAPI *p_2)(void *, void *);
        typedef HRESULT (WINAPI *p_2out)(void *, void **);
        typedef HRESULT (WINAPI *p_3out)(void *, void *, void **);
        p_2out f_asf = (p_2out)GetProcAddress(sd, "CreateAsfFormatSet");
        p_init f_ns  = (p_init)GetProcAddress(sd, "NSSecurityLibraryInit");
        p_2    f_cr  = (p_2)GetProcAddress(sd, "SelectCrabis");
        p_2    f_hlp = (p_2)GetProcAddress(sd, "SelectHelper");
        p_3out f_ms  = (p_3out)GetProcAddress(sd, "SelectMediaStream");
        CHECK(f_asf && f_ns && f_cr && f_hlp && f_ms);
        if (f_ns) CHECK_HR(f_ns(), S_OK);
        if (f_asf) { void *o = (void *)1; CHECK_HR(f_asf(NULL, &o), E_NOTIMPL); CHECK(o == NULL); }
        if (f_cr) CHECK_HR(f_cr(NULL, NULL), E_NOTIMPL);
        if (f_hlp) CHECK_HR(f_hlp(NULL, NULL), E_NOTIMPL);
        if (f_ms) { void *o = (void *)1; CHECK_HR(f_ms(NULL, NULL, &o), E_NOTIMPL); CHECK(o == NULL); }
    }

    /* msdmo (4) */
    HMODULE dmo = LoadLibraryW(L"msdmo.dll");
    CHECK(dmo != NULL);
    if (dmo) {
        typedef HRESULT (WINAPI *p_g2sa)(char *, const GUID *);
        typedef HRESULT (WINAPI *p_g2sw)(WCHAR *, const GUID *);
        typedef HRESULT (WINAPI *p_s2ga)(const char *, GUID *);
        typedef HRESULT (WINAPI *p_s2gw)(const WCHAR *, GUID *);
        p_g2sa g2sa = (p_g2sa)GetProcAddress(dmo, "DMOGuidToStrA");
        p_g2sw g2sw = (p_g2sw)GetProcAddress(dmo, "DMOGuidToStrW");
        p_s2ga s2ga = (p_s2ga)GetProcAddress(dmo, "DMOStrToGuidA");
        p_s2gw s2gw = (p_s2gw)GetProcAddress(dmo, "DMOStrToGuidW");
        CHECK(g2sa && g2sw && s2ga && s2gw);
        if (g2sa && s2ga && g2sw && s2gw) {
            char sa[64] = { 0 };
            WCHAR sw[64] = { 0 };
            GUID g1 = { 0 }, g2 = { 0 };
            CHECK_HR(g2sa(sa, &T_CLSID_CResizerDMO), S_OK);
            CHECK_HR(s2ga(sa, &g1), S_OK);
            CHECK(IsEqualGUID(&g1, &T_CLSID_CResizerDMO));
            CHECK_HR(g2sw(sw, &T_CLSID_CResizerDMO), S_OK);
            CHECK_HR(s2gw(sw, &g2), S_OK);
            CHECK(IsEqualGUID(&g2, &T_CLSID_CResizerDMO));
            CHECK_HR(g2sa(NULL, &T_CLSID_CResizerDMO), E_POINTER);
            CHECK_HR(s2gw(L"bad-guid", &g2), E_INVALIDARG);
        }
    }

    /* msvfw32 (2: ICMThunk + StretchDIB) */
    HMODULE vfw = LoadLibraryW(L"msvfw32.dll");
    CHECK(vfw != NULL);
    if (vfw) {
        typedef LRESULT (WINAPI *p_icm)(DWORD, DWORD, DWORD, DWORD);
        typedef void (WINAPI *p_sdib)(BITMAPINFOHEADER *, void *, int, int, int, int, BITMAPINFOHEADER *, void *, int, int, int, int);
        p_icm icm = (p_icm)GetProcAddress(vfw, "ICMThunk");
        p_sdib sdib = (p_sdib)GetProcAddress(vfw, "StretchDIB");
        CHECK(icm != NULL && sdib != NULL);
        if (icm) CHECK(icm(0, 0, 0, 0) == -1 /* ICERR_UNSUPPORTED */);
        if (sdib) {
            BITMAPINFOHEADER bi;
            memset(&bi, 0, sizeof(bi));
            bi.biSize = sizeof(bi);
            bi.biWidth = 2;
            bi.biHeight = -2;
            bi.biPlanes = 1;
            bi.biBitCount = 32;
            bi.biCompression = BI_RGB;
            uint32_t src[4] = { 0x11223344, 0x55667788, 0x99aabbcc, 0xddeeff00 };
            uint32_t dst[4] = { 0 };
            sdib(&bi, dst, 0, 0, 2, 2, &bi, src, 0, 0, 2, 2);
            CHECK(dst[0] == src[0] && dst[3] == src[3]);
            /* NULL safety */
            sdib(NULL, NULL, 0, 0, 2, 2, NULL, NULL, 0, 0, 2, 2);
        }
    }

    /* quartz (GetProxyDllInfo) */
    HMODULE qtz = LoadLibraryW(L"quartz.dll");
    CHECK(qtz != NULL);
    if (qtz) {
        typedef void (WINAPI *p_pdi)(const void ***, const CLSID **);
        p_pdi pdi = (p_pdi)GetProcAddress(qtz, "GetProxyDllInfo");
        CHECK(pdi != NULL);
        if (pdi) {
            const void **pinfo = (const void **)1;
            const CLSID *pclsid = (const CLSID *)1;
            pdi(&pinfo, &pclsid);
            CHECK(pinfo == NULL && pclsid == NULL);
        }
    }

    /* avicap32 (capGetDriverDescriptionW) */
    HMODULE cap = LoadLibraryW(L"avicap32.dll");
    CHECK(cap != NULL);
    if (cap) {
        typedef BOOL (WINAPI *p_capw)(UINT, LPWSTR, INT, LPWSTR, INT);
        p_capw capw = (p_capw)GetProcAddress(cap, "capGetDriverDescriptionW");
        CHECK(capw != NULL);
        if (capw) {
            WCHAR name[64] = { 0 }, ver[64] = { 0 };
            /* Out-of-range index cleanly returns FALSE */
            CHECK(capw(999, name, 64, ver, 64) == FALSE);
        }
    }

    /* dxva2 (C3 regression: UABGetCertificate@12 takes 3 args, does not dereference undocumented arg 3) */
    HMODULE dx2 = LoadLibraryW(L"dxva2.dll");
    CHECK(dx2 != NULL);
    if (dx2) {
        typedef HRESULT (WINAPI *p_uab)(HANDLE, DWORD, void *);
        p_uab uab = (p_uab)GetProcAddress(dx2, "UABGetCertificate");
        CHECK(uab != NULL);
        if (uab) {
            DWORD sentinel = 0x12345678;
            HRESULT hr = uab(NULL, 0, &sentinel);
            CHECK(FAILED(hr) && sentinel == 0x12345678);
        }
    }
}

int main(void)
{
    CHECK_HR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    test_all_44_classes();
    test_devenum();
    test_filter_mapper_and_seeking();
    test_amstream();
    test_qcap_qasf_qdvd_qedit_resizer_wmp();
    test_exports();
    CoUninitialize();
    if (fails) {
        printf("P1_4_VIDEO_DSHOW_483 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("P1_4_VIDEO_DSHOW_483 OK\n");
    return 0;
}
